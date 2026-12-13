use std::{
    collections::HashMap,
    error::Error,
    fmt,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    task::AbortHandle,
    time,
};
use tracing::debug;
use uk_auth::AuthenticatedIdentity;
use uk_proto::{
    BoxedCarrierReader, BoxedCarrierWriter, BoxedDatagramChannel, Frame, FrameIoError, FrameLimits,
    Target,
};

use crate::observability::{ActiveFlowGuard, ServerMetrics};
use crate::security::SecurityState;

pub(crate) const RELAY_BUFFER_SIZE: usize =
    uk_stealth::MAX_PLAINTEXT_LEN - uk_proto::FrameHeader::MAX_ENCODED_LEN;
const _: () = assert!(
    RELAY_BUFFER_SIZE + uk_proto::FrameHeader::MAX_ENCODED_LEN <= uk_stealth::MAX_PLAINTEXT_LEN
);
pub(crate) const TARGET_CONNECT_PARALLELISM: usize = 4;
pub(crate) const TARGET_RESOLUTION_ADDR_LIMIT: usize = 64;
pub(crate) const TARGET_WRITE_QUEUE_MIN_CAPACITY: usize = 64;
pub(crate) const TARGET_WRITE_QUEUE_MAX_CAPACITY: usize = 8192;
pub(crate) const TARGET_WRITE_QUEUE_NOMINAL_FRAME_BYTES: usize = 1024;
pub(crate) const SESSION_EVENT_QUEUE_BASE_CAPACITY: usize = 64;
pub(crate) const SESSION_EVENT_QUEUE_PER_FLOW_CAPACITY: usize = 4;
pub(crate) const SESSION_EVENT_QUEUE_MAX_CAPACITY: usize = 4096;
pub(crate) const UDP_TARGET_BUFFER_SIZE: usize = 65_536;
/// TCP keepalive idle time and probe interval, in seconds, for outbound
/// target sockets dialed by the relay.
///
/// Deliberately fixed rather than following `tcp_keepalive_seconds`: that
/// config knob governs *accepted* carrier connections, while these are
/// short-lived per-flow relay legs.
pub(crate) const TARGET_TCP_KEEPALIVE_SECONDS: u64 = 60;
/// Maximum concurrent blocking OS DNS (`getaddrinfo`) lookups allowed per
/// authenticated session.
pub(crate) const MAX_DNS_LOOKUPS_PER_SESSION: usize = 16;
/// Maximum concurrent blocking OS DNS (`getaddrinfo`) lookups allowed across
/// the entire server process — kept well below Tokio's default 512
/// `max_blocking_threads` so relay DNS churn can never starve stealth
/// `fallback_dest` probes/relays, SIGHUP reloads, or other sessions.
pub(crate) const MAX_GLOBAL_DNS_LOOKUPS: usize = 64;
/// Minimum memory-budget charge per queued client-to-target frame, covering
/// queue slot, `BufferedTargetData` struct, and allocator metadata even for
/// 1-byte `TCP_DATA` payloads.
pub(crate) const MIN_BUFFERED_TARGET_FRAME_CHARGE: usize = 128;
const _: () = assert!(
    MIN_BUFFERED_TARGET_FRAME_CHARGE >= std::mem::size_of::<TargetCommand>(),
    "MIN_BUFFERED_TARGET_FRAME_CHARGE must cover TargetCommand struct overhead"
);
/// Default post-`DrainTimeout` teardown grace budget for flushing/aborting
/// tasks and emitting TLS `close_notify` cleanly inside the outer listener
/// shutdown buffer.
pub(crate) const POST_DRAIN_GRACE_DEFAULT: Duration = Duration::from_secs(1);

static GLOBAL_DNS_SEMAPHORE: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_GLOBAL_DNS_LOOKUPS)));

const ABORT_STATE_ACTIVE: u8 = 0;
const ABORT_STATE_SENDING_ERROR: u8 = 1;
const ABORT_STATE_ABORTED: u8 = 2;

const EOF_CLOSE_NONE: u8 = 0;
const EOF_CLOSE_SENDING: u8 = 1;
const EOF_CLOSE_SENT: u8 = 2;

/// Outcome of `HalfCloseDrainExpired(ClientToTarget)` attempting to claim
/// server-to-client `TCP_CLOSE(NORMAL)` emission against a concurrent
/// `TargetReader` EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetReadEofCloseClaim {
    /// Neither side had claimed EOF close yet; this caller atomically claimed
    /// it and owns emitting the sole `TCP_CLOSE(NORMAL)`.
    Claimed,
    /// `TargetReader` already claimed EOF close and is currently emitting
    /// `TCP_CLOSE(NORMAL)` on the carrier; keep the slot pinned until
    /// `FlowEvent::ReadClosed` retires it.
    InFlight,
    /// `TargetReader` already finished emitting `TCP_CLOSE(NORMAL)` (its
    /// `FlowEvent::ReadClosed` is still queued); do not emit a second close.
    AlreadySent,
}

pub(crate) type AnyError = Box<dyn Error + Send + Sync>;
pub(crate) type FlowTable = HashMap<u64, FlowSlot>;
pub(crate) type FlowEventSender = mpsc::Sender<FlowEvent>;
pub(crate) type FlowEventReceiver = mpsc::Receiver<FlowEvent>;
pub(crate) type BoxedConnectFuture<T> =
    Pin<Box<dyn Future<Output = (SocketAddr, io::Result<T>)> + Send + 'static>>;
pub(crate) type TargetConnector<T> =
    Arc<dyn Fn(SocketAddr) -> BoxedConnectFuture<T> + Send + Sync + 'static>;
pub(crate) struct ServerCarrier {
    pub(crate) carrier_reader: BoxedCarrierReader,
    pub(crate) carrier_writer: BoxedCarrierWriter,
    pub(crate) datagrams: Option<BoxedDatagramChannel>,
}

impl ServerCarrier {
    pub(crate) fn new(
        reader: BoxedCarrierReader,
        writer: BoxedCarrierWriter,
        datagrams: Option<BoxedDatagramChannel>,
    ) -> Self {
        Self {
            carrier_reader: reader,
            carrier_writer: writer,
            datagrams,
        }
    }
}

#[derive(Clone)]
pub(crate) struct CarrierWriter {
    pub(crate) inner: Arc<Mutex<BoxedCarrierWriter>>,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) metrics: Arc<ServerMetrics>,
    pub(crate) write_timeout: Option<Duration>,
}

impl CarrierWriter {
    pub(crate) fn new(
        inner: BoxedCarrierWriter,
        shutdown: SessionShutdown,
        metrics: Arc<ServerMetrics>,
        write_timeout: Option<Duration>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            shutdown,
            metrics,
            write_timeout,
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayLimits {
    pub(crate) frame: FrameLimits,
    pub(crate) peer_max_frame_size: u64,
    pub(crate) peer_supports_udp_stream_fallback: bool,
    pub(crate) max_streams: u64,
    pub(crate) max_udp_flows: u64,
    pub(crate) max_outbound_dials_per_session: usize,
    pub(crate) data_frame_size: usize,
    pub(crate) max_buffered_bytes_per_session: usize,
    pub(crate) max_buffered_bytes_per_flow: usize,
    pub(crate) target_connect_timeout: Option<Duration>,
    pub(crate) tcp_half_close_timeout: Option<Duration>,
    pub(crate) carrier_write_timeout: Option<Duration>,
    pub(crate) udp_flow_idle_timeout: Option<Duration>,
    pub(crate) session_task_shutdown_timeout: Option<Duration>,
    pub(crate) post_drain_grace: Option<Duration>,
    pub(crate) privacy_log: bool,
    pub(crate) supports_padding: bool,
    pub(crate) client_settings_pre_received: bool,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct RelayLimitConfig {
    pub(crate) frame: FrameLimits,
    pub(crate) peer_max_frame_size: Option<u64>,
    pub(crate) peer_supports_udp_stream_fallback: bool,
    pub(crate) max_streams: u64,
    pub(crate) max_udp_flows: u64,
    pub(crate) max_outbound_dials_per_session: usize,
    pub(crate) max_buffered_bytes_per_session: usize,
    pub(crate) max_buffered_bytes_per_flow: usize,
    pub(crate) target_connect_timeout: Option<Duration>,
    pub(crate) tcp_half_close_timeout: Option<Duration>,
    pub(crate) carrier_write_timeout: Option<Duration>,
    pub(crate) udp_flow_idle_timeout: Option<Duration>,
    pub(crate) session_task_shutdown_timeout: Option<Duration>,
    pub(crate) post_drain_grace: Option<Duration>,
    pub(crate) relay_buffer_size: Option<usize>,
    pub(crate) privacy_log: bool,
    pub(crate) supports_padding: bool,
    pub(crate) client_settings_pre_received: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerSessionState {
    Authenticated,
    Relaying,
    Draining,
    Closing,
    Closed,
}

#[derive(Debug)]
pub(crate) enum OpenFailure {
    PolicyDenied,
    ResourceLimit,
    TargetUnavailable(io::Error),
    TargetTimeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenSlotRejection {
    DuplicateFlowId,
    ResourceLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpOpenSlotRejection {
    DuplicateFlowId,
    ResourceLimit,
    UdpFlowLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowIdRejection {
    Zero,
    Reserved,
}

#[derive(Debug)]
pub(crate) enum FlowEvent {
    OpenCompleted {
        flow_id: u64,
        token: FlowToken,
        target: Target,
        result: Result<TcpStream, OpenFailure>,
    },
    UdpOpenCompleted {
        flow_id: u64,
        token: FlowToken,
        target: Target,
        result: Result<UdpSocket, OpenFailure>,
    },
    ReadClosed {
        flow_id: u64,
        token: FlowToken,
    },
    UdpReadClosed {
        flow_id: u64,
        token: FlowToken,
    },
    UdpActivity(u64),
    InboundDatagram {
        flow_id: u64,
        payload: Bytes,
    },
    HalfCloseDrainExpired {
        flow_id: u64,
        token: FlowToken,
        closed_side: HalfCloseSide,
    },
    WriteClosed {
        flow_id: u64,
        token: FlowToken,
    },
    Activity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HalfCloseSide {
    TargetToClient,
    ClientToTarget,
}

pub(crate) enum SessionEvent {
    Flow(Option<FlowEvent>),
    Frame(Frame),
    FrameReadError(FrameIoError),
    SessionTaskCompleted,
    IdleTimeout,
    UdpIdleMaintenance,
    PeerClosed,
    Shutdown,
    DrainTimeout,
    /// The carrier was declared unusable by a writer (see `write_frame_locked`).
    CarrierFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionTaskKind {
    TcpOpen,
    UdpOpen,
    TargetReader,
    UdpReader,
    DatagramReader,
    TargetWriter,
    HalfCloseTimer,
}

#[derive(Debug)]
pub(crate) enum TargetCommand {
    Data(BufferedTargetData),
    Close,
}

#[derive(Debug)]
pub(crate) enum EnqueueError {
    Closed,
    ResourceLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpDataDisposition {
    UnknownFlow,
    OpeningFlow,
    OtherProtocolFlow,
    EmptyPayload,
    ForwardPayload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpDataDisposition {
    UnknownFlow,
    OpeningFlow,
    TcpFlow,
    ForwardPayload,
}

/// Server-wide client-to-target buffered-byte budget.
///
/// The per-flow and per-session budgets bound one flow/session; this one keeps
/// the sum across every authenticated session within the host's memory
/// envelope.
#[derive(Debug, Clone)]
pub(crate) struct GlobalBufferControl {
    pub(crate) buffered_bytes: Arc<AtomicUsize>,
    pub(crate) limit: usize,
}

impl GlobalBufferControl {
    pub(crate) fn new(limit: usize, buffered_bytes: Arc<AtomicUsize>) -> Self {
        Self {
            buffered_bytes,
            limit,
        }
    }

    pub(crate) fn reserve_bytes(&self, amount: usize) -> bool {
        reserve_bytes(&self.buffered_bytes, amount, self.limit)
    }

    pub(crate) fn release_bytes(&self, amount: usize) {
        release_bytes(&self.buffered_bytes, amount);
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes.load(Ordering::SeqCst)
    }
}

impl Default for GlobalBufferControl {
    fn default() -> Self {
        Self {
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
            limit: usize::MAX,
        }
    }
}

/// Server-wide flow budget, shared by every authenticated session.
#[derive(Debug, Clone)]
pub(crate) struct GlobalFlowBudget {
    current: Arc<AtomicUsize>,
    limit: usize,
}

impl GlobalFlowBudget {
    pub(crate) fn new(limit: usize, current: Arc<AtomicUsize>) -> Self {
        Self { current, limit }
    }

    pub(crate) fn try_acquire(&self) -> Option<Arc<FlowPermit>> {
        if !reserve_bytes(&self.current, 1, self.limit) {
            return None;
        }
        Some(Arc::new(FlowPermit {
            budget: self.clone(),
        }))
    }

    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    #[cfg(test)]
    pub(crate) fn current(&self) -> usize {
        self.current.load(Ordering::SeqCst)
    }
}

/// Atomically marks a tracked session task inactive at most once, decrementing
/// `active_count` on the `false -> true` transition.
pub(crate) fn mark_task_inactive(cancelled: &AtomicBool, active_count: &AtomicUsize) {
    if !cancelled.swap(true, Ordering::AcqRel) {
        active_count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Upper bound on tracked in-flight (`TcpOpen` + `UdpOpen`) tasks inside a
/// single session's `SessionTasks` `JoinSet`, preventing rapid `[OPEN, CLOSE]`
/// churn from growing the `JoinSet` without bound before tasks are reaped.
pub(crate) fn max_in_flight_open_tasks(max_streams: u64, global_flow_limit: usize) -> usize {
    let effective_flow_cap = usize::try_from(max_streams)
        .unwrap_or(usize::MAX)
        .min(global_flow_limit);
    effective_flow_cap.saturating_add(effective_flow_cap.clamp(16, 1024))
}

impl Default for GlobalFlowBudget {
    fn default() -> Self {
        Self {
            current: Arc::new(AtomicUsize::new(0)),
            limit: usize::MAX,
        }
    }
}

#[derive(Debug)]
pub(crate) struct FlowPermit {
    budget: GlobalFlowBudget,
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        release_bytes(&self.budget.current, 1);
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SessionBufferControl {
    pub(crate) buffered_bytes: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub(crate) struct BufferedTargetData {
    pub(crate) payload: Bytes,
    pub(crate) charged_bytes: usize,
    pub(crate) control: TargetFlowControl,
}

#[derive(Debug, Clone)]
pub(crate) struct TargetFlowControl {
    pub(crate) buffered_bytes: Arc<AtomicUsize>,
    pub(crate) session_buffer: SessionBufferControl,
    pub(crate) global_buffer: GlobalBufferControl,
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) abort_state: Arc<AtomicU8>,
    pub(crate) abort_notify: Arc<Notify>,
    pub(crate) target_read_eof_close_state: Arc<AtomicU8>,
    pub(crate) slot_removed: Arc<AtomicBool>,
    pub(crate) slot_removed_notify: Arc<Notify>,
}

#[derive(Debug, Clone)]
pub(crate) struct OpenDialLimiter {
    pub(crate) semaphore: Arc<Semaphore>,
}

/// Concurrency gate for blocking OS DNS (`getaddrinfo`) lookups.
///
/// Permits acquired from both the per-session and process-global semaphores are
/// moved *inside* the `spawn_blocking` closure so they remain held until
/// `ToSocketAddrs::to_socket_addrs` actually returns — even if the async caller
/// is cancelled (`TCP_CLOSE`/`UDP_CLOSE`) or hits `target_connect_timeout`.
#[derive(Debug, Clone)]
pub(crate) struct DnsLookupLimiter {
    pub(crate) session: Arc<Semaphore>,
    pub(crate) global: Arc<Semaphore>,
}

#[derive(Debug, Clone)]
pub(crate) struct FlowTokenAllocator {
    pub(crate) next: Arc<AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowToken(pub(crate) u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TargetFlowIdentity {
    pub(crate) flow_id: u64,
    pub(crate) token: FlowToken,
}

#[derive(Clone)]
pub(crate) struct OpenDialPermit {
    pub(crate) _permit: Arc<OwnedSemaphorePermit>,
}

#[derive(Debug)]
pub(crate) enum FlowSlot {
    OpeningTcp(OpenFlowCancel),
    OpeningUdp(OpenFlowCancel),
    Tcp(TargetFlow),
    Udp(UdpTargetFlow),
}

#[derive(Clone)]
pub(crate) struct OpenFlowCancel {
    /// Identifies this open attempt. A connect task that finishes after its
    /// flow id was closed and re-opened must not have its result attached to
    /// the new flow, so completion events carry this back for comparison.
    pub(crate) token: FlowToken,
    /// Server-wide flow reservation for this attempt. It is moved into the
    /// established `TargetFlow`/`UdpTargetFlow`, or released when the open is
    /// cancelled or rejected.
    pub(crate) permit: Option<Arc<FlowPermit>>,
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) notify: Arc<Notify>,
    pub(crate) task_handle: Arc<std::sync::Mutex<Option<SessionTaskHandle>>>,
}

#[derive(Debug, Clone)]
pub(crate) struct SessionTaskHandle {
    pub(crate) abort_handle: AbortHandle,
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) active_count: Arc<AtomicUsize>,
}

impl SessionTaskHandle {
    pub(crate) fn new(
        abort_handle: AbortHandle,
        cancelled: Arc<AtomicBool>,
        active_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            abort_handle,
            cancelled,
            active_count,
        }
    }

    pub(crate) fn abort(&self) {
        mark_task_inactive(&self.cancelled, &self.active_count);
        self.abort_handle.abort();
    }
}

#[derive(Debug)]
pub(crate) struct TargetFlow {
    pub(crate) token: FlowToken,
    pub(crate) commands: Option<mpsc::Sender<TargetCommand>>,
    pub(crate) control: TargetFlowControl,
    pub(crate) target_to_client_open: bool,
    pub(crate) client_to_target_open: bool,
    pub(crate) target_write_open: bool,
    pub(crate) half_close_timer: Option<SessionTaskHandle>,
    pub(crate) metrics_guard: Option<ActiveFlowGuard>,
    pub(crate) flow_permit: Option<Arc<FlowPermit>>,
}

#[derive(Debug)]
pub(crate) struct UdpTargetFlow {
    /// Identifies this incarnation of the flow id, so a reader task that
    /// finishes after the id has been closed and re-opened cannot act on the
    /// new flow. Mirrors `TargetFlow::token`.
    pub(crate) token: FlowToken,
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) control: TargetFlowControl,
    pub(crate) last_activity: time::Instant,
    pub(crate) metrics_guard: Option<ActiveFlowGuard>,
    pub(crate) flow_permit: Option<Arc<FlowPermit>>,
}

#[derive(Debug, Clone)]
pub(crate) struct SessionShutdown {
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) notify: Arc<Notify>,
}

pub(crate) struct RelaySessionContext<'a> {
    pub(crate) identity: AuthenticatedIdentity,
    pub(crate) security: SecurityState,
    pub(crate) carrier_writer: &'a CarrierWriter,
    pub(crate) event_tx: &'a FlowEventSender,
    pub(crate) limits: RelayLimits,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) session_buffer: SessionBufferControl,
    pub(crate) global_buffer: GlobalBufferControl,
    pub(crate) global_flows: GlobalFlowBudget,
    pub(crate) open_dial_limiter: OpenDialLimiter,
    pub(crate) dns_limiter: DnsLookupLimiter,
    pub(crate) flow_tokens: FlowTokenAllocator,
    pub(crate) metrics: Arc<ServerMetrics>,
    /// Datagram channel for the UDP data plane (QUIC only). `None` disables
    /// native datagrams; UDP relay then uses `UDP_DATA` frames.
    pub(crate) datagrams: Option<BoxedDatagramChannel>,
}

impl RelayLimits {
    pub(crate) fn new(config: RelayLimitConfig) -> Self {
        let peer_max_frame_size = config
            .peer_max_frame_size
            .map_or(config.frame.max_frame_size, |peer| {
                peer.min(config.frame.max_frame_size)
            });
        let outbound_limits = FrameLimits {
            max_frame_size: peer_max_frame_size,
        };
        Self {
            frame: config.frame,
            peer_max_frame_size,
            peer_supports_udp_stream_fallback: config.peer_supports_udp_stream_fallback,
            max_streams: config.max_streams,
            max_udp_flows: config.max_udp_flows,
            max_outbound_dials_per_session: config.max_outbound_dials_per_session,
            data_frame_size: tcp_data_frame_size(outbound_limits, config.relay_buffer_size),
            max_buffered_bytes_per_session: config.max_buffered_bytes_per_session,
            max_buffered_bytes_per_flow: config.max_buffered_bytes_per_flow,
            target_connect_timeout: config.target_connect_timeout,
            tcp_half_close_timeout: config.tcp_half_close_timeout,
            carrier_write_timeout: config.carrier_write_timeout,
            udp_flow_idle_timeout: config.udp_flow_idle_timeout,
            session_task_shutdown_timeout: config.session_task_shutdown_timeout,
            post_drain_grace: config.post_drain_grace,
            privacy_log: config.privacy_log,
            supports_padding: config.supports_padding,
            client_settings_pre_received: config.client_settings_pre_received,
        }
    }

    /// Applies peer-advertised `SETTINGS` received on a v1.0 session before
    /// any relay flow opens, tightening outbound frame size and UDP stream
    /// fallback behavior.
    pub(crate) fn apply_peer_settings(&mut self, peer: uk_proto::NegotiatedSettings) {
        self.peer_max_frame_size = self.peer_max_frame_size.min(peer.max_frame_size);
        let peer_cap = usize::try_from(self.peer_max_frame_size).unwrap_or(usize::MAX);
        self.data_frame_size = self.data_frame_size.min(peer_cap);
        self.peer_supports_udp_stream_fallback = peer.supports_udp_stream_fallback;
    }

    /// Maximum payload length the peer can accept in outbound server frames
    /// (e.g. `PADDING`, `TCP_DATA`, `UDP_DATA`).
    pub(crate) fn outbound_max_frame_size(&self) -> usize {
        let local = usize::try_from(self.frame.max_frame_size).unwrap_or(usize::MAX);
        let peer = usize::try_from(self.peer_max_frame_size).unwrap_or(usize::MAX);
        local.min(peer)
    }
}

impl Default for SessionShutdown {
    fn default() -> Self {
        Self {
            closed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }
}

impl SessionShutdown {
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(crate) async fn closed(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

impl Default for FlowTokenAllocator {
    fn default() -> Self {
        Self {
            next: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl FlowTokenAllocator {
    pub(crate) fn next(&self) -> FlowToken {
        FlowToken(self.next.fetch_add(1, Ordering::Relaxed))
    }
}

impl OpenDialLimiter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(limit)),
        }
    }

    pub(crate) fn try_acquire(&self) -> Option<OpenDialPermit> {
        Arc::clone(&self.semaphore)
            .try_acquire_owned()
            .ok()
            .map(OpenDialPermit::new)
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

impl DnsLookupLimiter {
    pub(crate) fn new(max_outbound_dials_per_session: usize) -> Self {
        let per_session = max_outbound_dials_per_session.clamp(1, MAX_DNS_LOOKUPS_PER_SESSION);
        Self {
            session: Arc::new(Semaphore::new(per_session)),
            global: Arc::clone(&GLOBAL_DNS_SEMAPHORE),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_limits(session_limit: usize, global_limit: usize) -> Self {
        Self {
            session: Arc::new(Semaphore::new(session_limit)),
            global: Arc::new(Semaphore::new(global_limit)),
        }
    }

    #[cfg(test)]
    pub(crate) fn session_available_permits(&self) -> usize {
        self.session.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn global_available_permits(&self) -> usize {
        self.global.available_permits()
    }
}

impl OpenDialPermit {
    pub(crate) fn new(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _permit: Arc::new(permit),
        }
    }
}

impl fmt::Debug for OpenDialPermit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenDialPermit")
            .finish_non_exhaustive()
    }
}

impl OpenFlowCancel {
    #[cfg(test)]
    pub(crate) fn new(token: FlowToken) -> Self {
        Self::with_permit(token, None)
    }

    pub(crate) fn with_permit(token: FlowToken, permit: Option<Arc<FlowPermit>>) -> Self {
        Self {
            token,
            permit,
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            task_handle: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    pub(crate) fn attach_task_handle(&self, handle: SessionTaskHandle) {
        let abort_now = {
            let mut slot = self
                .task_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.is_cancelled() {
                Some(handle)
            } else {
                *slot = Some(handle);
                None
            }
        };
        if let Some(handle) = abort_now {
            handle.abort();
        }
    }
}

impl fmt::Debug for OpenFlowCancel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenFlowCancel")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl OpenFlowCancel {
    pub(crate) fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
        let handle = self
            .task_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle.abort();
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

impl Default for SessionBufferControl {
    fn default() -> Self {
        Self {
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl SessionBufferControl {
    pub(crate) fn reserve_bytes(&self, amount: usize, limit: usize) -> bool {
        reserve_bytes(&self.buffered_bytes, amount, limit)
    }

    pub(crate) fn release_bytes(&self, amount: usize) {
        release_bytes(&self.buffered_bytes, amount);
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes.load(Ordering::SeqCst)
    }
}

impl Default for TargetFlowControl {
    fn default() -> Self {
        Self::new(SessionBufferControl::default())
    }
}

impl TargetFlowControl {
    pub(crate) fn new(session_buffer: SessionBufferControl) -> Self {
        Self::with_global_buffer(session_buffer, GlobalBufferControl::default())
    }

    pub(crate) fn with_global_buffer(
        session_buffer: SessionBufferControl,
        global_buffer: GlobalBufferControl,
    ) -> Self {
        Self {
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
            session_buffer,
            global_buffer,
            closed: Arc::new(AtomicBool::new(false)),
            abort_state: Arc::new(AtomicU8::new(ABORT_STATE_ACTIVE)),
            abort_notify: Arc::new(Notify::new()),
            target_read_eof_close_state: Arc::new(AtomicU8::new(EOF_CLOSE_NONE)),
            slot_removed: Arc::new(AtomicBool::new(false)),
            slot_removed_notify: Arc::new(Notify::new()),
        }
    }
}

impl TargetFlowControl {
    pub(crate) fn reserve_bytes(
        &self,
        amount: usize,
        flow_limit: usize,
        session_limit: usize,
    ) -> bool {
        if !reserve_bytes(&self.buffered_bytes, amount, flow_limit) {
            return false;
        }
        if !self.session_buffer.reserve_bytes(amount, session_limit) {
            release_bytes(&self.buffered_bytes, amount);
            return false;
        }
        if !self.global_buffer.reserve_bytes(amount) {
            self.session_buffer.release_bytes(amount);
            release_bytes(&self.buffered_bytes, amount);
            return false;
        }
        true
    }

    pub(crate) fn release_bytes(&self, amount: usize) {
        release_bytes(&self.buffered_bytes, amount);
        self.session_buffer.release_bytes(amount);
        self.global_buffer.release_bytes(amount);
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Atomically claims the `ACTIVE -> ABORTED_SENDING_ERROR` transition so
    /// only one background task emits `[ERROR, CLOSE]` for a failing flow,
    /// while keeping the flow slot pinned until [`Self::finish_terminal_error`]
    /// runs (unless the client explicitly removes the slot first).
    pub(crate) fn try_abort_for_error(&self) -> bool {
        let won = self
            .abort_state
            .compare_exchange(
                ABORT_STATE_ACTIVE,
                ABORT_STATE_SENDING_ERROR,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
        if won {
            self.close();
            self.abort_notify.notify_waiters();
        }
        won
    }

    /// Transitions `ABORTED_SENDING_ERROR -> ABORTED` once the winning task has
    /// finished emitting its terminal `[ERROR, CLOSE]` frames.
    pub(crate) fn finish_terminal_error(&self) {
        let _ = self.abort_state.compare_exchange(
            ABORT_STATE_SENDING_ERROR,
            ABORT_STATE_ABORTED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    pub(crate) fn is_sending_terminal_error(&self) -> bool {
        self.abort_state.load(Ordering::SeqCst) == ABORT_STATE_SENDING_ERROR
    }

    pub(crate) fn abort(&self) {
        let prev = self.abort_state.swap(ABORT_STATE_ABORTED, Ordering::SeqCst);
        if prev == ABORT_STATE_ACTIVE {
            self.abort_notify.notify_waiters();
        }
        self.close();
    }

    /// Atomically transitions `ACTIVE -> ABORTED` and notifies waiters.
    ///
    /// Returns `true` iff this caller won the terminal transition (meaning no
    /// concurrent background task has claimed [`Self::try_abort_for_error`] or
    /// previously aborted the flow).
    pub(crate) fn try_abort(&self) -> bool {
        let won = self
            .abort_state
            .compare_exchange(
                ABORT_STATE_ACTIVE,
                ABORT_STATE_ABORTED,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok();
        if won {
            self.close();
            self.abort_notify.notify_waiters();
        }
        won
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.abort_state.load(Ordering::SeqCst) != ABORT_STATE_ACTIVE
    }

    /// Atomically claims `EOF_CLOSE_NONE -> EOF_CLOSE_SENDING` for
    /// `TargetReader` before emitting `TCP_CLOSE(NORMAL)` on target EOF.
    ///
    /// Returns `false` if `HalfCloseDrainExpired(ClientToTarget)` already
    /// claimed emission so duplicate `TCP_CLOSE(NORMAL)` frames are never sent.
    pub(crate) fn try_begin_target_read_eof_close(&self) -> bool {
        self.target_read_eof_close_state
            .compare_exchange(
                EOF_CLOSE_NONE,
                EOF_CLOSE_SENDING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
    }

    /// Marks an in-flight `TargetReader` EOF `TCP_CLOSE(NORMAL)` write as
    /// finished (`EOF_CLOSE_SENDING -> EOF_CLOSE_SENT`).
    pub(crate) fn finish_target_read_eof_close(&self) {
        let _ = self.target_read_eof_close_state.compare_exchange(
            EOF_CLOSE_SENDING,
            EOF_CLOSE_SENT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    #[cfg(test)]
    pub(crate) fn is_target_read_eof_close_in_flight(&self) -> bool {
        self.target_read_eof_close_state.load(Ordering::SeqCst) == EOF_CLOSE_SENDING
    }

    /// Atomically arbitrates server-to-client `TCP_CLOSE(NORMAL)` ownership
    /// when `HalfCloseDrainExpired(ClientToTarget)` fires.
    pub(crate) fn try_claim_target_read_eof_close_for_timeout(&self) -> TargetReadEofCloseClaim {
        match self.target_read_eof_close_state.compare_exchange(
            EOF_CLOSE_NONE,
            EOF_CLOSE_SENT,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => TargetReadEofCloseClaim::Claimed,
            Err(EOF_CLOSE_SENDING) => TargetReadEofCloseClaim::InFlight,
            Err(_) => TargetReadEofCloseClaim::AlreadySent,
        }
    }

    pub(crate) async fn aborted(&self) {
        loop {
            let notified = self.abort_notify.notified();
            if self.is_aborted() {
                return;
            }
            notified.await;
        }
    }

    /// Marks this flow incarnation as removed from the session `FlowTable`,
    /// cancelling any stale background terminal frame write before a reused
    /// `flow_id` can be affected.
    pub(crate) fn mark_slot_removed(&self) {
        if !self.slot_removed.swap(true, Ordering::SeqCst) {
            self.slot_removed_notify.notify_waiters();
        }
    }

    pub(crate) fn is_slot_removed(&self) -> bool {
        self.slot_removed.load(Ordering::SeqCst)
    }

    pub(crate) async fn slot_removed(&self) {
        loop {
            let notified = self.slot_removed_notify.notified();
            if self.is_slot_removed() {
                return;
            }
            notified.await;
        }
    }
}

impl BufferedTargetData {
    pub(crate) fn new(
        payload: Bytes,
        control: TargetFlowControl,
        flow_byte_limit: usize,
        session_byte_limit: usize,
    ) -> Result<Self, Bytes> {
        let charged_bytes = payload.len().max(MIN_BUFFERED_TARGET_FRAME_CHARGE);
        if !control.reserve_bytes(charged_bytes, flow_byte_limit, session_byte_limit) {
            return Err(payload);
        }
        // Detach from any shared `FrameReader` `BytesMut` slab so small queued
        // `TCP_DATA` slices cannot pin 64 KiB–16 MiB backing buffers in RAM.
        let detached = Bytes::copy_from_slice(&payload);
        Ok(Self {
            payload: detached,
            charged_bytes,
            control,
        })
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl Drop for BufferedTargetData {
    fn drop(&mut self) {
        self.control.release_bytes(self.charged_bytes);
    }
}

pub(crate) fn reserve_bytes(buffered_bytes: &AtomicUsize, amount: usize, limit: usize) -> bool {
    let mut current = buffered_bytes.load(Ordering::SeqCst);
    loop {
        let Some(next) = current.checked_add(amount) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match buffered_bytes.compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

pub(crate) fn release_bytes(buffered_bytes: &AtomicUsize, amount: usize) {
    let mut current = buffered_bytes.load(Ordering::SeqCst);
    loop {
        let next = current.saturating_sub(amount);
        match buffered_bytes.compare_exchange(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

impl TargetFlow {
    pub(crate) fn new(
        token: FlowToken,
        commands: mpsc::Sender<TargetCommand>,
        control: TargetFlowControl,
    ) -> Self {
        Self {
            token,
            commands: Some(commands),
            control,
            target_to_client_open: true,
            client_to_target_open: true,
            target_write_open: true,
            half_close_timer: None,
            metrics_guard: None,
            flow_permit: None,
        }
    }

    pub(crate) fn track_metrics(mut self, guard: ActiveFlowGuard) -> Self {
        self.metrics_guard = Some(guard);
        self
    }

    pub(crate) fn with_flow_permit(mut self, permit: Option<Arc<FlowPermit>>) -> Self {
        self.flow_permit = permit;
        self
    }

    pub(crate) fn set_half_close_timer(&mut self, handle: SessionTaskHandle) {
        if let Some(old) = self.half_close_timer.replace(handle) {
            old.abort();
        }
    }

    pub(crate) fn cancel_half_close_timer(&mut self) {
        if let Some(handle) = self.half_close_timer.take() {
            handle.abort();
        }
    }

    pub(crate) fn enqueue_data(
        &mut self,
        payload: Bytes,
        flow_byte_limit: usize,
        session_byte_limit: usize,
    ) -> Result<(), EnqueueError> {
        if self.control.is_closed() || self.control.is_aborted() {
            return Err(EnqueueError::Closed);
        }

        let Ok(buffered_data) = BufferedTargetData::new(
            payload,
            self.control.clone(),
            flow_byte_limit,
            session_byte_limit,
        ) else {
            self.close_client_to_target_queue();
            return Err(EnqueueError::ResourceLimit);
        };

        let Some(commands) = &self.commands else {
            return Err(EnqueueError::Closed);
        };

        match commands.try_send(TargetCommand::Data(buffered_data)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(EnqueueError::Closed),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close_client_to_target_queue();
                Err(EnqueueError::ResourceLimit)
            }
        }
    }

    pub(crate) fn close_client_to_target(&mut self) {
        if self.client_to_target_open {
            self.client_to_target_open = false;
            self.close_client_to_target_queue();
        }
    }

    pub(crate) fn close_client_to_target_queue(&mut self) {
        self.control.close();
        let drop_sender = match self.commands.as_ref() {
            Some(commands) => match commands.try_send(TargetCommand::Close) {
                Ok(()) => false,
                Err(mpsc::error::TrySendError::Closed(_) | mpsc::error::TrySendError::Full(_)) => {
                    true
                }
            },
            None => false,
        };
        if drop_sender {
            self.commands = None;
        }
    }

    pub(crate) fn abort(&mut self) {
        self.cancel_half_close_timer();
        self.target_to_client_open = false;
        self.client_to_target_open = false;
        self.target_write_open = false;
        self.control.abort();
        self.close_client_to_target_queue();
    }

    pub(crate) fn mark_target_to_client_closed(&mut self) {
        self.target_to_client_open = false;
    }

    pub(crate) fn mark_client_to_target_closed(&mut self) {
        self.client_to_target_open = false;
        self.control.close();
    }

    pub(crate) fn mark_target_write_closed(&mut self) {
        self.client_to_target_open = false;
        self.target_write_open = false;
        self.control.close();
    }

    pub(crate) const fn is_removable(&self) -> bool {
        !self.target_to_client_open && !self.client_to_target_open && !self.target_write_open
    }

    #[allow(dead_code)]
    pub(crate) const fn is_fully_closed(&self) -> bool {
        !self.target_to_client_open && !self.client_to_target_open
    }
}

impl Drop for TargetFlow {
    fn drop(&mut self) {
        self.cancel_half_close_timer();
        self.control.mark_slot_removed();
        if !self.is_fully_closed() {
            self.target_to_client_open = false;
            self.client_to_target_open = false;
            self.target_write_open = false;
            self.control.abort();
            self.commands = None;
        }
    }
}

impl UdpTargetFlow {
    pub(crate) fn new(
        token: FlowToken,
        socket: Arc<UdpSocket>,
        control: TargetFlowControl,
    ) -> Self {
        Self {
            token,
            socket,
            control,
            last_activity: time::Instant::now(),
            metrics_guard: None,
            flow_permit: None,
        }
    }

    pub(crate) fn track_metrics(mut self, guard: ActiveFlowGuard) -> Self {
        self.metrics_guard = Some(guard);
        self
    }

    pub(crate) fn with_flow_permit(mut self, permit: Option<Arc<FlowPermit>>) -> Self {
        self.flow_permit = permit;
        self
    }

    pub(crate) fn abort(&self) {
        self.control.abort();
    }

    pub(crate) fn record_activity(&mut self) {
        self.last_activity = time::Instant::now();
    }
}

impl Drop for UdpTargetFlow {
    fn drop(&mut self) {
        self.control.mark_slot_removed();
        self.abort();
    }
}

pub(crate) fn open_target_flow_mut(
    target_writers: &mut FlowTable,
    flow_id: u64,
) -> Option<&mut TargetFlow> {
    match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::Tcp(target)) => Some(target),
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::OpeningUdp(_) | FlowSlot::Udp(_)) | None => None,
    }
}

pub(crate) fn udp_target_flow_mut(
    target_writers: &mut FlowTable,
    flow_id: u64,
) -> Option<&mut UdpTargetFlow> {
    match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::Udp(target)) => Some(target),
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::OpeningUdp(_) | FlowSlot::Tcp(_)) | None => None,
    }
}

pub(crate) fn remove_flow_slot(target_writers: &mut FlowTable, flow_id: u64) -> Option<FlowSlot> {
    let slot = target_writers.remove(&flow_id);
    if let Some(FlowSlot::OpeningTcp(cancel) | FlowSlot::OpeningUdp(cancel)) = &slot {
        cancel.cancel();
    }
    slot
}

/// Atomically claims terminal cleanup of a flow slot hit by a protocol-mismatched
/// frame (`TCP_*` on UDP slot or `UDP_*` on TCP slot).
///
/// Returns `true` iff the caller won the terminal transition and must emit
/// `[ERROR(Protocol), *_CLOSE(ERROR)]` (for `Opening*` slots, or for established
/// slots where `try_abort()` won `ACTIVE -> ABORTED`).
///
/// When a concurrent background reader/writer already won `try_abort_for_error()`:
/// - If still in `SENDING_ERROR`, the slot stays pinned until the background task
///   finishes emitting its terminal `[ERROR, CLOSE]` and retires via `ReadClosed` /
///   `WriteClosed` / `UdpReadClosed`, preventing duplicate terminal frames and
///   premature `flow_id` reuse; returns `false`.
/// - If already `ABORTED` (terminal error finished, close event still queued),
///   cleans up the residual slot without emitting duplicate terminal frames;
///   returns `false`.
pub(crate) fn claim_protocol_mismatch_slot(target_writers: &mut FlowTable, flow_id: u64) -> bool {
    enum Action {
        RemoveAndSend,
        RemoveSilent,
        KeepPinnedSilent,
    }
    let action = match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::OpeningUdp(_)) => Action::RemoveAndSend,
        Some(FlowSlot::Tcp(target)) => {
            if target.control.try_abort() {
                target.abort();
                Action::RemoveAndSend
            } else if target.control.is_sending_terminal_error() {
                Action::KeepPinnedSilent
            } else {
                target.abort();
                Action::RemoveSilent
            }
        }
        Some(FlowSlot::Udp(target)) => {
            if target.control.try_abort() {
                Action::RemoveAndSend
            } else if target.control.is_sending_terminal_error() {
                Action::KeepPinnedSilent
            } else {
                Action::RemoveSilent
            }
        }
        None => return false,
    };
    match action {
        Action::RemoveAndSend => {
            remove_flow_slot(target_writers, flow_id);
            true
        }
        Action::RemoveSilent => {
            remove_flow_slot(target_writers, flow_id);
            false
        }
        Action::KeepPinnedSilent => false,
    }
}

pub(crate) fn transition(state: &mut ServerSessionState, next: ServerSessionState) {
    let from = *state;
    debug_assert!(
        is_valid_session_transition(from, next),
        "invalid server session state transition"
    );
    debug!(event = "server.session.state", from = ?from, to = ?next);
    *state = next;
}

pub(crate) const fn is_valid_session_transition(
    from: ServerSessionState,
    next: ServerSessionState,
) -> bool {
    matches!(
        (from, next),
        (
            ServerSessionState::Authenticated,
            ServerSessionState::Relaying
        ) | (
            ServerSessionState::Relaying,
            ServerSessionState::Draining | ServerSessionState::Closing | ServerSessionState::Closed
        ) | (
            ServerSessionState::Draining,
            ServerSessionState::Closing | ServerSessionState::Closed
        ) | (ServerSessionState::Closing, ServerSessionState::Closed)
    )
}

pub(crate) fn tcp_data_frame_size(limits: FrameLimits, relay_buffer_size: Option<usize>) -> usize {
    let buf_size = relay_buffer_size.unwrap_or(RELAY_BUFFER_SIZE);
    usize::try_from(limits.max_frame_size).map_or(buf_size, |limit| limit.min(buf_size))
}
