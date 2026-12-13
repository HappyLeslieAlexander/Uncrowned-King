use std::{
    collections::HashMap,
    error::Error,
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant as StdInstant},
};

use bytes::{Bytes, BytesMut};
use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::{Id, JoinSet},
    time,
};
use tracing::{debug, warn};
use uk_proto::{BoxedCarrierWriter, Frame, FrameLimits, NegotiatedSettings};

use super::carrier::peek_when_pending_buffer_full;
use super::listener::log_client_session_task_error;
use super::session_manager::ClientSession;
use crate::{
    observability::{ActiveFlowGuard, RelayProtocol},
    socks5,
};
pub(crate) const FLOW_ID_ALLOCATION_ATTEMPTS: usize = 1024;
/// Floor, ceiling, and nominal frame size used to size a flow's inbound frame
/// queue from its byte limit (see [`flow_frame_queue_capacity`]).
pub(crate) const FLOW_FRAME_QUEUE_MIN_CAPACITY: usize = 64;
pub(crate) const FLOW_FRAME_QUEUE_MAX_CAPACITY: usize = 8192;
pub(crate) const FLOW_FRAME_QUEUE_NOMINAL_FRAME_BYTES: usize = 1024;
/// Minimum memory-budget charge per queued inbound flow frame, covering
/// queue slot, `BufferedFlowFrame` struct, and allocator metadata even for
/// 0-byte or 1-byte `TCP_DATA`/`UDP_DATA` payloads.
pub(crate) const MIN_BUFFERED_FLOW_FRAME_CHARGE: usize = 128;
const _: () = assert!(
    MIN_BUFFERED_FLOW_FRAME_CHARGE >= std::mem::size_of::<BufferedFlowFrame>(),
    "MIN_BUFFERED_FLOW_FRAME_CHARGE must cover BufferedFlowFrame struct overhead"
);

/// Depth of a flow's inbound frame queue, derived from its per-flow byte limit
/// so the configured byte budget — not a small fixed frame count — governs when
/// an overwhelmed flow is shed. Memory stays bounded by the byte accounting
/// (`BufferedFlowFrame` reserves and releases against the byte limits), so a
/// deeper queue only raises the shed threshold for a momentarily-slow consumer.
pub(crate) fn flow_frame_queue_capacity(max_buffered_bytes_per_flow: usize) -> usize {
    (max_buffered_bytes_per_flow / FLOW_FRAME_QUEUE_NOMINAL_FRAME_BYTES)
        .clamp(FLOW_FRAME_QUEUE_MIN_CAPACITY, FLOW_FRAME_QUEUE_MAX_CAPACITY)
}
pub(crate) const UDP_SEND_ATTEMPTS: usize = 2;
pub(crate) const RELAY_BUFFER_SIZE: usize =
    uk_stealth::MAX_PLAINTEXT_LEN - uk_proto::FrameHeader::MAX_ENCODED_LEN;
const _: () = assert!(
    RELAY_BUFFER_SIZE + uk_proto::FrameHeader::MAX_ENCODED_LEN <= uk_stealth::MAX_PLAINTEXT_LEN
);
pub(crate) const UDP_ASSOCIATION_BUFFER_SIZE: usize = 65_536;
pub(crate) const ACCEPT_RETRY_BASE_MILLIS: u64 = 10;
pub(crate) const ACCEPT_RETRY_MAX_MILLIS: u64 = 1_000;
pub(crate) const SERVER_CONNECT_RETRY_MAX_MILLIS: u64 = 30_000;
pub(crate) static NEXT_SOCKS_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);
pub(crate) static NEXT_CLIENT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) type AnyError = Box<dyn Error + Send + Sync>;
pub(crate) type CarrierWriter = Arc<Mutex<BoxedCarrierWriter>>;
pub(crate) type FlowTable = Arc<Mutex<HashMap<u64, ClientFlowRoute>>>;

/// Broadcasts listener shutdown together with the single shared shutdown
/// deadline computed once at `SIGTERM` / `Ctrl+C`, so every SOCKS5 task,
/// in-flight upload/downlink write, and teardown phase shares one budget
/// instead of recomputing a fresh `task_shutdown_timeout` upon waking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShutdownSignal {
    Running,
    ShuttingDown(Option<time::Instant>),
}

impl ShutdownSignal {
    pub(crate) const fn is_shutting_down(self) -> bool {
        matches!(self, Self::ShuttingDown(_))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn from_timeout(timeout: Option<Duration>) -> Self {
        Self::ShuttingDown(checked_deadline_after(timeout))
    }
}

/// Computes an optional deadline without panicking if `timeout` overflows
/// [`time::Instant`]. An overflow behaves as no finite deadline (`None`),
/// matching `shutdown_timeout_seconds = 0`.
pub(crate) fn checked_deadline_after(timeout: Option<Duration>) -> Option<time::Instant> {
    timeout.and_then(|budget| time::Instant::now().checked_add(budget))
}

/// Waits until `shutdown_rx` observes [`ShutdownSignal::ShuttingDown`] (or
/// until the sender is dropped).
///
/// Returns `Some(deadline)` when an explicit shutdown signal with `deadline`
/// was broadcast, or `None` when the sender was dropped while still `Running`.
pub(crate) async fn wait_for_shutdown_signal(
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
) -> Option<Option<time::Instant>> {
    loop {
        if let ShutdownSignal::ShuttingDown(deadline) = *shutdown_rx.borrow_and_update() {
            return Some(deadline);
        }
        if shutdown_rx.changed().await.is_err() {
            return match *shutdown_rx.borrow() {
                ShutdownSignal::ShuttingDown(deadline) => Some(deadline),
                ShutdownSignal::Running => None,
            };
        }
    }
}

#[derive(Default)]
pub(crate) struct ListenerAcceptBackoff {
    pub(crate) consecutive_failures: u32,
}

impl ListenerAcceptBackoff {
    pub(crate) fn next_delay(&mut self) -> Duration {
        let shift = self.consecutive_failures.min(7);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        Duration::from_millis(
            ACCEPT_RETRY_BASE_MILLIS
                .saturating_mul(1_u64 << shift)
                .min(ACCEPT_RETRY_MAX_MILLIS),
        )
    }

    pub(crate) fn reset(&mut self) {
        self.consecutive_failures = 0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientConnectionState {
    NegotiatingSocks,
    Opening,
    Relaying,
    Closing,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeepalivePong {
    Matched(u64),
    InvalidPayload,
    Unexpected { nonce: u64, expected_nonce: u64 },
}

#[derive(Clone, Debug)]
pub(crate) struct CachedConnectFailure {
    pub(crate) generation: u64,
    pub(crate) message: Arc<str>,
    pub(crate) expires_at: Option<time::Instant>,
}

#[derive(Debug)]
pub(crate) struct CachedConnectFailureError {
    pub(crate) message: Arc<str>,
}

#[derive(Debug)]
pub(crate) struct SessionDrainingError;

/// Owns a freshly connected session until it is published into the pool.
///
/// [`ClientSession::connect`] returns with the carrier-reader, datagram-reader
/// and keepalive tasks already spawned, each holding its own
/// `Arc<ClientSession>` — a reference cycle that only `close()` breaks. The
/// publish path then awaits several locks, so a dropped `connect_and_pool`
/// future (shutdown, `abort_all`) would otherwise strand a fully authenticated
/// session: its reader parked forever on a `shutdown.closed()` that never
/// fires, and invisible to [`ClientSessionManager::shutdown`].
///
/// Dropping this guard without [`PendingClientSession::into_session`] therefore
/// tears the session down. The success path calls `into_session`, so a pooled
/// session is never closed by the guard.
pub(crate) struct PendingClientSession {
    pub(crate) session: Option<Arc<ClientSession>>,
}

pub(crate) struct ClientSessionTasks {
    pub(crate) tasks: JoinSet<ClientSessionTaskKind>,
    pub(crate) kinds: HashMap<Id, ClientSessionTaskKind>,
}

impl fmt::Display for CachedConnectFailureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "recent UK session connect failed; retry cooldown active: {}",
            self.message
        )
    }
}

impl Error for CachedConnectFailureError {}

impl fmt::Display for SessionDrainingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("uk session is draining")
    }
}

impl Error for SessionDrainingError {}

impl PendingClientSession {
    pub(crate) fn new(session: Arc<ClientSession>) -> Self {
        Self {
            session: Some(session),
        }
    }

    /// Marks the pending session established if it is still neither draining
    /// nor closed, returning `false` if a background timer (e.g.
    /// `LifetimeRotation`) or carrier failure already invalidated it.
    pub(crate) fn try_mark_established(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| session.mark_established())
    }

    /// Publishes the session to the caller, disarming the guard.
    pub(crate) fn into_session(mut self) -> Arc<ClientSession> {
        self.session
            .take()
            .expect("pending client session is taken exactly once")
    }

    /// Tears the session down on a path that can await, avoiding the spawned
    /// fallback in [`Drop`].
    #[allow(dead_code)]
    pub(crate) async fn close_and_wait(mut self) {
        if let Some(session) = self.session.take() {
            session.close_and_wait().await;
        }
    }
}

impl Drop for PendingClientSession {
    fn drop(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        warn!(
            event = "client.session.connect_cancelled",
            correlation_id = session.correlation_id
        );
        // Immediately signal shutdown synchronously so `is_closed()` is true
        // and any spawned session tasks wake off `shutdown.closed()` without
        // waiting for the background cleanup task to be scheduled.
        session.shutdown.close();
        // A destructor cannot await, so hand the remaining carrier shutdown
        // and task join to the runtime; when no runtime remains, finalize the
        // closed metric state and abort any tracked tasks synchronously.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { session.close_and_wait().await });
        } else {
            session.finalize_closed_state();
            if let Ok(mut tasks) = session.tasks.try_lock() {
                tasks.abort_all();
            }
        }
    }
}

impl Default for ClientSessionTasks {
    fn default() -> Self {
        Self {
            tasks: JoinSet::new(),
            kinds: HashMap::new(),
        }
    }
}

impl ClientSessionTasks {
    pub(crate) fn spawn<F>(&mut self, kind: ClientSessionTaskKind, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let handle = self.tasks.spawn(async move {
            task.await;
            kind
        });
        self.kinds.insert(handle.id(), kind);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(crate) fn len(&self) -> usize {
        self.tasks.len()
    }

    pub(crate) async fn join_next(&mut self) {
        let Some(result) = self.tasks.join_next_with_id().await else {
            return;
        };
        match result {
            Ok((id, kind)) => {
                self.kinds.remove(&id);
                debug!(event = "client.session.task.done", kind = ?kind);
            }
            Err(err) => {
                let kind = self.kinds.remove(&err.id());
                log_client_session_task_error(kind, &err);
            }
        }
    }

    pub(crate) async fn join_all(&mut self) {
        while !self.is_empty() {
            self.join_next().await;
        }
    }

    pub(crate) fn abort_all(&mut self) {
        self.tasks.abort_all();
    }
}

pub(crate) struct ClientFlow {
    pub(crate) id: u64,
    pub(crate) frames: mpsc::Receiver<BufferedFlowFrame>,
    pub(crate) session: Arc<ClientSession>,
    pub(crate) pending_local_data: Vec<Bytes>,
    pub(crate) metric_guard: Option<ActiveFlowGuard>,
    /// Session admission slot held for the flow's whole life; dropping the flow
    /// returns the capacity to its session (see [`FlowAdmissionControl`]).
    pub(crate) _slot: FlowSlot,
}

impl Drop for ClientFlow {
    fn drop(&mut self) {
        let _ = self.metric_guard.take();
        // Close the frame receiver first so `route.sender.is_closed()` becomes
        // true immediately for any concurrent reader or cleanup path.
        self.frames.close();
        let flow_id = self.id;
        let mut drained_now = false;
        let mut needs_async_remove = false;
        if let Ok(mut flows) = self.session.flows.try_lock() {
            flows.remove(&flow_id);
            flows.retain(|_, route| !route.sender.is_closed());
            if self.session.is_draining() && !self.session.is_closed() && flows.is_empty() {
                drained_now = true;
            }
        } else if !self.session.is_closed() {
            // `session.flows` was contended when an aborted worker dropped
            // `ClientFlow` without calling `remove_flow`; finish cleanup off-stack.
            needs_async_remove = true;
        }
        if drained_now || needs_async_remove {
            let session = Arc::clone(&self.session);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if needs_async_remove {
                        session.remove_flow(flow_id).await;
                    } else {
                        let _ = session.close_if_drained().await;
                    }
                });
            } else if drained_now {
                session.finalize_closed_state();
            }
        }
    }
}

/// Admission control for one carrier session's flow ceilings.
///
/// Holding a permit *is* the reservation. Selecting a session used to read
/// `flow_count()`, drop the lock, and only reserve the slot much later inside
/// the open path, so a burst of concurrent SOCKS handlers all observed
/// `load < max_streams` on the same session, `max_streams` of them won the late
/// reservation and the rest were rejected — while the pool never grew, because
/// growth was gated on selection returning nothing. Reserving here instead
/// makes admission atomic against the server's `max_streams` and `max_udp_flows`
/// while still letting the pool grow to `max_carrier_sessions`.
///
/// Permits are released when the [`FlowSlot`] is dropped, so no error,
/// rejection or cancellation path can leak a reservation, and no async
/// destructor is needed.
#[derive(Debug)]
pub(crate) struct FlowAdmissionControl {
    pub(crate) streams: Arc<Semaphore>,
    pub(crate) udp_flows: Arc<Semaphore>,
}

/// A reserved flow slot. Dropping it returns the capacity to its session.
#[derive(Debug)]
pub(crate) struct FlowSlot {
    pub(crate) _stream: OwnedSemaphorePermit,
    pub(crate) _udp_flow: Option<OwnedSemaphorePermit>,
}

/// A flow slot already reserved on a specific session, handed from session
/// selection to the open path.
pub(crate) struct FlowAdmission {
    pub(crate) session: Arc<ClientSession>,
    pub(crate) slot: FlowSlot,
}

/// Why one session refused to admit a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionRefusal {
    /// The session is draining or closed.
    Unavailable,
    /// The session is at the negotiated `max_streams`.
    StreamLimit,
    /// The session has stream capacity but is at `max_udp_flows`.
    UdpFlowLimit,
}

/// Why no pooled session could admit a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolAdmissionRefusal {
    /// No live session has stream capacity, so growing the pool may help.
    StreamLimit,
    /// A live session has stream capacity but is at `max_udp_flows`. That is a
    /// per-session server limit, so dialling another carrier to work around it
    /// is not the client's call — reject the request instead.
    UdpFlowLimit,
}

impl FlowAdmissionControl {
    pub(crate) fn new(max_streams: u64, max_udp_flows: u64) -> Self {
        Self {
            streams: Arc::new(Semaphore::new(semaphore_permits(max_streams))),
            udp_flows: Arc::new(Semaphore::new(semaphore_permits(max_udp_flows))),
        }
    }

    /// Atomically reserves a flow slot, or reports which ceiling refused it.
    ///
    /// A UDP flow consumes both a stream slot and a UDP-flow slot; when the UDP
    /// ceiling is full the stream permit taken first is dropped here, so a
    /// refused UDP admission costs no stream capacity.
    pub(crate) fn try_admit(&self, protocol: FlowProtocol) -> Result<FlowSlot, AdmissionRefusal> {
        let stream = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| AdmissionRefusal::StreamLimit)?;
        let udp_flow = match protocol {
            FlowProtocol::Tcp => None,
            FlowProtocol::Udp => Some(
                Arc::clone(&self.udp_flows)
                    .try_acquire_owned()
                    .map_err(|_| AdmissionRefusal::UdpFlowLimit)?,
            ),
        };
        Ok(FlowSlot {
            _stream: stream,
            _udp_flow: udp_flow,
        })
    }

    #[cfg(test)]
    pub(crate) fn available_streams(&self) -> usize {
        self.streams.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn available_udp_flows(&self) -> usize {
        self.udp_flows.available_permits()
    }
}

/// Clamps a negotiated flow ceiling to what a [`Semaphore`] can represent.
pub(crate) fn semaphore_permits(limit: u64) -> usize {
    usize::try_from(limit)
        .unwrap_or(Semaphore::MAX_PERMITS)
        .min(Semaphore::MAX_PERMITS)
}

pub(crate) enum OpenOutcome {
    Open(ClientFlow),
    Rejected(socks5::Reply),
    Cancelled,
}

pub(crate) enum OpenWaitOutcome {
    Frame(Frame),
    Cancelled,
    TimedOut,
    LocalResourceLimit,
}

pub(crate) enum UdpOpenWaitOutcome {
    Frame(Frame),
    Cancelled,
    TimedOut,
    LocalResourceLimit,
}

pub(crate) enum PendingOpenLocalRead {
    Buffered,
    Closed,
    ResourceLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenResponse {
    Accepted,
    Rejected(socks5::Reply),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowFrameRoute {
    InvalidFlowId,
    UnknownFlow,
    ProtocolMismatch,
    Enqueued,
    FlowClosed,
    FlowQueueFull,
    SessionQueueFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowRouteState {
    Opening,
    Open,
}

impl FlowProtocol {
    pub(crate) const fn metric_protocol(self) -> RelayProtocol {
        match self {
            Self::Tcp => RelayProtocol::Tcp,
            Self::Udp => RelayProtocol::Udp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientSessionMetricState {
    Pending,
    Active,
    Draining,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientSessionTaskKind {
    CarrierReader,
    DatagramReader,
    Keepalive,
    LifetimeRotation,
}

/// Local accepted SOCKS5 transport stream (loopback TCP or Unix domain socket).
pub(crate) enum LocalSocksStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl From<TcpStream> for LocalSocksStream {
    fn from(stream: TcpStream) -> Self {
        Self::Tcp(stream)
    }
}

#[cfg(unix)]
impl From<tokio::net::UnixStream> for LocalSocksStream {
    fn from(stream: tokio::net::UnixStream) -> Self {
        Self::Unix(stream)
    }
}

impl LocalSocksStream {
    pub(crate) const fn is_unix(&self) -> bool {
        match self {
            Self::Tcp(_) => false,
            #[cfg(unix)]
            Self::Unix(_) => true,
        }
    }

    pub(crate) fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.set_nodelay(nodelay),
            #[cfg(unix)]
            Self::Unix(_) => Ok(()),
        }
    }

    pub(crate) fn peer_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Tcp(stream) => stream.peer_addr().ok().map(|addr| addr.ip()),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }

    pub(crate) fn udp_control_addrs(&self) -> io::Result<(IpAddr, SocketAddr)> {
        match self {
            Self::Tcp(stream) => Ok((stream.peer_addr()?.ip(), stream.local_addr()?)),
            #[cfg(unix)]
            Self::Unix(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS5 UDP ASSOCIATE is not supported on Unix domain socket listeners",
            )),
        }
    }

    pub(crate) async fn peek_for_overflow(&self) -> PendingOpenLocalRead {
        match self {
            Self::Tcp(stream) => {
                let mut byte = [0_u8; 1];
                match stream.peek(&mut byte).await {
                    Ok(0) | Err(_) => PendingOpenLocalRead::Closed,
                    Ok(_) => PendingOpenLocalRead::ResourceLimit,
                }
            }
            #[cfg(unix)]
            Self::Unix(stream) => loop {
                if stream.readable().await.is_err() {
                    return PendingOpenLocalRead::Closed;
                }
                let mut byte = [0_u8; 1];
                match stream.try_read(&mut byte) {
                    Ok(0) => return PendingOpenLocalRead::Closed,
                    Ok(_) => return PendingOpenLocalRead::ResourceLimit,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return PendingOpenLocalRead::Closed,
                }
            },
        }
    }
}

impl AsyncRead for LocalSocksStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalSocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ClientFlowRoute {
    pub(crate) sender: mpsc::Sender<BufferedFlowFrame>,
    pub(crate) flow_buffer: ClientFlowBufferControl,
    pub(crate) protocol: FlowProtocol,
    pub(crate) state: FlowRouteState,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientSessionBufferControl {
    pub(crate) buffered_bytes: Arc<AtomicUsize>,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientFlowBufferControl {
    pub(crate) buffered_bytes: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub(crate) struct BufferedFlowFrame {
    pub(crate) frame: Option<Frame>,
    pub(crate) payload_len: usize,
    pub(crate) flow_control: ClientFlowBufferControl,
    pub(crate) session_control: ClientSessionBufferControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BufferReserveError {
    FlowLimit,
    SessionLimit,
}

#[derive(Clone)]
pub(crate) struct ClientSessionShutdown {
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) notify: Arc<Notify>,
}

impl Default for ClientSessionShutdown {
    fn default() -> Self {
        Self {
            closed: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }
    }
}

impl ClientSessionShutdown {
    pub(crate) fn close(&self) -> bool {
        if self.closed.swap(true, Ordering::SeqCst) {
            false
        } else {
            self.notify.notify_waiters();
            true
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

impl Default for ClientSessionBufferControl {
    fn default() -> Self {
        Self {
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ClientSessionBufferControl {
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

impl Default for ClientFlowBufferControl {
    fn default() -> Self {
        Self {
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ClientFlowBufferControl {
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

impl ClientFlowRoute {
    pub(crate) fn new(sender: mpsc::Sender<BufferedFlowFrame>, protocol: FlowProtocol) -> Self {
        Self {
            sender,
            flow_buffer: ClientFlowBufferControl::default(),
            protocol,
            state: FlowRouteState::Opening,
        }
    }
}

impl BufferedFlowFrame {
    pub(crate) fn new(
        mut frame: Frame,
        flow_control: ClientFlowBufferControl,
        session_control: ClientSessionBufferControl,
        flow_byte_limit: usize,
        session_byte_limit: usize,
    ) -> Result<Self, BufferReserveError> {
        let charged_bytes = frame.payload.len().max(MIN_BUFFERED_FLOW_FRAME_CHARGE);
        if !flow_control.reserve_bytes(charged_bytes, flow_byte_limit) {
            return Err(BufferReserveError::FlowLimit);
        }
        if !session_control.reserve_bytes(charged_bytes, session_byte_limit) {
            flow_control.release_bytes(charged_bytes);
            return Err(BufferReserveError::SessionLimit);
        }
        // Detach from any shared `FrameReader` `BytesMut` (or QUIC GRO) slab so
        // queued 0-byte or small slices cannot pin 64 KiB–16 MiB backing buffers
        // in RAM while charging tiny byte counts against the flow/session budgets.
        frame.payload = Bytes::copy_from_slice(&frame.payload);
        Ok(Self {
            frame: Some(frame),
            payload_len: charged_bytes,
            flow_control,
            session_control,
        })
    }

    pub(crate) fn into_frame(mut self) -> Result<Frame, AnyError> {
        self.release();
        self.frame
            .take()
            .ok_or_else(|| "buffered frame missing".into())
    }

    pub(crate) fn release(&mut self) {
        if self.payload_len > 0 {
            self.flow_control.release_bytes(self.payload_len);
            self.session_control.release_bytes(self.payload_len);
            self.payload_len = 0;
        }
    }
}

/// Bounded per-source failure backoff/rate-limiter protecting non-loopback
/// RFC 1929 `socks_auth` listeners (`--allow-non-loopback`) against online
/// password brute-forcing while leaving loopback clients unaffected.
pub(crate) const MAX_SOCKS_AUTH_TRACKED_SOURCES: usize = 4096;
const SOCKS_AUTH_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const SOCKS_AUTH_FAILURES_BEFORE_BAN: u32 = 5;
const SOCKS_AUTH_BASE_BAN: Duration = Duration::from_secs(5);
const SOCKS_AUTH_MAX_BAN: Duration = Duration::from_secs(300);
const SOCKS_AUTH_BASE_BACKOFF_MILLIS: u64 = 250;
const SOCKS_AUTH_MAX_BACKOFF: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SocksAuthSourceKey {
    V4(Ipv4Addr),
    V6Prefix([u8; 8]),
}

impl SocksAuthSourceKey {
    fn from_ip(ip: IpAddr) -> Self {
        match canonical_peer_ip(ip) {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                let octets = v6.octets();
                let mut prefix = [0_u8; 8];
                prefix.copy_from_slice(&octets[..8]);
                Self::V6Prefix(prefix)
            }
        }
    }
}

pub(crate) fn canonical_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub(crate) fn is_socks_auth_rate_limit_exempt(ip: IpAddr) -> bool {
    canonical_peer_ip(ip).is_loopback()
}

#[derive(Debug, Clone)]
struct SocksAuthFailureRecord {
    failures: u32,
    window_start: StdInstant,
    banned_until: Option<StdInstant>,
    ban_count: u32,
}

impl SocksAuthFailureRecord {
    fn is_banned_at(&self, now: StdInstant) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    fn is_stale(&self, now: StdInstant) -> bool {
        let reference = self.banned_until.unwrap_or(self.window_start);
        !self.is_banned_at(now) && now.saturating_duration_since(reference) >= SOCKS_AUTH_WINDOW
    }
}

#[derive(Default)]
pub(crate) struct SocksAuthRateLimiter {
    entries: StdMutex<HashMap<SocksAuthSourceKey, SocksAuthFailureRecord>>,
}

impl SocksAuthRateLimiter {
    pub(crate) fn check(&self, ip: IpAddr) -> Option<Duration> {
        self.check_at(ip, StdInstant::now())
    }

    pub(crate) fn check_at(&self, ip: IpAddr, now: StdInstant) -> Option<Duration> {
        if is_socks_auth_rate_limit_exempt(ip) {
            return None;
        }
        let key = SocksAuthSourceKey::from_ip(ip);
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let record = entries.get(&key)?;
        record
            .banned_until
            .and_then(|until| until.checked_duration_since(now))
            .filter(|remaining| !remaining.is_zero())
    }

    pub(crate) fn record_failure(&self, ip: IpAddr) -> Duration {
        self.record_failure_at(ip, StdInstant::now())
    }

    pub(crate) fn record_failure_at(&self, ip: IpAddr, now: StdInstant) -> Duration {
        if is_socks_auth_rate_limit_exempt(ip) {
            return Duration::ZERO;
        }
        let key = SocksAuthSourceKey::from_ip(ip);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if !entries.contains_key(&key) && entries.len() >= MAX_SOCKS_AUTH_TRACKED_SOURCES {
            entries.retain(|_, rec| !rec.is_stale(now));
            if entries.len() >= MAX_SOCKS_AUTH_TRACKED_SOURCES {
                // Evict one unbanned entry if available; never evict active bans.
                let victim = entries
                    .iter()
                    .find(|(_, rec)| !rec.is_banned_at(now))
                    .map(|(&entry_key, _)| entry_key);
                if let Some(victim) = victim {
                    entries.remove(&victim);
                } else {
                    return SOCKS_AUTH_MAX_BACKOFF;
                }
            }
        }

        let record = entries
            .entry(key)
            .or_insert_with(|| SocksAuthFailureRecord {
                failures: 0,
                window_start: now,
                banned_until: None,
                ban_count: 0,
            });

        if record.is_banned_at(now) {
            return SOCKS_AUTH_MAX_BACKOFF;
        }

        if let Some(banned_until) = record.banned_until {
            record.banned_until = None;
            record.failures = 0;
            record.window_start = now;
            if now.saturating_duration_since(banned_until) >= SOCKS_AUTH_WINDOW {
                record.ban_count = 0;
            }
        } else if now.saturating_duration_since(record.window_start) >= SOCKS_AUTH_WINDOW {
            record.failures = 0;
            record.window_start = now;
            record.ban_count = 0;
        }

        record.failures = record.failures.saturating_add(1);
        let shift = record.failures.saturating_sub(1).min(4);
        let backoff = Duration::from_millis(SOCKS_AUTH_BASE_BACKOFF_MILLIS << shift)
            .min(SOCKS_AUTH_MAX_BACKOFF);

        if record.failures >= SOCKS_AUTH_FAILURES_BEFORE_BAN {
            let ban_shift = record.ban_count.min(10);
            let ban_secs = SOCKS_AUTH_BASE_BAN
                .as_secs()
                .saturating_mul(1_u64 << ban_shift)
                .min(SOCKS_AUTH_MAX_BAN.as_secs());
            record.banned_until = Some(now + Duration::from_secs(ban_secs));
            record.ban_count = record.ban_count.saturating_add(1);
        }

        backoff
    }

    pub(crate) fn record_success(&self, ip: IpAddr) {
        if is_socks_auth_rate_limit_exempt(ip) {
            return;
        }
        let key = SocksAuthSourceKey::from_ip(ip);
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.remove(&key);
    }

    #[cfg(test)]
    pub(crate) fn tracked_len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl Drop for BufferedFlowFrame {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Default)]
pub(crate) struct PendingOpenLocalData {
    pub(crate) buffer: BytesMut,
    pub(crate) scratch: Vec<u8>,
}

impl PendingOpenLocalData {
    pub(crate) fn queued_bytes(&self) -> usize {
        self.buffer.len()
    }

    pub(crate) fn take_chunks(&mut self) -> Vec<Bytes> {
        if self.buffer.is_empty() {
            Vec::new()
        } else {
            vec![self.buffer.split().freeze()]
        }
    }

    pub(crate) async fn read_from(
        &mut self,
        local: &mut LocalSocksStream,
        data_frame_size: usize,
        byte_limit: usize,
    ) -> PendingOpenLocalRead {
        let remaining = byte_limit.saturating_sub(self.buffer.len());
        if remaining == 0 {
            return peek_when_pending_buffer_full(local).await;
        }

        let read_len = data_frame_size.max(1).min(remaining);
        if self.scratch.len() < read_len {
            self.scratch.resize(read_len, 0);
        }

        match local.read(&mut self.scratch[..read_len]).await {
            Ok(0) | Err(_) => PendingOpenLocalRead::Closed,
            Ok(read) => {
                // Accumulate into a single contiguous `BytesMut` whose growth
                // is capped at `byte_limit` so tiny (e.g. 1-byte) local writes
                // neither multiply per-chunk `Bytes` heap overhead nor explode
                // into per-byte `TCP_DATA` frames once the flow opens.
                if self.buffer.capacity().saturating_sub(self.buffer.len()) < read {
                    let needed = self.buffer.len().saturating_add(read);
                    let target_cap = self
                        .buffer
                        .capacity()
                        .saturating_mul(2)
                        .max(needed)
                        .min(byte_limit);
                    let extra = target_cap.saturating_sub(self.buffer.len());
                    if extra > 0 {
                        self.buffer.reserve(extra);
                    }
                }
                self.buffer.extend_from_slice(&self.scratch[..read]);
                PendingOpenLocalRead::Buffered
            }
        }
    }
}

/// Returns the `[min, max]` jitter range (`[0.35, 0.75] × idle_timeout`) used
/// for keepalive intervals, or `None` when idle timeout is disabled.
pub(crate) fn keepalive_interval_bounds(idle_timeout_seconds: u64) -> Option<(Duration, Duration)> {
    if idle_timeout_seconds == 0 {
        return None;
    }
    let idle_millis = idle_timeout_seconds.saturating_mul(1000);
    let min_millis = idle_millis.saturating_mul(35).saturating_div(100).max(1);
    let max_millis = idle_millis
        .saturating_mul(75)
        .saturating_div(100)
        .max(min_millis);
    Some((
        Duration::from_millis(min_millis),
        Duration::from_millis(max_millis),
    ))
}

/// Samples a randomized keepalive interval in `[0.35, 0.75] × idle_timeout`
/// so keepalive traffic does not emit a fixed-period pulse.
pub(crate) fn sample_keepalive_interval(idle_timeout_seconds: u64) -> Option<Duration> {
    let (min, max) = keepalive_interval_bounds(idle_timeout_seconds)?;
    let min_ms = u64::try_from(min.as_millis()).unwrap_or(u64::MAX);
    let max_ms = u64::try_from(max.as_millis())
        .unwrap_or(u64::MAX)
        .max(min_ms);
    Some(Duration::from_millis(
        rand::thread_rng().gen_range(min_ms..=max_ms),
    ))
}

/// Returns the nominal keepalive interval (`idle_timeout / 2`) for callers and
/// tests needing a deterministic upper-bound pong timeout.
pub(crate) fn keepalive_interval(settings: NegotiatedSettings) -> Option<Duration> {
    let idle_timeout_seconds = settings.idle_timeout_seconds;
    if idle_timeout_seconds == 0 {
        return None;
    }
    let interval_millis = idle_timeout_seconds.saturating_mul(1000).saturating_div(2);
    Some(Duration::from_millis(interval_millis.max(1)))
}

/// Samples a randomized carrier session lifetime in `[max(1, max/3), max]`
/// seconds so long-lived carrier sessions rotate smoothly rather than staying
/// pinned forever. Returns `None` when `max_seconds == 0`.
pub(crate) fn sample_session_lifetime(max_seconds: u64) -> Option<Duration> {
    if max_seconds == 0 {
        return None;
    }
    let min_secs = (max_seconds / 3).max(1);
    let chosen = rand::thread_rng().gen_range(min_secs..=max_seconds);
    Some(Duration::from_secs(chosen))
}

pub(crate) fn tcp_data_frame_size(limits: FrameLimits, relay_buffer_size: Option<usize>) -> usize {
    let buf_size = relay_buffer_size.unwrap_or(RELAY_BUFFER_SIZE);
    usize::try_from(limits.max_frame_size).map_or(buf_size, |limit| limit.min(buf_size))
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
        match buffered_bytes.compare_exchange_weak(
            current,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

pub(crate) fn release_bytes(buffered_bytes: &AtomicUsize, amount: usize) {
    // Written as an explicit compare-exchange loop rather than
    // `fetch_update`/`try_update`: the former is deprecated on recent
    // toolchains while the latter is not stable on the 1.85 MSRV, so no
    // single method name is warning-free on both.
    let mut current = buffered_bytes.load(Ordering::SeqCst);
    loop {
        let next = current.saturating_sub(amount);
        match buffered_bytes.compare_exchange_weak(
            current,
            next,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return,
            Err(actual) => current = actual,
        }
    }
}

pub(crate) fn usize_limit(value: u64) -> Result<usize, AnyError> {
    Ok(usize::try_from(value).map_err(|_| "limit is too large for this platform")?)
}

pub(crate) fn timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

pub(crate) fn retry_delay(milliseconds: u64) -> Option<Duration> {
    (milliseconds != 0).then(|| Duration::from_millis(milliseconds))
}

pub(crate) fn retry_delay_expires_at(delay: Duration) -> Option<time::Instant> {
    time::Instant::now().checked_add(delay)
}

pub(crate) fn cached_connect_failure_error(failure: CachedConnectFailure) -> AnyError {
    Box::new(CachedConnectFailureError {
        message: failure.message,
    })
}

pub(crate) fn is_session_draining_error(error: &AnyError) -> bool {
    error
        .as_ref()
        .downcast_ref::<SessionDrainingError>()
        .is_some()
}

pub(crate) fn transition(state: &mut ClientConnectionState, next: ClientConnectionState) {
    let from = *state;
    debug_assert!(
        is_valid_connection_transition(from, next),
        "invalid client connection state transition"
    );
    debug!(event = "client.connection.state", from = ?from, to = ?next);
    *state = next;
}

pub(crate) const fn is_valid_connection_transition(
    from: ClientConnectionState,
    next: ClientConnectionState,
) -> bool {
    matches!(
        (from, next),
        (
            ClientConnectionState::NegotiatingSocks,
            ClientConnectionState::Opening
                | ClientConnectionState::Relaying
                | ClientConnectionState::Closed
        ) | (
            ClientConnectionState::Opening,
            ClientConnectionState::Relaying
                | ClientConnectionState::Closing
                | ClientConnectionState::Closed
        ) | (
            ClientConnectionState::Relaying,
            ClientConnectionState::Closing | ClientConnectionState::Closed
        ) | (
            ClientConnectionState::Closing,
            ClientConnectionState::Closed
        )
    )
}
