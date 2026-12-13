//! Uncrowned King server library.

pub(crate) mod admission;
pub mod config;
mod observability;
pub mod quic;
pub mod rate_limit;
mod relay;
mod security;
pub mod stealth;
mod tls;

use std::{
    error::Error,
    fmt, future,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::BytesMut;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time,
};
use tokio_rustls::TlsAcceptor;
use tracing::{Instrument, debug, info, info_span, warn};
use uk_auth::{
    AuthAck, AuthChallenge, AuthError, AuthResponse, AuthResponseV3, AuthenticatedIdentity,
    EXPORTER_LABEL_V3, ReplayCache, try_unix_now, verify_auth_response_identity_stateless,
    verify_auth_response_v3_stateless,
};
use uk_proto::{
    BoxedCarrierReader, BoxedCarrierWriter, BoxedDatagramChannel, ErrorCode, ErrorPayload, Frame,
    FrameIoError, FrameLimits, FrameType, PROTOCOL_REVISION_V1_0, PROTOCOL_REVISION_V3_0,
    SettingKey, Settings, random_padding_frame, read_frame, validate_connection_frame, write_frame,
    write_frames,
};
use zeroize::Zeroizing;

use crate::config::ServerConfig;
use crate::observability::{HandshakeFailureReason, ServerMetrics};
use crate::security::{AuthenticationSnapshot, SecurityState};
use crate::stealth::{
    AdmittedStealth, StealthAdmission, StealthIdentitySnapshot, StealthServerMode, StealthState,
};

/// Server error type.
pub type AnyError = Box<dyn Error + Send + Sync>;

/// Completed carrier handshake output (TLS/TCP, QUIC, or stealth TLS 1.3).
struct HandshakeOutput {
    reader: BoxedCarrierReader,
    writer: BoxedCarrierWriter,
    datagrams: Option<BoxedDatagramChannel>,
    identity: AuthenticatedIdentity,
    /// Present on v3 stealth sessions (coalesced with v3 `SETTINGS` + `PADDING`).
    v3_auth_ack: Option<AuthAck>,
    /// Whether flow-start TLS-in-TLS `PADDING` shaping is enabled on this session.
    supports_padding: bool,
    /// Whether the client's `SETTINGS` frame was already verified during v3 auth.
    client_settings_pre_received: bool,
    /// Peer-advertised `max_frame_size` when client `SETTINGS` arrived during
    /// v3 auth (`None` on v1 until the client sends `SETTINGS`).
    peer_max_frame_size: Option<u64>,
    /// Whether the peer allows `UDP_DATA` stream fallback (`true` until peer
    /// `SETTINGS` disables it).
    peer_supports_udp_stream_fallback: bool,
}

type BoxedHandshakeFuture = Pin<Box<dyn Future<Output = Result<HandshakeOutput, AnyError>> + Send>>;

const ACCEPT_RETRY_BASE_MILLIS: u64 = 10;

/// Per-process random salt used to derive opaque peer tags when `privacy_log`
/// is enabled. Regenerated on every restart so tags cannot be correlated across
/// restarts or reversed to source IP addresses.
static LOG_PEER_SALT: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut salt = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
});

/// Formats a peer socket address for server logs.
///
/// When `privacy_log` is enabled (the default), replaces the source IP/port
/// with a salted per-process 12-hex-character tag (`peer:<hex>`) so logs can
/// still correlate repeated events without persisting client IPs.
pub(crate) fn format_peer_for_log(peer: SocketAddr, privacy_log: bool) -> String {
    if !privacy_log {
        return peer.to_string();
    }
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&*LOG_PEER_SALT).expect("HMAC accepts a 32-byte key");
    mac.update(peer.ip().to_string().as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("peer:{}", hex_encode(&digest[..6]))
}
const ACCEPT_RETRY_MAX_MILLIS: u64 = 1_000;
const RELOAD_CHANNEL_CAPACITY: usize = 1;
static NEXT_CONNECTION_CORRELATION_ID: AtomicU64 = AtomicU64::new(1);

/// Sends validated security config reloads to a running server.
#[derive(Clone, Debug)]
pub struct ServerReloadHandle {
    tx: mpsc::Sender<ServerReloadRequest>,
}

/// Receives security config reloads inside the server listener loop.
#[derive(Debug)]
pub struct ServerReloadReceiver {
    rx: mpsc::Receiver<ServerReloadRequest>,
}

#[derive(Debug)]
struct ServerReloadRequest {
    config: Result<ServerConfig, String>,
    response: oneshot::Sender<Result<u64, String>>,
}

/// Error returned when a server config reload cannot be applied.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerReloadError {
    /// The server stopped before it could apply the reload.
    ServerStopped,
    /// The candidate config was incompatible or invalid.
    Rejected(String),
}

impl fmt::Display for ServerReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServerStopped => formatter.write_str("server stopped before config reload"),
            Self::Rejected(reason) => write!(formatter, "server rejected config reload: {reason}"),
        }
    }
}

impl Error for ServerReloadError {}

impl ServerReloadHandle {
    /// Waits until the server atomically applies or rejects the candidate config.
    pub async fn reload(&self, config: ServerConfig) -> Result<u64, ServerReloadError> {
        let (response, result) = oneshot::channel();
        self.tx
            .send(ServerReloadRequest {
                config: Ok(config),
                response,
            })
            .await
            .map_err(|_| ServerReloadError::ServerStopped)?;
        result
            .await
            .map_err(|_| ServerReloadError::ServerStopped)?
            .map_err(ServerReloadError::Rejected)
    }

    /// Reports a disk-load or parse failure so the reload failure counter is incremented.
    pub async fn report_load_failure(&self, reason: String) -> Result<(), ServerReloadError> {
        let (response, result) = oneshot::channel();
        self.tx
            .send(ServerReloadRequest {
                config: Err(reason),
                response,
            })
            .await
            .map_err(|_| ServerReloadError::ServerStopped)?;
        result
            .await
            .map_err(|_| ServerReloadError::ServerStopped)?
            .map(|_| ())
            .map_err(ServerReloadError::Rejected)
    }
}

/// Creates a bounded server config reload channel.
pub fn server_reload_channel() -> (ServerReloadHandle, ServerReloadReceiver) {
    let (tx, rx) = mpsc::channel(RELOAD_CHANNEL_CAPACITY);
    (ServerReloadHandle { tx }, ServerReloadReceiver { rx })
}

#[derive(Default)]
struct ListenerAcceptBackoff {
    consecutive_failures: u32,
}

impl ListenerAcceptBackoff {
    fn next_delay(&mut self) -> Duration {
        let shift = self.consecutive_failures.min(7);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        Duration::from_millis(
            ACCEPT_RETRY_BASE_MILLIS
                .saturating_mul(1_u64 << shift)
                .min(ACCEPT_RETRY_MAX_MILLIS),
        )
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
    }
}

#[derive(Debug)]
struct HandshakePhaseError {
    phase: &'static str,
    failure_reason: HandshakeFailureReason,
    source: AnyError,
}

impl fmt::Display for HandshakePhaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} failed: {}", self.phase, self.source)
    }
}

impl Error for HandshakePhaseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

struct ServerRuntime {
    config: Arc<ServerConfig>,
    security: SecurityState,
    replay_cache: Arc<Mutex<ReplayCache>>,
    auth_rate_limiter: Arc<rate_limit::AuthRateLimiter>,
    max_sessions: usize,
    max_handshakes: usize,
    max_pre_auth_connections: usize,
    max_pre_auth_per_source: usize,
    /// Stealth TLS 1.3 admission state when `[stealth]` is configured.
    stealth: Option<Arc<StealthState>>,
}

#[derive(Clone)]
struct ConnectionRuntime {
    security: SecurityState,
    replay_cache: Arc<Mutex<ReplayCache>>,
    session_permits: Arc<Semaphore>,
    config: Arc<ServerConfig>,
    handshake_permits: Arc<Semaphore>,
    pre_admission: Arc<admission::PreAdmissionLimiter>,
    auth_rate_limiter: Arc<rate_limit::AuthRateLimiter>,
    max_sessions: usize,
    max_handshakes: usize,
    global_buffer: relay::GlobalBufferControl,
    global_flows: relay::GlobalFlowBudget,
    metrics: Arc<ServerMetrics>,
    /// Stealth TLS 1.3 admission state when `[stealth]` is configured.
    stealth: Option<Arc<StealthState>>,
}

impl ConnectionRuntime {
    const fn is_stealth(&self) -> bool {
        self.stealth.is_some()
    }

    /// Runs the admission checks shared by the TCP and QUIC accept paths:
    /// the handshake-DoS rate limiter, then session-permit availability.
    /// Metrics are recorded and rejections logged here; the caller only has
    /// to refuse the pending connection in its carrier-specific way (`drop`
    /// the TCP stream to send RST, `refuse()` the QUIC incoming).
    fn admit_precheck(&self, peer: SocketAddr, carrier: &'static str) -> bool {
        let privacy_log = self.config.privacy_log();
        if !self.auth_rate_limiter.check(peer.ip()) {
            self.metrics.record_rate_limited_connection();
            warn!(
                event = "server.auth_rate_limit.rejected",
                peer = %format_peer_for_log(peer, privacy_log),
                carrier = carrier,
                "IP is temporarily banned due to excessive authentication failures"
            );
            return false;
        }

        self.metrics.record_accepted_connection();
        if self.session_permits.available_permits() == 0 {
            self.metrics.record_rejected_session();
            warn!(
                event = "server.session.limit",
                peer = %format_peer_for_log(peer, privacy_log),
                carrier = carrier,
                max_sessions = self.max_sessions
            );
            return false;
        }
        true
    }

    /// Takes a handshake permit, recording the rejection when none remain.
    fn acquire_handshake_permit(
        &self,
        peer: SocketAddr,
        carrier: &'static str,
    ) -> Option<OwnedSemaphorePermit> {
        let Ok(handshake_permit) = Arc::clone(&self.handshake_permits).try_acquire_owned() else {
            self.metrics.record_rejected_handshake();
            warn!(
                event = "server.handshake.limit",
                peer = %format_peer_for_log(peer, self.config.privacy_log()),
                carrier = carrier,
                max_handshakes = self.max_handshakes
            );
            return None;
        };
        Some(handshake_permit)
    }

    fn spawn_accepted(
        &self,
        connections: &mut JoinSet<()>,
        tcp: TcpStream,
        peer: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        reap_completed_connection_tasks(connections);
        let privacy_log = self.config.privacy_log();
        let peer_log = format_peer_for_log(peer, privacy_log);
        let accepted_at = time::Instant::now();
        let deadline = handshake_timeout(self.config.handshake_timeout_seconds())
            .and_then(|timeout| accepted_at.checked_add(timeout));

        // In stealth mode, never IP-ban or RST probing sources — every
        // unauthenticated probe must transparently fall back to `fallback_dest`.
        // Pre-admission connection caps still bound unauthenticated DoS.
        if self.is_stealth() {
            self.metrics.record_accepted_connection();
        } else if !self.admit_precheck(peer, "tcp") {
            drop(tcp);
            return;
        }
        let Some(pre_auth_guard) = self.pre_admission.try_acquire(peer.ip()) else {
            self.metrics.record_rejected_pre_auth_connection();
            warn!(
                event = "server.pre_admission.limit",
                peer = %peer_log,
                carrier = "tcp"
            );
            drop(tcp);
            return;
        };
        let runtime = self.clone();
        let connection_id = next_connection_correlation_id();
        let span_peer = peer_log.clone();
        let connection = async move {
            if let Err(err) = Box::pin(handle_connection(
                runtime,
                tcp,
                peer,
                pre_auth_guard,
                deadline,
                shutdown_rx,
            ))
            .await
            {
                if is_clean_tls_handshake_disconnect(&err) {
                    debug!(event = "tls.handshake.closed", peer = %peer_log);
                } else {
                    warn!(event = "protocol.error", peer = %peer_log, error = %err);
                }
            }
        };
        connections.spawn(connection.instrument(info_span!(
            "server.connection",
            connection_id,
            peer = %span_peer
        )));
    }

    fn spawn_accepted_quic(
        &self,
        connections: &mut JoinSet<()>,
        incoming: quinn::Incoming,
        peer: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        reap_completed_connection_tasks(connections);
        let privacy_log = self.config.privacy_log();
        let peer_log = format_peer_for_log(peer, privacy_log);
        // Validate the source address before it can consume any shared budget:
        // a Retry costs one stateless packet and proves the peer can receive
        // at the claimed address, so spoofed Initials never hold a permit.
        if !incoming.remote_address_validated() && incoming.may_retry() {
            if let Err(err) = incoming.retry() {
                err.into_incoming().ignore();
            }
            self.metrics.record_quic_retry();
            return;
        }
        if !self.admit_precheck(peer, "quic") {
            incoming.refuse();
            return;
        }
        let Some(pre_auth_guard) = self.pre_admission.try_acquire(peer.ip()) else {
            self.metrics.record_rejected_pre_auth_connection();
            warn!(
                event = "server.pre_admission.limit",
                peer = %peer_log,
                carrier = "quic"
            );
            incoming.refuse();
            return;
        };
        let Some(handshake_permit) = self.acquire_handshake_permit(peer, "quic") else {
            drop(pre_auth_guard);
            incoming.refuse();
            return;
        };
        let deadline = handshake_timeout(self.config.handshake_timeout_seconds())
            .and_then(|timeout| time::Instant::now().checked_add(timeout));
        let runtime = self.clone();
        let connection_id = next_connection_correlation_id();
        let span_peer = peer_log.clone();
        let connection = async move {
            if let Err(err) = Box::pin(handle_quic_connection(
                runtime,
                incoming,
                handshake_permit,
                pre_auth_guard,
                deadline,
                peer,
                shutdown_rx,
            ))
            .await
            {
                warn!(event = "protocol.error", peer = %peer_log, carrier = "quic", error = %err);
            }
        };
        connections.spawn(connection.instrument(info_span!(
            "server.connection",
            connection_id,
            peer = %span_peer,
            carrier = "quic"
        )));
    }
}

/// Runs the UK server listener until the task is cancelled or the listener fails.
pub async fn run(config: ServerConfig) -> Result<(), AnyError> {
    run_until_shutdown(config, future::pending()).await
}

const STARTUP_LISTEN_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolves a listener address string into concrete `SocketAddr`s, short-circuiting
/// IP literals directly and wrapping hostname DNS resolution in `startup_io`
/// (bounded concurrency + timeout) so hung OS DNS cannot block startup forever.
async fn resolve_startup_listen_addrs_with_timeout<F>(
    listen: &str,
    timeout: Duration,
    lookup: F,
) -> Result<Vec<SocketAddr>, AnyError>
where
    F: FnOnce(String) -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    if let Ok(addr) = listen.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let listen_owned = listen.to_owned();
    time::timeout(
        timeout,
        uk_proto::local_file::startup_io(move || {
            let addrs = lookup(listen_owned.clone())?;
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("listen address {listen_owned} resolved to no addresses"),
                )
                .into());
            }
            Ok(addrs)
        }),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out resolving listen address {listen}"),
        )
    })?
}

async fn bind_startup_tcp_listener(listen: &str) -> Result<TcpListener, AnyError> {
    let addrs = resolve_startup_listen_addrs_with_timeout(
        listen,
        STARTUP_LISTEN_RESOLVE_TIMEOUT,
        |target| {
            use std::net::ToSocketAddrs as _;
            target.to_socket_addrs().map(Iterator::collect)
        },
    )
    .await?;
    Ok(TcpListener::bind(addrs.as_slice()).await?)
}

/// Runs the UK server listener until `shutdown` resolves or the listener fails.
pub async fn run_until_shutdown<F>(config: ServerConfig, shutdown: F) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let runtime = prepare_server_startup(config).await?;
    let listener = bind_startup_tcp_listener(&runtime.config.listen).await?;
    run_on_listener_inner(runtime, listener, None, shutdown).await
}

/// Runs the UK server until shutdown and applies validated security config reloads.
pub async fn run_until_shutdown_with_reload<F>(
    config: ServerConfig,
    reload_rx: ServerReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let runtime = prepare_server_startup(config).await?;
    let listener = bind_startup_tcp_listener(&runtime.config.listen).await?;
    run_on_listener_inner(runtime, listener, Some(reload_rx), shutdown).await
}

/// Runs the UK server on an already-bound listener until the task is cancelled or the listener fails.
pub async fn run_on_listener(config: ServerConfig, listener: TcpListener) -> Result<(), AnyError> {
    run_on_listener_until_shutdown(config, listener, future::pending()).await
}

/// Runs the UK server on an already-bound listener until `shutdown` resolves or the listener fails.
pub async fn run_on_listener_until_shutdown<F>(
    mut config: ServerConfig,
    listener: TcpListener,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    config.listen = listener.local_addr()?.to_string();
    let runtime = prepare_server_startup(config).await?;
    run_on_listener_inner(runtime, listener, None, shutdown).await
}

/// Runs an already-bound server until shutdown and applies validated security config reloads.
pub async fn run_on_listener_until_shutdown_with_reload<F>(
    mut config: ServerConfig,
    listener: TcpListener,
    reload_rx: ServerReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    config.listen = listener.local_addr()?.to_string();
    let runtime = prepare_server_startup(config).await?;
    run_on_listener_inner(runtime, listener, Some(reload_rx), shutdown).await
}

#[cfg(test)]
#[derive(Default)]
struct ServerLoopTestHooks {
    on_quic_accept_closed: Option<watch::Sender<usize>>,
    on_drain_entered: Option<watch::Sender<bool>>,
}

async fn run_on_listener_inner<F>(
    runtime: ServerRuntime,
    listener: TcpListener,
    reload_rx: Option<ServerReloadReceiver>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let quic_endpoint = bind_and_log_quic_endpoint(&runtime.config, &runtime.security)?;
    run_on_listener_with_quic_endpoint(
        runtime,
        listener,
        quic_endpoint,
        reload_rx,
        shutdown,
        #[cfg(test)]
        ServerLoopTestHooks::default(),
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn run_on_listener_with_quic_endpoint<F>(
    runtime: ServerRuntime,
    listener: TcpListener,
    quic_endpoint: Option<quinn::Endpoint>,
    reload_rx: Option<ServerReloadReceiver>,
    shutdown: F,
    #[cfg(test)] test_hooks: ServerLoopTestHooks,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let ServerRuntime {
        config,
        security,
        replay_cache,
        auth_rate_limiter,
        max_sessions,
        max_handshakes,
        max_pre_auth_connections,
        max_pre_auth_per_source,
        stealth,
    } = runtime;
    let listen = listener.local_addr()?;
    let session_permits = Arc::new(Semaphore::new(max_sessions));
    let handshake_permits = Arc::new(Semaphore::new(max_handshakes));
    let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(
        max_pre_auth_connections,
        max_pre_auth_per_source,
    ));
    let shutdown_timeout = listener_shutdown_timeout(config.shutdown_timeout_seconds());
    let metrics = Arc::new(ServerMetrics::default());
    metrics.set_security_generation(security.generation());
    let global_buffer_limit = usize_limit(
        "max_total_buffered_bytes",
        config.max_total_buffered_bytes(),
    )?;
    let global_flow_limit = usize_limit("max_total_streams", config.max_total_streams())?;
    let (global_buffered_bytes, global_active_flows) = metrics.global_budget_counters();
    metrics.set_global_budget_limits(global_buffer_limit, global_flow_limit);
    let connection_runtime = ConnectionRuntime {
        security: security.clone(),
        replay_cache: Arc::clone(&replay_cache),
        session_permits: Arc::clone(&session_permits),
        config: Arc::clone(&config),
        handshake_permits,
        pre_admission,
        auth_rate_limiter,
        max_sessions,
        max_handshakes,
        global_buffer: relay::GlobalBufferControl::new(global_buffer_limit, global_buffered_bytes),
        global_flows: relay::GlobalFlowBudget::new(global_flow_limit, global_active_flows),
        metrics: Arc::clone(&metrics),
        stealth: stealth.clone(),
    };

    info!(event = "server.listen", listen = %listen);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (observability_shutdown_tx, observability_shutdown_rx) = watch::channel(false);
    let observability_task =
        start_observability(&config, Arc::clone(&metrics), observability_shutdown_rx).await?;
    tokio::pin!(shutdown);
    let mut initial_probe_ok = true;
    let mut should_mark_ready = true;
    let startup_generation = security.generation();
    if let Some(state) = stealth.as_ref().filter(|s| s.mode().uses_flight_padding()) {
        if state.mode().requires_distinct_fallback_spki() {
            let startup_snapshot = security.authentication_snapshot();
            let startup_stealth = startup_snapshot
                .stealth
                .as_ref()
                .ok_or("own_cert identity snapshot missing")?;
            let uk_pubkey = startup_stealth
                .leaf_pubkey
                .ok_or("own_cert identity snapshot missing leaf public key fingerprint")?;
            let auth_policy = &startup_stealth.fallback_auth_policy;
            tokio::select! {
                verdict = Box::pin(state.probe_startup_own_cert(
                    &security,
                    startup_snapshot.generation,
                    uk_pubkey,
                    auth_policy,
                    &metrics,
                )) => {
                    match verdict {
                        stealth::OwnCertProbeVerdict::Conflicted { sni, pubkey_hex } => {
                            tracing::error!(
                                event = "server.stealth.own_cert_spki_conflict",
                                sni = %sni,
                                spki_sha256 = %pubkey_hex,
                                "refusing to start own_cert server: leaf certificate shares public key (SPKI) with fallback_dest"
                            );
                            begin_server_shutdown(&metrics, &shutdown_tx);
                            if let Some(endpoint) = &quic_endpoint {
                                endpoint.close(0_u32.into(), b"own_cert SPKI conflict");
                            }
                            stop_observability(observability_shutdown_tx, observability_task).await;
                            return Err(format!(
                                "refusing to start own_cert server: leaf certificate shares public key (SPKI {pubkey_hex}) with fallback_dest for SNI {sni}"
                            ).into());
                        }
                        stealth::OwnCertProbeVerdict::Unknown { reason } => {
                            warn!(
                                event = "server.stealth.own_cert_startup_probe_unknown",
                                reason = %reason,
                                "own_cert startup fallback identity probe inconclusive; keeping /readyz unready and blocking stealth admission until fallback verification succeeds"
                            );
                            initial_probe_ok = false;
                            should_mark_ready = false;
                        }
                        stealth::OwnCertProbeVerdict::VerifiedDistinct => {
                            initial_probe_ok = true;
                            should_mark_ready = true;
                        }
                    }
                }
                () = &mut shutdown => {
                    info!(event = "server.shutdown");
                    begin_server_shutdown(&metrics, &shutdown_tx);
                    if let Some(endpoint) = &quic_endpoint {
                        endpoint.close(0_u32.into(), b"server shutdown");
                    }
                    stop_observability(observability_shutdown_tx, observability_task).await;
                    return Ok(());
                }
            }
        } else {
            tokio::select! {
                ok = state.probe_once_and_update(&metrics) => {
                    initial_probe_ok = ok;
                }
                () = &mut shutdown => {
                    info!(event = "server.shutdown");
                    begin_server_shutdown(&metrics, &shutdown_tx);
                    if let Some(endpoint) = &quic_endpoint {
                        endpoint.close(0_u32.into(), b"server shutdown");
                    }
                    stop_observability(observability_shutdown_tx, observability_task).await;
                    return Ok(());
                }
            }
        }
    }
    if should_mark_ready && !*shutdown_rx.borrow() {
        let _ = security.set_ready_if_generation(startup_generation, &metrics, true);
    }
    let flight_probe_task = stealth.as_ref().and_then(|state| {
        state.spawn_flight_probe_task(
            security.clone(),
            shutdown_tx.subscribe(),
            Arc::clone(&metrics),
            initial_probe_ok,
        )
    });
    let reload_task = reload_rx.map(|mut reload_rx| {
        let reload_config = Arc::clone(&config);
        let reload_security = security.clone();
        let reload_stealth = stealth.clone();
        let reload_quic = quic_endpoint.clone();
        let reload_metrics = Arc::clone(&metrics);
        let mut reload_shutdown_rx = shutdown_tx.subscribe();
        let commit_shutdown_rx = reload_shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                if *reload_shutdown_rx.borrow() {
                    break;
                }
                let request = tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut reload_shutdown_rx) => break,
                    maybe_request = reload_rx.rx.recv() => {
                        let Some(request) = maybe_request else {
                            debug!(event = "server.config.reload_channel_closed");
                            break;
                        };
                        request
                    }
                };
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut reload_shutdown_rx) => break,
                    () = Box::pin(handle_reload_request(
                        &reload_config,
                        &reload_security,
                        reload_stealth.as_ref(),
                        reload_quic.as_ref(),
                        &reload_metrics,
                        &commit_shutdown_rx,
                        request,
                    )) => {}
                }
            }
        })
    });
    let mut connections = JoinSet::new();
    let mut accept_backoff = ListenerAcceptBackoff::default();
    let mut quic_accept_open = quic_endpoint.is_some();

    loop {
        tokio::select! {
            () = &mut shutdown => {
                info!(event = "server.shutdown");
                break;
            }
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(connection) => {
                        accept_backoff.reset();
                        connection
                    }
                    Err(err) => {
                        let retry_delay = accept_backoff.next_delay();
                        warn!(
                            event = "server.accept.error",
                            error = %err,
                            retry_delay_ms = retry_delay.as_millis()
                        );
                        time::sleep(retry_delay).await;
                        continue;
                    }
                };
                connection_runtime
                    .spawn_accepted(&mut connections, tcp, peer, shutdown_tx.subscribe());
            }
            incoming = accept_quic(quic_endpoint.as_ref()), if quic_accept_open => {
                if let Some(incoming) = incoming {
                    let peer = incoming.remote_address();
                    connection_runtime.spawn_accepted_quic(
                        &mut connections,
                        incoming,
                        peer,
                        shutdown_tx.subscribe(),
                    );
                } else {
                    tracing::error!(
                        event = "server.quic.accept_closed",
                        "QUIC endpoint accept loop ended unexpectedly; disabling QUIC accept branch"
                    );
                    quic_accept_open = false;
                    #[cfg(test)]
                    if let Some(tx) = &test_hooks.on_quic_accept_closed {
                        tx.send_modify(|count| *count += 1);
                    }
                }
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                log_connection_task_result(joined);
                reap_completed_connection_tasks(&mut connections);
            }
        }
    }

    // Close the TCP listening socket and disable new QUIC handshakes before
    // signaling shutdown and draining active connections so new TCP clients
    // fail fast with `ECONNREFUSED` (instead of stalling in the kernel accept
    // backlog) and new QUIC Initials stop allocating unpolled incoming buffers.
    drop(listener);
    if let Some(endpoint) = &quic_endpoint {
        endpoint.set_server_config(None);
    }
    begin_server_shutdown(&metrics, &shutdown_tx);
    if let Some(task) = reload_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = flight_probe_task {
        task.abort();
        let _ = task.await;
    }
    metrics.set_ready(false);
    // Re-apply after `reload_task` stops so a concurrently completing SIGHUP
    // reload cannot leave QUIC `server_config` re-enabled during drain.
    if let Some(endpoint) = &quic_endpoint {
        endpoint.set_server_config(None);
    }
    #[cfg(test)]
    if let Some(tx) = &test_hooks.on_drain_entered {
        let _ = tx.send(true);
    }
    drain_connection_tasks(&mut connections, shutdown_deadline(shutdown_timeout)).await;
    if let Some(endpoint) = &quic_endpoint {
        endpoint.close(0_u32.into(), b"server shutdown");
    }
    stop_observability(observability_shutdown_tx, observability_task).await;

    Ok(())
}

/// Converts the configured shutdown timeout into the single deadline shared
/// by the whole shutdown sequence.
///
/// Connection tasks drain their sessions against `session_task_shutdown_timeout`
/// internally, so the listener-level rejoin below must wait on the *same*
/// deadline rather than granting another full timeout on top — otherwise
/// worst-case shutdown would be ~2x the configured value.
/// Additional grace period granted to connection tasks so they can cleanly
/// finish internal teardown after session drainage before the server aborts them.
const SHUTDOWN_DRAIN_BUFFER: Duration = Duration::from_secs(2);

fn shutdown_deadline(shutdown_timeout: Option<Duration>) -> Option<time::Instant> {
    shutdown_timeout.and_then(|timeout| {
        let timeout = if timeout >= Duration::from_secs(1) {
            timeout
                .checked_add(SHUTDOWN_DRAIN_BUFFER)
                .unwrap_or(timeout)
        } else {
            timeout
        };
        time::Instant::now().checked_add(timeout)
    })
}

/// Builds the QUIC endpoint (when configured) and logs its listen address.
fn bind_and_log_quic_endpoint(
    config: &ServerConfig,
    security: &SecurityState,
) -> Result<Option<quinn::Endpoint>, AnyError> {
    let Some(listen) = &config.quic_listen else {
        return Ok(None);
    };
    let addr: SocketAddr = listen
        .parse()
        .map_err(|err| format!("invalid quic_listen address {listen}: {err}"))?;
    let (config, _) = security
        .quic_snapshot()
        .ok_or("missing initial QUIC configuration")?;
    let endpoint = quic::bind_endpoint(config.as_ref().clone(), addr)?;
    info!(event = "server.listen.quic", listen = %endpoint.local_addr()?);
    Ok(Some(endpoint))
}

/// Accepts the next QUIC connection, or waits forever when QUIC is disabled.
async fn accept_quic(endpoint: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match endpoint {
        Some(endpoint) => endpoint.accept().await,
        None => future::pending().await,
    }
}

async fn handle_reload_request(
    config: &ServerConfig,
    security: &SecurityState,
    stealth: Option<&Arc<StealthState>>,
    quic_endpoint: Option<&quinn::Endpoint>,
    metrics: &ServerMetrics,
    shutdown_rx: &watch::Receiver<bool>,
    request: ServerReloadRequest,
) {
    // Reload runs in a dedicated serialized background task, bounded so a
    // wedged filesystem (certs on a hung NFS mount) or stalled fallback_dest
    // probe cannot block subsequent queued reloads indefinitely.
    const RELOAD_TIMEOUT: Duration = Duration::from_secs(30);

    let current = config.clone();
    let result: Result<Option<u64>, AnyError> = match request.config {
        Ok(candidate) => {
            execute_security_reload(
                current,
                security,
                stealth,
                quic_endpoint,
                metrics,
                shutdown_rx,
                candidate,
                RELOAD_TIMEOUT,
            )
            .await
        }
        Err(reason) => Err(Box::<dyn std::error::Error + Send + Sync>::from(reason)),
    };

    match result {
        Ok(Some(generation)) => {
            metrics.record_config_reload_success(generation);
            info!(
                event = "server.config.reload_success",
                security_generation = generation
            );
            let _ = request.response.send(Ok(generation));
        }
        Ok(None) => {
            debug!(event = "server.config.reload_aborted_for_shutdown");
        }
        Err(err) => {
            metrics.record_config_reload_failure();
            warn!(event = "server.config.reload_failure", error = %err);
            let _ = request.response.send(Err(err.to_string()));
        }
    }
}

/// Maximum concurrent blocking security-reload preparation threads allowed in
/// flight so repeated `SIGHUP` signals against a hung cert/policy mount cannot
/// leak unbounded OS threads into Tokio's blocking pool.
const MAX_IN_FLIGHT_SECURITY_RELOAD_PREPARES: usize = 2;

static SECURITY_RELOAD_PREPARE_PERMITS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_IN_FLIGHT_SECURITY_RELOAD_PREPARES)));

#[allow(clippy::too_many_arguments)]
async fn execute_security_reload(
    current: ServerConfig,
    security: &SecurityState,
    stealth: Option<&Arc<StealthState>>,
    quic_endpoint: Option<&quinn::Endpoint>,
    metrics: &ServerMetrics,
    shutdown_rx: &watch::Receiver<bool>,
    candidate: ServerConfig,
    reload_timeout: Duration,
) -> Result<Option<u64>, AnyError> {
    execute_security_reload_with_prepare(
        current,
        security,
        stealth,
        quic_endpoint,
        metrics,
        shutdown_rx,
        candidate,
        reload_timeout,
        &SECURITY_RELOAD_PREPARE_PERMITS,
        prepare_security_reload,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_security_reload_with_prepare<F>(
    current: ServerConfig,
    security: &SecurityState,
    stealth: Option<&Arc<StealthState>>,
    quic_endpoint: Option<&quinn::Endpoint>,
    metrics: &ServerMetrics,
    shutdown_rx: &watch::Receiver<bool>,
    candidate: ServerConfig,
    reload_timeout: Duration,
    prepare_permits: &Arc<Semaphore>,
    prepare_fn: F,
) -> Result<Option<u64>, AnyError>
where
    F: FnOnce(&ServerConfig, bool, ServerConfig) -> Result<PreparedSecurityReload, AnyError>
        + Send
        + 'static,
{
    if *shutdown_rx.borrow() {
        return Ok(None);
    }

    let reload_deadline = time::Instant::now() + reload_timeout;
    let has_quic = quic_endpoint.is_some();

    let Ok(prepare_permit) = Arc::clone(prepare_permits).try_acquire_owned() else {
        warn!(
            event = "server.config.reload_prepare_saturated",
            max_in_flight = MAX_IN_FLIGHT_SECURITY_RELOAD_PREPARES,
            "rejecting security reload: previous blocking reload preparations are still hung"
        );
        return Err(
            "too many blocking security reload preparations already in flight; keeping the previous generation"
                .into(),
        );
    };

    let prepare_task = tokio::task::spawn_blocking(move || {
        let _permit = prepare_permit;
        prepare_fn(&current, has_quic, candidate)
    });
    let prepared = match time::timeout_at(reload_deadline, prepare_task).await {
        Ok(Ok(Ok(prepared))) => prepared,
        Ok(Ok(Err(err))) => return Err(err),
        Ok(Err(join_err)) => return Err(Box::new(join_err)),
        Err(_) => {
            return Err(format!(
                "security reload exceeded {}s; keeping the previous generation",
                reload_timeout.as_secs()
            )
            .into());
        }
    };

    let probed_own_cert =
        if let Some(state) = stealth.filter(|s| s.mode().requires_distinct_fallback_spki()) {
            let candidate_stealth = prepared
                .stealth_identity
                .as_ref()
                .ok_or("own_cert reload prepared without stealth identity")?;
            let candidate_uk_pubkey = candidate_stealth
                .leaf_pubkey
                .ok_or("own_cert reload candidate missing leaf public key fingerprint")?;
            let current_snapshot = security.authentication_snapshot();
            let current_uk_pubkey = current_snapshot
                .stealth
                .as_ref()
                .and_then(|s| s.leaf_pubkey);
            let current_auth_policy = current_snapshot
                .stealth
                .as_ref()
                .map(|s| s.fallback_auth_policy.clone());
            let remaining = reload_deadline.saturating_duration_since(time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "security reload exceeded {}s; keeping the previous generation",
                    reload_timeout.as_secs()
                )
                .into());
            }
            let probe_res = time::timeout(
                remaining,
                state.probe_candidate_own_cert(
                    security,
                    &candidate_stealth.server_names,
                    current_uk_pubkey,
                    current_auth_policy.as_ref(),
                    candidate_uk_pubkey,
                    &candidate_stealth.fallback_auth_policy,
                    metrics,
                ),
            )
            .await;
            if *shutdown_rx.borrow() {
                return Ok(None);
            }
            match probe_res {
                Ok(Ok(reload)) => Some(reload),
                Ok(Err(reason)) => return Err(reason.into()),
                Err(_) => {
                    // Wake background probe immediately so any live conflict on
                    // the active generation is still checked promptly.
                    state.notify_probe_refresh();
                    return Err(format!(
                        "security reload exceeded {}s; keeping the previous generation",
                        reload_timeout.as_secs()
                    )
                    .into());
                }
            }
        } else {
            None
        };

    commit_security_reload(
        security,
        stealth,
        quic_endpoint,
        Some(metrics),
        Some(shutdown_rx),
        prepared,
        probed_own_cert,
    )
}

fn begin_server_shutdown(metrics: &ServerMetrics, shutdown_tx: &watch::Sender<bool>) {
    metrics.set_ready(false);
    let _ = shutdown_tx.send(true);
}

fn next_connection_correlation_id() -> u64 {
    NEXT_CONNECTION_CORRELATION_ID.fetch_add(1, Ordering::Relaxed)
}

async fn start_observability(
    config: &ServerConfig,
    metrics: Arc<ServerMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, AnyError> {
    let Some(listen) = &config.observability_listen else {
        return Ok(None);
    };
    // Bind the resolved — wildcard-checked — addresses rather than the raw
    // string: resolver semantics accept numeric forms ("0:9090") the static
    // validator cannot see, and those bind 0.0.0.0.
    let addrs = uk_proto::resolve_startup_observability_bind(listen.clone()).await?;
    let listener = TcpListener::bind(addrs.as_slice()).await?;
    Ok(Some(tokio::spawn(observability::serve(
        listener,
        metrics,
        shutdown_rx,
    ))))
}

async fn stop_observability(
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
) {
    let _ = shutdown_tx.send(true);
    if let Some(task) = task {
        if let Err(err) = task.await {
            warn!(event = "server.observability.task_error", error = %err);
        }
    }
}

async fn prepare_server_startup(config: ServerConfig) -> Result<ServerRuntime, AnyError> {
    uk_proto::local_file::startup_io(move || prepare_server_runtime(config)).await
}

fn prepare_server_runtime(mut config: ServerConfig) -> Result<ServerRuntime, AnyError> {
    config.validate_network_endpoints()?;
    config.validate_limits()?;
    config.validate_sensitive_paths()?;
    let stealth = build_stealth_state(&config)?;
    let (tls_acceptor, stealth_identity) = load_server_tls_and_stealth_identity(&config)?;
    if let (Some(state), Some(leaf_pubkey)) = (
        stealth.as_ref(),
        stealth_identity.as_ref().and_then(|id| id.leaf_pubkey),
    ) {
        let _ = state.record_active_own_cert_pubkey(leaf_pubkey);
    }
    let credentials = take_runtime_credentials(&mut config)?;
    let policy_set = config.policy_set()?;
    let quic_config = if config.quic_listen.is_some() {
        let tls = tls_acceptor.as_ref().ok_or("QUIC requires standard TLS")?;
        Some(quic::server_config_with_transport_params(
            tls.config().as_ref().clone(),
            idle_timeout(config.idle_timeout_seconds()),
            config.quic_stream_receive_window(),
            config.quic_connection_receive_window(),
        )?)
    } else {
        None
    };
    let security = SecurityState::new_with_quic(
        tls_acceptor,
        credentials,
        stealth_identity,
        policy_set,
        Duration::from_secs(config.auth_skew_seconds()),
        quic_config,
    );
    let replay_cache = Arc::new(Mutex::new(ReplayCache::with_max_entries(
        Duration::from_secs(config.replay_cache_window_seconds()),
        usize_limit(
            "replay_cache_max_entries",
            config.replay_cache_max_entries(),
        )?,
    )));
    let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::with_allowlist(
        config.auth_rate_limit_config(),
        config.auth_rate_limit_allowlist_cidrs(),
    ));
    let max_sessions = usize_limit("max_sessions", config.max_sessions())?;
    let max_handshakes = usize_limit("max_handshakes", config.max_handshakes())?;
    let max_pre_auth_connections = usize_limit(
        "max_pre_auth_connections",
        config.max_pre_auth_connections(),
    )?;
    let max_pre_auth_per_source =
        usize_limit("max_pre_auth_per_source", config.max_pre_auth_per_source())?;

    Ok(ServerRuntime {
        config: Arc::new(config),
        security,
        replay_cache,
        auth_rate_limiter,
        max_sessions,
        max_handshakes,
        max_pre_auth_connections,
        max_pre_auth_per_source,
        stealth,
    })
}

fn take_runtime_credentials(
    config: &mut ServerConfig,
) -> Result<Vec<uk_auth::Credential>, uk_auth::AuthError> {
    let credentials = config.credentials();
    for credential in &mut config.credentials {
        credential.zeroize_secret();
    }
    config.credentials.clear();
    credentials
}

fn build_stealth_state(config: &ServerConfig) -> Result<Option<Arc<StealthState>>, AnyError> {
    let Some(stealth_cfg) = &config.stealth else {
        return Ok(None);
    };
    let mode = StealthServerMode::parse(&stealth_cfg.mode)
        .ok_or_else(|| format!("invalid stealth.mode {:?}", stealth_cfg.mode))?;
    let proxy_protocol = stealth_cfg
        .proxy_protocol_version()
        .ok_or_else(|| format!("invalid stealth.xver {}", stealth_cfg.xver))?;
    let max_fallback_connections = usize_limit(
        "stealth.max_fallback_connections",
        stealth_cfg.max_fallback_connections(),
    )?;
    let private_key = config
        .load_stealth_private_key()?
        .ok_or("stealth private key missing")?;
    let replay_retention = Duration::from_secs(config.replay_cache_window_seconds());
    let fallback_sni = stealth_cfg.fallback_sni.clone().unwrap_or_default();
    let server_names = stealth_cfg.normalized_server_names();
    info!(
        event = "server.stealth.enabled",
        mode = mode.as_str(),
        fallback_dest = %stealth_cfg.fallback_dest,
        replay_capacity = stealth_cfg.replay_capacity(),
        xver = stealth_cfg.xver,
        max_fallback_connections = max_fallback_connections,
        "stealth TLS 1.3 carrier is active"
    );
    Ok(Some(Arc::new(StealthState::new(
        mode,
        private_key,
        stealth_cfg.fallback_dest.clone(),
        fallback_sni,
        &server_names,
        stealth_cfg.fallback_connect_timeout(),
        stealth_cfg.fallback_verification_ttl(),
        proxy_protocol,
        max_fallback_connections,
        replay_retention,
        stealth_cfg.replay_capacity(),
    ))))
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 1 + std::mem::size_of::<usize>() + len);
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let be = len.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nonzero..];
        out.push(0x80 | u8::try_from(len_bytes.len()).unwrap_or(0));
        out.extend_from_slice(len_bytes);
    }
    out.extend_from_slice(body);
    out
}

/// Wraps a raw DER `SubjectPublicKeyInfo` TLV in a minimal synthetic X.509 v3
/// certificate envelope so `uk_stealth::extract_cert_pubkey_fingerprint` can
/// canonicalize alternative SPKI encodings (such as `id-RSASSA-PSS` vs
/// `rsaEncryption`, or compressed vs uncompressed EC points).
fn canonical_pubkey_fingerprint_from_spki(
    spki_der: &[u8],
) -> Option<uk_stealth::CertPublicKeyFingerprint> {
    const VERSION_V3: &[u8] = &[0xa0, 0x03, 0x02, 0x01, 0x02];
    const SERIAL_ONE: &[u8] = &[0x02, 0x01, 0x01];
    const ED25519_ALG: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    const NAME_CN_K: &[u8] = &[
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'k',
    ];
    const VALIDITY: &[u8] = &[
        0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0d, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
    ];
    let mut tbs_body = Vec::with_capacity(
        VERSION_V3.len()
            + SERIAL_ONE.len()
            + ED25519_ALG.len()
            + NAME_CN_K.len() * 2
            + VALIDITY.len()
            + spki_der.len(),
    );
    tbs_body.extend_from_slice(VERSION_V3);
    tbs_body.extend_from_slice(SERIAL_ONE);
    tbs_body.extend_from_slice(ED25519_ALG);
    tbs_body.extend_from_slice(NAME_CN_K);
    tbs_body.extend_from_slice(VALIDITY);
    tbs_body.extend_from_slice(NAME_CN_K);
    tbs_body.extend_from_slice(spki_der);
    let tbs = der_tlv(0x30, &tbs_body);

    let mut sig_bits = [0_u8; 65];
    sig_bits[1..].fill(0x42);
    let sig_bitstring = der_tlv(0x03, &sig_bits);

    let mut cert_body = Vec::with_capacity(tbs.len() + ED25519_ALG.len() + sig_bitstring.len());
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(ED25519_ALG);
    cert_body.extend_from_slice(&sig_bitstring);
    let cert_der = der_tlv(0x30, &cert_body);
    uk_stealth::extract_cert_pubkey_fingerprint(&cert_der)
}

fn verify_stealth_cert_matches_key(
    certified_key: &rustls::sign::CertifiedKey,
    leaf_pubkey: Option<uk_stealth::CertPublicKeyFingerprint>,
    cert_path: &str,
    key_path: &str,
) -> Result<(), AnyError> {
    match certified_key.keys_match() {
        Ok(()) => Ok(()),
        Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch)) => {
            // `CertifiedKey::keys_match()` compares raw SPKI DER bytes, which
            // can differ for equivalent keys using alternative encodings (e.g.
            // RSA `id-RSASSA-PSS` cert with `rsaEncryption` key, or compressed
            // vs uncompressed ECDSA public point). Fall back to algorithm-level
            // canonical public key comparison before failing closed.
            if let (Some(cert_fp), Some(key_spki)) = (leaf_pubkey, certified_key.key.public_key()) {
                if let Some(key_fp) = canonical_pubkey_fingerprint_from_spki(key_spki.as_ref()) {
                    if cert_fp.is_equivalent_ct(&key_fp) {
                        return Ok(());
                    }
                }
            }
            Err(format!(
                "TLS certificate {cert_path} does not match private key {key_path}: keys may not be consistent: KeyMismatch"
            )
            .into())
        }
        Err(err) => Err(format!(
            "TLS certificate {cert_path} does not match private key {key_path}: {err}"
        )
        .into()),
    }
}

fn load_server_tls_and_stealth_identity(
    config: &ServerConfig,
) -> Result<(Option<TlsAcceptor>, Option<StealthIdentitySnapshot>), AnyError> {
    if let Some(mode) = config.stealth_mode() {
        let stealth_cfg = config.stealth.as_ref().ok_or("stealth config missing")?;
        let short_ids = Arc::new(config.stealth_short_ids()?);
        let (certs, signing_key, leaf_pubkey, fallback_auth_policy) = if mode.requires_tls_cert() {
            let stealth_cert_mode = match mode {
                StealthServerMode::OwnCert => uk_stealth::StealthLeafCertMode::OwnCert,
                StealthServerMode::PinnedSelfSigned => {
                    uk_stealth::StealthLeafCertMode::PinnedSelfSigned
                }
                StealthServerMode::Reality => {
                    unreachable!("reality mode does not require a TLS certificate")
                }
            };
            let (certs, key) =
                tls::load_stealth_identity(&config.cert_path, &config.key_path, stealth_cert_mode)?;
            let leaf_pubkey = uk_stealth::extract_cert_pubkey_fingerprint(certs[0].as_ref());
            if mode.requires_distinct_fallback_spki() && leaf_pubkey.is_none() {
                return Err(
                    "failed to extract SubjectPublicKeyInfo / canonical public key fingerprint from own_cert leaf certificate"
                        .into(),
                );
            }
            let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
                .map_err(|err| format!("unsupported TLS private key for stealth signing: {err}"))?;
            let certified_key = rustls::sign::CertifiedKey::new(certs, signing_key);
            verify_stealth_cert_matches_key(
                &certified_key,
                leaf_pubkey,
                &config.cert_path,
                &config.key_path,
            )?;
            let rustls::sign::CertifiedKey {
                cert: certs,
                key: signing_key,
                ..
            } = certified_key;
            let fallback_auth_policy = if mode.requires_distinct_fallback_spki() {
                let custom_roots = match &stealth_cfg.fallback_ca_cert_path {
                    Some(ca_path) => Some(tls::load_owner_only_writable_certs(
                        ca_path,
                        "stealth fallback CA certificate",
                    )?),
                    None => None,
                };
                let pinned_cert_sha256 = stealth_cfg.parsed_fallback_pinned_cert_sha256()?;
                let uk_leaf_sha = uk_stealth::CertSha256::from_cert_der(certs[0].as_ref());
                if pinned_cert_sha256.iter().any(|pin| pin.ct_eq(&uk_leaf_sha)) {
                    return Err(
                        "stealth.fallback_pinned_cert_sha256 must not match uk-server's own leaf certificate DER"
                            .into(),
                    );
                }
                uk_stealth::FallbackAuthPolicy {
                    custom_roots,
                    pinned_cert_sha256,
                    unix_now: None,
                }
            } else {
                uk_stealth::FallbackAuthPolicy::default()
            };
            (
                Some(Arc::new(certs)),
                Some(signing_key),
                leaf_pubkey,
                fallback_auth_policy,
            )
        } else {
            (None, None, None, uk_stealth::FallbackAuthPolicy::default())
        };
        Ok((
            None,
            Some(StealthIdentitySnapshot {
                short_ids,
                certs,
                leaf_pubkey,
                signing_key,
                server_names: Arc::new(stealth_cfg.normalized_server_names()),
                fallback_limits: stealth_cfg.fallback_relay_limits(),
                fallback_auth_policy,
            }),
        ))
    } else {
        let tls_config = tls::server_config(&config.cert_path, &config.key_path)?;
        Ok((Some(TlsAcceptor::from(Arc::new(tls_config))), None))
    }
}

struct PreparedSecurityReload {
    tls_acceptor: Option<TlsAcceptor>,
    credentials: Vec<uk_auth::Credential>,
    stealth_identity: Option<StealthIdentitySnapshot>,
    policy_set: uk_policy::PolicySet,
    auth_skew: Duration,
    quic_config: Option<quinn::ServerConfig>,
}

fn prepare_security_reload(
    current: &ServerConfig,
    quic_enabled: bool,
    mut candidate: ServerConfig,
) -> Result<PreparedSecurityReload, AnyError> {
    ensure_reload_compatible(current, &candidate)?;
    candidate.validate_network_endpoints()?;
    candidate.validate_limits()?;
    candidate.validate_sensitive_paths()?;
    // Build all crypto & stealth identity material before mutating live state
    // so an invalid cert/key/credential fails the reload atomically.
    let (tls_acceptor, stealth_identity, quic_config) = if candidate.stealth_enabled() {
        let (acceptor, stealth_id) = load_server_tls_and_stealth_identity(&candidate)?;
        (acceptor, stealth_id, None)
    } else {
        let (certs, key) = tls::load_identity(&candidate.cert_path, &candidate.key_path)?;
        let tls_server_config = tls::server_config_from_memory(certs.clone(), &key)?;
        let tls_acceptor = Some(TlsAcceptor::from(Arc::new(tls_server_config)));
        let quic_config = if quic_enabled {
            let quic_tls_config = tls::server_config_from_memory(certs, &key)?;
            Some(quic::server_config_with_transport_params(
                quic_tls_config,
                idle_timeout(candidate.idle_timeout_seconds()),
                candidate.quic_stream_receive_window(),
                candidate.quic_connection_receive_window(),
            )?)
        } else {
            None
        };
        (tls_acceptor, None, quic_config)
    };
    let credentials = take_runtime_credentials(&mut candidate)?;
    let policy_set = candidate.policy_set()?;
    let auth_skew = Duration::from_secs(candidate.auth_skew_seconds());
    Ok(PreparedSecurityReload {
        tls_acceptor,
        credentials,
        stealth_identity,
        policy_set,
        auth_skew,
        quic_config,
    })
}

fn commit_security_reload(
    security: &SecurityState,
    stealth: Option<&Arc<StealthState>>,
    quic_endpoint: Option<&quinn::Endpoint>,
    metrics: Option<&ServerMetrics>,
    shutdown_rx: Option<&watch::Receiver<bool>>,
    prepared: PreparedSecurityReload,
    probed_own_cert: Option<stealth::OwnCertCandidateReload>,
) -> Result<Option<u64>, AnyError> {
    if shutdown_rx.is_some_and(|rx| *rx.borrow()) {
        return Ok(None);
    }
    let generation = if let Some(stealth_state) = stealth {
        // Monotonically widen replay retention BEFORE swapping security state.
        stealth_state.update_replay_retention(StealthState::replay_retention_for_auth_skew(
            prepared.auth_skew.as_secs(),
        ));
        if let Some(probed) = probed_own_cert {
            let ready_update = shutdown_rx
                .is_none_or(|rx| !*rx.borrow())
                .then_some(())
                .and_then(|()| metrics.map(|m| (m, true)));
            stealth_state
                .commit_own_cert_reload(
                    probed,
                    |expected_generation, expected_epoch_if_same_key, own_cert_status| {
                        security.replace_with_own_cert_status_if(
                            expected_generation,
                            expected_epoch_if_same_key,
                            prepared.tls_acceptor,
                            prepared.credentials,
                            prepared.stealth_identity,
                            prepared.policy_set,
                            prepared.auth_skew,
                            own_cert_status,
                            ready_update,
                        )
                    },
                )
                .map_err(AnyError::from)?
        } else {
            if let Some(ref stealth_id) = prepared.stealth_identity {
                stealth_state.update_server_names(&stealth_id.server_names);
            }
            security.replace(
                prepared.tls_acceptor,
                prepared.credentials,
                prepared.stealth_identity,
                prepared.policy_set,
                prepared.auth_skew,
            )
        }
    } else {
        security.replace_transport(
            prepared.tls_acceptor,
            prepared.credentials,
            prepared.stealth_identity,
            prepared.policy_set,
            prepared.auth_skew,
            security::OwnCertKeyStatus::Unknown,
            prepared.quic_config.clone(),
        )
    };
    // Rotate the QUIC identity for new connections; existing QUIC connections
    // keep the config they were accepted with.
    if let (Some(endpoint), Some(quic_config)) = (quic_endpoint, prepared.quic_config) {
        endpoint.set_server_config(Some(quic_config));
    }
    Ok(Some(generation))
}

#[cfg(test)]
fn apply_security_reload(
    current: &ServerConfig,
    security: &SecurityState,
    stealth: Option<&Arc<StealthState>>,
    quic_endpoint: Option<&quinn::Endpoint>,
    candidate: ServerConfig,
) -> Result<u64, AnyError> {
    let prepared = prepare_security_reload(current, quic_endpoint.is_some(), candidate)?;
    commit_security_reload(security, stealth, quic_endpoint, None, None, prepared, None)?
        .ok_or_else(|| "server stopped before config reload".into())
}

/// Verifies that candidate reload config does not modify static/immutable limits.
pub fn ensure_reload_compatible(
    current: &ServerConfig,
    candidate: &ServerConfig,
) -> Result<(), AnyError> {
    if let Some(field) = changed_static_config_field(current, candidate) {
        return Err(reload_requires_restart(field));
    }
    if current.auth_rate_limit_allowlist() != candidate.auth_rate_limit_allowlist() {
        return Err(reload_requires_restart("auth_rate_limit_allowlist"));
    }
    for ((name, current), (_, candidate)) in reload_static_limits(current)
        .into_iter()
        .zip(reload_static_limits(candidate))
    {
        if current != candidate {
            return Err(reload_requires_restart(name));
        }
    }
    Ok(())
}

fn changed_static_config_field(
    current: &ServerConfig,
    candidate: &ServerConfig,
) -> Option<&'static str> {
    if current.listen != candidate.listen {
        Some("listen")
    } else if current.quic_listen != candidate.quic_listen {
        Some("quic_listen")
    } else if current.observability_listen != candidate.observability_listen {
        Some("observability_listen")
    } else if let Some(field) =
        changed_static_stealth_field(current.stealth.as_ref(), candidate.stealth.as_ref())
    {
        Some(field)
    } else if current.privacy_log() != candidate.privacy_log() {
        Some("privacy_log")
    } else {
        None
    }
}

fn changed_static_stealth_field(
    current: Option<&config::StealthConfig>,
    candidate: Option<&config::StealthConfig>,
) -> Option<&'static str> {
    match (current, candidate) {
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => Some("stealth"),
        (Some(cur), Some(cand)) => {
            let config::StealthConfig {
                mode,
                private_key_path,
                fallback_dest,
                fallback_sni,
                fallback_connect_timeout_seconds: _,
                replay_capacity: _,
                server_names: _,
                fallback_idle_timeout_seconds: _,
                limit_fallback_upload: _,
                limit_fallback_download: _,
                xver: _,
                max_fallback_connections: _,
                fallback_ca_cert_path: _,
                fallback_pinned_cert_sha256: _,
                fallback_verification_ttl_seconds: _,
            } = cur;
            if *mode != cand.mode {
                Some("stealth.mode")
            } else if *private_key_path != cand.private_key_path {
                Some("stealth.private_key_path")
            } else if *fallback_dest != cand.fallback_dest {
                Some("stealth.fallback_dest")
            } else if *fallback_sni != cand.fallback_sni {
                Some("stealth.fallback_sni")
            } else if cur.fallback_connect_timeout() != cand.fallback_connect_timeout() {
                Some("stealth.fallback_connect_timeout_seconds")
            } else if cur.fallback_idle_timeout() != cand.fallback_idle_timeout() {
                Some("stealth.fallback_idle_timeout_seconds")
            } else if cur.replay_capacity() != cand.replay_capacity() {
                Some("stealth.replay_capacity")
            } else if cur.xver != cand.xver {
                Some("stealth.xver")
            } else if cur.max_fallback_connections() != cand.max_fallback_connections() {
                Some("stealth.max_fallback_connections")
            } else if cur.fallback_verification_ttl() != cand.fallback_verification_ttl() {
                Some("stealth.fallback_verification_ttl_seconds")
            } else {
                None
            }
        }
    }
}

fn reload_static_limits(config: &ServerConfig) -> [(&'static str, u64); 30] {
    [
        ("max_pre_auth_bytes", config.max_pre_auth_bytes()),
        ("max_frame_size", config.max_frame_size()),
        ("max_sessions", config.max_sessions()),
        ("max_handshakes", config.max_handshakes()),
        (
            "max_pre_auth_connections",
            config.max_pre_auth_connections(),
        ),
        ("max_pre_auth_per_source", config.max_pre_auth_per_source()),
        ("max_streams", config.max_streams()),
        ("max_udp_flows", config.max_udp_flows()),
        (
            "max_outbound_dials_per_session",
            config.max_outbound_dials_per_session(),
        ),
        (
            "max_buffered_bytes_per_session",
            config.max_buffered_bytes_per_session(),
        ),
        ("idle_timeout_seconds", config.idle_timeout_seconds()),
        (
            "max_buffered_bytes_per_flow",
            config.max_buffered_bytes_per_flow(),
        ),
        ("max_total_streams", config.max_total_streams()),
        (
            "max_total_buffered_bytes",
            config.max_total_buffered_bytes(),
        ),
        (
            "handshake_timeout_seconds",
            config.handshake_timeout_seconds(),
        ),
        (
            "target_connect_timeout_seconds",
            config.target_connect_timeout_seconds(),
        ),
        (
            "tcp_half_close_timeout_seconds",
            config.tcp_half_close_timeout_seconds(),
        ),
        (
            "carrier_write_timeout_seconds",
            config.carrier_write_timeout_seconds(),
        ),
        ("tcp_keepalive_seconds", config.tcp_keepalive_seconds()),
        (
            "udp_flow_idle_timeout_seconds",
            config.udp_flow_idle_timeout_seconds(),
        ),
        (
            "shutdown_timeout_seconds",
            config.shutdown_timeout_seconds(),
        ),
        (
            "replay_cache_window_seconds",
            config.replay_cache_window_seconds(),
        ),
        (
            "replay_cache_max_entries",
            config.replay_cache_max_entries(),
        ),
        ("relay_buffer_size", config.relay_buffer_size() as u64),
        (
            "auth_rate_limit_failures",
            u64::from(config.auth_rate_limit_config().max_failures),
        ),
        (
            "auth_rate_limit_window_seconds",
            config.auth_rate_limit_config().window_secs,
        ),
        (
            "auth_rate_limit_ban_seconds",
            config.auth_rate_limit_config().ban_secs,
        ),
        (
            "auth_rate_limit_global_failures",
            u64::from(config.auth_rate_limit_config().global_failure_threshold),
        ),
        (
            "quic_stream_receive_window",
            u64::from(config.quic_stream_receive_window()),
        ),
        (
            "quic_connection_receive_window",
            u64::from(config.quic_connection_receive_window()),
        ),
    ]
}

fn reload_requires_restart(field: &str) -> AnyError {
    format!("server config field {field} changed and requires a restart").into()
}

fn log_connection_task_result(result: Option<Result<(), tokio::task::JoinError>>) {
    if let Some(Err(err)) = result {
        warn!(event = "server.connection.task_error", error = %err);
    }
}

fn reap_completed_connection_tasks(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.try_join_next() {
        log_connection_task_result(Some(joined));
    }
}

async fn drain_connection_tasks(
    connections: &mut JoinSet<()>,
    shutdown_deadline: Option<time::Instant>,
) {
    if let Some(deadline) = shutdown_deadline {
        if time::timeout_at(deadline, join_connection_tasks(connections))
            .await
            .is_err()
        {
            warn!(
                event = "server.shutdown.timeout",
                remaining_connections = connections.len(),
                "shutdown deadline exceeded; aborting remaining connection tasks"
            );
            connections.abort_all();
            join_connection_tasks(connections).await;
        }
    } else {
        join_connection_tasks(connections).await;
    }
}

async fn join_connection_tasks(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.join_next().await {
        log_connection_task_result(Some(joined));
    }
}

pub(crate) async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    if *shutdown_rx.borrow() {
        return;
    }
    while let Ok(()) = shutdown_rx.changed().await {
        if *shutdown_rx.borrow() {
            return;
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_connection(
    runtime: ConnectionRuntime,
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    pre_auth_guard: admission::PreAdmissionGuard,
    deadline: Option<time::Instant>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), AnyError> {
    tcp.set_nodelay(true)?;
    apply_tcp_keepalive(
        &tcp,
        runtime.config.tcp_keepalive_seconds(),
        peer,
        runtime.config.privacy_log(),
    );
    if *shutdown_rx.borrow() {
        return Ok(());
    }
    let authentication = runtime.security.authentication_snapshot();
    let replay_cache = Arc::clone(&runtime.replay_cache);
    let config = Arc::clone(&runtime.config);
    let (handshake_permit, handshake): (OwnedSemaphorePermit, BoxedHandshakeFuture) =
        if let Some(stealth) = runtime.stealth.clone() {
            let snapshot = authentication
                .stealth
                .clone()
                .ok_or("stealth identity snapshot missing")?;
            let admission = tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => None,
                result = stealth.admit_or_fallback(
                    tcp,
                    &authentication,
                    deadline,
                    Some(&runtime.security),
                    &runtime.metrics,
                ) => Some(result?),
            };
            let Some(admission) = admission else {
                return Ok(());
            };
            match admission {
                StealthAdmission::Admitted(admitted) => {
                    if *shutdown_rx.borrow() {
                        return Ok(());
                    }
                    let Some(handshake_permit) = runtime.acquire_handshake_permit(peer, "tcp")
                    else {
                        return Ok(());
                    };
                    let handshake = Box::pin(async move {
                        complete_stealth_handshake(
                            stealth,
                            snapshot,
                            *admitted,
                            authentication,
                            replay_cache,
                            &config,
                        )
                        .await
                    });
                    (handshake_permit, handshake)
                }
                StealthAdmission::Fallback(fallback) => {
                    if *shutdown_rx.borrow() {
                        return Ok(());
                    }
                    drop(pre_auth_guard);
                    stealth
                        .relay_fallback(
                            fallback,
                            snapshot.fallback_limits,
                            peer,
                            Some(&runtime.security),
                            &runtime.metrics,
                            runtime.config.privacy_log(),
                            shutdown_rx,
                        )
                        .await;
                    return Ok(());
                }
                StealthAdmission::BlockedUnsafeFallback => {
                    drop(pre_auth_guard);
                    runtime.metrics.record_stealth_own_cert_blocked_connection();
                    warn!(
                        event = "server.stealth.own_cert_blocked_connection",
                        peer = %format_peer_for_log(peer, runtime.config.privacy_log()),
                        "blocking own_cert connection with zero bytes forwarded to fallback_dest"
                    );
                    return Ok(());
                }
                StealthAdmission::Closed => {
                    drop(pre_auth_guard);
                    return Ok(());
                }
            }
        } else {
            let Some(handshake_permit) = runtime.acquire_handshake_permit(peer, "tcp") else {
                return Ok(());
            };
            let handshake = Box::pin(async move {
                complete_handshake(tcp, authentication, replay_cache, &config).await
            });
            (handshake_permit, handshake)
        };
    Box::pin(serve_authenticated_carrier(
        runtime,
        handshake_permit,
        pre_auth_guard,
        deadline,
        peer,
        shutdown_rx,
        handshake,
    ))
    .await
}

async fn handle_quic_connection(
    runtime: ConnectionRuntime,
    incoming: quinn::Incoming,
    handshake_permit: OwnedSemaphorePermit,
    pre_auth_guard: admission::PreAdmissionGuard,
    deadline: Option<time::Instant>,
    peer: SocketAddr,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), AnyError> {
    if *shutdown_rx.borrow() {
        incoming.refuse();
        return Ok(());
    }
    let Some((quic_config, authentication)) = runtime.security.quic_snapshot() else {
        incoming.refuse();
        return Err("missing QUIC security snapshot".into());
    };
    let replay_cache = Arc::clone(&runtime.replay_cache);
    let config = Arc::clone(&runtime.config);
    let handshake = async move {
        let connection = incoming
            .accept_with(quic_config)
            .map_err(|err| phase_error("quic accept", HandshakeFailureReason::Tls, err))?
            .await
            .map_err(|err| phase_error("quic accept", HandshakeFailureReason::Tls, err))?;
        let (reader, writer, exporter, datagrams) = quic::accept_carrier(&connection)
            .await
            .map_err(|err| phase_error("quic carrier", HandshakeFailureReason::Tls, err))?;
        authenticate_carrier(
            reader,
            writer,
            exporter,
            Some(datagrams),
            authentication,
            replay_cache,
            &config,
        )
        .await
    };
    Box::pin(serve_authenticated_carrier(
        runtime,
        handshake_permit,
        pre_auth_guard,
        deadline,
        peer,
        shutdown_rx,
        handshake,
    ))
    .await
}

/// Applies the shared handshake deadline, races the handshake against shutdown,
/// and runs the authenticated relay session. Carrier-neutral: both the TLS/TCP
/// and QUIC handlers build a handshake future that yields authenticated channel
/// halves and hand it here.
async fn serve_authenticated_carrier<H>(
    runtime: ConnectionRuntime,
    handshake_permit: OwnedSemaphorePermit,
    pre_auth_guard: admission::PreAdmissionGuard,
    deadline: Option<time::Instant>,
    peer: SocketAddr,
    mut shutdown_rx: watch::Receiver<bool>,
    handshake: H,
) -> Result<(), AnyError>
where
    H: Future<Output = Result<HandshakeOutput, AnyError>>,
{
    let handshake = async move {
        if let Some(deadline) = deadline {
            match time::timeout_at(deadline, handshake).await {
                Ok(result) => result,
                Err(_) => Err(phase_error(
                    "handshake",
                    HandshakeFailureReason::Timeout,
                    "deadline exceeded",
                )),
            }
        } else {
            handshake.await
        }
    };

    let handshake_guard = runtime.metrics.begin_handshake();
    let handshake_result = tokio::select! {
        result = handshake => Some(result),
        changed = shutdown_rx.changed() => {
            let _ = changed;
            None
        }
    };
    let Some(handshake_result) = handshake_result else {
        return Ok(());
    };
    let completed = match handshake_result {
        Ok(handshake) => {
            if !runtime.is_stealth() {
                runtime.auth_rate_limiter.record_success(peer.ip());
            }
            handshake
        }
        Err(err) => {
            let reason = handshake_failure_reason(&err);
            runtime.metrics.record_failed_handshake(reason);
            if !runtime.is_stealth()
                && matches!(
                    reason,
                    HandshakeFailureReason::Auth | HandshakeFailureReason::Replay
                )
                && runtime.auth_rate_limiter.record_failure(peer.ip())
            {
                warn!(
                    event = "server.auth_rate_limit.banned_after_failure",
                    peer = %format_peer_for_log(peer, runtime.config.privacy_log()),
                    "IP has been temporarily banned after exceeding auth failure threshold"
                );
            }
            return Err(err);
        }
    };
    if *shutdown_rx.borrow() {
        drop(handshake_guard);
        drop(handshake_permit);
        drop(pre_auth_guard);
        return Ok(());
    }
    let handshake_guards = HandshakeAdmissionGuards {
        _handshake_metric: handshake_guard,
        _handshake_permit: handshake_permit,
        _pre_auth_guard: pre_auth_guard,
    };

    run_authenticated_session(
        completed,
        runtime.security,
        &runtime.config,
        runtime.session_permits,
        runtime.max_sessions,
        Some(handshake_guards),
        runtime.global_buffer,
        runtime.global_flows,
        peer,
        shutdown_rx,
        runtime.metrics,
    )
    .await
}

/// Admission guards retained across `session_permits.try_acquire_owned()` and
/// any over-limit rejection write so rejected peers cannot park without
/// consuming handshake/pre-auth concurrency budgets.
struct HandshakeAdmissionGuards {
    _handshake_metric: observability::ActiveMetricGuard,
    _handshake_permit: OwnedSemaphorePermit,
    _pre_auth_guard: admission::PreAdmissionGuard,
}

/// Acquires a session slot, sends SETTINGS (or v3 coalesced AUTH_ACK + SETTINGS
/// + PADDING), and runs the relay loop for an authenticated carrier session.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn run_authenticated_session(
    completed: HandshakeOutput,
    security: SecurityState,
    config: &ServerConfig,
    session_permits: Arc<Semaphore>,
    max_sessions: usize,
    handshake_guards: Option<HandshakeAdmissionGuards>,
    global_buffer: relay::GlobalBufferControl,
    global_flows: relay::GlobalFlowBudget,
    peer: SocketAddr,
    shutdown_rx: watch::Receiver<bool>,
    metrics: Arc<ServerMetrics>,
) -> Result<(), AnyError> {
    let HandshakeOutput {
        reader: carrier_reader,
        writer: mut carrier_writer,
        datagrams,
        identity,
        v3_auth_ack,
        supports_padding,
        client_settings_pre_received,
        peer_max_frame_size,
        peer_supports_udp_stream_fallback,
    } = completed;
    let write_timeout = carrier_write_timeout(config.carrier_write_timeout_seconds());
    let Ok(session_permit) = session_permits.try_acquire_owned() else {
        metrics.record_rejected_session();
        warn!(
            event = "server.session.limit",
            peer = %format_peer_for_log(peer, config.privacy_log()),
            max_sessions
        );
        reject_over_limit_session(&mut carrier_writer, write_timeout, &shutdown_rx).await;
        drop(handshake_guards);
        return Err("authenticated session limit exceeded".into());
    };
    drop(handshake_guards);
    let _session_permit = session_permit;
    let _active_session = metrics.begin_session();

    // Native UDP over QUIC DATAGRAM is available only when UDP relay is enabled
    // (`max_udp_flows != 0`), the carrier exposes a datagram channel (QUIC),
    // and the peer enabled the QUIC datagram transport extension.
    let datagrams = datagrams
        .filter(|channel| config.max_udp_flows() != 0 && channel.max_datagram_size().is_some());
    let supports_udp_datagram = datagrams.is_some();
    let settings_timeout = write_timeout;
    {
        let mut shutdown_watch = shutdown_rx.clone();
        let wait_shutdown = async {
            if *shutdown_watch.borrow() {
                return;
            }
            while let Ok(()) = shutdown_watch.changed().await {
                if *shutdown_watch.borrow() {
                    return;
                }
            }
        };
        let write_settings = async {
            if let Some(ack) = v3_auth_ack {
                write_v3_server_handshake_reply(
                    &mut carrier_writer,
                    config,
                    supports_udp_datagram,
                    supports_padding,
                    ack,
                )
                .await
            } else {
                write_server_settings(&mut carrier_writer, config, supports_udp_datagram).await
            }
        };
        tokio::pin!(write_settings);
        tokio::pin!(wait_shutdown);

        let write_result: Result<(), AnyError> = match settings_timeout {
            Some(timeout) => {
                tokio::select! {
                    res = &mut write_settings => res,
                    () = &mut wait_shutdown => {
                        Err("session cancelled by server shutdown while writing SETTINGS".into())
                    }
                    () = tokio::time::sleep(timeout) => {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "timed out writing server settings").into())
                    }
                }
            }
            None => {
                tokio::select! {
                    res = &mut write_settings => res,
                    () = &mut wait_shutdown => {
                        Err("session cancelled by server shutdown while writing SETTINGS".into())
                    }
                }
            }
        };
        write_result?;
    }

    let carrier = relay::ServerCarrier::new(carrier_reader, carrier_writer, datagrams);

    relay::relay_session(
        carrier,
        identity,
        security,
        relay::RelayLimits::new(relay::RelayLimitConfig {
            frame: FrameLimits {
                max_frame_size: config.max_frame_size(),
            },
            peer_max_frame_size,
            peer_supports_udp_stream_fallback,
            max_streams: config.max_streams(),
            max_udp_flows: config.max_udp_flows(),
            max_outbound_dials_per_session: usize_limit(
                "max_outbound_dials_per_session",
                config.max_outbound_dials_per_session(),
            )?,
            max_buffered_bytes_per_session: usize_limit(
                "max_buffered_bytes_per_session",
                config.max_buffered_bytes_per_session(),
            )?,
            max_buffered_bytes_per_flow: usize_limit(
                "max_buffered_bytes_per_flow",
                config.max_buffered_bytes_per_flow(),
            )?,
            target_connect_timeout: target_connect_timeout(config.target_connect_timeout_seconds()),
            tcp_half_close_timeout: tcp_half_close_timeout(config.tcp_half_close_timeout_seconds()),
            carrier_write_timeout: carrier_write_timeout(config.carrier_write_timeout_seconds()),
            udp_flow_idle_timeout: udp_flow_idle_timeout(config.udp_flow_idle_timeout_seconds()),
            session_task_shutdown_timeout: listener_shutdown_timeout(
                config.shutdown_timeout_seconds(),
            ),
            post_drain_grace: Some(SHUTDOWN_DRAIN_BUFFER / 2),
            relay_buffer_size: Some(config.relay_buffer_size()),
            privacy_log: config.privacy_log(),
            supports_padding,
            client_settings_pre_received,
        }),
        global_buffer,
        global_flows,
        idle_timeout(config.idle_timeout_seconds()),
        shutdown_rx,
        metrics,
    )
    .await
}

/// Validates server config, credentials, policy, and TLS / stealth key material.
pub fn check_config(config: &ServerConfig) -> Result<(), AnyError> {
    config.validate_network_endpoints()?;
    config.validate_limits()?;
    config.validate_sensitive_paths()?;
    let _credentials = config.credentials()?;
    let _policy_set = config.policy_set()?;
    if config.stealth_enabled() {
        let _stealth_key = config.load_stealth_private_key()?;
        let _ = load_server_tls_and_stealth_identity(config)?;
    } else {
        let tls_config = tls::server_config(&config.cert_path, &config.key_path)?;
        if config.quic_listen.is_some() {
            let _quic_config = quic::server_config_with_transport_params(
                tls_config,
                idle_timeout(config.idle_timeout_seconds()),
                config.quic_stream_receive_window(),
                config.quic_connection_receive_window(),
            )?;
        }
        tracing::warn!(
            event = "server.config.stealth_disabled",
            "stealth TLS 1.3 carrier is disabled: active probers can fingerprint \
             ALPN uk/1 and observe AUTH_CHALLENGE server timestamps; enable [stealth] \
             for browser-fingerprinted TLS 1.3 and transparent fallback"
        );
    }
    Ok(())
}

async fn complete_handshake<S>(
    stream: S,
    authentication: AuthenticationSnapshot,
    replay_cache: Arc<Mutex<ReplayCache>>,
    config: &ServerConfig,
) -> Result<HandshakeOutput, AnyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tls_acceptor = authentication
        .tls_acceptor
        .as_ref()
        .ok_or("TLS acceptor missing for non-stealth listener")?;
    let stream = tls_acceptor
        .accept(stream)
        .await
        .map_err(|err| phase_error("tls accept", HandshakeFailureReason::Tls, err))?;
    tls::verify_alpn(&stream)
        .map_err(|err| phase_error("tls alpn verify", HandshakeFailureReason::Tls, err))?;
    let exporter = tls::exporter(&stream)
        .map_err(|err| phase_error("tls exporter", HandshakeFailureReason::Tls, err))?;
    let (reader, writer) = tokio::io::split(stream);
    authenticate_carrier(
        Box::new(reader),
        Box::new(writer),
        exporter,
        None,
        authentication,
        replay_cache,
        config,
    )
    .await
}

async fn complete_stealth_handshake(
    stealth: Arc<StealthState>,
    snapshot: StealthIdentitySnapshot,
    admitted: AdmittedStealth,
    authentication: AuthenticationSnapshot,
    replay_cache: Arc<Mutex<ReplayCache>>,
    config: &ServerConfig,
) -> Result<HandshakeOutput, AnyError> {
    let provider =
        stealth.cert_provider_for_sni(&snapshot, admitted.client_hello.sni.as_deref())?;
    crate::stealth::apply_decoy_rtt_delay(&provider).await;
    let tls_stream = uk_stealth::accept_stealth_tls(
        admitted.tcp,
        &admitted.client_hello,
        admitted.trailing_wire,
        &admitted.auth_key,
        &provider,
    )
    .await
    .map_err(|err| phase_error("stealth tls accept", HandshakeFailureReason::Tls, err))?;
    let second_rtt_compensated = tls_stream.second_rtt_compensated();
    let exporter = tls_stream
        .export_keying_material(EXPORTER_LABEL_V3)
        .map_err(|err| phase_error("stealth tls exporter", HandshakeFailureReason::Tls, err))?;
    let (reader, writer) = tokio::io::split(tls_stream);
    let output = authenticate_stealth_v3_carrier(
        Box::new(reader),
        Box::new(writer),
        exporter,
        &admitted.matched_key_id,
        authentication,
        replay_cache,
        config,
    )
    .await?;
    // When the decoy had no post-ClientFinished NewSessionTicket records,
    // `accept_stealth_tls` did not apply 2nd-RTT compensation yet; apply it
    // once here (bounded by the outer handshake_timeout) immediately before
    // `write_v3_server_handshake_reply` sends `[AUTH_ACK, SETTINGS, PADDING]`.
    if !second_rtt_compensated {
        let _ = provider.apply_second_rtt_delay().await;
    }
    Ok(output)
}

/// Runs UK v3 client-speaks-first authentication + SETTINGS verification over
/// an established stealth TLS 1.3 stream.
#[allow(clippy::too_many_lines)]
async fn authenticate_stealth_v3_carrier(
    mut reader: BoxedCarrierReader,
    mut writer: BoxedCarrierWriter,
    exporter: Zeroizing<[u8; 32]>,
    expected_key_id: &[u8],
    authentication: AuthenticationSnapshot,
    replay_cache: Arc<Mutex<ReplayCache>>,
    config: &ServerConfig,
) -> Result<HandshakeOutput, AnyError> {
    let pre_auth_limits = FrameLimits {
        max_frame_size: config.max_pre_auth_bytes(),
    };
    let response_frame = match read_frame(&mut reader, pre_auth_limits).await {
        Ok(frame) => frame,
        Err(err) => {
            report_handshake_frame_io_error(&mut writer, &err).await;
            let reason = frame_io_failure_reason(&err);
            return Err(phase_error("read v3 auth response", reason, err));
        }
    };
    if let Err(err) = validate_connection_frame(&response_frame, FrameType::AuthResponse) {
        let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
        return Err(phase_error(
            "validate v3 auth response",
            HandshakeFailureReason::Protocol,
            err,
        ));
    }

    let mut response_payload = response_frame.payload;
    let response = match AuthResponseV3::decode(&mut response_payload) {
        Ok(response) => response,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
            return Err(phase_error(
                "decode v3 auth response",
                HandshakeFailureReason::Auth,
                err,
            ));
        }
    };
    let verify_now = try_unix_now().ok_or_else(|| {
        phase_error(
            "read system clock",
            HandshakeFailureReason::Auth,
            "system clock error",
        )
    })?;
    let credential = match verify_auth_response_v3_stateless(
        &authentication.credentials,
        &exporter,
        &response,
        verify_now,
        authentication.auth_skew,
    ) {
        Ok(cred) => cred,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
            return Err(phase_error(
                "verify v3 auth response",
                HandshakeFailureReason::Auth,
                err,
            ));
        }
    };
    // Bind the ClientHello short_id strictly to the authenticated key_id.
    if credential.key_id.len() != expected_key_id.len()
        || !bool::from(credential.key_id.as_slice().ct_eq(expected_key_id))
    {
        let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
        return Err(phase_error(
            "verify short_id key_id binding",
            HandshakeFailureReason::Auth,
            "short_id does not match authenticated credential",
        ));
    }
    let replay_result = {
        let mut cache = replay_cache.lock().await;
        cache.check_and_insert(*exporter, response.client_nonce)
    };
    if let Err(err) = replay_result {
        return match err {
            AuthError::ResourceLimit(_) => {
                let _ = write_connection_error(&mut writer, ErrorCode::ResourceLimit).await;
                Err(phase_error(
                    "v3 replay cache saturated",
                    HandshakeFailureReason::ResourceLimit,
                    err,
                ))
            }
            other => {
                let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
                Err(phase_error(
                    "verify v3 auth replay",
                    HandshakeFailureReason::Replay,
                    other,
                ))
            }
        };
    }
    let auth_ack = AuthAck::compute(&credential.secret, &exporter, &response.tag)
        .map_err(|err| phase_error("compute v3 auth ack", HandshakeFailureReason::Auth, err))?;
    let identity = AuthenticatedIdentity::from(credential);

    // Read coalesced client SETTINGS (discarding any optional PADDING frames).
    let settings_limits = FrameLimits {
        max_frame_size: config.max_frame_size(),
    };
    let mut padding_seen = 0_usize;
    let client_settings_frame = loop {
        let frame = match read_frame(&mut reader, settings_limits).await {
            Ok(frame) => frame,
            Err(err) => {
                report_handshake_frame_io_error(&mut writer, &err).await;
                let reason = frame_io_failure_reason(&err);
                return Err(phase_error("read v3 client settings", reason, err));
            }
        };
        if frame.header.frame_type == FrameType::Padding {
            if let Err(err) = validate_connection_frame(&frame, FrameType::Padding) {
                let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
                return Err(phase_error(
                    "validate v3 padding",
                    HandshakeFailureReason::Protocol,
                    err,
                ));
            }
            padding_seen += 1;
            if padding_seen > 4 {
                let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
                return Err(phase_error(
                    "v3 padding flood",
                    HandshakeFailureReason::Protocol,
                    "too many pre-settings padding frames",
                ));
            }
            continue;
        }
        break frame;
    };
    if let Err(err) = validate_connection_frame(&client_settings_frame, FrameType::Settings) {
        let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
        return Err(phase_error(
            "validate v3 client settings",
            HandshakeFailureReason::Protocol,
            err,
        ));
    }
    let mut settings_payload = client_settings_frame.payload;
    let settings = match Settings::decode(&mut settings_payload) {
        Ok(settings) => settings,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
            return Err(phase_error(
                "decode v3 client settings",
                HandshakeFailureReason::Protocol,
                err,
            ));
        }
    };
    let negotiated = match settings.negotiated_v3_0() {
        Ok(n) => n,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
            return Err(phase_error(
                "negotiate v3 client settings",
                HandshakeFailureReason::Protocol,
                err,
            ));
        }
    };

    info!(
        event = "auth.success",
        protocol = "v3",
        key_id_hex = %hex_encode(&identity.key_id),
        security_generation = authentication.generation
    );

    Ok(HandshakeOutput {
        reader,
        writer,
        datagrams: None,
        identity,
        v3_auth_ack: Some(auth_ack),
        supports_padding: negotiated.supports_padding,
        client_settings_pre_received: true,
        peer_max_frame_size: Some(negotiated.max_frame_size),
        peer_supports_udp_stream_fallback: negotiated.supports_udp_stream_fallback,
    })
}

async fn send_auth_challenge<W>(writer: &mut W, now: u64) -> Result<AuthChallenge, AnyError>
where
    W: AsyncWrite + Unpin,
{
    let challenge = AuthChallenge::generate(now);
    let mut payload = BytesMut::new();
    challenge
        .encode(&mut payload)
        .map_err(|err| phase_error("encode auth challenge", HandshakeFailureReason::Auth, err))?;
    let challenge_frame =
        Frame::new(FrameType::AuthChallenge, 0, 0, payload.freeze()).map_err(|err| {
            phase_error(
                "build auth challenge frame",
                HandshakeFailureReason::Auth,
                err,
            )
        })?;
    write_frame(writer, &challenge_frame).await.map_err(|err| {
        let reason = frame_io_failure_reason(&err);
        phase_error("write auth challenge", reason, err)
    })?;
    Ok(challenge)
}

/// Runs the UK challenge-response authentication over an established,
/// ALPN-verified carrier. This is carrier-neutral: the TLS/TCP and QUIC
/// acceptors both establish their transport, derive the exporter binding, and
/// then delegate the identical frame exchange to this function.
pub(crate) async fn authenticate_carrier(
    reader: BoxedCarrierReader,
    writer: BoxedCarrierWriter,
    exporter: [u8; 32],
    datagrams: Option<BoxedDatagramChannel>,
    authentication: AuthenticationSnapshot,
    replay_cache: Arc<Mutex<ReplayCache>>,
    config: &ServerConfig,
) -> Result<HandshakeOutput, AnyError> {
    let (reader, writer, datagrams, identity) = authenticate_carrier_inner(
        reader,
        writer,
        exporter,
        datagrams,
        authentication,
        replay_cache,
        config,
    )
    .await?;
    Ok(HandshakeOutput {
        reader,
        writer,
        datagrams,
        identity,
        v3_auth_ack: None,
        supports_padding: false,
        client_settings_pre_received: false,
        peer_max_frame_size: None,
        peer_supports_udp_stream_fallback: true,
    })
}

async fn authenticate_carrier_inner<R, W>(
    mut reader: R,
    mut writer: W,
    exporter: [u8; 32],
    datagrams: Option<BoxedDatagramChannel>,
    authentication: AuthenticationSnapshot,
    replay_cache: Arc<Mutex<ReplayCache>>,
    config: &ServerConfig,
) -> Result<(R, W, Option<BoxedDatagramChannel>, AuthenticatedIdentity), AnyError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    // Refuse to authenticate rather than stamping the challenge with a
    // placeholder: every downstream check (credential validity windows, skew
    // bounds, replay expiry) is only meaningful against a real clock.
    let now = try_unix_now().ok_or_else(|| {
        phase_error(
            "read system clock",
            HandshakeFailureReason::Auth,
            "system clock is before the Unix epoch",
        )
    })?;
    let challenge = send_auth_challenge(&mut writer, now).await?;

    let response_frame = match read_frame(
        &mut reader,
        FrameLimits {
            max_frame_size: config.max_pre_auth_bytes(),
        },
    )
    .await
    {
        Ok(frame) => frame,
        Err(err) => {
            report_handshake_frame_io_error(&mut writer, &err).await;
            let reason = frame_io_failure_reason(&err);
            return Err(phase_error("read auth response", reason, err));
        }
    };

    if let Err(err) = validate_connection_frame(&response_frame, FrameType::AuthResponse) {
        let _ = write_connection_error(&mut writer, ErrorCode::Protocol).await;
        return Err(phase_error(
            "validate auth response",
            HandshakeFailureReason::Protocol,
            err,
        ));
    }

    let mut response_payload = response_frame.payload;
    let response = match AuthResponse::decode(&mut response_payload) {
        Ok(response) => response,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
            return Err(phase_error(
                "decode auth response",
                HandshakeFailureReason::Auth,
                err,
            ));
        }
    };
    let verify_now = try_unix_now().ok_or_else(|| {
        phase_error(
            "read system clock",
            HandshakeFailureReason::Auth,
            "system clock error",
        )
    })?;
    let identity = match verify_auth_response_identity_stateless(
        &authentication.credentials,
        &exporter,
        &challenge,
        &response,
        verify_now,
        authentication.auth_skew,
    ) {
        Ok(identity) => identity,
        Err(err) => {
            let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
            return Err(phase_error(
                "verify auth response",
                HandshakeFailureReason::Auth,
                err,
            ));
        }
    };

    let replay_result = {
        let mut replay_cache = replay_cache.lock().await;
        replay_cache.check_and_insert(challenge.server_nonce, response.client_nonce)
    };
    if let Err(err) = replay_result {
        return match err {
            AuthError::ResourceLimit(_) => {
                let _ = write_connection_error(&mut writer, ErrorCode::ResourceLimit).await;
                Err(phase_error(
                    "auth replay cache saturated",
                    HandshakeFailureReason::ResourceLimit,
                    err,
                ))
            }
            other => {
                let _ = write_connection_error(&mut writer, ErrorCode::AuthFailed).await;
                Err(phase_error(
                    "verify auth response replay",
                    // A distinct bucket from `Auth`: replay rejections mean a captured
                    // response came back, not that a credential guess failed. The
                    // wire behavior is identical (fail closed, count into the limiter).
                    HandshakeFailureReason::Replay,
                    other,
                ))
            }
        };
    }

    info!(
        event = "auth.success",
        key_id_hex = %hex_encode(&identity.key_id),
        security_generation = authentication.generation
    );

    Ok((reader, writer, datagrams, identity))
}

async fn write_v3_server_handshake_reply<W>(
    stream: &mut W,
    config: &ServerConfig,
    supports_udp_datagram: bool,
    supports_padding: bool,
    auth_ack: AuthAck,
) -> Result<(), AnyError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut ack_payload = BytesMut::with_capacity(32);
    auth_ack.encode(&mut ack_payload);
    let ack_frame = Frame::new(FrameType::AuthAck, 0, 0, ack_payload.freeze()).map_err(|err| {
        phase_error(
            "build v3 auth ack frame",
            HandshakeFailureReason::Other,
            err,
        )
    })?;

    let mut settings = server_settings(config, supports_udp_datagram);
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
    settings.set(SettingKey::SupportsPadding, u64::from(supports_padding));
    let mut settings_payload = BytesMut::new();
    settings.encode(&mut settings_payload).map_err(|err| {
        phase_error(
            "encode v3 server settings",
            HandshakeFailureReason::Other,
            err,
        )
    })?;
    let settings_frame =
        Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).map_err(|err| {
            phase_error(
                "build v3 server settings frame",
                HandshakeFailureReason::Other,
                err,
            )
        })?;

    if supports_padding {
        let pad_frame =
            random_padding_frame(64, 256, || rand::thread_rng().next_u64()).map_err(|err| {
                phase_error("build v3 padding frame", HandshakeFailureReason::Other, err)
            })?;
        write_frames(stream, &[ack_frame, settings_frame, pad_frame])
            .await
            .map_err(|err| {
                let reason = frame_io_failure_reason(&err);
                phase_error("write v3 server handshake reply", reason, err)
            })?;
    } else {
        write_frames(stream, &[ack_frame, settings_frame])
            .await
            .map_err(|err| {
                let reason = frame_io_failure_reason(&err);
                phase_error("write v3 server handshake reply", reason, err)
            })?;
    }
    Ok(())
}

async fn write_server_settings<W>(
    stream: &mut W,
    config: &ServerConfig,
    supports_udp_datagram: bool,
) -> Result<(), AnyError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let settings = server_settings(config, supports_udp_datagram);
    let mut settings_payload = BytesMut::new();
    settings
        .encode(&mut settings_payload)
        .map_err(|err| phase_error("encode server settings", HandshakeFailureReason::Other, err))?;
    let settings_frame =
        Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).map_err(|err| {
            phase_error(
                "build server settings frame",
                HandshakeFailureReason::Other,
                err,
            )
        })?;
    write_frame(stream, &settings_frame).await.map_err(|err| {
        let reason = frame_io_failure_reason(&err);
        phase_error("write server settings", reason, err)
    })?;
    Ok(())
}

const CARRIER_ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

fn reject_over_limit_session_timeout(write_timeout: Option<Duration>) -> Duration {
    write_timeout.map_or(CARRIER_ERROR_WRITE_TIMEOUT, |timeout| {
        timeout.min(CARRIER_ERROR_WRITE_TIMEOUT)
    })
}

async fn reject_over_limit_session(
    carrier_writer: &mut BoxedCarrierWriter,
    write_timeout: Option<Duration>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let mut shutdown_watch = shutdown_rx.clone();
    let wait_shutdown = async {
        if *shutdown_watch.borrow() {
            return;
        }
        while let Ok(()) = shutdown_watch.changed().await {
            if *shutdown_watch.borrow() {
                return;
            }
        }
    };
    let reject_session = async {
        let _ = write_connection_error(carrier_writer, ErrorCode::ResourceLimit).await;
        let _ = carrier_writer.shutdown().await;
    };
    let reject_timeout = reject_over_limit_session_timeout(write_timeout);
    tokio::pin!(reject_session);
    tokio::pin!(wait_shutdown);
    tokio::select! {
        () = &mut reject_session => {}
        () = &mut wait_shutdown => {}
        () = tokio::time::sleep(reject_timeout) => {}
    }
}

async fn write_connection_error<W>(stream: &mut W, code: ErrorCode) -> Result<(), AnyError>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let frame = connection_error_frame(code)?;
    time::timeout(CARRIER_ERROR_WRITE_TIMEOUT, write_frame(stream, &frame)).await??;
    Ok(())
}

async fn report_handshake_frame_io_error<W>(stream: &mut W, error: &FrameIoError)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    if let FrameIoError::Protocol(error) = error {
        let _ = write_connection_error(stream, ErrorCode::from_protocol_error(error)).await;
    }
}

fn connection_error_frame(code: ErrorCode) -> Result<Frame, AnyError> {
    let mut payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut payload)?;
    Ok(Frame::new(FrameType::Error, 0, 0, payload.freeze())?)
}

fn server_settings(config: &ServerConfig, supports_udp_datagram: bool) -> Settings {
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, config.max_frame_size());
    settings.set(SettingKey::MaxStreams, config.max_streams());
    settings.set(SettingKey::MaxUdpFlows, config.max_udp_flows());
    settings.set(
        SettingKey::SupportsUdpDatagram,
        u64::from(supports_udp_datagram && config.max_udp_flows() != 0),
    );
    settings.set(
        SettingKey::SupportsUdpStreamFallback,
        u64::from(config.max_udp_flows() != 0),
    );
    settings.set(
        SettingKey::IdleTimeoutSeconds,
        config.idle_timeout_seconds(),
    );
    settings
}

fn idle_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn handshake_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn target_connect_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn tcp_half_close_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

/// Enables TCP keepalive on an accepted carrier.
///
/// A peer that disappears without closing (power loss, a NAT dropping the
/// mapping) leaves a half-open connection that reads never complete on, so the
/// session and its slot are otherwise held until `idle_timeout_seconds` — five
/// minutes by default. Keepalive turns that into a transport-level error. This
/// is best-effort: a socket that rejects the option is still usable, so a
/// failure is logged rather than failing the connection.
fn apply_tcp_keepalive(tcp: &TcpStream, seconds: u64, peer: SocketAddr, privacy_log: bool) {
    if seconds == 0 {
        return;
    }
    let idle = Duration::from_secs(seconds);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(idle)
        .with_interval(idle);
    if let Err(err) = socket2::SockRef::from(tcp).set_tcp_keepalive(&keepalive) {
        debug!(
            event = "server.tcp.keepalive_error",
            peer = %format_peer_for_log(peer, privacy_log),
            error = %err
        );
    }
}

fn carrier_write_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn udp_flow_idle_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn listener_shutdown_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

fn phase_error<E>(
    phase: &'static str,
    failure_reason: HandshakeFailureReason,
    source: E,
) -> AnyError
where
    E: Into<AnyError>,
{
    Box::new(HandshakePhaseError {
        phase,
        failure_reason,
        source: source.into(),
    })
}

fn handshake_failure_reason(error: &AnyError) -> HandshakeFailureReason {
    let mut current = Some(error.as_ref() as &(dyn Error + 'static));
    while let Some(source) = current {
        if let Some(error) = source.downcast_ref::<HandshakePhaseError>() {
            return error.failure_reason;
        }
        current = source.source();
    }
    if let Some(error) = find_frame_io_error(error.as_ref()) {
        return frame_io_failure_reason(error);
    }
    if find_io_error(error.as_ref()).is_some() {
        return HandshakeFailureReason::Io;
    }
    HandshakeFailureReason::Other
}

fn frame_io_failure_reason(error: &FrameIoError) -> HandshakeFailureReason {
    match error {
        FrameIoError::Protocol(_) => HandshakeFailureReason::Protocol,
        FrameIoError::Closed | FrameIoError::Io(_) => HandshakeFailureReason::Io,
    }
}

fn find_frame_io_error<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a FrameIoError> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<FrameIoError>() {
            return Some(error);
        }
        current = error.source();
    }
    None
}

fn is_clean_tls_handshake_disconnect(error: &AnyError) -> bool {
    find_io_error(error.as_ref()).is_some_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::NotConnected
        ) || is_tls_handshake_eof(error)
    }) || error.to_string() == TLS_HANDSHAKE_EOF_MESSAGE
}

fn find_io_error<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a io::Error> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Some(error);
        }
        current = error.source();
    }
    None
}

/// Message of the `io::Error` produced when a client disconnects mid-TLS-handshake.
///
/// This string is produced by the TLS stack (tokio-rustls maps a peer EOF
/// during the handshake to `io::ErrorKind::UnexpectedEof` with this message;
/// see `tokio_rustls::common`), not by this crate, so it cannot be matched by
/// type alone — and it can also arrive re-wrapped as a plain string through
/// error conversions. It is centralized here so the dependency on the exact
/// wording lives in exactly one place; if a tokio-rustls upgrade changes the
/// wording, only this constant needs updating (the
/// `classifies_clean_tls_handshake_disconnects` test pins it).
const TLS_HANDSHAKE_EOF_MESSAGE: &str = "tls handshake eof";

fn is_tls_handshake_eof(error: &io::Error) -> bool {
    error.to_string() == TLS_HANDSHAKE_EOF_MESSAGE
}

fn usize_limit(name: &str, value: u64) -> Result<usize, AnyError> {
    usize::try_from(value).map_err(|_| format!("{name} is too large for this platform").into())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CredentialConfig, LimitConfig};
    use crate::security::test_tls_acceptor;

    /// Keepalive must actually reach the socket — a silent no-op would leave
    /// half-open sessions holding their slot until the idle timeout.
    #[tokio::test]
    async fn applies_tcp_keepalive_to_accepted_carriers() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(addr).await });
        let (accepted, peer) = listener.accept().await.unwrap();
        let _client = client.await.unwrap().unwrap();

        assert!(!socket2::SockRef::from(&accepted).keepalive().unwrap());
        apply_tcp_keepalive(&accepted, 42, peer, true);
        assert!(socket2::SockRef::from(&accepted).keepalive().unwrap());
    }

    #[tokio::test]
    async fn zero_disables_tcp_keepalive() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move { TcpStream::connect(addr).await });
        let (accepted, peer) = listener.accept().await.unwrap();
        let _client = client.await.unwrap().unwrap();

        apply_tcp_keepalive(&accepted, 0, peer, true);

        assert!(!socket2::SockRef::from(&accepted).keepalive().unwrap());
    }

    #[test]
    fn privacy_log_redacts_peer_ip_and_correlates_same_ip() {
        let peer_a: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let peer_a_other_port: SocketAddr = "203.0.113.42:12345".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.7:443".parse().unwrap();

        let redacted_a1 = format_peer_for_log(peer_a, true);
        let redacted_a2 = format_peer_for_log(peer_a_other_port, true);
        let redacted_b = format_peer_for_log(peer_b, true);

        assert!(redacted_a1.starts_with("peer:"));
        assert_eq!(redacted_a1.len(), "peer:".len() + 12);
        assert!(!redacted_a1.contains("203.0.113.42"));
        assert!(!redacted_a1.contains("54321"));
        assert_eq!(redacted_a1, redacted_a2);
        assert_ne!(redacted_a1, redacted_b);
        assert_eq!(format_peer_for_log(peer_a, false), "203.0.113.42:54321");
    }

    pub(super) fn minimal_config() -> ServerConfig {
        ServerConfig {
            listen: "127.0.0.1:1".to_owned(),
            quic_listen: None,
            observability_listen: None,
            cert_path: "cert.pem".to_owned(),
            key_path: "key.pem".to_owned(),
            auth_skew_seconds: None,
            limits: None,
            policy_path: None,
            credentials: vec![CredentialConfig {
                key_id: "client".to_owned(),
                secret: "0123456789abcdef0123456789abcdef".to_owned(),
                short_id: None,
                status: Some("active".to_owned()),
                not_before: None,
                not_after: None,
                policy_group: None,
            }],
            stealth: None,
            privacy_log: None,
        }
    }

    #[test]
    fn server_settings_are_negotiable_by_clients() {
        let mut config = minimal_config();
        config.limits = None;
        assert!(server_settings(&config, false).negotiated_v1_0().is_ok());

        config.limits = Some(LimitConfig {
            max_streams: Some(uk_proto::MAX_NEGOTIATED_FLOWS),
            max_udp_flows: Some(uk_proto::MAX_NEGOTIATED_FLOWS),
            idle_timeout_seconds: Some(uk_proto::MAX_NEGOTIATED_IDLE_TIMEOUT_SECONDS),
            ..LimitConfig::default()
        });
        assert!(server_settings(&config, true).negotiated_v1_0().is_ok());

        config.limits = Some(LimitConfig {
            max_streams: Some(1),
            max_udp_flows: Some(0),
            idle_timeout_seconds: Some(0),
            ..LimitConfig::default()
        });
        assert!(server_settings(&config, false).negotiated_v1_0().is_ok());
    }

    #[test]
    fn server_settings_include_protocol_and_limits() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_frame_size: Some(32_768),
            max_streams: Some(17),
            max_udp_flows: Some(11),
            idle_timeout_seconds: Some(42),
            ..LimitConfig::default()
        });

        let settings = server_settings(&config, false);

        assert_eq!(
            settings.get(SettingKey::ProtocolRevision),
            Some(PROTOCOL_REVISION_V1_0)
        );
        assert_eq!(settings.get(SettingKey::MaxFrameSize), Some(32_768));
        assert_eq!(settings.get(SettingKey::MaxStreams), Some(17));
        assert_eq!(settings.get(SettingKey::MaxUdpFlows), Some(11));
        assert_eq!(settings.get(SettingKey::SupportsUdpDatagram), Some(0));
        assert_eq!(settings.get(SettingKey::SupportsUdpStreamFallback), Some(1));
        assert_eq!(settings.get(SettingKey::IdleTimeoutSeconds), Some(42));
    }

    #[test]
    fn server_settings_advertise_udp_datagram_on_quic_sessions() {
        let config = minimal_config();

        let settings = server_settings(&config, true);

        assert_eq!(settings.get(SettingKey::SupportsUdpDatagram), Some(1));
    }

    #[test]
    fn server_settings_withhold_udp_datagram_without_udp_flows() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_udp_flows: Some(0),
            ..LimitConfig::default()
        });

        let settings = server_settings(&config, true);

        assert_eq!(settings.get(SettingKey::SupportsUdpDatagram), Some(0));
    }

    #[test]
    fn runtime_credentials_remove_secrets_from_server_config() {
        let mut config = minimal_config();

        let credentials = take_runtime_credentials(&mut config).unwrap();

        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].key_id, b"client");
        assert!(config.credentials.is_empty());
    }

    #[test]
    fn invalid_runtime_credentials_still_clear_server_config_secrets() {
        let mut config = minimal_config();
        config.credentials[0].secret = "too-short".to_owned();

        assert_eq!(
            take_runtime_credentials(&mut config),
            Err(uk_auth::AuthError::SecretTooShort)
        );
        assert!(config.credentials.is_empty());
    }

    #[test]
    fn security_reload_rejects_static_runtime_changes() {
        let current = minimal_config();
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            current.credentials().unwrap(),
            None,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );
        let mut candidate = current.clone();
        candidate.listen = "127.0.0.1:2".to_owned();

        let error = apply_security_reload(&current, &security, None, None, candidate)
            .unwrap_err()
            .to_string();

        assert!(error.contains("listen"));
        assert!(error.contains("requires a restart"));
        assert_eq!(security.generation(), 1);
    }

    #[test]
    fn security_reload_failure_preserves_current_generation() {
        let current = minimal_config();
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            current.credentials().unwrap(),
            None,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );
        let mut candidate = current.clone();
        candidate.credentials[0].secret = "too-short".to_owned();

        assert!(apply_security_reload(&current, &security, None, None, candidate).is_err());
        assert_eq!(security.generation(), 1);
        assert_eq!(
            security.authentication_snapshot().credentials[0].key_id,
            b"client"
        );
    }

    #[test]
    fn security_reload_rejects_invalid_endpoints_and_limits() {
        let current = minimal_config();
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            current.credentials().unwrap(),
            None,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );

        // Invalid observability bind address
        let mut candidate = current.clone();
        candidate.observability_listen = Some("0.0.0.0:9090".to_owned());
        assert!(apply_security_reload(&current, &security, None, None, candidate).is_err());
        assert_eq!(security.generation(), 1);

        // Invalid reloadable auth_skew_seconds (0 is rejected by validate_limits)
        let mut candidate = current.clone();
        candidate.auth_skew_seconds = Some(0);
        assert!(apply_security_reload(&current, &security, None, None, candidate).is_err());
        assert_eq!(security.generation(), 1);
        assert_eq!(
            security.authentication_snapshot().auth_skew,
            Duration::from_secs(30)
        );

        // Invalid reloadable auth_skew_seconds (2 * 200 > 300s replay cache window)
        let mut candidate = current.clone();
        candidate.auth_skew_seconds = Some(200);
        assert!(apply_security_reload(&current, &security, None, None, candidate).is_err());
        assert_eq!(security.generation(), 1);
        assert_eq!(
            security.authentication_snapshot().auth_skew,
            Duration::from_secs(30)
        );
    }

    #[tokio::test]
    async fn handle_reload_request_load_failure_increments_metric() {
        let current = minimal_config();
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            current.credentials().unwrap(),
            None,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );
        let metrics = ServerMetrics::default();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (response, rx) = oneshot::channel();
        let request = ServerReloadRequest {
            config: Err("disk read failed".to_string()),
            response,
        };

        handle_reload_request(
            &current,
            &security,
            None,
            None,
            &metrics,
            &shutdown_rx,
            request,
        )
        .await;

        let result = rx.await.unwrap();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "disk read failed");
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_config_reload_failures_total 1")
        );
        assert_eq!(security.generation(), 1);
    }

    #[test]
    fn security_reload_accepts_equivalent_effective_limits() {
        let current = minimal_config();
        let mut candidate = current.clone();
        candidate.limits = Some(LimitConfig {
            max_sessions: Some(current.max_sessions()),
            ..LimitConfig::default()
        });

        assert!(ensure_reload_compatible(&current, &candidate).is_ok());
    }

    #[test]
    fn security_reload_rejects_relay_buffer_size_changes() {
        let current = minimal_config();
        let mut candidate = current.clone();
        candidate.limits = Some(LimitConfig {
            relay_buffer_size: Some(32 * 1024),
            ..LimitConfig::default()
        });

        let error = ensure_reload_compatible(&current, &candidate)
            .unwrap_err()
            .to_string();
        assert!(error.contains("relay_buffer_size"));
        assert!(error.contains("requires a restart"));
    }

    #[test]
    fn security_reload_rejects_auth_rate_limit_changes() {
        let current = minimal_config();
        let mut candidate = current.clone();
        candidate.limits = Some(LimitConfig {
            auth_rate_limit_failures: Some(10),
            ..LimitConfig::default()
        });

        let error = ensure_reload_compatible(&current, &candidate)
            .unwrap_err()
            .to_string();
        assert!(error.contains("auth_rate_limit_failures"));
        assert!(error.contains("requires a restart"));
    }

    #[test]
    fn security_reload_rejects_quic_receive_window_changes() {
        let current = minimal_config();
        let mut candidate_stream = current.clone();
        candidate_stream.limits = Some(LimitConfig {
            quic_stream_receive_window: Some(2 * 1024 * 1024),
            quic_connection_receive_window: Some(2 * 1024 * 1024),
            ..LimitConfig::default()
        });

        let error = ensure_reload_compatible(&current, &candidate_stream)
            .unwrap_err()
            .to_string();
        assert!(error.contains("quic_stream_receive_window"));
        assert!(error.contains("requires a restart"));

        let mut candidate_conn = current.clone();
        candidate_conn.limits = Some(LimitConfig {
            quic_connection_receive_window: Some(4 * 1024 * 1024),
            ..LimitConfig::default()
        });
        let error = ensure_reload_compatible(&current, &candidate_conn)
            .unwrap_err()
            .to_string();
        assert!(error.contains("quic_connection_receive_window"));
        assert!(error.contains("requires a restart"));
    }

    #[test]
    fn server_settings_disable_udp_stream_fallback_without_udp_flows() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_udp_flows: Some(0),
            ..LimitConfig::default()
        });

        let settings = server_settings(&config, false);

        assert_eq!(settings.get(SettingKey::MaxUdpFlows), Some(0));
        assert_eq!(settings.get(SettingKey::SupportsUdpStreamFallback), Some(0));
    }

    #[test]
    fn connection_error_frame_encodes_error_code() {
        let frame = connection_error_frame(ErrorCode::AuthFailed).unwrap();

        assert_eq!(frame.header.frame_type, FrameType::Error);
        assert_eq!(frame.header.id, 0);
        let mut payload = frame.payload;
        assert_eq!(
            ErrorPayload::decode(&mut payload).unwrap().code,
            ErrorCode::AuthFailed
        );
    }

    #[test]
    fn hex_encode_keeps_opaque_key_ids_log_safe() {
        assert_eq!(hex_encode(b"client"), "636c69656e74");
        assert_eq!(hex_encode(&[0x00, 0x1f, 0x7f, 0x80, 0xff]), "001f7f80ff");
    }

    #[test]
    fn listener_accept_backoff_grows_caps_and_resets() {
        let mut backoff = ListenerAcceptBackoff::default();

        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(20));
        assert_eq!(backoff.next_delay(), Duration::from_millis(40));
        for _ in 0..16 {
            let delay = backoff.next_delay();
            assert!(delay <= Duration::from_secs(1));
        }
        assert_eq!(backoff.next_delay(), Duration::from_secs(1));

        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }

    #[test]
    fn classifies_clean_tls_handshake_disconnects() {
        // Pin the exact rustls wording: if a dependency upgrade changes it,
        // this test fails loudly instead of the classifier silently
        // misclassifying handshake EOFs as handshake failures.
        assert_eq!(TLS_HANDSHAKE_EOF_MESSAGE, "tls handshake eof");
        let unexpected_eof: AnyError =
            io::Error::new(io::ErrorKind::UnexpectedEof, "client closed").into();
        let connection_reset: AnyError =
            io::Error::new(io::ErrorKind::ConnectionReset, "client reset").into();
        let broken_pipe: AnyError =
            io::Error::new(io::ErrorKind::BrokenPipe, "client pipe closed").into();
        let not_connected: AnyError =
            io::Error::new(io::ErrorKind::NotConnected, "client gone").into();
        let rustls_eof: AnyError =
            io::Error::new(io::ErrorKind::UnexpectedEof, TLS_HANDSHAKE_EOF_MESSAGE).into();
        // The same message re-wrapped as a plain string (e.g. through error
        // conversions that lose the io::Error): only the string comparison
        // catches this one.
        let rewrapped_eof: AnyError = io::Error::other(TLS_HANDSHAKE_EOF_MESSAGE).into();
        let protocol_error: AnyError =
            io::Error::new(io::ErrorKind::InvalidData, "invalid certificate").into();

        assert!(is_clean_tls_handshake_disconnect(&unexpected_eof));
        assert!(is_clean_tls_handshake_disconnect(&connection_reset));
        assert!(is_clean_tls_handshake_disconnect(&broken_pipe));
        assert!(is_clean_tls_handshake_disconnect(&not_connected));
        assert!(is_clean_tls_handshake_disconnect(&rustls_eof));
        assert!(is_clean_tls_handshake_disconnect(&rewrapped_eof));
        assert!(!is_clean_tls_handshake_disconnect(&protocol_error));
    }

    #[test]
    fn handshake_phase_error_reports_phase_and_source() {
        let error = phase_error("tls accept", HandshakeFailureReason::Tls, "client closed");

        assert_eq!(error.to_string(), "tls accept failed: client closed");
        assert!(error.source().is_some());
        assert_eq!(
            handshake_failure_reason(&error),
            HandshakeFailureReason::Tls
        );
    }

    #[test]
    fn classifies_clean_disconnects_through_handshake_phase_error() {
        let error = phase_error(
            "tls accept",
            HandshakeFailureReason::Tls,
            io::Error::new(io::ErrorKind::UnexpectedEof, "client closed"),
        );

        assert!(is_clean_tls_handshake_disconnect(&error));
    }

    #[test]
    fn classifies_unwrapped_frame_and_io_failures() {
        let closed: AnyError = Box::new(FrameIoError::Closed);
        let io: AnyError = io::Error::new(io::ErrorKind::ConnectionReset, "reset").into();

        assert_eq!(
            handshake_failure_reason(&closed),
            HandshakeFailureReason::Io
        );
        assert_eq!(handshake_failure_reason(&io), HandshakeFailureReason::Io);
    }

    #[tokio::test]
    async fn server_shutdown_timeout_aborts_pending_connection_tasks() {
        let mut connections = JoinSet::new();
        connections.spawn(std::future::pending::<()>());

        tokio::time::timeout(
            Duration::from_secs(1),
            drain_connection_tasks(
                &mut connections,
                shutdown_deadline(Some(Duration::from_millis(10))),
            ),
        )
        .await
        .unwrap();

        assert!(connections.is_empty());
    }

    #[tokio::test]
    async fn server_shutdown_drain_waits_for_completed_connection_tasks() {
        let mut connections = JoinSet::new();
        connections.spawn(async {});

        drain_connection_tasks(
            &mut connections,
            shutdown_deadline(Some(Duration::from_secs(1))),
        )
        .await;

        assert!(connections.is_empty());
    }

    #[tokio::test]
    async fn server_shutdown_deadline_in_past_aborts_without_waiting() {
        let mut connections = JoinSet::new();
        connections.spawn(std::future::pending::<()>());

        // The shared deadline may already be exhausted when the listener
        // reaches the rejoin (sessions drained against it internally); the
        // rejoin must abort immediately rather than granting more time.
        let past = time::Instant::now() - Duration::from_secs(1);
        tokio::time::timeout(
            Duration::from_secs(1),
            drain_connection_tasks(&mut connections, Some(past)),
        )
        .await
        .unwrap();

        assert!(connections.is_empty());
    }

    #[tokio::test]
    async fn connection_rejected_before_handshake_when_session_permits_exhausted() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_sock, peer) = listener.accept().await.unwrap();

        let config = Arc::new(minimal_config());
        let metrics = Arc::new(ServerMetrics::default());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let session_permits = Arc::new(Semaphore::new(0));
        let handshake_permits = Arc::new(Semaphore::new(10));
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig::default(),
        ));
        let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60))));

        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );

        let runtime = ConnectionRuntime {
            security,
            replay_cache,
            session_permits,
            config,
            handshake_permits: Arc::clone(&handshake_permits),
            pre_admission: Arc::new(admission::PreAdmissionLimiter::new(256, 32)),
            auth_rate_limiter,
            max_sessions: 0,
            max_handshakes: 10,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: None,
        };

        let mut connections = JoinSet::new();
        runtime.spawn_accepted(&mut connections, server_sock, peer, shutdown_rx);

        assert!(
            connections.is_empty(),
            "task should not be spawned when session permits are exhausted"
        );
        assert_eq!(
            handshake_permits.available_permits(),
            10,
            "handshake permit should not be acquired"
        );
        let mut client_sock = client_sock;
        let mut buf = [0u8; 16];
        let n = client_sock.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "connection should be closed immediately");
    }

    #[tokio::test]
    async fn handshake_timestamp_freshness_accepts_legitimate_latency() {
        use uk_proto::FrameReader;

        let (client_transport, server_transport) = tokio::io::duplex(65536);
        let (server_reader, server_writer) = tokio::io::split(server_transport);
        let (client_reader, mut client_writer) = tokio::io::split(client_transport);

        let exporter = [7u8; 32];
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();

        let authentication = AuthenticationSnapshot {
            generation: 1,
            tls_acceptor: Some(test_tls_acceptor()),
            credentials: Arc::new(vec![cred.clone()]),
            stealth: None,
            own_cert_status: crate::security::OwnCertStatusHandle::default(),
            auth_skew: Duration::from_secs(5),
        };
        let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60))));
        let config = minimal_config();

        let server_task = tokio::spawn(async move {
            authenticate_carrier(
                Box::new(server_reader),
                Box::new(server_writer),
                exporter,
                None,
                authentication,
                replay_cache,
                &config,
            )
            .await
        });

        let mut client_frame_reader =
            FrameReader::new(Box::pin(client_reader), FrameLimits::default());
        let challenge_frame = client_frame_reader.read_frame().await.unwrap();
        assert_eq!(challenge_frame.header.frame_type, FrameType::AuthChallenge);

        let mut payload = challenge_frame.payload;
        let challenge = AuthChallenge::decode(&mut payload).unwrap();

        let client_now = uk_auth::unix_now();
        let response = AuthResponse::for_challenge(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef",
            &exporter,
            &challenge,
            client_now,
            vec![],
        )
        .unwrap();

        let mut resp_payload = BytesMut::new();
        response.encode(&mut resp_payload).unwrap();
        let resp_frame = Frame::new(FrameType::AuthResponse, 0, 0, resp_payload.freeze()).unwrap();
        write_frame(&mut client_writer, &resp_frame).await.unwrap();

        let server_result = server_task.await.unwrap();
        assert!(
            server_result.is_ok(),
            "authentication within auth_skew should succeed"
        );
        let completed = server_result.unwrap();
        assert_eq!(completed.identity.key_id, b"client");
    }

    #[tokio::test]
    async fn handshake_timestamp_freshness_rejects_expired_challenge() {
        use uk_proto::FrameReader;

        let (client_transport, server_transport) = tokio::io::duplex(65536);
        let (server_reader, server_writer) = tokio::io::split(server_transport);
        let (client_reader, mut client_writer) = tokio::io::split(client_transport);

        let exporter = [7u8; 32];
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();

        let authentication = AuthenticationSnapshot {
            generation: 1,
            tls_acceptor: Some(test_tls_acceptor()),
            credentials: Arc::new(vec![cred.clone()]),
            stealth: None,
            own_cert_status: crate::security::OwnCertStatusHandle::default(),
            auth_skew: Duration::from_secs(1),
        };
        let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60))));
        let config = minimal_config();

        let server_task = tokio::spawn(async move {
            authenticate_carrier(
                Box::new(server_reader),
                Box::new(server_writer),
                exporter,
                None,
                authentication,
                replay_cache,
                &config,
            )
            .await
        });

        let mut client_frame_reader =
            FrameReader::new(Box::pin(client_reader), FrameLimits::default());
        let challenge_frame = client_frame_reader.read_frame().await.unwrap();
        assert_eq!(challenge_frame.header.frame_type, FrameType::AuthChallenge);

        let mut payload = challenge_frame.payload;
        let challenge = AuthChallenge::decode(&mut payload).unwrap();

        // Sleep 2100ms so challenge expires relative to server arrival time (> 1s skew)
        tokio::time::sleep(Duration::from_millis(2100)).await;

        let client_now = uk_auth::unix_now();
        let response = AuthResponse::for_challenge(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef",
            &exporter,
            &challenge,
            client_now,
            vec![],
        )
        .unwrap();

        let mut resp_payload = BytesMut::new();
        response.encode(&mut resp_payload).unwrap();
        let resp_frame = Frame::new(FrameType::AuthResponse, 0, 0, resp_payload.freeze()).unwrap();
        write_frame(&mut client_writer, &resp_frame).await.unwrap();

        let server_result = server_task.await.unwrap();
        match server_result {
            Err(error) => {
                assert_eq!(
                    handshake_failure_reason(&error),
                    HandshakeFailureReason::Auth,
                    "expired challenge failure reason must be Auth"
                );
            }
            Ok(_) => panic!("challenge expired relative to real arrival time must be rejected"),
        }
    }

    #[test]
    fn security_reload_rejects_pre_auth_limit_changes() {
        let current = minimal_config();

        let mut candidate_global = current.clone();
        candidate_global.limits = Some(LimitConfig {
            max_pre_auth_connections: Some(128),
            ..LimitConfig::default()
        });
        let err = ensure_reload_compatible(&current, &candidate_global)
            .unwrap_err()
            .to_string();
        assert!(err.contains("max_pre_auth_connections"));
        assert!(err.contains("requires a restart"));

        let mut candidate_source = current.clone();
        candidate_source.limits = Some(LimitConfig {
            max_pre_auth_per_source: Some(8),
            ..LimitConfig::default()
        });
        let err = ensure_reload_compatible(&current, &candidate_source)
            .unwrap_err()
            .to_string();
        assert!(err.contains("max_pre_auth_per_source"));
        assert!(err.contains("requires a restart"));
    }

    #[tokio::test]
    async fn spawn_accepted_rejects_over_pre_auth_limit_without_ban() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_one = TcpStream::connect(addr).await.unwrap();
        let (server_one, peer_one) = listener.accept().await.unwrap();
        let mut client_two = TcpStream::connect(addr).await.unwrap();
        let (server_two, peer_two) = listener.accept().await.unwrap();

        let config = Arc::new(minimal_config());
        let metrics = Arc::new(ServerMetrics::default());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig {
                max_failures: 1,
                ..Default::default()
            },
        ));
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(1, 1));
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits: Arc::new(Semaphore::new(10)),
            config,
            handshake_permits: Arc::new(Semaphore::new(10)),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter: Arc::clone(&auth_rate_limiter),
            max_sessions: 10,
            max_handshakes: 10,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: None,
        };

        let _held = pre_admission.try_acquire(peer_one.ip()).unwrap();
        drop(server_one);
        drop(client_one);

        let mut connections = JoinSet::new();
        runtime.spawn_accepted(&mut connections, server_two, peer_two, shutdown_rx);
        assert!(
            connections.is_empty(),
            "over-limit pre-auth connection must be rejected before spawning"
        );
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_rejected_pre_auth_connections_total 1\n")
        );
        assert!(
            auth_rate_limiter.check(peer_two.ip()),
            "pre-auth overflow must not penalize AuthRateLimiter"
        );
        let mut buf = [0_u8; 16];
        let read = client_two.read(&mut buf).await;
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "rejected socket must close immediately"
        );
    }

    #[tokio::test]
    async fn spawn_accepted_enforces_default_32_per_source_limit() {
        use tokio::io::AsyncReadExt;

        let config = minimal_config();
        assert!(config.limits.is_none());
        assert_eq!(config.max_pre_auth_connections(), 256);
        assert_eq!(config.max_pre_auth_per_source(), 32);

        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(
            usize::try_from(config.max_pre_auth_connections()).unwrap(),
            usize::try_from(config.max_pre_auth_per_source()).unwrap(),
        ));
        let metrics = Arc::new(ServerMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig::default(),
        ));
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits: Arc::new(Semaphore::new(64)),
            config: Arc::new(config),
            handshake_permits: Arc::new(Semaphore::new(64)),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter,
            max_sessions: 64,
            max_handshakes: 64,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: None,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut connections = JoinSet::new();
        let mut held_clients = Vec::with_capacity(32);

        for _ in 0..32 {
            let client = TcpStream::connect(addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            runtime.spawn_accepted(&mut connections, server, peer, shutdown_rx.clone());
            held_clients.push(client);
        }
        assert_eq!(connections.len(), 32);
        assert_eq!(pre_admission.active(), 32);

        let mut client_33 = TcpStream::connect(addr).await.unwrap();
        let (server_33, peer_33) = listener.accept().await.unwrap();
        runtime.spawn_accepted(&mut connections, server_33, peer_33, shutdown_rx.clone());
        assert_eq!(
            connections.len(),
            32,
            "33rd connection from same source must be dropped before spawning"
        );
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_rejected_pre_auth_connections_total 1\n")
        );
        let mut buf = [0_u8; 16];
        let read = client_33.read(&mut buf).await;
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "33rd connection must close immediately"
        );

        let client_other = TcpStream::connect(addr).await.unwrap();
        let (server_other, _) = listener.accept().await.unwrap();
        let other_peer: SocketAddr = "198.51.100.1:4444".parse().unwrap();
        runtime.spawn_accepted(
            &mut connections,
            server_other,
            other_peer,
            shutdown_rx.clone(),
        );
        assert_eq!(
            connections.len(),
            33,
            "distinct source must still be admitted when 127.0.0.1 holds 32 slots"
        );

        shutdown_tx.send(true).unwrap();
        drop(held_clients);
        drop(client_other);
        while let Some(joined) = connections.join_next().await {
            joined.unwrap();
        }
        assert_eq!(pre_admission.active(), 0);
    }

    #[derive(Debug)]
    struct CountingUdpSocket {
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        sent_packets: Arc<AtomicU64>,
    }

    impl quinn::AsyncUdpSocket for CountingUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            Arc::clone(&self.inner).create_io_poller()
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
            self.sent_packets.fetch_add(1, Ordering::SeqCst);
            self.inner.try_send(transmit)
        }

        fn poll_recv(
            &self,
            cx: &mut std::task::Context<'_>,
            bufs: &mut [io::IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> std::task::Poll<io::Result<usize>> {
            self.inner.poll_recv(cx, bufs, meta)
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            self.inner.max_transmit_segments()
        }

        fn max_receive_segments(&self) -> usize {
            self.inner.max_receive_segments()
        }

        fn may_fragment(&self) -> bool {
            self.inner.may_fragment()
        }
    }

    #[derive(Clone, Copy)]
    enum QuicRejectCase {
        RateLimitBan,
        SessionPermitsZero,
        PreAdmissionOverflow,
        HandshakePermitsZero,
        ShutdownTrue,
    }

    #[allow(clippy::too_many_lines)]
    async fn assert_spawn_accepted_quic_rejection(case: QuicRejectCase) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

        const TEST_CERT: &str = r"-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUEX51v2igsFngMQTuqhBx+gKL2MswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcwMzEzNTM0MVoXDTM2MDYz
MDEzNTM0MVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAhf3zqFeac7mRJTkyoPMwXUtvgnKcY3ydON4Q3cMrxrd0
qn2leXJObMP846YgGBtKYu3cDo01qK+cN1rY4l/3iNqa4VOYJ3ckmUTEQhmCG78i
XIxR9+488rWsxrhJ4GtGj/jd7UaJM9RMs2bb+7KzSj8t6t+Q1MEKsPeqQZ1wBW9S
wgYLMmrP5eNYFgEgt8KI2r/p+Lf2rbGqu/OdzWkekDbuJq+wqUsEtEnE4x5ELJEE
axEv+savJVWGSvBUkU6sWU8s0iLNiQKMBjAd/vTbqD+NVGihNrE0S0o0S4oxtHhu
wwPbfk3bkGV2Z5QwTMI48AhrcoELMuQjO9wZygLHKQIDAQABo4GSMIGPMB0GA1Ud
DgQWBBT8yAuXKconl4iNVuGmhUJIuVZW5zAfBgNVHSMEGDAWgBT8yAuXKconl4iN
VuGmhUJIuVZW5zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI
hvcNAQELBQADggEBAESMmK/ln9SXy8uevLxfdf0oKE4UC9CyyMj2FPOWSnpvwLJ4
KI5axpyV3uP4Afd/lH6W47OcvQ9Ah0hSEVY/Xi+sAfLdjPmp3YpTtHP605Bj0y+A
O2F21JkBh/ZVA2SbI9MCg13XBPfrmqarPxIVlye4kxbD4ZDN5Zp0DLjoIIWWGv2n
6MuVnlvftL6nyPvc8EyPLM6wxiisxlB/D7jx9tL+GuLHcvXDuxQIkjB7MMWWfERM
hpwf7QVVYCCnRNdlxk/xa6pr54CMysA75BlDBaVjyqK8Uy74DHL7APCN9opoV5ws
vX1BONgh2gSRGBFiii6imzEAwefkUtYAvAQy1xw=
-----END CERTIFICATE-----
";
        const TEST_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCF/fOoV5pzuZEl
OTKg8zBdS2+CcpxjfJ043hDdwyvGt3SqfaV5ck5sw/zjpiAYG0pi7dwOjTWor5w3
WtjiX/eI2prhU5gndySZRMRCGYIbvyJcjFH37jzytazGuEnga0aP+N3tRokz1Eyz
Ztv7srNKPy3q35DUwQqw96pBnXAFb1LCBgsyas/l41gWASC3wojav+n4t/atsaq7
853NaR6QNu4mr7CpSwS0ScTjHkQskQRrES/6xq8lVYZK8FSRTqxZTyzSIs2JAowG
MB3+9NuoP41UaKE2sTRLSjRLijG0eG7DA9t+TduQZXZnlDBMwjjwCGtygQsy5CM7
3BnKAscpAgMBAAECggEAPjqsP+G3rMlhHJ2M4u0u6BVRy465DQdh6XhQ8v1ixl6L
g2bpRBcPTzpSp9OOkkOSb5Gyott4MUilz5uUoMYbK2cDiWSOhL2ztK8YSu6X25UQ
O1U7+F6f1cUEYiJSxTRtSA4326vnqreNi8BYqHPdCr1+8Nc152lkMr5DR0f8L7lQ
8v7nLryHxGyKZb6Pu75m8Fm8hV4OGG6n1e4jo83+arS3LAppRZVukQkjShHD9+ol
lPKcYsc9hbqojE8gXyOk4xyvlqxdxXuq/tDpfxMxfH5jbsIqnYZ4NDBGOWtT4Hzh
q+pMcRj3iPwbvTybPUTNJHDB8MyqG/hRRvC58NeLpQKBgQC8OV8fG7Za+6FiBQel
2IVYyBEAwpqchyhvKPNUnGz+0h5dJ2q2ANWcLwU56/1U6dpPLNJj42Sjq97fUdX9
156JmFUMT2YKY3ffsR31WFvA91FXRSAkR/g8uXLAEKIr0mYsRB7yopY31f/QWH25
RvD+UTUf1r0g7m+3T7ezyXrrLwKBgQC2PW1MWFhnjPiArJVYXkiC6+3O4nkAPByl
lm7VNw+AKquJu3TgSCHNsuHQXqG2WOisJndfvWyOScOke9W+KvCFNFfo/OV71SW9
Rqn61Cl87p3SOwGF15eR62EPVicaAwBvlnhOX5zA1p5MPs7M/8cqi5ld6gOx8XhW
xF4OOv19JwKBgQCX7idd0NytLBfkKvM1Z0SbmUJAPtTWLDLzJzbiwTEprylbQAne
x2WlID8ztc1S0UCqUB+zCUWe54iK8l+s+nK51gAwY5aWJBwKr8ji1WOaqwc5Tk7X
elBhk7+QUNzWSoq2iHYCnEJs54wJ/KPe/ehhH+Olw4v+HPiIGwzJToSteQKBgFiJ
v3A3+7tTYegh8Ozd4Zy5wu+gV+klS0WnsHEmLwG1uWFREZdldAbbwZnaX/aXe3Mn
vRdmkDcQ31wqTc32TqRoqc0oENX42Dz899hE+2MXCtX4lOTRuXHLSXyJ/rVEgBG2
qPxqt114569jVFWEbt7cs8ZMyz7Icg61mHyRbFZBAoGBAKiV5tDUJewK9oZluSsV
jiIVN0rJ1/EWIoJClBZEQ+uZHiAbwEevcPjJD6Pp9xFjfujebQDLep3RKIMuyi7o
s1BW++ZOOL/nM71C5A1D2kYi9etevjp2qg/P2FOhhKSBAM+oyy6KR2HR3OnRpBfF
VODOlcdwgEkE3j5MxS0brpI9
-----END PRIVATE KEY-----
";

        let certs = CertificateDer::pem_slice_iter(TEST_CERT.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = Zeroizing::new(PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap());
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_parsable_certificates(certs.clone());
        let tls_server_cfg = tls::server_config_from_memory(certs, &key).unwrap();
        let quic_server_cfg = quic::server_config_with_transport_params(
            tls_server_cfg,
            Some(Duration::from_secs(60)),
            quic::DEFAULT_QUIC_STREAM_RECEIVE_WINDOW,
            quic::DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW,
        )
        .unwrap();

        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
        let client_quic_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_cfg).unwrap();
        let client_quic_cfg = quinn::ClientConfig::new(Arc::new(client_quic_crypto));

        let async_runtime = quinn::default_runtime().unwrap();

        let server_std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server_std_sock.local_addr().unwrap();
        let server_wrapped = async_runtime.wrap_udp_socket(server_std_sock).unwrap();
        let server_sent = Arc::new(AtomicU64::new(0));
        let counting_server = Arc::new(CountingUdpSocket {
            inner: server_wrapped,
            sent_packets: Arc::clone(&server_sent),
        });
        let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(quic_server_cfg.clone()),
            counting_server,
            Arc::clone(&async_runtime),
        )
        .unwrap();

        let client_std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_wrapped = async_runtime.wrap_udp_socket(client_std_sock).unwrap();
        let mut client_endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            client_wrapped,
            async_runtime,
        )
        .unwrap();
        client_endpoint.set_default_client_config(client_quic_cfg);

        let config = minimal_config();
        let metrics = Arc::new(ServerMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig {
                max_failures: 1,
                ..Default::default()
            },
        ));
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(1, 1));
        let session_permits = Arc::new(Semaphore::new(match case {
            QuicRejectCase::SessionPermitsZero => 0,
            _ => 4,
        }));
        let handshake_permits = Arc::new(Semaphore::new(match case {
            QuicRejectCase::HandshakePermitsZero => 0,
            _ => 4,
        }));
        let security = SecurityState::new_with_quic(
            Some(test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
            Some(quic_server_cfg),
        );
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits,
            config: Arc::new(config),
            handshake_permits,
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter: Arc::clone(&auth_rate_limiter),
            max_sessions: 4,
            max_handshakes: 4,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: None,
        };

        let client_connecting = client_endpoint.connect(server_addr, "localhost").unwrap();
        let mut connections = JoinSet::new();

        // First Initial triggers stateless Retry (remote_address_validated == false).
        let incoming_retry = server_endpoint.accept().await.unwrap();
        assert!(!incoming_retry.remote_address_validated());
        let peer_retry = incoming_retry.remote_address();
        runtime.spawn_accepted_quic(
            &mut connections,
            incoming_retry,
            peer_retry,
            shutdown_rx.clone(),
        );
        assert!(connections.is_empty());

        // Second Initial carries the Retry token (remote_address_validated == true).
        let incoming_validated = server_endpoint.accept().await.unwrap();
        assert!(incoming_validated.remote_address_validated());
        let peer = incoming_validated.remote_address();

        let _held_pre_auth = match case {
            QuicRejectCase::RateLimitBan => {
                assert!(auth_rate_limiter.record_failure(peer.ip()));
                None
            }
            QuicRejectCase::PreAdmissionOverflow => {
                Some(pre_admission.try_acquire(peer.ip()).unwrap())
            }
            QuicRejectCase::ShutdownTrue => {
                shutdown_tx.send(true).unwrap();
                None
            }
            QuicRejectCase::SessionPermitsZero | QuicRejectCase::HandshakePermitsZero => None,
        };

        let sent_before = server_sent.load(Ordering::SeqCst);
        runtime.spawn_accepted_quic(
            &mut connections,
            incoming_validated,
            peer,
            shutdown_rx.clone(),
        );
        while let Some(joined) = connections.join_next().await {
            joined.unwrap();
        }
        server_endpoint.close(0_u32.into(), b"done");
        server_endpoint.wait_idle().await;
        let sent_after = server_sent.load(Ordering::SeqCst);

        assert!(
            sent_after > sent_before,
            "QUIC rejection must send CONNECTION_REFUSED via incoming.refuse()"
        );
        let client_err = time::timeout(Duration::from_secs(2), client_connecting)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(client_err, quinn::ConnectionError::ConnectionClosed(_)),
            "expected ConnectionClosed from refuse(), got {client_err:?}"
        );
        client_endpoint.close(0_u32.into(), b"done");
        drop(client_endpoint);

        let rendered = metrics.render();
        match case {
            QuicRejectCase::RateLimitBan => {
                assert!(
                    rendered.contains("uncrowned_king_server_rate_limited_connections_total 1\n")
                );
            }
            QuicRejectCase::SessionPermitsZero => {
                assert!(rendered.contains("uncrowned_king_server_rejected_sessions_total 1\n"));
            }
            QuicRejectCase::PreAdmissionOverflow => {
                assert!(
                    rendered
                        .contains("uncrowned_king_server_rejected_pre_auth_connections_total 1\n")
                );
            }
            QuicRejectCase::HandshakePermitsZero => {
                assert!(rendered.contains("uncrowned_king_server_rejected_handshakes_total 1\n"));
            }
            QuicRejectCase::ShutdownTrue => {}
        }
    }

    #[tokio::test]
    async fn spawn_accepted_quic_refuses_over_limit_connections() {
        for case in [
            QuicRejectCase::RateLimitBan,
            QuicRejectCase::SessionPermitsZero,
            QuicRejectCase::PreAdmissionOverflow,
            QuicRejectCase::HandshakePermitsZero,
            QuicRejectCase::ShutdownTrue,
        ] {
            assert_spawn_accepted_quic_rejection(case).await;
        }
    }
}

#[cfg(test)]
mod settings_write_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct Stall;

    impl tokio::io::AsyncWrite for Stall {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    fn stalled_handshake(identity: AuthenticatedIdentity) -> HandshakeOutput {
        HandshakeOutput {
            reader: Box::new(tokio::io::empty()),
            writer: Box::new(Stall),
            datagrams: None,
            identity,
            v3_auth_ack: None,
            supports_padding: false,
            client_settings_pre_received: false,
            peer_max_frame_size: None,
            peer_supports_udp_stream_fallback: true,
        }
    }

    #[tokio::test]
    async fn settings_write_exits_on_shutdown_and_reclaims_permit() {
        let config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let permits = Arc::new(Semaphore::new(1));
        let task_permits = permits.clone();
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            run_authenticated_session(
                stalled_handshake(identity),
                security,
                &config,
                task_permits,
                1,
                None,
                relay::GlobalBufferControl::default(),
                relay::GlobalFlowBudget::default(),
                "127.0.0.1:1000".parse().unwrap(),
                rx,
                Arc::new(ServerMetrics::default()),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(permits.available_permits(), 0);
        tx.send(true).unwrap();
        let result = time::timeout(Duration::from_millis(100), handle).await;
        assert!(
            result.is_ok(),
            "session did not exit within 100ms after shutdown; the SETTINGS write must observe shutdown and the slot must be released"
        );
        let session_res = result.unwrap().unwrap();
        assert!(
            session_res.is_err(),
            "session should exit with cancellation error"
        );
        assert_eq!(
            permits.available_permits(),
            1,
            "session permit must be reclaimed after shutdown cancellation"
        );
    }

    #[tokio::test]
    async fn settings_write_timeout_reclaims_permit() {
        let mut config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        config
            .limits
            .get_or_insert_with(Default::default)
            .carrier_write_timeout_seconds = Some(1);
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let permits = Arc::new(Semaphore::new(1));
        let task_permits = permits.clone();
        let (_tx, rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            run_authenticated_session(
                stalled_handshake(identity),
                security,
                &config,
                task_permits,
                1,
                None,
                relay::GlobalBufferControl::default(),
                relay::GlobalFlowBudget::default(),
                "127.0.0.1:1000".parse().unwrap(),
                rx,
                Arc::new(ServerMetrics::default()),
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(permits.available_permits(), 0);
        let result = time::timeout(Duration::from_millis(1500), handle).await;
        assert!(
            result.is_ok(),
            "SETTINGS write did not time out as expected"
        );
        let session_res = result.unwrap().unwrap();
        assert!(session_res.is_err(), "session should fail on timeout");
        let err = session_res.unwrap_err();
        assert!(
            err.to_string().contains("timed out")
                || err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut),
            "expected timed out error, got: {err}"
        );
        assert_eq!(
            permits.available_permits(),
            1,
            "session permit must be reclaimed after write timeout"
        );
    }

    #[tokio::test]
    async fn settings_write_pre_shutdown_cancels_immediately_and_reclaims_permit() {
        let config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let permits = Arc::new(Semaphore::new(1));
        let task_permits = permits.clone();
        let (_tx, rx) = watch::channel(true);
        let result = run_authenticated_session(
            stalled_handshake(identity),
            security,
            &config,
            task_permits,
            1,
            None,
            relay::GlobalBufferControl::default(),
            relay::GlobalFlowBudget::default(),
            "127.0.0.1:1000".parse().unwrap(),
            rx,
            Arc::new(ServerMetrics::default()),
        )
        .await;
        assert!(
            result.is_err(),
            "session should fail immediately when server is already shut down"
        );
        assert_eq!(
            permits.available_permits(),
            1,
            "permit must be reclaimed immediately when server is already shut down"
        );
    }

    fn write_test_stealth_key_file(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "uk-server-lib-stealth-test-{label}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stealth.key");
        let priv_key = uk_stealth::StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
        let hex = priv_key.to_hex();
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(hex.as_bytes()).unwrap();
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, hex.as_bytes()).unwrap();
        }
        path
    }

    fn minimal_stealth_server_config(key_path: &std::path::Path) -> ServerConfig {
        let mut cfg = crate::tests::minimal_config();
        cfg.cert_path.clear();
        cfg.key_path.clear();
        cfg.credentials = vec![crate::config::CredentialConfig {
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: Some("0123456789abcdef".to_owned()),
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: None,
        }];
        cfg.stealth = Some(crate::config::StealthConfig {
            mode: "reality".to_owned(),
            private_key_path: key_path.to_string_lossy().into_owned(),
            fallback_dest: "cdn.example.com:443".to_owned(),
            fallback_sni: Some("cdn.example.com".to_owned()),
            fallback_connect_timeout_seconds: Some(5),
            replay_capacity: Some(1024),
            server_names: Some(vec!["cdn.example.com".to_owned()]),
            fallback_idle_timeout_seconds: Some(60),
            limit_fallback_upload: None,
            limit_fallback_download: None,
            xver: 0,
            max_fallback_connections: None,
            fallback_ca_cert_path: None,
            fallback_pinned_cert_sha256: None,
            fallback_verification_ttl_seconds: None,
        });
        cfg
    }

    #[test]
    fn stealth_reload_synchronizes_replay_cache_retention_monotonically() {
        let key_path = write_test_stealth_key_file("f6-retention");
        let current = minimal_stealth_server_config(&key_path);
        let stealth_state = build_stealth_state(&current).unwrap().unwrap();
        // Default replay_cache_window_seconds() = 300s (not 2 * 30s = 60s).
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(300));

        let (_acceptor, stealth_id) = load_server_tls_and_stealth_identity(&current).unwrap();
        let security = SecurityState::new(
            None,
            current.credentials().unwrap(),
            stealth_id,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );

        // Increase auth_skew_seconds from 30 -> 120 (240s <= 300s): replay_cache preserves 300s.
        let mut wider = current.clone();
        wider.auth_skew_seconds = Some(120);
        apply_security_reload(&current, &security, Some(&stealth_state), None, wider).unwrap();
        assert_eq!(
            security.authentication_snapshot().auth_skew,
            Duration::from_secs(120)
        );
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(300));

        // Direct monotonic widening (300s -> 400s) cannot shrink on subsequent 240s update.
        stealth_state.update_replay_retention(Duration::from_secs(400));
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(400));

        // Shrink auth_skew_seconds back to 30: replay_cache keeps 400s monotonically.
        let mut narrower = current.clone();
        narrower.auth_skew_seconds = Some(30);
        apply_security_reload(&current, &security, Some(&stealth_state), None, narrower).unwrap();
        assert_eq!(
            security.authentication_snapshot().auth_skew,
            Duration::from_secs(30)
        );
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(400));

        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[test]
    fn stealth_replay_cache_initial_retention_matches_configured_window() {
        let key_path = write_test_stealth_key_file("r4-1-window");

        // 1. Custom 120s and 600s replay windows are honored directly at startup.
        for window_secs in [120_u64, 600_u64] {
            let mut cfg = minimal_stealth_server_config(&key_path);
            cfg.limits = Some(crate::config::LimitConfig {
                replay_cache_window_seconds: Some(window_secs),
                ..Default::default()
            });
            cfg.validate_limits().unwrap();
            let stealth_state = build_stealth_state(&cfg).unwrap().unwrap();
            assert_eq!(
                stealth_state.replay_retention(),
                Duration::from_secs(window_secs)
            );
        }

        // 2. Small custom window < 60s (40s with auth_skew_seconds = 15, min = 31s) is NOT
        // clamped up to 60s. SIGHUP updating auth_skew_seconds = 20 (min = 41s > 40s) MUST be
        // rejected, while auth_skew_seconds = 19 (min = 39s <= 40s) succeeds and keeps 40s.
        let mut small_cfg = minimal_stealth_server_config(&key_path);
        small_cfg.auth_skew_seconds = Some(15);
        small_cfg.limits = Some(crate::config::LimitConfig {
            replay_cache_window_seconds: Some(40),
            ..Default::default()
        });
        small_cfg.validate_limits().unwrap();

        let stealth_state = build_stealth_state(&small_cfg).unwrap().unwrap();
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(40));

        let (_acceptor, stealth_id) = load_server_tls_and_stealth_identity(&small_cfg).unwrap();
        let security = SecurityState::new(
            None,
            small_cfg.credentials().unwrap(),
            stealth_id,
            small_cfg.policy_set().unwrap(),
            Duration::from_secs(small_cfg.auth_skew_seconds()),
        );
        let mut reload_20 = small_cfg.clone();
        reload_20.auth_skew_seconds = Some(20);
        let err =
            apply_security_reload(&small_cfg, &security, Some(&stealth_state), None, reload_20)
                .unwrap_err()
                .to_string();
        assert!(
            err.contains("replay_cache_window_seconds") && err.contains("41"),
            "window == 2 * skew must be rejected on SIGHUP: {err}"
        );
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(40));

        let mut reload_19 = small_cfg.clone();
        reload_19.auth_skew_seconds = Some(19);
        apply_security_reload(&small_cfg, &security, Some(&stealth_state), None, reload_19)
            .unwrap();
        assert_eq!(stealth_state.replay_retention(), Duration::from_secs(40));

        // 3. Startup & SIGHUP with window == 2 * skew + 1 (41s for skew = 20s) succeed and
        // synchronize StealthReplayCache retention to 41s.
        let mut exact_min_cfg = minimal_stealth_server_config(&key_path);
        exact_min_cfg.auth_skew_seconds = Some(15);
        exact_min_cfg.limits = Some(crate::config::LimitConfig {
            replay_cache_window_seconds: Some(41),
            ..Default::default()
        });
        exact_min_cfg.validate_limits().unwrap();
        let exact_stealth = build_stealth_state(&exact_min_cfg).unwrap().unwrap();
        let (_acc2, stealth_id2) = load_server_tls_and_stealth_identity(&exact_min_cfg).unwrap();
        let sec2 = SecurityState::new(
            None,
            exact_min_cfg.credentials().unwrap(),
            stealth_id2,
            exact_min_cfg.policy_set().unwrap(),
            Duration::from_secs(exact_min_cfg.auth_skew_seconds()),
        );
        let mut exact_reload = exact_min_cfg.clone();
        exact_reload.auth_skew_seconds = Some(20);
        apply_security_reload(
            &exact_min_cfg,
            &sec2,
            Some(&exact_stealth),
            None,
            exact_reload,
        )
        .unwrap();
        assert_eq!(exact_stealth.replay_retention(), Duration::from_secs(41));

        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[test]
    fn stealth_reload_allows_server_names_and_fallback_limits_only() {
        let key_path = write_test_stealth_key_file("f13-sighup");
        let current = minimal_stealth_server_config(&key_path);
        let stealth_state = build_stealth_state(&current).unwrap().unwrap();
        let (_acceptor, stealth_id) = load_server_tls_and_stealth_identity(&current).unwrap();
        let security = SecurityState::new(
            None,
            current.credentials().unwrap(),
            stealth_id,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );

        // Allowed: server_names + limit_fallback_upload + limit_fallback_download
        let mut reload_ok = current.clone();
        let st = reload_ok.stealth.as_mut().unwrap();
        st.server_names = Some(vec!["New.Example.Com".to_owned()]);
        st.limit_fallback_upload = Some(crate::config::FallbackLimitConfig {
            after_bytes: Some(1024),
            bytes_per_sec: Some(64_000),
            burst_bytes: Some(16_384),
        });
        st.limit_fallback_download = Some(crate::config::FallbackLimitConfig {
            after_bytes: Some(2048),
            bytes_per_sec: Some(128_000),
            burst_bytes: Some(32_768),
        });
        apply_security_reload(&current, &security, Some(&stealth_state), None, reload_ok).unwrap();
        let snap = security.authentication_snapshot().stealth.unwrap();
        assert_eq!(
            snap.server_names.as_slice(),
            &["new.example.com".to_owned()]
        );
        assert_eq!(snap.fallback_limits.upload.unwrap().bytes_per_sec, 64_000);
        assert_eq!(
            snap.fallback_limits.download.unwrap().bytes_per_sec,
            128_000
        );

        // Rejected static stealth fields
        let mut bad_xver = current.clone();
        bad_xver.stealth.as_mut().unwrap().xver = 2;
        let err = ensure_reload_compatible(&current, &bad_xver)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("stealth.xver") && err.contains("requires a restart"),
            "{err}"
        );

        let mut bad_cap = current.clone();
        bad_cap.stealth.as_mut().unwrap().max_fallback_connections = Some(16);
        let err = ensure_reload_compatible(&current, &bad_cap)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("stealth.max_fallback_connections") && err.contains("requires a restart"),
            "{err}"
        );

        let mut bad_dest = current.clone();
        bad_dest.stealth.as_mut().unwrap().fallback_dest = "127.0.0.1:9443".to_owned();
        let err = ensure_reload_compatible(&current, &bad_dest)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("stealth.fallback_dest") && err.contains("requires a restart"),
            "{err}"
        );

        let mut bad_idle = current.clone();
        bad_idle
            .stealth
            .as_mut()
            .unwrap()
            .fallback_idle_timeout_seconds = Some(15);
        let err = ensure_reload_compatible(&current, &bad_idle)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("stealth.fallback_idle_timeout_seconds")
                && err.contains("requires a restart"),
            "{err}"
        );

        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    fn build_stealth_test_runtime(
        key_path: &std::path::Path,
        fallback_dest: SocketAddr,
    ) -> (
        ConnectionRuntime,
        Arc<ServerMetrics>,
        Arc<admission::PreAdmissionLimiter>,
    ) {
        let mut cfg = minimal_stealth_server_config(key_path);
        cfg.stealth.as_mut().unwrap().fallback_dest = fallback_dest.to_string();
        let stealth_state = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acceptor, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let security = SecurityState::new(
            None,
            cfg.credentials().unwrap(),
            stealth_id,
            cfg.policy_set().unwrap(),
            Duration::from_secs(cfg.auth_skew_seconds()),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(16, 16));
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits: Arc::new(Semaphore::new(8)),
            config: Arc::new(cfg),
            handshake_permits: Arc::new(Semaphore::new(8)),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions: 8,
            max_handshakes: 8,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: Some(stealth_state),
        };
        (runtime, metrics, pre_admission)
    }

    #[tokio::test]
    async fn stealth_handle_connection_cancels_pre_auth_partial_client_hello_on_shutdown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key_path = write_test_stealth_key_file("gap1-preauth-shutdown");
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_conns = Arc::new(AtomicUsize::new(0));
        let fallback_conns_srv = Arc::clone(&fallback_conns);
        let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = fallback_listener.accept() => {
                        if res.is_err() {
                            break;
                        }
                        fallback_conns_srv.fetch_add(1, Ordering::AcqRel);
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
        });

        let (runtime, metrics, pre_admission) =
            build_stealth_test_runtime(&key_path, fallback_addr);

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();

        client_sock
            .write_all(b"\x16\x03\x01\x02\x00")
            .await
            .unwrap();
        client_sock.flush().await.unwrap();

        let guard = pre_admission.try_acquire(peer.ip()).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let deadline = Some(time::Instant::now() + Duration::from_secs(10));
        let conn_task = tokio::spawn(handle_connection(
            runtime,
            server_sock,
            peer,
            guard,
            deadline,
            shutdown_rx,
        ));
        tokio::task::yield_now().await;

        shutdown_tx.send(true).unwrap();
        time::timeout(Duration::from_secs(1), conn_task)
            .await
            .expect("pre-auth stealth handle_connection must exit promptly on shutdown")
            .unwrap()
            .unwrap();

        let mut buf = Vec::new();
        let read_res = time::timeout(Duration::from_secs(1), client_sock.read_to_end(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(read_res, Ok(0))
                || matches!(
                    read_res,
                    Err(ref err) if err.kind() == std::io::ErrorKind::ConnectionReset
                ),
            "expected clean EOF or RST with 0 bytes, got {read_res:?}"
        );
        assert_eq!(buf, [] as [u8; 0]);
        assert_eq!(pre_admission.active(), 0);
        assert_eq!(fallback_conns.load(Ordering::Acquire), 0);
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 0\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[tokio::test]
    async fn stealth_handle_connection_cancels_active_fallback_and_decrements_active_gauge() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key_path = write_test_stealth_key_file("gap1-active-fb-shutdown");
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let (fb_ready_tx, fb_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let mut fb_ready_tx = Some(fb_ready_tx);
        let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let fb_task = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    res = fallback_listener.accept() => {
                        let Ok((mut tcp, _)) = res else { break };
                        let mut prefix = [0_u8; 64];
                        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(2), tcp.read(&mut prefix)).await {
                            if n > 0 {
                                if let Some(tx) = fb_ready_tx.take() {
                                    let _ = tx.send(());
                                }
                            }
                        }
                        held.push(tcp);
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
        });

        let (runtime, metrics, pre_admission) =
            build_stealth_test_runtime(&key_path, fallback_addr);

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();

        let guard = pre_admission.try_acquire(peer.ip()).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let deadline = Some(time::Instant::now() + Duration::from_secs(10));
        let conn_task = tokio::spawn(handle_connection(
            runtime,
            server_sock,
            peer,
            guard,
            deadline,
            shutdown_rx,
        ));

        client_sock
            .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        client_sock.flush().await.unwrap();
        time::timeout(Duration::from_secs(2), fb_ready_rx)
            .await
            .unwrap()
            .unwrap();

        let active_dl = time::Instant::now() + Duration::from_secs(2);
        while !metrics
            .render()
            .contains("uncrowned_king_server_stealth_active_fallbacks 1\n")
        {
            assert!(time::Instant::now() < active_dl);
            tokio::task::yield_now().await;
        }
        assert_eq!(pre_admission.active(), 0);

        shutdown_tx.send(true).unwrap();
        time::timeout(Duration::from_secs(1), conn_task)
            .await
            .expect("active stealth relay_fallback must cancel promptly on shutdown")
            .unwrap()
            .unwrap();

        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 1\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let mut buf = Vec::new();
        let n = time::timeout(Duration::from_secs(1), client_sock.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[tokio::test]
    async fn stealth_relay_fallback_skips_dial_when_shutdown_already_signaled() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_path = write_test_stealth_key_file("gap1-post-shutdown-skip");
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let fallback_conns = Arc::new(AtomicUsize::new(0));
        let fallback_conns_srv = Arc::clone(&fallback_conns);
        let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = fallback_listener.accept() => {
                        if res.is_err() {
                            break;
                        }
                        fallback_conns_srv.fetch_add(1, Ordering::AcqRel);
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
        });

        let (runtime, metrics, _pre_admission) =
            build_stealth_test_runtime(&key_path, fallback_addr);
        let stealth = runtime.stealth.unwrap();

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let _client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();

        let fallback = crate::stealth::FallbackStealth {
            tcp: server_sock,
            raw_wire: bytes::BytesMut::from(&b"GET / HTTP/1.1\r\n\r\n"[..]),
            own_cert_lease: None,
            preread_elapsed: Duration::ZERO,
        };
        time::timeout(
            Duration::from_secs(1),
            stealth.relay_fallback(
                fallback,
                uk_stealth::FallbackRelayLimits::default(),
                peer,
                None,
                &metrics,
                true,
                shutdown_rx,
            ),
        )
        .await
        .expect("relay_fallback must return immediately when shutdown is true");

        assert_eq!(fallback_conns.load(Ordering::Acquire), 0);
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 0\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[derive(Debug)]
    struct TestPerSniCertResolver {
        by_sni: std::collections::HashMap<String, Option<Arc<rustls::sign::CertifiedKey>>>,
        default_key: Arc<rustls::sign::CertifiedKey>,
    }

    impl rustls::server::ResolvesServerCert for TestPerSniCertResolver {
        fn resolve(
            &self,
            client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            if let Some(sni) = client_hello.server_name() {
                if let Some(entry) = self.by_sni.get(&sni.to_ascii_lowercase()) {
                    return entry.clone();
                }
            }
            Some(Arc::clone(&self.default_key))
        }
    }

    const LOCALHOST_SAN_TEST_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUEX51v2igsFngMQTuqhBx+gKL2MswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcwMzEzNTM0MVoXDTM2MDYz
MDEzNTM0MVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAhf3zqFeac7mRJTkyoPMwXUtvgnKcY3ydON4Q3cMrxrd0
qn2leXJObMP846YgGBtKYu3cDo01qK+cN1rY4l/3iNqa4VOYJ3ckmUTEQhmCG78i
XIxR9+488rWsxrhJ4GtGj/jd7UaJM9RMs2bb+7KzSj8t6t+Q1MEKsPeqQZ1wBW9S
wgYLMmrP5eNYFgEgt8KI2r/p+Lf2rbGqu/OdzWkekDbuJq+wqUsEtEnE4x5ELJEE
axEv+savJVWGSvBUkU6sWU8s0iLNiQKMBjAd/vTbqD+NVGihNrE0S0o0S4oxtHhu
wwPbfk3bkGV2Z5QwTMI48AhrcoELMuQjO9wZygLHKQIDAQABo4GSMIGPMB0GA1Ud
DgQWBBT8yAuXKconl4iNVuGmhUJIuVZW5zAfBgNVHSMEGDAWgBT8yAuXKconl4iN
VuGmhUJIuVZW5zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI
hvcNAQELBQADggEBAESMmK/ln9SXy8uevLxfdf0oKE4UC9CyyMj2FPOWSnpvwLJ4
KI5axpyV3uP4Afd/lH6W47OcvQ9Ah0hSEVY/Xi+sAfLdjPmp3YpTtHP605Bj0y+A
O2F21JkBh/ZVA2SbI9MCg13XBPfrmqarPxIVlye4kxbD4ZDN5Zp0DLjoIIWWGv2n
6MuVnlvftL6nyPvc8EyPLM6wxiisxlB/D7jx9tL+GuLHcvXDuxQIkjB7MMWWfERM
hpwf7QVVYCCnRNdlxk/xa6pr54CMysA75BlDBaVjyqK8Uy74DHL7APCN9opoV5ws
vX1BONgh2gSRGBFiii6imzEAwefkUtYAvAQy1xw=
-----END CERTIFICATE-----
";

    const LOCALHOST_SAN_TEST_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCF/fOoV5pzuZEl
OTKg8zBdS2+CcpxjfJ043hDdwyvGt3SqfaV5ck5sw/zjpiAYG0pi7dwOjTWor5w3
WtjiX/eI2prhU5gndySZRMRCGYIbvyJcjFH37jzytazGuEnga0aP+N3tRokz1Eyz
Ztv7srNKPy3q35DUwQqw96pBnXAFb1LCBgsyas/l41gWASC3wojav+n4t/atsaq7
853NaR6QNu4mr7CpSwS0ScTjHkQskQRrES/6xq8lVYZK8FSRTqxZTyzSIs2JAowG
MB3+9NuoP41UaKE2sTRLSjRLijG0eG7DA9t+TduQZXZnlDBMwjjwCGtygQsy5CM7
3BnKAscpAgMBAAECggEAPjqsP+G3rMlhHJ2M4u0u6BVRy465DQdh6XhQ8v1ixl6L
g2bpRBcPTzpSp9OOkkOSb5Gyott4MUilz5uUoMYbK2cDiWSOhL2ztK8YSu6X25UQ
O1U7+F6f1cUEYiJSxTRtSA4326vnqreNi8BYqHPdCr1+8Nc152lkMr5DR0f8L7lQ
8v7nLryHxGyKZb6Pu75m8Fm8hV4OGG6n1e4jo83+arS3LAppRZVukQkjShHD9+ol
lPKcYsc9hbqojE8gXyOk4xyvlqxdxXuq/tDpfxMxfH5jbsIqnYZ4NDBGOWtT4Hzh
q+pMcRj3iPwbvTybPUTNJHDB8MyqG/hRRvC58NeLpQKBgQC8OV8fG7Za+6FiBQel
2IVYyBEAwpqchyhvKPNUnGz+0h5dJ2q2ANWcLwU56/1U6dpPLNJj42Sjq97fUdX9
156JmFUMT2YKY3ffsR31WFvA91FXRSAkR/g8uXLAEKIr0mYsRB7yopY31f/QWH25
RvD+UTUf1r0g7m+3T7ezyXrrLwKBgQC2PW1MWFhnjPiArJVYXkiC6+3O4nkAPByl
lm7VNw+AKquJu3TgSCHNsuHQXqG2WOisJndfvWyOScOke9W+KvCFNFfo/OV71SW9
Rqn61Cl87p3SOwGF15eR62EPVicaAwBvlnhOX5zA1p5MPs7M/8cqi5ld6gOx8XhW
xF4OOv19JwKBgQCX7idd0NytLBfkKvM1Z0SbmUJAPtTWLDLzJzbiwTEprylbQAne
x2WlID8ztc1S0UCqUB+zCUWe54iK8l+s+nK51gAwY5aWJBwKr8ji1WOaqwc5Tk7X
elBhk7+QUNzWSoq2iHYCnEJs54wJ/KPe/ehhH+Olw4v+HPiIGwzJToSteQKBgFiJ
v3A3+7tTYegh8Ozd4Zy5wu+gV+klS0WnsHEmLwG1uWFREZdldAbbwZnaX/aXe3Mn
vRdmkDcQ31wqTc32TqRoqc0oENX42Dz899hE+2MXCtX4lOTRuXHLSXyJ/rVEgBG2
qPxqt114569jVFWEbt7cs8ZMyz7Icg61mHyRbFZBAoGBAKiV5tDUJewK9oZluSsV
jiIVN0rJ1/EWIoJClBZEQ+uZHiAbwEevcPjJD6Pp9xFjfujebQDLep3RKIMuyi7o
s1BW++ZOOL/nM71C5A1D2kYi9etevjp2qg/P2FOhhKSBAM+oyy6KR2HR3OnRpBfF
VODOlcdwgEkE3j5MxS0brpI9
-----END PRIVATE KEY-----
";

    fn make_test_certified_key(cn: &str, chain_len: usize) -> Arc<rustls::sign::CertifiedKey> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let cert_der =
            CertificateDer::from_pem_slice(LOCALHOST_SAN_TEST_CERT_PEM.as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(LOCALHOST_SAN_TEST_KEY_PEM.as_bytes()).unwrap();
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der).unwrap();
        let mut chain = Vec::with_capacity(chain_len);
        chain.push(cert_der);
        for idx in 1..chain_len {
            let extra =
                uk_stealth::generate_self_signed_ed25519_cert(&format!("ca-{idx}.{cn}")).unwrap();
            chain.push(extra.cert_der);
        }
        Arc::new(rustls::sign::CertifiedKey::new(chain, signing_key))
    }

    async fn spawn_test_tls13_decoy(
        by_sni: std::collections::HashMap<String, Option<Arc<rustls::sign::CertifiedKey>>>,
        default_key: Arc<rustls::sign::CertifiedKey>,
        handshake_delay: Duration,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TestPerSniCertResolver {
                by_sni,
                default_key,
            }));
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if !handshake_delay.is_zero() {
                                time::sleep(handshake_delay).await;
                            }
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(Duration::from_millis(200), tls.read(&mut buf)).await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = &mut stop_rx => break,
                }
            }
        });

        (addr, stop_tx, task)
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn r2_delayed_decoy_no_bimodal_asymmetry_local_uds_skip_and_dns_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uk_stealth::{StealthPrivateKey, client_hello::build_client_hello};

        let key_path = write_test_stealth_key_file("r2-rtt-dns");
        let default_key = make_test_certified_key("decoy.example", 1);

        // 1. Delayed remote-like decoy (45ms before ServerHello) via "localhost:<port>".
        let (delayed_addr, stop_tx, decoy_task) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            Arc::clone(&default_key),
            Duration::from_millis(45),
        )
        .await;

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.stealth.as_mut().unwrap().fallback_dest = format!("localhost:{}", delayed_addr.port());
        cfg.stealth.as_mut().unwrap().fallback_sni = Some("decoy.example".to_owned());
        cfg.stealth.as_mut().unwrap().server_names = Some(vec!["decoy.example".to_owned()]);

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        assert_eq!(stealth.cached_fallback_addr(), None);

        let metrics = Arc::new(ServerMetrics::default());
        assert!(stealth.probe_once_and_update(&metrics).await);
        // Hostname fallback_dest populates the 60s DNS SocketAddr cache.
        assert!(stealth.cached_fallback_addr().is_some());

        let profile = stealth.fallback_profile_for_sni(Some("decoy.example"));
        let median = profile.rtt_median.expect("rtt_median measured");
        assert!(
            median >= Duration::from_millis(35),
            "expected >=35ms probed RTT, got {median:?}"
        );

        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let stealth_id = stealth_id.unwrap();
        let credentials = cfg.credentials().unwrap();
        let auth_skew = Duration::from_secs(cfg.auth_skew_seconds());
        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let srv_pub = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = uk_stealth::ShortId::from_hex("0123456789abcdef").unwrap();

        // Measure authenticated CH -> SH latency through StealthState.
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let client_cfg = uk_stealth::StealthClientConfig {
            profile: uk_stealth::FingerprintProfile::Chrome,
            sni: "decoy.example".to_owned(),
            server_public_key: srv_pub,
            short_id,
            verify_mode: uk_stealth::CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: None,
        };

        let srv_stealth = Arc::clone(&stealth);
        let srv_id = stealth_id.clone();
        let srv_creds = credentials.clone();
        let srv_metrics = Arc::clone(&metrics);
        let accept_task = tokio::spawn(async move {
            let (tcp, _) = srv_listener.accept().await.unwrap();
            let srv_auth = AuthenticationSnapshot {
                generation: 1,
                tls_acceptor: None,
                credentials: Arc::new(srv_creds),
                stealth: Some(srv_id.clone()),
                own_cert_status: crate::security::OwnCertStatusHandle::default(),
                auth_skew,
            };
            let StealthAdmission::Admitted(admitted) = srv_stealth
                .admit_or_fallback(tcp, &srv_auth, None, None, &srv_metrics)
                .await
                .unwrap()
            else {
                panic!("expected admitted stealth connection");
            };
            let provider = srv_stealth
                .cert_provider_for_sni(&srv_id, admitted.client_hello.sni.as_deref())
                .unwrap();
            crate::stealth::apply_decoy_rtt_delay(&provider).await;
            let _ = uk_stealth::accept_stealth_tls(
                admitted.tcp,
                &admitted.client_hello,
                admitted.trailing_wire,
                &admitted.auth_key,
                &provider,
            )
            .await;
        });

        let auth_t0 = time::Instant::now();
        let c_tcp = TcpStream::connect(srv_addr).await.unwrap();
        let _ = uk_stealth::connect_stealth_tls(c_tcp, &client_cfg)
            .await
            .unwrap();
        let auth_elapsed = auth_t0.elapsed();
        accept_task.await.unwrap();

        // Measure unauthenticated fallback CH -> SH latency through StealthState.
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let srv_stealth = Arc::clone(&stealth);
        let srv_id = stealth_id.clone();
        let srv_creds = credentials.clone();
        let srv_metrics = Arc::clone(&metrics);
        let (_shut_tx, shut_rx) = watch::channel(false);
        let fb_accept_task = tokio::spawn(async move {
            let (tcp, peer) = fb_listener.accept().await.unwrap();
            let srv_auth = AuthenticationSnapshot {
                generation: 1,
                tls_acceptor: None,
                credentials: Arc::new(srv_creds),
                stealth: Some(srv_id),
                own_cert_status: crate::security::OwnCertStatusHandle::default(),
                auth_skew,
            };
            let StealthAdmission::Fallback(fb) = srv_stealth
                .admit_or_fallback(tcp, &srv_auth, None, None, &srv_metrics)
                .await
                .unwrap()
            else {
                panic!("expected fallback stealth connection");
            };
            srv_stealth
                .relay_fallback(
                    fb,
                    uk_stealth::FallbackRelayLimits::default(),
                    peer,
                    None,
                    &srv_metrics,
                    true,
                    shut_rx,
                )
                .await;
        });

        let mut rng = rand::rngs::OsRng;
        let built_unauth = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            "decoy.example",
            None,
            true,
        )
        .unwrap();
        let fb_t0 = time::Instant::now();
        let mut unauth_tcp = TcpStream::connect(fb_addr).await.unwrap();
        unauth_tcp
            .write_all(&built_unauth.wire_record)
            .await
            .unwrap();
        let mut hdr = [0_u8; 5];
        unauth_tcp.read_exact(&mut hdr).await.unwrap();
        let fb_elapsed = fb_t0.elapsed();
        drop(unauth_tcp);
        fb_accept_task.await.unwrap();

        let ratio = auth_elapsed.as_secs_f64() / fb_elapsed.as_secs_f64().max(0.001);
        assert!(
            (0.45..=1.8).contains(&ratio),
            "expected no 2:1 RTT asymmetry: auth={auth_elapsed:?}, fb={fb_elapsed:?}, ratio={ratio:.2}"
        );

        // Shut down decoy and verify connect error invalidates cached_fallback_addr.
        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        let closed_client = TcpStream::connect(closed_addr).await.unwrap();
        let (closed_srv, closed_peer) = closed_listener.accept().await.unwrap();
        drop(closed_client);
        let (_shut_tx2, shut_rx2) = watch::channel(false);
        stealth
            .relay_fallback(
                crate::stealth::FallbackStealth {
                    tcp: closed_srv,
                    raw_wire: bytes::BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
                    own_cert_lease: None,
                    preread_elapsed: Duration::ZERO,
                },
                uk_stealth::FallbackRelayLimits::default(),
                closed_peer,
                None,
                &metrics,
                true,
                shut_rx2,
            )
            .await;
        assert_eq!(
            stealth.cached_fallback_addr(),
            None,
            "connect error must invalidate cached_fallback_addr"
        );

        // 2. Local bare-IP decoy (0ms delay) bypasses DNS cache and skips RTT delay (< 2ms).
        let (local_addr, stop_tx2, decoy_task2) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            Arc::clone(&default_key),
            Duration::ZERO,
        )
        .await;
        let mut local_cfg = minimal_stealth_server_config(&key_path);
        local_cfg.stealth.as_mut().unwrap().fallback_dest = local_addr.to_string();
        local_cfg.stealth.as_mut().unwrap().fallback_sni = Some("decoy.example".to_owned());
        let local_stealth = build_stealth_state(&local_cfg).unwrap().unwrap();
        assert!(local_stealth.probe_once_and_update(&metrics).await);
        assert_eq!(local_stealth.cached_fallback_addr(), None);
        let local_prof = local_stealth.fallback_profile();
        let mut std_rng = rand::rngs::OsRng;
        if let Some(med) = local_prof.rtt_median {
            if med < Duration::from_millis(2) {
                assert_eq!(
                    crate::stealth::compute_decoy_rtt_delay(&local_prof, &mut std_rng),
                    None
                );
            }
        }
        let delay_t0 = time::Instant::now();
        let local_provider = uk_stealth::ServerCertProvider::Reality {
            profile: local_prof,
        };
        crate::stealth::apply_decoy_rtt_delay(&local_provider).await;
        assert!(delay_t0.elapsed() < Duration::from_millis(15));

        let _ = stop_tx2.send(());
        let _ = decoy_task2.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[tokio::test]
    async fn r4_2_multi_server_names_distinct_profiles_and_partial_failure_retention() {
        let key_path = write_test_stealth_key_file("r4-2-multi-sni");
        let default_key = make_test_certified_key("default.example", 2);
        let alpha_key = make_test_certified_key("alpha.example", 1);
        let beta_key = make_test_certified_key("beta.example", 6);

        let mut by_sni = std::collections::HashMap::new();
        by_sni.insert("alpha.example".to_owned(), Some(alpha_key));
        by_sni.insert("beta.example".to_owned(), Some(beta_key));
        by_sni.insert("broken.example".to_owned(), None);

        let (decoy_addr, stop_tx, decoy_task) =
            spawn_test_tls13_decoy(by_sni, default_key, Duration::ZERO).await;

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.stealth.as_mut().unwrap().fallback_dest = decoy_addr.to_string();
        cfg.stealth.as_mut().unwrap().fallback_sni = Some("default.example".to_owned());
        cfg.stealth.as_mut().unwrap().server_names =
            Some(vec!["Alpha.Example".to_owned(), "Beta.Example".to_owned()]);

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, snapshot) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let snapshot = snapshot.unwrap();
        let metrics = Arc::new(ServerMetrics::default());

        assert!(stealth.probe_once_and_update(&metrics).await);

        let uk_stealth::ServerCertProvider::Reality {
            profile: alpha_prof,
        } = stealth
            .cert_provider_for_sni(&snapshot, Some("ALPHA.EXAMPLE"))
            .unwrap()
        else {
            panic!("expected reality provider");
        };
        let uk_stealth::ServerCertProvider::Reality { profile: beta_prof } = stealth
            .cert_provider_for_sni(&snapshot, Some("beta.example"))
            .unwrap()
        else {
            panic!("expected reality provider");
        };
        let uk_stealth::ServerCertProvider::Reality {
            profile: default_prof,
        } = stealth.cert_provider_for_sni(&snapshot, None).unwrap()
        else {
            panic!("expected reality provider");
        };
        let uk_stealth::ServerCertProvider::Reality {
            profile: unknown_prof,
        } = stealth
            .cert_provider_for_sni(&snapshot, Some("unseen.example"))
            .unwrap()
        else {
            panic!("expected reality provider");
        };

        assert!(
            alpha_prof.total_flight_bytes < default_prof.total_flight_bytes
                && default_prof.total_flight_bytes < beta_prof.total_flight_bytes,
            "expected distinct per-SNI flight sizes: alpha={}, default={}, beta={}",
            alpha_prof.total_flight_bytes,
            default_prof.total_flight_bytes,
            beta_prof.total_flight_bytes
        );
        assert_eq!(
            unknown_prof.total_flight_bytes,
            default_prof.total_flight_bytes
        );

        // Partial failure when broken.example is added must retain alpha/beta cached profiles.
        stealth.update_server_names(&[
            "alpha.example".to_owned(),
            "beta.example".to_owned(),
            "broken.example".to_owned(),
        ]);
        assert!(!stealth.probe_once_and_update(&metrics).await);
        assert_eq!(
            stealth
                .fallback_profile_for_sni(Some("alpha.example"))
                .total_flight_bytes,
            alpha_prof.total_flight_bytes
        );
        assert_eq!(
            stealth
                .fallback_profile_for_sni(Some("beta.example"))
                .total_flight_bytes,
            beta_prof.total_flight_bytes
        );

        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[tokio::test]
    async fn r4_2_sighup_new_sni_triggers_async_probe_and_caches_profile() {
        let key_path = write_test_stealth_key_file("r4-2-sighup-probe");
        let default_key = make_test_certified_key("alpha.example", 1);
        let gamma_key = make_test_certified_key("gamma.example", 5);

        let mut by_sni = std::collections::HashMap::new();
        by_sni.insert("alpha.example".to_owned(), Some(Arc::clone(&default_key)));
        by_sni.insert("gamma.example".to_owned(), Some(gamma_key));

        let (decoy_addr, stop_tx, decoy_task) =
            spawn_test_tls13_decoy(by_sni, default_key, Duration::ZERO).await;

        let mut current = minimal_stealth_server_config(&key_path);
        current.stealth.as_mut().unwrap().fallback_dest = decoy_addr.to_string();
        current.stealth.as_mut().unwrap().fallback_sni = Some("alpha.example".to_owned());
        current.stealth.as_mut().unwrap().server_names = Some(vec!["alpha.example".to_owned()]);

        let stealth = build_stealth_state(&current).unwrap().unwrap();
        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&current).unwrap();
        let security = SecurityState::new(
            None,
            current.credentials().unwrap(),
            stealth_id,
            current.policy_set().unwrap(),
            Duration::from_secs(current.auth_skew_seconds()),
        );
        let metrics = Arc::new(ServerMetrics::default());

        let initial_ok = stealth.probe_once_and_update(&metrics).await;
        assert!(initial_ok);
        let alpha_bytes = stealth
            .fallback_profile_for_sni(Some("alpha.example"))
            .total_flight_bytes;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let probe_task = stealth
            .spawn_flight_probe_task(
                security.clone(),
                shutdown_rx,
                Arc::clone(&metrics),
                initial_ok,
            )
            .unwrap();
        // Yield once so the spawned task reaches `tokio::select!`.
        tokio::task::yield_now().await;

        let done_notify = stealth.probe_completed_notifier();
        let probe_done = done_notify.notified();
        tokio::pin!(probe_done);
        probe_done.as_mut().enable();

        // SIGHUP adds gamma.example -> triggers immediate async probe without blocking reload.
        let mut reloaded = current.clone();
        reloaded.stealth.as_mut().unwrap().server_names =
            Some(vec!["alpha.example".to_owned(), "gamma.example".to_owned()]);
        apply_security_reload(&current, &security, Some(&stealth), None, reloaded).unwrap();

        time::timeout(Duration::from_secs(5), probe_done)
            .await
            .expect("SIGHUP new SNI must trigger async probe promptly");

        let gamma_bytes = stealth
            .fallback_profile_for_sni(Some("gamma.example"))
            .total_flight_bytes;
        assert!(
            gamma_bytes > alpha_bytes,
            "expected newly probed gamma.example ({gamma_bytes}) > alpha.example ({alpha_bytes})"
        );

        let _ = shutdown_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task).await;
        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    fn write_0600_test_file(path: &std::path::Path, bytes: &[u8]) {
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, bytes).unwrap();
        }
    }

    async fn alloc_dead_loopback_addr() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    }

    async fn run_single_fallback_expect_server_hello(
        stealth: &Arc<StealthState>,
        snapshot: &StealthIdentitySnapshot,
        credentials: &[uk_auth::Credential],
        auth_skew: Duration,
        metrics: &Arc<ServerMetrics>,
        sni: &str,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uk_stealth::client_hello::build_client_hello;

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_stealth = Arc::clone(stealth);
        let srv_id = snapshot.clone();
        let srv_creds = credentials.to_vec();
        let srv_metrics = Arc::clone(metrics);
        let (_shut_tx, shut_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            let (tcp, peer) = srv_listener.accept().await.unwrap();
            let srv_auth = AuthenticationSnapshot {
                generation: 1,
                tls_acceptor: None,
                credentials: Arc::new(srv_creds),
                stealth: Some(srv_id),
                own_cert_status: crate::security::OwnCertStatusHandle::default(),
                auth_skew,
            };
            let StealthAdmission::Fallback(fb) = srv_stealth
                .admit_or_fallback(tcp, &srv_auth, None, None, &srv_metrics)
                .await
                .unwrap()
            else {
                panic!("expected fallback stealth connection");
            };
            srv_stealth
                .relay_fallback(
                    fb,
                    uk_stealth::FallbackRelayLimits::default(),
                    peer,
                    None,
                    &srv_metrics,
                    true,
                    shut_rx,
                )
                .await;
        });

        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            sni,
            None,
            true,
        )
        .unwrap();
        let mut client = TcpStream::connect(srv_addr).await.unwrap();
        client.write_all(&built.wire_record).await.unwrap();
        let mut hdr = [0_u8; 6];
        time::timeout(Duration::from_secs(3), client.read_exact(&mut hdr))
            .await
            .expect("ServerHello header read timed out")
            .unwrap();
        assert_eq!(hdr[0], 0x16, "expected TLS handshake record: {hdr:02x?}");
        assert_eq!(
            &hdr[1..3],
            &[0x03, 0x03],
            "expected TLS 1.2 legacy record version"
        );
        assert_eq!(
            hdr[5], 0x02,
            "expected ServerHello handshake type: {hdr:02x?}"
        );
        drop(client);
        time::timeout(Duration::from_secs(3), accept_task)
            .await
            .expect("accept_task timed out")
            .unwrap();
    }

    async fn run_single_fallback_expect_eof(
        stealth: &Arc<StealthState>,
        snapshot: &StealthIdentitySnapshot,
        credentials: &[uk_auth::Credential],
        auth_skew: Duration,
        metrics: &Arc<ServerMetrics>,
        sni: &str,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uk_stealth::client_hello::build_client_hello;

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_stealth = Arc::clone(stealth);
        let srv_id = snapshot.clone();
        let srv_creds = credentials.to_vec();
        let srv_metrics = Arc::clone(metrics);
        let (_shut_tx, shut_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            let (tcp, peer) = srv_listener.accept().await.unwrap();
            let srv_auth = AuthenticationSnapshot {
                generation: 1,
                tls_acceptor: None,
                credentials: Arc::new(srv_creds),
                stealth: Some(srv_id),
                own_cert_status: crate::security::OwnCertStatusHandle::default(),
                auth_skew,
            };
            let StealthAdmission::Fallback(fb) = srv_stealth
                .admit_or_fallback(tcp, &srv_auth, None, None, &srv_metrics)
                .await
                .unwrap()
            else {
                panic!("expected fallback stealth connection");
            };
            srv_stealth
                .relay_fallback(
                    fb,
                    uk_stealth::FallbackRelayLimits::default(),
                    peer,
                    None,
                    &srv_metrics,
                    true,
                    shut_rx,
                )
                .await;
        });

        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            sni,
            None,
            true,
        )
        .unwrap();
        let mut client = TcpStream::connect(srv_addr).await.unwrap();
        client.write_all(&built.wire_record).await.unwrap();
        let mut buf = [0_u8; 64];
        let n = time::timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("expected clean EOF when all fallback addresses fail")
            .unwrap();
        assert_eq!(n, 0, "expected 0 bytes / clean EOF on unreachable fallback");
        drop(client);
        time::timeout(Duration::from_secs(3), accept_task)
            .await
            .expect("accept_task timed out")
            .unwrap();
    }

    #[tokio::test]
    async fn r2_pinned_self_signed_multi_addr_fallback_failover_and_advances_active_idx() {
        let key_path = write_test_stealth_key_file("r2-pinned-ss-failover");
        let dir = key_path.parent().unwrap();
        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let cert_path = dir.join("pinned.crt");
        let tls_key_path = dir.join("pinned.key");
        write_0600_test_file(&cert_path, generated.cert_pem.as_bytes());
        write_0600_test_file(&tls_key_path, generated.key_pem.as_bytes());

        let default_key = make_test_certified_key("decoy.example", 1);
        let (live_addr, stop_tx, decoy_task) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            default_key,
            Duration::ZERO,
        )
        .await;
        let dead_addr = alloc_dead_loopback_addr().await;

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let stealth_cfg = cfg.stealth.as_mut().unwrap();
        stealth_cfg.mode = "pinned_self_signed".to_owned();
        stealth_cfg.fallback_dest = format!("localhost:{}", live_addr.port());
        stealth_cfg.fallback_sni = None;
        stealth_cfg.server_names = None;
        stealth_cfg.max_fallback_connections = Some(1);

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        assert_eq!(stealth.mode(), StealthServerMode::PinnedSelfSigned);
        let (_acc, snapshot) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let snapshot = snapshot.unwrap();
        let credentials = cfg.credentials().unwrap();
        let auth_skew = Duration::from_secs(cfg.auth_skew_seconds());
        let metrics = Arc::new(ServerMetrics::default());

        // Seed [dead_addr, live_addr] at active_idx = 0 (without running startup probe).
        stealth.set_cached_fallback_addrs_for_test(vec![dead_addr, live_addr], 0);

        // Connection #1: fails over from dead_addr to live_addr immediately on first attempt.
        run_single_fallback_expect_server_hello(
            &stealth,
            &snapshot,
            &credentials,
            auth_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(
            stealth.cached_fallback_state_for_test(),
            Some((vec![dead_addr, live_addr], 1))
        );
        assert_eq!(stealth.cached_fallback_addr(), Some(live_addr));

        // Connection #2: sticky active_idx = 1 dials live_addr directly and preserves cache.
        run_single_fallback_expect_server_hello(
            &stealth,
            &snapshot,
            &credentials,
            auth_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(
            stealth.cached_fallback_state_for_test(),
            Some((vec![dead_addr, live_addr], 1))
        );
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 2\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn r2_reality_ttl_expiry_multi_addr_fallback_failover_and_re_resolve() {
        let key_path = write_test_stealth_key_file("r2-reality-ttl-failover");
        let default_key = make_test_certified_key("decoy.example", 1);
        let (live_addr, stop_tx, decoy_task) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            default_key,
            Duration::ZERO,
        )
        .await;
        let dead_addr = alloc_dead_loopback_addr().await;

        let mut cfg = minimal_stealth_server_config(&key_path);
        let stealth_cfg = cfg.stealth.as_mut().unwrap();
        stealth_cfg.fallback_dest = format!("localhost:{}", live_addr.port());
        stealth_cfg.fallback_sni = Some("decoy.example".to_owned());
        stealth_cfg.server_names = Some(vec!["decoy.example".to_owned()]);
        stealth_cfg.max_fallback_connections = Some(1);

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, snapshot) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let snapshot = snapshot.unwrap();
        let credentials = cfg.credentials().unwrap();
        let auth_skew = Duration::from_secs(cfg.auth_skew_seconds());
        let metrics = Arc::new(ServerMetrics::default());

        assert!(stealth.probe_once_and_update(&metrics).await);

        // Phase A: multi-address result [dead_addr, live_addr] starting at active_idx = 0.
        stealth.set_cached_fallback_addrs_for_test(vec![dead_addr, live_addr], 0);
        run_single_fallback_expect_server_hello(
            &stealth,
            &snapshot,
            &credentials,
            auth_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(
            stealth.cached_fallback_state_for_test(),
            Some((vec![dead_addr, live_addr], 1))
        );

        // Phase B: simulated 60s TTL expiration forces fresh DNS resolution + failover.
        assert!(stealth.expire_cached_fallback_addr_for_test());
        assert_eq!(stealth.cached_fallback_addr(), None);
        run_single_fallback_expect_server_hello(
            &stealth,
            &snapshot,
            &credentials,
            auth_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert!(stealth.cached_fallback_addr().is_some());

        // Phase C: within-TTL stale [dead_addr] fails -> clears cache -> re-resolves localhost:<live_port>.
        stealth.set_cached_fallback_addrs_for_test(vec![dead_addr], 0);
        run_single_fallback_expect_server_hello(
            &stealth,
            &snapshot,
            &credentials,
            auth_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert!(stealth.cached_fallback_addr().is_some());
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 3\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn r2_uds_bare_ip_fallback_and_error_invalidation_no_leak() {
        let key_path = write_test_stealth_key_file("r2-uds-bare-ip-leak");
        let default_key = make_test_certified_key("decoy.example", 1);
        let metrics = Arc::new(ServerMetrics::default());

        // Part A: UDS fallback_dest bypasses DNS cache and relays cleanly.
        #[cfg(unix)]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let uds_path =
                std::env::temp_dir().join(format!("uk-r2-uds-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&uds_path);
            let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(TestPerSniCertResolver {
                    by_sni: std::collections::HashMap::new(),
                    default_key: Arc::clone(&default_key),
                }));
            srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
            let (uds_stop_tx, mut uds_stop_rx) = tokio::sync::oneshot::channel::<()>();
            let uds_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = uds_listener.accept() => {
                            let Ok((uds, _)) = res else { break };
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                if let Ok(mut tls) = acceptor.accept(uds).await {
                                    let mut buf = [0_u8; 32];
                                    let _ = time::timeout(Duration::from_millis(200), tls.read(&mut buf)).await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                        _ = &mut uds_stop_rx => break,
                    }
                }
            });

            let mut uds_cfg = minimal_stealth_server_config(&key_path);
            uds_cfg.stealth.as_mut().unwrap().fallback_dest =
                format!("unix://{}", uds_path.display());
            uds_cfg.stealth.as_mut().unwrap().max_fallback_connections = Some(1);
            let uds_stealth = build_stealth_state(&uds_cfg).unwrap().unwrap();
            let (_acc, uds_snap) = load_server_tls_and_stealth_identity(&uds_cfg).unwrap();
            let uds_snap = uds_snap.unwrap();
            let uds_creds = uds_cfg.credentials().unwrap();
            let uds_skew = Duration::from_secs(uds_cfg.auth_skew_seconds());

            assert_eq!(uds_stealth.cached_fallback_addr(), None);
            run_single_fallback_expect_server_hello(
                &uds_stealth,
                &uds_snap,
                &uds_creds,
                uds_skew,
                &metrics,
                "decoy.example",
            )
            .await;
            assert_eq!(uds_stealth.cached_fallback_addr(), None);
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_active_fallbacks 0\n")
            );

            let _ = uds_stop_tx.send(());
            let _ = uds_task.await;
            let _ = std::fs::remove_file(&uds_path);
        }

        // Part B: Bare-IP fallback_dest bypasses DNS cache, then cleanly returns EOF when closed.
        let (bare_addr, stop_tx, decoy_task) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            default_key,
            Duration::ZERO,
        )
        .await;
        let mut bare_cfg = minimal_stealth_server_config(&key_path);
        bare_cfg.stealth.as_mut().unwrap().fallback_dest = bare_addr.to_string();
        bare_cfg.stealth.as_mut().unwrap().max_fallback_connections = Some(1);
        let bare_stealth = build_stealth_state(&bare_cfg).unwrap().unwrap();
        let (_acc, bare_snap) = load_server_tls_and_stealth_identity(&bare_cfg).unwrap();
        let bare_snap = bare_snap.unwrap();
        let bare_creds = bare_cfg.credentials().unwrap();
        let bare_skew = Duration::from_secs(bare_cfg.auth_skew_seconds());

        run_single_fallback_expect_server_hello(
            &bare_stealth,
            &bare_snap,
            &bare_creds,
            bare_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(bare_stealth.cached_fallback_addr(), None);

        let _ = stop_tx.send(());
        let _ = decoy_task.await;
        run_single_fallback_expect_eof(
            &bare_stealth,
            &bare_snap,
            &bare_creds,
            bare_skew,
            &metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(bare_stealth.cached_fallback_addr(), None);
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_stealth_active_fallbacks 0\n")
        );

        // Part C: All cached addrs dead + re-resolve exhausted -> cache cleared & zero permit leak.
        let dead_addr_1 = alloc_dead_loopback_addr().await;
        let dead_addr_2 = alloc_dead_loopback_addr().await;
        let dead_metrics = Arc::new(ServerMetrics::default());
        let mut dead_cfg = minimal_stealth_server_config(&key_path);
        dead_cfg.stealth.as_mut().unwrap().fallback_dest =
            format!("localhost:{}", dead_addr_2.port());
        dead_cfg.stealth.as_mut().unwrap().max_fallback_connections = Some(1);
        let dead_stealth = build_stealth_state(&dead_cfg).unwrap().unwrap();
        let (_acc, dead_snap) = load_server_tls_and_stealth_identity(&dead_cfg).unwrap();
        let dead_snap = dead_snap.unwrap();
        let dead_creds = dead_cfg.credentials().unwrap();
        let dead_skew = Duration::from_secs(dead_cfg.auth_skew_seconds());

        dead_stealth.set_cached_fallback_addrs_for_test(vec![dead_addr_1, dead_addr_2], 0);
        run_single_fallback_expect_eof(
            &dead_stealth,
            &dead_snap,
            &dead_creds,
            dead_skew,
            &dead_metrics,
            "decoy.example",
        )
        .await;
        assert_eq!(dead_stealth.cached_fallback_state_for_test(), None);
        let rendered_1 = dead_metrics.render();
        assert!(rendered_1.contains("uncrowned_king_server_stealth_fallback_total 1\n"));
        assert!(rendered_1.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        // Second probe proves max_fallback_connections = Some(1) permit was released cleanly.
        run_single_fallback_expect_eof(
            &dead_stealth,
            &dead_snap,
            &dead_creds,
            dead_skew,
            &dead_metrics,
            "decoy.example",
        )
        .await;
        let rendered_2 = dead_metrics.render();
        assert!(rendered_2.contains("uncrowned_king_server_stealth_fallback_total 2\n"));
        assert!(rendered_2.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));

        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn r4_2_unreachable_probe_re_resolve_not_cached_and_inflight_sighup_sni_not_reinserted() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let key_path = write_test_stealth_key_file("r4-2-probe-caveats");
        let metrics = Arc::new(ServerMetrics::default());

        // Part 1: Unreachable probe re-resolve must not leave unreachable IP cached.
        let dead_addr = alloc_dead_loopback_addr().await;
        let mut dead_cfg = minimal_stealth_server_config(&key_path);
        dead_cfg.stealth.as_mut().unwrap().fallback_dest =
            format!("localhost:{}", dead_addr.port());
        dead_cfg.stealth.as_mut().unwrap().fallback_sni = Some("decoy.example".to_owned());
        dead_cfg.stealth.as_mut().unwrap().server_names = Some(vec!["decoy.example".to_owned()]);
        let dead_stealth = build_stealth_state(&dead_cfg).unwrap().unwrap();
        dead_stealth.set_cached_fallback_addrs_for_test(vec![dead_addr], 0);
        assert!(!dead_stealth.probe_once_and_update(&metrics).await);
        assert_eq!(
            dead_stealth.cached_fallback_addr(),
            None,
            "unreachable probe re-resolve must not leave dead IP cached"
        );

        // Part 2: In-flight probe must not re-insert or count failures for SIGHUP-removed SNI.
        let default_key = make_test_certified_key("alpha.example", 1);
        let removed_key = make_test_certified_key("removed.example", 4);
        let mut by_sni = std::collections::HashMap::new();
        by_sni.insert("alpha.example".to_owned(), Some(Arc::clone(&default_key)));
        by_sni.insert("removed.example".to_owned(), Some(removed_key));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TestPerSniCertResolver {
                by_sni,
                default_key,
            }));
        server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = listener.local_addr().unwrap();
        let (in_flight_tx, in_flight_rx) = tokio::sync::oneshot::channel::<()>();
        let in_flight_tx = Arc::new(std::sync::Mutex::new(Some(in_flight_tx)));
        let (release_tx, release_rx) = watch::channel(false);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let decoy_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let tls_cfg = Arc::clone(&tls_cfg);
                        let in_flight_tx = Arc::clone(&in_flight_tx);
                        let mut release_rx = release_rx.clone();
                        conns.spawn(async move {
                            let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            if accepted.client_hello().server_name() == Some("removed.example") {
                                if let Some(tx) = in_flight_tx
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .take()
                                {
                                    let _ = tx.send(());
                                }
                                while !*release_rx.borrow() {
                                    if release_rx.changed().await.is_err() {
                                        return;
                                    }
                                }
                            }
                            if let Ok(mut tls) = accepted.into_stream(tls_cfg).await {
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(Duration::from_millis(200), tls.read(&mut buf)).await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = &mut stop_rx => break,
                }
            }
            while conns.join_next().await.is_some() {}
        });

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.stealth.as_mut().unwrap().fallback_dest = decoy_addr.to_string();
        cfg.stealth.as_mut().unwrap().fallback_sni = Some("alpha.example".to_owned());
        cfg.stealth.as_mut().unwrap().server_names = Some(vec![
            "alpha.example".to_owned(),
            "removed.example".to_owned(),
        ]);
        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let race_metrics = Arc::new(ServerMetrics::default());

        let probe_stealth = Arc::clone(&stealth);
        let probe_metrics = Arc::clone(&race_metrics);
        let probe_handle =
            tokio::spawn(async move { probe_stealth.probe_once_and_update(&probe_metrics).await });

        time::timeout(Duration::from_secs(3), in_flight_rx)
            .await
            .expect("removed.example probe never reached decoy")
            .unwrap();

        // Concurrently SIGHUP-remove "removed.example" while its probe is blocked in-flight.
        stealth.update_server_names(&["alpha.example".to_owned()]);
        release_tx.send(true).unwrap();

        let probe_ok = time::timeout(Duration::from_secs(5), probe_handle)
            .await
            .expect("probe_once_and_update timed out")
            .unwrap();
        assert!(probe_ok);
        assert!(stealth.has_cached_profile_for_sni("alpha.example"));
        assert!(
            !stealth.has_cached_profile_for_sni("removed.example"),
            "in-flight probe must not re-insert SIGHUP-removed SNI"
        );
        assert!(
            !race_metrics
                .render()
                .contains("uncrowned_king_server_stealth_probe_failures_total 1\n")
        );

        let _ = stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(3), decoy_task).await;
        let _ = std::fs::remove_dir_all(key_path.parent().unwrap());
    }

    const OWN_CERT_TEST_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";

    const OWN_CERT_A1_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";

    const OWN_CERT_A2_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICIgIwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAErVdeTTb8c4gglg0b1YkHDy53tWgE8bQsP5
ttnBzucbwwIakmDwmpyxpV0YFPAkn3OVQ3+eHO3WaG+Dy7qOsoiEOm6HXGrwrXYm
/9wAX4ZJrMYVqCtqk3m6SvqxDn2n2bIQfnvpfNKI5L8PfkeiTmNAO9Z+ExXuvJbg
qQmaSdBDM926Cof36gIishG9KdyTu9fSR49/+3FA70hp5Mjeft0EUBBCO35T0GcB
gxJ4tvLPTk3uDt2qtFkBRWaLB1GGoRyfwpyhZa8viBfXBro+VlGmKdUbhsrmVNlG
R0t37qghQxU1xMQCGbhDHpOwLUokqKRltutJ6EIlarHubRwke+k=
-----END CERTIFICATE-----
";

    const OWN_CERT_KEY_A_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";

    const OWN_CERT_B_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICMwMwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAuKBNs9+IoCoWOzEtIxchltvGQ8oCFNCIhXtlQG/v9OvS68QKicm4M+mbrA5H
qHsK6IvD3CAu74+x86jY9b7y0ZdZNElXaBWTkzQuaXlUL8lBJULXJF9zWlnJqN1m
aLtX8dMiBC2hYrqwtMB+yBqDhCP8RpRnJrk1fTRajGVGgDpujGtEWlK+bfkiNZ0a
DrBhFKXvCx0Rn3W+9LJsiryzlSMNQQuJrQCaDvnrUTee87taEpvz9qoMtNxveMdg
RivSFJwY96mn9JfSwt8v87ACaAbAvEyIbSD0sb91UHQHv3/gkn1lh1ZokAZhM0gC
KGxSGPK4BJ4fn02HCURg49h1wwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAJIkPFZzDu4KoIFR1rj8KunOu52JYtSvwr81
uk8PRkTDIfyAyTdbtzwBSsjVclhh9l5jZJhHcZcAZMbyivPXBJ9RPjx7SfLqenUH
8n8OsAXpuwbwBGKSdq6YmwmZigOWEWyC/56cSVg2ue5xOZVHchnPa6l0YH7EF84G
61Xz2/8hSknQ+9XCw2ILt6kO97BZkPtAb+gycGAYEnKBzOrDFUJzMizIB0Hy/wUU
m2r9pq+0lgqXLwiHtrmVhmbbKLENsKnNo19AMe/9xuNSNJ9jpProyTw6oNJ4rPw8
rFZ3E7YizlDU+EfhVrh2tQNGXvz+wai/IeRmDKpWYDxQjdi02TQ=
-----END CERTIFICATE-----
";

    const OWN_CERT_KEY_B_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC4oE2z34igKhY7
MS0jFyGW28ZDygIU0IiFe2VAb+/069LrxAqJybgz6ZusDkeoewroi8PcIC7vj7Hz
qNj1vvLRl1k0SVdoFZOTNC5peVQvyUElQtckX3NaWcmo3WZou1fx0yIELaFiurC0
wH7IGoOEI/xGlGcmuTV9NFqMZUaAOm6Ma0RaUr5t+SI1nRoOsGEUpe8LHRGfdb70
smyKvLOVIw1BC4mtAJoO+etRN57zu1oSm/P2qgy03G94x2BGK9IUnBj3qaf0l9LC
3y/zsAJoBsC8TIhtIPSxv3VQdAe/f+CSfWWHVmiQBmEzSAIobFIY8rgEnh+fTYcJ
RGDj2HXDAgMBAAECggEAFjS9s81GhxEY1GzBQ4+0LAtqCNxCrNM6IGfrkTkFcP1u
RIozREhdXe0Smrqq9sI52Sd6Wr8KNikf27Eqyz/4v6nHAmlx2GSD9/gWPvxnWkoI
Cl3EN609WBglj6h1eVJTLRRaaos8dn4C4/KlLRc3S0zyumB+GaO8Ib+Kxokl1iU8
uv2Jlul1LjWf5zkik/OYmV6RmCXO7PBFoHyH54lTMV0dYeZ5rgdEJ0JC3tCkrSfG
+rrXesOVdGn4kiE1wywvdpVtjBKhcLcS6+QfuV4qiT/CBF78BI4LXpCX/6bIgCjS
Rz8lH0wInUGT+wcPvppHcBXiJOtuUS5qUkfqqfZ/9QKBgQDbVIsdw1Nctxq2I7v7
QNYeZ3K2JYJVeitr/HtmZhE9XWXbIEd/rFYn1FHafkNtg8MrX5o3SUe69kdW8MYI
aKxZ9Pg8+787X8Bwv9tgHCYZQwtqcCQZlYYhwPfHYdsj6c5FkpOkzAyEXpoaPIMD
uIIx8sv3N8ovuilcK8bGOb9EHQKBgQDXfmgtlxwWnz+GVRsEXXGqpx8WcrANwJru
Dh2U8UR4QfWViiRc/1osYvJvEeCsugS/I/e2CETW3icIIIpmUkEkNePupF5Awjo9
Ca/8KDcUy9r3EhrxQJnV/WYE3XCx2r/uCokbBQGiByoENDsamwsSewks49Xcncgg
pRICdwG7XwKBgQCA2mxYcfY5lAEHXHsFoxOoDRJhXCvz17BG4rAEepZKPOKoF5Cp
uy9qetwTxvYKEszIYIQTUuPnPOSweQd+zS/kMXzdJvE0Co7eLnjNP/xJ/w9n2rX6
qdOBZQKsihraQHPEf9ZpjM8VvRY/r6kwuGcUvRWDCa2o2G+QDM/ciPSLKQKBgGPl
gIvp6iZ+imdOmqiqXOAceyff4MdvSyMiPgpm0jPhd+Rr1rGZ2oaLFBHzOrE3xq2J
EfM74BWvhG6bDy2h4frUVKazYdIpd/AFxqRhTC+C1S4GIaFHLklqH9oPgYehfanv
DmINLxWatpqeT+vkhfx6NuWtdN3B8x1XCINGAfKHAoGAA/MXd33AqPfyRB9K/9Jn
Rf4+Ypn6Auxh5a7e927SKBZGVdtuMd3yzxgaU3HFBGKZdWAYbu6KMPPLk38SLSLd
5xRbr7QDtgEOBkulXlf++Mvv9FFZuTazhGMCMVBaFRR7bn3zomNqd7csctZ0CtAv
WSId85PMfyMOUHAhveYiR80=
-----END PRIVATE KEY-----
";

    fn parse_pem_certified_key(cert_pem: &str, key_pem: &str) -> Arc<rustls::sign::CertifiedKey> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        Arc::new(rustls::sign::CertifiedKey::new(certs, signing))
    }

    #[derive(Debug)]
    struct DynamicTestCertResolver(Arc<std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>>);

    impl rustls::server::ResolvesServerCert for DynamicTestCertResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(
                &self
                    .0
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ))
        }
    }

    async fn spawn_dynamic_own_cert_fallback(
        cert_pem: &str,
        key_pem: &str,
        initial_enabled: bool,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        Arc<std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let active_key = Arc::new(std::sync::RwLock::new(parse_pem_certified_key(
            cert_pem, key_pem,
        )));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicTestCertResolver(Arc::clone(&active_key))));
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (enabled_tx, enabled_rx) = watch::channel(initial_enabled);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        if !*enabled_rx.borrow() {
                            drop(tcp);
                            continue;
                        }
                        let acceptor = acceptor.clone();
                        conns.spawn(async move {
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 512];
                                let _ = time::timeout(
                                    Duration::from_millis(300),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = &mut stop_rx => break,
                }
            }
            while conns.join_next().await.is_some() {}
        });

        (addr, enabled_tx, active_key, stop_tx, task)
    }

    async fn http_get_obs(addr: SocketAddr, path: &str) -> Result<String, io::Error> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = TcpStream::connect(addr).await?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await?;
        Ok(resp)
    }

    async fn poll_readyz_prefix(obs_addr: SocketAddr, prefix: &str, timeout: Duration) -> String {
        let deadline = time::Instant::now() + timeout;
        loop {
            if let Ok(resp) = http_get_obs(obs_addr, "/readyz").await {
                if resp.starts_with(prefix) {
                    return resp;
                }
            }
            assert!(
                time::Instant::now() < deadline,
                "timed out waiting for /readyz {prefix:?}"
            );
            time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn alloc_loopback_addr() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    fn own_cert_check_config_rejects_malformed_cert_der_offline_without_network() {
        let key_path = write_test_stealth_key_file("astra-offline-check-cfg");
        let dir = key_path.parent().unwrap();
        let cert_path = dir.join("own.crt");
        let tls_key_path = dir.join("own.key");
        let ca_path = dir.join("ca.crt");

        // Bind a TCP listener that must receive zero outbound connections during check_config.
        let sink_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sink_listener.set_nonblocking(true).unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();

        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(
            &cert_path,
            b"-----BEGIN CERTIFICATE-----\nMAYBAgM=\n-----END CERTIFICATE-----\n",
        );

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let stealth_cfg = cfg.stealth.as_mut().unwrap();
        stealth_cfg.mode = "own_cert".to_owned();
        stealth_cfg.fallback_dest = sink_addr.to_string();
        stealth_cfg.fallback_sni = Some("localhost".to_owned());
        stealth_cfg.server_names = Some(vec!["localhost".to_owned()]);

        let err = check_config(&cfg)
            .expect_err("malformed own_cert leaf DER must fail offline check_config")
            .to_string();
        assert!(
            err.contains("SubjectPublicKeyInfo") || err.contains("SPKI"),
            "unexpected error: {err}"
        );
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "check_config must perform zero outbound network calls"
        );

        // Positive control: valid own_cert PEM passes offline check_config with zero network calls.
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        check_config(&cfg).unwrap();
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "valid check_config must perform zero outbound network calls"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn c13_04_check_config_and_prepare_reload_reject_malformed_fallback_ca_der_offline() {
        const MALFORMED_DER_PEM: &[u8] =
            b"-----BEGIN CERTIFICATE-----\nMAYBAgM=\n-----END CERTIFICATE-----\n";

        let key_path = write_test_stealth_key_file("c13-04-offline-fallback-ca");
        let dir = key_path.parent().unwrap();
        let cert_path = dir.join("own.crt");
        let tls_key_path = dir.join("own.key");
        let valid_ca_path = dir.join("valid-ca.crt");
        let bad_ca_path = dir.join("bad-ca.crt");

        // Bind a nonblocking TCP listener that MUST receive zero outbound connections during
        // both offline `check_config` and `prepare_security_reload`.
        let sink_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        sink_listener.set_nonblocking(true).unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();

        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        std::fs::write(&valid_ca_path, OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        std::fs::write(&bad_ca_path, MALFORMED_DER_PEM).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&valid_ca_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            std::fs::set_permissions(&bad_ca_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut base_cfg = minimal_stealth_server_config(&key_path);
        base_cfg.cert_path = cert_path.to_string_lossy().into_owned();
        base_cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let stealth_cfg = base_cfg.stealth.as_mut().unwrap();
        stealth_cfg.mode = "own_cert".to_owned();
        stealth_cfg.fallback_dest = sink_addr.to_string();
        stealth_cfg.fallback_sni = Some("localhost".to_owned());
        stealth_cfg.server_names = Some(vec!["localhost".to_owned()]);
        stealth_cfg.fallback_ca_cert_path = Some(valid_ca_path.to_string_lossy().into_owned());

        // Positive control: valid 0644 CA passes offline `check_config` with zero network I/O.
        check_config(&base_cfg).unwrap();
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "valid check_config must perform zero outbound network calls"
        );

        let mut bad_cfg = base_cfg.clone();
        let bad_ca_str = bad_ca_path.to_string_lossy().into_owned();
        bad_cfg.stealth.as_mut().unwrap().fallback_ca_cert_path = Some(bad_ca_str.clone());

        // 1. `check_config` MUST fail closed offline on malformed fallback CA DER.
        let check_err = check_config(&bad_cfg)
            .expect_err("malformed own_cert fallback CA DER must fail offline check_config")
            .to_string();
        assert!(
            check_err.contains("invalid stealth fallback CA certificate")
                && check_err.contains(&bad_ca_str),
            "unexpected check_config error: {check_err}"
        );
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "check_config rejection must perform zero outbound network calls"
        );

        // 2. `prepare_security_reload` MUST also fail closed offline before any network probe.
        let reload_err = prepare_security_reload(&base_cfg, false, bad_cfg.clone())
            .err()
            .expect("malformed own_cert fallback CA DER must fail offline prepare_security_reload")
            .to_string();
        assert!(
            reload_err.contains("invalid stealth fallback CA certificate")
                && reload_err.contains(&bad_ca_str),
            "unexpected prepare_security_reload error: {reload_err}"
        );
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "prepare_security_reload rejection must perform zero outbound network calls"
        );

        // 3. Positive control: replacing bad CA with valid CA succeeds offline in both paths.
        std::fs::write(&bad_ca_path, OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&bad_ca_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        check_config(&bad_cfg).unwrap();
        let _prepared = prepare_security_reload(&base_cfg, false, bad_cfg).unwrap();
        assert!(
            matches!(sink_listener.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "valid prepare_security_reload must perform zero outbound network calls"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_rejects_different_cert_der_with_same_spki_on_startup_and_sighup() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use uk_stealth::{
            CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey, connect_stealth_tls, extract_cert_spki_sha256,
        };

        let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let a2_der = CertificateDer::from_pem_slice(OWN_CERT_A2_PEM.as_bytes()).unwrap();
        let b_der = CertificateDer::from_pem_slice(OWN_CERT_B_PEM.as_bytes()).unwrap();

        assert_ne!(
            CertSha256::from_cert_der(a1_der.as_ref()),
            CertSha256::from_cert_der(a2_der.as_ref()),
            "A1 and A2 must have distinct DER SHA-256 fingerprints"
        );
        assert_eq!(
            extract_cert_spki_sha256(a1_der.as_ref()),
            extract_cert_spki_sha256(a2_der.as_ref()),
            "A1 and A2 must share the exact same normalized SPKI SHA-256"
        );
        assert_ne!(
            extract_cert_spki_sha256(b_der.as_ref()),
            extract_cert_spki_sha256(a1_der.as_ref())
        );

        let (fb_addr, _fb_en_tx, _fb_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_A1_PEM, OWN_CERT_KEY_A_PEM, true).await;

        let key_path = write_test_stealth_key_file("astra-boundary-2a");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        // 1. Startup with A2/KEY_A against fallback A1/KEY_A must refuse to start.
        write_0600_test_file(&cert_path, OWN_CERT_A2_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        let obs_fail_addr = alloc_loopback_addr();
        let mut startup_fail_cfg = minimal_stealth_server_config(&key_path);
        startup_fail_cfg.cert_path = cert_path.to_string_lossy().into_owned();
        startup_fail_cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        startup_fail_cfg.observability_listen = Some(obs_fail_addr.to_string());
        let st = startup_fail_cfg.stealth.as_mut().unwrap();
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let listener_fail = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err = time::timeout(
            Duration::from_secs(10),
            run_on_listener_until_shutdown(startup_fail_cfg, listener_fail, future::pending()),
        )
        .await
        .expect("startup SPKI conflict check timed out")
        .expect_err("own_cert startup must fail when cert A2 shares SPKI with fallback A1")
        .to_string();
        assert!(err.contains("SPKI"), "unexpected startup error: {err}");

        // 2. Startup with distinct B/KEY_B succeeds and SIGHUP into A2/KEY_A is atomically rejected.
        write_0600_test_file(&cert_path, OWN_CERT_B_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_B_PEM.as_bytes());
        let obs_addr = alloc_loopback_addr();
        let mut ok_cfg = minimal_stealth_server_config(&key_path);
        ok_cfg.cert_path = cert_path.to_string_lossy().into_owned();
        ok_cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        ok_cfg.observability_listen = Some(obs_addr.to_string());
        let st = ok_cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        ok_cfg.listen = srv_addr.to_string();
        let (reload_handle, reload_rx) = server_reload_channel();
        let (srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(run_on_listener_until_shutdown_with_reload(
            ok_cfg.clone(),
            listener,
            reload_rx,
            async move {
                let _ = srv_stop_rx.await;
            },
        ));

        poll_readyz_prefix(obs_addr, "HTTP/1.1 200 OK", Duration::from_secs(10)).await;

        let pin_b = CertSha256::from_cert_der(b_der.as_ref());
        let client_cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id,
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_b],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_der.clone()]),
            },
            unix_now: None,
        };
        let stream = connect_stealth_tls(TcpStream::connect(srv_addr).await.unwrap(), &client_cfg)
            .await
            .expect("pinned B client must connect before SIGHUP");
        drop(stream);

        // Attempt SIGHUP reload to A2/KEY_A (different DER, same SPKI as fallback A1).
        write_0600_test_file(&cert_path, OWN_CERT_A2_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        let reload_err = reload_handle
            .reload(ok_cfg)
            .await
            .expect_err("SIGHUP into same-SPKI A2 must be rejected");
        assert!(
            matches!(reload_err, ServerReloadError::Rejected(ref msg) if msg.contains("SPKI")),
            "unexpected reload error: {reload_err}"
        );

        let ready_after = http_get_obs(obs_addr, "/readyz").await.unwrap();
        assert!(ready_after.starts_with("HTTP/1.1 200 OK"), "{ready_after}");
        let metrics_body = http_get_obs(obs_addr, "/metrics").await.unwrap();
        assert!(
            metrics_body
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 0\n"),
            "{metrics_body}"
        );
        assert!(
            metrics_body.contains("uncrowned_king_server_config_reload_failures_total 1\n"),
            "{metrics_body}"
        );

        let stream_after =
            connect_stealth_tls(TcpStream::connect(srv_addr).await.unwrap(), &client_cfg)
                .await
                .expect("rejected SIGHUP must preserve live B identity");
        drop(stream_after);

        let _ = srv_stop_tx.send(());
        time::timeout(Duration::from_secs(5), srv_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_unknown_fallback_stays_unready_and_blocks_admission_until_verified() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use uk_stealth::{
            CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey, connect_stealth_tls,
        };

        let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());

        // Start fallback initially disabled (accepts and closes immediately -> <1ms Unknown).
        let (fb_addr, fb_enabled_tx, _fb_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, false).await;

        let key_path = write_test_stealth_key_file("astra-boundary-2b");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());

        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let obs_addr = alloc_loopback_addr();
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        cfg.observability_listen = Some(obs_addr.to_string());
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let (srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(run_on_listener_until_shutdown(cfg, listener, async move {
            let _ = srv_stop_rx.await;
        }));

        // 1. /readyz stays 503 while fallback is unreachable (Unknown).
        poll_readyz_prefix(
            obs_addr,
            "HTTP/1.1 503 Service Unavailable",
            Duration::from_secs(5),
        )
        .await;

        let client_cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id,
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a1],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_der]),
            },
            unix_now: None,
        };

        // 2. Valid UK client is blocked with zero bytes forwarded while Unknown.
        let blocked =
            connect_stealth_tls(TcpStream::connect(srv_addr).await.unwrap(), &client_cfg).await;
        assert!(
            blocked.is_err(),
            "own_cert server in Unknown state must block stealth admission"
        );
        let metrics_deadline = time::Instant::now() + Duration::from_secs(3);
        loop {
            let m = http_get_obs(obs_addr, "/metrics").await.unwrap();
            if m.contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n") {
                assert!(m.contains("uncrowned_king_server_stealth_fallback_total 0\n"));
                assert!(m.contains("uncrowned_king_server_authenticated_sessions_total 0\n"));
                break;
            }
            assert!(time::Instant::now() < metrics_deadline);
            time::sleep(Duration::from_millis(25)).await;
        }

        // 3. Bring fallback up with distinct B/KEY_B -> 5s retry transitions /readyz to 200 OK.
        fb_enabled_tx.send(true).unwrap();
        poll_readyz_prefix(obs_addr, "HTTP/1.1 200 OK", Duration::from_secs(12)).await;

        // 4. UK client now passes TLS + UK v3 AUTH_RESPONSE -> AUTH_ACK roundtrip.
        let mut stream =
            connect_stealth_tls(TcpStream::connect(srv_addr).await.unwrap(), &client_cfg)
                .await
                .expect("verified own_cert server must admit pinned client");
        let exporter = stream.export_keying_material(EXPORTER_LABEL_V3).unwrap();
        let auth_resp = AuthResponseV3::new(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef",
            &exporter,
            try_unix_now().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut auth_payload = BytesMut::new();
        auth_resp.encode(&mut auth_payload).unwrap();
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
        let mut settings_payload = BytesMut::new();
        settings.encode(&mut settings_payload).unwrap();
        write_frames(
            &mut stream,
            &[
                Frame::new(FrameType::AuthResponse, 0, 0, auth_payload.freeze()).unwrap(),
                Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).unwrap(),
            ],
        )
        .await
        .unwrap();

        let limits = FrameLimits {
            max_frame_size: 65_536,
        };
        let ack_frame = read_frame(&mut stream, limits).await.unwrap();
        assert_eq!(ack_frame.header.frame_type, FrameType::AuthAck);
        let mut ack_bytes = ack_frame.payload;
        let ack = AuthAck::decode(&mut ack_bytes).unwrap();
        ack.verify(
            b"0123456789abcdef0123456789abcdef",
            &exporter,
            &auth_resp.tag,
        )
        .unwrap();
        drop(stream);

        let _ = srv_stop_tx.send(());
        time::timeout(Duration::from_secs(5), srv_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_background_reprobe_live_spki_conflict_revokes_readiness_and_admission() {
        use uk_stealth::client_hello::{StealthAuthInput, build_client_hello};
        use uk_stealth::{FingerprintProfile, ShortId, StealthPrivateKey};

        let (fb_addr, _fb_en_tx, fb_active_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await;

        let key_path = write_test_stealth_key_file("astra-boundary-2c-bg");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());

        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let obs_addr = alloc_loopback_addr();
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        cfg.observability_listen = Some(obs_addr.to_string());
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let stealth_id = stealth_id.unwrap();
        let uk_pubkey = stealth_id.leaf_pubkey.unwrap();
        let auth_policy = stealth_id.fallback_auth_policy.clone();
        let creds = cfg.credentials().unwrap();
        let auth_skew = Duration::from_secs(cfg.auth_skew_seconds());
        let security = SecurityState::new(
            None,
            creds.clone(),
            Some(stealth_id.clone()),
            cfg.policy_set().unwrap(),
            auth_skew,
        );
        let metrics = Arc::new(ServerMetrics::default());
        let (obs_stop_tx, obs_stop_rx) = watch::channel(false);
        let obs_task = start_observability(&cfg, Arc::clone(&metrics), obs_stop_rx)
            .await
            .unwrap();

        let verdict = stealth
            .probe_startup_own_cert(
                &security,
                security.generation(),
                uk_pubkey,
                &auth_policy,
                &metrics,
            )
            .await;
        assert_eq!(verdict, stealth::OwnCertProbeVerdict::VerifiedDistinct);
        metrics.set_ready(true);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let probe_task = stealth
            .spawn_flight_probe_task(security.clone(), shutdown_rx, Arc::clone(&metrics), true)
            .unwrap();
        tokio::task::yield_now().await;

        let ready_before = http_get_obs(obs_addr, "/readyz").await.unwrap();
        assert!(
            ready_before.starts_with("HTTP/1.1 200 OK"),
            "{ready_before}"
        );

        let make_admit_check = |ch_wire: Vec<u8>| {
            let stealth = Arc::clone(&stealth);
            let security = security.clone();
            let metrics = Arc::clone(&metrics);
            async move {
                use tokio::io::AsyncWriteExt as _;
                let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let a = l.local_addr().unwrap();
                let w = tokio::spawn(async move {
                    let mut c = TcpStream::connect(a).await.unwrap();
                    c.write_all(&ch_wire).await.unwrap();
                    c
                });
                let (srv, _) = l.accept().await.unwrap();
                let _cli = w.await.unwrap();
                let auth = security.authentication_snapshot();
                stealth
                    .admit_or_fallback(srv, &auth, None, Some(&security), &metrics)
                    .await
                    .unwrap()
            }
        };

        let ch_ok = uk_stealth::client_hello::build_client_hello(
            &mut rand::rngs::OsRng,
            FingerprintProfile::Chrome,
            "localhost",
            Some(StealthAuthInput {
                server_public_key: pub_key,
                short_id: short_id.clone(),
                unix_now: uk_auth::unix_now(),
            }),
            true,
        )
        .unwrap();
        assert!(matches!(
            make_admit_check(ch_ok.wire_record).await,
            StealthAdmission::Admitted(_)
        ));

        // Rotate fallback in-place to A2/KEY_A (colliding SPKI with active A1) and trigger background reprobe.
        *fb_active_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            parse_pem_certified_key(OWN_CERT_A2_PEM, OWN_CERT_KEY_A_PEM);

        let done_notify = stealth.probe_completed_notifier();
        let notified = done_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        stealth.notify_probe_for_test();
        time::timeout(Duration::from_secs(5), notified)
            .await
            .expect("background reprobe timed out");

        let ready_after = http_get_obs(obs_addr, "/readyz").await.unwrap();
        assert!(
            ready_after.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{ready_after}"
        );
        let metrics_body = http_get_obs(obs_addr, "/metrics").await.unwrap();
        assert!(
            metrics_body
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
            "{metrics_body}"
        );

        let ch_blocked = build_client_hello(
            &mut rand::rngs::OsRng,
            FingerprintProfile::Chrome,
            "localhost",
            Some(StealthAuthInput {
                server_public_key: pub_key,
                short_id,
                unix_now: uk_auth::unix_now(),
            }),
            true,
        )
        .unwrap();
        assert!(matches!(
            make_admit_check(ch_blocked.wire_record).await,
            StealthAdmission::BlockedUnsafeFallback
        ));

        let _ = shutdown_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task).await;
        stop_observability(obs_stop_tx, obs_task).await;
        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_sighup_probe_does_not_block_accept_or_shutdown() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use uk_stealth::{
            CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey, connect_stealth_tls,
        };

        let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());

        // Decoy serves TLS 1.3 cleanly at startup (`hold_probe_open = false`),
        // then holds subsequent probe connections open after reading ClientHello
        // (`hold_probe_open = true`) until shutdown so the SIGHUP probe stays
        // actively in-flight on network I/O.
        let active_key = Arc::new(std::sync::RwLock::new(parse_pem_certified_key(
            OWN_CERT_B_PEM,
            OWN_CERT_KEY_B_PEM,
        )));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut fb_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicTestCertResolver(Arc::clone(&active_key))));
        fb_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let fb_acceptor = TlsAcceptor::from(Arc::new(fb_tls_cfg));
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let hold_probe_open = Arc::new(AtomicBool::new(false));
        let probe_entered_notify = Arc::new(tokio::sync::Notify::new());
        let (fb_stop_tx, fb_stop_rx) = watch::channel(false);

        let fb_hold = Arc::clone(&hold_probe_open);
        let fb_entered = Arc::clone(&probe_entered_notify);
        let mut fb_loop_stop = fb_stop_rx.clone();
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    res = fb_listener.accept() => {
                        let Ok((mut tcp, _)) = res else { break };
                        let acceptor = fb_acceptor.clone();
                        let hold = Arc::clone(&fb_hold);
                        let entered = Arc::clone(&fb_entered);
                        let mut stop_rx = fb_stop_rx.clone();
                        conns.spawn(async move {
                            if hold.load(Ordering::Acquire) {
                                let mut buf = [0_u8; 512];
                                let _ = tcp.read(&mut buf).await;
                                entered.notify_one();
                                wait_for_shutdown(&mut stop_rx).await;
                                return;
                            }
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 512];
                                let _ = time::timeout(
                                    Duration::from_millis(300),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    () = wait_for_shutdown(&mut fb_loop_stop) => break,
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let key_path = write_test_stealth_key_file("astra-nonblocking-sighup");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());

        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let obs_addr = alloc_loopback_addr();
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        cfg.observability_listen = Some(obs_addr.to_string());
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        cfg.listen = srv_addr.to_string();

        let (reload_handle, reload_rx) = server_reload_channel();
        let (srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(run_on_listener_until_shutdown_with_reload(
            cfg.clone(),
            listener,
            reload_rx,
            async move {
                let _ = srv_stop_rx.await;
            },
        ));

        poll_readyz_prefix(obs_addr, "HTTP/1.1 200 OK", Duration::from_secs(10)).await;

        // Switch decoy into hanging-probe mode and start an in-flight SIGHUP reload.
        hold_probe_open.store(true, Ordering::Release);
        let probe_entered = probe_entered_notify.notified();
        tokio::pin!(probe_entered);
        probe_entered.as_mut().enable();

        let reload_task_handle = tokio::spawn(async move { reload_handle.reload(cfg).await });

        time::timeout(Duration::from_secs(5), probe_entered)
            .await
            .expect("SIGHUP probe must reach fallback decoy");

        // (a) While the SIGHUP probe is stalled on fallback_dest, a new incoming
        // stealth client connection must be accepted and authenticated within < 1s.
        let client_cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id,
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a1],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_der]),
            },
            unix_now: None,
        };
        time::timeout(Duration::from_secs(1), async {
            let mut stream =
                connect_stealth_tls(TcpStream::connect(srv_addr).await.unwrap(), &client_cfg)
                    .await
                    .expect("incoming client must not be blocked by in-flight SIGHUP probe");
            let exporter = stream.export_keying_material(EXPORTER_LABEL_V3).unwrap();
            let auth_resp = AuthResponseV3::new(
                b"client".to_vec(),
                b"0123456789abcdef0123456789abcdef",
                &exporter,
                try_unix_now().unwrap(),
                Vec::new(),
            )
            .unwrap();
            let mut auth_payload = BytesMut::new();
            auth_resp.encode(&mut auth_payload).unwrap();
            let mut settings = Settings::default();
            settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
            let mut settings_payload = BytesMut::new();
            settings.encode(&mut settings_payload).unwrap();
            write_frames(
                &mut stream,
                &[
                    Frame::new(FrameType::AuthResponse, 0, 0, auth_payload.freeze()).unwrap(),
                    Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).unwrap(),
                ],
            )
            .await
            .unwrap();

            let limits = FrameLimits {
                max_frame_size: 65_536,
            };
            let ack_frame = read_frame(&mut stream, limits).await.unwrap();
            assert_eq!(ack_frame.header.frame_type, FrameType::AuthAck);
            let mut ack_bytes = ack_frame.payload;
            let ack = AuthAck::decode(&mut ack_bytes).unwrap();
            ack.verify(
                b"0123456789abcdef0123456789abcdef",
                &exporter,
                &auth_resp.tag,
            )
            .unwrap();
        })
        .await
        .expect("accepting and authenticating client during in-flight SIGHUP exceeded 1s");

        assert!(
            !reload_task_handle.is_finished(),
            "SIGHUP probe should still be in-flight while client completed"
        );

        // (b) Triggering shutdown while the SIGHUP probe is stalled must terminate
        // the server promptly without waiting for RELOAD_TIMEOUT (30s) or releasing the decoy.
        let _ = srv_stop_tx.send(());
        time::timeout(Duration::from_secs(2), srv_task)
            .await
            .expect("server shutdown blocked waiting on SIGHUP probe")
            .unwrap()
            .unwrap();
        let reload_res = time::timeout(Duration::from_secs(2), reload_task_handle)
            .await
            .expect("reload handle did not resolve promptly on shutdown")
            .unwrap();
        assert_eq!(reload_res, Err(ServerReloadError::ServerStopped));

        let _ = fb_stop_tx.send(true);
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    const OWN_CERT_C_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICRAQwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAu3ipC5/F3Io5U9rfQQVL2ZAvzEZFKx8d5zjvLzSxIJ7VOMwXy264s7z/psbd
CUWLyzXO5HuuZL/QjTrlO/4fNqo2Ohpy88cO9XKLuh+ktz/jXpAH5oUfSSqTAKrz
hMH53TWEqRL2SSDybN55j2+Kvhq/E1OgFOGW8a1lGuCVDvWPB/EJl9ebgFLQz401
AvCiSU4Fr3Zx0Ec9dcoewyLazNFoFFOPW4Z/psXhkh79JQT354tRUxIfPIpjfMBC
323jyFP86RjjO54XRDaIgECqcKauP2dHEH7R/26xKfWty3K7LcFei930jUC88tzD
v1zNVgRyEmML57LQ+L9NS+UnLwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAIVsmto0WxZO7zieH7KTK7M5b4uD8xJpCQta
cVjw6B3S6ypT/cBl7Vp87SA6+Ybp4FWN23xQ5H9ncOIou7B+qWfzRbo5nof50miB
oHALMe1Ld6CNySU5gTfzb8hK046Ic9kZB9xa90dcaFKDXVYib9N3+3bcvTFX5v8V
16PpsO/ZeRwtaQZQ/HbzY/nrO4h1Pv7HwHNkIBEFKc2JsHg0dD6if/Rwyy0/CZ/6
xa4K/1Hu+sgg+hxZNw2U7oXSjrUGPinbxqRYIiG2rcQZ4hFByxwF9s1Cqe3ZFD+v
vgpqm99mK5k6IhcciaAnzimkZ9Q48ZhRGntdkaX+34CfVgV0flE=
-----END CERTIFICATE-----
";

    const OWN_CERT_KEY_C_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7eKkLn8XcijlT
2t9BBUvZkC/MRkUrHx3nOO8vNLEgntU4zBfLbrizvP+mxt0JRYvLNc7ke65kv9CN
OuU7/h82qjY6GnLzxw71cou6H6S3P+NekAfmhR9JKpMAqvOEwfndNYSpEvZJIPJs
3nmPb4q+Gr8TU6AU4ZbxrWUa4JUO9Y8H8QmX15uAUtDPjTUC8KJJTgWvdnHQRz11
yh7DItrM0WgUU49bhn+mxeGSHv0lBPfni1FTEh88imN8wELfbePIU/zpGOM7nhdE
NoiAQKpwpq4/Z0cQftH/brEp9a3LcrstwV6L3fSNQLzy3MO/XM1WBHISYwvnstD4
v01L5ScvAgMBAAECggEAB81YP7cZDXolM6O2yeZ2Byp0isxb4ZUMcgyRC8ZmHsTt
e80mql1Dy5swipjZJyMhU8Y8A49QLTo8bDxIwQvs8aH42scyBIpCyZ1ISmk5ujSq
+ksFQSdGK43di1gSBXLrOrUY/c5fuKBp5nUF2x3ZyNqlHCFNVsEivpEoVYuGOJaW
ai/vVSvmVzFeIzIW8Y0SjOymkGP1+WeyJqsVo0c5qJvKMOBgAQpf9IjYlPlF2+Vr
fi/7nNmwF/bFQ+vyjxMSJfBvLaZWeX+aW+p4WWHpbkS1VYJZJTn0mWQesNGr0ba/
zbbGPKP+QBs2IZvLYquWOOCPGT29KIcDIOYLXemJNQKBgQDk5yCd4OxW60CCs/J2
FeAhU6k675aZWwVdIEpiunfmtFmlwsu/XR1GiUgmeHRPYPd/f2PPPyuUTIcXy1od
MGdLIXlaLYuaNaIUr76+VFV1MWY8ZALzpHB10Zpzgmhs6X6oSW6T6SbPVaN8dUlt
+fCLodkWmcREW0evVNUyV2Q5PQKBgQDRqfS+BMzPQAQN8wlAZB929sBLMQTWr/M3
oqz+H5ULG0nVfzvMS1b3zEZj4BkSjeq0v34EjqPEdXIrGxxsQ3OLpsCgMMezYX1Q
Yx087YZrzx/RtqEJvGPJugibPMzgdBXQfX5kwoMQXwnfCPZ/Wp020c1oKS8YziaN
ihZJs2vw2wKBgQDQe/8GLTW1mQGhyhodGaGRWSy65DtrpC6HeoCl2aaZd0xroLeI
rVubwi/38iAlqHDkLHgQ7D1aDjXBI1MJYOvDz1JDI1aSdyUP6F435oILgpnWiVTy
6qQPe4BMkstf32+gAXn4uBPEJgEIu57MzygbVadvYVAU3nq1I/QmrNg5FQKBgQCY
cY2c99p+uln4VoSch/AEzIamZT7SZl5eTm6f2xDAYZf+nqM4+HKEe8eWaONyBTPp
Ne6Hm7rhZk+bnfu9kBGcMaOPFcit2a2G3HnuyflZu+Cz16khbhPUIeqODNgePul5
jTVwR6mKJsADpf2sPZNfv44tNPykeYe4k/V+ovFRzwKBgD4/DQEiRAwKi8zrAJk3
lZiPavn80Q3P2tX4SwUM5d7HkQ4H/OZuAV2axTGK/dF9/F9AaE+IlsDX6kRMWh9R
7T8fJTV8BqLRyv9e+FSVhQKu5Yl1M3yt8ToXyJNMxIUpEr+/dhW86LQ5ZKDJR7yV
6X4lp621nFoLqzNEB9kNaZYB
-----END PRIVATE KEY-----
";

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_sighup_key_rotation_straddle_has_zero_diversion_and_blocks_conflicted_gen() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use uk_stealth::{
            CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey, connect_stealth_tls,
        };

        let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let b_der = CertificateDer::from_pem_slice(OWN_CERT_B_PEM.as_bytes()).unwrap();
        let pin_k1 = CertSha256::from_cert_der(a1_der.as_ref());
        let pin_k2 = CertSha256::from_cert_der(b_der.as_ref());
        let pubkey_k1 = uk_stealth::extract_cert_pubkey_fingerprint(a1_der.as_ref()).unwrap();
        let pubkey_k2 = uk_stealth::extract_cert_pubkey_fingerprint(b_der.as_ref()).unwrap();

        let (fb_addr, _fb_en_tx, fb_active_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_C_PEM, OWN_CERT_KEY_C_PEM, true).await;

        let key_path = write_test_stealth_key_file("astra-straddle-toctou");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());

        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, id_k1) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let id_k1 = id_k1.unwrap();
        let auth_policy = id_k1.fallback_auth_policy.clone();
        assert_eq!(id_k1.leaf_pubkey, Some(pubkey_k1));

        let creds = cfg.credentials().unwrap();
        let auth_skew = Duration::from_secs(cfg.auth_skew_seconds());
        let security = SecurityState::new(
            None,
            creds.clone(),
            Some(id_k1),
            cfg.policy_set().unwrap(),
            auth_skew,
        );
        let metrics = Arc::new(ServerMetrics::default());
        let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(300))));

        let verdict = stealth
            .probe_startup_own_cert(
                &security,
                security.generation(),
                pubkey_k1,
                &auth_policy,
                &metrics,
            )
            .await;
        assert_eq!(verdict, stealth::OwnCertProbeVerdict::VerifiedDistinct);
        metrics.set_ready(true);

        // Part 1: Deterministic async `.await` straddle across K1 -> K2 -> K1 rotations.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();

        // Client opens TCP connection without sending ClientHello yet so the server
        // snapshots Generation 1 (K1) and parks inside `read_client_hello_into_buffer().await`.
        let cli_straddle = TcpStream::connect(srv_addr).await.unwrap();
        let (srv_straddle, _) = listener.accept().await.unwrap();
        let auth_gen1 = security.authentication_snapshot();
        assert_eq!(auth_gen1.generation, 1);

        let stealth_task = Arc::clone(&stealth);
        let cfg_task = cfg.clone();
        let replay_task = Arc::clone(&replay_cache);
        let metrics_task = Arc::clone(&metrics);
        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
        let server_straddle_task = tokio::spawn(async move {
            let _ = parked_tx.send(());
            let admission = stealth_task
                .admit_or_fallback(srv_straddle, &auth_gen1, None, None, &metrics_task)
                .await
                .unwrap();
            let StealthAdmission::Admitted(admitted) = admission else {
                panic!("non-conflicted Gen 1 connection must NOT be diverted to fallback");
            };
            let snap = auth_gen1.stealth.clone().unwrap();
            complete_stealth_handshake(
                stealth_task,
                snap,
                *admitted,
                auth_gen1,
                replay_task,
                &cfg_task,
            )
            .await
            .unwrap()
        });
        parked_rx.await.unwrap();
        tokio::task::yield_now().await;

        // Rotate K1 -> K2 while Gen 1 connection is suspended across `.await`.
        write_0600_test_file(&cert_path, OWN_CERT_B_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_B_PEM.as_bytes());
        let prep_k2 = prepare_security_reload(&cfg, false, cfg.clone()).unwrap();
        let probed_k2 = stealth
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(pubkey_k1),
                Some(&auth_policy),
                pubkey_k2,
                &auth_policy,
                &metrics,
            )
            .await
            .unwrap();
        let gen2 = commit_security_reload(
            &security,
            Some(&stealth),
            None,
            Some(&metrics),
            None,
            prep_k2,
            Some(probed_k2),
        )
        .unwrap()
        .unwrap();
        assert_eq!(gen2, 2);

        // Immediately after commit (zero split-commit window), Gen 2 already carries VerifiedDistinct { pubkey_k2 }.
        let auth_gen2 = security.authentication_snapshot();
        assert_eq!(auth_gen2.generation, 2);
        assert!(matches!(
            auth_gen2.own_cert_status.status(),
            security::OwnCertKeyStatus::VerifiedDistinct(ref auth) if auth.uk_pubkey == pubkey_k2
        ));

        // Rotate K2 -> K1 as well while Gen 1 is STILL parked across `.await`.
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        let prep_k1 = prepare_security_reload(&cfg, false, cfg.clone()).unwrap();
        let probed_k1 = stealth
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(pubkey_k2),
                Some(&auth_policy),
                pubkey_k1,
                &auth_policy,
                &metrics,
            )
            .await
            .unwrap();
        let gen3 = commit_security_reload(
            &security,
            Some(&stealth),
            None,
            Some(&metrics),
            None,
            prep_k1,
            Some(probed_k1),
        )
        .unwrap()
        .unwrap();
        assert_eq!(gen3, 3);

        // Release client ClientHello on the parked Gen 1 connection: must complete TLS + UK v3 with K1!
        let client_cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id: short_id.clone(),
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_k1, pin_k2],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_der.clone()]),
            },
            unix_now: None,
        };
        let mut cli_stream = connect_stealth_tls(cli_straddle, &client_cfg)
            .await
            .expect("parked Gen 1 connection must complete stealth TLS without diversion");
        let exporter = cli_stream
            .export_keying_material(EXPORTER_LABEL_V3)
            .unwrap();
        let auth_resp = AuthResponseV3::new(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef",
            &exporter,
            try_unix_now().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut auth_payload = BytesMut::new();
        auth_resp.encode(&mut auth_payload).unwrap();
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
        let mut settings_payload = BytesMut::new();
        settings.encode(&mut settings_payload).unwrap();
        write_frames(
            &mut cli_stream,
            &[
                Frame::new(FrameType::AuthResponse, 0, 0, auth_payload.freeze()).unwrap(),
                Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).unwrap(),
            ],
        )
        .await
        .unwrap();
        let hs_out = server_straddle_task.await.unwrap();
        assert!(hs_out.v3_auth_ack.is_some());
        drop(hs_out);
        drop(cli_stream);

        // Part 2: An in-flight Gen 3 (K1) connection whose generation becomes Conflicted MUST be blocked!
        let cli_conflict = TcpStream::connect(srv_addr).await.unwrap();
        let (srv_conflict, _) = listener.accept().await.unwrap();
        let auth_gen3 = security.authentication_snapshot();
        assert_eq!(auth_gen3.generation, 3);

        let stealth_conflict = Arc::clone(&stealth);
        let metrics_conflict = Arc::clone(&metrics);
        let conflict_admit_task = tokio::spawn(async move {
            stealth_conflict
                .admit_or_fallback(srv_conflict, &auth_gen3, None, None, &metrics_conflict)
                .await
                .unwrap()
        });
        tokio::task::yield_now().await;

        // Rotate decoy out-of-band to A2/KEY_A (collides with Gen 3's K1, distinct from K2).
        *fb_active_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            parse_pem_certified_key(OWN_CERT_A2_PEM, OWN_CERT_KEY_A_PEM);

        // SIGHUP probe to K2 while decoy still serves quarantined prior UK key A2
        // MUST reject recovery (preventing overlapping [K1, K2] client pin diversion
        // to A2) while immediately latching Gen 3 (K1) Conflicted!
        write_0600_test_file(&cert_path, OWN_CERT_B_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_B_PEM.as_bytes());
        let prep_k2_recover = prepare_security_reload(&cfg, false, cfg.clone()).unwrap();
        let quarantined_err = stealth
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(pubkey_k1),
                Some(&auth_policy),
                pubkey_k2,
                &auth_policy,
                &metrics,
            )
            .await
            .err()
            .expect("SIGHUP to K2 must be refused while fallback still serves quarantined key K1");
        assert!(
            quarantined_err.contains("quarantined prior UK public key"),
            "{quarantined_err}"
        );
        assert_eq!(
            security.own_cert_key_status(),
            security::OwnCertKeyStatus::Conflicted
        );

        // Once fallback is replaced off quarantined K1 onto truly independent C,
        // SIGHUP to K2 succeeds and installs Gen 4 (K2) while parked Gen 3 stays blocked.
        *fb_active_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            parse_pem_certified_key(OWN_CERT_C_PEM, OWN_CERT_KEY_C_PEM);
        let probed_k2_recover = stealth
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(pubkey_k1),
                Some(&auth_policy),
                pubkey_k2,
                &auth_policy,
                &metrics,
            )
            .await
            .unwrap();
        let gen4 = commit_security_reload(
            &security,
            Some(&stealth),
            None,
            Some(&metrics),
            None,
            prep_k2_recover,
            Some(probed_k2_recover),
        )
        .unwrap()
        .unwrap();
        assert_eq!(gen4, 4);

        // Now send a valid stealth ClientHello on the parked Gen 3 TCP stream: must be BLOCKED (BlockedUnsafeFallback)!
        let ch_blocked = uk_stealth::client_hello::build_client_hello(
            &mut rand::rngs::OsRng,
            FingerprintProfile::Chrome,
            "localhost",
            Some(uk_stealth::client_hello::StealthAuthInput {
                server_public_key: pub_key,
                short_id: short_id.clone(),
                unix_now: uk_auth::unix_now(),
            }),
            true,
        )
        .unwrap();
        {
            use tokio::io::AsyncWriteExt as _;
            let mut cli_conflict = cli_conflict;
            cli_conflict
                .write_all(&ch_blocked.wire_record)
                .await
                .unwrap();
            let admit_res = conflict_admit_task.await.unwrap();
            assert!(
                matches!(admit_res, StealthAdmission::BlockedUnsafeFallback),
                "conflicted in-flight Gen 3 connection must be blocked with zero fallback forwarding even after recovery SIGHUP to Gen 4"
            );
        }

        // Meanwhile, new Gen 4 (K2) connections are immediately VerifiedDistinct and admitted.
        let auth_gen4 = security.authentication_snapshot();
        assert!(matches!(
            auth_gen4.own_cert_status.status(),
            security::OwnCertKeyStatus::VerifiedDistinct(ref auth) if auth.uk_pubkey == pubkey_k2
        ));
        let ch_gen4 = uk_stealth::client_hello::build_client_hello(
            &mut rand::rngs::OsRng,
            FingerprintProfile::Chrome,
            "localhost",
            Some(uk_stealth::client_hello::StealthAuthInput {
                server_public_key: pub_key,
                short_id,
                unix_now: uk_auth::unix_now(),
            }),
            true,
        )
        .unwrap();
        let mut cli_ok = TcpStream::connect(srv_addr).await.unwrap();
        let (srv_ok, _) = listener.accept().await.unwrap();
        {
            use tokio::io::AsyncWriteExt as _;
            cli_ok.write_all(&ch_gen4.wire_record).await.unwrap();
        }
        let gen4_res = stealth
            .admit_or_fallback(srv_ok, &auth_gen4, None, Some(&security), &metrics)
            .await
            .unwrap();
        assert!(matches!(gen4_res, StealthAdmission::Admitted(_)));
        drop(cli_ok);

        let rendered = metrics.render();
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 0\n"));

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn own_cert_concurrent_sighup_rotations_under_load_zero_fallback_diversions() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use std::sync::atomic::AtomicBool;
        use uk_stealth::{
            CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey, connect_stealth_tls,
        };

        let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let b_der = CertificateDer::from_pem_slice(OWN_CERT_B_PEM.as_bytes()).unwrap();
        let pin_k1 = CertSha256::from_cert_der(a1_der.as_ref());
        let pin_k2 = CertSha256::from_cert_der(b_der.as_ref());

        let (fb_addr, _fb_en_tx, _fb_active_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_C_PEM, OWN_CERT_KEY_C_PEM, true).await;

        let key_path = write_test_stealth_key_file("astra-concurrent-rotations");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());

        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let pub_key = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let obs_addr = alloc_loopback_addr();
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        cfg.observability_listen = Some(obs_addr.to_string());
        let limits_cfg = cfg.limits.get_or_insert_with(Default::default);
        limits_cfg.max_pre_auth_connections = Some(256);
        limits_cfg.max_pre_auth_per_source = Some(128);
        limits_cfg.max_handshakes = Some(128);
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());
        st.replay_capacity = Some(65_536);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        cfg.listen = srv_addr.to_string();

        let (reload_handle, reload_rx) = server_reload_channel();
        let (srv_stop_tx, srv_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(run_on_listener_until_shutdown_with_reload(
            cfg.clone(),
            listener,
            reload_rx,
            async move {
                let _ = srv_stop_rx.await;
            },
        ));

        poll_readyz_prefix(obs_addr, "HTTP/1.1 200 OK", Duration::from_secs(10)).await;

        let stop_workers = Arc::new(AtomicBool::new(false));
        let ok_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut workers = JoinSet::new();

        for _ in 0..4 {
            let stop = Arc::clone(&stop_workers);
            let ok = Arc::clone(&ok_count);
            let ca = ca_der.clone();
            let worker_short_id = short_id.clone();
            workers.spawn(async move {
                let client_cfg = StealthClientConfig {
                    profile: FingerprintProfile::Chrome,
                    sni: "localhost".to_owned(),
                    server_public_key: pub_key,
                    short_id: worker_short_id,
                    verify_mode: CertVerifyMode::OwnCert {
                        pinned_cert_sha256: vec![pin_k1, pin_k2],
                        spider_path: "/".to_owned(),
                        custom_roots: Some(vec![ca]),
                    },
                    unix_now: None,
                };
                let limits = FrameLimits {
                    max_frame_size: 65_536,
                };
                while !stop.load(Ordering::Acquire) {
                    let tcp = TcpStream::connect(srv_addr).await.unwrap();
                    let mut stream = connect_stealth_tls(tcp, &client_cfg)
                        .await
                        .expect("concurrent stealth connection must not fail or divert to decoy");
                    let exporter = stream.export_keying_material(EXPORTER_LABEL_V3).unwrap();
                    let auth_resp = AuthResponseV3::new(
                        b"client".to_vec(),
                        b"0123456789abcdef0123456789abcdef",
                        &exporter,
                        try_unix_now().unwrap(),
                        Vec::new(),
                    )
                    .unwrap();
                    let mut auth_payload = BytesMut::new();
                    auth_resp.encode(&mut auth_payload).unwrap();
                    let mut settings = Settings::default();
                    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
                    let mut settings_payload = BytesMut::new();
                    settings.encode(&mut settings_payload).unwrap();
                    write_frames(
                        &mut stream,
                        &[
                            Frame::new(FrameType::AuthResponse, 0, 0, auth_payload.freeze())
                                .unwrap(),
                            Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze())
                                .unwrap(),
                        ],
                    )
                    .await
                    .unwrap();
                    let ack_frame = read_frame(&mut stream, limits).await.unwrap();
                    assert_eq!(ack_frame.header.frame_type, FrameType::AuthAck);
                    let mut ack_bytes = ack_frame.payload;
                    let ack = AuthAck::decode(&mut ack_bytes).unwrap();
                    ack.verify(
                        b"0123456789abcdef0123456789abcdef",
                        &exporter,
                        &auth_resp.tag,
                    )
                    .unwrap();
                    ok.fetch_add(1, Ordering::Relaxed);
                }
            });
        }

        // Wait until workers have established steady-state throughput before starting rotations.
        let warmup_deadline = time::Instant::now() + Duration::from_secs(5);
        while ok_count.load(Ordering::Relaxed) < 12 {
            assert!(time::Instant::now() < warmup_deadline, "workers stalled");
            tokio::task::yield_now().await;
        }

        // Perform 10 rapid K1 <-> K2 SIGHUP rotations under active concurrent traffic.
        for iter in 0..10 {
            if iter % 2 == 0 {
                write_0600_test_file(&cert_path, OWN_CERT_B_PEM.as_bytes());
                write_0600_test_file(&tls_key_path, OWN_CERT_KEY_B_PEM.as_bytes());
            } else {
                write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
                write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
            }
            let expected_gen = u64::try_from(iter + 2).unwrap();
            let new_gen = reload_handle
                .reload(cfg.clone())
                .await
                .expect("K1<->K2 reload must succeed");
            assert_eq!(new_gen, expected_gen);
        }

        // Let a few post-final-rotation connections complete, then stop workers cleanly.
        let post_target = ok_count.load(Ordering::Relaxed) + 12;
        let post_deadline = time::Instant::now() + Duration::from_secs(5);
        while ok_count.load(Ordering::Relaxed) < post_target {
            assert!(
                time::Instant::now() < post_deadline,
                "post-rotation traffic stalled"
            );
            tokio::task::yield_now().await;
        }

        stop_workers.store(true, Ordering::Release);
        while let Some(joined) = workers.join_next().await {
            joined.expect("worker panicked or failed stealth auth");
        }

        let metrics_body = http_get_obs(obs_addr, "/metrics").await.unwrap();
        assert!(
            metrics_body.contains("uncrowned_king_server_stealth_fallback_total 0\n"),
            "unexpected fallback diversions during K1<->K2 rotation:\n{metrics_body}"
        );
        assert!(
            metrics_body.contains("uncrowned_king_server_config_reload_successes_total 10\n"),
            "{metrics_body}"
        );
        assert!(ok_count.load(Ordering::Relaxed) >= 24);

        let _ = srv_stop_tx.send(());
        time::timeout(Duration::from_secs(5), srv_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn own_cert_check_config_rejects_self_pin_and_invalid_ca_and_hot_reloads_ca_and_pins() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};

        let key_path = write_test_stealth_key_file("m2-offline-pin-ca");
        let dir = key_path.parent().unwrap();
        let cert_path = dir.join("own.crt");
        let tls_key_path = dir.join("own.key");
        let ca_path = dir.join("ca.crt");
        let ca_2_path = dir.join("ca2.crt");

        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());
        write_0600_test_file(&ca_2_path, OWN_CERT_B_PEM.as_bytes());

        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let b_der = CertificateDer::from_pem_slice(OWN_CERT_B_PEM.as_bytes()).unwrap();
        let a1_sha = uk_stealth::CertSha256::from_cert_der(a1_der.as_ref());
        let b_sha = uk_stealth::CertSha256::from_cert_der(b_der.as_ref());

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = "127.0.0.1:443".to_owned();
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());
        st.fallback_pinned_cert_sha256 = Some(vec![b_sha.to_hex()]);

        check_config(&cfg).unwrap();

        // 1. Self-pin (matching UK's own leaf cert DER) must fail offline check_config & reload.
        let mut self_pin_cfg = cfg.clone();
        self_pin_cfg
            .stealth
            .as_mut()
            .unwrap()
            .fallback_pinned_cert_sha256 = Some(vec![a1_sha.to_colon_hex()]);
        let err = check_config(&self_pin_cfg).unwrap_err().to_string();
        assert!(
            err.contains("fallback_pinned_cert_sha256") && err.contains("own leaf"),
            "{err}"
        );

        // 2. Missing or empty/invalid fallback_ca_cert_path must fail offline check_config.
        let mut missing_ca = cfg.clone();
        missing_ca.stealth.as_mut().unwrap().fallback_ca_cert_path = Some(
            dir.join("does-not-exist.crt")
                .to_string_lossy()
                .into_owned(),
        );
        assert!(check_config(&missing_ca).is_err());

        let empty_ca_path = dir.join("empty-ca.crt");
        write_0600_test_file(&empty_ca_path, b"");
        let mut empty_ca = cfg.clone();
        empty_ca.stealth.as_mut().unwrap().fallback_ca_cert_path =
            Some(empty_ca_path.to_string_lossy().into_owned());
        assert!(check_config(&empty_ca).is_err());

        // 3. fallback_ca_cert_path and fallback_pinned_cert_sha256 are hot-reloadable;
        //    fallback_verification_ttl_seconds is static (requires restart).
        let mut hot_reload = cfg.clone();
        hot_reload.stealth.as_mut().unwrap().fallback_ca_cert_path =
            Some(ca_2_path.to_string_lossy().into_owned());
        hot_reload
            .stealth
            .as_mut()
            .unwrap()
            .fallback_pinned_cert_sha256 = Some(vec![b_sha.to_colon_hex()]);
        ensure_reload_compatible(&cfg, &hot_reload).unwrap();
        let prepared = prepare_security_reload(&cfg, false, hot_reload).unwrap();
        let snap = prepared.stealth_identity.unwrap();
        assert_eq!(snap.fallback_auth_policy.pinned_cert_sha256, vec![b_sha]);
        assert!(snap.fallback_auth_policy.custom_roots.is_some());

        let mut static_ttl_change = cfg.clone();
        static_ttl_change
            .stealth
            .as_mut()
            .unwrap()
            .fallback_verification_ttl_seconds = Some(60);
        let ttl_err = ensure_reload_compatible(&cfg, &static_ttl_change)
            .unwrap_err()
            .to_string();
        assert!(
            ttl_err.contains("fallback_verification_ttl_seconds")
                && ttl_err.contains("requires a restart"),
            "{ttl_err}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_handle_connection_blocked_unsafe_fallback_drops_pre_auth_guard_and_forwards_zero_bytes()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use uk_stealth::client_hello::build_client_hello;

        let key_path = write_test_stealth_key_file("m2-blocked-handle-conn");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());

        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_conns = Arc::new(AtomicUsize::new(0));
        let fb_conns_srv = Arc::clone(&fb_conns);
        let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = fb_listener.accept() => {
                        if res.is_ok() { fb_conns_srv.fetch_add(1, Ordering::AcqRel); } else { break; }
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
        });

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let stealth_state = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let security = SecurityState::new(
            None,
            cfg.credentials().unwrap(),
            stealth_id,
            cfg.policy_set().unwrap(),
            Duration::from_secs(cfg.auth_skew_seconds()),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(16, 16));
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits: Arc::new(Semaphore::new(8)),
            config: Arc::new(cfg),
            handshake_permits: Arc::new(Semaphore::new(8)),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions: 8,
            max_handshakes: 8,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics: Arc::clone(&metrics),
            stealth: Some(stealth_state),
        };

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();
        let built = build_client_hello(
            &mut rand::rngs::OsRng,
            uk_stealth::FingerprintProfile::Chrome,
            "localhost",
            None,
            true,
        )
        .unwrap();
        client_sock.write_all(&built.wire_record).await.unwrap();

        let guard = pre_admission.try_acquire(peer.ip()).unwrap();
        assert_eq!(pre_admission.active(), 1);
        let (_shut_tx, shut_rx) = watch::channel(false);
        handle_connection(runtime, server_sock, peer, guard, None, shut_rx)
            .await
            .unwrap();

        assert_eq!(pre_admission.active(), 0);
        let mut buf = Vec::new();
        let read_res = client_sock.read_to_end(&mut buf).await;
        assert!(
            matches!(read_res, Ok(0))
                || matches!(read_res, Err(ref e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "expected clean EOF or RST with 0 bytes, got {read_res:?}"
        );
        assert_eq!(buf, [] as [u8; 0]);
        assert_eq!(fb_conns.load(Ordering::Acquire), 0);
        let rendered = metrics.render();
        assert!(
            rendered
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n")
        );
        assert!(rendered.contains("uncrowned_king_server_stealth_fallback_total 0\n"));

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_forged_backends_yield_unknown_and_zero_forwarding() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        #[derive(Debug)]
        struct CorruptSigSigningKey(Arc<dyn rustls::sign::SigningKey>);

        #[derive(Debug)]
        struct CorruptSigner(Box<dyn rustls::sign::Signer>);

        impl rustls::sign::Signer for CorruptSigner {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
                let mut sig = self.0.sign(message)?;
                if let Some(first) = sig.first_mut() {
                    *first ^= 0x01;
                }
                Ok(sig)
            }

            fn scheme(&self) -> rustls::SignatureScheme {
                self.0.scheme()
            }
        }

        impl rustls::sign::SigningKey for CorruptSigSigningKey {
            fn choose_scheme(
                &self,
                offered: &[rustls::SignatureScheme],
            ) -> Option<Box<dyn rustls::sign::Signer>> {
                self.0
                    .choose_scheme(offered)
                    .map(|s| Box::new(CorruptSigner(s)) as Box<dyn rustls::sign::Signer>)
            }

            fn algorithm(&self) -> rustls::SignatureAlgorithm {
                self.0.algorithm()
            }
        }

        let key_path = write_test_stealth_key_file("m2-forged-backends");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());

        // 1. Corrupt CertificateVerify signature
        let b_ck = parse_pem_certified_key(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM);
        let corrupt_ck = Arc::new(rustls::sign::CertifiedKey::new(
            b_ck.cert.clone(),
            Arc::new(CorruptSigSigningKey(Arc::clone(&b_ck.key))),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut bad_cv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicTestCertResolver(Arc::new(
                std::sync::RwLock::new(corrupt_ck),
            ))));
        bad_cv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let bad_cv_acceptor = TlsAcceptor::from(Arc::new(bad_cv_cfg));
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let (s1_tx, mut s1_rx) = tokio::sync::oneshot::channel::<()>();
        let t1 = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = l1.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = bad_cv_acceptor.clone();
                        tokio::spawn(async move {
                            let _ = acc.accept(tcp).await;
                        });
                    }
                    _ = &mut s1_rx => break,
                }
            }
        });

        // 2. Truncated / corrupted handshake before Server Finished
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let (s2_tx, mut s2_rx) = tokio::sync::oneshot::channel::<()>();
        let t2 = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = l2.accept() => {
                        let Ok((mut tcp, _)) = res else { break };
                        tokio::spawn(async move {
                            let mut buf = [0_u8; 512];
                            let _ = tcp.read(&mut buf).await;
                            // Send malformed TLS handshake fragment and close
                            let _ = tcp.write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]).await;
                        });
                    }
                    _ = &mut s2_rx => break,
                }
            }
        });

        // 3. Untrusted self-signed CA (make_test_certified_key is self-signed, not signed by OWN_CERT_TEST_CA_PEM)
        let untrusted_key = make_test_certified_key("localhost", 1);
        let (a3, s3_tx, t3) = spawn_test_tls13_decoy(
            std::collections::HashMap::new(),
            untrusted_key,
            Duration::ZERO,
        )
        .await;

        // 4. Wrong SNI (valid CA-signed cert for "localhost", probed as "wrong.example")
        let (a4, _en4, _k4, s4_tx, t4) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await;

        // 5. Pin mismatch (valid CA-signed B cert, pin expects C cert)
        let c_der = CertificateDer::from_pem_slice(OWN_CERT_C_PEM.as_bytes()).unwrap();
        let pin_c = uk_stealth::CertSha256::from_cert_der(c_der.as_ref());

        for (label, fb_addr, sni, pin_opt) in [
            ("corrupt_cert_verify", a1, "localhost", None),
            ("corrupt_server_finished_flight", a2, "localhost", None),
            ("untrusted_ca", a3, "localhost", None),
            ("wrong_sni", a4, "wrong.example", None),
            ("pin_mismatch", a4, "localhost", Some(vec![pin_c.to_hex()])),
        ] {
            let mut cfg = minimal_stealth_server_config(&key_path);
            cfg.cert_path = cert_path.to_string_lossy().into_owned();
            cfg.key_path = tls_key_path.to_string_lossy().into_owned();
            let st = cfg.stealth.as_mut().unwrap();
            st.mode = "own_cert".to_owned();
            st.fallback_dest = fb_addr.to_string();
            st.fallback_sni = Some(sni.to_owned());
            st.server_names = Some(vec![sni.to_owned()]);
            st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());
            st.fallback_pinned_cert_sha256 = pin_opt;

            let stealth = build_stealth_state(&cfg).unwrap().unwrap();
            let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
            let stealth_id = stealth_id.unwrap();
            let uk_pubkey = stealth_id.leaf_pubkey.unwrap();
            let auth_policy = stealth_id.fallback_auth_policy.clone();
            let security = SecurityState::new(
                None,
                cfg.credentials().unwrap(),
                Some(stealth_id),
                cfg.policy_set().unwrap(),
                Duration::from_secs(cfg.auth_skew_seconds()),
            );
            let metrics = ServerMetrics::default();
            let verdict = stealth
                .probe_startup_own_cert(
                    &security,
                    security.generation(),
                    uk_pubkey,
                    &auth_policy,
                    &metrics,
                )
                .await;
            assert!(
                matches!(verdict, stealth::OwnCertProbeVerdict::Unknown { .. }),
                "forged case {label} must yield Unknown, got {verdict:?}"
            );
            assert_eq!(
                security.own_cert_key_status(),
                security::OwnCertKeyStatus::Unknown
            );
        }

        let _ = s1_tx.send(());
        let _ = s2_tx.send(());
        let _ = s3_tx.send(());
        let _ = s4_tx.send(());
        let _ = t1.await;
        let _ = t2.await;
        let _ = t3.await;
        let _ = t4.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r3_own_cert_verified_endpoints_only_never_fails_over_to_unverified_addr() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let key_path = write_test_stealth_key_file("r3-own-cert-verified-only");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());

        let (fb_addr, fb_en, _fb_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await;

        let unverified_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unverified_addr = unverified_listener.local_addr().unwrap();
        let unverified_conns = Arc::new(AtomicUsize::new(0));
        let unverified_conns_srv = Arc::clone(&unverified_conns);
        let (unv_stop_tx, mut unv_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let unv_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = unverified_listener.accept() => {
                        if res.is_ok() {
                            unverified_conns_srv.fetch_add(1, Ordering::AcqRel);
                        } else {
                            break;
                        }
                    }
                    _ = &mut unv_stop_rx => break,
                }
            }
        });

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let stealth_id = stealth_id.unwrap();
        let uk_pubkey = stealth_id.leaf_pubkey.unwrap();
        let auth_policy = stealth_id.fallback_auth_policy.clone();
        let security = SecurityState::new(
            None,
            cfg.credentials().unwrap(),
            Some(stealth_id.clone()),
            cfg.policy_set().unwrap(),
            Duration::from_secs(cfg.auth_skew_seconds()),
        );
        let metrics = Arc::new(ServerMetrics::default());

        let verdict = stealth
            .probe_startup_own_cert(
                &security,
                security.generation(),
                uk_pubkey,
                &auth_policy,
                &metrics,
            )
            .await;
        assert_eq!(verdict, stealth::OwnCertProbeVerdict::VerifiedDistinct);

        // Seed unverified_addr into DNS cache AND disable verified fb_addr.
        stealth.set_cached_fallback_addrs_for_test(vec![unverified_addr], 0);
        fb_en.send(false).unwrap();

        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_stealth = Arc::clone(&stealth);
        let srv_auth = security.authentication_snapshot();
        let srv_metrics = Arc::clone(&metrics);
        let (_shut_tx, shut_rx) = watch::channel(false);
        let accept_task = tokio::spawn(async move {
            let (tcp, peer) = srv_listener.accept().await.unwrap();
            let StealthAdmission::Fallback(fb) = srv_stealth
                .admit_or_fallback(tcp, &srv_auth, None, None, &srv_metrics)
                .await
                .unwrap()
            else {
                panic!("expected Fallback with authorized_endpoints");
            };
            assert_eq!(
                fb.own_cert_lease
                    .as_ref()
                    .map(|lease| lease.endpoints.clone()),
                Some(security::VerifiedFallbackEndpoints::Tcp(vec![fb_addr]))
            );
            srv_stealth
                .relay_fallback(
                    fb,
                    uk_stealth::FallbackRelayLimits::default(),
                    peer,
                    None,
                    &srv_metrics,
                    true,
                    shut_rx,
                )
                .await;
        });

        let built = uk_stealth::client_hello::build_client_hello(
            &mut rand::rngs::OsRng,
            uk_stealth::FingerprintProfile::Chrome,
            "localhost",
            None,
            true,
        )
        .unwrap();
        let mut client = TcpStream::connect(srv_addr).await.unwrap();
        {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            client.write_all(&built.wire_record).await.unwrap();
            let mut buf = Vec::new();
            assert_eq!(client.read_to_end(&mut buf).await.unwrap(), 0);
        }
        accept_task.await.unwrap();
        assert_eq!(
            unverified_conns.load(Ordering::Acquire),
            0,
            "own_cert relay_fallback must never fail over to unverified IP"
        );

        let _ = fb_stop_tx.send(());
        let _ = unv_stop_tx.send(());
        let _ = fb_task.await;
        let _ = unv_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_detects_canonical_rsa_pkcs1_vs_pss_and_ecdsa_compressed_conflicts() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};

        const CANON_TEST_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC/jCCAeagAwIBAgIUSy38mYeECPDyYCA1lbVpFbDzpeowDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAfMR0wGwYDVQQDDBRVSyBDYW5vbmljYWwgVGVz
dCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK0lBNzDgk4azSKb
4p8dnQ+X8B/XGzJg+svFMfIwqTAEsgImLI2KujzvBRNbYEaMaywCnmJb4hsd+DaY
32tGhTRK8zcF5luztpY7fBeVpyy3DAdtVAmFK6MMlWNsNwM7ffcEOnet6q1f3GiW
uUvgRkHJHsSTxJtH/uZViTrk/8dvRLoDvy7bz4VPOtk9Csl3DjIycAjySCWHS9Eq
fM1g782u55dr/Pd43wXSJcDTfhjMgXmwPKz+S4qEfqJtxp9a3wufzHl8W6oUR0S8
nCUpKv38fZ7oj6sPrztCLqbNYor1CR4PknU/lmxOQRmReDIrM0aiJEymcLBJPDjU
d1hpMKsCAwEAAaMyMDAwHQYDVR0OBBYEFEgEX9nz85gIMknrPyxkY5XO2KShMA8G
A1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAEfL7cD1SbYi0bEzmHCg
ptCDCIO2oxHlEgSTZtcSO2mbb11p1tDpN/gZy+qRy0QSVIPy5Ibfjc9t0M5ZDBvH
Vgdldd3XjeL2OdjnyWM0DUPjcPt0r6lY8AwIT0j+G39hwRhrc92DSU2ciaDmpCgk
wfylV6jQT3D+V0gVAo+7ByQk4jKRQhMBwG1FtmuXRQLVW6mb2brbOTR6yNRQcCZ2
fTXBuGsg2oV0JdsEAEcGjbq/kR5r0HDl+lVdicJDlGIPlnlzEJIKtvOg8sAhlzdc
t2QYbiVgq6BBPmx0Mw8zukwYmh4vBiLAQJg+PvjRyFLaiYncWb9Gsqo3971rNs4W
fnA=
-----END CERTIFICATE-----
";
        const CANON_EC_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgDq//M0Y6VmXgKlyM
Kc50QqmNUb+Q4vvdM8X+P7P9DBmhRANCAARwbBexGZEid2ASxWxch4IfYiDoypmf
d3he60bVBrQvmSqZ+DHMrd/CQrXusDAQAjdTtyC2PrW9014RpaLGcUbi
-----END PRIVATE KEY-----
";
        const CANON_EC_UNCOMP_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIICOzCCASOgAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOowDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAARwbBexGZEid2ASxWxch4IfYiDoypmfd3he60bV
BrQvmSqZ+DHMrd/CQrXusDAQAjdTtyC2PrW9014RpaLGcUbio0UwQzAJBgNVHRME
AjAAMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDALBgNVHQ8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEBAF+agSoCWBfR/PD3kaEpOa7B
aetTEZzaL/LPcy02nXIwbRYVMpTqzwZSOBLLT+bL2cLoa098CWkKVkKfvh031OoS
IlwosaKVR5S0e9u9Wy3PTq7ypUOUz+nYXSJM4tXy1uqNhndT33O9rXTSfvBIFCYK
rJK+HNfNA1Ek51fwIwhZUKpQuZ7CVm8iWsGbvhFLnwMbOZuBFZan1ue4Ad4Y8ii3
V5Sa18ba78EVNtXirj/6Cvyh0Ok8hcOehyxhQCd2sVRNDPsXSfz/bzMOlKniNj0q
VUmz6kJVyEQDH4lUPERtsNMBkB3ix6u1uh+Bzp05xblHfg72h8kp7y4Xxy61QFw=
-----END CERTIFICATE-----
";
        const CANON_EC_COMP_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIICGzCCAQOgAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOswDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwOTATBgcq
hkjOPQIBBggqhkjOPQMBBwMiAAJwbBexGZEid2ASxWxch4IfYiDoypmfd3he60bV
BrQvmaNFMEMwCQYDVR0TBAIwADAUBgNVHREEDTALgglsb2NhbGhvc3QwCwYDVR0P
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMA0GCSqGSIb3DQEBCwUAA4IBAQCD
5U+1v8tG9+SPuDOPwHe7HpUfyDLhobMbJk18q+Dau5P4vPvsM/7DICF+TSa1nFt3
2Ri1BkdYbP/eTV7XimTTnqJZuTz+3igYy6R3VkPZOIQ0R3Y1ROyqWF9lpIUG4UVB
DutgyhJJo1mq6tPCUSrAG9DDGi47StWTYB7fwP9Y2z4lRaE4atWy8nPbGDPcB3E3
PniDKBJuIZnCgoH/xq6qFv4UJRQHdWeCWix0Yz807iYcWB7WfAin8yzJ976ZA9oY
sOjXNbIYWRO6IaVtUQkIVTqYE5Jq3XlcMIVYEpqCeLbFFmThsc3b3RCUFO+lC9Gj
ghkluiJ9auvFwogLe3x9
-----END CERTIFICATE-----
";
        const CANON_RSA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCysscxhzwYGADp
N0QuDV6YOwv8NYzSNJXyQ+76hwZMDHHXSMO31KV1aLYI1eE4w4J6kRqr2QkMDu0e
cqAIxNsUrl3TRFbSh5W1ttR84KeWgeJ54cdR8qxOjvd3CQL8lLWUxi44/BbfORT5
MeLAjouoLSihLvCymMireADf5uivDCtcjHnAMuz3SnCkfPuZowz+gzPezz8P0gKX
Svvyw7s6G27W2o2zHB34weUEkeMvH1yCv1NrJghM19pSsF3mXCpveGU6UU1GfI36
nA7ck5XpERXofR4OtTWMKSvY1p3TVqG8CYOAJ6r+P+n4oy3QA0YBYKI01Y4q8Po2
ADowWmBRAgMBAAECggEAL0YXZzVhAvi6qPfLbClySHB6e7bI8cUik+w/2PwGgPDb
3vmreULioLxaR90ZD3S9XGJtvV+VwqBiP2dQifFWCdMVFDJki559zww2i3C9NRZY
TSkbG0VJKyEsO0vhg+NtZBXHnaCnBleqAkCdvZYYQR3tPTLXT1AW6jG9fX4vOTtc
B4EkuUeTe1G/eQu3yAYhOaPAoAtkfBsABem29xtASCNtluBiOlwE4fztk2jPU0zd
bleyML03Uo+Plulzm0+jatZbFOsBb3QY70uCvTyc+BnsHmmDlEly67CZTYoeRxQo
LBHwRUGjECdbHi1ZQBMntviQzSvSQ4ZyzVs7gAGdbwKBgQDkP/XQEtwrhG7KyNVz
uT25jApDRq04NE84Dy/qSzs5ve0BYSXuLX+okojMnUHsahpKACydXiJ4dK07A+wz
QFXjnifnEOQix46QbPli5RXHM77Zts0JkcQteVSTTLgnhacWM/QSbcFMX3MZg43G
hraReQWUjDVfL6y0kHbrsVpwswKBgQDIbJQ85F+gP+QPXKMgMhxC/oSSPpu7g/6z
7Tt9Iu8okVosyBdQvlCrj0oH1sAqNix+RjlP1DgXA0MI/lJ+Ix+Fx2NKbRxsCpF2
g+ug44uQ50KncnK4q6yrtlDXgZPUcGxGuj+fSRusNa1OxReJxdAIxsBVo00GL6q9
tZJFgfVk6wKBgQCCzVicHkLIOYOYeFFCmTSTQXqcJUOdQvTnBmUKGoTdSUcqFDc9
cBuJSjhVMgWWaxOXttPadxi/+PVRLaVNlZ/i6j6pv1dNyxibEag1EV1SpAfKEmUc
B8np2W8rXrrmA0TGh41mhjlRAB4gz/AOhiLX6QfWoibv3o1ViLhtx1wx2wKBgBeo
eXcWnhMUd584mCjcwWlHEe8RZOClnBMxFayXyxNG1RYkKFxnmq4lo995AgX5jxb4
wxshOd29jNQq8SHik33/I0FNz+UQ+kq7F71OHtNj+QI7CD+0RBWg17oYmZKiEqXm
pkvvHU0eqO57ZWPl7cCbdWimdhkc11K9dB6wUH8xAoGAY9eIQqleedD2RygrWiXh
VP7/1gOgcjEWPyZ07bZ8yC3qKd/2iappvlKj2CXMnL24hsjfYiPnRP05JtUG7CVe
HDX3ly+QnolVsokcd9EcBXdIUHSJYV6B0nP1gbHfJOe0gPalwcdbwkkopHyA4URv
8e7d149RDcrgPwYJMfoxK9w=
-----END PRIVATE KEY-----
";
        const CANON_RSA_PKCS1_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBjCCAe6gAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOwwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0G
CSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCysscxhzwYGADpN0QuDV6YOwv8NYzS
NJXyQ+76hwZMDHHXSMO31KV1aLYI1eE4w4J6kRqr2QkMDu0ecqAIxNsUrl3TRFbS
h5W1ttR84KeWgeJ54cdR8qxOjvd3CQL8lLWUxi44/BbfORT5MeLAjouoLSihLvCy
mMireADf5uivDCtcjHnAMuz3SnCkfPuZowz+gzPezz8P0gKXSvvyw7s6G27W2o2z
HB34weUEkeMvH1yCv1NrJghM19pSsF3mXCpveGU6UU1GfI36nA7ck5XpERXofR4O
tTWMKSvY1p3TVqG8CYOAJ6r+P+n4oy3QA0YBYKI01Y4q8Po2ADowWmBRAgMBAAGj
RTBDMAkGA1UdEwQCMAAwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAsGA1UdDwQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAeU9wNRpc
OG/zmUKNLrhRghl8+tmPIPvNR8D+m4kRp7xaV11RqDP4AbKanuovM9wnY3QL8lZV
24v7aUJWC14eLgqwkDdVfYwCziY0OirW1iBJ/IGoLsRI4FeCiEfmqcae9yA/KS7J
Fw2hjudSunLRO1uIn5qvu2TZDCzcYyXxC/0jRYA1RnrT2g7yqdgKFt4UkisFbirO
d5yLsx7RYunnjgTmxtfmy5Xjn4S5BpX7qe3hyw9RjMuj1MYDzZWHh7w4xEXUNdX/
QHXxdaO2JZebmf/CYg8nWyashNstxWnQKqIfz9rxsJ/0sP/Weg/w9chz5+zcCspG
Meo4rrwEJ5LXnA==
-----END CERTIFICATE-----
";
        const CANON_RSA_PSS_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIO0wDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEgMAsG
CSqGSIb3DQEBCgOCAQ8AMIIBCgKCAQEAsrLHMYc8GBgA6TdELg1emDsL/DWM0jSV
8kPu+ocGTAxx10jDt9SldWi2CNXhOMOCepEaq9kJDA7tHnKgCMTbFK5d00RW0oeV
tbbUfOCnloHieeHHUfKsTo73dwkC/JS1lMYuOPwW3zkU+THiwI6LqC0ooS7wspjI
q3gA3+borwwrXIx5wDLs90pwpHz7maMM/oMz3s8/D9ICl0r78sO7Ohtu1tqNsxwd
+MHlBJHjLx9cgr9TayYITNfaUrBd5lwqb3hlOlFNRnyN+pwO3JOV6REV6H0eDrU1
jCkr2Nad01ahvAmDgCeq/j/p+KMt0ANGAWCiNNWOKvD6NgA6MFpgUQIDAQABo0Uw
QzAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDALBgNVHQ8EBAMCB4Aw
EwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEBABlPUwpd0d5L
6KHzp2Aww2VzMYIH+emdyL+Jnhc6KF/gqDXOJ7RWpZL1S+9Pye4L26SV1Qb4VjEY
ZQpj6Xq/XrSl9S1I17mE9zj9BCb0jKQou1WxgUZZoLccXUKqBcAufKIJNtsEBWQO
vJtRoy+z7nWJSYVb0wMc3cdPl3ZvHsL1ZwZy4UGuzrGHVplrosFAUhjglE0lGLAY
SXG9naI7jL6mMxHCG4D15sgIFRVCredge7zJInB7UGipKgXYQunUAcwhEj1Nx3PX
wiF3qNAdK+ZuUl9bxWuLyWZzwfaVH/LLZm/qVRWxWa5woiTHpb1uhw+xeXZFCYoy
1Uugn763itE=
-----END CERTIFICATE-----
";

        let ec_uncomp =
            CertificateDer::from_pem_slice(CANON_EC_UNCOMP_CERT_PEM.as_bytes()).unwrap();
        let ec_comp = CertificateDer::from_pem_slice(CANON_EC_COMP_CERT_PEM.as_bytes()).unwrap();
        let ec_uncomp_fp = uk_stealth::extract_cert_pubkey_fingerprint(ec_uncomp.as_ref()).unwrap();
        let ec_comp_fp = uk_stealth::extract_cert_pubkey_fingerprint(ec_comp.as_ref()).unwrap();
        assert_ne!(ec_uncomp_fp.spki_sha256, ec_comp_fp.spki_sha256);
        assert!(ec_uncomp_fp.is_equivalent_ct(&ec_comp_fp));

        let rsa_pkcs1 =
            CertificateDer::from_pem_slice(CANON_RSA_PKCS1_CERT_PEM.as_bytes()).unwrap();
        let rsa_pss = CertificateDer::from_pem_slice(CANON_RSA_PSS_CERT_PEM.as_bytes()).unwrap();
        let rsa_pkcs1_fp = uk_stealth::extract_cert_pubkey_fingerprint(rsa_pkcs1.as_ref()).unwrap();
        let rsa_pss_fp = uk_stealth::extract_cert_pubkey_fingerprint(rsa_pss.as_ref()).unwrap();
        assert_ne!(rsa_pkcs1_fp.spki_sha256, rsa_pss_fp.spki_sha256);
        assert!(rsa_pkcs1_fp.is_equivalent_ct(&rsa_pss_fp));

        let key_path = write_test_stealth_key_file("m2-canonical-spki-conflicts");
        let dir = key_path.parent().unwrap().to_path_buf();
        let ca_path = dir.join("canon-ca.crt");
        write_0600_test_file(&ca_path, CANON_TEST_CA_PEM.as_bytes());

        // Case 1: UK uses uncompressed P-256 cert; fallback presents compressed P-256 cert.
        let ec_cert_path = dir.join("ec-uncomp.crt");
        let ec_key_path = dir.join("ec.key");
        write_0600_test_file(&ec_cert_path, CANON_EC_UNCOMP_CERT_PEM.as_bytes());
        write_0600_test_file(&ec_key_path, CANON_EC_KEY_PEM.as_bytes());

        let (fb_ec_addr, _fb_ec_en, _fb_ec_key, fb_ec_stop, fb_ec_task) =
            spawn_dynamic_own_cert_fallback(CANON_EC_COMP_CERT_PEM, CANON_EC_KEY_PEM, true).await;

        let mut ec_cfg = minimal_stealth_server_config(&key_path);
        ec_cfg.cert_path = ec_cert_path.to_string_lossy().into_owned();
        ec_cfg.key_path = ec_key_path.to_string_lossy().into_owned();
        let ec_st = ec_cfg.stealth.as_mut().unwrap();
        ec_st.mode = "own_cert".to_owned();
        ec_st.fallback_dest = fb_ec_addr.to_string();
        ec_st.fallback_sni = Some("localhost".to_owned());
        ec_st.server_names = Some(vec!["localhost".to_owned()]);
        ec_st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let ec_stealth = build_stealth_state(&ec_cfg).unwrap().unwrap();
        let (_ec_acc, ec_id) = load_server_tls_and_stealth_identity(&ec_cfg).unwrap();
        let ec_id = ec_id.unwrap();
        let ec_uk_pk = ec_id.leaf_pubkey.unwrap();
        let ec_policy = ec_id.fallback_auth_policy.clone();
        let ec_sec = SecurityState::new(
            None,
            ec_cfg.credentials().unwrap(),
            Some(ec_id),
            ec_cfg.policy_set().unwrap(),
            Duration::from_secs(ec_cfg.auth_skew_seconds()),
        );
        let ec_metrics = ServerMetrics::default();
        let ec_verdict = ec_stealth
            .probe_startup_own_cert(
                &ec_sec,
                ec_sec.generation(),
                ec_uk_pk,
                &ec_policy,
                &ec_metrics,
            )
            .await;
        assert!(
            matches!(ec_verdict, stealth::OwnCertProbeVerdict::Conflicted { .. }),
            "ECDSA uncompressed vs compressed must trigger Conflicted, got {ec_verdict:?}"
        );
        assert_eq!(
            ec_sec.own_cert_key_status(),
            security::OwnCertKeyStatus::Conflicted
        );
        assert!(
            ec_metrics
                .render()
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        // Case 2a: UK leaf cert using id-RSASSA-PSS (1.2.840.113549.1.1.10)
        // must be rejected fail-closed at startup / config-check / SIGHUP
        // because TLS 1.3 peers reject id-RSASSA-PSS SPKI certs.
        let rsa_pss_cert_path = dir.join("rsa-pss.crt");
        let rsa_pkcs1_cert_path = dir.join("rsa-pkcs1.crt");
        let rsa_key_path = dir.join("rsa.key");
        write_0600_test_file(&rsa_pss_cert_path, CANON_RSA_PSS_CERT_PEM.as_bytes());
        write_0600_test_file(&rsa_pkcs1_cert_path, CANON_RSA_PKCS1_CERT_PEM.as_bytes());
        write_0600_test_file(&rsa_key_path, CANON_RSA_KEY_PEM.as_bytes());

        let (fb_rsa_addr, _fb_rsa_en, _fb_rsa_key, fb_rsa_stop, fb_rsa_task) =
            spawn_dynamic_own_cert_fallback(CANON_RSA_PKCS1_CERT_PEM, CANON_RSA_KEY_PEM, true)
                .await;

        let mut rsa_pss_cfg = minimal_stealth_server_config(&key_path);
        rsa_pss_cfg.cert_path = rsa_pss_cert_path.to_string_lossy().into_owned();
        rsa_pss_cfg.key_path = rsa_key_path.to_string_lossy().into_owned();
        let rsa_pss_st = rsa_pss_cfg.stealth.as_mut().unwrap();
        rsa_pss_st.mode = "own_cert".to_owned();
        rsa_pss_st.fallback_dest = fb_rsa_addr.to_string();
        rsa_pss_st.fallback_sni = Some("localhost".to_owned());
        rsa_pss_st.server_names = Some(vec!["localhost".to_owned()]);
        rsa_pss_st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let pss_load_err = load_server_tls_and_stealth_identity(&rsa_pss_cfg)
            .err()
            .expect("id-RSASSA-PSS leaf cert must be rejected fail-closed")
            .to_string();
        assert!(
            pss_load_err.contains("id-RSASSA-PSS")
                || pss_load_err.contains("unsupported TLS 1.3 leaf"),
            "{pss_load_err}"
        );
        let pss_check_err = check_config(&rsa_pss_cfg)
            .expect_err("config-check must reject id-RSASSA-PSS leaf cert")
            .to_string();
        assert!(
            pss_check_err.contains("id-RSASSA-PSS")
                || pss_check_err.contains("unsupported TLS 1.3 leaf"),
            "{pss_check_err}"
        );

        // Case 2b: Valid rsaEncryption (PKCS#1) config rejects SIGHUP to
        // id-RSASSA-PSS leaf cert, and canonical SPKI comparison still detects
        // id-RSASSA-PSS vs rsaEncryption key equivalence as Conflicted.
        let mut rsa_cfg = rsa_pss_cfg.clone();
        rsa_cfg.cert_path = rsa_pkcs1_cert_path.to_string_lossy().into_owned();
        let pss_reload_err = prepare_security_reload(&rsa_cfg, false, rsa_pss_cfg)
            .err()
            .expect("SIGHUP reload must reject id-RSASSA-PSS leaf cert")
            .to_string();
        assert!(
            pss_reload_err.contains("id-RSASSA-PSS")
                || pss_reload_err.contains("unsupported TLS 1.3 leaf"),
            "{pss_reload_err}"
        );

        let rsa_stealth = build_stealth_state(&rsa_cfg).unwrap().unwrap();
        let (_rsa_acc, rsa_id) = load_server_tls_and_stealth_identity(&rsa_cfg).unwrap();
        let rsa_id = rsa_id.unwrap();
        let rsa_policy = rsa_id.fallback_auth_policy.clone();
        let rsa_sec = SecurityState::new(
            None,
            rsa_cfg.credentials().unwrap(),
            Some(rsa_id),
            rsa_cfg.policy_set().unwrap(),
            Duration::from_secs(rsa_cfg.auth_skew_seconds()),
        );
        let rsa_metrics = ServerMetrics::default();
        let rsa_verdict = rsa_stealth
            .probe_startup_own_cert(
                &rsa_sec,
                rsa_sec.generation(),
                rsa_pss_fp,
                &rsa_policy,
                &rsa_metrics,
            )
            .await;
        assert!(
            matches!(rsa_verdict, stealth::OwnCertProbeVerdict::Conflicted { .. }),
            "RSA id-RSASSA-PSS vs rsaEncryption must trigger Conflicted, got {rsa_verdict:?}"
        );
        assert_eq!(
            rsa_sec.own_cert_key_status(),
            security::OwnCertKeyStatus::Conflicted
        );
        assert!(
            rsa_metrics
                .render()
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        let _ = fb_ec_stop.send(());
        let _ = fb_rsa_stop.send(());
        let _ = fb_ec_task.await;
        let _ = fb_rsa_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn own_cert_quarantined_prior_uk_key_latches_background_reprobe_after_clean_rotation() {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};

        let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
        let c_der = CertificateDer::from_pem_slice(OWN_CERT_C_PEM.as_bytes()).unwrap();
        let pubkey_a = uk_stealth::extract_cert_pubkey_fingerprint(a1_der.as_ref()).unwrap();
        let pubkey_c = uk_stealth::extract_cert_pubkey_fingerprint(c_der.as_ref()).unwrap();

        let (fb_addr, _fb_en, fb_active_key, fb_stop_tx, fb_task) =
            spawn_dynamic_own_cert_fallback(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await;

        let key_path = write_test_stealth_key_file("quarantine-bg-reprobe");
        let dir = key_path.parent().unwrap().to_path_buf();
        let cert_path = dir.join("uk.crt");
        let tls_key_path = dir.join("uk.key");
        let ca_path = dir.join("ca.crt");
        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_path, OWN_CERT_TEST_CA_PEM.as_bytes());

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = cfg.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = fb_addr.to_string();
        st.fallback_sni = Some("localhost".to_owned());
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_path.to_string_lossy().into_owned());

        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, id_a) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let id_a = id_a.unwrap();
        let auth_policy = id_a.fallback_auth_policy.clone();
        assert_eq!(stealth.record_active_own_cert_pubkey(pubkey_a), Ok(true));

        let security = SecurityState::new(
            None,
            cfg.credentials().unwrap(),
            Some(id_a),
            cfg.policy_set().unwrap(),
            Duration::from_secs(cfg.auth_skew_seconds()),
        );
        let metrics = Arc::new(ServerMetrics::default());

        // 1. Clean startup with UK=A1, fallback=B.
        assert_eq!(
            stealth
                .probe_startup_own_cert(
                    &security,
                    security.generation(),
                    pubkey_a,
                    &auth_policy,
                    &metrics
                )
                .await,
            stealth::OwnCertProbeVerdict::VerifiedDistinct
        );
        metrics.set_ready(true);

        // 2. Clean SIGHUP rotation UK A1 -> C while fallback stays on independent B.
        write_0600_test_file(&cert_path, OWN_CERT_C_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_C_PEM.as_bytes());
        let prep_c = prepare_security_reload(&cfg, false, cfg.clone()).unwrap();
        let probed_c = stealth
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(pubkey_a),
                Some(&auth_policy),
                pubkey_c,
                &auth_policy,
                &metrics,
            )
            .await
            .unwrap();
        let gen2 = commit_security_reload(
            &security,
            Some(&stealth),
            None,
            Some(&metrics),
            None,
            prep_c,
            Some(probed_c),
        )
        .unwrap()
        .unwrap();
        assert_eq!(gen2, 2);
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // 3. Fallback later misconfigures onto prior UK key A2 (distinct from live C,
        //    but quarantined because A was active in Gen 1 and clients may still pin [A, C]).
        *fb_active_key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            parse_pem_certified_key(OWN_CERT_A2_PEM, OWN_CERT_KEY_A_PEM);

        let (_shut_tx, shut_rx) = watch::channel(false);
        let _ = stealth
            .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
            .await;

        assert_eq!(
            security.own_cert_key_status(),
            security::OwnCertKeyStatus::Conflicted,
            "background reprobe must latch live Gen 2 (C) Conflicted when fallback reverts to quarantined prior UK key A"
        );
        let rendered = metrics.render();
        assert!(
            rendered.contains("uncrowned_king_server_ready 0\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
            "{rendered}"
        );

        let _ = fb_stop_tx.send(());
        let _ = fb_task.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stealth_rejects_mismatched_cert_and_key_at_check_config_and_reload() {
        for mode in ["own_cert", "pinned_self_signed"] {
            let key_path = write_test_stealth_key_file(&format!("srv-edge-02-mismatch-{mode}"));
            let dir = key_path.parent().unwrap();
            let cert_path = dir.join("leaf-a.crt");
            let key_a_path = dir.join("leaf-a.key");
            let key_b_path = dir.join("leaf-b.key");

            write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
            write_0600_test_file(&key_a_path, OWN_CERT_KEY_A_PEM.as_bytes());
            write_0600_test_file(&key_b_path, OWN_CERT_KEY_B_PEM.as_bytes());

            let mut cfg = minimal_stealth_server_config(&key_path);
            cfg.cert_path = cert_path.to_string_lossy().into_owned();
            cfg.key_path = key_a_path.to_string_lossy().into_owned();
            let st = cfg.stealth.as_mut().unwrap();
            st.mode = mode.to_owned();
            st.fallback_dest = "127.0.0.1:443".to_owned();
            st.server_names = Some(vec!["localhost".to_owned()]);

            // Baseline matching cert + key succeeds.
            check_config(&cfg).unwrap();
            let (_acc, id_ok) = load_server_tls_and_stealth_identity(&cfg).unwrap();
            assert!(id_ok.is_some());

            // Mismatched cert (A) + key (B) must fail closed in offline
            // check_config, direct identity load, and SIGHUP reload prep.
            let mut mismatched = cfg.clone();
            mismatched.key_path = key_b_path.to_string_lossy().into_owned();

            let check_err = check_config(&mismatched).unwrap_err().to_string();
            assert!(
                check_err.contains("does not match private key"),
                "{mode} check_config error: {check_err}"
            );

            let load_err = load_server_tls_and_stealth_identity(&mismatched)
                .err()
                .expect("mismatched identity load must fail")
                .to_string();
            assert!(
                load_err.contains("does not match private key"),
                "{mode} identity load error: {load_err}"
            );

            let reload_err = prepare_security_reload(&cfg, false, mismatched)
                .err()
                .expect("mismatched SIGHUP candidate must be rejected")
                .to_string();
            assert!(
                reload_err.contains("does not match private key"),
                "{mode} reload prep error: {reload_err}"
            );

            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[cfg(unix)]
    #[test]
    fn own_cert_fallback_ca_cert_path_rejects_group_world_writable_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let key_path = write_test_stealth_key_file("srv-edge-06-fallback-ca-perms");
        let dir = key_path.parent().unwrap();
        let cert_path = dir.join("own.crt");
        let tls_key_path = dir.join("own.key");
        let ca_0600 = dir.join("ca-0600.crt");
        let ca_0644 = dir.join("ca-0644.crt");
        let ca_0664 = dir.join("ca-0664.crt");
        let ca_0666 = dir.join("ca-0666.crt");
        let ca_symlink = dir.join("ca-symlink.crt");

        write_0600_test_file(&cert_path, OWN_CERT_A1_PEM.as_bytes());
        write_0600_test_file(&tls_key_path, OWN_CERT_KEY_A_PEM.as_bytes());
        write_0600_test_file(&ca_0600, OWN_CERT_TEST_CA_PEM.as_bytes());

        std::fs::write(&ca_0644, OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        std::fs::set_permissions(&ca_0644, std::fs::Permissions::from_mode(0o644)).unwrap();

        std::fs::write(&ca_0664, OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        std::fs::set_permissions(&ca_0664, std::fs::Permissions::from_mode(0o664)).unwrap();

        std::fs::write(&ca_0666, OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
        std::fs::set_permissions(&ca_0666, std::fs::Permissions::from_mode(0o666)).unwrap();

        symlink(&ca_0600, &ca_symlink).unwrap();

        let mut base = minimal_stealth_server_config(&key_path);
        base.cert_path = cert_path.to_string_lossy().into_owned();
        base.key_path = tls_key_path.to_string_lossy().into_owned();
        let st = base.stealth.as_mut().unwrap();
        st.mode = "own_cert".to_owned();
        st.fallback_dest = "127.0.0.1:443".to_owned();
        st.server_names = Some(vec!["localhost".to_owned()]);
        st.fallback_ca_cert_path = Some(ca_0600.to_string_lossy().into_owned());

        // 0600 and 0644 regular files are accepted.
        check_config(&base).unwrap();
        let mut cfg_0644 = base.clone();
        cfg_0644.stealth.as_mut().unwrap().fallback_ca_cert_path =
            Some(ca_0644.to_string_lossy().into_owned());
        check_config(&cfg_0644).unwrap();
        assert!(prepare_security_reload(&base, false, cfg_0644).is_ok());

        // Group-writable (0664) and world-writable (0666) must be rejected.
        for bad_ca in [&ca_0664, &ca_0666] {
            let mut bad = base.clone();
            bad.stealth.as_mut().unwrap().fallback_ca_cert_path =
                Some(bad_ca.to_string_lossy().into_owned());
            let err = check_config(&bad).unwrap_err().to_string();
            assert!(
                err.contains("must not be writable by group or other users"),
                "{err}"
            );
            let reload_err = prepare_security_reload(&base, false, bad)
                .err()
                .expect("writable fallback_ca_cert_path must fail reload")
                .to_string();
            assert!(
                reload_err.contains("must not be writable by group or other users"),
                "{reload_err}"
            );
        }

        // Symlinked fallback_ca_cert_path must be rejected.
        let mut sym = base.clone();
        sym.stealth.as_mut().unwrap().fallback_ca_cert_path =
            Some(ca_symlink.to_string_lossy().into_owned());
        let sym_err = check_config(&sym).unwrap_err().to_string();
        assert!(
            sym_err.contains("must be a regular file, not a symlink or directory"),
            "{sym_err}"
        );
        let sym_reload_err = prepare_security_reload(&base, false, sym)
            .err()
            .expect("symlinked fallback_ca_cert_path must fail reload")
            .to_string();
        assert!(
            sym_reload_err.contains("must be a regular file, not a symlink or directory"),
            "{sym_reload_err}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stealth_sighup_rejects_server_names_above_max_limit() {
        let key_path = write_test_stealth_key_file("r6-09-server-names-cap");
        let dir = key_path.parent().unwrap();
        let base = minimal_stealth_server_config(&key_path);
        check_config(&base).unwrap();

        let mut over = base.clone();
        over.stealth.as_mut().unwrap().server_names = Some(
            (0..=crate::config::MAX_STEALTH_SERVER_NAMES)
                .map(|i| format!("sni-{i}.example.com"))
                .collect(),
        );
        let check_err = check_config(&over).unwrap_err().to_string();
        assert!(
            check_err.contains("stealth.server_names")
                && check_err.contains(&crate::config::MAX_STEALTH_SERVER_NAMES.to_string()),
            "{check_err}"
        );
        let reload_err = prepare_security_reload(&base, false, over)
            .err()
            .expect("SIGHUP exceeding MAX_STEALTH_SERVER_NAMES must fail")
            .to_string();
        assert!(
            reload_err.contains("stealth.server_names")
                && reload_err.contains(&crate::config::MAX_STEALTH_SERVER_NAMES.to_string()),
            "{reload_err}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn complete_stealth_handshake_applies_second_rtt_delay_once_without_double_compensation()
    {
        use uk_auth::{AuthResponseV3, EXPORTER_LABEL_V3, unix_now};
        use uk_proto::{Frame, FrameType, Settings, write_frame};
        use uk_stealth::{
            CertVerifyMode, FallbackProfile, FingerprintProfile, ShortId, StealthClientConfig,
            StealthPrivateKey,
        };

        let key_path = write_test_stealth_key_file("rct02-second-rtt");
        let dir = key_path.parent().unwrap();
        let cfg = minimal_stealth_server_config(&key_path);
        let stealth = build_stealth_state(&cfg).unwrap().unwrap();
        let (_acc, stealth_id) = load_server_tls_and_stealth_identity(&cfg).unwrap();
        let stealth_id = stealth_id.unwrap();
        let credentials = cfg.credentials().unwrap();
        let priv_hex = std::fs::read_to_string(&key_path).unwrap();
        let srv_pub = StealthPrivateKey::from_hex(priv_hex.trim())
            .unwrap()
            .public_key()
            .unwrap();
        let short_id = ShortId::from_hex("0123456789abcdef").unwrap();

        let run_case = |post_handshake_nst_lens: Vec<usize>| {
            let stealth = Arc::clone(&stealth);
            let stealth_id = stealth_id.clone();
            let credentials = credentials.clone();
            let cfg = cfg.clone();
            let short_id = short_id.clone();
            async move {
                let profile = FallbackProfile {
                    ch_sh_rtt_median: Some(Duration::from_millis(120)),
                    ch_sh_rtt_jitter: Some(Duration::ZERO),
                    post_handshake_nst_lens,
                    ..FallbackProfile::default()
                };
                stealth.set_default_profile_for_test(profile);

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let auth_snap = AuthenticationSnapshot {
                    generation: 1,
                    tls_acceptor: None,
                    credentials: Arc::new(credentials.clone()),
                    stealth: Some(stealth_id.clone()),
                    own_cert_status: crate::security::OwnCertStatusHandle::default(),
                    auth_skew: Duration::from_secs(cfg.auth_skew_seconds()),
                };
                let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60))));
                let metrics = ServerMetrics::default();

                let server_task = tokio::spawn({
                    let stealth = Arc::clone(&stealth);
                    let stealth_id = stealth_id.clone();
                    let cfg = cfg.clone();
                    async move {
                        let (tcp, _) = listener.accept().await.unwrap();
                        let StealthAdmission::Admitted(admitted) = stealth
                            .admit_or_fallback(tcp, &auth_snap, None, None, &metrics)
                            .await
                            .unwrap()
                        else {
                            panic!("expected admitted stealth client");
                        };
                        let started = time::Instant::now();
                        let _out = complete_stealth_handshake(
                            stealth,
                            stealth_id,
                            *admitted,
                            auth_snap,
                            replay_cache,
                            &cfg,
                        )
                        .await
                        .unwrap();
                        started.elapsed()
                    }
                });

                let client_cfg = StealthClientConfig {
                    profile: FingerprintProfile::Chrome,
                    sni: "cdn.example.com".to_owned(),
                    server_public_key: srv_pub,
                    short_id,
                    verify_mode: CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    },
                    unix_now: None,
                };
                let c_tcp = TcpStream::connect(addr).await.unwrap();
                let mut c_tls = uk_stealth::connect_stealth_tls(c_tcp, &client_cfg)
                    .await
                    .unwrap();
                let exporter = c_tls.export_keying_material(EXPORTER_LABEL_V3).unwrap();
                let cred = &credentials[0];
                let auth_resp = AuthResponseV3::new(
                    cred.key_id.clone(),
                    &cred.secret,
                    &exporter,
                    unix_now(),
                    Vec::new(),
                )
                .unwrap();
                let mut auth_buf = BytesMut::new();
                auth_resp.encode(&mut auth_buf).unwrap();
                let auth_frame =
                    Frame::new(FrameType::AuthResponse, 0, 0, auth_buf.freeze()).unwrap();
                write_frame(&mut c_tls, &auth_frame).await.unwrap();

                let mut settings = Settings::default();
                settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
                let mut settings_buf = BytesMut::new();
                settings.encode(&mut settings_buf).unwrap();
                let settings_frame =
                    Frame::new(FrameType::Settings, 0, 0, settings_buf.freeze()).unwrap();
                write_frame(&mut c_tls, &settings_frame).await.unwrap();

                let post_client_write_t0 = time::Instant::now();
                let total_server_elapsed = server_task.await.unwrap();
                let post_client_write_elapsed = post_client_write_t0.elapsed();
                (total_server_elapsed, post_client_write_elapsed)
            }
        };

        // Case 1: No post-handshake NSTs (`second_rtt_compensated == false`) ->
        // `complete_stealth_handshake` applies the 120ms 2nd-RTT delay once before
        // returning `HandshakeOutput`.
        let (total_no_nst, post_write_no_nst) = run_case(Vec::new()).await;
        assert!(
            total_no_nst >= Duration::from_millis(95)
                && post_write_no_nst >= Duration::from_millis(95),
            "expected single ~120ms 2nd-RTT delay before v3 reply when no post-HS NSTs exist: total={total_no_nst:?}, post_write={post_write_no_nst:?}"
        );

        // Case 2: Post-handshake NST present (`second_rtt_compensated == true`) ->
        // `accept_stealth_tls` already applied the 120ms 2nd-RTT delay before NST,
        // so `complete_stealth_handshake` MUST NOT sleep a second 120ms after reading
        // `AUTH_RESPONSE + SETTINGS`.
        let (total_with_nst, _post_write_with_nst) = run_case(vec![192]).await;
        assert!(
            total_with_nst >= Duration::from_millis(95),
            "accept_stealth_tls must apply the ~120ms 2nd-RTT delay once before NST: {total_with_nst:?}"
        );
        assert!(
            total_with_nst < Duration::from_millis(215),
            "complete_stealth_handshake must NOT double-compensate 2nd RTT (would be >= 240ms): {total_with_nst:?}"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn c1_st_02_check_config_and_reload_reject_own_cert_ed25519_while_pinned_self_signed_accepts() {
        let key_path = write_test_stealth_key_file("c1-st-02-mode-cert");
        let dir = key_path.parent().unwrap();
        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let cert_path = dir.join("ed25519.crt");
        let tls_key_path = dir.join("ed25519.key");
        let policy_path = dir.join("policy.toml");
        write_0600_test_file(&cert_path, generated.cert_pem.as_bytes());
        write_0600_test_file(&tls_key_path, generated.key_pem.as_bytes());
        write_0600_test_file(
            &policy_path,
            b"[[rules]]\naction = \"allow\"\nport_start = 443\nport_end = 443\n",
        );

        let mut cfg = minimal_stealth_server_config(&key_path);
        cfg.cert_path = cert_path.to_string_lossy().into_owned();
        cfg.key_path = tls_key_path.to_string_lossy().into_owned();
        cfg.policy_path = Some(policy_path.to_string_lossy().into_owned());

        // own_cert with Ed25519 must fail both `check_config` and `prepare_security_reload`.
        let stealth_cfg = cfg.stealth.as_mut().unwrap();
        stealth_cfg.mode = "own_cert".to_owned();
        stealth_cfg.server_names = Some(vec!["localhost".to_owned()]);
        let check_err = check_config(&cfg).unwrap_err().to_string();
        assert!(
            check_err.contains("Ed25519"),
            "own_cert check_config must reject Ed25519 leaf cert, got: {check_err}"
        );
        let reload_err = prepare_security_reload(&cfg, false, cfg.clone())
            .err()
            .expect("own_cert prepare_security_reload must reject Ed25519 leaf cert")
            .to_string();
        assert!(
            reload_err.contains("Ed25519"),
            "own_cert reload must reject Ed25519 leaf cert, got: {reload_err}"
        );

        // pinned_self_signed with Ed25519 must pass `check_config`.
        cfg.stealth.as_mut().unwrap().mode = "pinned_self_signed".to_owned();
        check_config(&cfg).expect("pinned_self_signed must accept Ed25519 leaf cert");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c1_sv_02_replay_cache_saturation_returns_resource_limit_and_avoids_ban_or_replay_metric()
     {
        use uk_auth::unix_now;

        let mut config = crate::tests::minimal_config();
        config.limits = Some(crate::config::LimitConfig {
            auth_rate_limit_failures: Some(1),
            auth_rate_limit_window_seconds: Some(60),
            auth_rate_limit_ban_seconds: Some(300),
            auth_rate_limit_global_failures: Some(1),
            ..Default::default()
        });
        let cred = uk_auth::Credential::active(
            b"alice".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let security = SecurityState::new(
            None,
            vec![cred.clone()],
            None,
            uk_policy::PolicySet::from_toml("rules = []").unwrap(),
            Duration::from_secs(30),
        );

        // Pre-saturate a 1-entry ReplayCache with an unrelated unexpired nonce pair.
        let mut cache = ReplayCache::with_max_entries(Duration::from_secs(60), 1);
        cache.check_and_insert([0x11; 32], [0x22; 32]).unwrap();
        let replay_cache = Arc::new(Mutex::new(cache));

        // 1. v1 handshake path + serve_authenticated_carrier rate-limiter/metrics check.
        let (client_io, server_io) = tokio::io::duplex(8192);
        let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
        let (server_reader, server_writer) = tokio::io::split(server_io);
        let exporter = [0x44; 32];
        let peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();

        let metrics = Arc::new(ServerMetrics::default());
        let rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            config.auth_rate_limit_config(),
        ));
        let runtime = ConnectionRuntime {
            security: security.clone(),
            replay_cache: Arc::clone(&replay_cache),
            session_permits: Arc::new(Semaphore::new(4)),
            config: Arc::new(config.clone()),
            handshake_permits: Arc::new(Semaphore::new(4)),
            pre_admission: Arc::new(admission::PreAdmissionLimiter::new(4, 4)),
            auth_rate_limiter: Arc::clone(&rate_limiter),
            max_sessions: 4,
            max_handshakes: 4,
            global_buffer: relay::GlobalBufferControl::new(
                64 * 1024,
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ),
            global_flows: relay::GlobalFlowBudget::new(
                16,
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ),
            metrics: Arc::clone(&metrics),
            stealth: None,
        };
        let pre_guard = runtime.pre_admission.try_acquire(peer.ip()).unwrap();
        let hs_permit = Arc::clone(&runtime.handshake_permits)
            .try_acquire_owned()
            .unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let hs_config = Arc::new(config.clone());
        let hs_replay = Arc::clone(&replay_cache);
        let hs_auth = security.authentication_snapshot();
        let server_task = tokio::spawn(async move {
            Box::pin(serve_authenticated_carrier(
                runtime,
                hs_permit,
                pre_guard,
                Some(time::Instant::now() + Duration::from_secs(5)),
                peer,
                shutdown_rx,
                async move {
                    authenticate_carrier(
                        Box::new(server_reader),
                        Box::new(server_writer),
                        exporter,
                        None,
                        hs_auth,
                        hs_replay,
                        &hs_config,
                    )
                    .await
                },
            ))
            .await
        });

        let challenge_frame = read_frame(&mut client_reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(challenge_frame.header.frame_type, FrameType::AuthChallenge);
        let mut challenge_payload = challenge_frame.payload;
        let challenge = AuthChallenge::decode(&mut challenge_payload).unwrap();
        let response = AuthResponse::for_challenge(
            cred.key_id.clone(),
            &cred.secret,
            &exporter,
            &challenge,
            unix_now(),
            Vec::new(),
        )
        .unwrap();
        let mut resp_payload = BytesMut::new();
        response.encode(&mut resp_payload).unwrap();
        let resp_frame = Frame::new(FrameType::AuthResponse, 0, 0, resp_payload.freeze()).unwrap();
        write_frame(&mut client_writer, &resp_frame).await.unwrap();

        let err_frame = read_frame(&mut client_reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(err_frame.header.frame_type, FrameType::Error);
        let mut err_payload = err_frame.payload;
        let decoded_err = ErrorPayload::decode(&mut err_payload).unwrap();
        assert_eq!(
            decoded_err.code,
            ErrorCode::ResourceLimit,
            "v1 replay cache saturation must return ErrorCode::ResourceLimit, not AuthFailed"
        );

        let srv_err = server_task.await.unwrap().unwrap_err();
        assert_eq!(
            handshake_failure_reason(&srv_err),
            HandshakeFailureReason::ResourceLimit
        );
        let rendered = metrics.render();
        assert!(rendered.contains(
            "uncrowned_king_server_handshake_failures_total{reason=\"resource_limit\"} 1\n"
        ));
        assert!(
            rendered
                .contains("uncrowned_king_server_handshake_failures_total{reason=\"replay\"} 0\n")
        );
        assert!(
            rendered
                .contains("uncrowned_king_server_handshake_failures_total{reason=\"auth\"} 0\n")
        );
        assert!(
            rate_limiter.check(peer.ip()),
            "valid authenticated client must NOT be IP-banned when ReplayCache is saturated"
        );
        assert!(
            !rate_limiter.enhanced_mode_active(),
            "ReplayCache saturation must NOT engage global auth-failure enhanced mode"
        );

        // 2. v3 handshake path also distinguishes ResourceLimit from true Replay.
        let (v3_client_io, v3_server_io) = tokio::io::duplex(8192);
        let (mut v3_client_reader, mut v3_client_writer) = tokio::io::split(v3_client_io);
        let (v3_server_reader, v3_server_writer) = tokio::io::split(v3_server_io);
        let v3_exporter = Zeroizing::new([0x55; 32]);
        let v3_resp = AuthResponseV3::new(
            cred.key_id.clone(),
            &cred.secret,
            &v3_exporter,
            unix_now(),
            Vec::new(),
        )
        .unwrap();
        let mut v3_buf = BytesMut::new();
        v3_resp.encode(&mut v3_buf).unwrap();
        write_frame(
            &mut v3_client_writer,
            &Frame::new(FrameType::AuthResponse, 0, 0, v3_buf.freeze()).unwrap(),
        )
        .await
        .unwrap();
        let v3_err = authenticate_stealth_v3_carrier(
            Box::new(v3_server_reader),
            Box::new(v3_server_writer),
            v3_exporter,
            &cred.key_id,
            security.authentication_snapshot(),
            replay_cache,
            &config,
        )
        .await
        .err()
        .expect("v3 replay cache saturation must fail closed");
        assert_eq!(
            handshake_failure_reason(&v3_err),
            HandshakeFailureReason::ResourceLimit
        );
        let v3_err_frame = read_frame(&mut v3_client_reader, FrameLimits::default())
            .await
            .unwrap();
        let mut v3_err_payload = v3_err_frame.payload;
        assert_eq!(
            ErrorPayload::decode(&mut v3_err_payload).unwrap().code,
            ErrorCode::ResourceLimit
        );
    }

    #[tokio::test]
    async fn c1_sv_04_v3_server_handshake_reply_respects_negotiated_supports_padding() {
        let config = crate::tests::minimal_config();
        let ack = AuthAck::compute(
            b"0123456789abcdef0123456789abcdef",
            &[0xaa; 32],
            &[0xbb; 32],
        )
        .unwrap();

        // Case 1: Client negotiated `supports_padding = false` -> server advertises
        // `SupportsPadding = 0` and emits ONLY `[AUTH_ACK, SETTINGS]`.
        let (mut srv_no_pad, mut cli_no_pad) = tokio::io::duplex(4096);
        write_v3_server_handshake_reply(&mut srv_no_pad, &config, false, false, ack)
            .await
            .unwrap();
        drop(srv_no_pad);

        let f1 = read_frame(&mut cli_no_pad, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(f1.header.frame_type, FrameType::AuthAck);
        let f2 = read_frame(&mut cli_no_pad, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(f2.header.frame_type, FrameType::Settings);
        let mut s_payload = f2.payload;
        let decoded = Settings::decode(&mut s_payload).unwrap();
        assert_eq!(decoded.get(SettingKey::SupportsPadding), Some(0));
        assert!(
            matches!(
                read_frame(&mut cli_no_pad, FrameLimits::default()).await,
                Err(FrameIoError::Closed)
            ),
            "server must NOT send a Padding frame when client negotiated supports_padding = false"
        );

        // Case 2: Client negotiated `supports_padding = true` -> server advertises
        // `SupportsPadding = 1` and emits `[AUTH_ACK, SETTINGS, PADDING]`.
        let (mut srv_pad, mut cli_pad) = tokio::io::duplex(4096);
        write_v3_server_handshake_reply(&mut srv_pad, &config, false, true, ack)
            .await
            .unwrap();
        drop(srv_pad);

        let p1 = read_frame(&mut cli_pad, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(p1.header.frame_type, FrameType::AuthAck);
        let p2 = read_frame(&mut cli_pad, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(p2.header.frame_type, FrameType::Settings);
        let mut p_settings_payload = p2.payload;
        let p_decoded = Settings::decode(&mut p_settings_payload).unwrap();
        assert_eq!(p_decoded.get(SettingKey::SupportsPadding), Some(1));
        let p3 = read_frame(&mut cli_pad, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(p3.header.frame_type, FrameType::Padding);
        assert!((64..=256).contains(&p3.payload.len()));
        assert!(matches!(
            read_frame(&mut cli_pad, FrameLimits::default()).await,
            Err(FrameIoError::Closed)
        ));
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c1_sv_07_execute_security_reload_caps_concurrent_hung_prepares() {
        use std::sync::atomic::AtomicUsize;

        let current = crate::tests::minimal_config();
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::from_toml("rules = []").unwrap(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(2));
        let invocations = Arc::new(AtomicUsize::new(0));

        let (tx1, rx1) = std::sync::mpsc::channel::<()>();
        let (tx2, rx2) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();

        for rx in [rx1, rx2] {
            let inv = Arc::clone(&invocations);
            let started = started_tx.clone();
            let err = execute_security_reload_with_prepare(
                current.clone(),
                &security,
                None,
                None,
                &metrics,
                &shutdown_rx,
                current.clone(),
                Duration::from_millis(50),
                &permits,
                move |_, _, _| {
                    inv.fetch_add(1, Ordering::SeqCst);
                    let _ = started.send(());
                    let _ = rx.recv();
                    Err("stalled prepare released".into())
                },
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("exceeded"),
                "expected timeout error, got: {err}"
            );
        }
        // Deterministically wait for both blocking threads to enter their closures
        // before checking `invocations` (eliminating scheduling-jitter flakes).
        for _ in 0..2 {
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("blocking reload prepare thread must enter closure");
        }
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(permits.available_permits(), 0);

        // 3rd reload while both permits are pinned must fail fast without spawning.
        let inv3 = Arc::clone(&invocations);
        let sat_err = execute_security_reload_with_prepare(
            current.clone(),
            &security,
            None,
            None,
            &metrics,
            &shutdown_rx,
            current.clone(),
            Duration::from_secs(5),
            &permits,
            move |_, _, _| {
                inv3.fetch_add(1, Ordering::SeqCst);
                Err("must not run while saturated".into())
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            sat_err.contains("too many blocking security reload preparations"),
            "expected saturation error, got: {sat_err}"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            2,
            "saturated reload must not spawn another blocking thread"
        );

        // Release both hung blocking threads and deterministically await permit recovery.
        let _ = tx1.send(());
        let _ = tx2.send(());
        let recovered = time::timeout(Duration::from_secs(5), permits.acquire_many(2))
            .await
            .expect("hung reload permits must be released once blocking calls finish")
            .unwrap();
        drop(recovered);

        // 4th reload proceeds normally.
        let inv4 = Arc::clone(&invocations);
        let err4 = execute_security_reload_with_prepare(
            current.clone(),
            &security,
            None,
            None,
            &metrics,
            &shutdown_rx,
            current,
            Duration::from_secs(5),
            &permits,
            move |_, _, _| {
                inv4.fetch_add(1, Ordering::SeqCst);
                Err("expected validation failure after recovery".into())
            },
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err4.contains("expected validation failure after recovery"));
        assert_eq!(invocations.load(Ordering::SeqCst), 3);
    }

    struct ControlledWriterHandle {
        entered_rx: watch::Receiver<bool>,
        release: Arc<std::sync::atomic::AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
    }

    impl ControlledWriterHandle {
        async fn wait_entered(&mut self) {
            time::timeout(Duration::from_secs(2), self.entered_rx.wait_for(|&v| v))
                .await
                .expect("controlled blocking writer must be entered")
                .unwrap();
        }

        fn release(&self) {
            self.release.store(true, Ordering::Release);
            if let Some(waker) = self.waker.lock().unwrap().take() {
                waker.wake();
            }
        }
    }

    struct ControlledBlockingWriter {
        entered_tx: watch::Sender<bool>,
        release: Arc<std::sync::atomic::AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
    }

    impl ControlledBlockingWriter {
        fn new() -> (Self, ControlledWriterHandle) {
            let (entered_tx, entered_rx) = watch::channel(false);
            let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let waker = Arc::new(std::sync::Mutex::new(None));
            (
                Self {
                    entered_tx,
                    release: Arc::clone(&release),
                    waker: Arc::clone(&waker),
                },
                ControlledWriterHandle {
                    entered_rx,
                    release,
                    waker,
                },
            )
        }
    }

    impl AsyncWrite for ControlledBlockingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let _ = self.entered_tx.send_replace(true);
            if self.release.load(Ordering::Acquire) {
                return std::task::Poll::Ready(Ok(buf.len()));
            }
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            if self.release.load(Ordering::Acquire) {
                return std::task::Poll::Ready(Ok(buf.len()));
            }
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if self.release.load(Ordering::Acquire) {
                return std::task::Poll::Ready(Ok(()));
            }
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            if self.release.load(Ordering::Acquire) {
                return std::task::Poll::Ready(Ok(()));
            }
            std::task::Poll::Pending
        }
    }

    fn make_c6_01_test_runtime(
        max_sessions: usize,
        max_handshakes: usize,
        max_pre_auth: usize,
    ) -> (ConnectionRuntime, AuthenticatedIdentity) {
        let config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        let cred = uk_auth::Credential::active(
            b"client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let (global_buffered_bytes, global_active_flows) = metrics.global_budget_counters();
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::with_max_entries(
                Duration::from_secs(60),
                1024,
            ))),
            session_permits: Arc::new(Semaphore::new(max_sessions)),
            config: Arc::new(config),
            handshake_permits: Arc::new(Semaphore::new(max_handshakes)),
            pre_admission: Arc::new(admission::PreAdmissionLimiter::new(
                max_pre_auth,
                max_pre_auth,
            )),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions,
            max_handshakes,
            global_buffer: relay::GlobalBufferControl::new(1024 * 1024, global_buffered_bytes),
            global_flows: relay::GlobalFlowBudget::new(1024, global_active_flows),
            metrics,
            stealth: None,
        };
        (runtime, identity)
    }

    #[tokio::test]
    async fn c6_01_over_limit_rejection_retains_handshake_guards_until_exit() {
        let (runtime, identity) = make_c6_01_test_runtime(1, 1, 1);
        let peer: SocketAddr = "198.51.100.42:54321".parse().unwrap();

        // Saturate the session slot so the next authenticated peer hits over-limit rejection.
        let _held_session = Arc::clone(&runtime.session_permits)
            .try_acquire_owned()
            .unwrap();
        let handshake_permit = Arc::clone(&runtime.handshake_permits)
            .try_acquire_owned()
            .unwrap();
        let pre_auth_guard = runtime.pre_admission.try_acquire(peer.ip()).unwrap();

        let (writer, mut writer_handle) = ControlledBlockingWriter::new();
        let output = HandshakeOutput {
            reader: Box::new(tokio::io::empty()),
            writer: Box::new(writer),
            datagrams: None,
            identity,
            v3_auth_ack: None,
            supports_padding: false,
            client_settings_pre_received: false,
            peer_max_frame_size: None,
            peer_supports_udp_stream_fallback: true,
        };

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let task_runtime = runtime.clone();
        let handle = tokio::spawn(async move {
            serve_authenticated_carrier(
                task_runtime,
                handshake_permit,
                pre_auth_guard,
                None,
                peer,
                shutdown_rx,
                async move { Ok(output) },
            )
            .await
        });

        writer_handle.wait_entered().await;

        // While stalled inside `reject_over_limit_session` (e.g. QUIC zero send
        // window), all three admission guards must remain held.
        assert_eq!(runtime.handshake_permits.available_permits(), 0);
        assert_eq!(runtime.pre_admission.active(), 1);
        let during = runtime.metrics.render();
        assert!(
            during.contains("uncrowned_king_server_active_handshakes 1\n"),
            "active_handshakes must remain 1 during over-limit rejection:\n{during}"
        );
        assert!(
            during.contains("uncrowned_king_server_active_sessions 0\n"),
            "active_sessions must stay 0 during over-limit rejection:\n{during}"
        );
        assert!(
            during.contains("uncrowned_king_server_rejected_sessions_total 1\n"),
            "rejected_sessions_total must record the rejection:\n{during}"
        );

        writer_handle.release();
        let result = time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("rejection task must finish once writer unblocks")
            .unwrap();
        let err = result.unwrap_err();
        assert!(
            err.to_string()
                .contains("authenticated session limit exceeded"),
            "unexpected error: {err}"
        );

        // Once rejection completes, all three guards must be released cleanly.
        assert_eq!(runtime.handshake_permits.available_permits(), 1);
        assert_eq!(runtime.pre_admission.active(), 0);
        let after = runtime.metrics.render();
        assert!(
            after.contains("uncrowned_king_server_active_handshakes 0\n"),
            "active_handshakes must return to 0 after rejection exits:\n{after}"
        );
        assert!(
            after.contains("uncrowned_king_server_active_sessions 0\n"),
            "active_sessions must remain 0 after rejection exits:\n{after}"
        );
    }

    #[tokio::test]
    async fn c6_01_admitted_session_releases_handshake_guards_before_relaying() {
        let (runtime, identity) = make_c6_01_test_runtime(1, 1, 1);
        let peer: SocketAddr = "198.51.100.43:54321".parse().unwrap();

        let handshake_permit = Arc::clone(&runtime.handshake_permits)
            .try_acquire_owned()
            .unwrap();
        let pre_auth_guard = runtime.pre_admission.try_acquire(peer.ip()).unwrap();

        let (writer, mut writer_handle) = ControlledBlockingWriter::new();
        let output = HandshakeOutput {
            reader: Box::new(tokio::io::empty()),
            writer: Box::new(writer),
            datagrams: None,
            identity,
            v3_auth_ack: None,
            supports_padding: false,
            client_settings_pre_received: false,
            peer_max_frame_size: None,
            peer_supports_udp_stream_fallback: true,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task_runtime = runtime.clone();
        let handle = tokio::spawn(async move {
            serve_authenticated_carrier(
                task_runtime,
                handshake_permit,
                pre_auth_guard,
                None,
                peer,
                shutdown_rx,
                async move { Ok(output) },
            )
            .await
        });

        // Writer enters `write_server_settings` strictly after `session_permit`
        // is acquired and handshake admission guards are dropped.
        writer_handle.wait_entered().await;

        assert_eq!(runtime.session_permits.available_permits(), 0);
        assert_eq!(runtime.handshake_permits.available_permits(), 1);
        assert_eq!(runtime.pre_admission.active(), 0);
        let during = runtime.metrics.render();
        assert!(
            during.contains("uncrowned_king_server_active_handshakes 0\n"),
            "active_handshakes must drop to 0 immediately upon session admission:\n{during}"
        );
        assert!(
            during.contains("uncrowned_king_server_active_sessions 1\n"),
            "active_sessions must be 1 while session is active:\n{during}"
        );

        shutdown_tx.send(true).unwrap();
        let result = time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("admitted session must cancel promptly on shutdown")
            .unwrap();
        assert!(result.is_err());
        assert_eq!(runtime.session_permits.available_permits(), 1);
        let after = runtime.metrics.render();
        assert!(
            after.contains("uncrowned_king_server_active_sessions 0\n"),
            "active_sessions must return to 0 after shutdown:\n{after}"
        );
    }

    #[tokio::test]
    async fn c6_01_reject_over_limit_session_timeout_clamps_and_reclaims_guards() {
        assert_eq!(
            reject_over_limit_session_timeout(None),
            CARRIER_ERROR_WRITE_TIMEOUT
        );
        assert_eq!(
            reject_over_limit_session_timeout(Some(Duration::from_secs(30))),
            CARRIER_ERROR_WRITE_TIMEOUT
        );
        assert_eq!(
            reject_over_limit_session_timeout(Some(Duration::from_secs(1))),
            Duration::from_secs(1)
        );

        let (writer, mut writer_handle) = ControlledBlockingWriter::new();
        let mut boxed: BoxedCarrierWriter = Box::new(writer);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            reject_over_limit_session(&mut boxed, Some(Duration::from_millis(40)), &shutdown_rx)
                .await;
        });
        writer_handle.wait_entered().await;
        time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("reject_over_limit_session must finish on bounded timeout")
            .unwrap();
    }

    #[tokio::test]
    async fn c9_01_spawn_accepted_pre_reaps_completed_connection_tasks_without_linear_buildup() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let max_conc = 4_usize;
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(max_conc, max_conc));
        let handshake_permits = Arc::new(Semaphore::new(max_conc));
        let session_permits = Arc::new(Semaphore::new(max_conc));
        let metrics = Arc::new(ServerMetrics::default());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig::default(),
        ));
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits,
            config: Arc::new(crate::tests::minimal_config()),
            handshake_permits: Arc::clone(&handshake_permits),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter,
            max_sessions: max_conc,
            max_handshakes: max_conc,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics,
            stealth: None,
        };

        let mut connections = JoinSet::new();

        // Continuously spawn short-lived TLS-EOF connections without ever
        // polling `connections.join_next().await` (simulating worst-case
        // `select!` producer bias). `spawn_accepted` must pre-reap completed
        // entries via `try_join_next()` so `connections.len()` stays bounded.
        let total_flood = 96_usize;
        for _ in 0..total_flood {
            let client = TcpStream::connect(addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            drop(client);
            runtime.spawn_accepted(&mut connections, server, peer, shutdown_rx.clone());
            assert!(
                connections.len() <= max_conc,
                "TCP JoinSet length {} exceeded concurrency bound {max_conc}",
                connections.len()
            );

            // Wait deterministically for the spawned task to finish its early
            // TLS EOF path and release both admission guards (no fixed sleep).
            time::timeout(Duration::from_secs(2), async {
                while pre_admission.active() > 0 || handshake_permits.available_permits() < max_conc
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("short-lived connection task must exit and release permits");
            tokio::task::yield_now().await;
        }

        // Also verify abnormally exited (cancelled) tasks are reaped cleanly.
        let abort_handle = connections.spawn(std::future::pending::<()>());
        abort_handle.abort();
        tokio::task::yield_now().await;

        reap_completed_connection_tasks(&mut connections);
        assert!(
            connections.is_empty(),
            "all completed and cancelled connection tasks must be reaped, remaining={}",
            connections.len()
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c9_01_spawn_accepted_quic_pre_reaps_completed_connection_tasks_at_entry() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let certs = CertificateDer::pem_slice_iter(generated.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key =
            Zeroizing::new(PrivateKeyDer::from_pem_slice(generated.key_pem.as_bytes()).unwrap());
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_parsable_certificates(certs.clone());
        let tls_server_cfg = tls::server_config_from_memory(certs, &key).unwrap();
        let quic_server_cfg = quic::server_config_with_transport_params(
            tls_server_cfg,
            Some(Duration::from_secs(60)),
            quic::DEFAULT_QUIC_STREAM_RECEIVE_WINDOW,
            quic::DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW,
        )
        .unwrap();

        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        // Deliberately advertise non-UK ALPN so the server QUIC handshake fails
        // cleanly without triggering AuthRateLimiter banning.
        client_tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let client_quic_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_cfg).unwrap();
        let client_quic_cfg = quinn::ClientConfig::new(Arc::new(client_quic_crypto));

        let server_endpoint =
            quic::bind_endpoint(quic_server_cfg.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_endpoint.local_addr().unwrap();

        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_quic_cfg);

        let max_conc = 4_usize;
        let pre_admission = Arc::new(admission::PreAdmissionLimiter::new(max_conc, max_conc));
        let handshake_permits = Arc::new(Semaphore::new(max_conc));
        let session_permits = Arc::new(Semaphore::new(max_conc));
        let metrics = Arc::new(ServerMetrics::default());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let auth_rate_limiter = Arc::new(rate_limit::AuthRateLimiter::new(
            rate_limit::AuthRateLimitConfig::default(),
        ));
        let security = SecurityState::new_with_quic(
            Some(crate::security::test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
            Some(quic_server_cfg),
        );
        let runtime = ConnectionRuntime {
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            session_permits,
            config: Arc::new(crate::tests::minimal_config()),
            handshake_permits: Arc::clone(&handshake_permits),
            pre_admission: Arc::clone(&pre_admission),
            auth_rate_limiter,
            max_sessions: max_conc,
            max_handshakes: max_conc,
            global_buffer: relay::GlobalBufferControl::default(),
            global_flows: relay::GlobalFlowBudget::default(),
            metrics,
            stealth: None,
        };

        let mut connections = JoinSet::new();

        // Flood validated QUIC connections that fail ALPN and exit immediately,
        // never polling `connections.join_next().await`. Both the stateless
        // Retry entry and the post-Retry validated entry of `spawn_accepted_quic`
        // must pre-reap completed tasks so `connections.len()` stays bounded.
        for _ in 0..24 {
            let mut client_connecting =
                Box::pin(client_endpoint.connect(server_addr, "localhost").unwrap());
            let mut saw_retry = false;
            let mut saw_validated = false;

            let client_res = time::timeout(Duration::from_secs(5), async {
                loop {
                    tokio::select! {
                        res = &mut client_connecting => break res,
                        maybe_incoming = server_endpoint.accept() => {
                            let incoming =
                                maybe_incoming.expect("QUIC server endpoint must stay open");
                            if incoming.remote_address_validated() {
                                saw_validated = true;
                            } else {
                                saw_retry = true;
                            }
                            let peer = incoming.remote_address();
                            runtime.spawn_accepted_quic(
                                &mut connections,
                                incoming,
                                peer,
                                shutdown_rx.clone(),
                            );
                            assert!(
                                connections.len() <= max_conc,
                                "QUIC JoinSet length {} exceeded concurrency bound {max_conc}",
                                connections.len()
                            );
                        }
                    }
                }
            })
            .await
            .expect("ALPN-mismatched QUIC handshake must terminate promptly");
            assert!(saw_retry, "expected stateless QUIC Retry before validation");
            assert!(saw_validated, "expected validated QUIC Initial after Retry");
            assert!(client_res.is_err());

            time::timeout(Duration::from_secs(2), async {
                while pre_admission.active() > 0 || handshake_permits.available_permits() < max_conc
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("failed QUIC handshake task must release permits");
            tokio::task::yield_now().await;
        }

        reap_completed_connection_tasks(&mut connections);
        assert!(
            connections.is_empty(),
            "all completed QUIC connection tasks must be reaped, remaining={}",
            connections.len()
        );

        client_endpoint.close(0_u32.into(), b"done");
        server_endpoint.close(0_u32.into(), b"done");
    }

    #[tokio::test]
    async fn c10_02_closed_quic_endpoint_disables_accept_branch_without_spinning() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let certs = CertificateDer::pem_slice_iter(generated.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key =
            Zeroizing::new(PrivateKeyDer::from_pem_slice(generated.key_pem.as_bytes()).unwrap());
        let tls_server_cfg = tls::server_config_from_memory(certs, &key).unwrap();
        let quic_server_cfg = quic::server_config_with_transport_params(
            tls_server_cfg,
            Some(Duration::from_secs(60)),
            quic::DEFAULT_QUIC_STREAM_RECEIVE_WINDOW,
            quic::DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW,
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let server_endpoint =
            quic::bind_endpoint(quic_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let endpoint_closer = server_endpoint.clone();

        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let runtime = ServerRuntime {
            config: Arc::new(crate::tests::minimal_config()),
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions: 4,
            max_handshakes: 4,
            max_pre_auth_connections: 4,
            max_pre_auth_per_source: 4,
            stealth: None,
        };

        let (quic_closed_tx, mut quic_closed_rx) = watch::channel(0_usize);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(run_on_listener_with_quic_endpoint(
            runtime,
            listener,
            Some(server_endpoint),
            None,
            async move {
                let _ = shutdown_rx.await;
            },
            ServerLoopTestHooks {
                on_quic_accept_closed: Some(quic_closed_tx),
                ..ServerLoopTestHooks::default()
            },
        ));

        // Let the accept loop enter `select!`, then close the QUIC endpoint
        // to force `accept_quic` to return `None`.
        tokio::task::yield_now().await;
        endpoint_closer.close(0_u32.into(), b"injected quic endpoint close");
        time::timeout(
            Duration::from_secs(2),
            quic_closed_rx.wait_for(|&count| count >= 1),
        )
        .await
        .expect("accept loop must disable QUIC branch on endpoint None")
        .unwrap();

        // Yield repeatedly on this single-threaded runtime and verify TCP accept
        // remains responsive (no busy-spin starvation) and the None branch fires
        // strictly once.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        let probe_tcp = time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(tcp_addr),
        )
        .await
        .expect("TCP accept branch must remain responsive after QUIC accept closes")
        .unwrap();
        drop(probe_tcp);

        shutdown_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must shut down cleanly after QUIC accept branch is disabled")
            .unwrap()
            .unwrap();
        assert_eq!(
            *quic_closed_rx.borrow(),
            1,
            "QUIC accept branch must disable itself after the first None instead of spinning"
        );
    }

    #[tokio::test]
    async fn c11_02_v3_handshake_sends_protocol_error_on_invalid_pre_settings_padding() {
        let config = crate::tests::minimal_config();
        let cred = uk_auth::Credential::active(
            b"c11-02-client".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let security = SecurityState::new(
            None,
            vec![cred.clone()],
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );

        // Cover both an immediate malformed pre-SETTINGS `PADDING` (`flow_id != 0`)
        // and a malformed `PADDING` arriving after a valid `PADDING` frame.
        for (case_idx, (preceding_valid_padding, bad_flow_id)) in
            [(false, 1_u64), (true, 42_u64)].into_iter().enumerate()
        {
            let replay_cache = Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60))));
            let (client_io, server_io) = tokio::io::duplex(8192);
            let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
            let (server_reader, server_writer) = tokio::io::split(server_io);

            let exporter =
                Zeroizing::new([0x30_u8.wrapping_add(u8::try_from(case_idx).unwrap()); 32]);
            let resp = AuthResponseV3::new(
                cred.key_id.clone(),
                &cred.secret,
                &exporter,
                try_unix_now().unwrap(),
                Vec::new(),
            )
            .unwrap();
            let mut resp_buf = BytesMut::new();
            resp.encode(&mut resp_buf).unwrap();
            write_frame(
                &mut client_writer,
                &Frame::new(FrameType::AuthResponse, 0, 0, resp_buf.freeze()).unwrap(),
            )
            .await
            .unwrap();
            if preceding_valid_padding {
                write_frame(
                    &mut client_writer,
                    &Frame::new(
                        FrameType::Padding,
                        0,
                        0,
                        bytes::Bytes::from_static(b"\0\0\0\0"),
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            }
            write_frame(
                &mut client_writer,
                &Frame::new(
                    FrameType::Padding,
                    0,
                    bad_flow_id,
                    bytes::Bytes::from_static(b"\0\0\0\0"),
                )
                .unwrap(),
            )
            .await
            .unwrap();

            let err = time::timeout(
                Duration::from_secs(2),
                authenticate_stealth_v3_carrier(
                    Box::new(server_reader),
                    Box::new(server_writer),
                    exporter,
                    &cred.key_id,
                    security.authentication_snapshot(),
                    replay_cache,
                    &config,
                ),
            )
            .await
            .expect("v3 handshake must reject malformed pre-SETTINGS PADDING promptly")
            .err()
            .expect("malformed pre-SETTINGS v3 PADDING must be rejected");
            assert_eq!(
                handshake_failure_reason(&err),
                HandshakeFailureReason::Protocol
            );

            let err_frame = time::timeout(
                Duration::from_secs(2),
                read_frame(&mut client_reader, FrameLimits::default()),
            )
            .await
            .expect("server must emit ERROR(Protocol) before closing")
            .unwrap();
            assert_eq!(err_frame.header.frame_type, FrameType::Error);
            assert_eq!(err_frame.header.id, 0);
            assert_eq!(err_frame.header.flags, 0);
            let mut err_payload = err_frame.payload;
            assert_eq!(
                ErrorPayload::decode(&mut err_payload).unwrap().code,
                ErrorCode::Protocol
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c11_05_zero_max_udp_flows_disables_datagrams_and_skips_datagram_reader() {
        use std::sync::atomic::AtomicUsize;

        struct RecvCountingDatagramChannel {
            recv_calls: Arc<AtomicUsize>,
        }

        impl uk_proto::DatagramChannel for RecvCountingDatagramChannel {
            fn send(&self, _datagram: bytes::Bytes) -> uk_proto::DatagramSendOutcome {
                uk_proto::DatagramSendOutcome::Sent
            }

            fn recv(
                &self,
            ) -> Pin<Box<dyn std::future::Future<Output = io::Result<bytes::Bytes>> + Send + '_>>
            {
                self.recv_calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }

            fn max_datagram_size(&self) -> Option<usize> {
                Some(1200)
            }
        }

        let (mut runtime, identity) = make_c6_01_test_runtime(1, 1, 1);
        let mut cfg: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        cfg.limits = Some(crate::config::LimitConfig {
            max_udp_flows: Some(0),
            ..crate::config::LimitConfig::default()
        });
        assert_eq!(cfg.max_udp_flows(), 0);
        runtime.config = Arc::new(cfg);

        let recv_calls = Arc::new(AtomicUsize::new(0));
        let mock_dg: BoxedDatagramChannel = Arc::new(RecvCountingDatagramChannel {
            recv_calls: Arc::clone(&recv_calls),
        });

        let (client_io, server_io) = tokio::io::duplex(8192);
        let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
        let (server_reader, server_writer) = tokio::io::split(server_io);
        let peer: SocketAddr = "198.51.100.77:54321".parse().unwrap();
        let handshake_permit = Arc::clone(&runtime.handshake_permits)
            .try_acquire_owned()
            .unwrap();
        let pre_auth_guard = runtime.pre_admission.try_acquire(peer.ip()).unwrap();

        let output = HandshakeOutput {
            reader: Box::new(server_reader),
            writer: Box::new(server_writer),
            datagrams: Some(mock_dg),
            identity,
            v3_auth_ack: None,
            supports_padding: false,
            client_settings_pre_received: false,
            peer_max_frame_size: None,
            peer_supports_udp_stream_fallback: true,
        };

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(serve_authenticated_carrier(
            runtime,
            handshake_permit,
            pre_auth_guard,
            None,
            peer,
            shutdown_rx,
            async move { Ok(output) },
        ));

        let settings_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut client_reader, FrameLimits::default()),
        )
        .await
        .expect("server must send SETTINGS")
        .unwrap();
        assert_eq!(settings_frame.header.frame_type, FrameType::Settings);
        let mut settings_payload = settings_frame.payload;
        let negotiated = Settings::decode(&mut settings_payload)
            .unwrap()
            .negotiated_v1_0()
            .unwrap();
        assert_eq!(negotiated.max_udp_flows, 0);
        assert!(!negotiated.supports_udp_datagram);

        // Exchange PING/PONG to prove relay_session ran before closing.
        write_frame(
            &mut client_writer,
            &Frame::new(FrameType::Ping, 0, 0, bytes::Bytes::new()).unwrap(),
        )
        .await
        .unwrap();
        let pong = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut client_reader, FrameLimits::default()),
        )
        .await
        .expect("server must reply with PONG")
        .unwrap();
        assert_eq!(pong.header.frame_type, FrameType::Pong);

        drop(client_writer);
        drop(client_reader);
        time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("session must shut down cleanly on peer close")
            .unwrap()
            .unwrap();
        assert_eq!(
            recv_calls.load(Ordering::SeqCst),
            0,
            "run_authenticated_session must disable datagrams and skip DatagramReader when max_udp_flows == 0"
        );
    }

    #[tokio::test]
    async fn m_sr_03_startup_tcp_listen_resolution_bypasses_dns_for_literals_and_bounds_hung_dns() {
        // 1. IP literals bypass blocking DNS resolution completely.
        let literal = resolve_startup_listen_addrs_with_timeout(
            "127.0.0.1:0",
            STARTUP_LISTEN_RESOLVE_TIMEOUT,
            |_| {
                panic!("IP literal listen address must not invoke blocking DNS");
            },
        )
        .await
        .unwrap();
        assert_eq!(literal, vec!["127.0.0.1:0".parse::<SocketAddr>().unwrap()]);

        // 2. Empty hostname resolution fails closed with InvalidInput.
        let empty_err = resolve_startup_listen_addrs_with_timeout(
            "empty.example.invalid:8443",
            STARTUP_LISTEN_RESOLVE_TIMEOUT,
            |_| Ok(Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(
            empty_err.to_string().contains("resolved to no addresses"),
            "unexpected empty resolution error: {empty_err}"
        );

        // 3. Hung OS DNS on a hostname times out inside `startup_io` rather
        //    than blocking startup indefinitely.
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (finished_tx, finished_rx) = oneshot::channel::<()>();
        let resolve_task = tokio::spawn(async move {
            resolve_startup_listen_addrs_with_timeout(
                "hung.example.invalid:8443",
                Duration::from_millis(50),
                move |_| {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    let _ = finished_tx.send(());
                    Ok(vec!["127.0.0.1:8443".parse().unwrap()])
                },
            )
            .await
        });

        started_rx
            .await
            .expect("blocking lookup must enter startup_io");
        let timeout_err = resolve_task
            .await
            .unwrap()
            .expect_err("hung hostname resolution must time out via startup_io");
        let io_err = timeout_err
            .downcast_ref::<io::Error>()
            .expect("startup listen timeout must return std::io::Error");
        assert_eq!(io_err.kind(), io::ErrorKind::TimedOut);

        // Unblock the parked blocking thread so the shared startup_io slot is
        // cleanly released before the test returns.
        release_tx.send(()).unwrap();
        finished_rx.await.unwrap();

        // 4. End-to-end bind works for both IP literal and hostname.
        let lit_listener = bind_startup_tcp_listener("127.0.0.1:0").await.unwrap();
        assert_ne!(lit_listener.local_addr().unwrap().port(), 0);
        let host_listener = bind_startup_tcp_listener("localhost:0").await.unwrap();
        assert_ne!(host_listener.local_addr().unwrap().port(), 0);
    }

    async fn c4_sr_01_spawn_echo_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = target_listener.accept().await.unwrap();
            let mut buf = [0_u8; 1024];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await.unwrap();
            }
            let _ = stream.shutdown().await;
        });
        (target_addr, task)
    }

    async fn c4_sr_01_authenticate_and_open_flow<R, W>(
        reader: &mut R,
        writer: &mut W,
        key_id: &[u8],
        secret: &[u8],
        exporter: &[u8; 32],
        target_port: u16,
    ) where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use std::net::Ipv4Addr;
        use uk_proto::{TCP_OPEN_FLAGS_NONE, Target, TcpOpen};

        let challenge_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("server must send AUTH_CHALLENGE")
        .unwrap();
        assert_eq!(challenge_frame.header.frame_type, FrameType::AuthChallenge);
        let mut challenge_payload = challenge_frame.payload;
        let challenge = AuthChallenge::decode(&mut challenge_payload).unwrap();

        let response = AuthResponse::for_challenge(
            key_id,
            secret,
            exporter,
            &challenge,
            try_unix_now().unwrap(),
            Vec::new(),
        )
        .unwrap();
        let mut resp_payload = BytesMut::new();
        response.encode(&mut resp_payload).unwrap();
        write_frame(
            writer,
            &Frame::new(FrameType::AuthResponse, 0, 0, resp_payload.freeze()).unwrap(),
        )
        .await
        .unwrap();

        let settings_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("server must send SETTINGS after auth")
        .unwrap();
        assert_eq!(settings_frame.header.frame_type, FrameType::Settings);

        let mut open_payload = BytesMut::new();
        TcpOpen::new(
            Target::Ipv4(Ipv4Addr::LOCALHOST, target_port),
            TCP_OPEN_FLAGS_NONE,
        )
        .encode(&mut open_payload)
        .unwrap();
        write_frame(
            writer,
            &Frame::new(FrameType::TcpOpen, 0, 1, open_payload.freeze()).unwrap(),
        )
        .await
        .unwrap();

        let open_ack = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("server must send empty TCP_DATA open-ack for flow 1")
        .unwrap();
        assert_eq!(open_ack.header.frame_type, FrameType::TcpData);
        assert_eq!(open_ack.header.id, 1);
        assert!(open_ack.payload.is_empty());
    }

    async fn c4_sr_01_assert_draining_and_tcp_refused<R, W>(
        reader: &mut R,
        writer: &mut W,
        target_port: u16,
        tcp_addr: SocketAddr,
        drain_entered_rx: &mut watch::Receiver<bool>,
        server_task: &tokio::task::JoinHandle<Result<(), AnyError>>,
    ) where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use std::net::Ipv4Addr;
        use uk_proto::{TCP_CLOSE_ERROR, TCP_OPEN_FLAGS_NONE, Target, TcpClose, TcpOpen};

        // Wait deterministically until the accept loop has exited and completed
        // `drop(listener)`, `begin_server_shutdown`, `reload_task`/`flight_probe_task`
        // teardown, `metrics.set_ready(false)`, and the post-reload QUIC
        // `set_server_config(None)` barrier before probing or sending frames.
        time::timeout(
            Duration::from_secs(2),
            drain_entered_rx.wait_for(|&entered| entered),
        )
        .await
        .expect("server must finish listener drop, reload teardown, and QUIC disable before drain")
        .unwrap();

        // Synchronize the active session task past `next_session_event`'s
        // non-biased `select!`: `drain_entered_rx` already establishes
        // `*shutdown_rx.borrow() == true`, so even if `Ping` wins one `select!`
        // turn against `shutdown_rx.changed()`, the next session loop iteration
        // checks `*shutdown_rx.borrow()` unconditionally before reading any
        // further frame and enters `ServerSessionState::Draining` before
        // `TcpOpen(3)` can ever be decoded.
        write_frame(
            writer,
            &Frame::new(
                FrameType::Ping,
                0,
                0,
                bytes::Bytes::from_static(b"drain-sync"),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let pong = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("active session must answer Ping during drain sync")
        .unwrap();
        assert_eq!(pong.header.frame_type, FrameType::Pong);
        assert_eq!(pong.header.id, 0);
        assert_eq!(pong.payload.as_ref(), b"drain-sync");

        // Opening a second flow while draining deterministically yields
        // `[RESOURCE_LIMIT, TCP_CLOSE(ERROR)]`, proving the active session has
        // entered `ServerSessionState::Draining`.
        let mut open3_payload = BytesMut::new();
        TcpOpen::new(
            Target::Ipv4(Ipv4Addr::LOCALHOST, target_port),
            TCP_OPEN_FLAGS_NONE,
        )
        .encode(&mut open3_payload)
        .unwrap();
        write_frame(
            writer,
            &Frame::new(FrameType::TcpOpen, 0, 3, open3_payload.freeze()).unwrap(),
        )
        .await
        .unwrap();

        let reject = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("draining session must reject new TCP_OPEN with ResourceLimit")
        .unwrap();
        assert_eq!(reject.header.frame_type, FrameType::ResourceLimit);
        assert_eq!(reject.header.id, 3);

        let reject_close = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("draining session must follow ResourceLimit with TcpClose(ERROR)")
        .unwrap();
        assert_eq!(reject_close.header.frame_type, FrameType::TcpClose);
        assert_eq!(reject_close.header.id, 3);
        let mut reject_close_payload = reject_close.payload;
        assert_eq!(
            TcpClose::decode(&mut reject_close_payload)
                .unwrap()
                .close_code,
            TCP_CLOSE_ERROR
        );

        assert!(
            !server_task.is_finished(),
            "server must remain draining while flow 1 is still active"
        );

        // Because `listener` was dropped before `drain_connection_tasks`, a new
        // TCP dial during drain must fail fast with `ConnectionRefused` instead
        // of stalling in the kernel listen backlog.
        let dial_err = time::timeout(Duration::from_secs(2), TcpStream::connect(tcp_addr))
            .await
            .expect("new TCP connect during drain must not hang")
            .expect_err("new TCP connect during drain must be refused immediately");
        assert_eq!(
            dial_err.kind(),
            io::ErrorKind::ConnectionRefused,
            "expected immediate ConnectionRefused after listener drop, got {dial_err:?}"
        );
    }

    async fn c4_sr_01_drain_flow_echo_and_close<R, W>(
        reader: &mut R,
        writer: &mut W,
        payload: &'static [u8],
    ) where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        use uk_proto::{TCP_CLOSE_NORMAL, TcpClose};

        write_frame(
            writer,
            &Frame::new(FrameType::TcpData, 0, 1, bytes::Bytes::from_static(payload)).unwrap(),
        )
        .await
        .unwrap();
        let mut close_payload = BytesMut::new();
        TcpClose::new(TCP_CLOSE_NORMAL)
            .encode(&mut close_payload)
            .unwrap();
        write_frame(
            writer,
            &Frame::new(FrameType::TcpClose, 0, 1, close_payload.freeze()).unwrap(),
        )
        .await
        .unwrap();

        let echoed = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("draining active flow must echo queued payload")
        .unwrap();
        assert_eq!(echoed.header.frame_type, FrameType::TcpData);
        assert_eq!(echoed.header.id, 1);
        assert_eq!(echoed.payload.as_ref(), payload);

        let closed = time::timeout(
            Duration::from_secs(2),
            read_frame(reader, FrameLimits::default()),
        )
        .await
        .expect("draining active flow must emit TCP_CLOSE(NORMAL) after target EOF")
        .unwrap();
        assert_eq!(closed.header.frame_type, FrameType::TcpClose);
        assert_eq!(closed.header.id, 1);
        let mut server_close_body = closed.payload;
        assert_eq!(
            TcpClose::decode(&mut server_close_body).unwrap().close_code,
            TCP_CLOSE_NORMAL
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c4_sr_01_tcp_shutdown_drops_listener_during_drain_and_drains_active_session() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

        let certs = CertificateDer::pem_slice_iter(LOCALHOST_SAN_TEST_CERT_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = Zeroizing::new(
            PrivateKeyDer::from_pem_slice(LOCALHOST_SAN_TEST_KEY_PEM.as_bytes()).unwrap(),
        );
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_parsable_certificates(certs.clone());
        let tls_server_cfg = tls::server_config_from_memory(certs, &key).unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_server_cfg));

        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
        let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls_cfg));

        let key_id = b"c4-sr-01-tcp";
        let secret = b"0123456789abcdef0123456789abcdef";
        let cred = uk_auth::Credential::active(key_id.to_vec(), secret.to_vec()).unwrap();
        let mut allow_loopback = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
        allow_loopback.ports = Some(1..=65535);
        allow_loopback.private = Some(true);
        let security = SecurityState::new(
            Some(tls_acceptor),
            vec![cred],
            None,
            uk_policy::PolicySet::new(vec![allow_loopback]),
            Duration::from_secs(30),
        );

        let mut cfg = crate::tests::minimal_config();
        cfg.limits = Some(crate::config::LimitConfig {
            shutdown_timeout_seconds: Some(10),
            ..crate::config::LimitConfig::default()
        });
        let runtime = ServerRuntime {
            config: Arc::new(cfg),
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions: 4,
            max_handshakes: 4,
            max_pre_auth_connections: 4,
            max_pre_auth_per_source: 4,
            stealth: None,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let (target_addr, echo_task) = c4_sr_01_spawn_echo_target().await;
        let (_reload_handle, reload_rx) = server_reload_channel();
        let (drain_entered_tx, mut drain_entered_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(run_on_listener_with_quic_endpoint(
            runtime,
            listener,
            None,
            Some(reload_rx),
            async move {
                let _ = shutdown_rx.await;
            },
            ServerLoopTestHooks {
                on_drain_entered: Some(drain_entered_tx),
                ..ServerLoopTestHooks::default()
            },
        ));

        let tcp_stream = TcpStream::connect(tcp_addr).await.unwrap();
        let tls_stream = tls_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_stream)
            .await
            .unwrap();
        let mut exporter = [0_u8; 32];
        tls_stream
            .get_ref()
            .1
            .export_keying_material(&mut exporter, uk_auth::EXPORTER_LABEL, None)
            .unwrap();
        let (mut reader, mut writer) = tokio::io::split(tls_stream);

        c4_sr_01_authenticate_and_open_flow(
            &mut reader,
            &mut writer,
            key_id,
            secret,
            &exporter,
            target_addr.port(),
        )
        .await;

        shutdown_tx.send(()).unwrap();
        c4_sr_01_assert_draining_and_tcp_refused(
            &mut reader,
            &mut writer,
            target_addr.port(),
            tcp_addr,
            &mut drain_entered_rx,
            &server_task,
        )
        .await;
        c4_sr_01_drain_flow_echo_and_close(&mut reader, &mut writer, b"drain-tcp-ok").await;

        time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must finish draining cleanly once active TCP flow completes")
            .unwrap()
            .unwrap();
        echo_task.await.unwrap();
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c4_sr_01_quic_shutdown_disables_new_handshakes_and_drains_active_session() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

        let certs = CertificateDer::pem_slice_iter(LOCALHOST_SAN_TEST_CERT_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = Zeroizing::new(
            PrivateKeyDer::from_pem_slice(LOCALHOST_SAN_TEST_KEY_PEM.as_bytes()).unwrap(),
        );
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add_parsable_certificates(certs.clone());
        let tls_server_cfg = tls::server_config_from_memory(certs, &key).unwrap();
        let quic_server_cfg = quic::server_config_with_transport_params(
            tls_server_cfg.clone(),
            Some(Duration::from_secs(60)),
            quic::DEFAULT_QUIC_STREAM_RECEIVE_WINDOW,
            quic::DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW,
        )
        .unwrap();

        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
        let client_quic_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(client_tls_cfg).unwrap();
        let client_quic_cfg = quinn::ClientConfig::new(Arc::new(client_quic_crypto));

        let key_id = b"c4-sr-01-quic";
        let secret = b"0123456789abcdef0123456789abcdef";
        let cred = uk_auth::Credential::active(key_id.to_vec(), secret.to_vec()).unwrap();
        let mut allow_loopback = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
        allow_loopback.ports = Some(1..=65535);
        allow_loopback.private = Some(true);
        let security = SecurityState::new_with_quic(
            Some(TlsAcceptor::from(Arc::new(tls_server_cfg))),
            vec![cred],
            None,
            uk_policy::PolicySet::new(vec![allow_loopback]),
            Duration::from_secs(30),
            Some(quic_server_cfg.clone()),
        );

        let mut cfg = crate::tests::minimal_config();
        cfg.limits = Some(crate::config::LimitConfig {
            shutdown_timeout_seconds: Some(10),
            ..crate::config::LimitConfig::default()
        });
        let runtime = ServerRuntime {
            config: Arc::new(cfg),
            security,
            replay_cache: Arc::new(Mutex::new(ReplayCache::new(Duration::from_secs(60)))),
            auth_rate_limiter: Arc::new(rate_limit::AuthRateLimiter::new(
                rate_limit::AuthRateLimitConfig::default(),
            )),
            max_sessions: 4,
            max_handshakes: 4,
            max_pre_auth_connections: 4,
            max_pre_auth_per_source: 4,
            stealth: None,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let server_endpoint =
            quic::bind_endpoint(quic_server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_addr = server_endpoint.local_addr().unwrap();
        let endpoint_observer = server_endpoint.clone();
        let (target_addr, echo_task) = c4_sr_01_spawn_echo_target().await;
        let (_reload_handle, reload_rx) = server_reload_channel();
        let (drain_entered_tx, mut drain_entered_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(run_on_listener_with_quic_endpoint(
            runtime,
            listener,
            Some(server_endpoint),
            Some(reload_rx),
            async move {
                let _ = shutdown_rx.await;
            },
            ServerLoopTestHooks {
                on_drain_entered: Some(drain_entered_tx),
                ..ServerLoopTestHooks::default()
            },
        ));

        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_quic_cfg);
        let connection = time::timeout(
            Duration::from_secs(2),
            client_endpoint.connect(quic_addr, "localhost").unwrap(),
        )
        .await
        .expect("initial QUIC connect must succeed before shutdown")
        .unwrap();
        let mut exporter = [0_u8; 32];
        connection
            .export_keying_material(&mut exporter, uk_auth::EXPORTER_LABEL, &[])
            .unwrap();
        let (mut writer, mut reader) =
            time::timeout(Duration::from_secs(2), connection.accept_bi())
                .await
                .expect("server must open QUIC control stream")
                .unwrap();

        c4_sr_01_authenticate_and_open_flow(
            &mut reader,
            &mut writer,
            key_id,
            secret,
            &exporter,
            target_addr.port(),
        )
        .await;
        assert_eq!(endpoint_observer.open_connections(), 1);

        shutdown_tx.send(()).unwrap();
        c4_sr_01_assert_draining_and_tcp_refused(
            &mut reader,
            &mut writer,
            target_addr.port(),
            tcp_addr,
            &mut drain_entered_rx,
            &server_task,
        )
        .await;

        // Send a syntactically valid 1200-byte RFC 9000 QUIC v1 Initial packet
        // from a raw UDP socket during drain: `quinn-proto` emits a short-header
        // Stateless Reset (`first_byte & 0xc0 == 0x40`, len < 1200) for an
        // Initial packet ONLY when `server_config` has been cleared to `None`,
        // proving new handshakes no longer allocate `IncomingBuffer` entries.
        let mut initial_pkt = vec![0_u8; 1200];
        initial_pkt[0] = 0xc0; // Long header, Fixed bit=1, Initial (00)
        initial_pkt[1..5].copy_from_slice(&1_u32.to_be_bytes()); // QUIC v1
        initial_pkt[5] = 8; // DCID len
        initial_pkt[6..14].copy_from_slice(&[0xaa; 8]);
        initial_pkt[14] = 8; // SCID len
        initial_pkt[15..23].copy_from_slice(&[0xbb; 8]);
        initial_pkt[23] = 0; // Token length = 0
        // Remaining payload length: 1200 - 26 = 1174 = 0x0496 (2-byte varint: 0x44, 0x96).
        initial_pkt[24] = 0x44;
        initial_pkt[25] = 0x96;

        let probe_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        probe_udp.connect(quic_addr).await.unwrap();
        probe_udp.send(&initial_pkt).await.unwrap();
        let mut reply = [0_u8; 1200];
        let reply_len = time::timeout(Duration::from_secs(2), probe_udp.recv(&mut reply))
            .await
            .expect("draining QUIC endpoint with server_config=None must emit stateless reset for new Initial")
            .unwrap();
        assert!(
            reply_len > 0 && reply_len < initial_pkt.len() && (reply[0] & 0xc0) == 0x40,
            "expected short-header stateless reset (len={reply_len}, first_byte={:#04x})",
            reply[0]
        );
        assert_eq!(endpoint_observer.open_connections(), 1);
        assert_eq!(endpoint_observer.stats().accepted_handshakes, 1);

        // Existing QUIC connection must still relay and drain its open flow cleanly.
        c4_sr_01_drain_flow_echo_and_close(&mut reader, &mut writer, b"drain-quic-ok").await;

        time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server must finish draining cleanly once active QUIC flow completes")
            .unwrap()
            .unwrap();
        client_endpoint.close(0_u32.into(), b"test done");
        echo_task.await.unwrap();
    }
}
