use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    io,
    sync::{
        Arc, LazyLock, Mutex as StdMutex, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use rand::{Rng, RngCore};

use bytes::{Bytes, BytesMut};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex, Notify, Semaphore, mpsc, watch},
    task::JoinSet,
    time,
};
use tracing::{Instrument, debug, info, info_span, warn};
use uk_proto::{
    BoxedDatagramChannel, DatagramSendOutcome, ErrorCode, FIRST_CLIENT_FLOW_ID, Frame, FrameLimits,
    FrameType, TCP_CLOSE_ERROR, TCP_OPEN_FLAGS_NONE, Target, TcpClose, TcpOpen, UDP_CLOSE_ERROR,
    UdpClose, UdpOpen, datagram, is_client_initiated_flow_id,
};

use super::carrier::{
    CancelWritePolicy, allocate_client_flow_id, decode_open_response, decode_udp_open_response,
    is_cancelled_carrier_write_error, keepalive_nonce_payload, next_keepalive_nonce,
    record_matching_pong, report_protocol_error, sleep_until_optional_deadline,
    spawn_carrier_reader_into, spawn_datagram_reader_into, spawn_keepalive_into,
    spawn_session_lifetime_timer_into, status_frame, tighten_optional_deadline, write_frame_locked,
    write_frame_locked_watching_cancel, write_frames_locked, write_frames_locked_watching_cancel,
};
use super::context::{
    AdmissionRefusal, AnyError, BufferedFlowFrame, CachedConnectFailure, CarrierWriter, ClientFlow,
    ClientFlowRoute, ClientSessionBufferControl, ClientSessionMetricState, ClientSessionShutdown,
    ClientSessionTasks, FLOW_ID_ALLOCATION_ATTEMPTS, FlowAdmission, FlowAdmissionControl,
    FlowProtocol, FlowRouteState, FlowTable, KeepalivePong, LocalSocksStream,
    NEXT_CLIENT_SESSION_ID, NEXT_SOCKS_CONNECTION_ID, OpenOutcome, OpenResponse, OpenWaitOutcome,
    PendingClientSession, PendingOpenLocalData, PendingOpenLocalRead, PoolAdmissionRefusal,
    SERVER_CONNECT_RETRY_MAX_MILLIS, SessionDrainingError, ShutdownSignal, SocksAuthRateLimiter,
    UdpOpenWaitOutcome, cached_connect_failure_error, checked_deadline_after,
    flow_frame_queue_capacity, is_session_draining_error, keepalive_interval, retry_delay,
    retry_delay_expires_at, sample_session_lifetime, tcp_data_frame_size, timeout, usize_limit,
    wait_for_shutdown_signal,
};
use super::listener::{
    drain_client_session_tasks, is_clean_socks_disconnect, reap_completed_socks_tasks,
};
use super::tcp::handle_socks_connection_with_auth_limiter;
use crate::{
    config::ClientConfig,
    config_state::{ClientConfigGeneration, ClientConfigSnapshot, ClientConfigState},
    observability::{ClientMetrics, RelayDirection, RelayProtocol},
    session, socks5,
};
pub(crate) struct ClientSession {
    pub(crate) correlation_id: u64,
    pub(crate) config_generation: u64,
    pub(crate) created_at: time::Instant,
    /// Failure epoch observed in [`ClientSessionManager`] when this session was
    /// published into the pool, so crediting an older session's stability can
    /// never clear backoff accumulated by newer scale-out dial failures.
    pub(crate) established_failure_epoch: AtomicU64,
    /// One-shot flag flipped the first time this session proves stable (via an
    /// accepted flow open or surviving `MIN_STABLE_SESSION_DURATION`).
    pub(crate) stability_credited: AtomicBool,
    /// One-shot flag flipped inside [`ClientSessionManager::record_premature_session_failure`]
    /// once a premature post-publication failure has been accounted for this
    /// session, preventing concurrent in-flight opens and the health maintainer
    /// from multiplying backoff escalation and connect-failure metrics.
    pub(crate) premature_failure_recorded: AtomicBool,
    pub(crate) writer: CarrierWriter,
    pub(crate) flows: FlowTable,
    pub(crate) limits: FrameLimits,
    pub(crate) data_frame_size: usize,
    pub(crate) max_streams: u64,
    pub(crate) max_udp_flows: u64,
    pub(crate) admission: FlowAdmissionControl,
    pub(crate) supports_udp_stream_fallback: bool,
    pub(crate) supports_udp_datagram: bool,
    pub(crate) supports_padding: bool,
    pub(crate) datagrams: Option<BoxedDatagramChannel>,
    pub(crate) max_pending_open_bytes: usize,
    pub(crate) max_buffered_bytes_per_session: usize,
    pub(crate) max_buffered_bytes_per_flow: usize,
    pub(crate) session_buffer: ClientSessionBufferControl,
    pub(crate) open_timeout: Option<Duration>,
    pub(crate) task_shutdown_timeout: Option<Duration>,
    pub(crate) tasks: Mutex<ClientSessionTasks>,
    pub(crate) shutdown: ClientSessionShutdown,
    pub(crate) draining: AtomicBool,
    /// Notified when this session enters draining (or closes) so the health
    /// session maintainer immediately dials a replacement instead of waiting
    /// for all old flows to finish.
    pub(crate) drain_notify: Arc<Notify>,
    /// Whether this session is the manager's designated health session.
    ///
    /// A health session keeps sending keepalive PINGs even when it has no open
    /// flows, so pooled readiness does not depend on application traffic and
    /// the server's idle timeout does not close the only session a Service has.
    pub(crate) health_session: AtomicBool,
    pub(crate) metrics: Arc<ClientMetrics>,
    pub(crate) metric_state: StdMutex<ClientSessionMetricState>,
    pub(crate) next_flow_id: AtomicU64,
    pub(crate) next_ping_nonce: AtomicU64,
    pub(crate) outstanding_ping_nonce: AtomicU64,
    pub(crate) last_pong_nonce: AtomicU64,
    pub(crate) pong_notify: Notify,
}

/// Broadcasts manager shutdown transitions to background reapers.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ManagerShutdownSignal {
    Running,
    ShuttingDown(Option<time::Instant>),
}

/// Outcome of promoting an `Opening` flow route to `Open` after decoding the
/// server's empty `TCP_DATA`/`UDP_DATA` Open-Ack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkFlowOpenOutcome {
    /// Route was still present on a live session and transitioned to `Open`.
    Opened,
    /// Shared carrier session closed before promotion completed; caller must
    /// fail the attempt so failover retry can run on a fresh carrier.
    SessionClosed,
    /// Shared carrier is still live, but `route_flow_frame` already shed this
    /// flow (e.g. `SessionQueueFull`/`FlowQueueFull`/`ProtocolMismatch` on a
    /// frame immediately following the Open-Ack) and aborted it server-side.
    FlowEvicted,
}

enum TcpOpenWaitAction {
    Frame(Frame),
    Shed,
    LocalClosed,
    LocalResourceLimit,
    Shutdown,
}

enum UdpOpenWaitAction {
    Frame(Frame),
    Shed,
    Cancelled,
}

/// Returned by [`ClientSession::send_udp_data`] when a datagram-only session
/// (`!supports_udp_stream_fallback`) cannot fit the payload in a single QUIC
/// DATAGRAM frame (for example after PMTU shrinkage or for a larger `flow_id`
/// varint overhead). The UDP flow itself remains healthy and must not be torn
/// down.
#[derive(Debug)]
pub(crate) struct UdpDatagramTooLargeError {
    pub(crate) payload_len: usize,
    pub(crate) max_payload_len: usize,
}

impl std::fmt::Display for UdpDatagramTooLargeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "uk udp datagram payload ({} bytes) exceeds datagram limit ({} bytes) and the server has no reliable UDP fallback",
            self.payload_len, self.max_payload_len
        )
    }
}

impl std::error::Error for UdpDatagramTooLargeError {}

/// Tracks background session reaper tasks together with weak handles to the
/// sessions they are reaping so a timed-out manager shutdown can still force-
/// abort every reaped session's background tasks after aborting the reapers.
#[derive(Default)]
pub(crate) struct ReaperRegistry {
    tasks: JoinSet<()>,
    sessions: HashMap<tokio::task::Id, Weak<ClientSession>>,
}

impl ReaperRegistry {
    pub(crate) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.tasks.len()
    }

    pub(super) fn spawn<F>(&mut self, session: &Arc<ClientSession>, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.drain_finished();
        let handle = self.tasks.spawn(fut);
        self.sessions.insert(handle.id(), Arc::downgrade(session));
    }

    pub(super) fn drain_finished(&mut self) {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            match result {
                Ok((id, ())) => {
                    self.sessions.remove(&id);
                }
                Err(err) => {
                    self.sessions.remove(&err.id());
                    debug!(event = "client.session.reaper.join_error", error = %err);
                }
            }
        }
    }

    async fn join_next(&mut self) -> bool {
        let Some(result) = self.tasks.join_next_with_id().await else {
            return false;
        };
        match result {
            Ok((id, ())) => {
                self.sessions.remove(&id);
            }
            Err(err) => {
                self.sessions.remove(&err.id());
                debug!(event = "client.session.reaper.join_error", error = %err);
            }
        }
        true
    }

    async fn abort_and_take_orphaned_sessions(&mut self) -> Vec<Arc<ClientSession>> {
        self.tasks.abort_all();
        while self.tasks.join_next_with_id().await.is_some() {}
        self.sessions
            .drain()
            .filter_map(|(_, weak)| weak.upgrade())
            .collect()
    }
}

#[cfg(test)]
pub(crate) type AfterConnectAndPoolHook = Box<dyn FnOnce(&ClientSession) + Send>;

/// Manages pooled carrier sessions, config reloads, failure backoff, and
/// graceful shutdown.
///
/// Strict acyclic manager lock order (never acquire out of order):
/// `connect_lock < config_publish_lock < pool < draining_sessions < reapers < recent_connect_failure`.
/// `recent_connect_failure` is a leaf lock: no other manager lock or `.await`
/// may occur while holding it.
pub(crate) struct ClientSessionManager {
    pub(crate) config: ClientConfigState,
    pub(crate) metrics: Arc<ClientMetrics>,
    /// Bounded pool of live authenticated carrier sessions of the current
    /// config generation. New flows are placed least-loaded across the pool so
    /// a bulk flow's shedding on one carrier does not stall latency-sensitive
    /// flows on the others (whitepaper §13). Draining sessions are removed here
    /// and kept alive only by their remaining flows.
    pub(crate) pool: Mutex<Vec<Arc<ClientSession>>>,
    /// Weak handles to sessions removed from `pool` while draining (via config
    /// reload or lifetime rotation) so [`ClientSessionManager::shutdown`] can
    /// still tear them down cleanly even if SOCKS drain aborts their flow tasks.
    pub(crate) draining_sessions: Mutex<Vec<Weak<ClientSession>>>,
    pub(crate) connect_lock: Mutex<()>,
    pub(crate) config_publish_lock: Mutex<()>,
    pub(crate) recent_connect_failure: Mutex<Option<CachedConnectFailure>>,
    /// Monotonic generation bumped under `recent_connect_failure` on every
    /// recorded connect failure (and config reload clear) so older sessions
    /// proving stable cannot wipe newer scale-out backoff counts.
    pub(crate) connect_failure_epoch: AtomicU64,
    pub(crate) consecutive_connect_failures: AtomicU32,
    /// Background teardown of sessions pruned from the pool, kept off the
    /// flow-open path. Drained by [`ClientSessionManager::shutdown`].
    pub(crate) reapers: Mutex<ReaperRegistry>,
    /// Broadcasts the manager's shared shutdown deadline to all background
    /// reapers as soon as [`ClientSessionManager::shutdown_until`] begins, so
    /// reapers never outlive the global shutdown budget.
    pub(crate) shutdown_deadline_tx: watch::Sender<ManagerShutdownSignal>,
    pub(crate) closed: AtomicBool,
    /// Deterministic test-only hook invoked right after
    /// `connect_and_pool_with_connector` publishes a session and before
    /// `session.try_admit()` runs in `admission_for_new_flow_with_connector`.
    #[cfg(test)]
    pub(crate) after_connect_and_pool_hook: StdMutex<Option<AfterConnectAndPoolHook>>,
}

#[derive(Clone)]
pub(crate) struct SocksConnectionRuntime {
    pub(crate) sessions: Arc<ClientSessionManager>,
    pub(crate) metrics: Arc<ClientMetrics>,
    pub(crate) connection_slots: Arc<Semaphore>,
    pub(crate) auth_limiter: Arc<SocksAuthRateLimiter>,
    pub(crate) handshake_timeout: Option<Duration>,
    pub(crate) max_connections: usize,
}

impl SocksConnectionRuntime {
    pub(crate) async fn spawn_accepted(
        &self,
        connections: &mut JoinSet<()>,
        mut local: LocalSocksStream,
        peer: String,
        shutdown_rx: watch::Receiver<ShutdownSignal>,
    ) {
        reap_completed_socks_tasks(connections);
        self.metrics.record_accepted_socks_connection();
        let Ok(permit) = Arc::clone(&self.connection_slots).try_acquire_owned() else {
            self.metrics.record_rejected_socks_connection();
            warn!(
                event = "socks5.connection.limit",
                peer = %peer,
                max_connections = self.max_connections
            );
            if let Err(err) = local.shutdown().await {
                debug!(
                    event = "socks5.connection.limit_shutdown_error",
                    peer = %peer,
                    error = %err
                );
            }
            return;
        };

        let sessions = Arc::clone(&self.sessions);
        let metrics = Arc::clone(&self.metrics);
        let auth_limiter = Arc::clone(&self.auth_limiter);
        let handshake_timeout = self.handshake_timeout;
        let connection_id = NEXT_SOCKS_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let span_peer = peer.clone();
        let connection = async move {
            let _permit = permit;
            let _active_connection = metrics.begin_socks_connection();
            if let Err(err) = handle_socks_connection_with_auth_limiter(
                local,
                sessions,
                handshake_timeout,
                shutdown_rx,
                Some(auth_limiter.as_ref()),
            )
            .await
            {
                if is_clean_socks_disconnect(&err) {
                    debug!(event = "socks5.connection.closed", peer = %peer);
                } else {
                    warn!(event = "socks5.connection.error", peer = %peer, error = %err);
                }
            }
        };
        connections.spawn(connection.instrument(info_span!(
            "socks5.connection",
            connection_id,
            peer = %span_peer
        )));
    }
}

/// Hard cap on concurrent blocking `validate_reload_config_and_tls` threads so
/// repeated reloads against a hung CA filesystem cannot leak unbounded OS
/// threads into Tokio's blocking pool.
pub(crate) const MAX_IN_FLIGHT_RELOAD_VALIDATIONS: usize = 2;

/// Maximum number of retries within a single on-demand session lookup or flow
/// admission call when a newly dialed session is superseded by a concurrent
/// config reload, rotation drain, or immediate carrier close.
pub(crate) const MAX_CONNECT_PUBLISH_RETRIES: usize = 3;

/// Minimum time a freshly established carrier session must survive before
/// resetting `consecutive_connect_failures` or treating an unexpected peer
/// close on a health session as non-flapping.
pub(crate) const MIN_STABLE_SESSION_DURATION: Duration = Duration::from_secs(1);

async fn connect_default_session(
    snapshot: ClientConfigSnapshot,
    metrics: Arc<ClientMetrics>,
) -> Result<PendingClientSession, AnyError> {
    ClientSession::connect(&snapshot, metrics).await
}

/// Brief grace window when waiting for a healthy concurrent validation to
/// finish before failing fast on saturation.
const RELOAD_VALIDATION_PERMIT_WAIT: Duration = Duration::from_millis(250);

static RELOAD_VALIDATION_PERMITS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS)));

pub(crate) use crate::config_state::ValidatedTrust as ValidatedReloadTls;

pub(crate) fn validate_reload_config_and_tls(
    candidate: &ClientConfig,
) -> Result<ValidatedReloadTls, AnyError> {
    candidate.validate_network_endpoints()?;
    candidate.validate_resource_limits()?;
    candidate.validate_auth_material()?;
    let tls_cache = if candidate.stealth_enabled() {
        if candidate.ca_cert_path.trim().is_empty() {
            ValidatedReloadTls::None
        } else {
            ValidatedReloadTls::StealthCa(Arc::new(crate::tls::load_ca_certs(
                &candidate.ca_cert_path,
            )?))
        }
    } else {
        ValidatedReloadTls::Standard(crate::tls::validate_ca_bundle(&candidate.ca_cert_path)?)
    };
    let _server_name = crate::tls::server_name(candidate.server_name.clone())?;
    Ok(tls_cache)
}

impl ClientSessionManager {
    pub(crate) async fn from_validated_config(
        config: ClientConfig,
        metrics: Arc<ClientMetrics>,
    ) -> Result<Self, AnyError> {
        let (config, trust) = crate::validate_startup_config(config).await?;
        Ok(Self::new_with_trust(config, Some(trust), metrics))
    }

    #[cfg(test)]
    pub(crate) fn new(config: ClientConfig, metrics: Arc<ClientMetrics>) -> Self {
        Self::new_with_trust(config, None, metrics)
    }

    fn new_with_trust(
        config: ClientConfig,
        trust: Option<crate::config_state::ValidatedTrust>,
        metrics: Arc<ClientMetrics>,
    ) -> Self {
        let config = ClientConfigState::with_trust(config, trust);
        metrics.set_config_generation(config.generation());
        let (shutdown_deadline_tx, _shutdown_deadline_rx) =
            watch::channel(ManagerShutdownSignal::Running);
        Self {
            config,
            metrics,
            pool: Mutex::new(Vec::new()),
            draining_sessions: Mutex::new(Vec::new()),
            connect_lock: Mutex::new(()),
            config_publish_lock: Mutex::new(()),
            recent_connect_failure: Mutex::new(None),
            connect_failure_epoch: AtomicU64::new(0),
            consecutive_connect_failures: AtomicU32::new(0),
            reapers: Mutex::new(ReaperRegistry::default()),
            shutdown_deadline_tx,
            closed: AtomicBool::new(false),
            #[cfg(test)]
            after_connect_and_pool_hook: StdMutex::new(None),
        }
    }

    fn spawn_reaper_task_locked(
        &self,
        reapers: &mut ReaperRegistry,
        session: Arc<ClientSession>,
        only_if_drained: bool,
    ) {
        let mut deadline_rx = self.shutdown_deadline_tx.subscribe();
        let tracked = Arc::clone(&session);
        reapers.spawn(&tracked, async move {
            if only_if_drained
                && !session
                    .close_if_drained_with_deadline_watch(&mut deadline_rx)
                    .await
            {
                return;
            }
            session
                .close_and_wait_with_deadline_watch(&mut deadline_rx)
                .await;
        });
    }

    fn spawn_finalized_reaper_task_locked(
        &self,
        reapers: &mut ReaperRegistry,
        session: Arc<ClientSession>,
        first_close: bool,
    ) {
        let mut deadline_rx = self.shutdown_deadline_tx.subscribe();
        let tracked = Arc::clone(&session);
        reapers.spawn(&tracked, async move {
            session
                .close_and_wait_with_deadline_watch_after_finalize(first_close, &mut deadline_rx)
                .await;
        });
    }

    pub(crate) async fn reload(&self, candidate: ClientConfig) -> Result<u64, AnyError> {
        self.reload_with_validator_and_permits(
            candidate,
            crate::tls::CA_LOAD_TIMEOUT,
            &RELOAD_VALIDATION_PERMITS,
            validate_reload_config_and_tls,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn reload_with_validator_and_permits<F>(
        &self,
        candidate: ClientConfig,
        validation_timeout: Duration,
        validation_permits: &Arc<Semaphore>,
        validator: F,
    ) -> Result<u64, AnyError>
    where
        F: FnOnce(&ClientConfig) -> Result<ValidatedReloadTls, AnyError> + Send + 'static,
    {
        let result = async {
            let deadline = time::Instant::now() + validation_timeout;
            let validation_permit =
                if let Ok(permit) = Arc::clone(validation_permits).try_acquire_owned() {
                    permit
                } else {
                    let wait = RELOAD_VALIDATION_PERMIT_WAIT.min(validation_timeout);
                    if let Ok(Ok(permit)) =
                        tokio::time::timeout(wait, Arc::clone(validation_permits).acquire_owned())
                            .await
                    {
                        permit
                    } else {
                        warn!(
                            event = "client.config.reload_validate_saturated",
                            max_in_flight = MAX_IN_FLIGHT_RELOAD_VALIDATIONS,
                            "rejecting client config reload: previous blocking CA validations are still hung"
                        );
                        return Err(
                            "too many blocking config reload validations already in flight; keeping the previous generation"
                                .into(),
                        );
                    }
                };
            let remaining = deadline.saturating_duration_since(time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "config validation timed out after {validation_timeout:?} (stalled filesystem?)"
                )
                .into());
            }
            // Validate config and read/parse the CA bundle exactly once off the
            // runtime worker, without mutating global TLS caches until reload
            // compatibility passes.
            let validated = candidate.clone();
            let tls_cache = tokio::time::timeout(
                remaining,
                tokio::task::spawn_blocking(move || {
                    let _permit = validation_permit;
                    validator(&validated)
                }),
            )
            .await
            .map_err(|_| -> AnyError {
                format!(
                    "config validation timed out after {validation_timeout:?} (stalled filesystem?)"
                )
                .into()
            })?
            .map_err(|err| -> AnyError {
                format!("config validation task failed: {err}").into()
            })??;
            let _publish_guard = self.config_publish_lock.lock().await;
            let current = self.config.snapshot();
            ensure_reload_compatible(&current.config, &candidate)?;
            let mut pool = self.pool.lock().await;
            let mut tracked = self.draining_sessions.lock().await;
            let mut reapers = self.reapers.lock().await;
            // Acquire leaf lock `recent_connect_failure` BEFORE checking
            // `is_closed()` and mutating config/pool (strict manager lock order:
            // `config_publish_lock < pool < draining_sessions < reapers <
            // recent_connect_failure`) so there is zero `.await` between
            // verifying `!is_closed()`, publishing the new generation, draining
            // `pool`, and registering draining/reaper tracking.
            let mut recent = self.recent_connect_failure.lock().await;
            if self.is_closed() {
                // `shutdown_until()` has already flipped `closed = true` and
                // will drain `pool` concurrently under the shared shutdown
                // deadline. Leave `pool` intact rather than stealing sessions
                // into a cancellable inline teardown.
                return Err("client session manager is shutting down".into());
            }
            // Clear failure backoff and degraded-endpoint state BEFORE
            // publishing the new generation so health-session maintainers
            // woken via `config.subscribe()` immediately observe clean retry
            // and endpoint state, and bind the freshly minted `degraded_epoch`
            // directly onto the new generation so old-generation dials still
            // awaiting CA loading or racing `snapshot()` can never adopt it.
            // All failure writers serialize under `config_publish_lock`, so no
            // stale failure can race in before `replace_with_trust()`.
            self.consecutive_connect_failures.store(0, Ordering::SeqCst);
            self.connect_failure_epoch.fetch_add(1, Ordering::SeqCst);
            *recent = None;
            drop(recent);
            for session in pool.iter() {
                session.mark_draining();
            }
            // Degraded-endpoint penalties were recorded under the old config;
            // do not let them linger on endpoints the new config reuses.
            let degraded_epoch = crate::session::clear_degraded_endpoints();
            let generation = self
                .config
                .replace_with_trust(candidate, degraded_epoch, Some(tls_cache));
            if !pool.is_empty() {
                let previous: Vec<Arc<ClientSession>> = pool.drain(..).collect();
                record_draining_locked(&mut tracked, &previous);
                drain_finished_reapers(&mut reapers);
                for session in previous {
                    // If a racing reader/keepalive already flipped `is_closed()`
                    // before clearing `flows`, unconditionally reap and join its
                    // background tasks rather than exiting early on `!flows.is_empty()`.
                    let only_if_drained = !session.is_closed();
                    self.spawn_reaper_task_locked(&mut reapers, session, only_if_drained);
                }
            }
            drop(reapers);
            drop(tracked);
            drop(pool);
            Ok(generation)
        }
        .await;
        match &result {
            Ok(generation) => self.metrics.record_reload_success(*generation),
            Err(_) => self.metrics.record_reload_failure(),
        }
        result
    }

    pub(crate) fn record_reload_failure(&self) {
        self.metrics.record_reload_failure();
    }

    pub(crate) async fn open_flow(
        &self,
        target: Target,
        local: &mut LocalSocksStream,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<OpenOutcome, AnyError> {
        self.open_flow_with_connector(target, local, shutdown_rx, connect_default_session)
            .await
    }

    pub(crate) async fn open_flow_with_connector<F, Fut>(
        &self,
        target: Target,
        local: &mut LocalSocksStream,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
        mut connector: F,
    ) -> Result<OpenOutcome, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        self.metrics.record_flow_open_request(RelayProtocol::Tcp);
        let mut pending_local_data = PendingOpenLocalData::default();
        let mut last_error = None;
        for attempt in 0..2 {
            if shutdown_rx.borrow().is_shutting_down() {
                return Ok(OpenOutcome::Cancelled);
            }
            let admission = tokio::select! {
                biased;
                _ = wait_for_shutdown_signal(shutdown_rx) => {
                    return Ok(OpenOutcome::Cancelled);
                }
                result = self.admission_for_new_flow_with_connector(FlowProtocol::Tcp, &mut connector) => result?,
            };
            let Some(admission) = admission else {
                warn!(
                    event = "client.session.open.capacity_exhausted",
                    attempt,
                    max_carrier_sessions = self.max_pool_size()
                );
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            };
            let session = Arc::clone(&admission.session);
            match session
                .open_flow(
                    target.clone(),
                    admission,
                    local,
                    &mut pending_local_data,
                    shutdown_rx,
                )
                .await
            {
                Ok(outcome) => {
                    if matches!(outcome, OpenOutcome::Open(_)) {
                        self.mark_session_stable(&session).await;
                    }
                    return Ok(outcome);
                }
                Err(err) => {
                    warn!(
                        event = "client.session.open.error",
                        attempt,
                        error = %err
                    );
                    if !is_session_draining_error(&err) {
                        self.invalidate(&session).await;
                        if self.record_premature_open_failure(&session, &err).await {
                            return Err(err);
                        }
                    }
                    last_error = Some(err);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| "failed to open uk flow".into()))
    }

    pub(crate) async fn open_udp_flow(
        &self,
        target: Target,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<OpenOutcome, AnyError> {
        self.open_udp_flow_with_connector(target, cancel_rx, connect_default_session)
            .await
    }

    pub(crate) async fn open_udp_flow_with_connector<F, Fut>(
        &self,
        target: Target,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
        mut connector: F,
    ) -> Result<OpenOutcome, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        self.metrics.record_flow_open_request(RelayProtocol::Udp);
        let mut last_error = None;
        for attempt in 0..2 {
            if cancel_rx.borrow().is_shutting_down() {
                return Ok(OpenOutcome::Cancelled);
            }
            let admission = tokio::select! {
                biased;
                _ = wait_for_shutdown_signal(cancel_rx) => {
                    return Ok(OpenOutcome::Cancelled);
                }
                result = self.admission_for_new_flow_with_connector(FlowProtocol::Udp, &mut connector) => result?,
            };
            let Some(admission) = admission else {
                warn!(
                    event = "client.session.udp_open.capacity_exhausted",
                    attempt,
                    max_carrier_sessions = self.max_pool_size()
                );
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            };
            let session = Arc::clone(&admission.session);
            match session
                .open_udp_flow(target.clone(), admission, cancel_rx)
                .await
            {
                Ok(outcome) => {
                    if matches!(outcome, OpenOutcome::Open(_)) {
                        self.mark_session_stable(&session).await;
                    }
                    return Ok(outcome);
                }
                Err(err) => {
                    warn!(
                        event = "client.session.udp_open.error",
                        attempt,
                        error = %err
                    );
                    if !is_session_draining_error(&err) {
                        self.invalidate(&session).await;
                        if self.record_premature_open_failure(&session, &err).await {
                            return Err(err);
                        }
                    }
                    last_error = Some(err);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| "failed to open uk udp flow".into()))
    }

    /// Records a connect failure and backoff cooldown when a freshly dialed,
    /// not-yet-stable session dies during its initial flow open (for example
    /// when a server rejects client v1 `SETTINGS` with `ERROR(0)` + FIN arriving
    /// 1 RTT after `try_admit` succeeded).
    async fn record_premature_open_failure(&self, session: &ClientSession, err: &AnyError) -> bool {
        self.record_premature_session_failure(session, err, true)
            .await
    }

    /// Records at most one connect failure and backoff cooldown for an already-
    /// published session that closes prematurely.
    ///
    /// Serializes on `config_publish_lock` (preserving `connect_lock <
    /// config_publish_lock < recent_connect_failure`) and flips
    /// `session.premature_failure_recorded` only inside the zero-`.await`
    /// critical section after locking `recent_connect_failure` (when backoff is
    /// enabled). Cancelling a caller while awaiting either lock therefore never
    /// drops the failure record, concurrent opens and the health maintainer
    /// never amplify failure counts or backoff, and losing callers see the
    /// winner's active cooldown as soon as this returns `true`.
    pub(crate) async fn record_premature_session_failure(
        &self,
        session: &ClientSession,
        error: &AnyError,
        check_age_and_stability: bool,
    ) -> bool {
        let _publish_guard = self.config_publish_lock.lock().await;
        if self.is_closed() || session.is_draining() {
            return false;
        }
        let snapshot = self.config.snapshot();
        if snapshot.generation != session.config_generation {
            return false;
        }
        if session.premature_failure_recorded.load(Ordering::SeqCst) {
            return true;
        }
        if check_age_and_stability
            && (session.is_stability_credited()
                || time::Instant::now().saturating_duration_since(session.created_at)
                    >= MIN_STABLE_SESSION_DURATION)
        {
            return false;
        }
        let base_delay_ms = snapshot.config.server_connect_retry_delay_millis();
        let recent_guard = if retry_delay(base_delay_ms).is_some() {
            Some(self.recent_connect_failure.lock().await)
        } else {
            None
        };
        if session
            .premature_failure_recorded
            .swap(true, Ordering::SeqCst)
        {
            return true;
        }
        self.metrics.record_session_connect_failure();
        if let Some(mut recent) = recent_guard {
            self.record_connect_failure_into_locked(
                &mut recent,
                snapshot.generation,
                base_delay_ms,
                error,
            );
        }
        true
    }

    /// Returns any live session, connecting a new one only if the pool is empty.
    ///
    /// Used for session-wide capability queries and as the connect primitive.
    /// Flow placement goes through [`Self::admission_for_new_flow`] instead.
    pub(crate) async fn current_session(&self) -> Result<Arc<ClientSession>, AnyError> {
        self.current_session_with_connector(connect_default_session)
            .await
    }

    pub(crate) async fn current_session_with_connector<F, Fut>(
        &self,
        mut connector: F,
    ) -> Result<Arc<ClientSession>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        for _ in 0..MAX_CONNECT_PUBLISH_RETRIES {
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            if let Some(session) = self.first_live_session().await {
                return Ok(session);
            }
            if let Some(failure) = self.recent_connect_failure_if_active().await {
                return Err(cached_connect_failure_error(failure));
            }

            let _connect_guard = self.connect_lock.lock().await;
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            if let Some(session) = self.first_live_session().await {
                return Ok(session);
            }
            if let Some(failure) = self.recent_connect_failure_if_active().await {
                return Err(cached_connect_failure_error(failure));
            }

            if let Some(session) = self
                .connect_and_pool_with_connector(false, &mut connector)
                .await?
            {
                if !session.is_closed() && !session.is_draining() {
                    return Ok(session);
                }
                if session.is_closed() && !session.is_draining() {
                    let err: AnyError =
                        "uk carrier closed immediately after session establishment".into();
                    if self
                        .record_premature_session_failure(&session, &err, false)
                        .await
                    {
                        return Err(err);
                    }
                }
            }
        }
        Err("exceeded maximum retry attempts while establishing uk carrier session".into())
    }

    /// Reserves a slot for a new flow, growing the pool up to
    /// `max_carrier_sessions` when every live session is at its ceiling.
    ///
    /// Returns `Ok(None)` when no session can take the flow and growing the
    /// pool would not help: the pool is already at `max_carrier_sessions` and
    /// saturated, or a live session is at the per-session `max_udp_flows`. That
    /// is genuine capacity exhaustion rather than a lost race, so the caller
    /// rejects the request instead of retrying.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn admission_for_new_flow(
        &self,
        protocol: FlowProtocol,
    ) -> Result<Option<FlowAdmission>, AnyError> {
        self.admission_for_new_flow_with_connector(protocol, connect_default_session)
            .await
    }

    pub(crate) async fn admission_for_new_flow_with_connector<F, Fut>(
        &self,
        protocol: FlowProtocol,
        mut connector: F,
    ) -> Result<Option<FlowAdmission>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        for _ in 0..MAX_CONNECT_PUBLISH_RETRIES {
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            match self.admit_flow(protocol).await {
                Ok(admission) => return Ok(Some(admission)),
                Err(PoolAdmissionRefusal::UdpFlowLimit) => return Ok(None),
                Err(PoolAdmissionRefusal::StreamLimit) => {}
            }

            let _connect_guard = self.connect_lock.lock().await;
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            // Re-check under the connect lock: another task may have added a
            // session or freed capacity while we waited.
            match self.admit_flow(protocol).await {
                Ok(admission) => return Ok(Some(admission)),
                Err(PoolAdmissionRefusal::UdpFlowLimit) => return Ok(None),
                Err(PoolAdmissionRefusal::StreamLimit) => {}
            }

            // `live_sessions` has just pruned closed sessions, so a full pool
            // here really is `max_carrier_sessions` saturated live carriers.
            if self.live_sessions().await.len() >= self.max_pool_size() {
                return Ok(None);
            }

            if let Some(failure) = self.recent_connect_failure_if_active().await {
                return Err(cached_connect_failure_error(failure));
            }

            if let Some(session) = self
                .connect_and_pool_with_connector(false, &mut connector)
                .await?
            {
                #[cfg(test)]
                if let Some(hook) = self
                    .after_connect_and_pool_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    hook(&session);
                }
                match session.try_admit(protocol) {
                    Ok(admission) => return Ok(Some(admission)),
                    Err(AdmissionRefusal::UdpFlowLimit) => return Ok(None),
                    Err(AdmissionRefusal::Unavailable)
                        if session.is_closed() && !session.is_draining() =>
                    {
                        let err: AnyError =
                            "uk carrier closed immediately before flow admission".into();
                        if self
                            .record_premature_session_failure(&session, &err, false)
                            .await
                        {
                            return Err(err);
                        }
                    }
                    // The fresh session was drained or filled by a racing peer
                    // before we could use it; retry within the bounded budget.
                    Err(AdmissionRefusal::StreamLimit | AdmissionRefusal::Unavailable) => {}
                }
            }
        }
        Err("exceeded maximum retry attempts while admitting uk flow".into())
    }

    /// Connects a new carrier session and optionally marks it as the manager's
    /// health session before publishing it into the pool.
    ///
    /// Must be called while holding `connect_lock` so dials are serialized.
    /// Returns `Ok(None)` when the connect should be retried (the config
    /// generation changed underneath or local rotation drained the session
    /// before publication).
    pub(crate) async fn connect_and_pool_with_connector<F, Fut>(
        &self,
        health_session: bool,
        connector: &mut F,
    ) -> Result<Option<Arc<ClientSession>>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        self.connect_and_pool_with_snapshot_and_connector(
            health_session,
            self.config.snapshot(),
            connector,
        )
        .await
    }

    async fn connect_and_pool_with_snapshot_and_connector<F, Fut>(
        &self,
        health_session: bool,
        snapshot: ClientConfigSnapshot,
        connector: &mut F,
    ) -> Result<Option<Arc<ClientSession>>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        info!(
            event = "client.session.connect",
            config_generation = snapshot.generation,
            health_session
        );
        self.metrics.record_session_connect_attempt();
        let pending = match connector(snapshot.clone(), Arc::clone(&self.metrics)).await {
            Ok(pending) => pending,
            Err(err) => {
                self.metrics.record_session_connect_failure();
                if self.remember_connect_failure(&snapshot, &err).await {
                    return Err(err);
                }
                return Ok(None);
            }
        };

        let publish_guard = self.config_publish_lock.lock().await;
        if self.config.generation() != snapshot.generation {
            drop(publish_guard);
            // Let the PendingClientSession's Drop impl clean up in the
            // background rather than blocking here while holding connect_lock.
            drop(pending);
            return Ok(None);
        }
        if self.is_closed() {
            drop(publish_guard);
            drop(pending);
            return Err("client session manager is shutting down".into());
        }
        let session = {
            let mut pool = self.pool.lock().await;
            if self.is_closed() {
                drop(pool);
                drop(publish_guard);
                drop(pending);
                return Err("client session manager is shutting down".into());
            }
            // Acquire leaf lock `recent_connect_failure` (strict lock order:
            // `connect_lock < config_publish_lock < pool < draining_sessions
            // < reapers < recent_connect_failure`) BEFORE marking `pending`
            // established so there is zero `.await` between
            // `try_mark_established()`, clearing any stale cooldown, and
            // publishing `session` into `pool`.
            let mut recent = self.recent_connect_failure.lock().await;
            if self.is_closed() {
                drop(recent);
                drop(pool);
                drop(publish_guard);
                drop(pending);
                return Err("client session manager is shutting down".into());
            }
            // Take ownership and publish metrics only once pooling is certain and
            // the session has not already been closed or marked draining (for
            // example by `LifetimeRotation` racing lock acquisition). There is no
            // `.await` between here and the push, so neither `ready_sessions` nor
            // background tasks can leak on cancellation.
            if !pending.try_mark_established() {
                let closed_unexpectedly = pending
                    .session
                    .as_ref()
                    .is_some_and(|session| session.is_closed() && !session.is_draining());
                drop(recent);
                drop(pool);
                drop(pending);
                if closed_unexpectedly {
                    let err: AnyError =
                        "uk carrier closed immediately after handshake before session publication"
                            .into();
                    self.metrics.record_session_connect_failure();
                    if self.remember_connect_failure_locked(&snapshot, &err).await {
                        drop(publish_guard);
                        return Err(err);
                    }
                }
                drop(publish_guard);
                return Ok(None);
            }
            let session = pending.into_session();
            if health_session {
                let _ = session.mark_health_session();
            }
            // Capture the current failure epoch and clear any stale cooldown
            // atomically under `publish_guard + pool + recent_connect_failure`
            // before exposing `session` in `pool`, while preserving
            // `consecutive_connect_failures` until the session proves stable so
            // immediate post-handshake closes still escalate backoff.
            let established_epoch = self.connect_failure_epoch.load(Ordering::SeqCst);
            session
                .established_failure_epoch
                .store(established_epoch, Ordering::SeqCst);
            *recent = None;
            pool.push(Arc::clone(&session));
            session
        };
        drop(publish_guard);
        Ok(Some(session))
    }

    /// Ensures the pool contains a designated health session.
    ///
    /// If a live session already exists, it is adopted as the health session
    /// rather than dialling another carrier. Otherwise this establishes one
    /// under `connect_lock`, using the same config-generation and connect
    /// failure rules as ordinary flow admission.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn ensure_health_session_with_connector<F, Fut>(
        &self,
        connector: &mut F,
    ) -> Result<Arc<ClientSession>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        let mut observed_gen = self.config.generation();
        self.ensure_health_session_tracking_config(None, &mut observed_gen, connector)
            .await
    }

    async fn ensure_health_session_tracking_config<F, Fut>(
        &self,
        mut config_rx: Option<&mut watch::Receiver<Arc<ClientConfigGeneration>>>,
        observed_gen: &mut u64,
        connector: &mut F,
    ) -> Result<Arc<ClientSession>, AnyError>
    where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        for _ in 0..MAX_CONNECT_PUBLISH_RETRIES {
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            if let Some(rx) = config_rx.as_mut() {
                *observed_gen = rx.borrow_and_update().generation;
            }
            if let Some(session) = self.first_live_session().await {
                if session.mark_health_session() {
                    *observed_gen = session.config_generation;
                    return Ok(session);
                }
            }

            let _connect_guard = self.connect_lock.lock().await;
            if self.is_closed() {
                return Err("client session manager is shutting down".into());
            }
            if let Some(rx) = config_rx.as_mut() {
                *observed_gen = rx.borrow_and_update().generation;
            }
            if let Some(session) = self.first_live_session().await {
                if session.mark_health_session() {
                    *observed_gen = session.config_generation;
                    return Ok(session);
                }
            }
            // Atomically sync `config_rx`, `observed_gen`, and the exact
            // `ClientConfigSnapshot` used for this attempt right before checking
            // cached failure cooldowns or dialing. That way:
            // - an internal retry after a mid-dial reload records the generation
            //   actually dialed (so a genuine failure on the new generation backs
            //   off cleanly instead of skipping one round), and
            // - any reload arriving *after* this snapshot remains unseen on
            //   `config_rx` and immediately wakes `wait_before_maintainer_retry`.
            let snapshot = if let Some(rx) = config_rx.as_mut() {
                let snapshot = rx.borrow_and_update().snapshot();
                *observed_gen = snapshot.generation;
                snapshot
            } else {
                let snapshot = self.config.snapshot();
                *observed_gen = snapshot.generation;
                snapshot
            };
            if let Some(failure) = self.recent_connect_failure_if_active().await {
                return Err(cached_connect_failure_error(failure));
            }

            if let Some(session) = self
                .connect_and_pool_with_snapshot_and_connector(true, snapshot, connector)
                .await?
            {
                return Ok(session);
            }
        }
        Err("exceeded maximum retry attempts while establishing health session".into())
    }

    /// Keeps a health session alive independently of application traffic.
    ///
    /// This is what makes `/readyz` meaningful behind a Kubernetes Service: a
    /// fresh pod establishes a carrier without waiting for the first SOCKS
    /// request, and a session closed by the server's idle timeout is
    /// re-established without requiring external traffic.
    pub(crate) async fn maintain_health_session(
        self: Arc<Self>,
        shutdown_rx: watch::Receiver<ShutdownSignal>,
    ) {
        self.maintain_health_session_with_connector(
            shutdown_rx,
            MIN_STABLE_SESSION_DURATION,
            connect_default_session,
        )
        .await;
    }

    pub(crate) async fn maintain_health_session_with_connector<F, Fut>(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<ShutdownSignal>,
        min_stable_duration: Duration,
        mut connector: F,
    ) where
        F: FnMut(ClientConfigSnapshot, Arc<ClientMetrics>) -> Fut,
        Fut: Future<Output = Result<PendingClientSession, AnyError>>,
    {
        let mut config_rx = self.config.subscribe();
        loop {
            if shutdown_rx.borrow().is_shutting_down() || shutdown_rx.has_changed().is_err() {
                return;
            }
            let mut observed_gen = config_rx.borrow_and_update().generation;
            match self
                .ensure_health_session_tracking_config(
                    Some(&mut config_rx),
                    &mut observed_gen,
                    &mut connector,
                )
                .await
            {
                Ok(session) => {
                    let adopted_at = time::Instant::now();
                    debug!(
                        event = "client.session.health.established",
                        correlation_id = session.correlation_id
                    );
                    tokio::select! {
                        () = session.shutdown.closed() => {}
                        () = session.drained() => {}
                        _ = wait_for_shutdown_signal(&mut shutdown_rx) => {
                            return;
                        }
                    }
                    if shutdown_rx.borrow().is_shutting_down()
                        || shutdown_rx.has_changed().is_err()
                        || self.is_closed()
                    {
                        return;
                    }
                    let now = time::Instant::now();
                    let survived = now
                        .saturating_duration_since(adopted_at)
                        .max(now.saturating_duration_since(session.created_at));
                    if survived >= min_stable_duration {
                        self.mark_session_stable(&session).await;
                    }
                    // Intentional local drain (SIGHUP reload or lifetime
                    // rotation) and sessions that already proved stable must
                    // wake and replace the health session immediately with
                    // zero failure backoff.
                    if session.is_draining()
                        || survived >= min_stable_duration
                        || session.is_stability_credited()
                    {
                        continue;
                    }
                    let err: AnyError =
                        "health carrier session closed immediately after establishment".into();
                    warn!(
                        event = "client.session.health.premature_close",
                        correlation_id = session.correlation_id,
                        survived_ms = survived.as_millis()
                    );
                    let _ = self
                        .record_premature_session_failure(&session, &err, false)
                        .await;
                    if self
                        .wait_before_maintainer_retry(
                            &mut shutdown_rx,
                            &mut config_rx,
                            observed_gen,
                        )
                        .await
                    {
                        return;
                    }
                }
                Err(err) => {
                    if self.is_closed() {
                        return;
                    }
                    warn!(event = "client.session.health.error", error = %err);
                    if self
                        .wait_before_maintainer_retry(
                            &mut shutdown_rx,
                            &mut config_rx,
                            observed_gen,
                        )
                        .await
                    {
                        return;
                    }
                }
            }
        }
    }

    async fn wait_before_maintainer_retry(
        &self,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
        config_rx: &mut watch::Receiver<Arc<ClientConfigGeneration>>,
        observed_gen: u64,
    ) -> bool {
        // Fast check without advancing `config_rx`: `observed_gen` tracks the
        // generation of the dial attempt or adopted session, so any reload
        // beyond it immediately cancels backoff sleep.
        if config_rx.borrow().generation != observed_gen {
            return false;
        }
        let now = time::Instant::now();
        let cached_delay = self
            .recent_connect_failure_if_active()
            .await
            .and_then(|failure| failure.expires_at)
            .map(|expires_at| expires_at.saturating_duration_since(now));
        // Atomically verify no reload landed beyond `observed_gen` and mark
        // `observed_gen` seen right before entering `select!`. When an
        // existing session from a newer generation was adopted without
        // advancing `config_rx`, this clears that already-adopted generation's
        // unseen flag so `config_rx.changed()` does not spuriously wake out of
        // backoff, while any newer generation returns `false` immediately and
        // any later reload still wakes `config_rx.changed()`.
        if config_rx.borrow_and_update().generation != observed_gen {
            return false;
        }
        let delay = cached_delay.unwrap_or_else(|| {
            let millis = self
                .config
                .snapshot()
                .config
                .server_connect_retry_delay_millis();
            Duration::from_millis(millis.max(1_000))
        });
        tokio::select! {
            () = time::sleep(delay.max(Duration::from_millis(100))) => false,
            changed = config_rx.changed() => changed.is_err(),
            _ = wait_for_shutdown_signal(shutdown_rx) => true,
        }
    }

    /// Maximum number of pooled sessions for the current config generation.
    pub(crate) fn max_pool_size(&self) -> usize {
        usize::try_from(self.config.snapshot().config.max_carrier_sessions())
            .unwrap_or(usize::MAX)
            .max(1)
    }

    /// Returns the live (non-closed, non-draining) pooled sessions, pruning
    /// closed sessions to reapers and moving draining sessions out of the pool
    /// so lifetime-rotated sessions never occupy `max_pool_size()` slots.
    pub(crate) async fn live_sessions(&self) -> Vec<Arc<ClientSession>> {
        let live = {
            let mut pool = self.pool.lock().await;
            if self.is_closed() {
                // `shutdown_until()` has already flipped `closed = true` and
                // will drain `pool` concurrently under the shared shutdown
                // deadline. Leaving sessions in `pool` prevents a cancelled
                // caller from orphaning them away from `shutdown_until()`.
                return Vec::new();
            }
            if pool
                .iter()
                .any(|session| session.is_closed() || session.is_draining())
            {
                // Acquire `draining_sessions` and `reapers` BEFORE mutating
                // `pool` (strict lock order `pool -> draining_sessions ->
                // reapers`) so cancelling this future or racing `shutdown()`
                // can never drop a session between removal and tracking/reaping.
                let mut tracked = self.draining_sessions.lock().await;
                let mut reapers = self.reapers.lock().await;
                if self.is_closed() {
                    return Vec::new();
                }
                let mut stale = Vec::new();
                let mut draining = Vec::new();
                pool.retain(|session| {
                    if session.is_closed() {
                        stale.push(Arc::clone(session));
                        false
                    } else if session.is_draining() {
                        draining.push(Arc::clone(session));
                        false
                    } else {
                        true
                    }
                });
                if !draining.is_empty() {
                    record_draining_locked(&mut tracked, &draining);
                    for session in draining {
                        if session.is_closed() {
                            stale.push(session);
                        }
                    }
                }
                // Reap off the request path. `close_and_wait` drains the
                // session's tasks, bounded by `shutdown_timeout_seconds`
                // but still seconds long, and this runs on every flow open
                // — twice while holding `connect_lock`. Awaiting it here
                // let one dead carrier stall every new SOCKS connection.
                // The sessions are already closed, so this is pure cleanup.
                if !stale.is_empty() {
                    drain_finished_reapers(&mut reapers);
                    for session in stale {
                        self.spawn_reaper_task_locked(&mut reapers, session, false);
                    }
                }
            }
            pool.clone()
        };
        if !live.is_empty() {
            let now = time::Instant::now();
            for session in &live {
                if !session.is_stability_credited()
                    && now.saturating_duration_since(session.created_at)
                        >= MIN_STABLE_SESSION_DURATION
                {
                    self.mark_session_stable(session).await;
                }
            }
        }
        live
    }

    /// Tracks draining sessions via weak handles so manager shutdown still
    /// closes them if their remaining flow tasks are aborted on timeout.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn track_draining(&self, sessions: &[Arc<ClientSession>]) {
        let mut tracked = self.draining_sessions.lock().await;
        if self.is_closed() {
            return;
        }
        record_draining_locked(&mut tracked, sessions);
    }

    /// Runs a stale session's teardown in the background, tracked so shutdown
    /// still waits for it rather than leaving detached tasks behind.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn spawn_reaper(&self, session: Arc<ClientSession>) {
        {
            let mut reapers = self.reapers.lock().await;
            drain_finished_reapers(&mut reapers);
            if !self.is_closed() {
                self.spawn_reaper_task_locked(&mut reapers, session, false);
                return;
            }
        }
        session.close_and_wait().await;
    }

    /// Closes an already-marked draining session in the background if it has no
    /// open flows, joining its tasks without stalling the caller (e.g. reload).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn spawn_drain_cleanup(&self, session: Arc<ClientSession>) {
        {
            let mut reapers = self.reapers.lock().await;
            drain_finished_reapers(&mut reapers);
            if !self.is_closed() {
                self.spawn_reaper_task_locked(&mut reapers, session, true);
                return;
            }
        }
        session.close_and_wait().await;
    }

    /// Returns the first live pooled session, if any, that is not draining.
    pub(crate) async fn first_live_session(&self) -> Option<Arc<ClientSession>> {
        self.live_sessions()
            .await
            .into_iter()
            .find(|session| !session.is_draining())
    }

    /// Atomically admits a flow on the least-loaded live, non-draining session
    /// that still has capacity, spreading load across the pool.
    ///
    /// Candidates are ranked by current load and then admitted with an atomic
    /// `try_admit`, so a session that fills up between the ranking and the
    /// reservation simply hands the slot to the next candidate instead of
    /// producing a spurious rejection. A refusal reports whether the pool could
    /// usefully grow (see [`PoolAdmissionRefusal`]).
    pub(crate) async fn admit_flow(
        &self,
        protocol: FlowProtocol,
    ) -> Result<FlowAdmission, PoolAdmissionRefusal> {
        let mut candidates = Vec::new();
        for session in self.live_sessions().await {
            if session.is_draining() {
                continue;
            }
            candidates.push((session.flow_count().await, session));
        }
        candidates.sort_by_key(|(load, _)| *load);

        let mut refusal = PoolAdmissionRefusal::StreamLimit;
        for (_, session) in &candidates {
            match session.try_admit(protocol) {
                Ok(admission) => return Ok(admission),
                Err(AdmissionRefusal::UdpFlowLimit) => {
                    refusal = PoolAdmissionRefusal::UdpFlowLimit;
                }
                Err(AdmissionRefusal::StreamLimit | AdmissionRefusal::Unavailable) => {}
            }
        }
        Err(refusal)
    }

    pub(crate) async fn recent_connect_failure_if_active(&self) -> Option<CachedConnectFailure> {
        let mut recent = self.recent_connect_failure.lock().await;
        let failure = recent.as_ref()?;
        if failure.generation != self.config.generation() {
            *recent = None;
            return None;
        }
        if let Some(expires_at) = failure.expires_at {
            if time::Instant::now() >= expires_at {
                *recent = None;
                return None;
            }
        }

        Some(failure.clone())
    }

    pub(crate) async fn remember_connect_failure(
        &self,
        snapshot: &ClientConfigSnapshot,
        error: &AnyError,
    ) -> bool {
        let _publish_guard = self.config_publish_lock.lock().await;
        self.remember_connect_failure_locked(snapshot, error).await
    }

    async fn remember_connect_failure_locked(
        &self,
        snapshot: &ClientConfigSnapshot,
        error: &AnyError,
    ) -> bool {
        if self.config.generation() != snapshot.generation {
            return false;
        }
        let base_delay_ms = snapshot.config.server_connect_retry_delay_millis();
        if retry_delay(base_delay_ms).is_none() {
            return true;
        }
        let mut recent = self.recent_connect_failure.lock().await;
        self.record_connect_failure_into_locked(
            &mut recent,
            snapshot.generation,
            base_delay_ms,
            error,
        );
        true
    }

    fn record_connect_failure_into_locked(
        &self,
        recent: &mut Option<CachedConnectFailure>,
        generation: u64,
        base_delay_ms: u64,
        error: &AnyError,
    ) {
        let consecutive_failures = self
            .consecutive_connect_failures
            .fetch_add(1, Ordering::SeqCst);
        self.connect_failure_epoch.fetch_add(1, Ordering::SeqCst);
        let max_backoff_ms = SERVER_CONNECT_RETRY_MAX_MILLIS;
        let backoff_ms =
            calculate_reconnect_backoff_ms(base_delay_ms, consecutive_failures, max_backoff_ms);
        let (min_ms, max_ms) = calculate_reconnect_jitter_range(backoff_ms);
        let delay_ms = rand::thread_rng().gen_range(min_ms..=max_ms);
        let delay = Duration::from_millis(delay_ms);

        *recent = Some(CachedConnectFailure {
            generation,
            message: Arc::from(error.to_string()),
            expires_at: retry_delay_expires_at(delay),
        });
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn clear_connect_failure(&self) {
        let mut recent = self.recent_connect_failure.lock().await;
        self.consecutive_connect_failures.store(0, Ordering::SeqCst);
        self.connect_failure_epoch.fetch_add(1, Ordering::SeqCst);
        *recent = None;
    }

    /// Credits a session's stability at most once, clearing
    /// `consecutive_connect_failures` only if no newer connect failure has
    /// occurred since this session was published and no cooldown is active.
    ///
    /// Acquires `recent_connect_failure` before flipping `stability_credited`
    /// or sampling `Instant::now()` so cancelling this future while awaiting
    /// the lock cannot consume the one-shot flag without resetting backoff.
    pub(crate) async fn mark_session_stable(&self, session: &ClientSession) {
        if session.is_stability_credited() {
            return;
        }
        let recent = self.recent_connect_failure.lock().await;
        if session.stability_credited.swap(true, Ordering::SeqCst) {
            return;
        }
        let now = time::Instant::now();
        let has_active_cooldown = recent.as_ref().is_some_and(|failure| {
            failure.generation == self.config.generation()
                && failure.expires_at.is_none_or(|expires_at| now < expires_at)
        });
        if !has_active_cooldown
            && self.connect_failure_epoch.load(Ordering::SeqCst)
                == session.established_failure_epoch.load(Ordering::SeqCst)
        {
            self.consecutive_connect_failures.store(0, Ordering::SeqCst);
        }
    }

    pub(crate) async fn invalidate(&self, session: &Arc<ClientSession>) {
        // Acquire `pool -> reapers` (strict manager lock order) BEFORE calling
        // `session.finalize_closed_state()` so cancelling `invalidate` while
        // awaiting either lock can never leave `session.shutdown` closed
        // without a reaper/inline task clearing `session.flows` and shutting
        // down the carrier. Once both locks are held, finalizing, removing
        // from `pool`, and spawning the reaper execute with zero `.await`.
        {
            let mut pool = self.pool.lock().await;
            let present = pool.iter().any(|pooled| Arc::ptr_eq(pooled, session));
            if self.is_closed() {
                if present {
                    // `shutdown_until()` has already flipped `closed = true`
                    // and will drain `pool` under the global shutdown deadline.
                    // Leaving `session` in `pool` prevents a cancelled
                    // `invalidate` from orphaning it away from `shutdown_until`.
                    return;
                }
            } else {
                let mut reapers = self.reapers.lock().await;
                if self.is_closed() {
                    if present {
                        return;
                    }
                } else {
                    let first_close = session.finalize_closed_state();
                    if present {
                        pool.retain(|pooled| !Arc::ptr_eq(pooled, session));
                    }
                    if present || first_close {
                        drain_finished_reapers(&mut reapers);
                        self.spawn_finalized_reaper_task_locked(
                            &mut reapers,
                            Arc::clone(session),
                            first_close,
                        );
                        return;
                    }
                }
            }
        }
        let mut deadline_rx = self.shutdown_deadline_tx.subscribe();
        session.close_with_deadline_watch(&mut deadline_rx).await;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn shutdown(&self) {
        let deadline = checked_deadline_after(timeout(
            self.config.snapshot().config.shutdown_timeout_seconds(),
        ));
        self.shutdown_until(deadline).await;
    }

    pub(crate) async fn shutdown_until(&self, deadline: Option<time::Instant>) {
        self.closed.store(true, Ordering::SeqCst);
        // Notify every in-flight background reaper of the shared shutdown
        // deadline so none can outlive the global shutdown budget.
        let _ = self
            .shutdown_deadline_tx
            .send(ManagerShutdownSignal::ShuttingDown(deadline));
        // Acquire `pool -> draining_sessions` together (matching `live_sessions`
        // and `reload`) so no session can be moved across the two collections
        // between drains.
        let sessions: Vec<Arc<ClientSession>> = {
            let mut pool = self.pool.lock().await;
            let mut draining = self.draining_sessions.lock().await;
            let mut sessions: Vec<Arc<ClientSession>> = pool.drain(..).collect();
            for session in draining.drain(..).filter_map(|weak| weak.upgrade()) {
                if !sessions
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, &session))
                {
                    sessions.push(session);
                }
            }
            sessions
        };
        // Close all live + draining sessions concurrently under the single
        // shared deadline so one blackholed carrier never starves the rest,
        // and ensure every session explicitly aborts its background tasks when
        // the deadline expires.
        let mut closing = JoinSet::new();
        for session in sessions {
            closing.spawn(async move {
                session.close_and_wait_until(deadline).await;
            });
        }
        while let Some(joined) = closing.join_next().await {
            if let Err(err) = joined {
                debug!(event = "client.session.shutdown.join_error", error = %err);
            }
        }
        // Drain background reapers under the same shared deadline (total lock
        // order preserved: `pool` and `draining_sessions` were released above).
        let orphaned_reaped = {
            let mut reapers = self.reapers.lock().await;
            if let Some(deadline) = deadline {
                let remaining = deadline.saturating_duration_since(time::Instant::now());
                let timed_out = if reapers.is_empty() {
                    false
                } else if remaining.is_zero() {
                    true
                } else {
                    time::timeout(remaining, async { while reapers.join_next().await {} })
                        .await
                        .is_err()
                };
                if timed_out {
                    warn!(
                        event = "client.session.reaper_shutdown.timeout",
                        remaining_reapers = reapers.len()
                    );
                    reapers.abort_and_take_orphaned_sessions().await
                } else {
                    Vec::new()
                }
            } else {
                while reapers.join_next().await {}
                Vec::new()
            }
        };
        // Force-abort any sessions whose reapers were aborted before finishing
        // `close_and_wait_with_deadline_watch` so their background `tasks`
        // (which hold `Arc<ClientSession>`) cannot leak after shutdown returns.
        if !orphaned_reaped.is_empty() {
            let mut force_closing = JoinSet::new();
            for session in orphaned_reaped {
                force_closing.spawn(async move {
                    session.finalize_closed_state();
                    session.flows.lock().await.clear();
                    let mut tasks = session.tasks.lock().await;
                    if !tasks.is_empty() {
                        tasks.abort_all();
                        tasks.join_all().await;
                    }
                });
            }
            while let Some(joined) = force_closing.join_next().await {
                if let Err(err) = joined {
                    debug!(
                        event = "client.session.reaper_force_close.join_error",
                        error = %err
                    );
                }
            }
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(crate) async fn supports_udp_relay(&self) -> Result<bool, AnyError> {
        Ok(self.current_session().await?.supports_udp_relay())
    }

    pub(crate) fn udp_flow_idle_timeout(&self) -> Option<Duration> {
        timeout(
            self.config
                .snapshot()
                .config
                .udp_flow_idle_timeout_seconds(),
        )
    }
}

pub(crate) fn calculate_reconnect_backoff_ms(
    base_delay_ms: u64,
    consecutive_failures: u32,
    max_backoff_ms: u64,
) -> u64 {
    std::cmp::min(
        max_backoff_ms,
        base_delay_ms.saturating_mul(1_u64 << std::cmp::min(consecutive_failures, 10)),
    )
}

pub(crate) fn calculate_reconnect_jitter_range(backoff_ms: u64) -> (u64, u64) {
    let min_ms = (backoff_ms / 2).max(1);
    let max_ms = (backoff_ms.saturating_mul(3) / 2).max(min_ms);
    (min_ms, max_ms)
}

pub(crate) fn ensure_reload_compatible(
    current: &ClientConfig,
    candidate: &ClientConfig,
) -> Result<(), AnyError> {
    let changed = if current.socks_handshake_timeout_seconds()
        != candidate.socks_handshake_timeout_seconds()
    {
        Some("socks_handshake_timeout_seconds")
    } else if current.shutdown_timeout_seconds() != candidate.shutdown_timeout_seconds() {
        Some("shutdown_timeout_seconds")
    } else if current.max_socks_connections() != candidate.max_socks_connections() {
        Some("max_socks_connections")
    } else if current.observability_listen != candidate.observability_listen {
        Some("observability_listen")
    } else if current.keep_health_session() != candidate.keep_health_session() {
        Some("keep_health_session")
    } else {
        None
    };
    match changed {
        Some(field) => Err(format!("client config field `{field}` requires a restart").into()),
        None => Ok(()),
    }
}

impl ClientSession {
    pub(crate) async fn connect(
        snapshot: &ClientConfigSnapshot,
        metrics: Arc<ClientMetrics>,
    ) -> Result<PendingClientSession, AnyError> {
        let config = snapshot.config.as_ref();
        let (carrier, settings) = session::connect_authenticated_with_trust(
            config,
            snapshot.degraded_epoch,
            snapshot.trust.as_ref(),
            None,
            |outcome| {
                metrics.record_endpoint_attempt(outcome);
            },
        )
        .await?;
        Self::from_authenticated_carrier(snapshot, metrics, carrier, &settings)
    }

    pub(crate) fn from_authenticated_carrier(
        snapshot: &ClientConfigSnapshot,
        metrics: Arc<ClientMetrics>,
        carrier: session::ClientCarrier,
        settings: &uk_proto::Settings,
    ) -> Result<PendingClientSession, AnyError> {
        let config = snapshot.config.as_ref();
        let negotiated = if config.stealth_enabled() {
            settings.negotiated_v3_0()?
        } else {
            settings.negotiated_v1_0()?
        };
        let limits = negotiated.frame_limits();
        let (carrier_reader, carrier_writer, datagrams) = carrier.into_parts();
        // Native UDP over QUIC DATAGRAM requires the peer to advertise it, a
        // datagram-capable carrier (QUIC), and UDP relay capacity. Drop the
        // channel whenever any precondition is unmet so `DatagramReader` is not
        // spawned and inbound QUIC datagrams cannot be routed.
        let datagrams = datagrams.filter(|channel| {
            negotiated.supports_udp_datagram
                && negotiated.max_udp_flows != 0
                && channel.max_datagram_size().is_some()
        });
        let supports_udp_datagram = datagrams.is_some();
        let session_buffer = ClientSessionBufferControl::default();
        let correlation_id = NEXT_CLIENT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let session = Arc::new(Self {
            correlation_id,
            config_generation: snapshot.generation,
            created_at: time::Instant::now(),
            established_failure_epoch: AtomicU64::new(0),
            stability_credited: AtomicBool::new(false),
            premature_failure_recorded: AtomicBool::new(false),
            writer: Arc::new(Mutex::new(carrier_writer)),
            flows: Arc::new(Mutex::new(HashMap::new())),
            limits,
            data_frame_size: tcp_data_frame_size(limits, Some(config.relay_buffer_size())),
            max_streams: negotiated.max_streams,
            max_udp_flows: negotiated.max_udp_flows,
            admission: FlowAdmissionControl::new(negotiated.max_streams, negotiated.max_udp_flows),
            supports_udp_stream_fallback: negotiated.udp_stream_fallback_enabled(),
            supports_udp_datagram,
            supports_padding: negotiated.supports_padding,
            datagrams,
            max_pending_open_bytes: usize_limit(config.max_pending_open_bytes())?,
            max_buffered_bytes_per_session: usize_limit(config.max_buffered_bytes_per_session())?,
            max_buffered_bytes_per_flow: usize_limit(config.max_buffered_bytes_per_flow())?,
            session_buffer,
            open_timeout: timeout(config.tcp_open_timeout_seconds()),
            task_shutdown_timeout: timeout(config.shutdown_timeout_seconds()),
            tasks: Mutex::new(ClientSessionTasks::default()),
            shutdown: ClientSessionShutdown::default(),
            draining: AtomicBool::new(false),
            drain_notify: Arc::new(Notify::new()),
            health_session: AtomicBool::new(false),
            metrics,
            metric_state: StdMutex::new(ClientSessionMetricState::Pending),
            next_flow_id: AtomicU64::new(FIRST_CLIENT_FLOW_ID),
            next_ping_nonce: AtomicU64::new(0),
            outstanding_ping_nonce: AtomicU64::new(0),
            last_pong_nonce: AtomicU64::new(0),
            pong_notify: Notify::new(),
        });
        // Arm `PendingClientSession` synchronously with zero `.await` points
        // before spawning background tasks so cancellation cannot leak an
        // orphan session or inflate `ready_sessions` before pool publication.
        let pending = PendingClientSession::new(Arc::clone(&session));
        {
            let mut tasks = session
                .tasks
                .try_lock()
                .expect("fresh session tasks lock is uncontended");
            spawn_carrier_reader_into(&mut tasks, carrier_reader, &session);
            spawn_datagram_reader_into(&mut tasks, &session);
            if let Some(pong_timeout) = keepalive_interval(negotiated) {
                spawn_keepalive_into(
                    &mut tasks,
                    &session,
                    negotiated.idle_timeout_seconds,
                    pong_timeout,
                );
            }
            if let Some(lifetime) = sample_session_lifetime(config.max_session_lifetime_seconds()) {
                spawn_session_lifetime_timer_into(&mut tasks, &session, lifetime);
            }
        }
        Ok(pending)
    }

    /// Marks this session as established once it is synchronously committed
    /// into the live pool, advancing `Pending -> Active` and recording the
    /// session establishment metric exactly once. Returns `false` if the
    /// session was already marked draining or closed (for example by a racing
    /// `LifetimeRotation` timer), guaranteeing draining/closed sessions never
    /// increment `ready_sessions`.
    pub(crate) fn mark_established(&self) -> bool {
        let established = {
            let mut state = self
                .metric_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *state == ClientSessionMetricState::Pending
                && !self.is_draining()
                && !self.is_closed()
            {
                *state = ClientSessionMetricState::Active;
                self.metrics.record_session_established();
                true
            } else {
                false
            }
        };
        if established {
            info!(
                event = "client.session.established",
                correlation_id = self.correlation_id,
                config_generation = self.config_generation
            );
        }
        established
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.shutdown.is_closed()
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub(crate) fn is_stability_credited(&self) -> bool {
        self.stability_credited.load(Ordering::Acquire)
    }

    /// Resolves as soon as this session transitions into draining or closed.
    pub(crate) async fn drained(&self) {
        loop {
            let notified = self.drain_notify.notified();
            if self.is_draining() || self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Marks this session as the manager's designated health session if it is
    /// still active (neither draining nor closed).
    ///
    /// Uses a `SeqCst` Dekker re-check against `draining` so a concurrent
    /// [`Self::mark_draining`] can never leave a draining session stuck with
    /// `health_session == true`.
    pub(crate) fn mark_health_session(&self) -> bool {
        if self.is_draining() || self.is_closed() {
            return false;
        }
        self.health_session.store(true, Ordering::SeqCst);
        if self.draining.load(Ordering::SeqCst) || self.is_closed() {
            self.health_session.store(false, Ordering::SeqCst);
            return false;
        }
        true
    }

    pub(crate) fn is_health_session(&self) -> bool {
        self.health_session.load(Ordering::Acquire) && !self.is_draining() && !self.is_closed()
    }

    /// Synchronously marks this session draining, updates metrics, and wakes
    /// waiters (such as the health session maintainer). Returns `true` on the
    /// first transition into draining.
    pub(crate) fn mark_draining(&self) -> bool {
        if self.draining.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.health_session.store(false, Ordering::SeqCst);
        {
            let mut state = self
                .metric_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *state == ClientSessionMetricState::Active {
                *state = ClientSessionMetricState::Draining;
                self.metrics.record_session_draining();
            }
        }
        self.drain_notify.notify_waiters();
        info!(
            event = "client.session.draining",
            correlation_id = self.correlation_id,
            config_generation = self.config_generation
        );
        true
    }

    pub(crate) async fn begin_drain(&self) {
        if !self.mark_draining() {
            return;
        }
        let _ = self.close_if_drained().await;
    }

    pub(crate) async fn remove_flow(&self, flow_id: u64) {
        let should_close = {
            let mut flows = self.flows.lock().await;
            flows.remove(&flow_id);
            flows.retain(|_, route| !route.sender.is_closed());
            self.is_draining() && !self.is_closed() && flows.is_empty()
        };
        if should_close {
            info!(
                event = "client.session.drain_complete",
                correlation_id = self.correlation_id,
                config_generation = self.config_generation
            );
            self.close().await;
        }
    }

    pub(crate) async fn close_if_drained(&self) -> bool {
        if !self.is_draining() {
            return false;
        }
        let drained = {
            let mut flows = self.flows.lock().await;
            flows.retain(|_, route| !route.sender.is_closed());
            flows.is_empty()
        };
        if drained {
            if !self.is_closed() {
                info!(
                    event = "client.session.drain_complete",
                    correlation_id = self.correlation_id,
                    config_generation = self.config_generation
                );
            }
            self.close().await;
            return true;
        }
        false
    }

    pub(crate) async fn close_if_drained_with_deadline_watch(
        &self,
        deadline_rx: &mut watch::Receiver<ManagerShutdownSignal>,
    ) -> bool {
        if !self.is_draining() {
            return false;
        }
        let drained = {
            let mut flows = self.flows.lock().await;
            flows.retain(|_, route| !route.sender.is_closed());
            flows.is_empty()
        };
        if drained {
            if !self.is_closed() {
                info!(
                    event = "client.session.drain_complete",
                    correlation_id = self.correlation_id,
                    config_generation = self.config_generation
                );
            }
            self.close_with_deadline_watch(deadline_rx).await;
            return true;
        }
        false
    }

    pub(crate) async fn has_open_flows(&self) -> bool {
        let (has_open, should_close) = {
            let mut flows = self.flows.lock().await;
            flows.retain(|_, route| !route.sender.is_closed());
            let has_open = !flows.is_empty();
            let should_close = !has_open && self.is_draining() && !self.is_closed();
            (has_open, should_close)
        };
        if should_close {
            info!(
                event = "client.session.drain_complete",
                correlation_id = self.correlation_id,
                config_generation = self.config_generation
            );
            self.close().await;
        }
        has_open
    }

    /// Current number of open flows on this session (its pool load).
    pub(crate) async fn flow_count(&self) -> usize {
        let (count, should_close) = {
            let mut flows = self.flows.lock().await;
            flows.retain(|_, route| !route.sender.is_closed());
            let count = flows.len();
            let should_close = count == 0 && self.is_draining() && !self.is_closed();
            (count, should_close)
        };
        if should_close {
            info!(
                event = "client.session.drain_complete",
                correlation_id = self.correlation_id,
                config_generation = self.config_generation
            );
            // `flow_count` runs on the flow-admission path (including under
            // `connect_lock`), so never await a potentially blackholed carrier
            // `writer.shutdown()` here. Marking the session closed synchronously
            // wakes its reader/keepalive tasks immediately and lets
            // `live_sessions()` hand full task join/teardown to a reaper.
            self.finalize_closed_state();
        }
        count
    }

    /// Atomically admits one new flow on this session, or reports why it could
    /// not: unavailable (draining or closed), or at one of its ceilings.
    pub(crate) fn try_admit(
        self: &Arc<Self>,
        protocol: FlowProtocol,
    ) -> Result<FlowAdmission, AdmissionRefusal> {
        if self.is_draining() || self.is_closed() {
            return Err(AdmissionRefusal::Unavailable);
        }
        Ok(FlowAdmission {
            session: Arc::clone(self),
            slot: self.admission.try_admit(protocol)?,
        })
    }

    /// Synchronously transitions the session to `Closed`, updating session
    /// metrics exactly once (skipping `record_session_closed` for unpublished
    /// `Pending` sessions) and waking shutdown/drain/pong waiters.
    ///
    /// Safe to invoke from synchronous `Drop` guards (e.g. when an in-flight
    /// frame write is aborted mid-frame).
    pub(crate) fn finalize_closed_state(&self) -> bool {
        self.shutdown.close();
        {
            let mut state = self
                .metric_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match *state {
                ClientSessionMetricState::Closed => return false,
                ClientSessionMetricState::Pending => {
                    *state = ClientSessionMetricState::Closed;
                }
                ClientSessionMetricState::Active => {
                    *state = ClientSessionMetricState::Closed;
                    self.metrics.record_session_closed(false);
                }
                ClientSessionMetricState::Draining => {
                    *state = ClientSessionMetricState::Closed;
                    self.metrics.record_session_closed(true);
                }
            }
        }
        self.drain_notify.notify_waiters();
        self.pong_notify.notify_waiters();
        true
    }

    pub(crate) async fn close(&self) {
        self.close_within(self.task_shutdown_timeout).await;
    }

    pub(crate) async fn close_within(&self, carrier_shutdown_timeout: Option<Duration>) {
        let first_close = self.finalize_closed_state();
        self.close_within_after_finalize(first_close, carrier_shutdown_timeout)
            .await;
    }

    pub(crate) async fn close_within_after_finalize(
        &self,
        first_close: bool,
        carrier_shutdown_timeout: Option<Duration>,
    ) {
        self.flows.lock().await.clear();
        if first_close && !matches!(carrier_shutdown_timeout, Some(d) if d.is_zero()) {
            self.shutdown_carrier_within(carrier_shutdown_timeout).await;
        }
    }

    async fn close_with_deadline_watch(
        &self,
        deadline_rx: &mut watch::Receiver<ManagerShutdownSignal>,
    ) {
        let first_close = self.finalize_closed_state();
        self.close_with_deadline_watch_after_finalize(first_close, deadline_rx)
            .await;
    }

    async fn close_with_deadline_watch_after_finalize(
        &self,
        first_close: bool,
        deadline_rx: &mut watch::Receiver<ManagerShutdownSignal>,
    ) {
        self.flows.lock().await.clear();
        if !first_close {
            return;
        }
        let own_deadline = checked_deadline_after(self.task_shutdown_timeout);
        let initial_deadline = combine_optional_deadlines(own_deadline, *deadline_rx.borrow());
        if matches!(
            initial_deadline,
            Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
        ) {
            return;
        }
        let close = async {
            let mut writer = self.writer.lock().await;
            if let Err(err) = writer.shutdown().await {
                debug!(event = "client.session.shutdown.error", error = %err);
            }
        };
        tokio::pin!(close);
        let mut active_deadline = initial_deadline;
        loop {
            let sleep_fut = async {
                match active_deadline {
                    Some(deadline) => time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = &mut close => return,
                () = sleep_fut => {
                    warn!(
                        event = "client.session.shutdown.timeout",
                        correlation_id = self.correlation_id
                    );
                    return;
                }
                changed = deadline_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    active_deadline = combine_optional_deadlines(own_deadline, *deadline_rx.borrow());
                    if matches!(
                        active_deadline,
                        Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
                    ) {
                        return;
                    }
                }
            }
        }
    }

    /// Closes the carrier write half, best-effort and bounded.
    ///
    /// A server that has stopped reading — or a host that blackholes packets
    /// without sending RST — cannot accept `close_notify`, and this runs on
    /// paths that must stay responsive: config reload drives it from the
    /// listener's accept loop, and `remove_flow` from a relay task. Waiting
    /// indefinitely there stops the client accepting new SOCKS connections.
    /// A missed `close_notify` only costs the peer a clean shutdown signal;
    /// dropping the writer still closes the socket.
    pub(crate) async fn shutdown_carrier_within(&self, shutdown_timeout: Option<Duration>) {
        let close = async {
            let mut writer = self.writer.lock().await;
            if let Err(err) = writer.shutdown().await {
                debug!(event = "client.session.shutdown.error", error = %err);
            }
        };
        let Some(timeout) = shutdown_timeout else {
            close.await;
            return;
        };
        if time::timeout(timeout, close).await.is_err() {
            warn!(
                event = "client.session.shutdown.timeout",
                correlation_id = self.correlation_id,
                timeout_seconds = timeout.as_secs()
            );
        }
    }

    pub(crate) async fn close_and_wait(&self) {
        let first_close = self.finalize_closed_state();
        self.close_and_wait_after_finalize(first_close).await;
    }

    pub(crate) async fn close_and_wait_after_finalize(&self, first_close: bool) {
        self.close_within_after_finalize(first_close, self.task_shutdown_timeout)
            .await;
        let mut tasks = self.tasks.lock().await;
        drain_client_session_tasks(&mut tasks, self.task_shutdown_timeout).await;
    }

    pub(crate) async fn close_and_wait_until(&self, deadline: Option<time::Instant>) {
        let close_timeout =
            deadline.map(|deadline| deadline.saturating_duration_since(time::Instant::now()));
        self.close_within(close_timeout).await;
        let mut tasks = self.tasks.lock().await;
        let drain_timeout =
            deadline.map(|deadline| deadline.saturating_duration_since(time::Instant::now()));
        drain_client_session_tasks(&mut tasks, drain_timeout).await;
    }

    pub(crate) async fn close_and_wait_with_deadline_watch(
        &self,
        deadline_rx: &mut watch::Receiver<ManagerShutdownSignal>,
    ) {
        let first_close = self.finalize_closed_state();
        self.close_and_wait_with_deadline_watch_after_finalize(first_close, deadline_rx)
            .await;
    }

    pub(crate) async fn close_and_wait_with_deadline_watch_after_finalize(
        &self,
        first_close: bool,
        deadline_rx: &mut watch::Receiver<ManagerShutdownSignal>,
    ) {
        self.close_with_deadline_watch_after_finalize(first_close, deadline_rx)
            .await;
        let mut tasks = self.tasks.lock().await;
        if tasks.is_empty() {
            return;
        }
        let own_deadline = checked_deadline_after(self.task_shutdown_timeout);
        let mut active_deadline = combine_optional_deadlines(own_deadline, *deadline_rx.borrow());
        loop {
            if tasks.is_empty() {
                return;
            }
            if matches!(
                active_deadline,
                Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
            ) {
                warn!(
                    event = "client.session.task_shutdown.timeout",
                    remaining_tasks = tasks.len()
                );
                tasks.abort_all();
                tasks.join_all().await;
                return;
            }
            let sleep_fut = async {
                match active_deadline {
                    Some(deadline) => time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = tasks.join_next() => {}
                () = sleep_fut => {
                    warn!(
                        event = "client.session.task_shutdown.timeout",
                        remaining_tasks = tasks.len()
                    );
                    tasks.abort_all();
                    tasks.join_all().await;
                    return;
                }
                changed = deadline_rx.changed() => {
                    if changed.is_err() {
                        tasks.abort_all();
                        tasks.join_all().await;
                        return;
                    }
                    active_deadline = combine_optional_deadlines(own_deadline, *deadline_rx.borrow());
                }
            }
        }
    }

    /// Opens a TCP flow against a slot already reserved by
    /// [`ClientSessionManager::admission_for_new_flow`].
    ///
    /// `admission` carries the session's capacity permit; it is moved into the
    /// returned [`ClientFlow`] on success and dropped — releasing the slot — on
    /// every rejection, error and cancellation path.
    pub(crate) async fn open_flow(
        self: &Arc<Self>,
        target: Target,
        admission: FlowAdmission,
        local: &mut LocalSocksStream,
        pending_local_data: &mut PendingOpenLocalData,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<OpenOutcome, AnyError> {
        debug_assert!(
            Arc::ptr_eq(self, &admission.session),
            "flow admission belongs to another session"
        );
        if shutdown_rx.borrow().is_shutting_down() {
            return Ok(OpenOutcome::Cancelled);
        }
        if self.is_draining() {
            return Err(Box::new(SessionDrainingError));
        }
        if self.is_closed() {
            return Err("uk session is closed".into());
        }
        let Some((flow_id, frames)) = self.reserve_flow(FlowProtocol::Tcp).await? else {
            // Unreachable while the admission permit is held: the flow table
            // can never hold more routes than there are permits handed out.
            return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
        };
        // Construct `ClientFlow` immediately after reserving the route so even
        // an abrupt future drop/cancellation while awaiting `send_tcp_open`
        // closes `frames`, removes the route, and closes a drained session.
        let mut flow = ClientFlow {
            id: flow_id,
            frames,
            session: Arc::clone(self),
            pending_local_data: Vec::new(),
            metric_guard: None,
            _slot: admission.slot,
        };
        if self.is_closed() {
            self.remove_flow(flow_id).await;
            return Err("uk session is closed".into());
        }

        if let Err(err) = self.send_tcp_open(flow_id, target, shutdown_rx).await {
            self.remove_flow(flow_id).await;
            if is_cancelled_carrier_write_error(&err) {
                return Ok(OpenOutcome::Cancelled);
            }
            if !self.is_closed() {
                // Pre-write writer-lock timeout (0 bytes reached the wire):
                // reject only this TCP flow instead of invalidating the healthy
                // shared carrier.
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            }
            return Err(err);
        }

        let wait_result = self
            .wait_for_open_frame(
                flow_id,
                &mut flow.frames,
                local,
                pending_local_data,
                shutdown_rx,
            )
            .await;
        let frame = match wait_result {
            Ok(OpenWaitOutcome::Frame(frame)) => frame,
            Ok(OpenWaitOutcome::Cancelled) => return Ok(OpenOutcome::Cancelled),
            Ok(OpenWaitOutcome::TimedOut | OpenWaitOutcome::LocalResourceLimit) => {
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            }
            Err(err) => {
                self.remove_flow(flow_id).await;
                return Err(err);
            }
        };
        match decode_open_response(frame) {
            Ok(OpenResponse::Accepted) => match self.mark_flow_open(flow_id).await {
                MarkFlowOpenOutcome::Opened => {
                    flow.pending_local_data = pending_local_data.take_chunks();
                    flow.metric_guard =
                        Some(self.metrics.begin_flow(FlowProtocol::Tcp.metric_protocol()));
                    Ok(OpenOutcome::Open(flow))
                }
                MarkFlowOpenOutcome::SessionClosed => {
                    self.remove_flow(flow_id).await;
                    Err("uk session closed while opening flow".into())
                }
                MarkFlowOpenOutcome::FlowEvicted => {
                    warn!(event = "client.flow.open.shed", flow_id);
                    Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure))
                }
            },
            Ok(OpenResponse::Rejected(reply)) => {
                self.remove_flow(flow_id).await;
                Ok(OpenOutcome::Rejected(reply))
            }
            Err(err) => {
                self.remove_flow(flow_id).await;
                report_protocol_error(self).await;
                Err(err)
            }
        }
    }

    /// Opens a UDP flow against a slot already reserved by
    /// [`ClientSessionManager::admission_for_new_flow`]; see [`Self::open_flow`]
    /// for the admission ownership rules.
    pub(crate) async fn open_udp_flow(
        self: &Arc<Self>,
        target: Target,
        admission: FlowAdmission,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<OpenOutcome, AnyError> {
        debug_assert!(
            Arc::ptr_eq(self, &admission.session),
            "flow admission belongs to another session"
        );
        if self.is_draining() {
            return Err(Box::new(SessionDrainingError));
        }
        if self.is_closed() {
            return Err("uk session is closed".into());
        }
        if !self.supports_udp_relay() {
            return Ok(OpenOutcome::Rejected(socks5::Reply::CommandNotSupported));
        }
        let Some((flow_id, frames)) = self.reserve_flow(FlowProtocol::Udp).await? else {
            // Unreachable while the admission permit is held; see `open_flow`.
            return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
        };
        // Construct `ClientFlow` immediately after reserving the route so even
        // an abrupt worker abort while awaiting `send_udp_open` cleans up the
        // route and closes a drained session.
        let mut flow = ClientFlow {
            id: flow_id,
            frames,
            session: Arc::clone(self),
            pending_local_data: Vec::new(),
            metric_guard: None,
            _slot: admission.slot,
        };
        if self.is_closed() {
            self.remove_flow(flow_id).await;
            return Err("uk session is closed".into());
        }

        if let Err(err) = self.send_udp_open(flow_id, target, cancel_rx).await {
            self.remove_flow(flow_id).await;
            if is_cancelled_carrier_write_error(&err) {
                return Ok(OpenOutcome::Cancelled);
            }
            if !self.is_closed() {
                // Pre-write writer-lock timeout (0 bytes reached the wire):
                // reject only this UDP flow instead of invalidating the healthy
                // shared carrier.
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            }
            return Err(err);
        }

        let wait_result = self
            .wait_for_udp_open_frame(flow_id, &mut flow.frames, cancel_rx)
            .await;
        let frame = match wait_result {
            Ok(UdpOpenWaitOutcome::Frame(frame)) => frame,
            Ok(UdpOpenWaitOutcome::Cancelled) => return Ok(OpenOutcome::Cancelled),
            Ok(UdpOpenWaitOutcome::TimedOut | UdpOpenWaitOutcome::LocalResourceLimit) => {
                return Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure));
            }
            Err(err) => {
                self.remove_flow(flow_id).await;
                return Err(err);
            }
        };
        match decode_udp_open_response(frame) {
            Ok(OpenResponse::Accepted) => match self.mark_flow_open(flow_id).await {
                MarkFlowOpenOutcome::Opened => {
                    flow.metric_guard =
                        Some(self.metrics.begin_flow(FlowProtocol::Udp.metric_protocol()));
                    Ok(OpenOutcome::Open(flow))
                }
                MarkFlowOpenOutcome::SessionClosed => {
                    self.remove_flow(flow_id).await;
                    Err("uk session closed while opening udp flow".into())
                }
                MarkFlowOpenOutcome::FlowEvicted => {
                    warn!(event = "client.udp_flow.open.shed", flow_id);
                    Ok(OpenOutcome::Rejected(socks5::Reply::GeneralFailure))
                }
            },
            Ok(OpenResponse::Rejected(reply)) => {
                self.remove_flow(flow_id).await;
                Ok(OpenOutcome::Rejected(reply))
            }
            Err(err) => {
                self.remove_flow(flow_id).await;
                report_protocol_error(self).await;
                Err(err)
            }
        }
    }

    pub(crate) async fn wait_for_open_frame(
        &self,
        flow_id: u64,
        frames: &mut mpsc::Receiver<BufferedFlowFrame>,
        local: &mut LocalSocksStream,
        pending_local_data: &mut PendingOpenLocalData,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<OpenWaitOutcome, AnyError> {
        // Keep all `cancel_pending_*` carrier writes strictly OUTSIDE
        // `time::timeout(self.open_timeout, ...)` so an open timeout expiring
        // mid-write can never drop an armed `WriteInFlightGuard` and poison
        // the healthy shared carrier, nor convert `Cancelled` into `TimedOut`.
        let action = if let Some(timeout) = self.open_timeout {
            if let Ok(result) = time::timeout(
                timeout,
                self.wait_for_open_frame_inner(
                    flow_id,
                    frames,
                    local,
                    pending_local_data,
                    shutdown_rx,
                ),
            )
            .await
            {
                result?
            } else {
                warn!(event = "client.flow.open.timeout", flow_id);
                self.cancel_pending_open_watching_shutdown(flow_id, shutdown_rx)
                    .await;
                return Ok(OpenWaitOutcome::TimedOut);
            }
        } else {
            self.wait_for_open_frame_inner(flow_id, frames, local, pending_local_data, shutdown_rx)
                .await?
        };
        match action {
            TcpOpenWaitAction::Frame(frame) => Ok(OpenWaitOutcome::Frame(frame)),
            TcpOpenWaitAction::Shed => Ok(OpenWaitOutcome::LocalResourceLimit),
            TcpOpenWaitAction::LocalClosed | TcpOpenWaitAction::Shutdown => {
                self.cancel_pending_open_watching_shutdown(flow_id, shutdown_rx)
                    .await;
                Ok(OpenWaitOutcome::Cancelled)
            }
            TcpOpenWaitAction::LocalResourceLimit => {
                self.cancel_pending_open_watching_shutdown(flow_id, shutdown_rx)
                    .await;
                Ok(OpenWaitOutcome::LocalResourceLimit)
            }
        }
    }

    pub(crate) async fn wait_for_udp_open_frame(
        &self,
        flow_id: u64,
        frames: &mut mpsc::Receiver<BufferedFlowFrame>,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<UdpOpenWaitOutcome, AnyError> {
        // Keep `cancel_pending_udp_open_watching_cancel` strictly OUTSIDE
        // `time::timeout(self.open_timeout, ...)` so an open timeout expiring
        // mid-write can never drop an armed `WriteInFlightGuard` and poison
        // the healthy shared carrier.
        let action = if let Some(timeout) = self.open_timeout {
            if let Ok(result) = time::timeout(
                timeout,
                self.wait_for_udp_open_frame_inner(flow_id, frames, cancel_rx),
            )
            .await
            {
                result?
            } else {
                warn!(event = "client.udp_flow.open.timeout", flow_id);
                self.cancel_pending_udp_open_watching_cancel(flow_id, cancel_rx)
                    .await;
                return Ok(UdpOpenWaitOutcome::TimedOut);
            }
        } else {
            self.wait_for_udp_open_frame_inner(flow_id, frames, cancel_rx)
                .await?
        };
        match action {
            UdpOpenWaitAction::Frame(frame) => Ok(UdpOpenWaitOutcome::Frame(frame)),
            UdpOpenWaitAction::Shed => Ok(UdpOpenWaitOutcome::LocalResourceLimit),
            UdpOpenWaitAction::Cancelled => {
                self.cancel_pending_udp_open_watching_cancel(flow_id, cancel_rx)
                    .await;
                Ok(UdpOpenWaitOutcome::Cancelled)
            }
        }
    }

    /// Waits for the UDP_OPEN response without performing any carrier writes.
    ///
    /// The open runs inside a per-target association worker, so the control
    /// connection is no longer readable here: the association loop watches
    /// the SOCKS control TCP connection and flips `cancel_rx` when it ends,
    /// which cancels any in-flight open through the same branch the listener
    /// shutdown uses.
    async fn wait_for_udp_open_frame_inner(
        &self,
        flow_id: u64,
        frames: &mut mpsc::Receiver<BufferedFlowFrame>,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<UdpOpenWaitAction, AnyError> {
        tokio::select! {
            frame = frames.recv() => match frame {
                Some(frame) => Ok(UdpOpenWaitAction::Frame(frame.into_frame()?)),
                None if self.is_closed() => Err("uk session closed while opening udp flow".into()),
                None => {
                    // The shared carrier session is still live: `route_flow_frame`
                    // shed only this flow (e.g. `SessionQueueFull`), so reject
                    // this open without invalidating the healthy shared carrier.
                    warn!(event = "client.udp_flow.open.shed", flow_id);
                    Ok(UdpOpenWaitAction::Shed)
                }
            },
            _ = wait_for_shutdown_signal(cancel_rx) => {
                debug!(event = "client.udp_flow.open.cancelled", flow_id);
                Ok(UdpOpenWaitAction::Cancelled)
            }
        }
    }

    async fn wait_for_open_frame_inner(
        &self,
        flow_id: u64,
        frames: &mut mpsc::Receiver<BufferedFlowFrame>,
        local: &mut LocalSocksStream,
        pending_local_data: &mut PendingOpenLocalData,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<TcpOpenWaitAction, AnyError> {
        loop {
            tokio::select! {
                frame = frames.recv() => {
                    let Some(frame) = frame else {
                        if self.is_closed() {
                            return Err("uk session closed while opening flow".into());
                        }
                        // The shared carrier session is still live: `route_flow_frame`
                        // shed only this flow (e.g. `SessionQueueFull`), so reject
                        // this open without invalidating the healthy shared carrier.
                        warn!(event = "client.flow.open.shed", flow_id);
                        return Ok(TcpOpenWaitAction::Shed);
                    };
                    return Ok(TcpOpenWaitAction::Frame(frame.into_frame()?));
                }
                read = pending_local_data.read_from(
                    local,
                    self.data_frame_size,
                    self.max_pending_open_bytes,
                ) => {
                    match read {
                        PendingOpenLocalRead::Buffered => {}
                        PendingOpenLocalRead::Closed => {
                            debug!(event = "client.flow.open.cancelled", flow_id);
                            return Ok(TcpOpenWaitAction::LocalClosed);
                        }
                        PendingOpenLocalRead::ResourceLimit => {
                            warn!(
                                event = "client.flow.open.local_buffer_limit",
                                flow_id,
                                buffered_bytes = pending_local_data.queued_bytes()
                            );
                            return Ok(TcpOpenWaitAction::LocalResourceLimit);
                        }
                    }
                }
                _ = wait_for_shutdown_signal(shutdown_rx) => {
                    return Ok(TcpOpenWaitAction::Shutdown);
                }
            }
        }
    }

    pub(crate) async fn cancel_pending_open_watching_shutdown(
        &self,
        flow_id: u64,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) {
        let _ = self
            .send_tcp_close_watching_cancel(flow_id, TCP_CLOSE_ERROR, shutdown_rx)
            .await;
        self.remove_flow(flow_id).await;
    }

    pub(crate) async fn cancel_pending_udp_open_watching_cancel(
        &self,
        flow_id: u64,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) {
        let _ = self
            .send_udp_close_watching_cancel(flow_id, UDP_CLOSE_ERROR, cancel_rx)
            .await;
        self.remove_flow(flow_id).await;
    }

    pub(crate) async fn reserve_flow(
        &self,
        protocol: FlowProtocol,
    ) -> Result<Option<(u64, mpsc::Receiver<BufferedFlowFrame>)>, AnyError> {
        let (sender, frames) =
            mpsc::channel(flow_frame_queue_capacity(self.max_buffered_bytes_per_flow));
        let mut flows = self.flows.lock().await;
        if self.is_draining() {
            return Err(Box::new(SessionDrainingError));
        }
        let Some(flow_id) = reserve_flow_slot(
            &mut flows,
            self.max_streams,
            &self.next_flow_id,
            sender,
            protocol,
            self.max_udp_flows,
        )?
        else {
            return Ok(None);
        };
        Ok(Some((flow_id, frames)))
    }

    #[must_use]
    pub(crate) async fn mark_flow_open(&self, flow_id: u64) -> MarkFlowOpenOutcome {
        let mut flows = self.flows.lock().await;
        if self.is_closed() {
            return MarkFlowOpenOutcome::SessionClosed;
        }
        if let Some(route) = flows.get_mut(&flow_id) {
            route.state = FlowRouteState::Open;
            MarkFlowOpenOutcome::Opened
        } else if self.is_closed() {
            MarkFlowOpenOutcome::SessionClosed
        } else {
            MarkFlowOpenOutcome::FlowEvicted
        }
    }

    pub(crate) async fn send_tcp_open(
        &self,
        flow_id: u64,
        target: Target,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<(), AnyError> {
        let open = TcpOpen::new(target, TCP_OPEN_FLAGS_NONE);
        let mut payload = BytesMut::new();
        open.encode(&mut payload)?;
        let frame = Frame::new(FrameType::TcpOpen, 0, flow_id, payload.freeze())?;
        if self.supports_padding {
            let max_frame_size = usize::try_from(self.limits.max_frame_size).unwrap_or(usize::MAX);
            let pad_cap = uk_proto::FLOW_SHAPING_MAX_PAD_BYTES.min(max_frame_size);
            let pad_min = uk_proto::FLOW_SHAPING_MIN_PAD_BYTES.min(pad_cap);
            if pad_cap > 0 {
                let pad_frame = {
                    let mut rng = rand::thread_rng();
                    uk_proto::random_padding_frame(pad_min, pad_cap, || rng.next_u64())?
                };
                return self
                    .write_frames_watching_cancel(
                        &[frame, pad_frame],
                        cancel_rx,
                        CancelWritePolicy::CancelPreWrite,
                    )
                    .await;
            }
        }
        self.write_frame_watching_cancel(&frame, cancel_rx, CancelWritePolicy::CancelPreWrite)
            .await
    }

    pub(crate) async fn send_udp_open(
        &self,
        flow_id: u64,
        target: Target,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<(), AnyError> {
        let open = UdpOpen::new(target);
        let mut payload = BytesMut::new();
        open.encode(&mut payload)?;
        let frame = Frame::new(FrameType::UdpOpen, 0, flow_id, payload.freeze())?;
        self.write_frame_watching_cancel(&frame, cancel_rx, CancelWritePolicy::CancelPreWrite)
            .await
    }

    pub(crate) async fn send_tcp_data(&self, flow_id: u64, payload: Bytes) -> Result<(), AnyError> {
        let frame = Frame::new(FrameType::TcpData, 0, flow_id, payload)?;
        let payload_len = frame.payload.len();
        self.write_frame(&frame).await?;
        self.metrics.record_relay_bytes(
            RelayProtocol::Tcp,
            RelayDirection::LocalToServer,
            payload_len,
        );
        Ok(())
    }

    pub(crate) async fn send_tcp_data_with_deadline(
        &self,
        flow_id: u64,
        payload: Bytes,
        deadline: Option<time::Instant>,
    ) -> Result<(), AnyError> {
        let frame = Frame::new(FrameType::TcpData, 0, flow_id, payload)?;
        let payload_len = frame.payload.len();
        self.write_frame_with_deadline(&frame, deadline).await?;
        self.metrics.record_relay_bytes(
            RelayProtocol::Tcp,
            RelayDirection::LocalToServer,
            payload_len,
        );
        Ok(())
    }

    pub(crate) async fn send_tcp_data_shaped(
        &self,
        flow_id: u64,
        payload: Bytes,
        shaper: &mut uk_proto::FlowShapingState,
    ) -> Result<(), AnyError> {
        if !shaper.is_active() {
            return self.send_tcp_data(flow_id, payload).await;
        }
        let max_frame_size = usize::try_from(self.limits.max_frame_size).unwrap_or(usize::MAX);
        let batches = {
            let mut rng = rand::thread_rng();
            shaper.shape_tcp_data(flow_id, payload, max_frame_size, || rng.next_u64())?
        };
        for batch in batches {
            let batch_payload_bytes = tcp_data_payload_bytes(&batch);
            self.write_frames(&batch).await?;
            if batch_payload_bytes > 0 {
                self.metrics.record_relay_bytes(
                    RelayProtocol::Tcp,
                    RelayDirection::LocalToServer,
                    batch_payload_bytes,
                );
            }
        }
        Ok(())
    }

    pub(crate) async fn send_tcp_data_shaped_with_deadline(
        &self,
        flow_id: u64,
        payload: Bytes,
        shaper: &mut uk_proto::FlowShapingState,
        deadline: Option<time::Instant>,
    ) -> Result<(), AnyError> {
        if !shaper.is_active() {
            return self
                .send_tcp_data_with_deadline(flow_id, payload, deadline)
                .await;
        }
        let max_frame_size = usize::try_from(self.limits.max_frame_size).unwrap_or(usize::MAX);
        let batches = {
            let mut rng = rand::thread_rng();
            shaper.shape_tcp_data(flow_id, payload, max_frame_size, || rng.next_u64())?
        };
        for batch in batches {
            let batch_payload_bytes = tcp_data_payload_bytes(&batch);
            self.write_frames_with_deadline(&batch, deadline).await?;
            if batch_payload_bytes > 0 {
                self.metrics.record_relay_bytes(
                    RelayProtocol::Tcp,
                    RelayDirection::LocalToServer,
                    batch_payload_bytes,
                );
            }
        }
        Ok(())
    }

    /// Whether this server offers UDP relay at all.
    ///
    /// A server may advertise the QUIC DATAGRAM data path without the reliable
    /// stream fallback (`uk-proto` treats the two settings independently), and
    /// flow *creation* always uses a `UDP_OPEN` frame regardless. Gating flows
    /// on the stream fallback alone conflated "can open a UDP flow" with "can
    /// carry UDP data on the stream" and refused UDP entirely against such a
    /// peer, leaving `try_send_udp_datagram` dead code.
    pub(crate) fn supports_udp_relay(&self) -> bool {
        self.supports_udp_stream_fallback || self.supports_udp_datagram
    }

    /// Largest UDP payload this session can carry to `flow_id`.
    ///
    /// With no stream fallback the datagram channel is the only data path, so
    /// its limit is the real one; otherwise a `UDP_DATA` frame can carry up to
    /// the peer-negotiated `max_frame_size` (independent of TCP's
    /// `relay_buffer_size` chunk size).
    pub(crate) fn max_udp_payload_len_for(&self, flow_id: u64) -> usize {
        let max_frame_size = usize::try_from(self.limits.max_frame_size).unwrap_or(usize::MAX);
        if self.supports_udp_stream_fallback {
            return max_frame_size;
        }
        let datagram_limit = self
            .datagrams
            .as_ref()
            .and_then(|channel| channel.max_datagram_size())
            .and_then(|max| {
                datagram::overhead(flow_id)
                    .ok()
                    .and_then(|overhead| max.checked_sub(overhead))
            })
            .unwrap_or(0);
        datagram_limit.min(max_frame_size)
    }

    pub(crate) async fn send_udp_data(
        &self,
        flow_id: u64,
        payload: Bytes,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<(), AnyError> {
        let payload_len = payload.len();
        // Prefer the QUIC DATAGRAM path; fall back to a reliable UDP_DATA frame
        // when datagrams are unavailable or the payload is too large.
        match self.try_send_udp_datagram(flow_id, &payload) {
            DatagramSendOutcome::Sent => {
                self.metrics.record_relay_bytes(
                    RelayProtocol::Udp,
                    RelayDirection::LocalToServer,
                    payload_len,
                );
                return Ok(());
            }
            DatagramSendOutcome::TooLarge if !self.supports_udp_stream_fallback => {
                return Err(Box::new(UdpDatagramTooLargeError {
                    payload_len,
                    max_payload_len: self.max_udp_payload_len_for(flow_id),
                }));
            }
            DatagramSendOutcome::TooLarge | DatagramSendOutcome::Unavailable => {}
        }
        if !self.supports_udp_stream_fallback {
            // Datagram-only peer: a UDP_DATA frame would be a protocol error,
            // so drop rather than send something the server cannot accept.
            return Err("uk udp datagram could not be sent and the server has no \
                        reliable UDP fallback"
                .into());
        }
        let frame = Frame::new(FrameType::UdpData, 0, flow_id, payload)?;
        self.write_frame_watching_cancel(&frame, cancel_rx, CancelWritePolicy::CancelPreWrite)
            .await?;
        self.metrics.record_relay_bytes(
            RelayProtocol::Udp,
            RelayDirection::LocalToServer,
            payload_len,
        );
        Ok(())
    }

    /// Attempts to send one UDP payload over the QUIC DATAGRAM channel,
    /// returning whether it was sent, too large for the current datagram limit,
    /// or unavailable.
    pub(crate) fn try_send_udp_datagram(
        &self,
        flow_id: u64,
        payload: &[u8],
    ) -> DatagramSendOutcome {
        if !self.supports_udp_datagram {
            return DatagramSendOutcome::Unavailable;
        }
        let Some(channel) = self.datagrams.as_ref() else {
            return DatagramSendOutcome::Unavailable;
        };
        let Some(max_datagram_size) = channel.max_datagram_size() else {
            return DatagramSendOutcome::Unavailable;
        };
        let Ok(overhead) = datagram::overhead(flow_id) else {
            return DatagramSendOutcome::TooLarge;
        };
        if overhead.saturating_add(payload.len()) > max_datagram_size {
            return DatagramSendOutcome::TooLarge;
        }
        let mut encoded = BytesMut::with_capacity(overhead + payload.len());
        if datagram::encode(flow_id, payload, &mut encoded).is_err() {
            return DatagramSendOutcome::TooLarge;
        }
        channel.send(encoded.freeze())
    }

    pub(crate) async fn send_tcp_close(
        &self,
        flow_id: u64,
        close_code: u16,
    ) -> Result<(), AnyError> {
        let mut payload = BytesMut::new();
        TcpClose::new(close_code).encode(&mut payload)?;
        let frame = Frame::new(FrameType::TcpClose, 0, flow_id, payload.freeze())?;
        self.write_frame(&frame).await
    }

    pub(crate) async fn send_tcp_close_with_deadline(
        &self,
        flow_id: u64,
        close_code: u16,
        deadline: Option<time::Instant>,
    ) -> Result<(), AnyError> {
        let mut payload = BytesMut::new();
        TcpClose::new(close_code).encode(&mut payload)?;
        let frame = Frame::new(FrameType::TcpClose, 0, flow_id, payload.freeze())?;
        self.write_frame_with_deadline(&frame, deadline).await
    }

    pub(crate) async fn send_tcp_close_watching_cancel(
        &self,
        flow_id: u64,
        close_code: u16,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<(), AnyError> {
        let mut payload = BytesMut::new();
        TcpClose::new(close_code).encode(&mut payload)?;
        let frame = Frame::new(FrameType::TcpClose, 0, flow_id, payload.freeze())?;
        self.write_frame_watching_cancel(&frame, cancel_rx, CancelWritePolicy::TightenDeadline)
            .await
    }

    pub(crate) async fn send_udp_close(
        &self,
        flow_id: u64,
        close_code: u16,
    ) -> Result<(), AnyError> {
        let mut payload = BytesMut::new();
        UdpClose::new(close_code).encode(&mut payload)?;
        let frame = Frame::new(FrameType::UdpClose, 0, flow_id, payload.freeze())?;
        self.write_frame(&frame).await
    }

    pub(crate) async fn send_udp_close_watching_cancel(
        &self,
        flow_id: u64,
        close_code: u16,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    ) -> Result<(), AnyError> {
        let mut payload = BytesMut::new();
        UdpClose::new(close_code).encode(&mut payload)?;
        let frame = Frame::new(FrameType::UdpClose, 0, flow_id, payload.freeze())?;
        self.write_frame_watching_cancel(&frame, cancel_rx, CancelWritePolicy::TightenDeadline)
            .await
    }

    pub(crate) async fn send_resource_limit(&self, flow_id: u64) -> Result<(), AnyError> {
        self.send_status_frame(FrameType::ResourceLimit, flow_id, ErrorCode::ResourceLimit)
            .await
    }

    pub(crate) async fn send_connection_error(&self, code: ErrorCode) -> Result<(), AnyError> {
        self.send_status_frame(FrameType::Error, 0, code).await
    }

    pub(crate) async fn send_status_frame(
        &self,
        frame_type: FrameType,
        flow_id: u64,
        code: ErrorCode,
    ) -> Result<(), AnyError> {
        let frame = status_frame(frame_type, flow_id, code)?;
        self.write_frame(&frame).await
    }

    pub(crate) async fn write_pong(&self, request_frame: &Frame) -> Result<(), AnyError> {
        let pong_frame = Frame::new(
            FrameType::Pong,
            0,
            request_frame.header.id,
            request_frame.payload.clone(),
        )?;
        self.write_frame(&pong_frame).await
    }

    pub(crate) async fn write_ping(&self) -> Result<u64, AnyError> {
        let nonce =
            next_keepalive_nonce(&self.next_ping_nonce).ok_or("keepalive nonce space exhausted")?;
        self.outstanding_ping_nonce.store(nonce, Ordering::SeqCst);
        let frame = Frame::new(FrameType::Ping, 0, 0, keepalive_nonce_payload(nonce))?;
        if let Err(err) = self.write_frame(&frame).await {
            self.clear_outstanding_ping(nonce);
            return Err(err);
        }
        Ok(nonce)
    }

    pub(crate) fn observed_pong_nonce(&self) -> u64 {
        self.last_pong_nonce.load(Ordering::SeqCst)
    }

    pub(crate) fn record_pong(&self, payload: &Bytes) {
        match record_matching_pong(&self.outstanding_ping_nonce, &self.last_pong_nonce, payload) {
            KeepalivePong::Matched(_) => self.pong_notify.notify_waiters(),
            KeepalivePong::InvalidPayload => {
                debug!(
                    event = "client.session.keepalive.pong_ignored",
                    payload_len = payload.len()
                );
            }
            KeepalivePong::Unexpected {
                nonce,
                expected_nonce,
            } => {
                debug!(
                    event = "client.session.keepalive.pong_ignored",
                    nonce, expected_nonce
                );
            }
        }
    }

    pub(crate) fn clear_outstanding_ping(&self, nonce: u64) {
        let _ = self.outstanding_ping_nonce.compare_exchange(
            nonce,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    pub(crate) async fn wait_for_pong(&self, nonce: u64) -> bool {
        loop {
            let notified = self.pong_notify.notified();
            if self.is_closed() {
                return false;
            }
            if self.observed_pong_nonce() == nonce {
                return true;
            }
            notified.await;
        }
    }

    pub(crate) async fn write_frame(&self, frame: &Frame) -> Result<(), AnyError> {
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frame_locked(
            &self.writer,
            frame,
            &self.shutdown,
            self.task_shutdown_timeout,
        )
        .await;
        poison_guard.disarm();
        if result.is_err() {
            self.close().await;
        }
        result
    }

    pub(crate) async fn write_frame_with_deadline(
        &self,
        frame: &Frame,
        deadline: Option<time::Instant>,
    ) -> Result<(), AnyError> {
        let write_timeout = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(time::Instant::now());
                if remaining.is_zero() {
                    return Err(
                        io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into(),
                    );
                }
                Some(remaining)
            }
            None => None,
        };
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frame_locked(&self.writer, frame, &self.shutdown, write_timeout).await;
        poison_guard.disarm();
        // Only tear down the shared carrier when an actual write/flush failed
        // or timed out mid-frame (which synchronously poisons `self.shutdown`
        // via `WriteInFlightGuard`), never on a pre-write lock/budget timeout
        // where zero bytes reached the wire.
        if result.is_err() && self.is_closed() {
            let close_timeout =
                deadline.map(|deadline| deadline.saturating_duration_since(time::Instant::now()));
            self.close_within(close_timeout).await;
        }
        result
    }

    async fn close_within_watching_cancel(&self, cancel_rx: &mut watch::Receiver<ShutdownSignal>) {
        let first_close = self.finalize_closed_state();
        self.flows.lock().await.clear();
        if !first_close {
            return;
        }
        let own_deadline = checked_deadline_after(self.task_shutdown_timeout);
        let initial = *cancel_rx.borrow_and_update();
        let mut active_deadline = tighten_optional_deadline(own_deadline, initial);
        if matches!(
            active_deadline,
            Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
        ) {
            return;
        }
        let close = async {
            let mut writer = self.writer.lock().await;
            if let Err(err) = writer.shutdown().await {
                debug!(event = "client.session.shutdown.error", error = %err);
            }
        };
        tokio::pin!(close);
        let mut watch_open = true;
        loop {
            tokio::select! {
                () = &mut close => return,
                () = sleep_until_optional_deadline(active_deadline) => {
                    warn!(
                        event = "client.session.shutdown.timeout",
                        correlation_id = self.correlation_id
                    );
                    return;
                }
                changed = cancel_rx.changed(), if watch_open => {
                    if changed.is_err() {
                        watch_open = false;
                        let signal = *cancel_rx.borrow();
                        if matches!(signal, ShutdownSignal::Running) {
                            return;
                        }
                        active_deadline = tighten_optional_deadline(own_deadline, signal);
                    } else {
                        let signal = *cancel_rx.borrow_and_update();
                        active_deadline = tighten_optional_deadline(own_deadline, signal);
                    }
                    if matches!(
                        active_deadline,
                        Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
                    ) {
                        return;
                    }
                }
            }
        }
    }

    pub(crate) async fn write_frame_watching_cancel(
        &self,
        frame: &Frame,
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
        policy: CancelWritePolicy,
    ) -> Result<(), AnyError> {
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frame_locked_watching_cancel(
            &self.writer,
            frame,
            &self.shutdown,
            self.task_shutdown_timeout,
            cancel_rx,
            policy,
        )
        .await;
        poison_guard.disarm();
        // Only tear down the shared carrier when an actual write/flush failed
        // or timed out mid-frame (which synchronously poisons `self.shutdown`
        // via `WriteInFlightGuard`), never on a pre-write lock/budget timeout
        // or pre-write cancellation where zero bytes reached the wire.
        if result.is_err() && self.is_closed() {
            self.close_within_watching_cancel(cancel_rx).await;
        }
        result
    }

    pub(crate) async fn write_frames_watching_cancel(
        &self,
        frames: &[Frame],
        cancel_rx: &mut watch::Receiver<ShutdownSignal>,
        policy: CancelWritePolicy,
    ) -> Result<(), AnyError> {
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frames_locked_watching_cancel(
            &self.writer,
            frames,
            &self.shutdown,
            self.task_shutdown_timeout,
            cancel_rx,
            policy,
        )
        .await;
        poison_guard.disarm();
        // Only tear down the shared carrier when an actual write/flush failed
        // or timed out mid-frame (which synchronously poisons `self.shutdown`
        // via `WriteInFlightGuard`), never on a pre-write lock/budget timeout
        // or pre-write cancellation where zero bytes reached the wire.
        if result.is_err() && self.is_closed() {
            self.close_within_watching_cancel(cancel_rx).await;
        }
        result
    }

    pub(crate) async fn write_frames(&self, frames: &[Frame]) -> Result<(), AnyError> {
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frames_locked(
            &self.writer,
            frames,
            &self.shutdown,
            self.task_shutdown_timeout,
        )
        .await;
        poison_guard.disarm();
        if result.is_err() {
            self.close().await;
        }
        result
    }

    pub(crate) async fn write_frames_with_deadline(
        &self,
        frames: &[Frame],
        deadline: Option<time::Instant>,
    ) -> Result<(), AnyError> {
        let write_timeout = match deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(time::Instant::now());
                if remaining.is_zero() {
                    return Err(
                        io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into(),
                    );
                }
                Some(remaining)
            }
            None => None,
        };
        let mut poison_guard = WritePoisonCleanupGuard::arm(self);
        let result = write_frames_locked(&self.writer, frames, &self.shutdown, write_timeout).await;
        poison_guard.disarm();
        if result.is_err() && self.is_closed() {
            let close_timeout =
                deadline.map(|deadline| deadline.saturating_duration_since(time::Instant::now()));
            self.close_within(close_timeout).await;
        }
        result
    }
}

/// Companion guard for `WriteInFlightGuard` on [`ClientSession`] writes: if an
/// in-flight frame write is aborted (e.g. by `UdpAssociation::close()`'s
/// `workers.abort_all()`), `WriteInFlightGuard` poisons `self.shutdown` before
/// releasing the writer lock, and this guard finalizes closed metrics, wakes
/// waiters, and schedules clearing `self.flows` so sibling flows wake promptly.
struct WritePoisonCleanupGuard<'a> {
    session: &'a ClientSession,
    armed: bool,
}

impl<'a> WritePoisonCleanupGuard<'a> {
    const fn arm(session: &'a ClientSession) -> Self {
        Self {
            session,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WritePoisonCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed && self.session.is_closed() && self.session.finalize_closed_state() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let flows = Arc::clone(&self.session.flows);
                handle.spawn(async move {
                    flows.lock().await.clear();
                });
            }
        }
    }
}

fn tcp_data_payload_bytes(batch: &[Frame]) -> usize {
    batch
        .iter()
        .filter(|frame| frame.header.frame_type == FrameType::TcpData)
        .map(|frame| frame.payload.len())
        .sum()
}

fn combine_optional_deadlines(
    own_deadline: Option<time::Instant>,
    manager_shutdown: ManagerShutdownSignal,
) -> Option<time::Instant> {
    match (own_deadline, manager_shutdown) {
        (own, ManagerShutdownSignal::Running) => own,
        (None, ManagerShutdownSignal::ShuttingDown(mgr)) => mgr,
        (Some(own), ManagerShutdownSignal::ShuttingDown(None)) => Some(own),
        (Some(own), ManagerShutdownSignal::ShuttingDown(Some(mgr))) => Some(own.min(mgr)),
    }
}

fn record_draining_locked(tracked: &mut Vec<Weak<ClientSession>>, sessions: &[Arc<ClientSession>]) {
    // Retain every weak handle while any strong `Arc<ClientSession>` remains
    // alive (including closed sessions whose `CarrierReader`/`Keepalive` tasks
    // are still running inside `shutdown_carrier_within` or carrier writes) so
    // `ClientSessionManager::shutdown_until()` can still force-abort them.
    // Once all flows and session tasks exit, `strong_count()` drops to 0 and
    // the weak entry is pruned automatically.
    tracked.retain(|weak| weak.strong_count() > 0);
    for session in sessions {
        let weak = Arc::downgrade(session);
        if !tracked.iter().any(|existing| existing.ptr_eq(&weak)) {
            tracked.push(weak);
        }
    }
}

fn drain_finished_reapers(reapers: &mut ReaperRegistry) {
    reapers.drain_finished();
}

pub(crate) fn reserve_flow_slot(
    flows: &mut HashMap<u64, ClientFlowRoute>,
    max_streams: u64,
    next_flow_id: &AtomicU64,
    sender: mpsc::Sender<BufferedFlowFrame>,
    protocol: FlowProtocol,
    max_udp_flows: u64,
) -> Result<Option<u64>, AnyError> {
    // Prune zombie entries whose flow receiver was dropped without running
    // `remove_flow` (for example after `UdpAssociation::close()`'s
    // `workers.abort_all()`) so admission semaphore permits and the flow table
    // stay strictly synchronized.
    flows.retain(|_, route| !route.sender.is_closed());
    if flows.len() as u64 >= max_streams {
        return Ok(None);
    }
    let max_udp_flows = usize::try_from(max_udp_flows).unwrap_or(usize::MAX);
    if protocol == FlowProtocol::Udp && udp_route_count(flows) >= max_udp_flows {
        return Ok(None);
    }

    for _ in 0..FLOW_ID_ALLOCATION_ATTEMPTS {
        let Some(flow_id) = allocate_client_flow_id(next_flow_id) else {
            return Err("client flow id space exhausted".into());
        };
        if !is_client_initiated_flow_id(flow_id) {
            continue;
        }

        if let Entry::Vacant(entry) = flows.entry(flow_id) {
            entry.insert(ClientFlowRoute::new(sender, protocol));
            return Ok(Some(flow_id));
        }
    }

    Err("no available client flow id".into())
}

pub(crate) fn udp_route_count(flows: &HashMap<u64, ClientFlowRoute>) -> usize {
    flows
        .values()
        .filter(|route| route.protocol == FlowProtocol::Udp)
        .count()
}
