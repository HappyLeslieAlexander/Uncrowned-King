//! Server Observability and Health Probe Subsystem.
//!
//! Provides unauthenticated endpoints for Prometheus metrics export (`/metrics`)
//! and Kubernetes liveness/readiness probes (`/healthz`, `/readyz`).
//!
//! # Security & Binding Architecture
//! Observability endpoints are unauthenticated. Wildcard binds (`0.0.0.0`, `[::]`)
//! are strictly rejected by `validate_observability_bind` to prevent accidental
//! internet exposure.
//!
//! In containerized deployments (Kubernetes), listeners should bind to `status.podIP`
//! via the Downward API, keeping endpoints accessible to kubelet probes and
//! cluster-internal Prometheus scrapers while avoiding public Service exposure.
//! Non-loopback bindings emit an advisory log warning (`server.config.observability_non_loopback`)
//! to prompt verification of cluster perimeter isolation.

use std::{
    fmt::Write as _,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time,
};
use tracing::{debug, info, warn};
use uk_proto::observability::{
    ACCEPT_RETRY_DELAY, MAX_OBSERVABILITY_CONNECTIONS as MAX_CONNECTIONS, serve_probe_connection,
};

const PROTOCOL_COUNT: usize = 2;
const OPEN_FAILURE_COUNT: usize = 5;
const DIRECTION_COUNT: usize = 2;
const HANDSHAKE_FAILURE_COUNT: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HandshakeFailureReason {
    Tls,
    Timeout,
    Auth,
    /// The nonce pair was rejected by the replay cache — distinct from `Auth`
    /// so alerting can separate credential guessing (grows with attempts)
    /// from captured-response replay (grows with retransmission).
    Replay,
    /// The server rejected a valid handshake due to internal resource
    /// saturation (for example, `ReplayCache` reached `replay_cache_max_entries`
    /// with unexpired entries) — distinct from `Replay` and `Auth` so valid
    /// clients are neither misreported as replay attackers nor IP-banned.
    ResourceLimit,
    Protocol,
    Io,
    Other,
}

impl HandshakeFailureReason {
    const ALL: [Self; HANDSHAKE_FAILURE_COUNT] = [
        Self::Tls,
        Self::Timeout,
        Self::Auth,
        Self::Replay,
        Self::ResourceLimit,
        Self::Protocol,
        Self::Io,
        Self::Other,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Tls => 0,
            Self::Timeout => 1,
            Self::Auth => 2,
            Self::Replay => 3,
            Self::ResourceLimit => 4,
            Self::Protocol => 5,
            Self::Io => 6,
            Self::Other => 7,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::Auth => "auth",
            Self::Replay => "replay",
            Self::ResourceLimit => "resource_limit",
            Self::Protocol => "protocol",
            Self::Io => "io",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RelayProtocol {
    Tcp,
    Udp,
}

impl RelayProtocol {
    const ALL: [Self; PROTOCOL_COUNT] = [Self::Tcp, Self::Udp];

    const fn index(self) -> usize {
        match self {
            Self::Tcp => 0,
            Self::Udp => 1,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum FlowOpenFailure {
    Protocol,
    PolicyDenied,
    ResourceLimit,
    TargetUnavailable,
    TargetTimeout,
}

impl FlowOpenFailure {
    const ALL: [Self; OPEN_FAILURE_COUNT] = [
        Self::Protocol,
        Self::PolicyDenied,
        Self::ResourceLimit,
        Self::TargetUnavailable,
        Self::TargetTimeout,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Protocol => 0,
            Self::PolicyDenied => 1,
            Self::ResourceLimit => 2,
            Self::TargetUnavailable => 3,
            Self::TargetTimeout => 4,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::PolicyDenied => "policy_denied",
            Self::ResourceLimit => "resource_limit",
            Self::TargetUnavailable => "target_unavailable",
            Self::TargetTimeout => "target_timeout",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum RelayDirection {
    ClientToTarget,
    TargetToClient,
}

impl RelayDirection {
    const ALL: [Self; DIRECTION_COUNT] = [Self::ClientToTarget, Self::TargetToClient];

    const fn index(self) -> usize {
        match self {
            Self::ClientToTarget => 0,
            Self::TargetToClient => 1,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::ClientToTarget => "client_to_target",
            Self::TargetToClient => "target_to_client",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum FallbackDirection {
    ClientToUpstream,
    UpstreamToClient,
}

impl FallbackDirection {
    const ALL: [Self; DIRECTION_COUNT] = [Self::ClientToUpstream, Self::UpstreamToClient];

    const fn index(self) -> usize {
        match self {
            Self::ClientToUpstream => 0,
            Self::UpstreamToClient => 1,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::ClientToUpstream => "client_to_upstream",
            Self::UpstreamToClient => "upstream_to_client",
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct ServerMetrics {
    ready: AtomicBool,
    security_generation: AtomicU64,
    config_reload_attempts_total: AtomicU64,
    config_reload_successes_total: AtomicU64,
    config_reload_failures_total: AtomicU64,
    accepted_connections_total: AtomicU64,
    rate_limited_connections_total: AtomicU64,
    rejected_pre_auth_connections_total: AtomicU64,
    quic_retries_total: AtomicU64,
    stealth_fallback_total: AtomicU64,
    stealth_active_fallbacks: AtomicU64,
    stealth_replay_rejects_total: AtomicU64,
    stealth_probe_failures_total: AtomicU64,
    stealth_own_cert_spki_conflicts_total: AtomicU64,
    stealth_own_cert_blocked_connections_total: AtomicU64,
    stealth_fallback_bytes_total: [AtomicU64; DIRECTION_COUNT],
    rejected_handshakes_total: AtomicU64,
    failed_handshakes_total: AtomicU64,
    handshake_failures_total: [AtomicU64; HANDSHAKE_FAILURE_COUNT],
    active_handshakes: AtomicU64,
    authenticated_sessions_total: AtomicU64,
    rejected_sessions_total: AtomicU64,
    active_sessions: AtomicU64,
    flow_open_requests_total: [AtomicU64; PROTOCOL_COUNT],
    flow_open_failures_total: [[AtomicU64; OPEN_FAILURE_COUNT]; PROTOCOL_COUNT],
    opened_flows_total: [AtomicU64; PROTOCOL_COUNT],
    active_flows: [AtomicU64; PROTOCOL_COUNT],
    relay_bytes_total: [[AtomicU64; DIRECTION_COUNT]; PROTOCOL_COUNT],
    /// Live counter shared with the server-wide buffer budget
    /// (`relay::GlobalBufferControl`), so the gauge observes reservations as
    /// they happen rather than sampling a copy.
    global_buffered_bytes: Arc<AtomicUsize>,
    global_buffered_bytes_limit: AtomicUsize,
    /// Live counter shared with the server-wide flow budget
    /// (`relay::GlobalFlowBudget`).
    global_active_flows: Arc<AtomicUsize>,
    global_active_flows_limit: AtomicUsize,
}

impl ServerMetrics {
    pub(super) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(super) fn set_security_generation(&self, generation: u64) {
        self.security_generation
            .store(generation, Ordering::Release);
    }

    /// Returns the live counters backing the server-wide buffer and flow
    /// budgets. Hand the same arcs to `relay::GlobalBufferControl` /
    /// `relay::GlobalFlowBudget` so the gauges track real reservations.
    pub(super) fn global_budget_counters(&self) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        (
            Arc::clone(&self.global_buffered_bytes),
            Arc::clone(&self.global_active_flows),
        )
    }

    pub(super) fn set_global_budget_limits(&self, buffered_bytes: usize, flows: usize) {
        self.global_buffered_bytes_limit
            .store(buffered_bytes, Ordering::Release);
        self.global_active_flows_limit
            .store(flows, Ordering::Release);
    }

    pub(super) fn record_config_reload_success(&self, generation: u64) {
        self.config_reload_attempts_total
            .fetch_add(1, Ordering::Relaxed);
        self.config_reload_successes_total
            .fetch_add(1, Ordering::Relaxed);
        self.set_security_generation(generation);
    }

    pub(super) fn record_config_reload_failure(&self) {
        self.config_reload_attempts_total
            .fetch_add(1, Ordering::Relaxed);
        self.config_reload_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_accepted_connection(&self) {
        self.accepted_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_rate_limited_connection(&self) {
        self.rate_limited_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_rejected_pre_auth_connection(&self) {
        self.rejected_pre_auth_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_quic_retry(&self) {
        self.quic_retries_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_fallback(&self) {
        self.stealth_fallback_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn begin_stealth_fallback(self: &Arc<Self>) -> ActiveMetricGuard {
        self.stealth_active_fallbacks
            .fetch_add(1, Ordering::Relaxed);
        ActiveMetricGuard::new(Arc::clone(self), ActiveMetric::StealthFallback)
    }

    pub(super) fn record_stealth_replay_reject(&self) {
        self.stealth_replay_rejects_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_probe_failure(&self) {
        self.stealth_probe_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_own_cert_spki_conflict(&self) {
        self.stealth_own_cert_spki_conflicts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_own_cert_blocked_connection(&self) {
        self.stealth_own_cert_blocked_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_fallback_bytes(&self, direction: FallbackDirection, bytes: u64) {
        self.stealth_fallback_bytes_total[direction.index()].fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn record_stealth_fallback_stats(&self, stats: uk_stealth::FallbackRelayStats) {
        self.record_stealth_fallback_bytes(FallbackDirection::ClientToUpstream, stats.c2u_bytes);
        self.record_stealth_fallback_bytes(FallbackDirection::UpstreamToClient, stats.u2c_bytes);
    }

    pub(super) fn record_rejected_handshake(&self) {
        self.rejected_handshakes_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_failed_handshake(&self, reason: HandshakeFailureReason) {
        self.failed_handshakes_total.fetch_add(1, Ordering::Relaxed);
        self.handshake_failures_total[reason.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn begin_handshake(self: &Arc<Self>) -> ActiveMetricGuard {
        self.active_handshakes.fetch_add(1, Ordering::Relaxed);
        ActiveMetricGuard::new(Arc::clone(self), ActiveMetric::Handshake)
    }

    pub(super) fn record_rejected_session(&self) {
        self.rejected_sessions_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn begin_session(self: &Arc<Self>) -> ActiveMetricGuard {
        self.authenticated_sessions_total
            .fetch_add(1, Ordering::Relaxed);
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
        ActiveMetricGuard::new(Arc::clone(self), ActiveMetric::Session)
    }

    pub(super) fn record_flow_open_request(&self, protocol: RelayProtocol) {
        self.flow_open_requests_total[protocol.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_flow_open_failure(
        &self,
        protocol: RelayProtocol,
        failure: FlowOpenFailure,
    ) {
        self.flow_open_failures_total[protocol.index()][failure.index()]
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn begin_flow(self: &Arc<Self>, protocol: RelayProtocol) -> ActiveFlowGuard {
        self.opened_flows_total[protocol.index()].fetch_add(1, Ordering::Relaxed);
        self.active_flows[protocol.index()].fetch_add(1, Ordering::Relaxed);
        ActiveFlowGuard {
            metrics: Arc::clone(self),
            protocol,
        }
    }

    pub(super) fn record_relay_bytes(
        &self,
        protocol: RelayProtocol,
        direction: RelayDirection,
        bytes: usize,
    ) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.relay_bytes_total[protocol.index()][direction.index()]
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub(super) fn render(&self) -> String {
        let mut output = self.render_scalar_metrics();
        self.render_handshake_failure_metrics(&mut output);
        self.render_stealth_fallback_metrics(&mut output);
        self.render_flow_metrics(&mut output);
        output
    }

    #[allow(clippy::too_many_lines)]
    fn render_scalar_metrics(&self) -> String {
        let ready = u8::from(self.is_ready());
        format!(
            concat!(
                "# HELP uncrowned_king_server_ready Whether the relay listener is ready to accept connections.\n",
                "# TYPE uncrowned_king_server_ready gauge\n",
                "uncrowned_king_server_ready {ready}\n",
                "# HELP uncrowned_king_server_security_generation Active TLS, credential, and policy generation.\n",
                "# TYPE uncrowned_king_server_security_generation gauge\n",
                "uncrowned_king_server_security_generation {security_generation}\n",
                "# HELP uncrowned_king_server_config_reload_attempts_total Security config reloads attempted.\n",
                "# TYPE uncrowned_king_server_config_reload_attempts_total counter\n",
                "uncrowned_king_server_config_reload_attempts_total {config_reload_attempts_total}\n",
                "# HELP uncrowned_king_server_config_reload_successes_total Security config reloads applied atomically.\n",
                "# TYPE uncrowned_king_server_config_reload_successes_total counter\n",
                "uncrowned_king_server_config_reload_successes_total {config_reload_successes_total}\n",
                "# HELP uncrowned_king_server_config_reload_failures_total Security config reloads rejected.\n",
                "# TYPE uncrowned_king_server_config_reload_failures_total counter\n",
                "uncrowned_king_server_config_reload_failures_total {config_reload_failures_total}\n",
                "# HELP uncrowned_king_server_accepted_connections_total Accepted TCP and QUIC carrier connections.\n",
                "# TYPE uncrowned_king_server_accepted_connections_total counter\n",
                "uncrowned_king_server_accepted_connections_total {accepted_connections_total}\n",
                "# HELP uncrowned_king_server_rate_limited_connections_total Carrier connections rejected by authentication rate limiting.\n",
                "# TYPE uncrowned_king_server_rate_limited_connections_total counter\n",
                "uncrowned_king_server_rate_limited_connections_total {rate_limited_connections_total}\n",
                "# HELP uncrowned_king_server_rejected_pre_auth_connections_total Incoming connections rejected by pre-authentication concurrency limits.\n",
                "# TYPE uncrowned_king_server_rejected_pre_auth_connections_total counter\n",
                "uncrowned_king_server_rejected_pre_auth_connections_total {rejected_pre_auth_connections_total}\n",
                "# HELP uncrowned_king_server_quic_retries_total Stateless QUIC Retry tokens issued for source address validation.\n",
                "# TYPE uncrowned_king_server_quic_retries_total counter\n",
                "uncrowned_king_server_quic_retries_total {quic_retries_total}\n",
                "# HELP uncrowned_king_server_stealth_fallback_total Connections transparently relayed to stealth fallback_dest.\n",
                "# TYPE uncrowned_king_server_stealth_fallback_total counter\n",
                "uncrowned_king_server_stealth_fallback_total {stealth_fallback_total}\n",
                "# HELP uncrowned_king_server_stealth_active_fallbacks Connections currently relaying to stealth fallback_dest.\n",
                "# TYPE uncrowned_king_server_stealth_active_fallbacks gauge\n",
                "uncrowned_king_server_stealth_active_fallbacks {stealth_active_fallbacks}\n",
                "# HELP uncrowned_king_server_stealth_replay_rejects_total Stealth ClientHello packets rejected by replay protection.\n",
                "# TYPE uncrowned_king_server_stealth_replay_rejects_total counter\n",
                "uncrowned_king_server_stealth_replay_rejects_total {stealth_replay_rejects_total}\n",
                "# HELP uncrowned_king_server_stealth_probe_failures_total Failed background or startup probes to stealth fallback_dest.\n",
                "# TYPE uncrowned_king_server_stealth_probe_failures_total counter\n",
                "uncrowned_king_server_stealth_probe_failures_total {stealth_probe_failures_total}\n",
                "# HELP uncrowned_king_server_stealth_own_cert_spki_conflicts_total Detected own_cert leaf SPKI collisions against stealth fallback_dest.\n",
                "# TYPE uncrowned_king_server_stealth_own_cert_spki_conflicts_total counter\n",
                "uncrowned_king_server_stealth_own_cert_spki_conflicts_total {stealth_own_cert_spki_conflicts_total}\n",
                "# HELP uncrowned_king_server_stealth_own_cert_blocked_connections_total Incoming own_cert connections closed with zero bytes forwarded to fallback_dest.\n",
                "# TYPE uncrowned_king_server_stealth_own_cert_blocked_connections_total counter\n",
                "uncrowned_king_server_stealth_own_cert_blocked_connections_total {stealth_own_cert_blocked_connections_total}\n",
                "# HELP uncrowned_king_server_rejected_handshakes_total Carrier connections rejected by the handshake concurrency limit.\n",
                "# TYPE uncrowned_king_server_rejected_handshakes_total counter\n",
                "uncrowned_king_server_rejected_handshakes_total {rejected_handshakes_total}\n",
                "# HELP uncrowned_king_server_failed_handshakes_total TLS or authentication handshakes that failed.\n",
                "# TYPE uncrowned_king_server_failed_handshakes_total counter\n",
                "uncrowned_king_server_failed_handshakes_total {failed_handshakes_total}\n",
                "# HELP uncrowned_king_server_active_handshakes In-flight TLS and authentication handshakes.\n",
                "# TYPE uncrowned_king_server_active_handshakes gauge\n",
                "uncrowned_king_server_active_handshakes {active_handshakes}\n",
                "# HELP uncrowned_king_server_authenticated_sessions_total Authenticated sessions admitted by the relay.\n",
                "# TYPE uncrowned_king_server_authenticated_sessions_total counter\n",
                "uncrowned_king_server_authenticated_sessions_total {authenticated_sessions_total}\n",
                "# HELP uncrowned_king_server_rejected_sessions_total Authenticated sessions rejected by the session concurrency limit.\n",
                "# TYPE uncrowned_king_server_rejected_sessions_total counter\n",
                "uncrowned_king_server_rejected_sessions_total {rejected_sessions_total}\n",
                "# HELP uncrowned_king_server_active_sessions Authenticated relay sessions currently active.\n",
                "# TYPE uncrowned_king_server_active_sessions gauge\n",
                "uncrowned_king_server_active_sessions {active_sessions}\n",
                "# HELP uncrowned_king_server_global_buffered_bytes Client-to-target bytes currently buffered across all sessions.\n",
                "# TYPE uncrowned_king_server_global_buffered_bytes gauge\n",
                "uncrowned_king_server_global_buffered_bytes {global_buffered_bytes}\n",
                "# HELP uncrowned_king_server_global_buffered_bytes_limit Configured server-wide buffered-byte budget (max_total_buffered_bytes).\n",
                "# TYPE uncrowned_king_server_global_buffered_bytes_limit gauge\n",
                "uncrowned_king_server_global_buffered_bytes_limit {global_buffered_bytes_limit}\n",
                "# HELP uncrowned_king_server_global_active_flows UK flows currently reserved across all sessions.\n",
                "# TYPE uncrowned_king_server_global_active_flows gauge\n",
                "uncrowned_king_server_global_active_flows {global_active_flows}\n",
                "# HELP uncrowned_king_server_global_active_flows_limit Configured server-wide concurrent flow budget (max_total_streams).\n",
                "# TYPE uncrowned_king_server_global_active_flows_limit gauge\n",
                "uncrowned_king_server_global_active_flows_limit {global_active_flows_limit}\n",
            ),
            ready = ready,
            security_generation = self.security_generation.load(Ordering::Acquire),
            config_reload_attempts_total =
                self.config_reload_attempts_total.load(Ordering::Relaxed),
            config_reload_successes_total =
                self.config_reload_successes_total.load(Ordering::Relaxed),
            config_reload_failures_total =
                self.config_reload_failures_total.load(Ordering::Relaxed),
            accepted_connections_total = self.accepted_connections_total.load(Ordering::Relaxed),
            rate_limited_connections_total =
                self.rate_limited_connections_total.load(Ordering::Relaxed),
            rejected_pre_auth_connections_total = self
                .rejected_pre_auth_connections_total
                .load(Ordering::Relaxed),
            quic_retries_total = self.quic_retries_total.load(Ordering::Relaxed),
            stealth_fallback_total = self.stealth_fallback_total.load(Ordering::Relaxed),
            stealth_active_fallbacks = self.stealth_active_fallbacks.load(Ordering::Relaxed),
            stealth_replay_rejects_total =
                self.stealth_replay_rejects_total.load(Ordering::Relaxed),
            stealth_probe_failures_total =
                self.stealth_probe_failures_total.load(Ordering::Relaxed),
            stealth_own_cert_spki_conflicts_total = self
                .stealth_own_cert_spki_conflicts_total
                .load(Ordering::Relaxed),
            stealth_own_cert_blocked_connections_total = self
                .stealth_own_cert_blocked_connections_total
                .load(Ordering::Relaxed),
            rejected_handshakes_total = self.rejected_handshakes_total.load(Ordering::Relaxed),
            failed_handshakes_total = self.failed_handshakes_total.load(Ordering::Relaxed),
            active_handshakes = self.active_handshakes.load(Ordering::Relaxed),
            authenticated_sessions_total =
                self.authenticated_sessions_total.load(Ordering::Relaxed),
            rejected_sessions_total = self.rejected_sessions_total.load(Ordering::Relaxed),
            active_sessions = self.active_sessions.load(Ordering::Relaxed),
            global_buffered_bytes = self.global_buffered_bytes.load(Ordering::Acquire),
            global_buffered_bytes_limit = self.global_buffered_bytes_limit.load(Ordering::Acquire),
            global_active_flows = self.global_active_flows.load(Ordering::Acquire),
            global_active_flows_limit = self.global_active_flows_limit.load(Ordering::Acquire),
        )
    }

    fn render_stealth_fallback_metrics(&self, output: &mut String) {
        output.push_str(
            "# HELP uncrowned_king_server_stealth_fallback_bytes_total Payload bytes transparently relayed to or from stealth fallback_dest.\n\
# TYPE uncrowned_king_server_stealth_fallback_bytes_total counter\n",
        );
        for direction in FallbackDirection::ALL {
            writeln!(
                output,
                "uncrowned_king_server_stealth_fallback_bytes_total{{direction=\"{}\"}} {}",
                direction.label(),
                self.stealth_fallback_bytes_total[direction.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }
    }

    fn render_handshake_failure_metrics(&self, output: &mut String) {
        output.push_str(
            "# HELP uncrowned_king_server_handshake_failures_total Failed TLS or authentication handshakes by bounded reason.\n\
# TYPE uncrowned_king_server_handshake_failures_total counter\n",
        );
        for reason in HandshakeFailureReason::ALL {
            writeln!(
                output,
                "uncrowned_king_server_handshake_failures_total{{reason=\"{}\"}} {}",
                reason.label(),
                self.handshake_failures_total[reason.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }
    }

    fn render_flow_metrics(&self, output: &mut String) {
        output.push_str(
            "# HELP uncrowned_king_server_flow_open_requests_total UK flow open requests received.\n\
# TYPE uncrowned_king_server_flow_open_requests_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            writeln!(
                output,
                "uncrowned_king_server_flow_open_requests_total{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.flow_open_requests_total[protocol.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }

        output.push_str(
            "# HELP uncrowned_king_server_flow_open_failures_total UK flow opens rejected or failed.\n\
# TYPE uncrowned_king_server_flow_open_failures_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            let protocol_index = protocol.index();
            for failure in FlowOpenFailure::ALL {
                writeln!(
                    output,
                    "uncrowned_king_server_flow_open_failures_total{{protocol=\"{}\",reason=\"{}\"}} {}",
                    protocol.label(),
                    failure.label(),
                    self.flow_open_failures_total[protocol_index][failure.index()]
                        .load(Ordering::Relaxed)
                )
                .expect("writing metrics to a String cannot fail");
            }
        }

        output.push_str(
            "# HELP uncrowned_king_server_opened_flows_total UK flows opened successfully.\n\
# TYPE uncrowned_king_server_opened_flows_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            writeln!(
                output,
                "uncrowned_king_server_opened_flows_total{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.opened_flows_total[protocol.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }

        output.push_str(
            "# HELP uncrowned_king_server_active_flows UK flows currently active.\n\
# TYPE uncrowned_king_server_active_flows gauge\n",
        );
        for protocol in RelayProtocol::ALL {
            writeln!(
                output,
                "uncrowned_king_server_active_flows{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.active_flows[protocol.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }

        output.push_str(
            "# HELP uncrowned_king_server_relay_bytes_total Payload bytes relayed after a successful socket or carrier write.\n\
# TYPE uncrowned_king_server_relay_bytes_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            let protocol_index = protocol.index();
            for direction in RelayDirection::ALL {
                writeln!(
                    output,
                    "uncrowned_king_server_relay_bytes_total{{protocol=\"{}\",direction=\"{}\"}} {}",
                    protocol.label(),
                    direction.label(),
                    self.relay_bytes_total[protocol_index][direction.index()]
                        .load(Ordering::Relaxed)
                )
                .expect("writing metrics to a String cannot fail");
            }
        }
    }
}

enum ActiveMetric {
    Handshake,
    Session,
    StealthFallback,
}

pub(super) struct ActiveMetricGuard {
    metrics: Arc<ServerMetrics>,
    metric: ActiveMetric,
}

impl ActiveMetricGuard {
    fn new(metrics: Arc<ServerMetrics>, metric: ActiveMetric) -> Self {
        Self { metrics, metric }
    }
}

impl Drop for ActiveMetricGuard {
    fn drop(&mut self) {
        let gauge = match self.metric {
            ActiveMetric::Handshake => &self.metrics.active_handshakes,
            ActiveMetric::Session => &self.metrics.active_sessions,
            ActiveMetric::StealthFallback => &self.metrics.stealth_active_fallbacks,
        };
        gauge.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub(super) struct ActiveFlowGuard {
    metrics: Arc<ServerMetrics>,
    protocol: RelayProtocol,
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        self.metrics.active_flows[self.protocol.index()].fetch_sub(1, Ordering::Relaxed);
    }
}

fn log_connection_task_result(result: Option<Result<(), tokio::task::JoinError>>) {
    if let Some(Err(err)) = result {
        warn!(event = "server.observability.task_error", error = %err);
    }
}

fn reap_completed_connections(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.try_join_next() {
        log_connection_task_result(Some(joined));
    }
}

fn spawn_observability_connection(
    connections: &mut JoinSet<()>,
    permits: &Arc<Semaphore>,
    mut stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    metrics: &Arc<ServerMetrics>,
) {
    reap_completed_connections(connections);
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        debug!(event = "server.observability.connection_limit", peer = %peer);
        // Drop instead of awaiting shutdown — a slow peer would
        // stall the accept loop.
        drop(stream);
        return;
    };
    let metrics = Arc::clone(metrics);
    connections.spawn(async move {
        let _permit = permit;
        if let Err(err) = serve_connection(&mut stream, &metrics).await {
            debug!(event = "server.observability.request_error", peer = %peer, error = %err);
        }
    });
}

pub(super) async fn serve(
    listener: TcpListener,
    metrics: Arc<ServerMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let listen = match listener.local_addr() {
        Ok(listen) => listen,
        Err(err) => {
            warn!(event = "server.observability.local_addr_error", error = %err);
            return;
        }
    };
    info!(event = "server.observability.listen", listen = %listen);

    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                break;
            }
            accepted = listener.accept() => {
                reap_completed_connections(&mut connections);
                let (stream, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(err) => {
                        warn!(event = "server.observability.accept_error", error = %err);
                        time::sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                };
                spawn_observability_connection(&mut connections, &permits, stream, peer, &metrics);
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                log_connection_task_result(joined);
                reap_completed_connections(&mut connections);
            }
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    info!(event = "server.observability.shutdown");
}

async fn serve_connection<S>(stream: &mut S, metrics: &ServerMetrics) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_probe_connection(stream, || metrics.is_ready(), || metrics.render()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uk_proto::observability::{MAX_REQUEST_HEAD_BYTES, parse_request_line, read_request_head};

    async fn request(metrics: Arc<ServerMetrics>, request: &[u8]) -> String {
        let (mut client, mut server) = tokio::io::duplex(32 * 1024);
        let request = request.to_vec();
        let server_task = tokio::spawn(async move {
            serve_connection(&mut server, &metrics).await.unwrap();
        });
        client.write_all(&request).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        server_task.await.unwrap();
        response
    }

    #[tokio::test]
    async fn serves_liveness_and_readiness() {
        let metrics = Arc::new(ServerMetrics::default());

        let health = request(
            Arc::clone(&metrics),
            b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        let not_ready = request(
            Arc::clone(&metrics),
            b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        metrics.set_ready(true);
        let ready = request(metrics, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

        assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(health.ends_with("ok\n"));
        assert!(not_ready.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(ready.starts_with("HTTP/1.1 200 OK\r\n"));
    }

    #[tokio::test]
    async fn serves_prometheus_metrics() {
        let metrics = Arc::new(ServerMetrics::default());
        metrics.set_ready(true);
        metrics.set_security_generation(1);
        metrics.record_config_reload_success(2);
        metrics.record_config_reload_failure();
        metrics.record_accepted_connection();
        metrics.record_rejected_pre_auth_connection();
        metrics.record_quic_retry();
        metrics.record_rejected_handshake();
        metrics.record_failed_handshake(HandshakeFailureReason::Auth);
        metrics.record_failed_handshake(HandshakeFailureReason::Replay);
        metrics.record_failed_handshake(HandshakeFailureReason::ResourceLimit);
        let handshake = metrics.begin_handshake();
        let session = metrics.begin_session();
        let fallback = metrics.begin_stealth_fallback();
        metrics.record_stealth_fallback();
        metrics.record_stealth_probe_failure();
        metrics.record_stealth_own_cert_spki_conflict();
        metrics.record_stealth_own_cert_blocked_connection();
        metrics.record_stealth_fallback_stats(uk_stealth::FallbackRelayStats {
            c2u_bytes: 77,
            u2c_bytes: 88,
        });
        metrics.record_rejected_session();
        metrics.record_flow_open_request(RelayProtocol::Tcp);
        metrics.record_flow_open_request(RelayProtocol::Udp);
        metrics.record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::TargetUnavailable);
        metrics.record_relay_bytes(RelayProtocol::Tcp, RelayDirection::ClientToTarget, 123);
        let flow = metrics.begin_flow(RelayProtocol::Tcp);
        let (global_buffered, global_flows) = metrics.global_budget_counters();
        metrics.set_global_budget_limits(1024, 16);
        global_buffered.store(300, Ordering::Release);
        global_flows.store(4, Ordering::Release);

        let response = request(
            Arc::clone(&metrics),
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;

        assert!(response.contains("uncrowned_king_server_ready 1\n"));
        assert!(response.contains("uncrowned_king_server_security_generation 2\n"));
        assert!(response.contains("uncrowned_king_server_config_reload_attempts_total 2\n"));
        assert!(response.contains("uncrowned_king_server_config_reload_successes_total 1\n"));
        assert!(response.contains("uncrowned_king_server_config_reload_failures_total 1\n"));
        assert!(response.contains("uncrowned_king_server_accepted_connections_total 1\n"));
        assert!(response.contains("uncrowned_king_server_rejected_pre_auth_connections_total 1\n"));
        assert!(response.contains("uncrowned_king_server_quic_retries_total 1\n"));
        assert!(response.contains("uncrowned_king_server_active_handshakes 1\n"));
        assert!(
            response
                .contains("uncrowned_king_server_handshake_failures_total{reason=\"auth\"} 1\n")
        );
        assert!(
            response
                .contains("uncrowned_king_server_handshake_failures_total{reason=\"replay\"} 1\n")
        );
        assert!(response.contains(
            "uncrowned_king_server_handshake_failures_total{reason=\"resource_limit\"} 1\n"
        ));
        assert!(response.contains("uncrowned_king_server_active_sessions 1\n"));
        assert!(response.contains("uncrowned_king_server_stealth_fallback_total 1\n"));
        assert!(response.contains("uncrowned_king_server_stealth_active_fallbacks 1\n"));
        assert!(response.contains("uncrowned_king_server_stealth_probe_failures_total 1\n"));
        assert!(
            response.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );
        assert!(
            response
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n")
        );
        assert!(response.contains(
            "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"client_to_upstream\"} 77\n"
        ));
        assert!(response.contains(
            "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"upstream_to_client\"} 88\n"
        ));
        assert!(response.contains("uncrowned_king_server_global_buffered_bytes 300\n"));
        assert!(response.contains("uncrowned_king_server_global_buffered_bytes_limit 1024\n"));
        assert!(response.contains("uncrowned_king_server_global_active_flows 4\n"));
        assert!(response.contains("uncrowned_king_server_global_active_flows_limit 16\n"));
        assert!(
            response
                .contains("uncrowned_king_server_flow_open_requests_total{protocol=\"tcp\"} 1\n")
        );
        assert!(response.contains(
            "uncrowned_king_server_flow_open_failures_total{protocol=\"tcp\",reason=\"target_unavailable\"} 1\n"
        ));
        assert!(response.contains("uncrowned_king_server_active_flows{protocol=\"tcp\"} 1\n"));
        assert!(response.contains(
            "uncrowned_king_server_relay_bytes_total{protocol=\"tcp\",direction=\"client_to_target\"} 123\n"
        ));

        drop(handshake);
        drop(session);
        drop(fallback);
        drop(flow);
        let response = request(metrics, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(response.contains("uncrowned_king_server_active_handshakes 0\n"));
        assert!(response.contains("uncrowned_king_server_active_sessions 0\n"));
        assert!(response.contains("uncrowned_king_server_stealth_active_fallbacks 0\n"));
        assert!(response.contains("uncrowned_king_server_active_flows{protocol=\"tcp\"} 0\n"));
    }

    #[tokio::test]
    async fn rejects_unsupported_requests() {
        let metrics = Arc::new(ServerMetrics::default());
        let method = request(
            Arc::clone(&metrics),
            b"POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        let path = request(metrics, b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

        assert!(method.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(path.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn rejects_malformed_request_lines() {
        assert!(parse_request_line(b"GET  /metrics HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request_line(b"GET /metrics\r\n\r\n").is_none());
        assert!(parse_request_line(b"not-http").is_none());
    }

    #[tokio::test]
    async fn rejects_request_heads_at_the_size_limit() {
        let (mut client, mut server) = tokio::io::duplex(MAX_REQUEST_HEAD_BYTES * 2);
        let request = vec![b'a'; MAX_REQUEST_HEAD_BYTES];
        client.write_all(&request).await.unwrap();

        let error = read_request_head(&mut server).await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    fn assert_prometheus_spec_conformance(rendered: &str) {
        let mut seen_families = std::collections::HashSet::new();
        let mut current_family: Option<String> = None;

        for line in rendered.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let family = rest.split_whitespace().next().unwrap();
                assert!(
                    seen_families.insert(family.to_string()),
                    "Metric family {family} declared more than once (interleaved metric family violation)!"
                );
                current_family = Some(family.to_string());
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let family = rest.split_whitespace().next().unwrap();
                assert_eq!(
                    current_family.as_deref(),
                    Some(family),
                    "# TYPE line for {family} does not match active family"
                );
            } else if !line.is_empty() {
                let sample_name = line.split(&['{', ' '][..]).next().unwrap();
                assert_eq!(
                    current_family.as_deref(),
                    Some(sample_name),
                    "Sample {sample_name} does not belong to active metric family {current_family:?}"
                );
            }
        }
        assert!(!seen_families.is_empty(), "No metric families rendered!");
    }

    #[test]
    fn prometheus_metric_families_are_contiguous_and_spec_conformant() {
        let metrics = ServerMetrics::default();
        metrics.set_ready(true);
        metrics.record_flow_open_request(RelayProtocol::Tcp);
        metrics.record_flow_open_request(RelayProtocol::Udp);
        metrics.record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::TargetUnavailable);
        metrics.record_relay_bytes(RelayProtocol::Tcp, RelayDirection::ClientToTarget, 100);
        metrics.record_failed_handshake(HandshakeFailureReason::Auth);
        metrics.record_rate_limited_connection();
        metrics.record_rejected_pre_auth_connection();
        metrics.record_stealth_fallback();
        metrics.record_stealth_probe_failure();
        metrics.record_stealth_own_cert_spki_conflict();
        metrics.record_stealth_own_cert_blocked_connection();
        metrics.record_stealth_fallback_stats(uk_stealth::FallbackRelayStats {
            c2u_bytes: 10,
            u2c_bytes: 20,
        });

        let rendered = metrics.render();
        assert_prometheus_spec_conformance(&rendered);
        assert!(rendered.contains("uncrowned_king_server_rate_limited_connections_total 1\n"));
        assert!(rendered.contains("uncrowned_king_server_rejected_pre_auth_connections_total 1\n"));
        assert!(rendered.contains("uncrowned_king_server_stealth_probe_failures_total 1\n"));
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );
        assert!(
            rendered
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n")
        );
        assert!(rendered.contains(
            "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"client_to_upstream\"} 10\n"
        ));
    }

    #[tokio::test]
    async fn c9_01_observability_spawn_pre_reaps_completed_tasks_without_linear_buildup() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let metrics = Arc::new(ServerMetrics::default());
        let max_conc = 4_usize;
        let permits = Arc::new(Semaphore::new(max_conc));
        let mut connections = JoinSet::new();

        // Simulate a continuous flood of short-lived probe connections without
        // ever calling `connections.join_next().await` (worst-case `select!`
        // producer skew). Pre-reaping must keep `JoinSet::len()` strictly
        // bounded by `max_conc` rather than growing linearly with accept count.
        let total_flood = 96_usize;
        for _ in 0..total_flood {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            spawn_observability_connection(&mut connections, &permits, server, peer, &metrics);
            assert!(
                connections.len() <= max_conc,
                "JoinSet length {} exceeded concurrency bound {max_conc}",
                connections.len()
            );

            client
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));

            // Wait deterministically until the server task releases its permit
            // and finishes its final poll so the next spawn exercises pre-reaping.
            let all_permits = Arc::clone(&permits)
                .acquire_many_owned(u32::try_from(max_conc).unwrap())
                .await
                .unwrap();
            drop(all_permits);
            tokio::task::yield_now().await;
        }

        // Also verify pre-reaping handles abnormally exited (cancelled) tasks cleanly.
        let abort_handle = connections.spawn(std::future::pending::<()>());
        abort_handle.abort();
        tokio::task::yield_now().await;

        reap_completed_connections(&mut connections);
        assert!(
            connections.is_empty(),
            "all completed and cancelled observability tasks must be reaped, remaining={}",
            connections.len()
        );
    }
}
