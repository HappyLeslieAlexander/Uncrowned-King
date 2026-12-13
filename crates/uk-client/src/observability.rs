use std::{
    fmt::Write as _,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time,
};
use tracing::{debug, info, warn};
use uk_proto::observability::{
    ACCEPT_RETRY_DELAY, MAX_OBSERVABILITY_CONNECTIONS as MAX_CONNECTIONS, serve_probe_connection,
};

use crate::session::{EndpointAttemptOutcome, EndpointFailurePhase};

const PROTOCOL_COUNT: usize = 2;
const DIRECTION_COUNT: usize = 2;
const ENDPOINT_FAILURE_COUNT: usize = EndpointFailurePhase::ALL.len();

#[derive(Clone, Copy, Debug)]
pub(crate) enum RelayProtocol {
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

#[derive(Clone, Copy, Debug)]
pub(crate) enum RelayDirection {
    LocalToServer,
    ServerToLocal,
}

impl RelayDirection {
    const ALL: [Self; DIRECTION_COUNT] = [Self::LocalToServer, Self::ServerToLocal];

    const fn index(self) -> usize {
        match self {
            Self::LocalToServer => 0,
            Self::ServerToLocal => 1,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::LocalToServer => "local_to_server",
            Self::ServerToLocal => "server_to_local",
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct ClientMetrics {
    ready: AtomicBool,
    config_generation: AtomicU64,
    config_reload_attempts_total: AtomicU64,
    config_reload_successes_total: AtomicU64,
    config_reload_failures_total: AtomicU64,
    accepted_socks_connections_total: AtomicU64,
    rejected_socks_connections_total: AtomicU64,
    active_socks_connections: AtomicU64,
    session_connect_attempts_total: AtomicU64,
    session_connect_failures_total: AtomicU64,
    endpoint_attempt_successes_total: AtomicU64,
    endpoint_attempt_failures_total: AtomicU64,
    endpoint_failures_total: [AtomicU64; ENDPOINT_FAILURE_COUNT],
    established_sessions_total: AtomicU64,
    active_sessions: AtomicU64,
    draining_sessions: AtomicU64,
    /// Number of currently active sessions that are NOT draining. Maintained
    /// as a single atomic counter so `is_ready()` never suffers a torn read
    /// across `active_sessions` and `draining_sessions`.
    ready_sessions: AtomicU64,
    flow_open_requests_total: [AtomicU64; PROTOCOL_COUNT],
    opened_flows_total: [AtomicU64; PROTOCOL_COUNT],
    active_flows: [AtomicU64; PROTOCOL_COUNT],
    relay_bytes_total: [[AtomicU64; DIRECTION_COUNT]; PROTOCOL_COUNT],
    shutdown_upload_truncated_total: AtomicU64,
    udp_association_queue_full_total: AtomicU64,
}

impl ClientMetrics {
    pub(crate) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && self.ready_sessions.load(Ordering::Acquire) > 0
    }

    pub(crate) fn set_config_generation(&self, generation: u64) {
        self.config_generation.store(generation, Ordering::Release);
    }

    pub(crate) fn record_reload_success(&self, generation: u64) {
        self.config_reload_attempts_total
            .fetch_add(1, Ordering::Relaxed);
        self.config_reload_successes_total
            .fetch_add(1, Ordering::Relaxed);
        self.set_config_generation(generation);
    }

    pub(crate) fn record_reload_failure(&self) {
        self.config_reload_attempts_total
            .fetch_add(1, Ordering::Relaxed);
        self.config_reload_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_accepted_socks_connection(&self) {
        self.accepted_socks_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_rejected_socks_connection(&self) {
        self.rejected_socks_connections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn begin_socks_connection(self: &Arc<Self>) -> ActiveSocksConnectionGuard {
        self.active_socks_connections
            .fetch_add(1, Ordering::Relaxed);
        ActiveSocksConnectionGuard {
            metrics: Arc::clone(self),
        }
    }

    pub(crate) fn record_session_connect_attempt(&self) {
        self.session_connect_attempts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_session_connect_failure(&self) {
        self.session_connect_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_endpoint_attempt(&self, outcome: EndpointAttemptOutcome) {
        match outcome {
            EndpointAttemptOutcome::Succeeded => {
                self.endpoint_attempt_successes_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            EndpointAttemptOutcome::Failed(phase) => {
                self.endpoint_attempt_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                self.endpoint_failures_total[phase.index()].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn record_session_established(&self) {
        self.established_sessions_total
            .fetch_add(1, Ordering::Relaxed);
        self.active_sessions.fetch_add(1, Ordering::Relaxed);
        self.ready_sessions.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn record_session_closed(&self, was_draining: bool) {
        self.active_sessions.fetch_sub(1, Ordering::Relaxed);
        if was_draining {
            self.draining_sessions.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.ready_sessions.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(crate) fn record_session_draining(&self) {
        self.draining_sessions.fetch_add(1, Ordering::Relaxed);
        self.ready_sessions.fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn record_flow_open_request(&self, protocol: RelayProtocol) {
        self.flow_open_requests_total[protocol.index()].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn begin_flow(self: &Arc<Self>, protocol: RelayProtocol) -> ActiveFlowGuard {
        self.opened_flows_total[protocol.index()].fetch_add(1, Ordering::Relaxed);
        self.active_flows[protocol.index()].fetch_add(1, Ordering::Relaxed);
        ActiveFlowGuard {
            metrics: Arc::clone(self),
            protocol,
        }
    }

    pub(crate) fn record_relay_bytes(
        &self,
        protocol: RelayProtocol,
        direction: RelayDirection,
        bytes: usize,
    ) {
        self.relay_bytes_total[protocol.index()][direction.index()]
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_shutdown_upload_truncated(&self) {
        self.shutdown_upload_truncated_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_udp_association_queue_full(&self) {
        self.udp_association_queue_full_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn render(&self) -> String {
        let ready = u8::from(self.is_ready());
        let mut output = format!(
            concat!(
                "# HELP uncrowned_king_client_ready Whether the SOCKS5 listener is ready.\n",
                "# TYPE uncrowned_king_client_ready gauge\n",
                "uncrowned_king_client_ready {ready}\n",
                "# HELP uncrowned_king_client_config_generation Active client config generation.\n",
                "# TYPE uncrowned_king_client_config_generation gauge\n",
                "uncrowned_king_client_config_generation {config_generation}\n",
                "# HELP uncrowned_king_client_config_reload_attempts_total Config reloads attempted.\n",
                "# TYPE uncrowned_king_client_config_reload_attempts_total counter\n",
                "uncrowned_king_client_config_reload_attempts_total {reload_attempts}\n",
                "# HELP uncrowned_king_client_config_reload_successes_total Config reloads applied atomically.\n",
                "# TYPE uncrowned_king_client_config_reload_successes_total counter\n",
                "uncrowned_king_client_config_reload_successes_total {reload_successes}\n",
                "# HELP uncrowned_king_client_config_reload_failures_total Config reloads rejected.\n",
                "# TYPE uncrowned_king_client_config_reload_failures_total counter\n",
                "uncrowned_king_client_config_reload_failures_total {reload_failures}\n",
                "# HELP uncrowned_king_client_socks_connections_total Accepted SOCKS5 connections.\n",
                "# TYPE uncrowned_king_client_socks_connections_total counter\n",
                "uncrowned_king_client_socks_connections_total {accepted_socks}\n",
                "# HELP uncrowned_king_client_rejected_socks_connections_total SOCKS5 connections rejected by the local limit.\n",
                "# TYPE uncrowned_king_client_rejected_socks_connections_total counter\n",
                "uncrowned_king_client_rejected_socks_connections_total {rejected_socks}\n",
                "# HELP uncrowned_king_client_active_socks_connections Active SOCKS5 connections.\n",
                "# TYPE uncrowned_king_client_active_socks_connections gauge\n",
                "uncrowned_king_client_active_socks_connections {active_socks}\n",
                "# HELP uncrowned_king_client_session_connect_attempts_total UK carrier connection attempts.\n",
                "# TYPE uncrowned_king_client_session_connect_attempts_total counter\n",
                "uncrowned_king_client_session_connect_attempts_total {connect_attempts}\n",
                "# HELP uncrowned_king_client_session_connect_failures_total Failed UK carrier connection attempts.\n",
                "# TYPE uncrowned_king_client_session_connect_failures_total counter\n",
                "uncrowned_king_client_session_connect_failures_total {connect_failures}\n",
                "# HELP uncrowned_king_client_established_sessions_total Authenticated UK carrier sessions established.\n",
                "# TYPE uncrowned_king_client_established_sessions_total counter\n",
                "uncrowned_king_client_established_sessions_total {established_sessions}\n",
                "# HELP uncrowned_king_client_active_sessions Active UK carrier sessions.\n",
                "# TYPE uncrowned_king_client_active_sessions gauge\n",
                "uncrowned_king_client_active_sessions {active_sessions}\n",
                "# HELP uncrowned_king_client_draining_sessions Superseded UK carrier sessions draining flows.\n",
                "# TYPE uncrowned_king_client_draining_sessions gauge\n",
                "uncrowned_king_client_draining_sessions {draining_sessions}\n",
                "# HELP uncrowned_king_client_shutdown_upload_truncated_total TCP flows whose upload tail was cut by the shutdown drain deadline.\n",
                "# TYPE uncrowned_king_client_shutdown_upload_truncated_total counter\n",
                "uncrowned_king_client_shutdown_upload_truncated_total {shutdown_upload_truncated}\n",
                "# HELP uncrowned_king_client_udp_association_queue_full_total UDP datagrams dropped because their target's outbound queue was full.\n",
                "# TYPE uncrowned_king_client_udp_association_queue_full_total counter\n",
                "uncrowned_king_client_udp_association_queue_full_total {udp_association_queue_full}\n",
            ),
            ready = ready,
            config_generation = self.config_generation.load(Ordering::Acquire),
            reload_attempts = self.config_reload_attempts_total.load(Ordering::Relaxed),
            reload_successes = self.config_reload_successes_total.load(Ordering::Relaxed),
            reload_failures = self.config_reload_failures_total.load(Ordering::Relaxed),
            accepted_socks = self
                .accepted_socks_connections_total
                .load(Ordering::Relaxed),
            rejected_socks = self
                .rejected_socks_connections_total
                .load(Ordering::Relaxed),
            active_socks = self.active_socks_connections.load(Ordering::Relaxed),
            connect_attempts = self.session_connect_attempts_total.load(Ordering::Relaxed),
            connect_failures = self.session_connect_failures_total.load(Ordering::Relaxed),
            established_sessions = self.established_sessions_total.load(Ordering::Relaxed),
            active_sessions = self.active_sessions.load(Ordering::Relaxed),
            draining_sessions = self.draining_sessions.load(Ordering::Relaxed),
            shutdown_upload_truncated =
                self.shutdown_upload_truncated_total.load(Ordering::Relaxed),
            udp_association_queue_full = self
                .udp_association_queue_full_total
                .load(Ordering::Relaxed),
        );
        self.render_endpoint_metrics(&mut output);
        self.render_flow_metrics(&mut output);
        output
    }

    fn render_endpoint_metrics(&self, output: &mut String) {
        output.push_str(
            "# HELP uncrowned_king_client_endpoint_attempts_total UK server endpoint connection attempts.\n\
# TYPE uncrowned_king_client_endpoint_attempts_total counter\n",
        );
        writeln!(
            output,
            "uncrowned_king_client_endpoint_attempts_total{{outcome=\"success\"}} {}",
            self.endpoint_attempt_successes_total
                .load(Ordering::Relaxed)
        )
        .expect("writing metrics to a String cannot fail");
        writeln!(
            output,
            "uncrowned_king_client_endpoint_attempts_total{{outcome=\"failure\"}} {}",
            self.endpoint_attempt_failures_total.load(Ordering::Relaxed)
        )
        .expect("writing metrics to a String cannot fail");

        output.push_str(
            "# HELP uncrowned_king_client_endpoint_failures_total Failed UK server endpoint attempts by bounded phase.\n\
# TYPE uncrowned_king_client_endpoint_failures_total counter\n",
        );
        for phase in EndpointFailurePhase::ALL {
            writeln!(
                output,
                "uncrowned_king_client_endpoint_failures_total{{phase=\"{}\"}} {}",
                phase.label(),
                self.endpoint_failures_total[phase.index()].load(Ordering::Relaxed)
            )
            .expect("writing metrics to a String cannot fail");
        }
    }

    fn render_flow_metrics(&self, output: &mut String) {
        output.push_str(
            "# HELP uncrowned_king_client_flow_open_requests_total UK flow open requests.\n\
# TYPE uncrowned_king_client_flow_open_requests_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            let _ = writeln!(
                output,
                "uncrowned_king_client_flow_open_requests_total{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.flow_open_requests_total[protocol.index()].load(Ordering::Relaxed)
            );
        }

        output.push_str(
            "# HELP uncrowned_king_client_opened_flows_total UK flows opened successfully.\n\
# TYPE uncrowned_king_client_opened_flows_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            let _ = writeln!(
                output,
                "uncrowned_king_client_opened_flows_total{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.opened_flows_total[protocol.index()].load(Ordering::Relaxed)
            );
        }

        output.push_str(
            "# HELP uncrowned_king_client_active_flows Active UK flows.\n\
# TYPE uncrowned_king_client_active_flows gauge\n",
        );
        for protocol in RelayProtocol::ALL {
            let _ = writeln!(
                output,
                "uncrowned_king_client_active_flows{{protocol=\"{}\"}} {}",
                protocol.label(),
                self.active_flows[protocol.index()].load(Ordering::Relaxed)
            );
        }

        output.push_str(
            "# HELP uncrowned_king_client_relay_bytes_total Payload bytes relayed after a successful write.\n\
# TYPE uncrowned_king_client_relay_bytes_total counter\n",
        );
        for protocol in RelayProtocol::ALL {
            let index = protocol.index();
            for direction in RelayDirection::ALL {
                let _ = writeln!(
                    output,
                    "uncrowned_king_client_relay_bytes_total{{protocol=\"{}\",direction=\"{}\"}} {}",
                    protocol.label(),
                    direction.label(),
                    self.relay_bytes_total[index][direction.index()].load(Ordering::Relaxed)
                );
            }
        }
    }
}

pub(crate) struct ActiveSocksConnectionGuard {
    metrics: Arc<ClientMetrics>,
}

impl Drop for ActiveSocksConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .active_socks_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct ActiveFlowGuard {
    metrics: Arc<ClientMetrics>,
    protocol: RelayProtocol,
}

impl Drop for ActiveFlowGuard {
    fn drop(&mut self) {
        self.metrics.active_flows[self.protocol.index()].fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) async fn serve(
    listener: TcpListener,
    metrics: Arc<ClientMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let listen = match listener.local_addr() {
        Ok(listen) => listen,
        Err(err) => {
            warn!(event = "client.observability.local_addr_error", error = %err);
            return;
        }
    };
    info!(event = "client.observability.listen", listen = %listen);

    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                let _ = changed;
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(err) => {
                        warn!(event = "client.observability.accept_error", error = %err);
                        time::sleep(ACCEPT_RETRY_DELAY).await;
                        continue;
                    }
                };
                spawn_observability_connection(
                    &mut connections,
                    &permits,
                    &metrics,
                    stream,
                    peer,
                )
                .await;
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(err)) = joined {
                    warn!(event = "client.observability.task_error", error = %err);
                }
                reap_completed_connections(&mut connections);
            }
        }
    }

    connections.abort_all();
    while connections.join_next().await.is_some() {}
    info!(event = "client.observability.shutdown");
}

async fn spawn_observability_connection(
    connections: &mut JoinSet<()>,
    permits: &Arc<Semaphore>,
    metrics: &Arc<ClientMetrics>,
    mut stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
) {
    // Reap completed tasks before acquiring a slot or spawning so sustained
    // short-lived probe churn cannot accumulate zombie JoinSet entries if
    // `listener.accept()` repeatedly outruns `connections.join_next()`.
    reap_completed_connections(connections);
    let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
        debug!(event = "client.observability.connection_limit", peer = %peer);
        let _ = stream.shutdown().await;
        return;
    };
    let metrics = Arc::clone(metrics);
    connections.spawn(async move {
        let _permit = permit;
        if let Err(err) = serve_connection(&mut stream, &metrics).await {
            debug!(event = "client.observability.request_error", peer = %peer, error = %err);
        }
    });
}

fn reap_completed_connections(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.try_join_next() {
        if let Err(err) = joined {
            warn!(event = "client.observability.task_error", error = %err);
        }
    }
}

async fn serve_connection<S>(stream: &mut S, metrics: &ClientMetrics) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    serve_probe_connection(stream, || metrics.is_ready(), || metrics.render()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn renders_bounded_client_metrics() {
        let metrics = Arc::new(ClientMetrics::default());
        metrics.set_ready(true);
        metrics.record_reload_success(2);
        metrics.record_session_connect_attempt();
        metrics.record_session_connect_failure();
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Failed(EndpointFailurePhase::Tls));
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Failed(
            EndpointFailurePhase::FallbackDetected,
        ));
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Succeeded);
        metrics.record_session_established();
        metrics.record_session_established();
        metrics.record_session_draining();
        let _flow = metrics.begin_flow(RelayProtocol::Tcp);
        metrics.record_relay_bytes(RelayProtocol::Tcp, RelayDirection::LocalToServer, 42);

        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_client_ready 1\n"));
        assert!(rendered.contains("uncrowned_king_client_config_generation 2\n"));
        assert!(rendered.contains("uncrowned_king_client_session_connect_attempts_total 1\n"));
        assert!(rendered.contains("uncrowned_king_client_session_connect_failures_total 1\n"));
        assert!(
            rendered
                .contains("uncrowned_king_client_endpoint_attempts_total{outcome=\"success\"} 1\n")
        );
        assert!(
            rendered
                .contains("uncrowned_king_client_endpoint_attempts_total{outcome=\"failure\"} 2\n")
        );
        assert!(
            rendered.contains("uncrowned_king_client_endpoint_failures_total{phase=\"tls\"} 1\n")
        );
        assert!(rendered.contains(
            "uncrowned_king_client_endpoint_failures_total{phase=\"fallback_detected\"} 1\n"
        ));
        assert!(rendered.contains("uncrowned_king_client_active_sessions 2\n"));
        assert!(rendered.contains("uncrowned_king_client_draining_sessions 1\n"));
        assert!(rendered.contains(
            "uncrowned_king_client_relay_bytes_total{protocol=\"tcp\",direction=\"local_to_server\"} 42\n"
        ));
    }

    #[tokio::test]
    async fn serves_health_readiness_and_metrics() {
        let metrics = Arc::new(ClientMetrics::default());
        assert!(request(&metrics, "/healthz").await.contains("200 OK"));
        assert!(
            request(&metrics, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );
        metrics.set_ready(true);
        assert!(
            request(&metrics, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );
        metrics.record_session_established();
        assert!(request(&metrics, "/readyz").await.contains("200 OK"));
        assert!(
            request(&metrics, "/metrics")
                .await
                .contains("uncrowned_king_client_ready 1\n")
        );
        metrics.record_session_closed(false);
        assert!(
            request(&metrics, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );
    }

    #[tokio::test]
    async fn readiness_is_false_when_all_active_sessions_are_draining() {
        let metrics = Arc::new(ClientMetrics::default());
        metrics.set_ready(true);
        metrics.record_session_established();
        assert!(metrics.is_ready());
        assert!(request(&metrics, "/readyz").await.contains("200 OK"));

        // When the only active session transitions to draining, no non-draining
        // carrier remains available for new flows, so /readyz must return 503.
        metrics.record_session_draining();
        assert!(!metrics.is_ready());
        assert!(
            request(&metrics, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );
        assert!(metrics.render().contains("uncrowned_king_client_ready 0\n"));

        // Establishing a replacement live session restores readiness immediately.
        metrics.record_session_established();
        assert!(metrics.is_ready());
        assert!(request(&metrics, "/readyz").await.contains("200 OK"));

        // Closing the drained session keeps readiness healthy via the replacement.
        metrics.record_session_closed(true);
        assert!(metrics.is_ready());
        assert!(request(&metrics, "/readyz").await.contains("200 OK"));

        // Draining the replacement drops readiness back to 503 immediately and
        // closing it afterwards (with `was_draining = true`) keeps readiness
        // false without touching `ready_sessions` or causing a torn read.
        metrics.record_session_draining();
        assert!(!metrics.is_ready());
        metrics.record_session_closed(true);
        assert!(!metrics.is_ready());
        assert!(
            request(&metrics, "/readyz")
                .await
                .contains("503 Service Unavailable")
        );

        // Non-draining close decrements `ready_sessions` directly.
        metrics.record_session_established();
        metrics.record_session_established();
        metrics.record_session_draining();
        assert!(metrics.is_ready());
        metrics.record_session_closed(false);
        assert!(!metrics.is_ready());
        metrics.record_session_closed(true);
        assert!(!metrics.is_ready());
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_client_active_sessions 0\n"));
        assert!(rendered.contains("uncrowned_king_client_draining_sessions 0\n"));
        assert!(rendered.contains("uncrowned_king_client_ready 0\n"));
    }

    async fn request(metrics: &Arc<ClientMetrics>, path: &str) -> String {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let metrics = Arc::clone(metrics);
        let task = tokio::spawn(async move { serve_connection(&mut server, &metrics).await });
        client
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        task.await.unwrap().unwrap();
        response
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
        let metrics = ClientMetrics::default();
        metrics.set_ready(true);
        metrics.record_reload_success(1);
        metrics.record_session_connect_attempt();
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Succeeded);
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Failed(EndpointFailurePhase::Tls));
        metrics.record_endpoint_attempt(EndpointAttemptOutcome::Failed(
            EndpointFailurePhase::FallbackDetected,
        ));
        metrics.record_flow_open_request(RelayProtocol::Tcp);
        metrics.record_flow_open_request(RelayProtocol::Udp);
        metrics.record_relay_bytes(RelayProtocol::Tcp, RelayDirection::LocalToServer, 42);

        let rendered = metrics.render();
        assert_prometheus_spec_conformance(&rendered);
    }

    #[test]
    fn endpoint_failure_phase_all_indices_and_labels_are_unique_and_dense() {
        let mut seen_labels = std::collections::HashSet::new();
        for (expected_idx, phase) in EndpointFailurePhase::ALL.iter().enumerate() {
            assert_eq!(phase.index(), expected_idx);
            assert!(!phase.label().is_empty());
            assert!(seen_labels.insert(phase.label()));
        }
        assert!(seen_labels.contains("fallback_detected"));
    }

    #[tokio::test]
    async fn c9_01_spawn_observability_connection_pre_reaps_completed_tasks_under_churn() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let metrics = Arc::new(ClientMetrics::default());
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut connections = JoinSet::new();

        for idx in 0..64 {
            let client = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            let (server, peer) = listener.accept().await.unwrap();
            drop(client);

            spawn_observability_connection(&mut connections, &permits, &metrics, server, peer)
                .await;
            assert!(
                connections.len() <= MAX_CONNECTIONS,
                "observability JoinSet grew past MAX_CONNECTIONS ({MAX_CONNECTIONS}) at iteration {idx}: {}",
                connections.len()
            );

            let deadline = time::Instant::now() + std::time::Duration::from_secs(2);
            while permits.available_permits() < MAX_CONNECTIONS {
                assert!(time::Instant::now() < deadline);
                tokio::task::yield_now().await;
            }
            tokio::task::yield_now().await;
        }
        reap_completed_connections(&mut connections);
        assert_eq!(
            connections.len(),
            0,
            "all completed observability tasks must be reaped without awaiting join_next"
        );
    }
}
