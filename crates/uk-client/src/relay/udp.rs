use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    io::AsyncReadExt,
    net::UdpSocket,
    sync::{mpsc, watch},
    task::JoinSet,
    time,
};
use tracing::{debug, warn};
use uk_proto::{
    FIRST_CLIENT_FLOW_ID, Frame, FrameType, Target, UDP_CLOSE_ERROR, UDP_CLOSE_NORMAL, UdpClose,
    is_client_initiated_flow_id,
};

use super::carrier::{
    is_cancelled_carrier_write_error, sleep_until_optional_deadline, validate_flow_status,
};
use super::context::{
    AnyError, BufferedFlowFrame, ClientFlow, ClientFlowRoute, ClientSessionBufferControl,
    FlowProtocol, FlowRouteState, LocalSocksStream, OpenOutcome, ShutdownSignal,
    UDP_ASSOCIATION_BUFFER_SIZE, UDP_SEND_ATTEMPTS, wait_for_shutdown_signal,
};
use super::session_manager::{ClientSession, ClientSessionManager, UdpDatagramTooLargeError};
use crate::{
    observability::{ClientMetrics, RelayDirection, RelayProtocol},
    socks5,
};

/// Per-target outbound queue depth.
///
/// One worker per target owns the flow to that target, so a datagram to a
/// healthy target is never queued behind a target whose open or carrier
/// write is stalled. The queue is bounded: UDP is best-effort, and overflow
/// drops (counted by `uncrowned_king_client_udp_association_queue_full_total`)
/// rather than growing memory.
pub(crate) const UDP_TARGET_QUEUE_CAPACITY: usize = 8;

/// Hard upper bound on distinct target workers tracked concurrently by a single
/// SOCKS5 `UDP ASSOCIATE` session.
///
/// Prevents a single SOCKS5 connection from spawning unbounded worker tasks or
/// leaking `senders` map entries when spraying datagrams to distinct targets.
pub(crate) const MAX_UDP_ASSOCIATION_TARGETS: usize = 256;

/// Upper bound on how long association teardown waits for workers to close
/// their flows cleanly before aborting stragglers. Worker waits are already
/// internally bounded (open timeout, carrier write timeout); this is the
/// belt-and-braces bound for the control-EOF path, which has no outer
/// shutdown budget.
const UDP_WORKER_JOIN_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct UdpAssociation {
    pub(crate) socket: Arc<UdpSocket>,
    pub(crate) idle_timeout: Option<Duration>,
    pub(crate) client_endpoint: UdpClientEndpoint,
    /// Feed side of each target's bounded outbound queue.
    pub(crate) senders: HashMap<Target, mpsc::Sender<Bytes>>,
    /// Hard cap on concurrent target workers for this association.
    pub(crate) max_targets: usize,
    /// One worker per seen target; each worker owns that target's UK flow and
    /// its inbound relay task, returning its target key on exit for immediate
    /// `senders` cleanup.
    workers: JoinSet<Target>,
    /// Fires when the association ends (listener shutdown or SOCKS control
    /// disconnect), carrying the bounded close-write deadline so workers
    /// cancel in-flight opens and send best-effort `UDP_CLOSE` without
    /// outliving shutdown or poisoning healthy shared carriers.
    closed_tx: watch::Sender<ShutdownSignal>,
    pub(crate) metrics: Arc<ClientMetrics>,
}

#[derive(Debug, Clone)]
pub(crate) struct UdpClientEndpoint {
    pub(crate) requested: socks5::SocksEndpoint,
    /// Source IP of the SOCKS control connection that created this association.
    ///
    /// RFC 1928 lets a client that does not yet know the source address it will
    /// send UDP from advertise all zeros, and virtually every client does. The
    /// association socket is bound to the SOCKS listener's IP rather than
    /// loopback, so without this the first datagram from *any* host that can
    /// reach the bound port would be "learned" as the client and would then
    /// relay UDP under the real client's credentials.
    pub(crate) control_peer_ip: IpAddr,
    pub(crate) learned: Option<SocketAddr>,
}

#[derive(Clone)]
pub(crate) struct UdpAssociationFlow {
    pub(crate) id: u64,
    pub(crate) session: Arc<ClientSession>,
    /// Shared with the inbound relay task so datagrams from the server keep
    /// the flow's idle deadline fresh without a cross-task event channel.
    pub(crate) activity: Arc<StdMutex<time::Instant>>,
}

pub(crate) async fn deliver_inbound_udp_datagram(
    session: &ClientSession,
    flow_id: u64,
    payload: Bytes,
) {
    let mut flows = session.flows.lock().await;
    if !route_inbound_datagram(
        flow_id,
        payload,
        &mut flows,
        session.session_buffer.clone(),
        session.max_buffered_bytes_per_flow,
        session.max_buffered_bytes_per_session,
    ) {
        debug!(event = "client.datagram.dropped", flow_id);
    }
}

/// Routes an inbound UDP datagram to its open flow queue without ever mutating
/// the flow table. Datagrams arriving while a flow is still opening (before the
/// reliable stream `UDP_DATA(empty)` acknowledgement completes) are silently
/// dropped so unordered QUIC datagrams can never disrupt or spoof `UDP_OPEN`.
/// Returns `true` when the payload was enqueued.
pub(crate) fn route_inbound_datagram(
    flow_id: u64,
    payload: Bytes,
    flows: &mut HashMap<u64, ClientFlowRoute>,
    session_buffer: ClientSessionBufferControl,
    flow_byte_limit: usize,
    session_byte_limit: usize,
) -> bool {
    if !is_client_initiated_flow_id(flow_id) {
        return false;
    }
    let Some(route) = flows.get(&flow_id) else {
        return false;
    };
    if !matches!(route.protocol, FlowProtocol::Udp) || route.state != FlowRouteState::Open {
        return false;
    }
    let Ok(frame) = Frame::new(FrameType::UdpData, 0, flow_id, payload) else {
        return false;
    };
    let Ok(buffered_frame) = BufferedFlowFrame::new(
        frame,
        route.flow_buffer.clone(),
        session_buffer,
        flow_byte_limit,
        session_byte_limit,
    ) else {
        return false;
    };
    route.sender.try_send(buffered_frame).is_ok()
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn relay_udp_association(
    mut local: LocalSocksStream,
    sessions: Arc<ClientSessionManager>,
    client_endpoint: socks5::SocksEndpoint,
    mut shutdown_rx: watch::Receiver<ShutdownSignal>,
) -> Result<(), AnyError> {
    if shutdown_rx.borrow().is_shutting_down() {
        return Ok(());
    }
    if local.is_unix() {
        warn!(
            event = "socks5.udp_associate.rejected_unix_socket",
            "rejecting SOCKS5 UDP ASSOCIATE on Unix domain socket listener to preserve 0600 local-user isolation"
        );
        socks5::send_reply(&mut local, socks5::Reply::CommandNotSupported).await?;
        return Ok(());
    }

    let supports_udp_relay = tokio::select! {
        result = sessions.supports_udp_relay() => result,
        _ = wait_for_shutdown_signal(&mut shutdown_rx) => {
            return Ok(());
        }
    };
    match supports_udp_relay {
        Ok(true) => {}
        Ok(false) => {
            // The server does not offer UDP relay at all, which is exactly what
            // `CommandNotSupported` (0x07) means; 0x01 would invite the client
            // to retry the same unsupported command.
            socks5::send_reply(&mut local, socks5::Reply::CommandNotSupported).await?;
            return Ok(());
        }
        Err(err) => {
            let _ = socks5::send_reply(&mut local, socks5::Reply::GeneralFailure).await;
            return Err(err);
        }
    }

    // The association is only ever usable by the host that opened this control
    // connection, so pin the accepted datagram source to its IP.
    let (control_peer_ip, control_local_addr) = local.udp_control_addrs()?;
    let bind_addr = udp_association_bind_addr(control_local_addr);
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    let bound_endpoint = socks5::SocksEndpoint::from(socket.local_addr()?);
    socks5::send_reply_with_endpoint(&mut local, socks5::Reply::Succeeded, &bound_endpoint).await?;

    let metrics = Arc::clone(&sessions.metrics);
    let mut association = UdpAssociation::new(
        socket,
        sessions.udp_flow_idle_timeout(),
        client_endpoint,
        control_peer_ip,
        metrics,
    );
    let mut udp_buf = vec![0_u8; UDP_ASSOCIATION_BUFFER_SIZE].into_boxed_slice();
    let mut tcp_buf = [0_u8; 1];
    let mut termination_error = None;
    let mut shutdown_deadline = None;

    loop {
        if let ShutdownSignal::ShuttingDown(deadline) = *shutdown_rx.borrow() {
            shutdown_deadline = deadline;
            break;
        }
        tokio::select! {
            signal = wait_for_shutdown_signal(&mut shutdown_rx) => {
                shutdown_deadline = signal.flatten();
                break;
            }
            read = local.read(&mut tcp_buf) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {
                        debug!(event = "socks5.udp_associate.control_data_ignored");
                    }
                    Err(err) => {
                        debug!(event = "socks5.udp_associate.control_read_error", error = %err);
                        termination_error = Some(err.into());
                        break;
                    }
                }
            }
            received = association.socket.recv_from(udp_buf.as_mut()) => {
                match received {
                    Ok((read, peer)) => {
                        // Never awaits worker progress: the per-target queues
                        // accept or drop, so one slow target cannot stall the
                        // association's receive loop.
                        match association
                            .handle_local_udp_datagram(peer, &udp_buf[..read], &sessions)
                            .await
                        {
                            Ok(()) => {}
                            Err(err) => {
                                termination_error = Some(err);
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        debug!(event = "socks5.udp.recv_error", error = %err);
                    }
                }
            }
            joined = association.workers.join_next(), if !association.workers.is_empty() => {
                match joined {
                    Some(Ok(ended_target)) => association.reap_ended_worker(&ended_target),
                    Some(Err(err)) => {
                        warn!(
                            event = "socks5.udp_associate.worker_task_error",
                            error = %err
                        );
                    }
                    None => {}
                }
                association.reap_finished_workers();
            }
        }
    }

    association
        .close_until_watching_shutdown(shutdown_deadline, &mut shutdown_rx)
        .await;
    if let Some(err) = termination_error {
        Err(err)
    } else {
        Ok(())
    }
}

impl UdpAssociation {
    pub(crate) fn new(
        socket: Arc<UdpSocket>,
        idle_timeout: Option<Duration>,
        client_endpoint: socks5::SocksEndpoint,
        control_peer_ip: IpAddr,
        metrics: Arc<ClientMetrics>,
    ) -> Self {
        let (closed_tx, _) = watch::channel(ShutdownSignal::Running);
        Self {
            socket,
            idle_timeout,
            client_endpoint: UdpClientEndpoint::new(client_endpoint, control_peer_ip),
            senders: HashMap::new(),
            max_targets: MAX_UDP_ASSOCIATION_TARGETS,
            workers: JoinSet::new(),
            closed_tx,
            metrics,
        }
    }

    pub(crate) fn reap_ended_worker(&mut self, target: &Target) {
        if self
            .senders
            .get(target)
            .is_some_and(mpsc::Sender::is_closed)
        {
            self.senders.remove(target);
        }
    }

    /// Non-blockingly drains all already-completed target worker tasks from
    /// `self.workers` and prunes their closed `self.senders` entries so high-
    /// rate datagram churn cannot accumulate unreaped `JoinHandle`s in RAM.
    pub(crate) fn reap_finished_workers(&mut self) {
        while let Some(joined) = self.workers.try_join_next() {
            match joined {
                Ok(ended_target) => self.reap_ended_worker(&ended_target),
                Err(err) => {
                    warn!(
                        event = "socks5.udp_associate.worker_task_error",
                        error = %err
                    );
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn worker_count(&self) -> usize {
        self.workers.len()
    }

    pub(crate) fn update_max_targets(&mut self, session_max_udp_flows: u64) {
        let cap = usize::try_from(session_max_udp_flows)
            .unwrap_or(MAX_UDP_ASSOCIATION_TARGETS)
            .clamp(1, MAX_UDP_ASSOCIATION_TARGETS);
        self.max_targets = cap;
    }

    /// Validates, screens and enqueues one datagram from the SOCKS client.
    ///
    /// Every await here is bounded and never touches a target's flow: the
    /// only suspension point is the (pool-only, non-dialling) live-session
    /// lookup used for the size screen, so datagram handling cannot be held
    /// up by a slow open or carrier write elsewhere.
    pub(crate) async fn handle_local_udp_datagram(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        sessions: &Arc<ClientSessionManager>,
    ) -> Result<(), AnyError> {
        if !self.client_endpoint.permits(peer) {
            debug!(event = "socks5.udp_associate.peer_ignored", peer = %peer);
            return Ok(());
        }

        let datagram = match socks5::decode_udp_datagram(packet) {
            Ok(datagram) => datagram,
            Err(err) => {
                debug!(event = "socks5.udp.datagram.invalid", error = %err);
                return Ok(());
            }
        };

        // Lock the learned client endpoint only after a valid SOCKS5 UDP header
        // decodes cleanly so a stray/malformed datagram from another port on
        // `control_peer_ip` cannot permanently lock out the real client port.
        self.client_endpoint.learn(peer);

        // Size screen against any live session (pool-only lookup, no dial).
        // With no live carrier the screen is skipped rather than the datagram
        // dropped: the worker re-dials on demand and re-checks the size
        // precisely against the session it actually opens, which is also what
        // recovers an association whose carrier died.
        if let Some(session) = sessions.first_live_session().await {
            self.update_max_targets(session.max_udp_flows);
            let max_payload_len = session.max_udp_payload_len_for(FIRST_CLIENT_FLOW_ID);
            if udp_payload_exceeds_frame_limit(datagram.payload.len(), max_payload_len) {
                warn_oversized_udp_datagram(
                    &datagram.target,
                    datagram.payload.len(),
                    max_payload_len,
                );
                return Ok(());
            }
        }

        self.enqueue_datagram(&datagram.target, datagram.payload, sessions);
        Ok(())
    }

    /// Hands the datagram to its target's worker, spawning the worker (and
    /// its bounded queue) on first sight of the target.
    ///
    /// Workers exit by design (idle timeout, open rejection, server `UDP_CLOSE`,
    /// inbound termination) and drop their queue receiver; a closed sender here
    /// means the worker for this target has ended, so it is evicted and replaced
    /// before delivering. Total distinct concurrent targets are bounded by
    /// `self.max_targets`.
    pub(crate) fn enqueue_datagram(
        &mut self,
        target: &Target,
        payload: Bytes,
        sessions: &Arc<ClientSessionManager>,
    ) {
        self.reap_finished_workers();
        if let Some(sender) = self.senders.get(target) {
            if sender.is_closed() {
                debug!(
                    event = "socks5.udp_associate.worker_ended",
                    target = %target.log_safe()
                );
                self.senders.remove(target);
            } else {
                try_enqueue_datagram(sender, target, payload, &self.metrics);
                return;
            }
        }
        if self.senders.len() >= self.max_targets {
            self.senders.retain(|_, sender| !sender.is_closed());
            if self.senders.len() >= self.max_targets {
                self.metrics.record_udp_association_queue_full();
                warn!(
                    event = "socks5.udp_associate.target_limit",
                    target = %target.log_safe(),
                    max_targets = self.max_targets
                );
                return;
            }
        }
        if let Some(sender) = self.spawn_target_worker(target, sessions) {
            try_enqueue_datagram(&sender, target, payload, &self.metrics);
            self.senders.insert(target.clone(), sender);
        }
        // No worker could be spawned (no learned client endpoint yet): drop.
    }

    fn spawn_target_worker(
        &mut self,
        target: &Target,
        sessions: &Arc<ClientSessionManager>,
    ) -> Option<mpsc::Sender<Bytes>> {
        // The learned endpoint is fixed by the first accepted datagram, which
        // is what spawned this worker, so it is always known here in practice.
        let client_endpoint = self.client_endpoint.learned()?;
        let (tx, rx) = mpsc::channel(UDP_TARGET_QUEUE_CAPACITY);
        self.workers.spawn(udp_target_worker(
            target.clone(),
            rx,
            Arc::clone(sessions),
            Arc::clone(&self.socket),
            client_endpoint,
            self.idle_timeout,
            self.closed_tx.subscribe(),
        ));
        Some(tx)
    }

    #[cfg(test)]
    pub(crate) fn accept_client_endpoint(&mut self, peer: SocketAddr) -> bool {
        self.client_endpoint.accepts(peer)
    }

    /// Stops every worker, letting each close its own flow, and drops the
    /// queue feeds. Bounded: stragglers are aborted rather than awaited
    /// forever, and the listener's drain budget still applies above this.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn close(&mut self) {
        self.close_until(None).await;
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn close_until(&mut self, shutdown_deadline: Option<time::Instant>) {
        let now = time::Instant::now();
        let base_join_deadline = now.checked_add(UDP_WORKER_JOIN_TIMEOUT);
        let (join_deadline, close_write_deadline) =
            compute_worker_close_deadlines(now, base_join_deadline, shutdown_deadline);
        let _ = self
            .closed_tx
            .send(ShutdownSignal::ShuttingDown(close_write_deadline));
        self.senders.clear();
        let timed_out = if let Some(deadline) = join_deadline {
            let join_timeout = deadline.saturating_duration_since(time::Instant::now());
            if join_timeout.is_zero() {
                !self.workers.is_empty()
            } else {
                time::timeout(join_timeout, async {
                    while self.workers.join_next().await.is_some() {}
                })
                .await
                .is_err()
            }
        } else {
            while self.workers.join_next().await.is_some() {}
            false
        };
        if timed_out {
            self.workers.abort_all();
            while self.workers.join_next().await.is_some() {}
        }
    }

    /// Stops every worker while merging any already-broadcast or late-arriving
    /// listener `shutdown_rx` deadline into both the join budget and workers'
    /// `UDP_CLOSE` sub-budget (so a simultaneous control-TCP EOF or a late
    /// `SIGTERM` during control-EOF teardown never falls back to 10s).
    pub(crate) async fn close_until_watching_shutdown(
        &mut self,
        mut shutdown_deadline: Option<time::Instant>,
        shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    ) {
        if let ShutdownSignal::ShuttingDown(Some(deadline)) = *shutdown_rx.borrow_and_update() {
            shutdown_deadline =
                Some(shutdown_deadline.map_or(deadline, |current| current.min(deadline)));
        }
        let now = time::Instant::now();
        let base_join_deadline = now.checked_add(UDP_WORKER_JOIN_TIMEOUT);
        let (mut join_deadline, mut close_write_deadline) =
            compute_worker_close_deadlines(now, base_join_deadline, shutdown_deadline);
        let _ = self
            .closed_tx
            .send(ShutdownSignal::ShuttingDown(close_write_deadline));
        self.senders.clear();
        let mut watch_open = true;
        let mut timed_out = false;
        while !self.workers.is_empty() {
            if matches!(
                join_deadline,
                Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
            ) {
                timed_out = true;
                break;
            }
            tokio::select! {
                joined = self.workers.join_next() => {
                    if joined.is_none() {
                        break;
                    }
                }
                () = sleep_until_optional_deadline(join_deadline) => {
                    timed_out = true;
                    break;
                }
                changed = shutdown_rx.changed(), if watch_open => {
                    if changed.is_err() {
                        watch_open = false;
                        continue;
                    }
                    if let ShutdownSignal::ShuttingDown(Some(deadline)) =
                        *shutdown_rx.borrow_and_update()
                    {
                        shutdown_deadline = Some(
                            shutdown_deadline.map_or(deadline, |current| current.min(deadline)),
                        );
                        let (next_join, next_close_write) = compute_worker_close_deadlines(
                            time::Instant::now(),
                            base_join_deadline,
                            shutdown_deadline,
                        );
                        join_deadline = match (join_deadline, next_join) {
                            (Some(current), Some(next)) => Some(current.min(next)),
                            (current, next) => current.or(next),
                        };
                        let tightened_close_write = match (close_write_deadline, next_close_write) {
                            (Some(current), Some(next)) => Some(current.min(next)),
                            (current, next) => current.or(next),
                        };
                        if tightened_close_write != close_write_deadline {
                            close_write_deadline = tightened_close_write;
                            let _ = self
                                .closed_tx
                                .send(ShutdownSignal::ShuttingDown(close_write_deadline));
                        }
                    }
                }
            }
        }
        if timed_out {
            self.workers.abort_all();
            while self.workers.join_next().await.is_some() {}
        }
    }
}

fn compute_worker_close_deadlines(
    now: time::Instant,
    base_join_deadline: Option<time::Instant>,
    shutdown_deadline: Option<time::Instant>,
) -> (Option<time::Instant>, Option<time::Instant>) {
    let join_deadline = match (base_join_deadline, shutdown_deadline) {
        (Some(base), Some(shutdown)) => Some(base.min(shutdown)),
        (Some(base), None) => Some(base),
        (None, Some(shutdown)) => Some(shutdown),
        (None, None) => None,
    };
    // Bound worker `UDP_CLOSE` writes to a strict sub-budget inside
    // `join_deadline` so workers yield cleanly before `abort_all()`, leaving
    // headroom for `remove_flow()` and `inbound.join_next()` without
    // poisoning a busy healthy shared carrier via `WriteInFlightGuard`.
    let close_write_deadline = join_deadline.and_then(|deadline| {
        let remaining = deadline.saturating_duration_since(now);
        now.checked_add(udp_close_write_budget(remaining))
            .map(|sub| sub.min(deadline))
    });
    (join_deadline, close_write_deadline)
}

/// Reserves tail time inside the UDP worker join budget so best-effort
/// `UDP_CLOSE` writes time out before `close_until` reaches `abort_all()`,
/// allowing workers to finish `remove_flow()` and `inbound.join_next()`
/// cleanly without poisoning a healthy shared carrier.
pub(crate) fn udp_close_write_budget(join_timeout: Duration) -> Duration {
    const TAIL_RESERVE: Duration = Duration::from_millis(100);
    if join_timeout > TAIL_RESERVE.saturating_mul(2) {
        join_timeout.saturating_sub(TAIL_RESERVE)
    } else {
        join_timeout / 2
    }
}

/// Enqueues one datagram into a target's bounded queue, counting a drop when
/// the queue is full.
///
/// Returns whether the datagram was accepted.
pub(crate) fn try_enqueue_datagram(
    sender: &mpsc::Sender<Bytes>,
    target: &Target,
    payload: Bytes,
    metrics: &ClientMetrics,
) -> bool {
    if sender.try_send(payload).is_ok() {
        return true;
    }
    metrics.record_udp_association_queue_full();
    warn!(event = "socks5.udp_associate.queue_full", target = %target.log_safe());
    false
}

/// What happened to a datagram inside a target worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpWorkerSend {
    Sent,
    Dropped,
    Cancelled,
}

/// Owns one target's UK flow: opens it on demand, sends every queued
/// datagram, keeps the inbound relay task, and closes the flow on idle,
/// inbound termination or association shutdown.
#[allow(clippy::too_many_lines)]
async fn udp_target_worker(
    target: Target,
    mut queue: mpsc::Receiver<Bytes>,
    sessions: Arc<ClientSessionManager>,
    socket: Arc<UdpSocket>,
    client_endpoint: SocketAddr,
    idle_timeout: Option<Duration>,
    mut cancel: watch::Receiver<ShutdownSignal>,
) -> Target {
    let mut current: Option<UdpAssociationFlow> = None;
    let mut inbound = JoinSet::new();
    let mut idle_interval = udp_idle_interval(idle_timeout);
    loop {
        tokio::select! {
            _ = wait_for_shutdown_signal(&mut cancel) => {
                break;
            }
            payload = queue.recv() => {
                let Some(payload) = payload else {
                    // Association dropped the feed: nothing can arrive again.
                    break;
                };
                let mut worker = UdpTargetWorker {
                    target: &target,
                    current: &mut current,
                    inbound: &mut inbound,
                    sessions: &sessions,
                    socket: &socket,
                    client_endpoint,
                    cancel: &mut cancel,
                };
                match send_datagram_with_attempts(&mut worker, payload).await {
                    UdpWorkerSend::Cancelled => break,
                    UdpWorkerSend::Sent => {}
                    UdpWorkerSend::Dropped => {
                        // Do not leave a flow-less worker parked until idle
                        // timeout (or forever when idle_timeout is None) after
                        // open rejection or capacity exhaustion.
                        if current.is_none() {
                            break;
                        }
                    }
                }
            }
            () = tick_udp_idle_interval(&mut idle_interval), if idle_interval.is_some() => {
                let Some(timeout) = idle_timeout else {
                    continue;
                };
                // With no flow there is nothing to keep alive; exiting frees
                // the task, and the association replaces the worker (evicting
                // this one's closed queue feed) on the next datagram.
                let Some(flow) = current.as_ref() else {
                    break;
                };
                if flow.idle_for() >= timeout {
                    debug!(
                        event = "client.udp_flow.idle_timeout",
                        flow_id = flow.id,
                        target = %target.log_safe()
                    );
                    break;
                }
            }
            joined = inbound.join_next(), if !inbound.is_empty() => {
                // Mirror the close only for the flow whose inbound relay
                // *actually* ended. The JoinSet can still hold the previous
                // flow's finished relay task — for example one ended by the
                // old carrier's death — and closing `current` for it would
                // tear down a healthy flow on the new carrier right after
                // its first datagram, silently dropping the reply that is
                // already in flight. The worker itself stays alive for the
                // next datagram to this target either way.
                match joined {
                    Some(Ok(ended)) => {
                        let matches_current = current.as_ref().is_some_and(|flow| {
                            flow.id == ended.flow_id
                                && flow.session.correlation_id == ended.session_correlation
                        });
                        if matches_current {
                            close_worker_flow(&mut current, &mut cancel).await;
                            // Exit promptly when no more datagrams are queued for
                            // this target (or shutdown arrived during close) so
                            // the worker and its `senders` entry are freed
                            // immediately (critical when `idle_timeout` is
                            // disabled or `max_targets` is tight).
                            if queue.is_empty() || cancel.borrow().is_shutting_down() {
                                break;
                            }
                        } else {
                            debug!(
                                event = "client.udp_flow.inbound.stale_relay_reaped",
                                flow_id = ended.flow_id,
                                session_correlation = ended.session_correlation,
                                target = %target.log_safe()
                            );
                        }
                    }
                    Some(Err(err)) => {
                        warn!(
                            event = "client.udp_flow.inbound.join_error",
                            target = %target.log_safe(),
                            error = %err
                        );
                    }
                    None => {}
                }
            }
        }
    }
    close_worker_flow(&mut current, &mut cancel).await;
    inbound.abort_all();
    while inbound.join_next().await.is_some() {}
    target
}

/// Everything a target worker needs besides the datagram at hand; bundling
/// these keeps the send/open helpers under clippy's argument budget.
struct UdpTargetWorker<'a> {
    target: &'a Target,
    current: &'a mut Option<UdpAssociationFlow>,
    inbound: &'a mut JoinSet<EndedUdpRelay>,
    sessions: &'a Arc<ClientSessionManager>,
    socket: &'a Arc<UdpSocket>,
    client_endpoint: SocketAddr,
    cancel: &'a mut watch::Receiver<ShutdownSignal>,
}

#[allow(clippy::too_many_lines)]
async fn send_datagram_with_attempts(
    worker: &mut UdpTargetWorker<'_>,
    payload: Bytes,
) -> UdpWorkerSend {
    let mut last_error = None;
    for attempt in 0..UDP_SEND_ATTEMPTS {
        if worker.cancel.borrow().is_shutting_down() {
            return UdpWorkerSend::Cancelled;
        }
        let Some(flow) = ensure_worker_flow(worker, &payload).await else {
            if worker.cancel.borrow().is_shutting_down() {
                return UdpWorkerSend::Cancelled;
            }
            // Rejected, no capacity, or oversized: drop this datagram rather
            // than failing the whole association (one unreachable target must
            // not take out an application's entire UDP relay).
            return UdpWorkerSend::Dropped;
        };
        match flow
            .session
            .send_udp_data(flow.id, payload.clone(), worker.cancel)
            .await
        {
            Ok(()) => {
                flow.record_activity();
                return UdpWorkerSend::Sent;
            }
            Err(err) => {
                if is_cancelled_carrier_write_error(&err) {
                    return UdpWorkerSend::Cancelled;
                }
                if let Some(oversized) = err.downcast_ref::<UdpDatagramTooLargeError>() {
                    warn_oversized_udp_datagram(
                        worker.target,
                        oversized.payload_len,
                        oversized.max_payload_len,
                    );
                    return UdpWorkerSend::Dropped;
                }
                warn!(
                    event = "client.udp_flow.send.error",
                    flow_id = flow.id,
                    target = %worker.target.log_safe(),
                    attempt,
                    error = %err
                );
                // Best-effort notify the server when the carrier is still alive
                // so it does not keep the UDP flow slot until idle timeout.
                if !flow.session.is_closed() {
                    let _ = flow
                        .session
                        .send_udp_close_watching_cancel(flow.id, UDP_CLOSE_ERROR, worker.cancel)
                        .await;
                }
                // The flow is dead; the inbound relay task notices its route
                // disappearing and ends by itself.
                flow.session.remove_flow(flow.id).await;
                *worker.current = None;
                if worker.cancel.borrow().is_shutting_down() {
                    return UdpWorkerSend::Cancelled;
                }
                last_error = Some(err);
            }
        }
    }

    warn!(
        event = "socks5.udp_associate.datagram_dropped",
        target = %worker.target.log_safe(),
        attempts = UDP_SEND_ATTEMPTS,
        error = %last_error
            .map_or_else(|| "no send attempt succeeded".to_owned(), |err| err.to_string())
    );
    UdpWorkerSend::Dropped
}

/// Returns the target's live flow, opening one on demand.
///
/// Opening goes through [`ClientSessionManager::open_udp_flow`], whose
/// admission path prefers an already-pooled live session and only dials under
/// the connect lock after rechecking the pool — so a datagram racing the
/// health-maintainer's re-dial reuses that session instead of piling a second
/// carrier onto the server.
///
/// The precise payload size is checked against the flow's own session right
/// after the open, closing the flow immediately on an oversized datagram so
/// no `max_udp_flows` slot is stranded for the idle timeout.
#[allow(clippy::too_many_lines)]
async fn ensure_worker_flow(
    worker: &mut UdpTargetWorker<'_>,
    payload: &Bytes,
) -> Option<UdpAssociationFlow> {
    let target = worker.target;
    if let Some(flow) = worker.current {
        if flow.session.is_closed() {
            // The carrier died. The session close already cleared the flow
            // table, so a reuse here would hand the datagram to a dead
            // carrier's write buffer — where it disappears without an error
            // (TCP half-open) — instead of triggering the fresh open that
            // actually recovers the association.
            flow.session.remove_flow(flow.id).await;
            *worker.current = None;
        } else {
            let max_payload_len = flow.session.max_udp_payload_len_for(flow.id);
            if udp_payload_exceeds_frame_limit(payload.len(), max_payload_len) {
                warn_oversized_udp_datagram(target, payload.len(), max_payload_len);
                return None;
            }
            flow.record_activity();
            return Some(flow.clone());
        }
    }

    let flow = match worker
        .sessions
        .open_udp_flow(target.clone(), worker.cancel)
        .await
    {
        Ok(OpenOutcome::Open(flow)) => flow,
        Ok(OpenOutcome::Rejected(reply)) => {
            debug!(
                event = "client.udp_flow.open.rejected",
                target = %target.log_safe(),
                reply = ?reply
            );
            return None;
        }
        Ok(OpenOutcome::Cancelled) => return None,
        Err(err) => {
            warn!(
                event = "client.udp_flow.open.error",
                target = %target.log_safe(),
                error = %err
            );
            return None;
        }
    };

    // Precise size screen against the session that actually carries the flow.
    // The association's receive loop already screens opportunistically, so
    // reaching here oversized means no session existed at enqueue time.
    let max_payload_len = flow.session.max_udp_payload_len_for(flow.id);
    if udp_payload_exceeds_frame_limit(payload.len(), max_payload_len) {
        warn_oversized_udp_datagram(target, payload.len(), max_payload_len);
        let _ = flow
            .session
            .send_udp_close_watching_cancel(flow.id, UDP_CLOSE_ERROR, worker.cancel)
            .await;
        flow.session.remove_flow(flow.id).await;
        return None;
    }

    let activity = Arc::new(StdMutex::new(time::Instant::now()));
    let association_flow = UdpAssociationFlow {
        id: flow.id,
        session: Arc::clone(&flow.session),
        activity: Arc::clone(&activity),
    };
    // The relay task reports which flow it belonged to when it ends, so the
    // worker can mirror a close onto the matching flow instead of onto
    // whichever flow happens to be current when it gets around to joining
    // (see the `inbound.join_next` branch in `udp_target_worker`).
    let relay_session_correlation = flow.session.correlation_id;
    let relay_flow_id = flow.id;
    let relay_socket = Arc::clone(worker.socket);
    let relay_cancel = worker.cancel.clone();
    let relay_client_endpoint = worker.client_endpoint;
    let relay_target = target.clone();
    // Reap any already-finished stale inbound relays before spawning a
    // replacement so repeated carrier failures cannot accumulate completed
    // tasks inside `worker.inbound`. `*worker.current` is always `None` here,
    // so every finished task belongs to a superseded flow and must never close
    // the freshly opened `flow`.
    while let Some(joined) = worker.inbound.try_join_next() {
        match joined {
            Ok(ended) => {
                debug!(
                    event = "client.udp_flow.inbound.stale_relay_reaped",
                    flow_id = ended.flow_id,
                    session_correlation = ended.session_correlation,
                    target = %target.log_safe()
                );
            }
            Err(err) => {
                warn!(
                    event = "client.udp_flow.inbound.join_error",
                    target = %target.log_safe(),
                    error = %err
                );
            }
        }
    }
    worker.inbound.spawn(async move {
        relay_udp_flow_to_client(
            flow,
            relay_target,
            relay_socket,
            relay_client_endpoint,
            relay_cancel,
            Arc::clone(&activity),
        )
        .await;
        EndedUdpRelay {
            session_correlation: relay_session_correlation,
            flow_id: relay_flow_id,
        }
    });
    *worker.current = Some(association_flow.clone());
    Some(association_flow)
}

/// Identity of an inbound relay task that has finished, letting the worker
/// tell a stale task (one that belonged to a flow it already replaced) apart
/// from the end of the flow it currently owns.
#[derive(Debug)]
struct EndedUdpRelay {
    session_correlation: u64,
    flow_id: u64,
}

/// Closes the worker's flow (if any) and leaves the inbound relay to end on
/// its own: removing the route drops its frame channel.
async fn close_worker_flow(
    current: &mut Option<UdpAssociationFlow>,
    cancel: &mut watch::Receiver<ShutdownSignal>,
) {
    let Some(flow) = current.take() else {
        return;
    };
    let _ = flow
        .session
        .send_udp_close_watching_cancel(flow.id, UDP_CLOSE_NORMAL, cancel)
        .await;
    flow.session.remove_flow(flow.id).await;
}

#[cfg(test)]
pub(crate) fn udp_flow_id_matches(current_flow_id: Option<u64>, candidate_flow_id: u64) -> bool {
    current_flow_id == Some(candidate_flow_id)
}

impl UdpClientEndpoint {
    pub(crate) fn new(requested: socks5::SocksEndpoint, control_peer_ip: IpAddr) -> Self {
        Self {
            requested,
            control_peer_ip,
            learned: None,
        }
    }

    /// Read-only source check: returns whether `peer` matches the association's
    /// declared client filter and (once learned) the locked client endpoint,
    /// without mutating `self.learned`.
    pub(crate) fn permits(&self, peer: SocketAddr) -> bool {
        if !self.matches_requested(peer) {
            return false;
        }
        self.learned.is_none_or(|learned| learned == peer)
    }

    /// Locks `self.learned` to `peer` if not already set. Call only after
    /// `permits(peer)` passed and the SOCKS5 UDP datagram header decoded cleanly.
    pub(crate) fn learn(&mut self, peer: SocketAddr) {
        debug_assert!(self.permits(peer));
        self.learned.get_or_insert(peer);
    }

    #[cfg(test)]
    pub(crate) fn accepts(&mut self, peer: SocketAddr) -> bool {
        if !self.permits(peer) {
            return false;
        }
        self.learned.get_or_insert(peer);
        true
    }

    pub(crate) fn learned(&self) -> Option<SocketAddr> {
        self.learned
    }

    /// Decides whether `peer` may be the client of this association.
    ///
    /// An explicitly advertised address is honoured as-is. An unspecified
    /// address — and the domain form, which names the client rather than a
    /// source the datagrams can be checked against — falls back to the control
    /// connection's peer IP so only the host that authenticated the association
    /// can use it. The port stays learnable either way, since a client that
    /// advertised `0` genuinely does not know it yet.
    pub(crate) fn matches_requested(&self, peer: SocketAddr) -> bool {
        match &self.requested {
            socks5::SocksEndpoint::Ipv4(addr, port) => {
                self.matches_source_ip(peer, Some(IpAddr::V4(*addr)))
                    && matches_requested_port(peer, *port)
            }
            socks5::SocksEndpoint::Ipv6(addr, port) => {
                self.matches_source_ip(peer, Some(IpAddr::V6(*addr)))
                    && matches_requested_port(peer, *port)
            }
            socks5::SocksEndpoint::Domain(_, port) => {
                self.matches_source_ip(peer, None) && matches_requested_port(peer, *port)
            }
        }
    }

    pub(crate) fn matches_source_ip(&self, peer: SocketAddr, requested_ip: Option<IpAddr>) -> bool {
        match requested_ip {
            Some(requested_ip) if !requested_ip.is_unspecified() => {
                ip_matches(peer.ip(), requested_ip)
            }
            _ => ip_matches(peer.ip(), self.control_peer_ip),
        }
    }
}

pub(crate) fn matches_requested_port(peer: SocketAddr, requested_port: u16) -> bool {
    requested_port == 0 || peer.port() == requested_port
}

/// Compares two IPs, treating an IPv4-mapped IPv6 address as its IPv4 form so a
/// dual-stack SOCKS listener (whose control peer reads as `::ffff:a.b.c.d`)
/// still matches the plain IPv4 source of the same client's datagrams.
pub(crate) fn ip_matches(left: IpAddr, right: IpAddr) -> bool {
    canonical_ip(left) == canonical_ip(right)
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4),
        IpAddr::V4(addr) => IpAddr::V4(addr),
    }
}

pub(crate) fn udp_payload_exceeds_frame_limit(payload_len: usize, max_payload_len: usize) -> bool {
    payload_len > max_payload_len
}

pub(crate) fn warn_oversized_udp_datagram(
    target: &Target,
    payload_len: usize,
    max_payload_len: usize,
) {
    warn!(
        event = "client.udp.datagram.too_large",
        target = %target.log_safe(),
        payload_len,
        max_payload_len
    );
}

impl UdpAssociationFlow {
    pub(crate) fn record_activity(&self) {
        record_udp_activity(&self.activity);
    }

    /// How long since either direction last moved on this flow.
    pub(crate) fn idle_for(&self) -> Duration {
        let last = match self.activity.lock() {
            Ok(last) => *last,
            Err(poisoned) => *poisoned.into_inner(),
        };
        time::Instant::now().saturating_duration_since(last)
    }
}

fn record_udp_activity(activity: &StdMutex<time::Instant>) {
    let mut last = match activity.lock() {
        Ok(last) => last,
        Err(poisoned) => poisoned.into_inner(),
    };
    *last = time::Instant::now();
}

/// Relays one flow's server-to-client datagrams back to the SOCKS client.
///
/// Removes the flow route from `session.flows` before dropping `flow` (and its
/// `FlowSlot` semaphore permits) so no concurrent admission can acquire a freed
/// permit while the flow table still holds this flow's route.
pub(crate) async fn relay_udp_flow_to_client(
    mut flow: ClientFlow,
    target: Target,
    socket: Arc<UdpSocket>,
    client_endpoint: SocketAddr,
    mut cancel: watch::Receiver<ShutdownSignal>,
    activity: Arc<StdMutex<time::Instant>>,
) {
    let _ = relay_udp_flow_to_client_inner(
        &mut flow,
        target,
        socket,
        client_endpoint,
        &mut cancel,
        &activity,
    )
    .await;
    flow.session.remove_flow(flow.id).await;
}

pub(crate) async fn relay_udp_flow_to_client_inner(
    flow: &mut ClientFlow,
    target: Target,
    socket: Arc<UdpSocket>,
    client_endpoint: SocketAddr,
    cancel: &mut watch::Receiver<ShutdownSignal>,
    activity: &StdMutex<time::Instant>,
) -> Result<(), AnyError> {
    loop {
        tokio::select! {
            _ = wait_for_shutdown_signal(cancel) => {
                return Ok(());
            }
            frame = flow.frames.recv() => {
                let Some(frame) = frame else {
                    return Ok(());
                };
                let frame = frame.into_frame()?;
                match frame.header.frame_type {
                    FrameType::UdpData => {
                        let payload_len = frame.payload.len();
                        let packet = socks5::encode_udp_datagram(&target, &frame.payload)?;
                        socket.send_to(&packet, client_endpoint).await?;
                        flow.session.metrics.record_relay_bytes(
                            RelayProtocol::Udp,
                            RelayDirection::ServerToLocal,
                            payload_len,
                        );
                        record_udp_activity(activity);
                    }
                    FrameType::UdpClose => {
                        let mut payload = frame.payload;
                        UdpClose::decode(&mut payload)?;
                        return Ok(());
                    }
                    FrameType::Error | FrameType::PolicyDenied | FrameType::ResourceLimit => {
                        validate_flow_status(frame.header.frame_type, frame.payload)?;
                        return Ok(());
                    }
                    _ => return Err("unexpected frame while relaying udp flow".into()),
                }
            }
        }
    }
}

pub(crate) fn udp_association_bind_addr(tcp_local_addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(tcp_local_addr.ip()), 0)
}

pub(crate) fn udp_idle_interval(idle_timeout: Option<Duration>) -> Option<time::Interval> {
    let idle_timeout = idle_timeout?;
    // `interval`'s first tick completes immediately, which would race the
    // queued first datagram in the worker's `select!` and could end the
    // worker before it ever processes one. Anchoring the first tick one
    // period out keeps the immediate tick from firing before the worker has
    // had a chance to drain its queue.
    let period = idle_timeout.min(Duration::from_secs(1));
    Some(time::interval_at(time::Instant::now() + period, period))
}

pub(crate) async fn tick_udp_idle_interval(interval: &mut Option<time::Interval>) {
    if let Some(interval) = interval {
        interval.tick().await;
    } else {
        std::future::pending::<()>().await;
    }
}
