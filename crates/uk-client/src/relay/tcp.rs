use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
    time,
};
use tracing::{debug, warn};
use uk_proto::{FrameType, TCP_CLOSE_ERROR, TCP_CLOSE_NORMAL, TcpClose};

use super::carrier::validate_flow_status;
use super::context::{
    AnyError, BufferedFlowFrame, ClientConnectionState, ClientFlow, LocalSocksStream, OpenOutcome,
    ShutdownSignal, SocksAuthRateLimiter, checked_deadline_after, transition,
    wait_for_shutdown_signal,
};
use super::session_manager::ClientSessionManager;
use super::udp::relay_udp_association;
use crate::{
    config::SocksAuthConfig,
    observability::{ClientMetrics, RelayDirection, RelayProtocol},
    socks5,
};

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn handle_socks_connection(
    local: LocalSocksStream,
    sessions: Arc<ClientSessionManager>,
    socks_handshake_timeout: Option<Duration>,
    shutdown_rx: watch::Receiver<ShutdownSignal>,
) -> Result<(), AnyError> {
    handle_socks_connection_with_auth_limiter(
        local,
        sessions,
        socks_handshake_timeout,
        shutdown_rx,
        None,
    )
    .await
}

pub(crate) async fn handle_socks_connection_with_auth_limiter(
    local: LocalSocksStream,
    sessions: Arc<ClientSessionManager>,
    socks_handshake_timeout: Option<Duration>,
    shutdown_rx: watch::Receiver<ShutdownSignal>,
    auth_limiter: Option<&SocksAuthRateLimiter>,
) -> Result<(), AnyError> {
    let peer_ip = local.peer_ip();
    handle_socks_connection_with_peer_ip(
        local,
        peer_ip,
        sessions,
        socks_handshake_timeout,
        shutdown_rx,
        auth_limiter,
    )
    .await
}

pub(crate) async fn handle_socks_connection_with_peer_ip(
    mut local: LocalSocksStream,
    peer_ip: Option<std::net::IpAddr>,
    sessions: Arc<ClientSessionManager>,
    socks_handshake_timeout: Option<Duration>,
    mut shutdown_rx: watch::Receiver<ShutdownSignal>,
    auth_limiter: Option<&SocksAuthRateLimiter>,
) -> Result<(), AnyError> {
    local.set_nodelay(true)?;
    if shutdown_rx.borrow().is_shutting_down() {
        return Ok(());
    }
    let mut state = ClientConnectionState::NegotiatingSocks;
    // Scope the cloned `SocksAuthConfig` strictly to SOCKS5 negotiation so its
    // `Drop` impl zeroizes the plaintext password immediately on exit instead
    // of keeping a heap copy alive across `open_flow`, `relay_tcp`, or
    // `relay_udp_association` `.await` points (including after `SIGHUP`
    // password rotation).
    let Some(request) = {
        let socks_auth = sessions.config.snapshot().config.socks_auth.clone();
        negotiate_socks_with_rate_limit(
            &mut local,
            peer_ip,
            socks_auth.as_ref(),
            socks_handshake_timeout,
            &mut shutdown_rx,
            auth_limiter,
        )
        .await
    }
    .inspect_err(|_| transition(&mut state, ClientConnectionState::Closed))?
    else {
        transition(&mut state, ClientConnectionState::Closed);
        return Ok(());
    };
    let target = match request {
        socks5::Request::Connect(target) => target,
        socks5::Request::UdpAssociate(endpoint) => {
            if local.is_unix() {
                warn!(
                    event = "socks5.udp_associate.rejected_unix_socket",
                    "rejecting SOCKS5 UDP ASSOCIATE on Unix domain socket listener to preserve 0600 local-user isolation"
                );
                socks5::send_reply(&mut local, socks5::Reply::CommandNotSupported).await?;
                transition(&mut state, ClientConnectionState::Closed);
                return Ok(());
            }
            debug!(event = "socks5.udp_associate", endpoint = ?endpoint);
            transition(&mut state, ClientConnectionState::Relaying);
            let relay_result = relay_udp_association(local, sessions, endpoint, shutdown_rx).await;
            if relay_result.is_err() {
                transition(&mut state, ClientConnectionState::Closing);
            }
            transition(&mut state, ClientConnectionState::Closed);
            return relay_result;
        }
    };

    transition(&mut state, ClientConnectionState::Opening);
    let open_result = sessions
        .open_flow(target, &mut local, &mut shutdown_rx)
        .await;
    let mut flow = match open_result {
        Ok(OpenOutcome::Open(flow)) => flow,
        Ok(OpenOutcome::Rejected(reply)) => {
            socks5::send_reply(&mut local, reply).await?;
            transition(&mut state, ClientConnectionState::Closed);
            return Ok(());
        }
        Ok(OpenOutcome::Cancelled) => {
            transition(&mut state, ClientConnectionState::Closed);
            return Ok(());
        }
        Err(err) => {
            let _ = socks5::send_reply(&mut local, socks5::Reply::GeneralFailure).await;
            transition(&mut state, ClientConnectionState::Closing);
            transition(&mut state, ClientConnectionState::Closed);
            return Err(err);
        }
    };
    let flow_id = flow.id;
    let flow_session = Arc::clone(&flow.session);
    if let Err(err) = socks5::send_reply(&mut local, socks5::Reply::Succeeded).await {
        transition(&mut state, ClientConnectionState::Closing);
        send_tcp_close_error_respecting_shutdown(&flow_session, flow_id, &mut shutdown_rx).await;
        flow_session.remove_flow(flow_id).await;
        drop(flow);
        transition(&mut state, ClientConnectionState::Closed);
        return Err(err.into());
    }

    transition(&mut state, ClientConnectionState::Relaying);
    let mut post_relay_shutdown_rx = shutdown_rx.clone();
    let relay_result = relay_tcp(local, &mut flow, shutdown_rx).await;
    if relay_result.is_err() {
        transition(&mut state, ClientConnectionState::Closing);
        send_tcp_close_error_respecting_shutdown(
            &flow_session,
            flow_id,
            &mut post_relay_shutdown_rx,
        )
        .await;
    }
    // Remove the flow table entry BEFORE dropping `flow` (and its `FlowSlot`
    // semaphore permit) so no concurrent admission acquires the freed permit
    // while `session.flows` still holds this flow.
    flow_session.remove_flow(flow_id).await;
    drop(flow);
    transition(&mut state, ClientConnectionState::Closed);
    relay_result
}

async fn send_tcp_close_error_respecting_shutdown(
    session: &super::session_manager::ClientSession,
    flow_id: u64,
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
) {
    let _ = session
        .send_tcp_close_watching_cancel(flow_id, TCP_CLOSE_ERROR, shutdown_rx)
        .await;
}

async fn negotiate_socks_with_rate_limit(
    local: &mut LocalSocksStream,
    peer_ip: Option<std::net::IpAddr>,
    socks_auth: Option<&SocksAuthConfig>,
    socks_handshake_timeout: Option<Duration>,
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    auth_limiter: Option<&SocksAuthRateLimiter>,
) -> Result<Option<socks5::Request>, AnyError> {
    if socks_auth.is_some() {
        if let (Some(limiter), Some(ip)) = (auth_limiter, peer_ip) {
            if let Some(remaining) = limiter.check(ip) {
                warn!(
                    event = "socks5.auth.rate_limited",
                    peer = %ip,
                    retry_after_ms = remaining.as_millis()
                );
                let _ = local.shutdown().await;
                return Err("socks5 authentication temporarily rate-limited for peer".into());
            }
        }
    }
    let auth_guard = match (socks_auth, auth_limiter, peer_ip) {
        (Some(_), Some(limiter), Some(ip)) => Some(socks5::SocksAuthGuard {
            limiter,
            peer_ip: ip,
            shutdown_rx: shutdown_rx.clone(),
        }),
        _ => None,
    };
    tokio::select! {
        result = negotiate_socks_request_guarded(local, socks_auth, socks_handshake_timeout, auth_guard) => {
            Ok(Some(result?))
        }
        _ = wait_for_shutdown_signal(shutdown_rx) => {
            Ok(None)
        }
    }
}

async fn negotiate_socks_request_guarded(
    local: &mut LocalSocksStream,
    socks_auth: Option<&SocksAuthConfig>,
    socks_handshake_timeout: Option<Duration>,
    auth_guard: Option<socks5::SocksAuthGuard<'_>>,
) -> Result<socks5::Request, AnyError> {
    if let Some(timeout) = socks_handshake_timeout {
        match time::timeout(
            timeout,
            socks5::negotiate_request_with_auth_guarded(local, socks_auth, auth_guard),
        )
        .await
        {
            Ok(result) => Ok(result?),
            Err(_) => Err("socks handshake timeout".into()),
        }
    } else {
        Ok(socks5::negotiate_request_with_auth_guarded(local, socks_auth, auth_guard).await?)
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn relay_tcp(
    mut local: LocalSocksStream,
    flow: &mut ClientFlow,
    mut shutdown_rx: watch::Receiver<ShutdownSignal>,
) -> Result<(), AnyError> {
    let mut local_to_remote_open = true;
    let mut remote_to_local_open = true;
    let data_frame_size = flow.session.data_frame_size;
    let mut local_buf = vec![0_u8; data_frame_size].into_boxed_slice();
    let mut shaper = uk_proto::FlowShapingState::new(flow.session.supports_padding);

    if let Some(shutdown_deadline) =
        flush_pending_local_data_or_shutdown(flow, &mut shaper, &mut shutdown_rx).await?
    {
        shutdown_tcp_relay(
            &mut local,
            flow,
            local_buf.as_mut(),
            &mut shaper,
            &mut local_to_remote_open,
            &mut remote_to_local_open,
            shutdown_deadline,
        )
        .await?;
        return Ok(());
    }

    while local_to_remote_open || remote_to_local_open {
        let shutdown_signal = *shutdown_rx.borrow();
        if let ShutdownSignal::ShuttingDown(shutdown_deadline) = shutdown_signal {
            shutdown_tcp_relay(
                &mut local,
                flow,
                local_buf.as_mut(),
                &mut shaper,
                &mut local_to_remote_open,
                &mut remote_to_local_open,
                shutdown_deadline,
            )
            .await?;
            continue;
        }
        tokio::select! {
            signal = wait_for_shutdown_signal(&mut shutdown_rx) => {
                let shutdown_deadline = signal
                    .unwrap_or_else(|| checked_deadline_after(flow.session.task_shutdown_timeout));
                shutdown_tcp_relay(
                    &mut local,
                    flow,
                    local_buf.as_mut(),
                    &mut shaper,
                    &mut local_to_remote_open,
                    &mut remote_to_local_open,
                    shutdown_deadline,
                )
                .await?;
            }
            read = local.read(local_buf.as_mut()), if local_to_remote_open => {
                let read = read?;
                if read == 0 {
                    flow.session.send_tcp_close(flow.id, TCP_CLOSE_NORMAL).await?;
                    local_to_remote_open = false;
                } else {
                    flow.session
                        .send_tcp_data_shaped(
                            flow.id,
                            Bytes::copy_from_slice(&local_buf[..read]),
                            &mut shaper,
                        )
                        .await?;
                }
            }
            frame = flow.frames.recv(), if local_to_remote_open || remote_to_local_open => {
                let Some(frame) = frame else {
                    shutdown_write_tolerating_not_connected(&mut local).await?;
                    local_to_remote_open = false;
                    remote_to_local_open = false;
                    continue;
                };
                let frame = frame.into_frame()?;
                match frame.header.frame_type {
                    FrameType::TcpData => {
                        if !remote_to_local_open {
                            return Err("tcp data received after remote close".into());
                        }
                        if let LocalWriteOutcome::ShuttingDown(shutdown_deadline) =
                            write_downlink_payload(
                                &mut local,
                                &frame.payload,
                                flow,
                                &mut shutdown_rx,
                            )
                            .await?
                        {
                            shutdown_tcp_relay(
                                &mut local,
                                flow,
                                local_buf.as_mut(),
                                &mut shaper,
                                &mut local_to_remote_open,
                                &mut remote_to_local_open,
                                shutdown_deadline,
                            )
                            .await?;
                        }
                    }
                    FrameType::TcpClose => {
                        let mut payload = frame.payload;
                        let close = TcpClose::decode(&mut payload)?;
                        let was_remote_to_local_open = remote_to_local_open;
                        shutdown_write_tolerating_not_connected(&mut local).await?;
                        remote_to_local_open = false;
                        if close.close_code != TCP_CLOSE_NORMAL || !was_remote_to_local_open {
                            local_to_remote_open = false;
                        }
                    }
                    FrameType::Error | FrameType::PolicyDenied | FrameType::ResourceLimit => {
                        validate_flow_status(frame.header.frame_type, frame.payload)?;
                        shutdown_write_tolerating_not_connected(&mut local).await?;
                        local_to_remote_open = false;
                        remote_to_local_open = false;
                    }
                    _ => return Err("unexpected frame while relaying tcp flow".into()),
                }
            }
        }
    }

    Ok(())
}

async fn write_downlink_payload(
    local: &mut LocalSocksStream,
    payload: &[u8],
    flow: &ClientFlow,
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
) -> Result<LocalWriteOutcome, AnyError> {
    let outcome = if payload.is_empty() {
        match *shutdown_rx.borrow() {
            ShutdownSignal::ShuttingDown(deadline) => LocalWriteOutcome::ShuttingDown(deadline),
            ShutdownSignal::Running => LocalWriteOutcome::Continue,
        }
    } else {
        write_all_or_shutdown_with_deadline(
            local,
            payload,
            shutdown_rx,
            LOCAL_WRITE_SHUTDOWN_GRACE,
            flow.session.task_shutdown_timeout,
        )
        .await?
    };
    // `write_all_or_shutdown_with_deadline` only returns `Ok(_)` after writing
    // the full payload, so always record the relayed bytes.
    flow.session.metrics.record_relay_bytes(
        RelayProtocol::Tcp,
        RelayDirection::ServerToLocal,
        payload.len(),
    );
    Ok(outcome)
}

fn clamp_grace_to_deadline(grace: Duration, deadline: Option<time::Instant>) -> Duration {
    match deadline {
        Some(deadline) => grace.min(deadline.saturating_duration_since(time::Instant::now())),
        None => grace,
    }
}

/// Unified graceful TCP flow teardown on listener shutdown.
///
/// Shares one `shutdown_deadline` across all phases from the moment shutdown
/// is first observed (including any in-flight local write), ensuring total
/// teardown never exceeds `task_shutdown_timeout`:
/// 1. Drains remaining local upload bytes within a reserved sub-budget (both
///    local reads and carrier `send_tcp_data_shaped` writes are bounded by that
///    sub-deadline), leaving tail time for `TCP_CLOSE_NORMAL`, buffered
///    downlink flushing, and local `FIN`.
/// 2. Always flushes already-queued downlink `TcpData` frames within the
///    remaining budget (capped by `LOCAL_WRITE_SHUTDOWN_GRACE`), even if upload
///    draining failed — but skips the clean local `FIN` on upload error so the
///    local peer does not mistake a failed flow for normal completion.
async fn shutdown_tcp_relay(
    local: &mut LocalSocksStream,
    flow: &mut ClientFlow,
    local_buf: &mut [u8],
    shaper: &mut uk_proto::FlowShapingState,
    local_to_remote_open: &mut bool,
    remote_to_local_open: &mut bool,
    shutdown_deadline: Option<time::Instant>,
) -> Result<(), AnyError> {
    let mut upload_err: Option<AnyError> = None;
    if *local_to_remote_open {
        let upload_deadline = shutdown_deadline.and_then(|deadline| {
            let now = time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            now.checked_add(upload_drain_budget(remaining))
                .map(|sub| sub.min(deadline))
        });
        match drain_upload_before_shutdown_until(local, flow, local_buf, shaper, upload_deadline)
            .await
        {
            Ok(()) => {
                // Bound best-effort `TCP_CLOSE_NORMAL` to at most half the
                // remaining tail budget so a stalled carrier never starves
                // flushing already-buffered downlink frames.
                let close_deadline = shutdown_deadline.and_then(|deadline| {
                    let now = time::Instant::now();
                    let remaining = deadline.saturating_duration_since(now);
                    now.checked_add(remaining / 2).map(|sub| sub.min(deadline))
                });
                let _ = flow
                    .session
                    .send_tcp_close_with_deadline(flow.id, TCP_CLOSE_NORMAL, close_deadline)
                    .await;
            }
            Err(err) => {
                upload_err = Some(err);
            }
        }
        *local_to_remote_open = false;
    }
    if *remote_to_local_open {
        let flush_grace = clamp_grace_to_deadline(LOCAL_WRITE_SHUTDOWN_GRACE, shutdown_deadline);
        let flush_result = flush_buffered_frames_before_shutdown_within(
            local,
            &mut flow.frames,
            &flow.session.metrics,
            flush_grace,
        )
        .await;
        if let Some(err) = upload_err {
            *remote_to_local_open = false;
            return Err(err);
        }
        flush_result?;
        match shutdown_deadline {
            Some(_) => {
                let shutdown_grace =
                    clamp_grace_to_deadline(LOCAL_WRITE_SHUTDOWN_GRACE, shutdown_deadline);
                if shutdown_grace.is_zero() {
                    return Err("timed out completing local shutdown before deadline".into());
                }
                time::timeout(
                    shutdown_grace,
                    shutdown_write_tolerating_not_connected(local),
                )
                .await
                .map_err(|_| -> AnyError {
                    "timed out completing local shutdown before deadline".into()
                })??;
            }
            None => {
                shutdown_write_tolerating_not_connected(local).await?;
            }
        }
        *remote_to_local_open = false;
    } else if let Some(err) = upload_err {
        return Err(err);
    }
    Ok(())
}

/// Shuts down the write half of a local stream, treating `ENOTCONN`
/// (`ErrorKind::NotConnected`) as an already-closed peer rather than a fatal
/// relay error (common on macOS/BSD and peer-RST TCP sockets).
pub(crate) async fn shutdown_write_tolerating_not_connected<W>(writer: &mut W) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match writer.shutdown().await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
        Err(err) => Err(err),
    }
}

/// How long a payload already being written to the local socket may keep
/// draining after shutdown is signalled, before the flow is failed instead.
pub(crate) const LOCAL_WRITE_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub(crate) enum LocalWriteOutcome {
    Continue,
    ShuttingDown(Option<time::Instant>),
}

/// Writes one relayed payload to the local socket, honouring shutdown.
///
/// `write_all` is not cancellation safe, so racing it against the shutdown
/// signal and dropping the loser would leave an unknown-length prefix on the
/// socket — and a clean FIN would then tell the local peer that the truncated
/// stream had ended normally. Instead the write future is pinned and resumed,
/// so a shutdown arriving mid-write never discards progress.
///
/// A local peer that has stopped reading cannot be waited on forever, so the
/// post-shutdown completion is bounded. Exceeding the grace period is an error
/// rather than a short write, so the caller tears the flow down instead of
/// finishing it with a clean FIN.
///
/// Returns `Ok(true)` to continue relaying normally, or `Ok(false)` when the
/// payload has landed and shutdown has been signalled. Does **not** call
/// `writer.shutdown()`: the caller must run the unified shutdown path
/// (upload drain, `TCP_CLOSE_NORMAL`, and flushing remaining buffered downlink
/// frames) before closing the local write half.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn write_all_or_shutdown<W>(
    writer: &mut W,
    payload: &[u8],
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
) -> Result<bool, AnyError>
where
    W: AsyncWrite + Unpin,
{
    write_all_or_shutdown_within(writer, payload, shutdown_rx, LOCAL_WRITE_SHUTDOWN_GRACE).await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn write_all_or_shutdown_within<W>(
    writer: &mut W,
    payload: &[u8],
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    grace: Duration,
) -> Result<bool, AnyError>
where
    W: AsyncWrite + Unpin,
{
    Ok(matches!(
        write_all_or_shutdown_with_deadline(writer, payload, shutdown_rx, grace, None).await?,
        LocalWriteOutcome::Continue
    ))
}

pub(crate) async fn write_all_or_shutdown_with_deadline<W>(
    writer: &mut W,
    payload: &[u8],
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
    grace: Duration,
    task_shutdown_timeout: Option<Duration>,
) -> Result<LocalWriteOutcome, AnyError>
where
    W: AsyncWrite + Unpin,
{
    let mut write = std::pin::pin!(writer.write_all(payload));
    tokio::select! {
        result = &mut write => {
            result?;
            match *shutdown_rx.borrow() {
                ShutdownSignal::ShuttingDown(deadline) => Ok(LocalWriteOutcome::ShuttingDown(deadline)),
                ShutdownSignal::Running => Ok(LocalWriteOutcome::Continue),
            }
        }
        signal = wait_for_shutdown_signal(shutdown_rx) => {
            let shutdown_deadline =
                signal.unwrap_or_else(|| checked_deadline_after(task_shutdown_timeout));
            let effective_grace = clamp_grace_to_deadline(grace, shutdown_deadline);
            if effective_grace.is_zero() {
                return Err("timed out flushing local socket during shutdown".into());
            }
            time::timeout(effective_grace, &mut write)
                .await
                .map_err(|_| -> AnyError {
                    "timed out flushing local socket during shutdown".into()
                })??;
            Ok(LocalWriteOutcome::ShuttingDown(shutdown_deadline))
        }
    }
}

/// Reserves tail time out of the remaining shutdown budget so upload draining
/// finishes before `drain_socks_tasks` aborts the task, leaving time for
/// `TCP_CLOSE_NORMAL`, buffered downlink flushing, and local `FIN`.
pub(crate) fn upload_drain_budget(remaining_shutdown_budget: Duration) -> Duration {
    if remaining_shutdown_budget > LOCAL_WRITE_SHUTDOWN_GRACE {
        remaining_shutdown_budget.saturating_sub(LOCAL_WRITE_SHUTDOWN_GRACE)
    } else {
        remaining_shutdown_budget.saturating_sub(remaining_shutdown_budget / 4)
    }
}

pub(crate) async fn drain_upload_before_shutdown_until(
    local: &mut LocalSocksStream,
    flow: &mut ClientFlow,
    local_buf: &mut [u8],
    shaper: &mut uk_proto::FlowShapingState,
    upload_deadline: Option<time::Instant>,
) -> Result<(), AnyError> {
    let data_frame_size = flow.session.data_frame_size.max(1);
    for payload in std::mem::take(&mut flow.pending_local_data) {
        for chunk in payload.chunks(data_frame_size) {
            send_shutdown_upload_chunk(flow, chunk, shaper, upload_deadline).await?;
        }
    }
    loop {
        if let Some(deadline) = upload_deadline {
            if time::Instant::now() >= deadline {
                flow.session.metrics.record_shutdown_upload_truncated();
                warn!(
                    event = "socks5.shutdown.upload_truncated",
                    flow_id = flow.id
                );
                return Ok(());
            }
        }
        let read = match upload_deadline {
            Some(deadline) => tokio::select! {
                read = local.read(local_buf) => read?,
                () = time::sleep_until(deadline) => {
                    // The budget expired with the upload still open: whatever
                    // the local app buffers next is lost, so make that
                    // observable instead of a silent truncation.
                    flow.session.metrics.record_shutdown_upload_truncated();
                    warn!(event = "socks5.shutdown.upload_truncated", flow_id = flow.id);
                    return Ok(());
                }
            },
            // No shutdown timeout configured: mirror `drain_socks_tasks` and
            // wait for the local application's EOF without a deadline.
            None => local.read(local_buf).await?,
        };
        if read == 0 {
            debug!(event = "socks5.shutdown.upload_drained", flow_id = flow.id);
            return Ok(());
        }
        for chunk in local_buf[..read].chunks(data_frame_size) {
            send_shutdown_upload_chunk(flow, chunk, shaper, upload_deadline).await?;
        }
    }
}

async fn send_shutdown_upload_chunk(
    flow: &ClientFlow,
    chunk: &[u8],
    shaper: &mut uk_proto::FlowShapingState,
    upload_deadline: Option<time::Instant>,
) -> Result<(), AnyError> {
    if let Some(deadline) = upload_deadline {
        if time::Instant::now() >= deadline {
            flow.session.metrics.record_shutdown_upload_truncated();
            warn!(
                event = "socks5.shutdown.upload_truncated",
                flow_id = flow.id
            );
            return Err("timed out writing upload tail to carrier during shutdown".into());
        }
    }
    flow.session
        .send_tcp_data_shaped_with_deadline(
            flow.id,
            Bytes::copy_from_slice(chunk),
            shaper,
            upload_deadline,
        )
        .await
        .inspect_err(|_| {
            flow.session.metrics.record_shutdown_upload_truncated();
            warn!(
                event = "socks5.shutdown.upload_truncated",
                flow_id = flow.id
            );
        })
}

/// Drains the frames a flow has *already* received into the local socket, so a
/// graceful shutdown never puts a clean FIN behind data it silently dropped.
///
/// Only what is queued right now is drained (`try_recv` never waits on the
/// server), and total flushing is bounded by `LOCAL_WRITE_SHUTDOWN_GRACE` so a
/// local peer that stopped reading cannot stall shutdown indefinitely. Draining
/// stops at the first non-data frame: closes and status frames end the flow
/// anyway, and the caller is about to shut the socket down.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn flush_buffered_frames_before_shutdown<W>(
    writer: &mut W,
    frames: &mut mpsc::Receiver<BufferedFlowFrame>,
    metrics: &ClientMetrics,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    flush_buffered_frames_before_shutdown_within(
        writer,
        frames,
        metrics,
        LOCAL_WRITE_SHUTDOWN_GRACE,
    )
    .await
}

pub(crate) async fn flush_buffered_frames_before_shutdown_within<W>(
    writer: &mut W,
    frames: &mut mpsc::Receiver<BufferedFlowFrame>,
    metrics: &ClientMetrics,
    grace: Duration,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    let deadline = time::Instant::now().checked_add(grace);
    while let Ok(buffered) = frames.try_recv() {
        let frame = buffered.into_frame()?;
        if frame.header.frame_type != FrameType::TcpData {
            break;
        }
        let payload_len = frame.payload.len();
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(time::Instant::now());
            if remaining.is_zero() {
                return Err("timed out flushing buffered downlink frames during shutdown".into());
            }
            time::timeout(remaining, writer.write_all(&frame.payload))
                .await
                .map_err(|_| -> AnyError {
                    "timed out flushing buffered downlink frames during shutdown".into()
                })??;
        } else {
            writer.write_all(&frame.payload).await?;
        }
        metrics.record_relay_bytes(
            RelayProtocol::Tcp,
            RelayDirection::ServerToLocal,
            payload_len,
        );
    }
    Ok(())
}

async fn flush_pending_local_data_or_shutdown(
    flow: &mut ClientFlow,
    shaper: &mut uk_proto::FlowShapingState,
    shutdown_rx: &mut watch::Receiver<ShutdownSignal>,
) -> Result<Option<Option<time::Instant>>, AnyError> {
    let data_frame_size = flow.session.data_frame_size.max(1);
    let mut remaining = Vec::new();
    let mut pending = std::mem::take(&mut flow.pending_local_data).into_iter();
    while let Some(payload) = pending.next() {
        if let ShutdownSignal::ShuttingDown(deadline) = *shutdown_rx.borrow() {
            remaining.push(payload);
            remaining.extend(pending);
            flow.pending_local_data = remaining;
            return Ok(Some(deadline));
        }
        if payload.len() <= data_frame_size {
            flow.session
                .send_tcp_data_shaped(flow.id, payload, shaper)
                .await?;
            continue;
        }
        let mut offset = 0;
        while offset < payload.len() {
            if let ShutdownSignal::ShuttingDown(deadline) = *shutdown_rx.borrow() {
                remaining.push(payload.slice(offset..));
                remaining.extend(pending);
                flow.pending_local_data = remaining;
                return Ok(Some(deadline));
            }
            let end = (offset + data_frame_size).min(payload.len());
            flow.session
                .send_tcp_data_shaped(flow.id, payload.slice(offset..end), shaper)
                .await?;
            offset = end;
        }
    }
    Ok(None)
}
