use std::{io, sync::Arc};

use bytes::{Bytes, BytesMut};
use tokio::{net::UdpSocket, time};
use tracing::{debug, info, warn};
use uk_auth::unix_now;
use uk_proto::{
    BoxedDatagramChannel, DatagramSendOutcome, ErrorCode, ErrorPayload, Frame, FrameType,
    TCP_CLOSE_ERROR, Target, UDP_CLOSE_ERROR, UDP_CLOSE_NORMAL, UdpClose, UdpOpen, datagram,
    is_client_initiated_flow_id,
};

use super::context::{
    AnyError, CarrierWriter, FlowPermit, FlowSlot, FlowTable, FlowToken, OpenFailure,
    OpenFlowCancel, OpenSlotRejection, RelaySessionContext, TargetFlowControl, UdpDataDisposition,
    UdpOpenSlotRejection, UdpTargetFlow, claim_protocol_mismatch_slot, max_in_flight_open_tasks,
    remove_flow_slot, udp_target_flow_mut,
};
use super::session::{
    OpenCollisionResolution, close_collided_flow_slot, reject_invalid_udp_relay_flow_id,
    send_error, send_policy_denied, send_resource_limit, validate_client_relay_flow_id,
    write_flow_frame_locked, write_flow_terminal_frames_locked, write_frame_locked,
};
use super::tasks::{SessionTasks, UdpOpenTask, UdpReaderTask, spawn_udp_open, spawn_udp_reader};
use super::tcp::{check_open_slot, send_tcp_close};

use crate::observability::{FlowOpenFailure, RelayDirection, RelayProtocol};
pub(crate) fn handle_udp_read_closed(
    flow_id: u64,
    token: FlowToken,
    target_writers: &mut FlowTable,
) {
    if matches!(
        target_writers.get(&flow_id),
        Some(FlowSlot::Udp(target)) if target.token == token
    ) {
        remove_flow_slot(target_writers, flow_id);
        info!(event = "udp.closed", flow_id);
    }
}

/// Handles a `UDP_OPEN` frame: admits the flow id, resolves and policy-checks
/// the target, then spawns the UDP relay tasks.
///
/// A duplicate flow id or an exhausted flow budget is answered with an error
/// frame and a `UDP_CLOSE(ERROR)`; the slot is only installed on success.
pub(crate) async fn handle_udp_open_frame(
    context: &RelaySessionContext<'_>,
    frame: Frame,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) -> Result<(), AnyError> {
    context.metrics.record_flow_open_request(RelayProtocol::Udp);
    if is_client_initiated_flow_id(frame.header.id)
        && target_writers.contains_key(&frame.header.id)
        && close_collided_flow_slot(context, frame.header.id, target_writers).await?
            == OpenCollisionResolution::CollisionHandled
    {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::Protocol);
        return Ok(());
    }
    match check_udp_open_slot(
        frame.header.id,
        target_writers,
        context.limits.max_streams,
        context.limits.max_udp_flows,
    ) {
        Ok(()) => {}
        Err(UdpOpenSlotRejection::DuplicateFlowId) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::Protocol);
            return Ok(());
        }
        Err(UdpOpenSlotRejection::ResourceLimit | UdpOpenSlotRejection::UdpFlowLimit) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, frame.header.id).await?;
            send_udp_close(context.carrier_writer, frame.header.id, UDP_CLOSE_ERROR).await?;
            return Ok(());
        }
    }

    if let Some((flow_id, target)) = validate_udp_open_request(context, frame).await? {
        let Some(policy) = context
            .security
            .policy_snapshot(&context.identity, unix_now())
        else {
            reject_udp_open_failure(flow_id, &target, OpenFailure::PolicyDenied, context).await?;
            return Ok(());
        };
        debug!(
            event = "udp.open.policy_snapshot",
            flow_id,
            security_generation = policy.generation
        );
        let max_open =
            max_in_flight_open_tasks(context.limits.max_streams, context.global_flows.limit());
        if session_tasks.tracked_open_tasks() >= max_open {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
            return Ok(());
        }
        let Some(flow_permit) = context.global_flows.try_acquire() else {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
            return Ok(());
        };
        let cancel = OpenFlowCancel::with_permit(context.flow_tokens.next(), Some(flow_permit));
        let task_handle = spawn_udp_open(
            session_tasks,
            UdpOpenTask {
                flow_id,
                target,
                identity: context.identity.clone(),
                policy_set: policy.policy_set,
                open_dial_limiter: context.open_dial_limiter.clone(),
                dns_limiter: context.dns_limiter.clone(),
                target_connect_timeout: context.limits.target_connect_timeout,
                privacy_log: context.limits.privacy_log,
                event_tx: context.event_tx.clone(),
                shutdown: context.shutdown.clone(),
                cancel: cancel.clone(),
            },
        );
        cancel.attach_task_handle(task_handle);
        target_writers.insert(flow_id, FlowSlot::OpeningUdp(cancel));
    }
    Ok(())
}

pub(crate) async fn validate_udp_open_request(
    context: &RelaySessionContext<'_>,
    frame: Frame,
) -> Result<Option<(u64, Target)>, AnyError> {
    let flow_id = frame.header.id;
    if flow_id == 0 {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::Protocol);
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        return Err("udp flow id must be non-zero".into());
    }
    if !is_client_initiated_flow_id(flow_id) {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::Protocol);
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        warn!(event = "udp.open.reserved_flow_id", flow_id);
        return Ok(None);
    }

    let mut payload = frame.payload;
    let open = match UdpOpen::decode(&mut payload) {
        Ok(open) => open,
        Err(err) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::Protocol);
            send_error(
                context.carrier_writer,
                flow_id,
                ErrorCode::from_protocol_error(&err),
            )
            .await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
            warn!(event = "udp.open.invalid", flow_id, error = %err);
            return Ok(None);
        }
    };

    Ok(Some((flow_id, open.target)))
}

pub(crate) async fn handle_udp_data_frame(
    frame: Frame,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let flow_id = frame.header.id;
    if let Err(rejection) = validate_client_relay_flow_id(flow_id) {
        return reject_invalid_udp_relay_flow_id(
            context,
            flow_id,
            rejection,
            "udp data flow id must be non-zero",
        )
        .await;
    }
    match udp_data_disposition(flow_id, target_writers) {
        UdpDataDisposition::UnknownFlow => {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        }
        UdpDataDisposition::TcpFlow => {
            if claim_protocol_mismatch_slot(target_writers, flow_id) {
                send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
                send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
            }
        }
        UdpDataDisposition::OpeningFlow => {
            remove_flow_slot(target_writers, flow_id);
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        }
        UdpDataDisposition::ForwardPayload => {
            forward_udp_data_frame(flow_id, frame.payload, context, target_writers).await?;
        }
    }
    Ok(())
}

pub(crate) async fn forward_udp_data_frame(
    flow_id: u64,
    payload: Bytes,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let Some(target) = udp_target_flow_mut(target_writers, flow_id) else {
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        return Ok(());
    };
    target.record_activity();
    match target.socket.try_send(&payload) {
        Ok(written) => context.metrics.record_relay_bytes(
            RelayProtocol::Udp,
            RelayDirection::ClientToTarget,
            written,
        ),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
            debug!(event = "udp.target.send_buffer_full", flow_id);
        }
        Err(err) => {
            let won_terminal_error = target.control.try_abort_for_error();
            let flow_control = target.control.clone();
            if won_terminal_error {
                warn!(event = "udp.target.write.error", flow_id, error = %err);
                remove_flow_slot(target_writers, flow_id);
                send_error(
                    context.carrier_writer,
                    flow_id,
                    ErrorCode::TargetUnavailable,
                )
                .await?;
                send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
                flow_control.finish_terminal_error();
            } else if !flow_control.is_sending_terminal_error() {
                remove_flow_slot(target_writers, flow_id);
            }
        }
    }
    Ok(())
}

/// Forwards an inbound QUIC datagram payload to the target socket.
///
/// Unlike the reliable `UDP_DATA` frame path, datagrams are unreliable and
/// unordered: a datagram for an unknown/closed flow or a failed target send is
/// dropped silently rather than erroring the session.
pub(crate) fn forward_udp_datagram(
    flow_id: u64,
    payload: &Bytes,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) {
    if context.datagrams.is_none() {
        debug!(event = "udp.datagram.disabled", flow_id);
        return;
    }
    let Some(target) = udp_target_flow_mut(target_writers, flow_id) else {
        debug!(event = "udp.datagram.unknown_flow", flow_id);
        return;
    };
    target.record_activity();
    match target.socket.try_send(payload) {
        Ok(written) => context.metrics.record_relay_bytes(
            RelayProtocol::Udp,
            RelayDirection::ClientToTarget,
            written,
        ),
        Err(err) => {
            debug!(event = "udp.datagram.target_write_error", flow_id, error = %err);
        }
    }
}

pub(crate) async fn handle_udp_close_frame(
    frame: Frame,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let flow_id = frame.header.id;
    if let Err(rejection) = validate_client_relay_flow_id(flow_id) {
        return reject_invalid_udp_relay_flow_id(
            context,
            flow_id,
            rejection,
            "udp close flow id must be non-zero",
        )
        .await;
    }
    let mut payload = frame.payload;
    let close = match UdpClose::decode(&mut payload) {
        Ok(close) => close,
        Err(err) => {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            return Err(err.into());
        }
    };
    if matches!(
        target_writers.get(&flow_id),
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::Tcp(_))
    ) {
        if claim_protocol_mismatch_slot(target_writers, flow_id) {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        }
        return Ok(());
    }
    let should_remove = match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::OpeningUdp(_)) => true,
        Some(FlowSlot::Udp(target)) => {
            if close.close_code != UDP_CLOSE_NORMAL {
                target.abort();
            }
            true
        }
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::Tcp(_)) | None => false,
    };
    if should_remove {
        remove_flow_slot(target_writers, flow_id);
    }
    Ok(())
}

pub(crate) async fn close_idle_udp_flows(
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let Some(idle_timeout) = context.limits.udp_flow_idle_timeout else {
        return Ok(());
    };
    let now = time::Instant::now();
    let expired = target_writers
        .iter()
        .filter_map(|(flow_id, slot)| match slot {
            FlowSlot::Udp(target) if now.duration_since(target.last_activity) >= idle_timeout => {
                Some(*flow_id)
            }
            _ => None,
        })
        .collect::<Vec<_>>();

    for flow_id in expired {
        let should_send_close = match target_writers.get(&flow_id) {
            Some(FlowSlot::Udp(target)) => {
                if target.control.try_abort() {
                    remove_flow_slot(target_writers, flow_id);
                    true
                } else if target.control.is_sending_terminal_error() {
                    // Concurrent `UdpReader` won `try_abort_for_error()` and is
                    // emitting `[ERROR, UDP_CLOSE(ERROR)]`; leave cleanup to
                    // `FlowEvent::UdpReadClosed` so we never emit duplicate close frames.
                    false
                } else {
                    remove_flow_slot(target_writers, flow_id);
                    false
                }
            }
            _ => false,
        };
        if should_send_close {
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_NORMAL).await?;
            info!(event = "udp.idle_timeout", flow_id);
        }
    }
    Ok(())
}

pub(crate) fn udp_data_disposition(flow_id: u64, target_writers: &FlowTable) -> UdpDataDisposition {
    match target_writers.get(&flow_id) {
        None => UdpDataDisposition::UnknownFlow,
        Some(FlowSlot::OpeningUdp(_)) => UdpDataDisposition::OpeningFlow,
        Some(FlowSlot::OpeningTcp(_) | FlowSlot::Tcp(_)) => UdpDataDisposition::TcpFlow,
        Some(FlowSlot::Udp(_)) => UdpDataDisposition::ForwardPayload,
    }
}

pub(crate) fn check_udp_open_slot(
    flow_id: u64,
    target_writers: &FlowTable,
    max_streams: u64,
    max_udp_flows: u64,
) -> Result<(), UdpOpenSlotRejection> {
    check_open_slot(flow_id, target_writers, max_streams).map_err(|err| match err {
        OpenSlotRejection::DuplicateFlowId => UdpOpenSlotRejection::DuplicateFlowId,
        OpenSlotRejection::ResourceLimit => UdpOpenSlotRejection::ResourceLimit,
    })?;
    let max_udp_flows = usize::try_from(max_udp_flows).unwrap_or(usize::MAX);
    if is_client_initiated_flow_id(flow_id) && udp_flow_count(target_writers) >= max_udp_flows {
        return Err(UdpOpenSlotRejection::UdpFlowLimit);
    }
    Ok(())
}

pub(crate) fn udp_flow_count(target_writers: &FlowTable) -> usize {
    target_writers
        .values()
        .filter(|slot| matches!(slot, FlowSlot::OpeningUdp(_) | FlowSlot::Udp(_)))
        .count()
}

pub(crate) async fn handle_udp_open_completed(
    flow_id: u64,
    token: FlowToken,
    target: Target,
    result: Result<UdpSocket, OpenFailure>,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) -> Result<(), AnyError> {
    let flow_permit = match target_writers.get(&flow_id) {
        Some(FlowSlot::OpeningUdp(cancel)) if cancel.token == token => cancel.permit.clone(),
        _ => return Ok(()),
    };

    match result {
        Ok(target_socket) => {
            let target_flow = match accept_open_udp_target(
                flow_id,
                target,
                target_socket,
                context,
                session_tasks,
                flow_permit,
            )
            .await
            {
                Ok(flow) => flow,
                Err(err) => {
                    remove_flow_slot(target_writers, flow_id);
                    return Err(err);
                }
            };
            target_writers.insert(flow_id, FlowSlot::Udp(target_flow));
        }
        Err(err) => {
            remove_flow_slot(target_writers, flow_id);
            reject_udp_open_failure(flow_id, &target, err, context).await?;
        }
    }
    Ok(())
}

/// Depth of the client-to-target write queue, derived from a flow's per-flow
/// byte limit so the configured byte budget — not a small fixed frame count —
/// governs when an overwhelmed upload is shed. Memory stays bounded by the byte
/// accounting, so a deeper queue only raises the shed threshold for a
/// momentarily-slow target.
pub(crate) async fn accept_open_udp_target(
    flow_id: u64,
    target: Target,
    target_socket: UdpSocket,
    context: &RelaySessionContext<'_>,
    session_tasks: &mut SessionTasks,
    flow_permit: Option<Arc<FlowPermit>>,
) -> Result<UdpTargetFlow, AnyError> {
    let target_socket = Arc::new(target_socket);
    let flow_control = TargetFlowControl::with_global_buffer(
        context.session_buffer.clone(),
        context.global_buffer.clone(),
    );
    let token = context.flow_tokens.next();
    let _ = send_udp_data(context.carrier_writer, flow_id, Bytes::new(), &flow_control).await?;
    let target_flow = UdpTargetFlow::new(token, Arc::clone(&target_socket), flow_control.clone())
        .track_metrics(context.metrics.begin_flow(RelayProtocol::Udp))
        .with_flow_permit(flow_permit);
    spawn_udp_reader(
        session_tasks,
        UdpReaderTask {
            flow_id,
            token,
            target_socket,
            flow_control,
            carrier_writer: context.carrier_writer.clone(),
            datagrams: context.datagrams.clone(),
            event_tx: context.event_tx.clone(),
            shutdown: context.shutdown.clone(),
            max_frame_size: context.limits.outbound_max_frame_size(),
            allow_stream_fallback: context.limits.peer_supports_udp_stream_fallback,
        },
    );
    if context.limits.privacy_log {
        info!(event = "udp.open", flow_id);
    } else {
        info!(event = "udp.open", flow_id, target = %target.log_safe());
    }
    Ok(target_flow)
}

pub(crate) async fn reject_udp_open_failure(
    flow_id: u64,
    target: &Target,
    failure: OpenFailure,
    context: &RelaySessionContext<'_>,
) -> Result<(), AnyError> {
    let privacy_log = context.limits.privacy_log;
    match failure {
        OpenFailure::PolicyDenied => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::PolicyDenied);
            if privacy_log {
                warn!(event = "udp.policy.denied", flow_id);
            } else {
                warn!(event = "udp.policy.denied", flow_id, target = %target.log_safe());
            }
            send_policy_denied(context.carrier_writer, flow_id).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_NORMAL).await?;
        }
        OpenFailure::ResourceLimit => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::ResourceLimit);
            if privacy_log {
                warn!(event = "udp.open.dial_limit", flow_id);
            } else {
                warn!(event = "udp.open.dial_limit", flow_id, target = %target.log_safe());
            }
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        }
        OpenFailure::TargetUnavailable(err) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::TargetUnavailable);
            if privacy_log {
                warn!(event = "udp.target.unavailable", flow_id, error = %err);
            } else {
                warn!(
                    event = "udp.target.unavailable",
                    flow_id,
                    target = %target.log_safe(),
                    error = %err
                );
            }
            send_error(
                context.carrier_writer,
                flow_id,
                ErrorCode::TargetUnavailable,
            )
            .await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        }
        OpenFailure::TargetTimeout => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Udp, FlowOpenFailure::TargetTimeout);
            if privacy_log {
                warn!(event = "udp.target.timeout", flow_id);
            } else {
                warn!(event = "udp.target.timeout", flow_id, target = %target.log_safe());
            }
            send_error(context.carrier_writer, flow_id, ErrorCode::TargetTimeout).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        }
    }
    Ok(())
}

/// Outcome of relaying one target-to-client UDP payload.
pub(crate) enum UdpEmit {
    /// The payload was sent (via QUIC DATAGRAM or a `UDP_DATA` frame).
    Sent,
    /// The flow was already aborted or removed before writing to the carrier,
    /// so the payload was discarded without emitting any wire bytes.
    DiscardedAborted,
    /// The payload exceeded both the datagram size and the frame limit and was
    /// dropped, as UDP permits.
    DroppedTooLarge,
    /// Native datagrams could not carry the payload and the peer disabled
    /// `UDP_DATA` stream fallback via `SETTINGS`.
    DroppedFallbackDisabled,
}

/// Sends one target-to-client UDP payload, preferring the QUIC DATAGRAM path
/// and falling back to a reliable `UDP_DATA` frame when datagrams are
/// unavailable or the payload is too large for the current datagram size,
/// unless the peer disabled UDP-over-stream fallback in `SETTINGS`.
pub(crate) async fn emit_udp_to_client(
    carrier_writer: &CarrierWriter,
    datagrams: Option<&BoxedDatagramChannel>,
    flow_id: u64,
    payload: &[u8],
    max_frame_size: usize,
    allow_stream_fallback: bool,
    flow_control: &TargetFlowControl,
) -> Result<UdpEmit, AnyError> {
    if flow_control.is_aborted() || flow_control.is_slot_removed() {
        return Ok(UdpEmit::DiscardedAborted);
    }
    if let Some(channel) = datagrams {
        match try_send_udp_datagram(channel, flow_id, payload) {
            DatagramAttempt::Sent => return Ok(UdpEmit::Sent),
            DatagramAttempt::FallBack => {}
        }
    }
    if !allow_stream_fallback {
        return Ok(UdpEmit::DroppedFallbackDisabled);
    }
    if udp_payload_exceeds_frame_limit(payload.len(), max_frame_size) {
        return Ok(UdpEmit::DroppedTooLarge);
    }
    if send_udp_data(
        carrier_writer,
        flow_id,
        Bytes::copy_from_slice(payload),
        flow_control,
    )
    .await?
    {
        Ok(UdpEmit::Sent)
    } else {
        Ok(UdpEmit::DiscardedAborted)
    }
}

pub(crate) enum DatagramAttempt {
    Sent,
    FallBack,
}

/// Attempts to send one UDP payload over the datagram channel. Returns
/// `FallBack` when the datagram is too large for the current size or datagrams
/// are unavailable, so the caller can use the reliable frame path.
pub(crate) fn try_send_udp_datagram(
    channel: &BoxedDatagramChannel,
    flow_id: u64,
    payload: &[u8],
) -> DatagramAttempt {
    let Some(max_datagram_size) = channel.max_datagram_size() else {
        return DatagramAttempt::FallBack;
    };
    let Ok(overhead) = datagram::overhead(flow_id) else {
        return DatagramAttempt::FallBack;
    };
    if overhead.saturating_add(payload.len()) > max_datagram_size {
        return DatagramAttempt::FallBack;
    }
    let mut encoded = BytesMut::with_capacity(overhead + payload.len());
    if datagram::encode(flow_id, payload, &mut encoded).is_err() {
        return DatagramAttempt::FallBack;
    }
    match channel.send(encoded.freeze()) {
        DatagramSendOutcome::Sent => DatagramAttempt::Sent,
        DatagramSendOutcome::TooLarge | DatagramSendOutcome::Unavailable => {
            DatagramAttempt::FallBack
        }
    }
}

pub(crate) fn udp_payload_exceeds_frame_limit(payload_len: usize, max_payload_len: usize) -> bool {
    payload_len > max_payload_len
}

pub(crate) async fn send_udp_data(
    writer: &CarrierWriter,
    flow_id: u64,
    payload: Bytes,
    flow_control: &TargetFlowControl,
) -> Result<bool, AnyError> {
    let frame = Frame::new(FrameType::UdpData, 0, flow_id, payload)?;
    write_flow_frame_locked(writer, &frame, flow_control).await
}

pub(crate) async fn send_flow_terminal_udp_error(
    writer: &CarrierWriter,
    flow_id: u64,
    code: ErrorCode,
    flow_control: &TargetFlowControl,
) -> Result<(), AnyError> {
    let mut err_payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut err_payload)?;
    let err_frame = Frame::new(FrameType::Error, 0, flow_id, err_payload.freeze())?;
    let mut close_payload = BytesMut::new();
    UdpClose::new(UDP_CLOSE_ERROR).encode(&mut close_payload)?;
    let close_frame = Frame::new(FrameType::UdpClose, 0, flow_id, close_payload.freeze())?;
    write_flow_terminal_frames_locked(writer, &[err_frame, close_frame], flow_control).await
}

pub(crate) async fn send_udp_close(
    writer: &CarrierWriter,
    flow_id: u64,
    close_code: u16,
) -> Result<(), AnyError> {
    let mut payload = BytesMut::new();
    UdpClose::new(close_code).encode(&mut payload)?;
    let frame = Frame::new(FrameType::UdpClose, 0, flow_id, payload.freeze())?;
    write_frame_locked(writer, &frame).await
}
