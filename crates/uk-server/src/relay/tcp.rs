use std::{sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use rand::RngCore;
use tokio::{net::TcpStream, sync::mpsc};
use tracing::{debug, info, warn};
use uk_auth::unix_now;
use uk_proto::{
    ErrorCode, ErrorPayload, FLOW_SHAPING_MAX_PAD_BYTES, FLOW_SHAPING_MIN_PAD_BYTES, Frame,
    FrameType, TCP_CLOSE_ERROR, TCP_CLOSE_NORMAL, TCP_OPEN_FLAGS_NONE, Target, TcpClose, TcpOpen,
    UDP_CLOSE_ERROR, is_client_initiated_flow_id, random_padding_frame,
};

use super::context::{
    AnyError, CarrierWriter, EnqueueError, FlowEventSender, FlowPermit, FlowSlot, FlowTable,
    FlowToken, HalfCloseSide, OpenFailure, OpenFlowCancel, OpenSlotRejection, RelaySessionContext,
    SessionShutdown, TargetFlow, TargetFlowControl, TargetFlowIdentity, TargetReadEofCloseClaim,
    TcpDataDisposition, claim_protocol_mismatch_slot, max_in_flight_open_tasks,
    open_target_flow_mut, remove_flow_slot,
};
use super::session::{
    OpenCollisionResolution, close_collided_flow_slot, reject_invalid_client_relay_flow_id,
    send_error, send_policy_denied, send_resource_limit, target_write_queue_capacity,
    validate_client_relay_flow_id, write_flow_frame_locked, write_flow_frames_locked,
    write_flow_terminal_frames_locked, write_frame_locked,
};
use super::tasks::{
    SessionTasks, TargetOpenTask, TargetReaderTask, TargetWriterTask, spawn_half_close_timer,
    spawn_target_open, spawn_target_reader, spawn_target_writer,
};
use super::udp::send_udp_close;

use crate::observability::{FlowOpenFailure, RelayProtocol};
/// Whether a `TCP_CLOSE(NORMAL)` should start a half-close drain timer.
///
/// Only the close that actually half-closes the flow qualifies. Testing the
/// target read side alone would arm a fresh timer for every duplicate
/// `TCP_CLOSE`, since a repeat leaves the slot in place with that side open.
pub(crate) const fn should_start_half_close_drain(target: &TargetFlow) -> bool {
    target.client_to_target_open && target.target_to_client_open
}

pub(crate) fn handle_target_read_closed(
    flow_id: u64,
    token: FlowToken,
    tcp_half_close_timeout: Option<Duration>,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) {
    if let Some(target) = open_target_flow_mut(target_writers, flow_id) {
        if target.token != token {
            return;
        }
        if target.control.is_aborted() {
            target.mark_target_to_client_closed();
            target.cancel_half_close_timer();
            if !target.control.is_sending_terminal_error() {
                target.abort();
                remove_flow_slot(target_writers, flow_id);
                info!(event = "tcp.closed", flow_id);
            }
            return;
        }
        target.mark_target_to_client_closed();
        info!(event = "tcp.target_read_closed", flow_id);
        if target.client_to_target_open {
            if let Some(timeout) = tcp_half_close_timeout {
                let timer = spawn_half_close_timer(
                    session_tasks,
                    flow_id,
                    token,
                    HalfCloseSide::TargetToClient,
                    timeout,
                    event_tx.clone(),
                    shutdown.clone(),
                );
                target.set_half_close_timer(timer);
            }
        }
        if target.is_removable() && !target.control.is_sending_terminal_error() {
            target.cancel_half_close_timer();
            remove_flow_slot(target_writers, flow_id);
            info!(event = "tcp.closed", flow_id);
        }
    }
}

pub(crate) async fn handle_half_close_drain_expired(
    flow_id: u64,
    token: FlowToken,
    closed_side: HalfCloseSide,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    match expire_half_close_drain(flow_id, token, closed_side, target_writers) {
        HalfCloseDrainDecision::Ignored => {}
        HalfCloseDrainDecision::RemoveSilent => {
            remove_flow_slot(target_writers, flow_id);
            info!(event = "tcp.closed", flow_id);
        }
        HalfCloseDrainDecision::ClosePeer { remove } => {
            if remove {
                remove_flow_slot(target_writers, flow_id);
                info!(event = "tcp.half_close_timeout", flow_id, side = ?closed_side);
            }
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_NORMAL).await?;
        }
        HalfCloseDrainDecision::Abort { remove } => {
            // The target half-closed and the client never finished its
            // upload, so pending client-to-target bytes are gone. Tell the
            // client the flow ended with an error instead of letting it
            // discover the silence; remove the slot first so any background
            // task cannot race to emit a duplicate close and a failed tell
            // never leaves the dead flow pinned in the table.
            if remove {
                remove_flow_slot(target_writers, flow_id);
                info!(event = "tcp.half_close_timeout", flow_id, side = ?closed_side);
            }
            if let Err(err) = send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await
            {
                warn!(event = "tcp.half_close_timeout.close_send_failed", flow_id, error = %err);
            }
        }
    }
    Ok(())
}

pub(crate) fn expire_half_close_drain(
    flow_id: u64,
    token: FlowToken,
    closed_side: HalfCloseSide,
    target_writers: &mut FlowTable,
) -> HalfCloseDrainDecision {
    let Some(target) = open_target_flow_mut(target_writers, flow_id) else {
        return HalfCloseDrainDecision::Ignored;
    };
    if target.token != token {
        return HalfCloseDrainDecision::Ignored;
    }

    let matched_abort = match closed_side {
        HalfCloseSide::TargetToClient
            if !target.target_to_client_open && target.client_to_target_open =>
        {
            true
        }
        HalfCloseSide::ClientToTarget
            if !target.client_to_target_open && target.target_to_client_open =>
        {
            false
        }
        _ => return HalfCloseDrainDecision::Ignored,
    };

    if !matched_abort {
        match target.control.try_claim_target_read_eof_close_for_timeout() {
            TargetReadEofCloseClaim::Claimed => {}
            TargetReadEofCloseClaim::InFlight => {
                // `TargetReader` already claimed EOF close and is writing the
                // sole `TCP_CLOSE(NORMAL)`; keep the slot pinned until
                // `FlowEvent::ReadClosed` retires it.
                return HalfCloseDrainDecision::Ignored;
            }
            TargetReadEofCloseClaim::AlreadySent => {
                // `TargetReader` already emitted `TCP_CLOSE(NORMAL)` and its
                // `ReadClosed` event is queued; atomically claim `ACTIVE ->
                // ABORTED` before retiring silently so a concurrent
                // `TargetWriter` cannot win `try_abort_for_error()` while we
                // remove the slot (and if `SENDING_ERROR` is already in
                // flight, keep the slot pinned until it finishes).
                if !target.control.try_abort() && target.control.is_sending_terminal_error() {
                    return HalfCloseDrainDecision::Ignored;
                }
                target.abort();
                return HalfCloseDrainDecision::RemoveSilent;
            }
        }
    }

    if target.control.try_abort() {
        target.abort();
        if matched_abort {
            HalfCloseDrainDecision::Abort {
                remove: target.is_removable(),
            }
        } else {
            HalfCloseDrainDecision::ClosePeer {
                remove: target.is_removable(),
            }
        }
    } else if target.control.is_sending_terminal_error() {
        HalfCloseDrainDecision::Ignored
    } else {
        target.abort();
        HalfCloseDrainDecision::RemoveSilent
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HalfCloseDrainDecision {
    Ignored,
    RemoveSilent,
    ClosePeer { remove: bool },
    Abort { remove: bool },
}

pub(crate) fn handle_target_write_closed(
    flow_id: u64,
    token: FlowToken,
    target_writers: &mut FlowTable,
) {
    if let Some(target) = open_target_flow_mut(target_writers, flow_id) {
        if target.token != token {
            return;
        }
        target.mark_target_write_closed();
        if target.control.is_aborted() {
            target.cancel_half_close_timer();
            if !target.control.is_sending_terminal_error() {
                target.abort();
            }
        }
        if target.is_removable() && !target.control.is_sending_terminal_error() {
            target.cancel_half_close_timer();
            remove_flow_slot(target_writers, flow_id);
            info!(event = "tcp.closed", flow_id);
        }
    }
}

/// Waits for the next thing the session loop has to act on.
///
/// Every future used as a branch here must be cancellation safe, because
/// `select!` drops the losers. `FrameReader::read_frame` buffers inside the
/// reader rather than inside the future, so a frame that is still arriving when
/// another branch fires is resumed intact on the next call; using the free
/// `read_frame` function here would discard the bytes already taken from the
/// carrier and resynchronise part-way through a frame.
pub(crate) async fn handle_tcp_data_frame(
    frame: Frame,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let flow_id = frame.header.id;
    if let Err(rejection) = validate_client_relay_flow_id(flow_id) {
        return reject_invalid_client_relay_flow_id(
            context,
            flow_id,
            rejection,
            "tcp data flow id must be non-zero",
        )
        .await;
    }
    match tcp_data_disposition(flow_id, &frame.payload, target_writers) {
        TcpDataDisposition::UnknownFlow => {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        }
        TcpDataDisposition::OtherProtocolFlow => {
            if claim_protocol_mismatch_slot(target_writers, flow_id) {
                send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
                send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
            }
        }
        TcpDataDisposition::OpeningFlow => {
            remove_flow_slot(target_writers, flow_id);
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        }
        TcpDataDisposition::EmptyPayload => {}
        TcpDataDisposition::ForwardPayload => {
            forward_tcp_data_frame(flow_id, frame.payload, context, target_writers).await?;
        }
    }
    Ok(())
}

pub(crate) async fn forward_tcp_data_frame(
    flow_id: u64,
    payload: Bytes,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let Some(target) = open_target_flow_mut(target_writers, flow_id) else {
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        return Ok(());
    };
    let enqueue_result = target.enqueue_data(
        payload,
        context.limits.max_buffered_bytes_per_flow,
        context.limits.max_buffered_bytes_per_session,
    );
    finish_tcp_data_enqueue(flow_id, enqueue_result, context, target_writers).await
}

pub(crate) async fn finish_tcp_data_enqueue(
    flow_id: u64,
    enqueue_result: Result<(), EnqueueError>,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let mut should_remove = false;
    let mut should_send_resource_limit = false;
    if let Some(target) = open_target_flow_mut(target_writers, flow_id) {
        match enqueue_result {
            Ok(()) => {}
            Err(EnqueueError::Closed) => {
                target.mark_client_to_target_closed();
                should_remove =
                    target.is_removable() && !target.control.is_sending_terminal_error();
            }
            Err(EnqueueError::ResourceLimit) => {
                if target.control.try_abort() {
                    target.abort();
                    should_remove = true;
                    should_send_resource_limit = true;
                } else if !target.control.is_sending_terminal_error() {
                    target.abort();
                    should_remove = true;
                }
            }
        }
    }
    if should_remove {
        remove_flow_slot(target_writers, flow_id);
    }
    if should_send_resource_limit {
        send_resource_limit(context.carrier_writer, flow_id).await?;
        send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
    }
    Ok(())
}

pub(crate) async fn handle_tcp_close_frame(
    frame: Frame,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) -> Result<(), AnyError> {
    let flow_id = frame.header.id;
    if let Err(rejection) = validate_client_relay_flow_id(flow_id) {
        return reject_invalid_client_relay_flow_id(
            context,
            flow_id,
            rejection,
            "tcp close flow id must be non-zero",
        )
        .await;
    }
    let mut payload = frame.payload;
    let close = match TcpClose::decode(&mut payload) {
        Ok(close) => close,
        Err(err) => {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            return Err(err.into());
        }
    };
    if matches!(
        target_writers.get(&flow_id),
        Some(FlowSlot::OpeningUdp(_) | FlowSlot::Udp(_))
    ) {
        if claim_protocol_mismatch_slot(target_writers, flow_id) {
            send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
            send_udp_close(context.carrier_writer, flow_id, UDP_CLOSE_ERROR).await?;
        }
        return Ok(());
    }
    let should_remove = match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::OpeningTcp(_)) => true,
        Some(FlowSlot::Tcp(target)) => {
            if close.close_code == TCP_CLOSE_NORMAL {
                let should_start_drain_timer = should_start_half_close_drain(target);
                let token = target.token;
                target.close_client_to_target();
                if target.target_to_client_open {
                    if should_start_drain_timer && !target.control.is_aborted() {
                        if let Some(timeout) = context.limits.tcp_half_close_timeout {
                            let timer = spawn_half_close_timer(
                                session_tasks,
                                flow_id,
                                token,
                                HalfCloseSide::ClientToTarget,
                                timeout,
                                context.event_tx.clone(),
                                context.shutdown.clone(),
                            );
                            target.set_half_close_timer(timer);
                        }
                    }
                    false
                } else {
                    target.cancel_half_close_timer();
                    target.is_removable()
                }
            } else {
                target.abort();
                true
            }
        }
        Some(FlowSlot::OpeningUdp(_) | FlowSlot::Udp(_)) | None => false,
    };
    if should_remove {
        remove_flow_slot(target_writers, flow_id);
    }
    Ok(())
}

pub(crate) async fn handle_client_flow_status_frame(
    frame: Frame,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
) -> Result<(), AnyError> {
    let flow_id = frame.header.id;
    if flow_id == 0 && frame.header.frame_type == FrameType::Error {
        validate_client_flow_status_payload(frame.header.frame_type, frame.payload)?;
        return Err("connection error from client".into());
    }
    if let Err(rejection) = validate_client_relay_flow_id(flow_id) {
        return reject_invalid_client_relay_flow_id(
            context,
            flow_id,
            rejection,
            "flow status id must be non-zero",
        )
        .await;
    }
    if let Err(err) = validate_client_flow_status_payload(frame.header.frame_type, frame.payload) {
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        return Err(err);
    }

    abort_client_flow(flow_id, target_writers);
    Ok(())
}

pub(crate) fn abort_client_flow(flow_id: u64, target_writers: &mut FlowTable) {
    let protocol = match target_writers.get_mut(&flow_id) {
        Some(FlowSlot::OpeningTcp(_)) => Some("tcp"),
        Some(FlowSlot::OpeningUdp(_)) => Some("udp"),
        Some(FlowSlot::Tcp(target)) => {
            target.abort();
            Some("tcp")
        }
        Some(FlowSlot::Udp(target)) => {
            target.abort();
            Some("udp")
        }
        None => None,
    };
    if let Some(protocol) = protocol {
        remove_flow_slot(target_writers, flow_id);
        info!(event = "client_flow.aborted", flow_id, protocol);
    }
}

pub(crate) fn validate_client_flow_status_payload(
    frame_type: FrameType,
    mut payload: Bytes,
) -> Result<(), AnyError> {
    let status = ErrorPayload::decode(&mut payload)?;
    match frame_type {
        FrameType::Error => Ok(()),
        FrameType::PolicyDenied if status.code == ErrorCode::PolicyDenied => Ok(()),
        FrameType::ResourceLimit if status.code == ErrorCode::ResourceLimit => Ok(()),
        FrameType::PolicyDenied | FrameType::ResourceLimit => {
            Err("unexpected client flow status code".into())
        }
        _ => Err("unexpected client flow status frame".into()),
    }
}

pub(crate) fn check_open_slot(
    flow_id: u64,
    target_writers: &FlowTable,
    max_streams: u64,
) -> Result<(), OpenSlotRejection> {
    if !is_client_initiated_flow_id(flow_id) {
        return Ok(());
    }
    if target_writers.contains_key(&flow_id) {
        return Err(OpenSlotRejection::DuplicateFlowId);
    }
    if target_writers.len() as u64 >= max_streams {
        return Err(OpenSlotRejection::ResourceLimit);
    }
    Ok(())
}

pub(crate) fn tcp_data_disposition(
    flow_id: u64,
    payload: &Bytes,
    target_writers: &FlowTable,
) -> TcpDataDisposition {
    match target_writers.get(&flow_id) {
        None => TcpDataDisposition::UnknownFlow,
        Some(FlowSlot::OpeningTcp(_)) => TcpDataDisposition::OpeningFlow,
        Some(FlowSlot::OpeningUdp(_) | FlowSlot::Udp(_)) => TcpDataDisposition::OtherProtocolFlow,
        Some(FlowSlot::Tcp(_)) if payload.is_empty() => TcpDataDisposition::EmptyPayload,
        Some(FlowSlot::Tcp(_)) => TcpDataDisposition::ForwardPayload,
    }
}

pub(crate) async fn handle_tcp_open_frame(
    context: &RelaySessionContext<'_>,
    frame: Frame,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) -> Result<(), AnyError> {
    context.metrics.record_flow_open_request(RelayProtocol::Tcp);
    if is_client_initiated_flow_id(frame.header.id)
        && target_writers.contains_key(&frame.header.id)
        && close_collided_flow_slot(context, frame.header.id, target_writers).await?
            == OpenCollisionResolution::CollisionHandled
    {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
        return Ok(());
    }
    match check_open_slot(frame.header.id, target_writers, context.limits.max_streams) {
        Ok(()) => {}
        Err(OpenSlotRejection::DuplicateFlowId) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
            return Ok(());
        }
        Err(OpenSlotRejection::ResourceLimit) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, frame.header.id).await?;
            send_tcp_close(context.carrier_writer, frame.header.id, TCP_CLOSE_ERROR).await?;
            return Ok(());
        }
    }

    if let Some((flow_id, target)) = validate_tcp_open_request(context, frame).await? {
        let Some(policy) = context
            .security
            .policy_snapshot(&context.identity, unix_now())
        else {
            reject_open_failure(flow_id, &target, OpenFailure::PolicyDenied, context).await?;
            return Ok(());
        };
        debug!(
            event = "tcp.open.policy_snapshot",
            flow_id,
            security_generation = policy.generation
        );
        let max_open =
            max_in_flight_open_tasks(context.limits.max_streams, context.global_flows.limit());
        if session_tasks.tracked_open_tasks() >= max_open {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
            return Ok(());
        }
        let Some(flow_permit) = context.global_flows.try_acquire() else {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::ResourceLimit);
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
            return Ok(());
        };
        let cancel = OpenFlowCancel::with_permit(context.flow_tokens.next(), Some(flow_permit));
        let task_handle = spawn_target_open(
            session_tasks,
            TargetOpenTask {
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
        target_writers.insert(flow_id, FlowSlot::OpeningTcp(cancel));
    }
    Ok(())
}

pub(crate) async fn validate_tcp_open_request(
    context: &RelaySessionContext<'_>,
    frame: Frame,
) -> Result<Option<(u64, Target)>, AnyError> {
    let flow_id = frame.header.id;
    if flow_id == 0 {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        return Err("tcp flow id must be non-zero".into());
    }
    if !is_client_initiated_flow_id(flow_id) {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        warn!(event = "tcp.open.reserved_flow_id", flow_id);
        return Ok(None);
    }

    let mut payload = frame.payload;
    let open = match TcpOpen::decode(&mut payload) {
        Ok(open) => open,
        Err(err) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
            send_error(
                context.carrier_writer,
                flow_id,
                ErrorCode::from_protocol_error(&err),
            )
            .await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
            warn!(event = "tcp.open.invalid", flow_id, error = %err);
            return Ok(None);
        }
    };
    if open.open_flags != TCP_OPEN_FLAGS_NONE {
        context
            .metrics
            .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::Protocol);
        send_error(context.carrier_writer, flow_id, ErrorCode::Protocol).await?;
        send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        return Ok(None);
    }

    Ok(Some((flow_id, open.target)))
}

pub(crate) async fn handle_tcp_open_completed(
    flow_id: u64,
    token: FlowToken,
    target: Target,
    result: Result<TcpStream, OpenFailure>,
    context: &RelaySessionContext<'_>,
    target_writers: &mut FlowTable,
    session_tasks: &mut SessionTasks,
) -> Result<(), AnyError> {
    // The token must match *this* open attempt, not merely "some open is
    // pending": the producer's cancellation check is not atomic with the send,
    // so a close plus re-open can slip in between and would otherwise get the
    // previous attempt's stream wired in, under a target the client never
    // requested for that flow.
    let flow_permit = match target_writers.get(&flow_id) {
        Some(FlowSlot::OpeningTcp(cancel)) if cancel.token == token => cancel.permit.clone(),
        _ => return Ok(()),
    };

    match result {
        Ok(target_stream) => {
            let target_flow = match accept_open_target(
                flow_id,
                target,
                target_stream,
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
            target_writers.insert(flow_id, FlowSlot::Tcp(target_flow));
        }
        Err(err) => {
            remove_flow_slot(target_writers, flow_id);
            reject_open_failure(flow_id, &target, err, context).await?;
        }
    }
    Ok(())
}

pub(crate) async fn accept_open_target(
    flow_id: u64,
    target: Target,
    target_stream: TcpStream,
    context: &RelaySessionContext<'_>,
    session_tasks: &mut SessionTasks,
    flow_permit: Option<Arc<FlowPermit>>,
) -> Result<TargetFlow, AnyError> {
    let (target_reader, target_writer) = target_stream.into_split();
    let (target_writer_tx, target_writer_rx) = mpsc::channel(target_write_queue_capacity(
        context.limits.max_buffered_bytes_per_flow,
    ));
    let flow_control = TargetFlowControl::with_global_buffer(
        context.session_buffer.clone(),
        context.global_buffer.clone(),
    );
    let token = context.flow_tokens.next();
    let identity = TargetFlowIdentity { flow_id, token };
    send_open_ack(context, flow_id, &flow_control).await?;
    let target_flow = TargetFlow::new(token, target_writer_tx, flow_control.clone())
        .track_metrics(context.metrics.begin_flow(RelayProtocol::Tcp))
        .with_flow_permit(flow_permit);
    spawn_target_reader(
        session_tasks,
        TargetReaderTask {
            identity,
            target_reader,
            flow_control: flow_control.clone(),
            carrier_writer: context.carrier_writer.clone(),
            event_tx: context.event_tx.clone(),
            shutdown: context.shutdown.clone(),
            data_frame_size: context.limits.data_frame_size,
            supports_padding: context.limits.supports_padding,
        },
    );
    spawn_target_writer(
        session_tasks,
        TargetWriterTask {
            identity,
            target_writer,
            commands: target_writer_rx,
            flow_control,
            carrier_writer: context.carrier_writer.clone(),
            event_tx: context.event_tx.clone(),
            shutdown: context.shutdown.clone(),
            write_timeout: context.limits.carrier_write_timeout,
        },
    );
    if context.limits.privacy_log {
        info!(event = "tcp.open", flow_id);
    } else {
        info!(event = "tcp.open", flow_id, target = %target.log_safe());
    }
    Ok(target_flow)
}

pub(crate) async fn reject_open_failure(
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
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::PolicyDenied);
            if privacy_log {
                warn!(event = "policy.denied", flow_id);
            } else {
                warn!(event = "policy.denied", flow_id, target = %target.log_safe());
            }
            send_policy_denied(context.carrier_writer, flow_id).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_NORMAL).await?;
        }
        OpenFailure::ResourceLimit => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::ResourceLimit);
            if privacy_log {
                warn!(event = "tcp.open.dial_limit", flow_id);
            } else {
                warn!(event = "tcp.open.dial_limit", flow_id, target = %target.log_safe());
            }
            send_resource_limit(context.carrier_writer, flow_id).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        }
        OpenFailure::TargetUnavailable(err) => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::TargetUnavailable);
            if privacy_log {
                warn!(event = "target.unavailable", flow_id, error = %err);
            } else {
                warn!(
                    event = "target.unavailable",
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
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        }
        OpenFailure::TargetTimeout => {
            context
                .metrics
                .record_flow_open_failure(RelayProtocol::Tcp, FlowOpenFailure::TargetTimeout);
            if privacy_log {
                warn!(event = "target.timeout", flow_id);
            } else {
                warn!(event = "target.timeout", flow_id, target = %target.log_safe());
            }
            send_error(context.carrier_writer, flow_id, ErrorCode::TargetTimeout).await?;
            send_tcp_close(context.carrier_writer, flow_id, TCP_CLOSE_ERROR).await?;
        }
    }
    Ok(())
}

pub(crate) async fn send_open_ack(
    context: &RelaySessionContext<'_>,
    flow_id: u64,
    flow_control: &TargetFlowControl,
) -> Result<(), AnyError> {
    if context.limits.supports_padding {
        let max_frame_size = context.limits.outbound_max_frame_size();
        let pad_cap = FLOW_SHAPING_MAX_PAD_BYTES.min(max_frame_size);
        let pad_min = FLOW_SHAPING_MIN_PAD_BYTES.min(pad_cap);
        if pad_cap > 0 {
            let ack_frame = Frame::new(FrameType::TcpData, 0, flow_id, Bytes::new())?;
            let pad_frame = {
                let mut rng = rand::thread_rng();
                random_padding_frame(pad_min, pad_cap, || rng.next_u64())?
            };
            let _ = write_flow_frames_locked(
                context.carrier_writer,
                &[ack_frame, pad_frame],
                flow_control,
            )
            .await?;
            return Ok(());
        }
    }
    let _ = send_tcp_data(context.carrier_writer, flow_id, Bytes::new(), flow_control).await?;
    Ok(())
}

pub(crate) async fn send_tcp_data(
    writer: &CarrierWriter,
    flow_id: u64,
    payload: Bytes,
    flow_control: &TargetFlowControl,
) -> Result<bool, AnyError> {
    let frame = Frame::new(FrameType::TcpData, 0, flow_id, payload)?;
    write_flow_frame_locked(writer, &frame, flow_control).await
}

pub(crate) async fn send_flow_tcp_close(
    writer: &CarrierWriter,
    flow_id: u64,
    close_code: u16,
    flow_control: &TargetFlowControl,
) -> Result<bool, AnyError> {
    let mut payload = BytesMut::new();
    TcpClose::new(close_code).encode(&mut payload)?;
    let frame = Frame::new(FrameType::TcpClose, 0, flow_id, payload.freeze())?;
    write_flow_frame_locked(writer, &frame, flow_control).await
}

pub(crate) async fn send_flow_terminal_tcp_error(
    writer: &CarrierWriter,
    flow_id: u64,
    code: ErrorCode,
    flow_control: &TargetFlowControl,
) -> Result<(), AnyError> {
    let mut err_payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut err_payload)?;
    let err_frame = Frame::new(FrameType::Error, 0, flow_id, err_payload.freeze())?;
    let mut close_payload = BytesMut::new();
    TcpClose::new(TCP_CLOSE_ERROR).encode(&mut close_payload)?;
    let close_frame = Frame::new(FrameType::TcpClose, 0, flow_id, close_payload.freeze())?;
    write_flow_terminal_frames_locked(writer, &[err_frame, close_frame], flow_control).await
}

pub(crate) async fn send_tcp_close(
    writer: &CarrierWriter,
    flow_id: u64,
    close_code: u16,
) -> Result<(), AnyError> {
    let mut payload = BytesMut::new();
    TcpClose::new(close_code).encode(&mut payload)?;
    let frame = Frame::new(FrameType::TcpClose, 0, flow_id, payload.freeze())?;
    write_frame_locked(writer, &frame).await
}
