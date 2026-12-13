use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use rand::{Rng, RngCore};
use tokio::{
    io::AsyncWrite,
    sync::{mpsc, watch},
    time,
};
use tracing::{Instrument, debug, info_span, warn};
use uk_proto::{
    BoxedCarrierReader, ErrorCode, ErrorPayload, FLOW_ID_STEP, Frame, FrameIoError, FrameReader,
    FrameType, TCP_CLOSE_ERROR, TCP_CLOSE_NORMAL, TcpClose, UDP_CLOSE_ERROR, UDP_CLOSE_NORMAL,
    UdpClose, datagram, is_client_initiated_flow_id, validate_connection_frame, varint::MAX_VARINT,
    write_frame, write_frames,
};

use super::context::{
    AnyError, BufferReserveError, BufferedFlowFrame, CarrierWriter, ClientFlowRoute,
    ClientSessionBufferControl, ClientSessionShutdown, ClientSessionTaskKind, ClientSessionTasks,
    FlowFrameRoute, FlowProtocol, KeepalivePong, LocalSocksStream, OpenResponse,
    PendingOpenLocalRead, ShutdownSignal, sample_keepalive_interval,
};
use super::session_manager::ClientSession;
use super::udp::deliver_inbound_udp_datagram;
use crate::socks5;

const KEEPALIVE_NONCE_LEN: usize = 8;
const KEEPALIVE_MIN_PAD_LEN: usize = 16;
const KEEPALIVE_MAX_PAD_LEN: usize = 248;
const KEEPALIVE_MAX_PAYLOAD_LEN: usize = KEEPALIVE_NONCE_LEN + KEEPALIVE_MAX_PAD_LEN;

pub(crate) async fn peek_when_pending_buffer_full(
    local: &LocalSocksStream,
) -> PendingOpenLocalRead {
    local.peek_for_overflow().await
}

pub(crate) fn allocate_client_flow_id(next_flow_id: &AtomicU64) -> Option<u64> {
    let mut current = next_flow_id.load(Ordering::Relaxed);
    loop {
        if current > MAX_VARINT {
            return None;
        }
        let next = current.saturating_add(FLOW_ID_STEP);
        match next_flow_id.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Some(current),
            Err(actual) => current = actual,
        }
    }
}

pub(crate) fn next_keepalive_nonce(counter: &AtomicU64) -> Option<u64> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(next),
            Err(actual) => current = actual,
        }
    }
}

pub(crate) fn keepalive_nonce_payload(nonce: u64) -> Bytes {
    let mut rng = rand::thread_rng();
    let pad_len = rng.gen_range(KEEPALIVE_MIN_PAD_LEN..=KEEPALIVE_MAX_PAD_LEN);
    let mut buf = vec![0_u8; KEEPALIVE_NONCE_LEN + pad_len];
    buf[..KEEPALIVE_NONCE_LEN].copy_from_slice(&nonce.to_be_bytes());
    rng.fill_bytes(&mut buf[KEEPALIVE_NONCE_LEN..]);
    Bytes::from(buf)
}

pub(crate) fn decode_keepalive_nonce(payload: &Bytes) -> Option<u64> {
    if payload.len() < KEEPALIVE_NONCE_LEN || payload.len() > KEEPALIVE_MAX_PAYLOAD_LEN {
        return None;
    }
    let bytes: [u8; 8] = payload[..KEEPALIVE_NONCE_LEN].try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

pub(crate) fn record_matching_pong(
    outstanding_ping_nonce: &AtomicU64,
    last_pong_nonce: &AtomicU64,
    payload: &Bytes,
) -> KeepalivePong {
    let Some(nonce) = decode_keepalive_nonce(payload) else {
        return KeepalivePong::InvalidPayload;
    };
    let expected_nonce = outstanding_ping_nonce.load(Ordering::SeqCst);
    if expected_nonce == 0 || nonce != expected_nonce {
        return KeepalivePong::Unexpected {
            nonce,
            expected_nonce,
        };
    }
    last_pong_nonce.store(nonce, Ordering::SeqCst);
    KeepalivePong::Matched(nonce)
}

pub(crate) fn spawn_carrier_reader_into(
    tasks: &mut ClientSessionTasks,
    carrier_reader: BoxedCarrierReader,
    session: &Arc<ClientSession>,
) {
    let correlation_id = session.correlation_id;
    let task_session = Arc::clone(session);
    let mut frame_reader = FrameReader::new(carrier_reader, task_session.limits);
    let task = async move {
        loop {
            let frame = tokio::select! {
                frame = frame_reader.read_frame() => frame,
                () = task_session.shutdown.closed() => return,
            };
            match frame {
                Ok(frame) => {
                    if let Err(err) = handle_carrier_frame(&task_session, frame).await {
                        warn!(event = "client.session.frame.error", error = %err);
                        close_session(&task_session).await;
                        return;
                    }
                }
                Err(err) => {
                    if !matches!(err, FrameIoError::Closed) {
                        warn!(event = "client.session.read.error", error = %err);
                        report_frame_io_error(&task_session, &err).await;
                    }
                    close_session(&task_session).await;
                    return;
                }
            }
        }
    };
    tasks.spawn(
        ClientSessionTaskKind::CarrierReader,
        task.instrument(info_span!("client.session", correlation_id)),
    );
}

/// Receives inbound QUIC datagrams and delivers each to its flow, alongside
/// `UDP_DATA` frames. Does nothing when the session has no datagram channel.
pub(crate) fn spawn_datagram_reader_into(
    tasks: &mut ClientSessionTasks,
    session: &Arc<ClientSession>,
) {
    let Some(channel) = session.datagrams.clone() else {
        return;
    };
    let correlation_id = session.correlation_id;
    let task_session = Arc::clone(session);
    let task = async move {
        loop {
            let datagram = tokio::select! {
                result = channel.recv() => match result {
                    Ok(datagram) => datagram,
                    Err(_) => return,
                },
                () = task_session.shutdown.closed() => return,
            };
            match datagram::decode(datagram) {
                Ok((flow_id, payload)) => {
                    deliver_inbound_udp_datagram(&task_session, flow_id, payload).await;
                }
                Err(err) => {
                    debug!(event = "client.datagram.decode_error", error = %err);
                }
            }
        }
    };
    tasks.spawn(
        ClientSessionTaskKind::DatagramReader,
        task.instrument(info_span!("client.session", correlation_id)),
    );
}

/// Spawns the periodic keepalive task into `tasks`.
pub(crate) fn spawn_keepalive_into(
    tasks: &mut ClientSessionTasks,
    session: &Arc<ClientSession>,
    idle_timeout_seconds: u64,
    pong_timeout: Duration,
) {
    let correlation_id = session.correlation_id;
    let task_session = Arc::clone(session);
    let task = async move {
        loop {
            let Some(interval) = sample_keepalive_interval(idle_timeout_seconds) else {
                return;
            };
            tokio::select! {
                () = time::sleep(interval) => {}
                () = task_session.shutdown.closed() => return,
            }
            // A designated health session is the client's readiness carrier,
            // so it must stay alive even while no application flow is open.
            // Ordinary sessions (and draining sessions whose flows have all
            // finished) must not keep idle carriers alive; `has_open_flows`
            // also closes a draining session if pruning zombie routes empties
            // its flow table.
            let has_open = task_session.has_open_flows().await;
            if task_session.is_closed() {
                return;
            }
            if !has_open && !task_session.is_health_session() {
                continue;
            }
            let nonce = match task_session.write_ping().await {
                Ok(nonce) => nonce,
                Err(err) => {
                    debug!(event = "client.session.keepalive.error", error = %err);
                    task_session.close().await;
                    return;
                }
            };
            let pong_result = time::timeout(pong_timeout, task_session.wait_for_pong(nonce)).await;
            task_session.clear_outstanding_ping(nonce);
            match pong_result {
                Ok(true) => {}
                Ok(false) => return,
                Err(_) => {
                    if !task_session.is_closed() {
                        warn!(event = "client.session.keepalive.timeout");
                        task_session.close().await;
                    }
                    return;
                }
            }
        }
    };
    tasks.spawn(
        ClientSessionTaskKind::Keepalive,
        task.instrument(info_span!("client.session", correlation_id)),
    );
}

/// Rotates a carrier session out after its randomized maximum lifetime by
/// marking it draining (existing flows finish cleanly; new flows dial fresh
/// sessions).
pub(crate) fn spawn_session_lifetime_timer_into(
    tasks: &mut ClientSessionTasks,
    session: &Arc<ClientSession>,
    lifetime: Duration,
) {
    let correlation_id = session.correlation_id;
    let task_session = Arc::clone(session);
    let task = async move {
        tokio::select! {
            () = time::sleep(lifetime) => {
                debug!(
                    event = "client.session.lifetime_rotation",
                    lifetime_secs = lifetime.as_secs()
                );
                task_session.begin_drain().await;
            }
            () = task_session.shutdown.closed() => {}
        }
    };
    tasks.spawn(
        ClientSessionTaskKind::LifetimeRotation,
        task.instrument(info_span!("client.session", correlation_id)),
    );
}

pub(crate) async fn close_session(session: &ClientSession) {
    session.close().await;
}

pub(crate) async fn handle_carrier_frame(
    session: &ClientSession,
    frame: Frame,
) -> Result<(), AnyError> {
    match frame.header.frame_type {
        FrameType::TcpData
        | FrameType::TcpClose
        | FrameType::UdpData
        | FrameType::UdpClose
        | FrameType::Error
        | FrameType::PolicyDenied
        | FrameType::ResourceLimit => {
            if let Err(err) = validate_server_flow_frame(&frame) {
                report_protocol_error(session).await;
                return Err(err);
            }
            if is_connection_error_frame(&frame) {
                return Err("connection error from server".into());
            }
            let frame_type = frame.header.frame_type;
            let (flow_id, protocol, route) = {
                let mut flows = session.flows.lock().await;
                route_flow_frame(
                    frame,
                    &mut flows,
                    session.session_buffer.clone(),
                    session.max_buffered_bytes_per_flow,
                    session.max_buffered_bytes_per_session,
                )
            };
            let removed_flow = matches!(
                route,
                FlowFrameRoute::ProtocolMismatch
                    | FlowFrameRoute::FlowQueueFull
                    | FlowFrameRoute::SessionQueueFull
                    | FlowFrameRoute::FlowClosed
            );
            match route {
                FlowFrameRoute::InvalidFlowId => {
                    report_protocol_error(session).await;
                    return Err("invalid relay flow id from server".into());
                }
                FlowFrameRoute::ProtocolMismatch => {
                    warn!(
                        event = "client.flow.protocol_mismatch",
                        flow_id,
                        protocol = ?protocol,
                        frame_type = ?frame_type
                    );
                    session
                        .send_status_frame(FrameType::Error, flow_id, ErrorCode::Protocol)
                        .await?;
                    send_flow_error_close(session, flow_id, protocol, frame_type).await?;
                }
                FlowFrameRoute::FlowQueueFull => {
                    warn!(event = "client.flow.queue_full", flow_id);
                    session.send_resource_limit(flow_id).await?;
                    send_flow_error_close(session, flow_id, protocol, frame_type).await?;
                }
                FlowFrameRoute::SessionQueueFull => {
                    warn!(event = "client.session.queue_full", flow_id);
                    session.send_resource_limit(flow_id).await?;
                    send_flow_error_close(session, flow_id, protocol, frame_type).await?;
                }
                FlowFrameRoute::UnknownFlow
                | FlowFrameRoute::Enqueued
                | FlowFrameRoute::FlowClosed => {}
            }
            if removed_flow {
                let _ = session.close_if_drained().await;
            }
            Ok(())
        }
        FrameType::Ping => {
            if let Err(err) = validate_session_control_frame(&frame, FrameType::Ping) {
                report_protocol_error(session).await;
                return Err(err);
            }
            session.write_pong(&frame).await
        }
        FrameType::Pong => {
            if let Err(err) = validate_session_control_frame(&frame, FrameType::Pong) {
                report_protocol_error(session).await;
                return Err(err);
            }
            session.record_pong(&frame.payload);
            Ok(())
        }
        FrameType::Padding => handle_padding_frame(session, &frame).await,
        _ => {
            report_protocol_error(session).await;
            Err("unexpected frame on client session".into())
        }
    }
}

async fn handle_padding_frame(session: &ClientSession, frame: &Frame) -> Result<(), AnyError> {
    if !session.supports_padding {
        report_protocol_error(session).await;
        return Err("unexpected padding frame when padding is not negotiated".into());
    }
    if let Err(err) = validate_session_control_frame(frame, FrameType::Padding) {
        report_protocol_error(session).await;
        return Err(err);
    }
    Ok(())
}

pub(crate) async fn send_flow_error_close(
    session: &ClientSession,
    flow_id: u64,
    protocol: Option<FlowProtocol>,
    frame_type: FrameType,
) -> Result<(), AnyError> {
    match protocol {
        Some(FlowProtocol::Udp) => session.send_udp_close(flow_id, UDP_CLOSE_ERROR).await,
        Some(FlowProtocol::Tcp) => session.send_tcp_close(flow_id, TCP_CLOSE_ERROR).await,
        None => match frame_type {
            FrameType::UdpData | FrameType::UdpClose => {
                session.send_udp_close(flow_id, UDP_CLOSE_ERROR).await
            }
            _ => session.send_tcp_close(flow_id, TCP_CLOSE_ERROR).await,
        },
    }
}

pub(crate) async fn report_protocol_error(session: &ClientSession) {
    let _ = session.send_connection_error(ErrorCode::Protocol).await;
}

pub(crate) async fn report_frame_io_error(session: &ClientSession, error: &FrameIoError) {
    if let FrameIoError::Protocol(error) = error {
        let _ = session
            .send_connection_error(ErrorCode::from_protocol_error(error))
            .await;
    }
}

pub(crate) fn validate_session_control_frame(
    frame: &Frame,
    expected_type: FrameType,
) -> Result<(), AnyError> {
    validate_connection_frame(frame, expected_type)?;
    Ok(())
}

pub(crate) fn validate_server_flow_frame(frame: &Frame) -> Result<(), AnyError> {
    match frame.header.frame_type {
        FrameType::TcpData | FrameType::UdpData => Ok(()),
        FrameType::TcpClose => {
            let mut payload = frame.payload.clone();
            TcpClose::decode(&mut payload)?;
            Ok(())
        }
        FrameType::UdpClose => {
            let mut payload = frame.payload.clone();
            UdpClose::decode(&mut payload)?;
            Ok(())
        }
        FrameType::Error | FrameType::PolicyDenied | FrameType::ResourceLimit => {
            validate_flow_status(frame.header.frame_type, frame.payload.clone())
        }
        _ => Err("unexpected server flow frame".into()),
    }
}

pub(crate) fn is_connection_error_frame(frame: &Frame) -> bool {
    frame.header.frame_type == FrameType::Error && frame.header.id == 0
}

pub(crate) fn route_flow_frame(
    frame: Frame,
    flows: &mut HashMap<u64, ClientFlowRoute>,
    session_buffer: ClientSessionBufferControl,
    flow_byte_limit: usize,
    session_byte_limit: usize,
) -> (u64, Option<FlowProtocol>, FlowFrameRoute) {
    let flow_id = frame.header.id;
    if !is_client_initiated_flow_id(flow_id) {
        return (flow_id, None, FlowFrameRoute::InvalidFlowId);
    }

    let Some(route) = flows.get(&flow_id) else {
        return (flow_id, None, FlowFrameRoute::UnknownFlow);
    };
    let sender = route.sender.clone();
    let flow_buffer = route.flow_buffer.clone();
    let protocol = route.protocol;
    if !flow_frame_matches_protocol(protocol, frame.header.frame_type) {
        flows.remove(&flow_id);
        return (flow_id, Some(protocol), FlowFrameRoute::ProtocolMismatch);
    }

    let buffered_frame = match BufferedFlowFrame::new(
        frame,
        flow_buffer,
        session_buffer,
        flow_byte_limit,
        session_byte_limit,
    ) {
        Ok(frame) => frame,
        Err(BufferReserveError::FlowLimit) => {
            flows.remove(&flow_id);
            return (flow_id, Some(protocol), FlowFrameRoute::FlowQueueFull);
        }
        Err(BufferReserveError::SessionLimit) => {
            flows.remove(&flow_id);
            return (flow_id, Some(protocol), FlowFrameRoute::SessionQueueFull);
        }
    };

    let route = match sender.try_send(buffered_frame) {
        Ok(()) => FlowFrameRoute::Enqueued,
        Err(mpsc::error::TrySendError::Closed(_)) => FlowFrameRoute::FlowClosed,
        Err(mpsc::error::TrySendError::Full(_)) => FlowFrameRoute::FlowQueueFull,
    };
    if matches!(
        route,
        FlowFrameRoute::FlowClosed | FlowFrameRoute::FlowQueueFull
    ) {
        flows.remove(&flow_id);
    }
    (flow_id, Some(protocol), route)
}

pub(crate) fn flow_frame_matches_protocol(protocol: FlowProtocol, frame_type: FrameType) -> bool {
    match protocol {
        FlowProtocol::Tcp => matches!(
            frame_type,
            FrameType::TcpData
                | FrameType::TcpClose
                | FrameType::Error
                | FrameType::PolicyDenied
                | FrameType::ResourceLimit
        ),
        FlowProtocol::Udp => matches!(
            frame_type,
            FrameType::UdpData
                | FrameType::UdpClose
                | FrameType::Error
                | FrameType::PolicyDenied
                | FrameType::ResourceLimit
        ),
    }
}

pub(crate) fn validate_flow_status(frame_type: FrameType, payload: Bytes) -> Result<(), AnyError> {
    match frame_type {
        FrameType::Error => {
            let mut payload = payload;
            let _status = ErrorPayload::decode(&mut payload)?;
            Ok(())
        }
        FrameType::PolicyDenied => expect_error_payload(payload, ErrorCode::PolicyDenied),
        FrameType::ResourceLimit => expect_error_payload(payload, ErrorCode::ResourceLimit),
        _ => Err("unexpected flow status frame".into()),
    }
}

pub(crate) fn status_frame(
    frame_type: FrameType,
    flow_id: u64,
    code: ErrorCode,
) -> Result<Frame, AnyError> {
    let mut payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut payload)?;
    Ok(Frame::new(frame_type, 0, flow_id, payload.freeze())?)
}

pub(crate) fn decode_open_response(frame: Frame) -> Result<OpenResponse, AnyError> {
    match frame.header.frame_type {
        // Must be zero-length: `docs/spec-v1.0.md` defines the acknowledgement
        // as an empty TCP_DATA and makes anything else a protocol error, so a
        // coalesced ack is a non-conforming peer, not an optimisation to accept.
        FrameType::TcpData if frame.payload.is_empty() => Ok(OpenResponse::Accepted),
        FrameType::PolicyDenied => {
            expect_error_payload(frame.payload, ErrorCode::PolicyDenied)?;
            Ok(OpenResponse::Rejected(socks5::Reply::NotAllowed))
        }
        FrameType::ResourceLimit => {
            expect_error_payload(frame.payload, ErrorCode::ResourceLimit)?;
            Ok(OpenResponse::Rejected(socks5::Reply::GeneralFailure))
        }
        FrameType::Error => Ok(OpenResponse::Rejected(map_error_payload(frame.payload)?)),
        FrameType::TcpClose => {
            let mut payload = frame.payload;
            let close = TcpClose::decode(&mut payload)?;
            let reply = if close.close_code == TCP_CLOSE_NORMAL {
                socks5::Reply::ConnectionRefused
            } else {
                socks5::Reply::GeneralFailure
            };
            Ok(OpenResponse::Rejected(reply))
        }
        _ => Err("unexpected frame while opening tcp flow".into()),
    }
}

pub(crate) fn decode_udp_open_response(frame: Frame) -> Result<OpenResponse, AnyError> {
    match frame.header.frame_type {
        FrameType::UdpData if frame.payload.is_empty() => Ok(OpenResponse::Accepted),
        FrameType::PolicyDenied => {
            expect_error_payload(frame.payload, ErrorCode::PolicyDenied)?;
            Ok(OpenResponse::Rejected(socks5::Reply::NotAllowed))
        }
        FrameType::ResourceLimit => {
            expect_error_payload(frame.payload, ErrorCode::ResourceLimit)?;
            Ok(OpenResponse::Rejected(socks5::Reply::GeneralFailure))
        }
        FrameType::Error => Ok(OpenResponse::Rejected(map_error_payload(frame.payload)?)),
        FrameType::UdpClose => {
            let mut payload = frame.payload;
            let close = UdpClose::decode(&mut payload)?;
            let reply = if close.close_code == UDP_CLOSE_NORMAL {
                socks5::Reply::ConnectionRefused
            } else {
                socks5::Reply::GeneralFailure
            };
            Ok(OpenResponse::Rejected(reply))
        }
        _ => Err("unexpected frame while opening udp flow".into()),
    }
}

pub(crate) fn expect_error_payload(mut payload: Bytes, code: ErrorCode) -> Result<(), AnyError> {
    let status = ErrorPayload::decode(&mut payload)?;
    if status.code == code {
        Ok(())
    } else {
        Err("unexpected error payload code".into())
    }
}

pub(crate) fn map_error_payload(mut payload: Bytes) -> Result<socks5::Reply, AnyError> {
    let status = ErrorPayload::decode(&mut payload)?;
    let reply = match status.code {
        ErrorCode::InvalidTarget | ErrorCode::TargetUnavailable | ErrorCode::TargetTimeout => {
            socks5::Reply::HostUnreachable
        }
        ErrorCode::PolicyDenied => socks5::Reply::NotAllowed,
        ErrorCode::ResourceLimit
        | ErrorCode::Protocol
        | ErrorCode::UnsupportedVersion
        | ErrorCode::UnsupportedFlag
        | ErrorCode::OversizedFrame
        | ErrorCode::TruncatedFrame
        | ErrorCode::AuthFailed => socks5::Reply::GeneralFailure,
    };
    Ok(reply)
}

async fn lock_carrier_writer<'a>(
    writer: &'a CarrierWriter,
    shutdown: &ClientSessionShutdown,
    deadline: Option<time::Instant>,
) -> Result<tokio::sync::MutexGuard<'a, uk_proto::BoxedCarrierWriter>, AnyError> {
    let guard = if let Some(deadline) = deadline {
        tokio::select! {
            writer = writer.lock() => writer,
            () = shutdown.closed() => return Err(session_shutdown_error().into()),
            () = time::sleep_until(deadline) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
            }
        }
    } else {
        tokio::select! {
            writer = writer.lock() => writer,
            () = shutdown.closed() => return Err(session_shutdown_error().into()),
        }
    };
    if shutdown.is_closed() {
        return Err(session_shutdown_error().into());
    }
    Ok(guard)
}

/// Synchronous drop guard armed while a non-cancellation-safe frame write
/// (`write_frame` / `write_frames`) holds the carrier writer lock.
///
/// If the task is cancelled or aborted mid-write (for example by
/// `UdpAssociation::close()`'s `workers.abort_all()`), `Drop` runs before the
/// writer `MutexGuard` is released and atomically poisons `shutdown`, ensuring
/// no sibling flow sharing the pooled carrier can append frames onto a
/// truncated wire prefix.
struct WriteInFlightGuard<'a> {
    shutdown: &'a ClientSessionShutdown,
    active: bool,
}

impl<'a> WriteInFlightGuard<'a> {
    const fn arm(shutdown: &'a ClientSessionShutdown) -> Self {
        Self {
            shutdown,
            active: true,
        }
    }

    const fn disarmed(shutdown: &'a ClientSessionShutdown) -> Self {
        Self {
            shutdown,
            active: false,
        }
    }

    fn activate(&mut self) {
        self.active = true;
    }

    const fn is_active(&self) -> bool {
        self.active
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for WriteInFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.shutdown.close();
        }
    }
}

pub(crate) async fn write_frame_locked(
    writer: &CarrierWriter,
    frame: &Frame,
    shutdown: &ClientSessionShutdown,
    write_timeout: Option<Duration>,
) -> Result<(), AnyError> {
    let deadline = write_timeout.and_then(|timeout| time::Instant::now().checked_add(timeout));
    let mut writer = lock_carrier_writer(writer, shutdown, deadline).await?;
    let remaining =
        deadline.map(|deadline| deadline.saturating_duration_since(time::Instant::now()));
    if matches!(remaining, Some(d) if d.is_zero()) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
    }
    write_frame_or_shutdown(&mut *writer, frame, shutdown, remaining).await?;
    Ok(())
}

pub(crate) async fn write_frames_locked(
    writer: &CarrierWriter,
    frames: &[Frame],
    shutdown: &ClientSessionShutdown,
    write_timeout: Option<Duration>,
) -> Result<(), AnyError> {
    let deadline = write_timeout.and_then(|timeout| time::Instant::now().checked_add(timeout));
    let mut writer = lock_carrier_writer(writer, shutdown, deadline).await?;
    if shutdown.is_closed() {
        return Err(session_shutdown_error().into());
    }
    if let Some(deadline) = deadline {
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
        }
        let mut write_guard = WriteInFlightGuard::arm(shutdown);
        time::timeout(remaining, write_frames(&mut *writer, frames))
            .await
            .map_err(|_| -> AnyError {
                io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into()
            })??;
        write_guard.disarm();
    } else {
        let mut write_guard = WriteInFlightGuard::arm(shutdown);
        write_frames(&mut *writer, frames).await?;
        write_guard.disarm();
    }
    Ok(())
}

/// Writes one frame with an optional timeout, refusing to start if the session
/// is already closing.
///
/// The write is bounded by `write_timeout` but is *not* raced against shutdown
/// via `select!`: `write_frame` uses `write_all` + `flush` and is not
/// cancellation safe, so dropping it mid-frame would leave a partial frame on
/// the wire. Instead, a timeout on the whole write ensures that a stalled
/// carrier does not block the writer forever, and `WriteInFlightGuard` poisons
/// `shutdown` immediately if the write is aborted/dropped before completing.
pub(crate) async fn write_frame_or_shutdown<W>(
    writer: &mut W,
    frame: &Frame,
    shutdown: &ClientSessionShutdown,
    write_timeout: Option<Duration>,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    if shutdown.is_closed() {
        return Err(session_shutdown_error().into());
    }
    if matches!(write_timeout, Some(d) if d.is_zero()) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
    }
    let mut write_guard = WriteInFlightGuard::arm(shutdown);
    match write_timeout {
        Some(timeout) => {
            time::timeout(timeout, write_frame(writer, frame))
                .await
                .map_err(|_| -> AnyError {
                    io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into()
                })??;
        }
        None => {
            write_frame(writer, frame).await?;
        }
    }
    write_guard.disarm();
    Ok(())
}

/// How a cancel-aware carrier write responds when `cancel_rx` observes
/// [`ShutdownSignal::ShuttingDown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelWritePolicy {
    /// Abort immediately before writing bytes to the wire (used by `UDP_OPEN`
    /// and `UDP_DATA` stream fallback); if cancellation arrives mid-write,
    /// tighten the remaining write deadline so the worker exits before
    /// `abort_all()`.
    CancelPreWrite,
    /// Continue attempting the best-effort control write (used by `UDP_CLOSE`)
    /// while dynamically tightening both pre-write lock wait and in-flight
    /// write to the broadcast deadline.
    TightenDeadline,
}

#[derive(Debug)]
pub(crate) struct CancelledCarrierWriteError;

impl std::fmt::Display for CancelledCarrierWriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("carrier write cancelled before reaching wire")
    }
}

impl std::error::Error for CancelledCarrierWriteError {}

pub(crate) fn is_cancelled_carrier_write_error(error: &AnyError) -> bool {
    error
        .as_ref()
        .downcast_ref::<CancelledCarrierWriteError>()
        .is_some()
}

pub(crate) fn tighten_optional_deadline(
    base: Option<time::Instant>,
    signal: ShutdownSignal,
) -> Option<time::Instant> {
    match (base, signal) {
        (own, ShutdownSignal::Running) => own,
        (None, ShutdownSignal::ShuttingDown(cancel)) => cancel,
        (Some(own), ShutdownSignal::ShuttingDown(None)) => Some(own),
        (Some(own), ShutdownSignal::ShuttingDown(Some(cancel))) => Some(own.min(cancel)),
    }
}

pub(crate) async fn sleep_until_optional_deadline(deadline: Option<time::Instant>) {
    match deadline {
        Some(deadline) => time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

async fn lock_carrier_writer_watching_cancel<'a>(
    writer: &'a CarrierWriter,
    shutdown: &ClientSessionShutdown,
    own_deadline: Option<time::Instant>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
) -> Result<
    (
        tokio::sync::MutexGuard<'a, uk_proto::BoxedCarrierWriter>,
        Option<time::Instant>,
    ),
    AnyError,
> {
    let initial = *cancel_rx.borrow_and_update();
    if policy == CancelWritePolicy::CancelPreWrite && initial.is_shutting_down() {
        return Err(Box::new(CancelledCarrierWriteError));
    }
    let mut active_deadline = tighten_optional_deadline(own_deadline, initial);
    let mut watch_open = true;
    let lock_fut = writer.lock();
    tokio::pin!(lock_fut);
    loop {
        if shutdown.is_closed() {
            return Err(session_shutdown_error().into());
        }
        if matches!(
            active_deadline,
            Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
        ) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
        }
        let guard = tokio::select! {
            guard = &mut lock_fut => guard,
            () = shutdown.closed() => return Err(session_shutdown_error().into()),
            () = sleep_until_optional_deadline(active_deadline) => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
            }
            changed = cancel_rx.changed(), if watch_open => {
                if changed.is_err() {
                    watch_open = false;
                    let signal = *cancel_rx.borrow();
                    if matches!(signal, ShutdownSignal::Running)
                        || policy == CancelWritePolicy::CancelPreWrite
                    {
                        return Err(Box::new(CancelledCarrierWriteError));
                    }
                    active_deadline = tighten_optional_deadline(own_deadline, signal);
                    continue;
                }
                let signal = *cancel_rx.borrow_and_update();
                if policy == CancelWritePolicy::CancelPreWrite && signal.is_shutting_down() {
                    return Err(Box::new(CancelledCarrierWriteError));
                }
                active_deadline = tighten_optional_deadline(own_deadline, signal);
                continue;
            }
        };
        if shutdown.is_closed() {
            return Err(session_shutdown_error().into());
        }
        let latest = *cancel_rx.borrow_and_update();
        if policy == CancelWritePolicy::CancelPreWrite && latest.is_shutting_down() {
            return Err(Box::new(CancelledCarrierWriteError));
        }
        active_deadline = tighten_optional_deadline(own_deadline, latest);
        if matches!(
            active_deadline,
            Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
        ) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
        }
        return Ok((guard, active_deadline));
    }
}

/// Acquires `writer` and writes `frame` while dynamically watching `cancel_rx`
/// for late `ShuttingDown(deadline)` updates.
///
/// Pre-write lock/budget timeouts and pre-write cancellations return without
/// arming [`WriteInFlightGuard`] (so zero bytes touch the wire and a healthy
/// shared carrier is never poisoned). Once the write starts,
/// [`WriteInFlightGuard`] poisons `shutdown` on any error, timeout, or drop.
pub(crate) async fn write_frame_locked_watching_cancel(
    writer: &CarrierWriter,
    frame: &Frame,
    shutdown: &ClientSessionShutdown,
    write_timeout: Option<Duration>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
) -> Result<(), AnyError> {
    let own_deadline = write_timeout.and_then(|timeout| time::Instant::now().checked_add(timeout));
    let (mut writer, _) =
        lock_carrier_writer_watching_cancel(writer, shutdown, own_deadline, cancel_rx, policy)
            .await?;
    write_frame_with_lock_watching_cancel(
        &mut *writer,
        frame,
        shutdown,
        own_deadline,
        cancel_rx,
        policy,
    )
    .await
}

/// Acquires `writer` and writes `frames` as a single coalesced write while
/// dynamically watching `cancel_rx` for late `ShuttingDown(deadline)` updates.
///
/// Pre-write lock/budget timeouts and pre-write cancellations return without
/// arming [`WriteInFlightGuard`] (so zero bytes touch the wire and a healthy
/// shared carrier is never poisoned). Once the write starts,
/// [`WriteInFlightGuard`] poisons `shutdown` on any error, timeout, or drop.
pub(crate) async fn write_frames_locked_watching_cancel(
    writer: &CarrierWriter,
    frames: &[Frame],
    shutdown: &ClientSessionShutdown,
    write_timeout: Option<Duration>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
) -> Result<(), AnyError> {
    let own_deadline = write_timeout.and_then(|timeout| time::Instant::now().checked_add(timeout));
    let (mut writer, _) =
        lock_carrier_writer_watching_cancel(writer, shutdown, own_deadline, cancel_rx, policy)
            .await?;
    write_frames_with_lock_watching_cancel(
        &mut *writer,
        frames,
        shutdown,
        own_deadline,
        cancel_rx,
        policy,
    )
    .await
}

/// Writes `frame` onto an already-locked carrier writer while watching
/// `cancel_rx`, keeping [`WriteInFlightGuard`] disarmed until the very first
/// poll of `write_frame` so pre-write deadline expiry or cancellation never
/// poisons `shutdown` when zero bytes touched the wire.
pub(crate) async fn write_frame_with_lock_watching_cancel<W>(
    writer: &mut W,
    frame: &Frame,
    shutdown: &ClientSessionShutdown,
    own_deadline: Option<time::Instant>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    write_future_with_lock_watching_cancel(shutdown, own_deadline, cancel_rx, policy, || {
        write_frame(writer, frame)
    })
    .await
}

/// Writes `frames` onto an already-locked carrier writer while watching
/// `cancel_rx`, keeping [`WriteInFlightGuard`] disarmed until the very first
/// poll of `write_frames` so pre-write deadline expiry or cancellation never
/// poisons `shutdown` when zero bytes touched the wire.
pub(crate) async fn write_frames_with_lock_watching_cancel<W>(
    writer: &mut W,
    frames: &[Frame],
    shutdown: &ClientSessionShutdown,
    own_deadline: Option<time::Instant>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    write_future_with_lock_watching_cancel(shutdown, own_deadline, cancel_rx, policy, || {
        write_frames(writer, frames)
    })
    .await
}

async fn write_future_with_lock_watching_cancel<F>(
    shutdown: &ClientSessionShutdown,
    own_deadline: Option<time::Instant>,
    cancel_rx: &mut watch::Receiver<ShutdownSignal>,
    policy: CancelWritePolicy,
    make_write: impl FnOnce() -> F,
) -> Result<(), AnyError>
where
    F: Future<Output = Result<(), FrameIoError>>,
{
    let mut active_deadline =
        tighten_optional_deadline(own_deadline, *cancel_rx.borrow_and_update());
    // Declared before `write_fut` (and inside the caller's `writer` MutexGuard)
    // so drop order is strictly `write_fut -> write_guard -> writer`.
    let mut write_guard = WriteInFlightGuard::disarmed(shutdown);
    let write_fut = make_write();
    tokio::pin!(write_fut);
    let mut watch_open = true;
    loop {
        if !write_guard.is_active() {
            if shutdown.is_closed() {
                return Err(session_shutdown_error().into());
            }
            let latest = *cancel_rx.borrow_and_update();
            if policy == CancelWritePolicy::CancelPreWrite && latest.is_shutting_down() {
                return Err(Box::new(CancelledCarrierWriteError));
            }
            active_deadline = tighten_optional_deadline(own_deadline, latest);
        }
        if matches!(
            active_deadline,
            Some(deadline) if deadline.saturating_duration_since(time::Instant::now()).is_zero()
        ) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
        }
        if write_guard.is_active() {
            tokio::select! {
                result = &mut write_fut => {
                    result?;
                    write_guard.disarm();
                    return Ok(());
                }
                () = sleep_until_optional_deadline(active_deadline) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
                }
                changed = cancel_rx.changed(), if watch_open => {
                    if changed.is_err() {
                        watch_open = false;
                    }
                    let signal = *cancel_rx.borrow_and_update();
                    active_deadline = tighten_optional_deadline(own_deadline, signal);
                }
            }
        } else {
            tokio::select! {
                biased;
                () = sleep_until_optional_deadline(active_deadline) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "carrier write timed out").into());
                }
                changed = cancel_rx.changed(), if watch_open => {
                    if changed.is_err() {
                        watch_open = false;
                        let signal = *cancel_rx.borrow();
                        if !write_guard.is_active()
                            && (matches!(signal, ShutdownSignal::Running)
                                || policy == CancelWritePolicy::CancelPreWrite)
                        {
                            return Err(Box::new(CancelledCarrierWriteError));
                        }
                        active_deadline = tighten_optional_deadline(own_deadline, signal);
                    } else {
                        let signal = *cancel_rx.borrow_and_update();
                        if !write_guard.is_active()
                            && policy == CancelWritePolicy::CancelPreWrite
                            && signal.is_shutting_down()
                        {
                            return Err(Box::new(CancelledCarrierWriteError));
                        }
                        active_deadline = tighten_optional_deadline(own_deadline, signal);
                    }
                }
                result = poll_fn(|cx| {
                    write_guard.activate();
                    write_fut.as_mut().poll(cx)
                }) => {
                    result?;
                    write_guard.disarm();
                    return Ok(());
                }
            }
        }
    }
}

pub(crate) fn session_shutdown_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "session shutdown")
}
