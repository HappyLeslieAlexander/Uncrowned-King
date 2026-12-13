use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use super::context::{
    BoxedConnectFuture, BufferedTargetData, CarrierWriter, DnsLookupLimiter, EnqueueError,
    FlowEvent, FlowIdRejection, FlowSlot, FlowTable, FlowToken, FlowTokenAllocator,
    GlobalBufferControl, GlobalFlowBudget, HalfCloseSide, MAX_DNS_LOOKUPS_PER_SESSION,
    MAX_GLOBAL_DNS_LOOKUPS, MIN_BUFFERED_TARGET_FRAME_CHARGE, OpenDialLimiter, OpenFailure,
    OpenFlowCancel, OpenSlotRejection, RELAY_BUFFER_SIZE, RelayLimitConfig, RelayLimits,
    RelaySessionContext, SESSION_EVENT_QUEUE_BASE_CAPACITY, SESSION_EVENT_QUEUE_MAX_CAPACITY,
    SESSION_EVENT_QUEUE_PER_FLOW_CAPACITY, ServerCarrier, ServerSessionState, SessionBufferControl,
    SessionEvent, SessionShutdown, SessionTaskKind, TARGET_RESOLUTION_ADDR_LIMIT,
    TARGET_WRITE_QUEUE_MAX_CAPACITY, TARGET_WRITE_QUEUE_MIN_CAPACITY, TargetCommand,
    TargetConnector, TargetFlow, TargetFlowControl, TargetFlowIdentity, TcpDataDisposition,
    UdpDataDisposition, UdpOpenSlotRejection, UdpTargetFlow, is_valid_session_transition,
    open_target_flow_mut, remove_flow_slot, tcp_data_frame_size,
};
use super::dialer::{
    collect_resolved_addrs, connect_allowed_target_inner, connect_first_successful,
    connect_udp_socket_addr, resolve_target_with, target_connect_deadline,
    with_target_connect_deadline,
};
use super::session::{
    OpenCollisionResolution, SessionStep, close_collided_flow_slot, close_session,
    close_session_with_deadline, close_target_flows, compute_drain_deadlines, drain_session_tasks,
    flow_event_counts_as_session_activity, handle_session_event, handle_session_frame,
    map_frame_event, relay_session, send_flow_event_or_shutdown, session_event_queue_capacity,
    session_has_activity_flows, shutdown_carrier_writer, target_write_queue_capacity,
    try_record_flow_activity, validate_client_relay_flow_id, validate_session_control_frame,
    write_flow_frame_locked, write_flow_frames_locked, write_flow_terminal_frames_locked,
    write_frame_locked, write_frame_or_shutdown,
};
use super::tasks::{
    ConnectTasks, SessionTasks, TargetReaderTask, TargetWriterTask, relay_client_to_target,
    relay_target_to_client, spawn_half_close_timer, spawn_target_reader, spawn_target_writer,
    wait_for_open_task,
};
use super::tcp::{
    HalfCloseDrainDecision, abort_client_flow, check_open_slot, expire_half_close_drain,
    finish_tcp_data_enqueue, forward_tcp_data_frame, handle_target_read_closed,
    handle_target_write_closed, handle_tcp_open_completed, handle_tcp_open_frame,
    send_flow_tcp_close, send_flow_terminal_tcp_error, send_open_ack,
    should_start_half_close_drain, tcp_data_disposition, validate_client_flow_status_payload,
};
use super::udp::{
    UdpEmit, check_udp_open_slot, emit_udp_to_client, forward_udp_data_frame, forward_udp_datagram,
    handle_udp_open_frame, handle_udp_read_closed, udp_data_disposition,
    udp_payload_exceeds_frame_limit,
};
use crate::observability::*;
use crate::security::*;
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{mpsc, watch},
    task::JoinSet,
    time,
};
use uk_auth::AuthenticatedIdentity;
use uk_policy::PolicySet;
use uk_proto::*;

use std::{
    pin::Pin,
    task::{Context, Poll},
};

const TEST_FLOW_TOKEN: FlowToken = FlowToken(1);
const STALE_FLOW_TOKEN: FlowToken = FlowToken(2);

/// Stands in for a peer whose socket buffers are full: it never accepts a
/// byte and never finishes shutting down. `tokio::io::duplex` cannot model
/// this, because its `poll_shutdown` completes immediately.
struct StallingWriter;

impl AsyncWrite for StallingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

fn test_target_flow() -> TargetFlow {
    test_target_flow_with_token(TEST_FLOW_TOKEN)
}

fn test_target_flow_with_token(token: FlowToken) -> TargetFlow {
    let (commands, _commands_rx) = mpsc::channel(1);
    TargetFlow::new(token, commands, TargetFlowControl::default())
}

fn test_open_flow_slot() -> FlowSlot {
    FlowSlot::Tcp(test_target_flow())
}

fn test_opening_flow_slot() -> FlowSlot {
    FlowSlot::OpeningTcp(OpenFlowCancel::new(TEST_FLOW_TOKEN))
}

fn test_opening_udp_flow_slot() -> FlowSlot {
    FlowSlot::OpeningUdp(OpenFlowCancel::new(TEST_FLOW_TOKEN))
}

async fn test_udp_flow() -> UdpTargetFlow {
    test_udp_flow_with_token(FlowToken(0)).await
}

async fn test_udp_flow_with_token(token: FlowToken) -> UdpTargetFlow {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    UdpTargetFlow::new(token, Arc::new(socket), TargetFlowControl::default())
}

fn test_relay_limits(max_streams: u64) -> RelayLimits {
    let frame = FrameLimits::default();
    RelayLimits {
        frame,
        peer_max_frame_size: frame.max_frame_size,
        peer_supports_udp_stream_fallback: true,
        max_streams,
        max_udp_flows: max_streams,
        max_outbound_dials_per_session: 1,
        data_frame_size: tcp_data_frame_size(frame, None),
        max_buffered_bytes_per_session: 1024,
        max_buffered_bytes_per_flow: 1024,
        target_connect_timeout: None,
        tcp_half_close_timeout: None,
        carrier_write_timeout: None,
        udp_flow_idle_timeout: None,
        session_task_shutdown_timeout: None,
        post_drain_grace: None,
        privacy_log: true,
        supports_padding: false,
        client_settings_pre_received: false,
    }
}

fn control_frame(frame_type: FrameType, flow_id: u64) -> Frame {
    Frame::new(frame_type, 0, flow_id, Bytes::new()).unwrap()
}

fn status_payload(code: ErrorCode) -> Bytes {
    let mut payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut payload).unwrap();
    payload.freeze()
}

#[test]
fn client_half_close_keeps_flow_reserved_until_target_read_closes() {
    let mut flow = test_target_flow();

    flow.close_client_to_target();

    assert!(!flow.client_to_target_open);
    assert!(flow.target_to_client_open);
    assert!(!flow.is_fully_closed());
    assert!(!flow.control.is_aborted());

    flow.mark_target_to_client_closed();

    assert!(flow.is_fully_closed());
}

#[test]
fn target_read_close_keeps_flow_reserved_until_client_write_closes() {
    let mut flow = test_target_flow();

    flow.mark_target_to_client_closed();

    assert!(flow.client_to_target_open);
    assert!(!flow.target_to_client_open);
    assert!(!flow.is_fully_closed());

    flow.close_client_to_target();

    assert!(flow.is_fully_closed());
}

#[test]
fn abort_marks_both_directions_closed() {
    let mut flow = test_target_flow();

    flow.abort();

    assert!(!flow.client_to_target_open);
    assert!(!flow.target_to_client_open);
    assert!(flow.is_fully_closed());
    assert!(flow.control.is_aborted());
}

#[test]
fn dropping_open_target_flow_aborts_control() {
    let flow = test_target_flow();
    let control = flow.control.clone();

    drop(flow);

    assert!(control.is_aborted());
}

#[test]
fn dropping_fully_closed_target_flow_does_not_abort_control() {
    let mut flow = test_target_flow();
    let control = flow.control.clone();
    flow.mark_target_to_client_closed();
    flow.mark_client_to_target_closed();

    drop(flow);

    assert!(!control.is_aborted());
}

#[test]
fn stale_half_close_timer_does_not_affect_reused_flow_id() {
    let mut target_writers = FlowTable::new();
    let mut flow = test_target_flow_with_token(TEST_FLOW_TOKEN);
    flow.mark_target_to_client_closed();
    target_writers.insert(1, FlowSlot::Tcp(flow));

    assert_eq!(
        expire_half_close_drain(
            1,
            STALE_FLOW_TOKEN,
            HalfCloseSide::TargetToClient,
            &mut target_writers
        ),
        HalfCloseDrainDecision::Ignored
    );

    let target = open_target_flow_mut(&mut target_writers, 1).expect("flow should remain open");
    assert!(target.client_to_target_open);
    assert!(!target.control.is_closed());
}

#[test]
fn stale_target_read_close_does_not_affect_reused_flow_id() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Tcp(test_target_flow_with_token(TEST_FLOW_TOKEN)),
    );
    let (event_tx, _event_rx) = mpsc::channel(1);
    let shutdown = SessionShutdown::default();
    let mut session_tasks = SessionTasks::default();

    handle_target_read_closed(
        1,
        STALE_FLOW_TOKEN,
        Some(Duration::from_secs(1)),
        &event_tx,
        &shutdown,
        &mut target_writers,
        &mut session_tasks,
    );

    let target = open_target_flow_mut(&mut target_writers, 1).expect("flow should remain open");
    assert!(target.target_to_client_open);
    assert!(target.client_to_target_open);
}

/// A connect task that finishes after its flow id was closed and re-opened
/// must not have its result wired into the new flow. The slot's token
/// distinguishes the two open attempts; matching on "some open is pending"
/// alone would attach the wrong target.
#[test]
fn stale_open_completion_is_rejected_for_a_reused_flow_id() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_opening_flow_slot());

    let slot = target_writers.get(&1);
    let matches_stale = matches!(
        slot,
        Some(FlowSlot::OpeningTcp(cancel)) if cancel.token == STALE_FLOW_TOKEN
    );
    let matches_current = matches!(
        slot,
        Some(FlowSlot::OpeningTcp(cancel)) if cancel.token == TEST_FLOW_TOKEN
    );

    assert!(!matches_stale, "a superseded open attempt must not match");
    assert!(matches_current, "the current open attempt must still match");
}

#[test]
fn open_flow_cancel_tokens_are_unique_per_attempt() {
    let tokens = FlowTokenAllocator::default();
    let first = OpenFlowCancel::new(tokens.next());
    let second = OpenFlowCancel::new(tokens.next());

    assert_ne!(first.token, second.token);
    // Cancelling the superseded attempt must not affect the new one.
    first.cancel();
    assert!(first.is_cancelled());
    assert!(!second.is_cancelled());
}

#[tokio::test]
async fn stale_udp_read_close_does_not_remove_reused_flow_id() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Udp(test_udp_flow_with_token(TEST_FLOW_TOKEN).await),
    );

    handle_udp_read_closed(1, STALE_FLOW_TOKEN, &mut target_writers);

    assert!(
        matches!(target_writers.get(&1), Some(FlowSlot::Udp(_))),
        "a stale reader must not retire the re-opened flow"
    );
}

#[tokio::test]
async fn matching_udp_read_close_removes_flow() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Udp(test_udp_flow_with_token(TEST_FLOW_TOKEN).await),
    );

    handle_udp_read_closed(1, TEST_FLOW_TOKEN, &mut target_writers);

    assert!(!target_writers.contains_key(&1));
}

#[test]
fn half_close_drain_timer_starts_once_per_flow() {
    let mut flow = test_target_flow_with_token(TEST_FLOW_TOKEN);
    assert!(
        should_start_half_close_drain(&flow),
        "the first client close half-closes the flow"
    );

    flow.close_client_to_target();

    assert!(
        !should_start_half_close_drain(&flow),
        "a duplicate TCP_CLOSE must not arm another drain timer"
    );
}

#[test]
fn half_close_drain_timer_skipped_when_target_read_already_closed() {
    let mut flow = test_target_flow_with_token(TEST_FLOW_TOKEN);
    flow.mark_target_to_client_closed();

    assert!(!should_start_half_close_drain(&flow));
}

#[test]
fn matching_target_read_close_updates_original_flow() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Tcp(test_target_flow_with_token(TEST_FLOW_TOKEN)),
    );
    let (event_tx, _event_rx) = mpsc::channel(1);
    let shutdown = SessionShutdown::default();
    let mut session_tasks = SessionTasks::default();

    handle_target_read_closed(
        1,
        TEST_FLOW_TOKEN,
        None,
        &event_tx,
        &shutdown,
        &mut target_writers,
        &mut session_tasks,
    );

    let target = open_target_flow_mut(&mut target_writers, 1).expect("flow should remain open");
    assert!(!target.target_to_client_open);
    assert!(target.client_to_target_open);
}

#[test]
fn stale_target_write_close_does_not_affect_reused_flow_id() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Tcp(test_target_flow_with_token(TEST_FLOW_TOKEN)),
    );

    handle_target_write_closed(1, STALE_FLOW_TOKEN, &mut target_writers);

    let target = open_target_flow_mut(&mut target_writers, 1).expect("flow should remain open");
    assert!(target.target_to_client_open);
    assert!(target.client_to_target_open);
}

#[test]
fn matching_target_write_close_updates_original_flow() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Tcp(test_target_flow_with_token(TEST_FLOW_TOKEN)),
    );

    handle_target_write_closed(1, TEST_FLOW_TOKEN, &mut target_writers);

    let target = open_target_flow_mut(&mut target_writers, 1).expect("flow should remain open");
    assert!(target.target_to_client_open);
    assert!(!target.client_to_target_open);
}

#[test]
fn aborted_target_write_close_removes_flow_and_releases_metrics_when_read_side_open() {
    let metrics = Arc::new(ServerMetrics::default());
    let mut target_writers = FlowTable::new();
    let flow = test_target_flow_with_token(TEST_FLOW_TOKEN)
        .track_metrics(metrics.begin_flow(RelayProtocol::Tcp));
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_server_active_flows{protocol=\"tcp\"} 1")
    );
    flow.control.abort();
    target_writers.insert(1, FlowSlot::Tcp(flow));

    handle_target_write_closed(1, TEST_FLOW_TOKEN, &mut target_writers);

    assert!(
        !target_writers.contains_key(&1),
        "aborted flow must be immediately removed even if target read half was still open"
    );
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_server_active_flows{protocol=\"tcp\"} 0")
    );
}

#[test]
fn matching_half_close_timer_closes_original_flow() {
    let mut target_writers = FlowTable::new();
    let mut flow = test_target_flow_with_token(TEST_FLOW_TOKEN);
    flow.mark_target_to_client_closed();
    target_writers.insert(1, FlowSlot::Tcp(flow));

    assert_eq!(
        expire_half_close_drain(
            1,
            TEST_FLOW_TOKEN,
            HalfCloseSide::TargetToClient,
            &mut target_writers
        ),
        HalfCloseDrainDecision::Abort { remove: true }
    );

    let target = open_target_flow_mut(&mut target_writers, 1).expect("removal is caller-owned");
    assert!(!target.client_to_target_open);
    assert!(target.control.is_aborted());
}

#[test]
fn matching_half_close_client_to_target_timer_aborts_and_removes() {
    let mut target_writers = FlowTable::new();
    let mut flow = test_target_flow_with_token(TEST_FLOW_TOKEN);
    flow.mark_client_to_target_closed();
    target_writers.insert(1, FlowSlot::Tcp(flow));

    assert_eq!(
        expire_half_close_drain(
            1,
            TEST_FLOW_TOKEN,
            HalfCloseSide::ClientToTarget,
            &mut target_writers
        ),
        HalfCloseDrainDecision::ClosePeer { remove: true }
    );
}

#[test]
fn target_flow_control_tracks_buffered_bytes() {
    let session = SessionBufferControl::default();
    let control = TargetFlowControl::new(session.clone());

    assert!(control.reserve_bytes(8, 10, 16));
    assert_eq!(control.buffered_bytes(), 8);
    assert_eq!(session.buffered_bytes(), 8);
    assert!(!control.reserve_bytes(3, 10, 16));
    assert_eq!(control.buffered_bytes(), 8);
    assert_eq!(session.buffered_bytes(), 8);

    control.release_bytes(4);
    assert_eq!(control.buffered_bytes(), 4);
    assert_eq!(session.buffered_bytes(), 4);
    assert!(control.reserve_bytes(6, 10, 16));
    assert_eq!(control.buffered_bytes(), 10);
    assert_eq!(session.buffered_bytes(), 10);
}

#[test]
fn target_flow_control_rejects_session_buffer_limit() {
    let session = SessionBufferControl::default();
    let first = TargetFlowControl::new(session.clone());
    let second = TargetFlowControl::new(session.clone());

    assert!(first.reserve_bytes(8, 10, 10));
    assert!(!second.reserve_bytes(3, 10, 10));

    assert_eq!(first.buffered_bytes(), 8);
    assert_eq!(second.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 8);
}

#[test]
fn target_flow_control_release_saturates_at_zero() {
    let session = SessionBufferControl::default();
    let control = TargetFlowControl::new(session.clone());

    control.release_bytes(1);
    assert_eq!(control.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 0);

    assert!(control.reserve_bytes(5, 10, 10));
    control.release_bytes(8);
    assert_eq!(control.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 0);
}

#[test]
fn global_buffer_budget_is_shared_across_sessions() {
    let global = GlobalBufferControl::new(3, Arc::new(AtomicUsize::new(0)));
    let first_session = SessionBufferControl::default();
    let second_session = SessionBufferControl::default();
    let first = TargetFlowControl::with_global_buffer(first_session, global.clone());
    let second = TargetFlowControl::with_global_buffer(second_session, global.clone());

    assert!(first.reserve_bytes(2, 10, 10));
    assert!(second.reserve_bytes(1, 10, 10));
    assert_eq!(global.buffered_bytes(), 3);
    assert!(!second.reserve_bytes(1, 10, 10));
    assert_eq!(global.buffered_bytes(), 3);

    first.release_bytes(2);
    assert_eq!(global.buffered_bytes(), 1);
    assert!(second.reserve_bytes(1, 10, 10));
    assert_eq!(global.buffered_bytes(), 2);
}

#[test]
fn global_flow_budget_releases_permits_on_drop() {
    let global = GlobalFlowBudget::new(2, Arc::new(AtomicUsize::new(0)));
    let first = global.try_acquire().expect("first flow permit");
    let second = global.try_acquire().expect("second flow permit");
    assert_eq!(global.current(), 2);
    assert!(global.try_acquire().is_none());

    drop(first);
    assert_eq!(global.current(), 1);
    let replacement = global.try_acquire().expect("permit after release");
    assert_eq!(global.current(), 2);
    drop(second);
    drop(replacement);
    assert_eq!(global.current(), 0);
}

#[tokio::test]
async fn session_shutdown_notifies_waiters() {
    let shutdown = SessionShutdown::default();
    let waiter = shutdown.clone();
    let task = tokio::spawn(async move {
        waiter.closed().await;
    });

    shutdown.close();

    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn open_task_wait_returns_completed_result() {
    let shutdown = SessionShutdown::default();
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);

    let result = wait_for_open_task(async { 7_u8 }, &shutdown, &cancel).await;

    assert_eq!(result, Some(7));
}

#[tokio::test]
async fn open_task_wait_exits_on_session_shutdown() {
    let shutdown = SessionShutdown::default();
    let shutdown_handle = shutdown.clone();
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let task = tokio::spawn(async move {
        wait_for_open_task(std::future::pending::<u8>(), &shutdown, &cancel).await
    });

    shutdown_handle.close();

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("open task wait should finish")
        .expect("open task wait should not panic");
    assert_eq!(result, None);
}

#[tokio::test]
async fn open_task_wait_exits_on_pending_open_cancel() {
    let shutdown = SessionShutdown::default();
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let cancel_handle = cancel.clone();
    let task = tokio::spawn(async move {
        wait_for_open_task(std::future::pending::<u8>(), &shutdown, &cancel).await
    });

    cancel_handle.cancel();

    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("open task wait should finish")
        .expect("open task wait should not panic");
    assert_eq!(result, None);
}

#[tokio::test]
async fn carrier_write_is_refused_once_the_session_is_closing() {
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    let shutdown = SessionShutdown::default();
    shutdown.close();
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"abc")).unwrap();

    let err = write_frame_or_shutdown(&mut writer, &frame, &shutdown)
        .await
        .unwrap_err();

    let io_error = err.downcast_ref::<io::Error>().unwrap();
    assert_eq!(io_error.kind(), io::ErrorKind::Interrupted);

    // Nothing was emitted, so the peer's framing is untouched.
    drop(writer);
    let mut written = Vec::new();
    reader.read_to_end(&mut written).await.unwrap();
    assert!(written.is_empty(), "expected no bytes written");
}

/// Shutdown must not truncate a frame that is already going out: dropping
/// `write_all` mid-frame would leave an unknown-length prefix on the wire
/// and desynchronise the peer, which is worse than a late clean close.
#[tokio::test]
async fn carrier_write_in_flight_is_not_truncated_by_shutdown() {
    let (mut writer, mut reader) = tokio::io::duplex(1);
    let shutdown = SessionShutdown::default();
    let shutdown_handle = shutdown.clone();
    let payload = vec![0xaa_u8; 1024];
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from(payload.clone())).unwrap();
    let encoded_len = frame.encode().unwrap().len();

    let write_task =
        tokio::spawn(async move { write_frame_or_shutdown(&mut writer, &frame, &shutdown).await });
    // Read the first byte to deterministically ensure write_task has started writing
    // and is stalled on the 1-byte duplex pipe without any wall-clock sleep.
    let mut received = vec![0_u8; encoded_len];
    reader.read_exact(&mut received[..1]).await.unwrap();
    assert!(
        !write_task.is_finished(),
        "the 1-byte duplex should stall it"
    );

    shutdown_handle.close();

    // Drain the peer: the remainder of the frame must still arrive.
    tokio::time::timeout(
        Duration::from_secs(5),
        reader.read_exact(&mut received[1..]),
    )
    .await
    .expect("the in-flight frame must complete")
    .unwrap();
    assert_eq!(&received[received.len() - payload.len()..], &payload[..]);

    tokio::time::timeout(Duration::from_secs(5), write_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// A peer that stops reading must not be able to park a carrier write for
/// the lifetime of the process: the write is bounded, and blowing the
/// deadline closes the session so its slot and sockets are released.
#[tokio::test]
async fn carrier_write_gives_up_on_a_peer_that_stops_reading() {
    let (writer, _reader) = tokio::io::duplex(1);
    let shutdown = SessionShutdown::default();
    let carrier = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_millis(200)),
    );
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from(vec![0xaa; 4096])).unwrap();

    let err = tokio::time::timeout(
        Duration::from_secs(10),
        write_frame_locked(&carrier, &frame),
    )
    .await
    .expect("a stalled carrier write must not block forever")
    .unwrap_err();

    assert!(
        err.to_string().contains("carrier write"),
        "unexpected error: {err}"
    );
    assert!(
        shutdown.is_closed(),
        "a timed-out write leaves the carrier desynchronised, so the session must be closed"
    );
}

/// Writers queued behind a stalled one carry no deadline of their own, so
/// they must be released by the timeout closing the session. Otherwise a
/// stalled peer would strand every flow task on the carrier lock.
#[tokio::test]
async fn carrier_write_timeout_releases_writers_queued_behind_it() {
    let (writer, _reader) = tokio::io::duplex(1);
    let shutdown = SessionShutdown::default();
    let carrier = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_millis(200)),
    );
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from(vec![0xaa; 4096])).unwrap();

    let stalled = {
        let carrier = carrier.clone();
        let frame = frame.clone();
        tokio::spawn(async move { write_frame_locked(&carrier, &frame).await })
    };
    // Let the first writer take the lock and park inside the write.
    while carrier.inner.try_lock().is_ok() {
        tokio::task::yield_now().await;
    }
    let queued = {
        let carrier = carrier.clone();
        let frame = frame.clone();
        tokio::spawn(async move { write_frame_locked(&carrier, &frame).await })
    };

    let stalled_err = tokio::time::timeout(Duration::from_secs(5), stalled)
        .await
        .expect("the holder must hit its deadline")
        .unwrap()
        .unwrap_err();
    assert!(stalled_err.to_string().contains("carrier write"));

    let queued_err = tokio::time::timeout(Duration::from_secs(5), queued)
        .await
        .expect("the queued writer must be released, not left on the lock")
        .unwrap()
        .unwrap_err();
    let io_error = queued_err.downcast_ref::<io::Error>().unwrap();
    assert_eq!(io_error.kind(), io::ErrorKind::Interrupted);
}

/// Teardown runs while the session permit is still held, so closing the
/// carrier must not block on a peer that has stopped reading.
#[tokio::test]
async fn carrier_shutdown_gives_up_on_a_peer_that_stops_reading() {
    let carrier = CarrierWriter::new(
        Box::new(StallingWriter),
        SessionShutdown::default(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_millis(200)),
    );

    tokio::time::timeout(Duration::from_secs(10), shutdown_carrier_writer(&carrier))
        .await
        .expect("carrier shutdown must not block teardown forever");
}

#[tokio::test]
async fn target_flow_abort_notifies_waiters() {
    let control = TargetFlowControl::default();
    let waiter = control.clone();
    let task = tokio::spawn(async move {
        waiter.aborted().await;
    });

    control.abort();

    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn half_close_drops_full_target_queue_sender() {
    let (commands, mut commands_rx) = mpsc::channel(1);
    let mut flow = TargetFlow::new(TEST_FLOW_TOKEN, commands, TargetFlowControl::default());

    flow.enqueue_data(Bytes::from_static(b"queued"), 1024, 1024)
        .unwrap();
    flow.close_client_to_target();

    assert!(flow.commands.is_none());
    assert!(flow.control.is_closed());
    match commands_rx.recv().await {
        Some(TargetCommand::Data(payload)) => {
            assert_eq!(payload.payload(), b"queued");
        }
        other => panic!("unexpected target command: {other:?}"),
    }
    assert!(commands_rx.recv().await.is_none());
}

#[test]
fn dropped_queued_target_data_releases_session_buffer() {
    let session = SessionBufferControl::default();
    let control = TargetFlowControl::new(session.clone());
    let (commands, commands_rx) = mpsc::channel(1);
    let mut flow = TargetFlow::new(TEST_FLOW_TOKEN, commands, control.clone());

    flow.enqueue_data(Bytes::from_static(b"queued"), 1024, 1024)
        .unwrap();
    assert_eq!(control.buffered_bytes(), MIN_BUFFERED_TARGET_FRAME_CHARGE);
    assert_eq!(session.buffered_bytes(), MIN_BUFFERED_TARGET_FRAME_CHARGE);

    drop(commands_rx);

    assert_eq!(control.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 0);
}

#[tokio::test]
async fn half_close_enqueues_close_when_target_queue_has_capacity() {
    let (commands, mut commands_rx) = mpsc::channel(1);
    let mut flow = TargetFlow::new(TEST_FLOW_TOKEN, commands, TargetFlowControl::default());

    flow.close_client_to_target();

    assert!(flow.commands.is_some());
    assert!(flow.control.is_closed());
    assert!(matches!(
        commands_rx.recv().await,
        Some(TargetCommand::Close)
    ));
}

#[tokio::test]
async fn target_writer_exits_when_session_shutdown_notifies() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target_stream = TcpStream::connect(addr).await.unwrap();
    let (_target_peer, _) = listener.accept().await.unwrap();
    let (_target_reader, target_writer) = target_stream.into_split();
    let (_commands_tx, commands_rx) = mpsc::channel(1);
    let (event_tx, _event_rx) = mpsc::channel(1);
    let flow_control = TargetFlowControl::default();
    let shutdown = SessionShutdown::default();
    let shutdown_handle = shutdown.clone();
    let metrics = Arc::new(ServerMetrics::default());

    let writer = tokio::spawn(async move {
        relay_client_to_target(
            target_writer,
            commands_rx,
            flow_control,
            &event_tx,
            &shutdown,
            &metrics,
            None,
        )
        .await
    });
    shutdown_handle.close();

    tokio::time::timeout(Duration::from_secs(1), writer)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn target_writer_reports_activity_after_payload_write() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target_stream = TcpStream::connect(addr).await.unwrap();
    let (mut target_peer, _) = listener.accept().await.unwrap();
    let (_target_reader, target_writer) = target_stream.into_split();
    let (commands_tx, commands_rx) = mpsc::channel(1);
    let (event_tx, mut event_rx) = mpsc::channel(1);
    let flow_control = TargetFlowControl::default();
    let shutdown = SessionShutdown::default();
    let metrics = ServerMetrics::default();
    let payload = Bytes::from_static(b"writer activity");
    let buffered_payload =
        BufferedTargetData::new(payload.clone(), flow_control.clone(), 1024, 1024).unwrap();

    commands_tx
        .send(TargetCommand::Data(buffered_payload))
        .await
        .unwrap();
    drop(commands_tx);

    let writer = relay_client_to_target(
        target_writer,
        commands_rx,
        flow_control,
        &event_tx,
        &shutdown,
        &metrics,
        None,
    );
    let reader = async {
        let mut received = vec![0_u8; payload.len()];
        target_peer.read_exact(&mut received).await?;
        Ok::<_, io::Error>(received)
    };
    let (writer_result, reader_result) = tokio::join!(writer, reader);

    writer_result.unwrap();
    assert_eq!(reader_result.unwrap(), payload);
    assert!(matches!(event_rx.recv().await, Some(FlowEvent::Activity)));
}

#[tokio::test]
async fn target_writer_times_out_when_target_stalled() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target_stream = TcpStream::connect(addr).await.unwrap();
    let (_target_peer, _) = listener.accept().await.unwrap();
    let (_target_reader, target_writer) = target_stream.into_split();
    let (commands_tx, commands_rx) = mpsc::channel(1);
    let (event_tx, _event_rx) = mpsc::channel(1);
    let flow_control = TargetFlowControl::default();
    let shutdown = SessionShutdown::default();
    let metrics = ServerMetrics::default();
    let payload = vec![0xcc_u8; 10 * 1024 * 1024]; // 10MB to fill OS buffer
    let buffered_payload = BufferedTargetData::new(
        Bytes::from(payload),
        flow_control.clone(),
        20 * 1024 * 1024,
        20 * 1024 * 1024,
    )
    .unwrap();

    commands_tx
        .send(TargetCommand::Data(buffered_payload))
        .await
        .unwrap();

    let writer = relay_client_to_target(
        target_writer,
        commands_rx,
        flow_control,
        &event_tx,
        &shutdown,
        &metrics,
        Some(Duration::from_millis(50)),
    );

    let err = writer.await.unwrap_err();
    let io_err = err.downcast_ref::<io::Error>().unwrap();
    assert_eq!(io_err.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn duplicate_open_slot_is_protocol_error_before_stream_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_open_flow_slot());

    assert_eq!(
        check_open_slot(1, &target_writers, 1),
        Err(OpenSlotRejection::DuplicateFlowId)
    );
}

#[test]
fn new_open_slot_rejects_resource_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_open_flow_slot());

    assert_eq!(
        check_open_slot(3, &target_writers, 1),
        Err(OpenSlotRejection::ResourceLimit)
    );
}

#[test]
fn reserved_open_slot_is_left_for_protocol_validation() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_open_flow_slot());

    assert_eq!(check_open_slot(2, &target_writers, 1), Ok(()));
}

#[test]
fn udp_open_slot_rejects_duplicate_before_udp_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_opening_udp_flow_slot());

    assert_eq!(
        check_udp_open_slot(1, &target_writers, 8, 0),
        Err(UdpOpenSlotRejection::DuplicateFlowId)
    );
}

#[test]
fn udp_open_slot_rejects_total_stream_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_open_flow_slot());

    assert_eq!(
        check_udp_open_slot(3, &target_writers, 1, 8),
        Err(UdpOpenSlotRejection::ResourceLimit)
    );
}

#[test]
fn udp_open_slot_enforces_udp_flow_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_opening_udp_flow_slot());
    target_writers.insert(3, test_open_flow_slot());

    assert_eq!(
        check_udp_open_slot(5, &target_writers, 8, 1),
        Err(UdpOpenSlotRejection::UdpFlowLimit)
    );
}

#[test]
fn zero_udp_flow_limit_disables_new_udp_flows() {
    let target_writers = FlowTable::new();

    assert_eq!(
        check_udp_open_slot(1, &target_writers, 8, 0),
        Err(UdpOpenSlotRejection::UdpFlowLimit)
    );
}

#[test]
fn reserved_udp_open_slot_is_left_for_protocol_validation() {
    let target_writers = FlowTable::new();

    assert_eq!(check_udp_open_slot(2, &target_writers, 8, 0), Ok(()));
}

#[test]
fn validates_client_relay_flow_ids() {
    assert_eq!(validate_client_relay_flow_id(0), Err(FlowIdRejection::Zero));
    assert_eq!(
        validate_client_relay_flow_id(2),
        Err(FlowIdRejection::Reserved)
    );
    assert_eq!(validate_client_relay_flow_id(1), Ok(()));
}

#[test]
fn validates_client_flow_status_payloads() {
    assert!(
        validate_client_flow_status_payload(FrameType::Error, status_payload(ErrorCode::Protocol))
            .is_ok()
    );
    assert!(
        validate_client_flow_status_payload(
            FrameType::ResourceLimit,
            status_payload(ErrorCode::ResourceLimit)
        )
        .is_ok()
    );
    assert!(
        validate_client_flow_status_payload(
            FrameType::PolicyDenied,
            status_payload(ErrorCode::PolicyDenied)
        )
        .is_ok()
    );
    assert!(
        validate_client_flow_status_payload(
            FrameType::ResourceLimit,
            status_payload(ErrorCode::Protocol)
        )
        .is_err()
    );
    assert!(validate_client_flow_status_payload(FrameType::TcpData, Bytes::new()).is_err());
}

#[test]
fn client_flow_status_aborts_open_flow() {
    let flow = test_target_flow();
    let control = flow.control.clone();
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::Tcp(flow));

    abort_client_flow(1, &mut target_writers);

    assert!(target_writers.is_empty());
    assert!(control.is_aborted());
}

#[test]
fn client_flow_status_cancels_pending_open() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningTcp(cancel.clone()));

    abort_client_flow(1, &mut target_writers);

    assert!(target_writers.is_empty());
    assert!(cancel.is_cancelled());
}

#[test]
fn client_flow_status_cancels_pending_udp_open() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningUdp(cancel.clone()));

    abort_client_flow(1, &mut target_writers);

    assert!(target_writers.is_empty());
    assert!(cancel.is_cancelled());
}

#[test]
fn client_flow_status_ignores_unknown_flow() {
    let mut target_writers = FlowTable::new();

    abort_client_flow(1, &mut target_writers);

    assert!(target_writers.is_empty());
}

#[test]
fn maps_clean_carrier_eof_to_peer_closed() {
    assert!(matches!(
        map_frame_event(Err(FrameIoError::Closed)),
        SessionEvent::PeerClosed
    ));
}

#[test]
fn peer_frames_count_as_session_activity_only_with_flows() {
    let mut target_writers = FlowTable::new();

    assert!(!session_has_activity_flows(&target_writers));

    target_writers.insert(1, test_open_flow_slot());

    assert!(session_has_activity_flows(&target_writers));
}

#[tokio::test]
async fn target_data_events_count_as_session_activity() {
    let mut target_writers = FlowTable::new();
    assert!(flow_event_counts_as_session_activity(
        Some(&FlowEvent::Activity),
        &target_writers,
        true,
    ));
    assert!(!flow_event_counts_as_session_activity(
        Some(&FlowEvent::UdpActivity(1)),
        &target_writers,
        true,
    ));

    target_writers.insert(1, test_opening_udp_flow_slot());

    assert!(!flow_event_counts_as_session_activity(
        Some(&FlowEvent::UdpActivity(1)),
        &target_writers,
        true,
    ));

    target_writers.insert(1, FlowSlot::Udp(test_udp_flow().await));

    assert!(flow_event_counts_as_session_activity(
        Some(&FlowEvent::UdpActivity(1)),
        &target_writers,
        true,
    ));
    let inbound_dg = FlowEvent::InboundDatagram {
        flow_id: 1,
        payload: Bytes::from_static(b"hi"),
    };
    assert!(flow_event_counts_as_session_activity(
        Some(&inbound_dg),
        &target_writers,
        true,
    ));
    assert!(!flow_event_counts_as_session_activity(
        Some(&inbound_dg),
        &target_writers,
        false,
    ));
}

#[test]
fn session_event_queue_capacity_scales_with_stream_limit_and_caps() {
    assert_eq!(
        session_event_queue_capacity(test_relay_limits(1)),
        SESSION_EVENT_QUEUE_BASE_CAPACITY + SESSION_EVENT_QUEUE_PER_FLOW_CAPACITY
    );
    assert_eq!(
        session_event_queue_capacity(test_relay_limits(64)),
        SESSION_EVENT_QUEUE_BASE_CAPACITY + 64 * SESSION_EVENT_QUEUE_PER_FLOW_CAPACITY
    );
    assert_eq!(
        session_event_queue_capacity(test_relay_limits(u64::MAX)),
        SESSION_EVENT_QUEUE_MAX_CAPACITY
    );
}

#[tokio::test]
async fn activity_events_are_lossy_when_session_event_queue_is_full() {
    let (event_tx, mut event_rx) = mpsc::channel(1);

    try_record_flow_activity(&event_tx, FlowEvent::Activity);
    try_record_flow_activity(&event_tx, FlowEvent::UdpActivity(1));

    assert!(matches!(event_rx.recv().await, Some(FlowEvent::Activity)));
    assert!(event_rx.try_recv().is_err());
}

#[tokio::test]
async fn reliable_flow_event_send_exits_on_session_shutdown() {
    let (event_tx, _event_rx) = mpsc::channel(1);
    event_tx.try_send(FlowEvent::Activity).unwrap();
    let shutdown = SessionShutdown::default();
    let shutdown_handle = shutdown.clone();

    let sender = tokio::spawn(async move {
        send_flow_event_or_shutdown(
            &event_tx,
            FlowEvent::UdpReadClosed {
                flow_id: 1,
                token: FlowToken(0),
            },
            &shutdown,
        )
        .await;
    });
    tokio::task::yield_now().await;
    assert!(!sender.is_finished());

    shutdown_handle.close();

    tokio::time::timeout(Duration::from_secs(1), sender)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn session_tasks_reap_completed_tasks() {
    let mut tasks = SessionTasks::default();

    tasks.spawn(SessionTaskKind::HalfCloseTimer, async {});
    tokio::time::timeout(Duration::from_secs(1), tasks.join_next())
        .await
        .expect("completed session task should be reaped");

    assert!(tasks.is_empty());
    assert!(tasks.kinds.is_empty());
}

#[tokio::test]
async fn session_tasks_is_empty_and_len_are_consistent() {
    let mut tasks = SessionTasks::default();
    assert!(tasks.is_empty());
    assert_eq!(tasks.len(), 0);

    let handle = tasks.spawn(
        SessionTaskKind::HalfCloseTimer,
        std::future::pending::<()>(),
    );
    assert_eq!(tasks.len(), 1);

    handle.abort();
    assert_eq!(tasks.len(), 0);
    assert!(tasks.is_empty());

    tasks.join_all().await;
    assert!(tasks.is_empty());
    assert_eq!(tasks.len(), 0);
}

#[tokio::test]
async fn session_task_drain_aborts_pending_tasks_after_timeout() {
    let mut tasks = SessionTasks::default();

    tasks.spawn(SessionTaskKind::TargetReader, async {
        std::future::pending::<()>().await;
    });
    drain_session_tasks(&mut tasks, Some(Duration::from_millis(10))).await;

    assert!(tasks.is_empty());
    assert!(tasks.kinds.is_empty());
}

#[tokio::test]
async fn dropping_session_tasks_aborts_inflight_tasks() {
    struct DropGuard(Arc<AtomicBool>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let started = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let started_clone = Arc::clone(&started);
    let cancelled_clone = Arc::clone(&cancelled);

    let mut tasks = SessionTasks::default();
    tasks.spawn(SessionTaskKind::TargetReader, async move {
        let _guard = DropGuard(cancelled_clone);
        started_clone.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    for _ in 0..100 {
        if started.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(started.load(Ordering::SeqCst));
    assert!(!cancelled.load(Ordering::SeqCst));

    drop(tasks);

    for _ in 0..100 {
        if cancelled.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        cancelled.load(Ordering::SeqCst),
        "in-flight session task was not aborted upon drop"
    );
}

#[test]
fn internal_flow_events_do_not_count_as_session_activity() {
    let target_writers = FlowTable::new();

    assert!(!flow_event_counts_as_session_activity(
        Some(&FlowEvent::ReadClosed {
            flow_id: 1,
            token: TEST_FLOW_TOKEN,
        }),
        &target_writers,
        true,
    ));
    assert!(!flow_event_counts_as_session_activity(
        Some(&FlowEvent::HalfCloseDrainExpired {
            flow_id: 1,
            token: TEST_FLOW_TOKEN,
            closed_side: HalfCloseSide::ClientToTarget,
        }),
        &target_writers,
        true,
    ));
}

#[test]
fn accepts_zero_id_session_control_frame() {
    assert!(
        validate_session_control_frame(&control_frame(FrameType::Ping, 0), FrameType::Ping).is_ok()
    );
    assert!(
        validate_session_control_frame(&control_frame(FrameType::Pong, 0), FrameType::Pong).is_ok()
    );
}

#[test]
fn rejects_nonzero_id_session_control_frame() {
    assert!(
        validate_session_control_frame(&control_frame(FrameType::Ping, 1), FrameType::Ping)
            .is_err()
    );
    assert!(
        validate_session_control_frame(&control_frame(FrameType::Pong, 1), FrameType::Pong)
            .is_err()
    );
}

#[test]
fn classifies_tcp_data_for_known_and_unknown_flows() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_open_flow_slot());

    assert_eq!(
        tcp_data_disposition(3, &Bytes::from_static(b"data"), &target_writers),
        TcpDataDisposition::UnknownFlow
    );
    assert_eq!(
        tcp_data_disposition(1, &Bytes::new(), &target_writers),
        TcpDataDisposition::EmptyPayload
    );
    assert_eq!(
        tcp_data_disposition(1, &Bytes::from_static(b"data"), &target_writers),
        TcpDataDisposition::ForwardPayload
    );
}

#[tokio::test]
async fn classifies_tcp_data_for_udp_flow_as_other_protocol() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::Udp(test_udp_flow().await));

    assert_eq!(
        tcp_data_disposition(1, &Bytes::from_static(b"data"), &target_writers),
        TcpDataDisposition::OtherProtocolFlow
    );
}

#[tokio::test]
async fn classifies_udp_data_for_flow_kinds() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::Udp(test_udp_flow().await));
    target_writers.insert(
        3,
        FlowSlot::OpeningUdp(OpenFlowCancel::new(TEST_FLOW_TOKEN)),
    );
    target_writers.insert(5, test_open_flow_slot());
    target_writers.insert(7, test_opening_flow_slot());

    assert_eq!(
        udp_data_disposition(9, &target_writers),
        UdpDataDisposition::UnknownFlow
    );
    assert_eq!(
        udp_data_disposition(1, &target_writers),
        UdpDataDisposition::ForwardPayload
    );
    assert_eq!(
        udp_data_disposition(3, &target_writers),
        UdpDataDisposition::OpeningFlow
    );
    assert_eq!(
        udp_data_disposition(5, &target_writers),
        UdpDataDisposition::TcpFlow
    );
    assert_eq!(
        udp_data_disposition(7, &target_writers),
        UdpDataDisposition::TcpFlow
    );
}

#[test]
fn pending_open_slot_counts_against_stream_limit() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_opening_flow_slot());

    assert_eq!(
        check_open_slot(3, &target_writers, 1),
        Err(OpenSlotRejection::ResourceLimit)
    );
}

#[test]
fn classifies_tcp_data_for_pending_open_flow() {
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, test_opening_flow_slot());

    assert_eq!(
        tcp_data_disposition(1, &Bytes::from_static(b"early"), &target_writers),
        TcpDataDisposition::OpeningFlow
    );
}

#[test]
fn removing_pending_open_slot_cancels_connect_task() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningTcp(cancel.clone()));

    remove_flow_slot(&mut target_writers, 1);

    assert!(cancel.is_cancelled());
    assert!(target_writers.is_empty());
}

#[test]
fn removing_pending_udp_open_slot_cancels_connect_task() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningUdp(cancel.clone()));

    remove_flow_slot(&mut target_writers, 1);

    assert!(cancel.is_cancelled());
    assert!(target_writers.is_empty());
}

#[test]
fn closing_session_cancels_pending_open_slots() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningTcp(cancel.clone()));
    target_writers.insert(3, test_open_flow_slot());

    close_target_flows(&mut target_writers);

    assert!(cancel.is_cancelled());
    assert!(target_writers.is_empty());
}

#[tokio::test]
async fn closing_session_aborts_udp_flows_and_cancels_pending_udp_opens() {
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let udp_flow = test_udp_flow().await;
    let control = udp_flow.control.clone();
    let mut target_writers = FlowTable::new();
    target_writers.insert(1, FlowSlot::OpeningUdp(cancel.clone()));
    target_writers.insert(3, FlowSlot::Udp(udp_flow));

    close_target_flows(&mut target_writers);

    assert!(cancel.is_cancelled());
    assert!(control.is_aborted());
    assert!(target_writers.is_empty());
}

#[tokio::test]
async fn target_connect_deadline_maps_elapsed_to_target_timeout() {
    let deadline = time::Instant::now() + Duration::from_millis(1);
    let result = with_target_connect_deadline(Some(deadline), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Ok(())
    })
    .await;

    assert!(matches!(result, Err(OpenFailure::TargetTimeout)));
}

#[test]
fn unrepresentable_target_connect_deadline_disables_timeout() {
    assert_eq!(target_connect_deadline(Some(Duration::MAX)), None);
}

#[tokio::test]
async fn target_connect_timeout_releases_candidate_permits() {
    struct ActiveCandidateGuard {
        active: Arc<AtomicUsize>,
    }

    impl Drop for ActiveCandidateGuard {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let first_addr = SocketAddr::from(([127, 0, 0, 1], 10_001));
    let second_addr = SocketAddr::from(([127, 0, 0, 1], 10_002));
    let addrs = [first_addr, second_addr];
    let limiter = OpenDialLimiter::new(2);
    let active = Arc::new(AtomicUsize::new(0));
    let (started_tx, mut started_rx) = mpsc::channel(2);
    let connector: TargetConnector<SocketAddr> = {
        let active = Arc::clone(&active);
        Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
            let active = Arc::clone(&active);
            let started_tx = started_tx.clone();
            Box::pin(async move {
                active.fetch_add(1, Ordering::SeqCst);
                let _guard = ActiveCandidateGuard { active };
                let _ = started_tx.send(addr).await;
                std::future::pending::<()>().await;
                (addr, Ok(addr))
            })
        })
    };

    let deadline = time::Instant::now() + Duration::from_millis(50);
    let connector_for_task = Arc::clone(&connector);
    let limiter_for_task = limiter.clone();
    let result_task = tokio::spawn(async move {
        connect_first_successful(
            &addrs,
            &connector_for_task,
            &limiter_for_task,
            Some(deadline),
            true,
        )
        .await
    });

    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let result = result_task.await.unwrap();

    assert!(matches!(result, Err(OpenFailure::TargetTimeout)));
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert_eq!(limiter.available_permits(), 2);
}

#[tokio::test]
async fn target_connect_uses_later_candidate_while_first_is_pending() {
    let first_addr = SocketAddr::from(([127, 0, 0, 1], 10_001));
    let second_addr = SocketAddr::from(([127, 0, 0, 1], 10_002));
    let addrs = [first_addr, second_addr];
    let limiter = OpenDialLimiter::new(2);
    let connector: TargetConnector<SocketAddr> =
        Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
            Box::pin(async move {
                if addr == first_addr {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    return (
                        addr,
                        Err(io::Error::new(io::ErrorKind::TimedOut, "still pending")),
                    );
                }
                (addr, Ok(addr))
            })
        });

    let connected = tokio::time::timeout(
        Duration::from_millis(100),
        connect_first_successful(&addrs, &connector, &limiter, None, true),
    )
    .await
    .expect("later candidate should complete before the first candidate")
    .expect("later candidate should succeed");

    assert_eq!(connected, second_addr);
    assert_eq!(limiter.available_permits(), 2);
}

#[tokio::test]
async fn dropping_connect_tasks_aborts_inflight_tasks() {
    struct DropGuard(Arc<AtomicBool>);
    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], 10_001));
    let limiter = OpenDialLimiter::new(1);
    let permit = limiter.try_acquire().unwrap();

    let started = Arc::new(AtomicBool::new(false));
    let started_clone = Arc::clone(&started);
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_clone = Arc::clone(&cancelled);

    let connector: TargetConnector<SocketAddr> =
        Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
            let started = Arc::clone(&started_clone);
            let cancelled = Arc::clone(&cancelled_clone);
            Box::pin(async move {
                let _guard = DropGuard(cancelled);
                started.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(60)).await;
                (addr, Ok(addr))
            })
        });

    let mut tasks = ConnectTasks::new();
    tasks.spawn(addr, &connector, permit);

    for _ in 0..100 {
        if started.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(started.load(Ordering::SeqCst));
    assert!(!cancelled.load(Ordering::SeqCst));

    drop(tasks);

    for _ in 0..100 {
        if cancelled.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        cancelled.load(Ordering::SeqCst),
        "in-flight connect task was not aborted upon drop"
    );
}

#[tokio::test]
async fn target_connect_rejects_when_dial_limiter_is_exhausted() {
    let addr = SocketAddr::from(([127, 0, 0, 1], 10_001));
    let addrs = [addr];
    let limiter = OpenDialLimiter::new(0);
    let calls = Arc::new(AtomicUsize::new(0));
    let connector: TargetConnector<SocketAddr> = {
        let calls = Arc::clone(&calls);
        Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                (addr, Ok(addr))
            })
        })
    };

    let result = connect_first_successful(&addrs, &connector, &limiter, None, true).await;

    assert!(matches!(result, Err(OpenFailure::ResourceLimit)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn accepts_resolved_target_address_limit() {
    let addrs = (0..TARGET_RESOLUTION_ADDR_LIMIT)
        .map(|index| SocketAddr::from(([127, 0, 0, 1], 10_000 + index as u16)));

    let resolved = collect_resolved_addrs(addrs).unwrap();

    assert_eq!(resolved.len(), TARGET_RESOLUTION_ADDR_LIMIT);
}

#[test]
fn rejects_excessive_resolved_target_addresses() {
    let addrs = (0..=TARGET_RESOLUTION_ADDR_LIMIT)
        .map(|index| SocketAddr::from(([127, 0, 0, 1], 10_000 + index as u16)));

    let error = collect_resolved_addrs(addrs).unwrap_err();

    assert!(matches!(
        error,
        OpenFailure::TargetUnavailable(ref err)
            if err.kind() == io::ErrorKind::InvalidData
                && err.to_string().contains("more than")
    ));
}

#[test]
fn rejects_empty_resolved_target_addresses() {
    let error = collect_resolved_addrs(std::iter::empty()).unwrap_err();

    assert!(matches!(
        error,
        OpenFailure::TargetUnavailable(ref err) if err.kind() == io::ErrorKind::NotFound
    ));
}

#[tokio::test]
async fn target_connect_limits_concurrent_candidate_dials() {
    let first_addr = SocketAddr::from(([127, 0, 0, 1], 10_001));
    let second_addr = SocketAddr::from(([127, 0, 0, 1], 10_002));
    let addrs = [first_addr, second_addr];
    let limiter = OpenDialLimiter::new(1);
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let connector: TargetConnector<SocketAddr> = {
        let active = Arc::clone(&active);
        let max_active = Arc::clone(&max_active);
        Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
            let active = Arc::clone(&active);
            let max_active = Arc::clone(&max_active);
            Box::pin(async move {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(current, Ordering::SeqCst);
                let result = if addr == first_addr {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Err(io::Error::new(io::ErrorKind::TimedOut, "first failed"))
                } else {
                    Ok(addr)
                };
                active.fetch_sub(1, Ordering::SeqCst);
                (addr, result)
            })
        })
    };

    let connected = tokio::time::timeout(
        Duration::from_secs(1),
        connect_first_successful(&addrs, &connector, &limiter, None, true),
    )
    .await
    .expect("connect should not hang")
    .expect("second candidate should succeed");

    assert_eq!(connected, second_addr);
    assert_eq!(max_active.load(Ordering::SeqCst), 1);
    assert_eq!(limiter.available_permits(), 1);
}

#[tokio::test]
async fn udp_target_connect_binds_matching_ip_family() {
    let target = SocketAddr::from(([127, 0, 0, 1], 9));

    let (candidate, socket) = connect_udp_socket_addr(target).await;
    let socket = socket.unwrap();

    assert_eq!(candidate, target);
    assert!(socket.local_addr().unwrap().is_ipv4());
    assert_eq!(socket.peer_addr().unwrap(), target);
}

#[test]
fn caps_tcp_data_frame_size_to_frame_limit() {
    assert_eq!(
        tcp_data_frame_size(
            FrameLimits {
                max_frame_size: 1024
            },
            None
        ),
        1024
    );
    assert_eq!(
        tcp_data_frame_size(
            FrameLimits {
                max_frame_size: 65_536
            },
            None
        ),
        RELAY_BUFFER_SIZE
    );
    assert_eq!(
        tcp_data_frame_size(
            FrameLimits {
                max_frame_size: 65_536
            },
            Some(32 * 1024)
        ),
        32 * 1024
    );
}

#[test]
fn udp_payload_frame_limit_allows_boundary_only() {
    assert!(!udp_payload_exceeds_frame_limit(512, 512));
    assert!(udp_payload_exceeds_frame_limit(513, 512));
}

#[test]
fn accepts_server_session_transition_to_relaying() {
    let valid = [
        (
            ServerSessionState::Authenticated,
            ServerSessionState::Relaying,
        ),
        (ServerSessionState::Relaying, ServerSessionState::Draining),
        (ServerSessionState::Relaying, ServerSessionState::Closing),
        (ServerSessionState::Relaying, ServerSessionState::Closed),
        (ServerSessionState::Draining, ServerSessionState::Closing),
        (ServerSessionState::Draining, ServerSessionState::Closed),
        (ServerSessionState::Closing, ServerSessionState::Closed),
    ];

    for (from, next) in valid {
        assert!(is_valid_session_transition(from, next));
    }
}

#[test]
fn rejects_server_session_state_regression() {
    assert!(!is_valid_session_transition(
        ServerSessionState::Relaying,
        ServerSessionState::Authenticated
    ));
    assert!(!is_valid_session_transition(
        ServerSessionState::Closed,
        ServerSessionState::Relaying
    ));
    assert!(!is_valid_session_transition(
        ServerSessionState::Draining,
        ServerSessionState::Relaying
    ));
    assert!(!is_valid_session_transition(
        ServerSessionState::Closing,
        ServerSessionState::Draining
    ));
    assert!(!is_valid_session_transition(
        ServerSessionState::Closed,
        ServerSessionState::Draining
    ));
}

#[tokio::test]
async fn policy_denied_domains_skip_dns_resolution() {
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let limiter = OpenDialLimiter::new(4);
    let dns_limiter = DnsLookupLimiter::with_limits(4, 4);
    let deny_all = uk_policy::PolicySet::new(vec![]);

    // `.invalid` is reserved (RFC 6761) and can never resolve: had the dialer
    // resolved first, it would surface as TargetUnavailable instead of
    // PolicyDenied. Denied-but-resolvable and denied-and-unresolvable names
    // must stay indistinguishable to the client.
    for domain in ["secret.internal.corp.invalid", "localhost"] {
        let target = Target::Domain(domain.to_owned(), 443);
        let err = connect_allowed_target_inner(
            &target,
            &identity,
            &deny_all,
            &limiter,
            &dns_limiter,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, OpenFailure::PolicyDenied),
            "domain {domain} leaked resolution status: {err:?}"
        );
    }
}

#[tokio::test]
async fn half_close_timeout_notifies_client_with_error_close() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let (client_transport, server_transport) = tokio::io::duplex(65536);
    let (server_reader, server_writer) = tokio::io::split(server_transport);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);

    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut policy = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    policy.ports = Some(1..=65535);
    policy.private = Some(true);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        uk_policy::PolicySet::new(vec![policy]),
        Duration::from_secs(30),
    );
    let mut limits = test_relay_limits(10);
    limits.tcp_half_close_timeout = Some(Duration::from_millis(100));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());

    let session_handle = tokio::spawn(async move {
        relay_session(
            carrier,
            identity,
            security,
            limits,
            GlobalBufferControl::default(),
            GlobalFlowBudget::default(),
            None,
            shutdown_rx,
            metrics,
        )
        .await
    });

    let (client_reader, mut client_writer) = tokio::io::split(client_transport);
    let mut client_frame_reader = FrameReader::new(Box::pin(client_reader), FrameLimits::default());

    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut payload = BytesMut::new();
    TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
        .encode(&mut payload)
        .unwrap();
    let frame = Frame::new(FrameType::TcpOpen, 0, 1, payload.freeze()).unwrap();
    write_frame(&mut client_writer, &frame).await.unwrap();

    let (mut target_stream, _) = target_listener.accept().await.unwrap();
    let open_ack = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::TcpData);
    assert_eq!(open_ack.header.id, 1);

    // The target half-closes; the client never uploads its TCP_CLOSE, so the
    // TargetToClient drain timer is the only thing that can end this flow.
    target_stream.shutdown().await.unwrap();

    // First the reader task propagates the target EOF as a half-close...
    let target_close =
        tokio::time::timeout(Duration::from_secs(2), client_frame_reader.read_frame())
            .await
            .expect("target EOF must reach the client")
            .unwrap();
    assert_eq!(target_close.header.frame_type, FrameType::TcpClose);
    assert_eq!(target_close.header.id, 1);
    let mut target_close_payload = target_close.payload;
    assert_eq!(
        TcpClose::decode(&mut target_close_payload)
            .unwrap()
            .close_code,
        TCP_CLOSE_NORMAL
    );

    // ...then, when the client still has not finished its upload by the drain
    // deadline, the flow is aborted and the client must be told instead of
    // being left with a half-closed flow that can never complete.
    let close_frame =
        tokio::time::timeout(Duration::from_secs(2), client_frame_reader.read_frame())
            .await
            .expect("half-close timeout must notify the client")
            .unwrap();
    assert_eq!(close_frame.header.frame_type, FrameType::TcpClose);
    assert_eq!(close_frame.header.id, 1);
    let mut close_payload = close_frame.payload;
    let close = TcpClose::decode(&mut close_payload).unwrap();
    assert_eq!(
        close.close_code, TCP_CLOSE_ERROR,
        "aborted half-close drain must surface as an error close, not silence"
    );

    shutdown_tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), session_handle).await;
}

#[tokio::test]
async fn server_session_graceful_drain_completes_active_flows_and_rejects_new() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let (client_transport, server_transport) = tokio::io::duplex(65536);
    let (server_reader, server_writer) = tokio::io::split(server_transport);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);

    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut policy = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    policy.ports = Some(1..=65535);
    policy.private = Some(true);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        uk_policy::PolicySet::new(vec![policy]),
        Duration::from_secs(30),
    );
    let mut limits = test_relay_limits(10);
    limits.session_task_shutdown_timeout = Some(Duration::from_secs(5));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());

    let session_handle = tokio::spawn(async move {
        relay_session(
            carrier,
            identity,
            security,
            limits,
            GlobalBufferControl::default(),
            GlobalFlowBudget::default(),
            None,
            shutdown_rx,
            metrics,
        )
        .await
    });

    let (client_reader, mut client_writer) = tokio::io::split(client_transport);
    let mut client_frame_reader = FrameReader::new(Box::pin(client_reader), FrameLimits::default());

    // 1. Open Flow 1 before shutdown
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut payload = BytesMut::new();
    TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
        .encode(&mut payload)
        .unwrap();
    let frame = Frame::new(FrameType::TcpOpen, 0, 1, payload.freeze()).unwrap();
    write_frame(&mut client_writer, &frame).await.unwrap();

    let (mut target_stream, _) = target_listener.accept().await.unwrap();
    let open_ack = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::TcpData);
    assert_eq!(open_ack.header.id, 1);

    // 2. Trigger graceful shutdown signal
    shutdown_tx.send(true).unwrap();
    tokio::task::yield_now().await;

    // 3. Client attempts to open new Flow 2 during Draining -> must be rejected with ResourceLimit
    let target2 = Target::Ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut payload2 = BytesMut::new();
    TcpOpen::new(target2, TCP_OPEN_FLAGS_NONE)
        .encode(&mut payload2)
        .unwrap();
    let frame2 = Frame::new(FrameType::TcpOpen, 0, 3, payload2.freeze()).unwrap();
    write_frame(&mut client_writer, &frame2).await.unwrap();

    let reject_frame = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(reject_frame.header.frame_type, FrameType::ResourceLimit);
    assert_eq!(reject_frame.header.id, 3);

    let close_frame = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(close_frame.header.frame_type, FrameType::TcpClose);
    assert_eq!(close_frame.header.id, 3);

    // 4. Existing Flow 1 continues duplex data transfer during Draining
    let data_frame =
        Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"ping data")).unwrap();
    write_frame(&mut client_writer, &data_frame).await.unwrap();

    let mut buf = [0u8; 9];
    target_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping data");

    target_stream.write_all(b"pong reply").await.unwrap();
    target_stream.shutdown().await.unwrap();

    let reply_frame = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(reply_frame.header.frame_type, FrameType::TcpData);
    assert_eq!(reply_frame.header.id, 1);
    assert_eq!(&reply_frame.payload[..], b"pong reply");

    // 5. Client finishes Flow 1
    let mut close_payload = BytesMut::new();
    TcpClose::new(TCP_CLOSE_NORMAL)
        .encode(&mut close_payload)
        .unwrap();
    let close_1 = Frame::new(FrameType::TcpClose, 0, 1, close_payload.freeze()).unwrap();
    write_frame(&mut client_writer, &close_1).await.unwrap();

    // 6. Session cleanly finishes drain phase
    let session_res = tokio::time::timeout(Duration::from_secs(2), session_handle)
        .await
        .expect("session should finish draining promptly")
        .expect("task join");
    assert!(session_res.is_ok());
}

#[tokio::test]
async fn server_session_drain_timeout_aborts_hung_flows() {
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let (client_transport, server_transport) = tokio::io::duplex(65536);
    let (server_reader, server_writer) = tokio::io::split(server_transport);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);

    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut policy = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    policy.ports = Some(1..=65535);
    policy.private = Some(true);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        uk_policy::PolicySet::new(vec![policy]),
        Duration::from_secs(30),
    );
    let mut limits = test_relay_limits(10);
    // Configure a very short drain timeout (50ms)
    limits.session_task_shutdown_timeout = Some(Duration::from_millis(50));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());

    let session_handle = tokio::spawn(async move {
        relay_session(
            carrier,
            identity,
            security,
            limits,
            GlobalBufferControl::default(),
            GlobalFlowBudget::default(),
            None,
            shutdown_rx,
            metrics,
        )
        .await
    });

    let (client_reader, mut client_writer) = tokio::io::split(client_transport);
    let mut client_frame_reader = FrameReader::new(Box::pin(client_reader), FrameLimits::default());

    // Open Flow 1
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, target_addr.port());
    let mut payload = BytesMut::new();
    TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
        .encode(&mut payload)
        .unwrap();
    let frame = Frame::new(FrameType::TcpOpen, 0, 1, payload.freeze()).unwrap();
    write_frame(&mut client_writer, &frame).await.unwrap();

    let (_target_stream, _) = target_listener.accept().await.unwrap();
    let open_ack = client_frame_reader.read_frame().await.unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::TcpData);

    // Trigger shutdown — flow remains open and never closes
    shutdown_tx.send(true).unwrap();

    // The session should hit DrainTimeout after ~50ms and forcefully exit
    let session_res = tokio::time::timeout(Duration::from_secs(2), session_handle)
        .await
        .expect("session should time out and exit")
        .expect("task join");
    assert!(session_res.is_ok());
}

#[tokio::test]
async fn server_session_zero_flows_instant_shutdown() {
    let (_client_transport, server_transport) = tokio::io::duplex(65536);
    let (server_reader, server_writer) = tokio::io::split(server_transport);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);

    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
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
    let limits = test_relay_limits(10);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());

    let session_handle = tokio::spawn(async move {
        relay_session(
            carrier,
            identity,
            security,
            limits,
            GlobalBufferControl::default(),
            GlobalFlowBudget::default(),
            None,
            shutdown_rx,
            metrics,
        )
        .await
    });

    // Trigger shutdown immediately with 0 active flows
    shutdown_tx.send(true).unwrap();

    let session_res = tokio::time::timeout(Duration::from_millis(500), session_handle)
        .await
        .expect("zero-flow session should exit instantaneously")
        .expect("task join");
    assert!(session_res.is_ok());
}

#[test]
fn target_write_queue_capacity_tracks_byte_limit() {
    assert_eq!(
        target_write_queue_capacity(1024),
        TARGET_WRITE_QUEUE_MIN_CAPACITY
    );
    assert_eq!(target_write_queue_capacity(2 * 1024 * 1024), 2048);
    assert_eq!(
        target_write_queue_capacity(64 * 1024 * 1024),
        TARGET_WRITE_QUEUE_MAX_CAPACITY
    );
}

#[tokio::test]
async fn review_drain_drops_data_after_both_half_closes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let (_, target_writer) = relay_socket.into_split();
    let (tx, rx) = mpsc::channel(10);
    let flow_control = TargetFlowControl::default();
    let mut flow = TargetFlow::new(TEST_FLOW_TOKEN, tx, flow_control.clone());
    flow.mark_target_to_client_closed();
    flow.enqueue_data(Bytes::from_static(b"last request bytes"), 1000, 1000)
        .unwrap();
    flow.close_client_to_target();
    assert!(flow.is_fully_closed());
    drop(flow); // Same remove_flow_slot path after client TCP_CLOSE.
    let (event_tx, _event_rx) = mpsc::channel(10);
    let shutdown = SessionShutdown::default();
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let mut tasks = SessionTasks::default();
    spawn_target_writer(
        &mut tasks,
        TargetWriterTask {
            identity: TargetFlowIdentity {
                flow_id: 1,
                token: TEST_FLOW_TOKEN,
            },
            target_writer,
            commands: rx,
            flow_control,
            carrier_writer: writer.clone(),
            event_tx,
            shutdown: shutdown.clone(),
            write_timeout: Some(Duration::from_secs(1)),
        },
    );
    let mut state = ServerSessionState::Draining;
    let mut table = FlowTable::new();
    // Draining loop sees empty table and invokes this while writer has queued bytes.
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(1)),
    )
    .await;
    let mut received = Vec::new();
    target.read_to_end(&mut received).await.unwrap();
    assert_eq!(
        received, b"last request bytes",
        "drain acknowledged both closes but discarded queued target data"
    );
}

#[tokio::test]
async fn review_closed_flows_leave_half_close_timers() {
    let mut tasks = SessionTasks::default();
    let mut table = FlowTable::new();
    let (event_tx, _event_rx) = mpsc::channel(1000);
    let shutdown = SessionShutdown::default();
    for id in (1..=199).step_by(2) {
        assert!(check_open_slot(id, &table, 1).is_ok());
        table.insert(id, test_open_flow_slot());
        handle_target_read_closed(
            id,
            TEST_FLOW_TOKEN,
            Some(Duration::from_secs(30)),
            &event_tx,
            &shutdown,
            &mut table,
            &mut tasks,
        );
        handle_target_write_closed(id, TEST_FLOW_TOKEN, &mut table);
        assert!(table.is_empty());
    }
    tokio::task::yield_now().await;
    assert!(
        tasks.len() <= 1,
        "max_streams=1 but {} timers remain after 100 fully closed flows",
        tasks.len()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stress_rapid_flow_churn_and_timer_counts() {
    let mut tasks = SessionTasks::default();
    let mut table = FlowTable::new();
    let (event_tx, _event_rx) = mpsc::channel(10000);
    let shutdown = SessionShutdown::default();

    // Pattern 1: Target read closed first, then target write closed (1000 flows)
    for id in 1..=1000 {
        assert!(check_open_slot(id, &table, 1).is_ok());
        table.insert(id, test_open_flow_slot());
        handle_target_read_closed(
            id,
            TEST_FLOW_TOKEN,
            Some(Duration::from_secs(30)),
            &event_tx,
            &shutdown,
            &mut table,
            &mut tasks,
        );
        assert_eq!(
            tasks.len(),
            1,
            "Active timer count should be 1 during half-close"
        );
        handle_target_write_closed(id, TEST_FLOW_TOKEN, &mut table);
        assert!(table.is_empty());
        assert_eq!(
            tasks.len(),
            0,
            "Timer must be immediately cancelled and reaped upon flow close"
        );
    }

    // Pattern 2: Client TCP_CLOSE first, then target read closed, then target write closed (1000 flows)
    for id in 1001..=2000 {
        assert!(check_open_slot(id, &table, 1).is_ok());
        table.insert(id, test_open_flow_slot());
        if let Some(FlowSlot::Tcp(flow)) = table.get_mut(&id) {
            flow.close_client_to_target();
            let timer = spawn_half_close_timer(
                &mut tasks,
                id,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                Duration::from_secs(30),
                event_tx.clone(),
                shutdown.clone(),
            );
            flow.set_half_close_timer(timer);
        }
        assert_eq!(
            tasks.len(),
            1,
            "Active timer count should be 1 during client half-close"
        );
        handle_target_read_closed(
            id,
            TEST_FLOW_TOKEN,
            Some(Duration::from_secs(30)),
            &event_tx,
            &shutdown,
            &mut table,
            &mut tasks,
        );
        handle_target_write_closed(id, TEST_FLOW_TOKEN, &mut table);
        assert!(table.is_empty());
        assert_eq!(
            tasks.len(),
            0,
            "Timer must be cancelled when write completes"
        );
    }

    // Pattern 3: Flow aborted midway during half-close (1000 flows)
    for id in 2001..=3000 {
        assert!(check_open_slot(id, &table, 1).is_ok());
        table.insert(id, test_open_flow_slot());
        handle_target_read_closed(
            id,
            TEST_FLOW_TOKEN,
            Some(Duration::from_secs(30)),
            &event_tx,
            &shutdown,
            &mut table,
            &mut tasks,
        );
        assert_eq!(tasks.len(), 1);
        if let Some(FlowSlot::Tcp(flow)) = table.get_mut(&id) {
            flow.abort();
        }
        table.remove(&id);
        assert_eq!(tasks.len(), 0, "Timer must be cancelled upon abort");
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !tasks.tasks.is_empty() && tokio::time::Instant::now() < deadline {
        tasks.join_next().await;
    }
    assert!(tasks.tasks.is_empty(), "all aborted tasks must complete");
    assert_eq!(tasks.len(), 0);
    assert_eq!(
        tasks.kinds.len(),
        0,
        "tasks.kinds leaked! length is {}",
        tasks.kinds.len()
    );
    assert_eq!(
        tasks.cancelled.len(),
        0,
        "tasks.cancelled leaked! length is {}",
        tasks.cancelled.len()
    );
}

#[tokio::test]
async fn review_aborted_flow_still_sends_queued_data() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let (reader, _) = relay_socket.into_split();
    let shutdown = SessionShutdown::default();
    let control = TargetFlowControl::default();
    let (carrier_output, mut carrier_input) = tokio::io::duplex(1000);
    let writer = CarrierWriter::new(
        Box::new(carrier_output),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let guard = writer.inner.lock().await;
    let (event_tx, _event_rx) = mpsc::channel(10);
    let task_control = control.clone();
    let task_writer = writer.clone();
    let task_shutdown = shutdown.clone();
    target.write_all(b"stale target bytes").await.unwrap();
    let task = tokio::spawn(async move {
        relay_target_to_client(
            1,
            reader,
            task_control,
            &task_writer,
            &event_tx,
            &task_shutdown,
            100,
            false,
        )
        .await
    });
    tokio::task::yield_now().await;
    control.abort(); // Client closes ID 1 while old reader waits for carrier lock.
    drop(guard);
    task.await.unwrap().unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(30),
            read_frame(&mut carrier_input, FrameLimits::default())
        )
        .await
        .is_err(),
        "old flow emitted data after abort instead of discarding queued frame"
    );
}

#[tokio::test]
async fn review_aborted_flow_contended_locks_drops_only_aborted_data() {
    let shutdown = SessionShutdown::default();
    let (carrier_output, mut carrier_input) = tokio::io::duplex(4096);
    let writer = CarrierWriter::new(
        Box::new(carrier_output),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    // Flow 1: holds lock
    let guard = writer.inner.lock().await;

    // Flow 2: will be aborted while waiting
    let control2 = TargetFlowControl::default();
    let writer2 = writer.clone();
    let control2_clone = control2.clone();
    let task2 = tokio::spawn(async move {
        let frame =
            Frame::new(FrameType::TcpData, 0, 2, Bytes::from_static(b"flow 2 data")).unwrap();
        write_flow_frame_locked(&writer2, &frame, &control2_clone).await
    });

    // Flow 3: will be aborted while waiting
    let control3 = TargetFlowControl::default();
    let writer3 = writer.clone();
    let control3_clone = control3.clone();
    let task3 = tokio::spawn(async move {
        let frame =
            Frame::new(FrameType::TcpData, 0, 3, Bytes::from_static(b"flow 3 data")).unwrap();
        write_flow_frame_locked(&writer3, &frame, &control3_clone).await
    });

    // Flow 4: will NOT be aborted
    let control4 = TargetFlowControl::default();
    let writer4 = writer.clone();
    let control4_clone = control4.clone();
    let task4 = tokio::spawn(async move {
        let frame =
            Frame::new(FrameType::TcpData, 0, 4, Bytes::from_static(b"flow 4 data")).unwrap();
        write_flow_frame_locked(&writer4, &frame, &control4_clone).await
    });

    tokio::task::yield_now().await;

    // Abort flows 2 and 3
    control2.abort();
    control3.abort();

    // Release carrier lock
    drop(guard);

    assert!(!task2.await.unwrap().unwrap());
    assert!(!task3.await.unwrap().unwrap());
    assert!(task4.await.unwrap().unwrap());

    // Flow 4 must be received on carrier
    let received = tokio::time::timeout(
        Duration::from_millis(100),
        read_frame(&mut carrier_input, FrameLimits::default()),
    )
    .await
    .expect("must not time out reading valid flow 4 frame")
    .expect("frame read must succeed");

    assert_eq!(received.header.id, 4);
    assert_eq!(received.payload.as_ref(), b"flow 4 data");

    // No further frames should be available (flows 2 and 3 were dropped)
    assert!(
        tokio::time::timeout(
            Duration::from_millis(30),
            read_frame(&mut carrier_input, FrameLimits::default()),
        )
        .await
        .is_err(),
        "aborted flows 2 and 3 must not have sent any frames"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn review_real_relay_drain_loses_tail_of_upload() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
    let (server_reader, server_writer) = tokio::io::split(server);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut rule = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    rule.private = Some(true);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![rule]),
        Duration::from_secs(30),
    );
    let mut limits = test_relay_limits(1);
    limits.max_buffered_bytes_per_flow = 2 * 1024 * 1024;
    limits.max_buffered_bytes_per_session = 16 * 1024 * 1024;
    limits.carrier_write_timeout = Some(Duration::from_secs(30));
    limits.tcp_half_close_timeout = Some(Duration::from_secs(30));
    limits.session_task_shutdown_timeout = Some(Duration::from_secs(30));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());
    let session = tokio::spawn(relay_session(
        carrier,
        identity,
        security,
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shutdown_rx,
        metrics,
    ));
    let (client_reader, mut client_writer) = tokio::io::split(client);
    let mut frames = FrameReader::new(client_reader, FrameLimits::default());
    let mut open = BytesMut::new();
    TcpOpen::new(
        Target::Ipv4(Ipv4Addr::LOCALHOST, address.port()),
        TCP_OPEN_FLAGS_NONE,
    )
    .encode(&mut open)
    .unwrap();
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::TcpOpen, 0, 1, open.freeze()).unwrap(),
    )
    .await
    .unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    // Keep the receive buffer small (and fixed for the life of the
    // connection) so the 1 MiB upload actually queues in the relay instead
    // of fitting into kernel buffers. Do NOT enlarge SO_RCVBUF mid-test:
    // growing the receive buffer on a live connection can stall TCP window
    // updates and deadlock the transfer (observed: 1 KiB -> 128 KiB left
    // read_to_end hanging with only ~130 KiB received).
    socket2::SockRef::from(&target)
        .set_recv_buffer_size(64 * 1024)
        .unwrap();
    let ack = frames.read_frame().await.unwrap();
    assert_eq!(ack.header.frame_type, FrameType::TcpData);
    target.shutdown().await.unwrap(); // Target sends FIN but can still receive an upload.
    let close = frames.read_frame().await.unwrap();
    assert_eq!(close.header.frame_type, FrameType::TcpClose);
    shutdown_tx.send(true).unwrap();
    tokio::task::yield_now().await;
    let payload = Bytes::from(vec![0x6d; 1024 * 1024]);
    for start in (0..payload.len()).step_by(65536) {
        write_frame(
            &mut client_writer,
            &Frame::new(
                FrameType::TcpData,
                0,
                1,
                payload.slice(start..start + 65536),
            )
            .unwrap(),
        )
        .await
        .unwrap();
    }
    let mut closing = BytesMut::new();
    TcpClose::new(TCP_CLOSE_NORMAL)
        .encode(&mut closing)
        .unwrap();
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::TcpClose, 0, 1, closing.freeze()).unwrap(),
    )
    .await
    .unwrap();
    // Delay consumption briefly to keep upload writes queued within the 30s drain budget.
    time::sleep(Duration::from_millis(50)).await;
    let mut received = Vec::new();
    let _ = time::timeout(Duration::from_secs(5), target.read_to_end(&mut received))
        .await
        .unwrap();
    let session_result = time::timeout(Duration::from_secs(2), session)
        .await
        .unwrap()
        .unwrap();
    assert!(session_result.is_ok(), "session failed: {session_result:?}");
    assert_eq!(
        received.len(),
        payload.len(),
        "graceful shutdown reported success while truncating upload"
    );
}

#[tokio::test]
async fn carrier_disconnect_without_client_close_flushes_pending_writes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
    let (server_reader, server_writer) = tokio::io::split(server);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut rule = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    rule.private = Some(true);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![rule]),
        Duration::from_secs(30),
    );
    let mut limits = test_relay_limits(1);
    limits.max_buffered_bytes_per_flow = 2 * 1024 * 1024;
    limits.max_buffered_bytes_per_session = 16 * 1024 * 1024;
    limits.carrier_write_timeout = Some(Duration::from_secs(30));
    limits.tcp_half_close_timeout = Some(Duration::from_secs(30));
    limits.session_task_shutdown_timeout = Some(Duration::from_secs(30));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(ServerMetrics::default());
    let session = tokio::spawn(relay_session(
        carrier,
        identity,
        security,
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shutdown_rx,
        metrics,
    ));
    let (client_reader, mut client_writer) = tokio::io::split(client);
    let mut frames = FrameReader::new(client_reader, FrameLimits::default());
    let mut open = BytesMut::new();
    TcpOpen::new(
        Target::Ipv4(Ipv4Addr::LOCALHOST, address.port()),
        TCP_OPEN_FLAGS_NONE,
    )
    .encode(&mut open)
    .unwrap();
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::TcpOpen, 0, 1, open.freeze()).unwrap(),
    )
    .await
    .unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let ack = frames.read_frame().await.unwrap();
    assert_eq!(ack.header.frame_type, FrameType::TcpData);

    let payload = Bytes::from(vec![0x7a; 65536]);
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::TcpData, 0, 1, payload.clone()).unwrap(),
    )
    .await
    .unwrap();

    // Abruptly drop client_writer (carrier disconnect) without sending TcpClose
    drop(client_writer);
    drop(frames);

    let mut received = Vec::new();
    let _ = time::timeout(Duration::from_secs(5), target.read_to_end(&mut received))
        .await
        .unwrap();
    let _ = time::timeout(Duration::from_secs(2), session)
        .await
        .unwrap();

    assert_eq!(
        received.len(),
        payload.len(),
        "all queued data must be flushed on carrier disconnect"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_poc_finding_05_session_drain_order_inversion() {
    let shutdown = SessionShutdown::default();
    let mut table = FlowTable::new();

    // Populate table with flows so close_target_flows takes measurable time
    let flow_count = 20_000;
    for i in 1..flow_count {
        table.insert(i, test_open_flow_slot());
    }
    let target_flow = test_target_flow();
    assert!(target_flow.client_to_target_open);
    let last_flow_control = target_flow.control.clone();
    table.insert(flow_count, FlowSlot::Tcp(target_flow));

    let shutdown_clone = shutdown.clone();
    let last_flow_control_clone = last_flow_control.clone();
    let target_flow_closed_at_shutdown = Arc::new(AtomicBool::new(false));
    let target_flow_closed_at_shutdown_clone = target_flow_closed_at_shutdown.clone();

    let check_task = tokio::spawn(async move {
        shutdown_clone.closed().await;
        // When shutdown.closed() wakes up:
        // In the buggy order, shutdown.close() runs BEFORE close_target_flows.
        // If close_target_flows has not reached the last flow yet, it is still not closed!
        target_flow_closed_at_shutdown_clone
            .store(last_flow_control_clone.is_closed(), Ordering::SeqCst);
    });

    let mut state = ServerSessionState::Relaying;
    let mut tasks = SessionTasks::default();
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    // Call close_session directly from crate::relay::session::close_session
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(1)),
    )
    .await;

    check_task.await.unwrap();

    // Invariant: Target flows must be half-closed before session shutdown is signalled.
    assert!(
        target_flow_closed_at_shutdown.load(Ordering::SeqCst),
        "Target flow must be marked closed when shutdown closed!"
    );
}

#[tokio::test]
async fn test_poc_finding_14_target_open_failure_flow_slot_leak() {
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );

    // Create broken carrier writer where write half fails with BrokenPipe
    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        metrics.clone(),
        Some(Duration::from_millis(50)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);
    let limits = test_relay_limits(1);
    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(1),
        dns_limiter: DnsLookupLimiter::new(1),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let flow_id = 1;
    table.insert(flow_id, test_opening_flow_slot());
    let mut session_tasks = SessionTasks::default();

    // Call handle_tcp_open_completed directly with a failing target dial
    // In tcp.rs lines 587-591:
    // Err(err) => {
    //     reject_open_failure(flow_id, &target, err, context).await?;
    //     remove_flow_slot(target_writers, flow_id);
    // }
    // If reject_open_failure returns Err (e.g. carrier closed/broken):
    let result = handle_tcp_open_completed(
        flow_id,
        TEST_FLOW_TOKEN,
        Target::Ipv4(Ipv4Addr::LOCALHOST, 80),
        Err(OpenFailure::TargetUnavailable(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "dial failed",
        ))),
        &context,
        &mut table,
        &mut session_tasks,
    )
    .await;

    // Carrier write error causes handle_tcp_open_completed to return early via ?
    assert!(result.is_err());

    // Invariant: FlowSlot must be removed from FlowTable upon open failure regardless of carrier status.
    assert!(
        !table.contains_key(&flow_id),
        "FlowSlot::OpeningTcp must be removed from FlowTable after target open failure!"
    );
}

// =========================================================================
// Milestone 2 Challenger 1: Empirical Adversarial Stress Harness & Oracles
// =========================================================================

use crate::relay::tasks::{UdpReaderTask, spawn_udp_reader};
use crate::relay::tcp::handle_half_close_drain_expired;
use crate::relay::udp::handle_udp_open_completed;
use tokio::net::TcpListener;

#[tokio::test]
async fn challenge_net01_tcp_open_dial_failure_all_variants_broken_carrier() {
    let failures = vec![
        OpenFailure::TargetUnavailable(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
        OpenFailure::TargetUnavailable(io::Error::new(io::ErrorKind::TimedOut, "timed out")),
        OpenFailure::PolicyDenied,
        OpenFailure::ResourceLimit,
    ];

    for (idx, failure) in failures.into_iter().enumerate() {
        let cred = uk_auth::Credential::active(
            b"user".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            PolicySet::new(vec![]),
            Duration::from_secs(30),
        );

        let (writer, reader) = tokio::io::duplex(1);
        drop(reader); // Immediate broken pipe on carrier write
        let shutdown = SessionShutdown::default();
        let metrics = Arc::new(ServerMetrics::default());
        let carrier_writer = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            metrics.clone(),
            Some(Duration::from_millis(50)),
        );
        let (event_tx, _event_rx) = mpsc::channel(10);
        let limits = test_relay_limits(10);
        let global_flows = GlobalFlowBudget::default();
        let permit = global_flows.try_acquire();
        assert_eq!(global_flows.current(), 1);

        let context = RelaySessionContext {
            identity,
            security,
            carrier_writer: &carrier_writer,
            event_tx: &event_tx,
            limits,
            shutdown,
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::default(),
            global_flows: global_flows.clone(),
            open_dial_limiter: OpenDialLimiter::new(10),
            dns_limiter: DnsLookupLimiter::new(10),
            flow_tokens: FlowTokenAllocator::default(),
            metrics,
            datagrams: None,
        };

        let mut table = FlowTable::new();
        let flow_id = (idx as u64) + 1;
        table.insert(
            flow_id,
            FlowSlot::OpeningTcp(OpenFlowCancel::with_permit(TEST_FLOW_TOKEN, permit)),
        );
        let mut session_tasks = SessionTasks::default();

        let result = handle_tcp_open_completed(
            flow_id,
            TEST_FLOW_TOKEN,
            Target::Ipv4(Ipv4Addr::LOCALHOST, 80),
            Err(failure),
            &context,
            &mut table,
            &mut session_tasks,
        )
        .await;

        assert!(result.is_err(), "Must error due to broken carrier write");
        assert!(
            !table.contains_key(&flow_id),
            "FlowSlot::OpeningTcp must be removed from FlowTable on failure"
        );
        assert_eq!(
            global_flows.current(),
            0,
            "Global flow budget permit must be released on failure"
        );
    }
}

#[tokio::test]
async fn challenge_net01_tcp_open_dial_success_carrier_send_error() {
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );

    // Set up dummy target server
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let client_stream = TcpStream::connect(target_addr).await.unwrap();
    let (target_server_stream, _) = listener.accept().await.unwrap();

    // Broken carrier writer
    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        metrics.clone(),
        Some(Duration::from_millis(50)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);
    let limits = test_relay_limits(10);
    let global_flows = GlobalFlowBudget::default();
    let permit = global_flows.try_acquire();
    assert_eq!(global_flows.current(), 1);

    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: global_flows.clone(),
        open_dial_limiter: OpenDialLimiter::new(10),
        dns_limiter: DnsLookupLimiter::new(10),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let flow_id = 100;
    table.insert(
        flow_id,
        FlowSlot::OpeningTcp(OpenFlowCancel::with_permit(TEST_FLOW_TOKEN, permit)),
    );
    let mut session_tasks = SessionTasks::default();

    // Dial SUCCEEDED with client_stream, but accept_open_target fails on carrier send_tcp_data
    let result = handle_tcp_open_completed(
        flow_id,
        TEST_FLOW_TOKEN,
        Target::Ipv4(Ipv4Addr::LOCALHOST, target_addr.port()),
        Ok(client_stream),
        &context,
        &mut table,
        &mut session_tasks,
    )
    .await;

    assert!(result.is_err(), "Must return Err when carrier write fails");
    assert!(
        !table.contains_key(&flow_id),
        "Flow slot must be removed even when target dial succeeded but carrier write failed"
    );
    assert_eq!(
        global_flows.current(),
        0,
        "Global flow permit must be released when target stream fails to attach"
    );

    // Target server stream should see connection closed / dropped
    let mut buf = [0u8; 1];
    let mut target_server_stream = target_server_stream;
    let n = target_server_stream.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0, "Target socket must be closed and not leaked");
}

#[tokio::test]
async fn challenge_net01_udp_open_dial_failure_all_variants_broken_carrier() {
    let failures = vec![
        OpenFailure::TargetUnavailable(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")),
        OpenFailure::PolicyDenied,
        OpenFailure::ResourceLimit,
    ];

    for (idx, failure) in failures.into_iter().enumerate() {
        let cred = uk_auth::Credential::active(
            b"user".to_vec(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let identity = AuthenticatedIdentity::from(&cred);
        let security = SecurityState::new(
            Some(crate::security::test_tls_acceptor()),
            vec![cred],
            None,
            PolicySet::new(vec![]),
            Duration::from_secs(30),
        );

        let (writer, reader) = tokio::io::duplex(1);
        drop(reader);
        let shutdown = SessionShutdown::default();
        let metrics = Arc::new(ServerMetrics::default());
        let carrier_writer = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            metrics.clone(),
            Some(Duration::from_millis(50)),
        );
        let (event_tx, _event_rx) = mpsc::channel(10);
        let limits = test_relay_limits(10);
        let global_flows = GlobalFlowBudget::default();
        let permit = global_flows.try_acquire();
        assert_eq!(global_flows.current(), 1);

        let context = RelaySessionContext {
            identity,
            security,
            carrier_writer: &carrier_writer,
            event_tx: &event_tx,
            limits,
            shutdown,
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::default(),
            global_flows: global_flows.clone(),
            open_dial_limiter: OpenDialLimiter::new(10),
            dns_limiter: DnsLookupLimiter::new(10),
            flow_tokens: FlowTokenAllocator::default(),
            metrics,
            datagrams: None,
        };

        let mut table = FlowTable::new();
        let flow_id = (idx as u64) + 200;
        table.insert(
            flow_id,
            FlowSlot::OpeningUdp(OpenFlowCancel::with_permit(TEST_FLOW_TOKEN, permit)),
        );
        let mut session_tasks = SessionTasks::default();

        let result = handle_udp_open_completed(
            flow_id,
            TEST_FLOW_TOKEN,
            Target::Ipv4(Ipv4Addr::LOCALHOST, 53),
            Err(failure),
            &context,
            &mut table,
            &mut session_tasks,
        )
        .await;

        assert!(result.is_err(), "Must return Err on broken carrier write");
        assert!(
            !table.contains_key(&flow_id),
            "UDP opening flow slot must be removed from table"
        );
        assert_eq!(
            global_flows.current(),
            0,
            "Global flow budget permit must be released"
        );
    }
}

#[tokio::test]
async fn challenge_net01_udp_open_dial_success_carrier_send_error() {
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );

    let target_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        metrics.clone(),
        Some(Duration::from_millis(50)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);
    let limits = test_relay_limits(10);
    let global_flows = GlobalFlowBudget::default();
    let permit = global_flows.try_acquire();
    assert_eq!(global_flows.current(), 1);

    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: global_flows.clone(),
        open_dial_limiter: OpenDialLimiter::new(10),
        dns_limiter: DnsLookupLimiter::new(10),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let flow_id = 300;
    table.insert(
        flow_id,
        FlowSlot::OpeningUdp(OpenFlowCancel::with_permit(TEST_FLOW_TOKEN, permit)),
    );
    let mut session_tasks = SessionTasks::default();

    let result = handle_udp_open_completed(
        flow_id,
        TEST_FLOW_TOKEN,
        Target::Ipv4(Ipv4Addr::LOCALHOST, 53),
        Ok(target_socket),
        &context,
        &mut table,
        &mut session_tasks,
    )
    .await;

    assert!(result.is_err(), "Must return Err on carrier write error");
    assert!(
        !table.contains_key(&flow_id),
        "UDP slot must be removed when carrier write fails during open accept"
    );
    assert_eq!(
        global_flows.current(),
        0,
        "Global flow budget permit must be released"
    );
}

#[tokio::test]
async fn challenge_net01_half_close_drain_expired_broken_carrier() {
    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );

    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        metrics.clone(),
        Some(Duration::from_millis(50)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);
    let limits = test_relay_limits(10);
    let global_flows = GlobalFlowBudget::default();

    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: global_flows.clone(),
        open_dial_limiter: OpenDialLimiter::new(10),
        dns_limiter: DnsLookupLimiter::new(10),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let flow_id = 400;
    let (tx, _rx) = mpsc::channel(10);
    let flow_control = TargetFlowControl::default();
    let permit = global_flows.try_acquire();
    assert_eq!(global_flows.current(), 1);

    let mut target_flow =
        TargetFlow::new(TEST_FLOW_TOKEN, tx, flow_control).with_flow_permit(permit);
    target_flow.mark_client_to_target_closed();
    table.insert(flow_id, FlowSlot::Tcp(target_flow));

    let res = handle_half_close_drain_expired(
        flow_id,
        TEST_FLOW_TOKEN,
        HalfCloseSide::ClientToTarget,
        &context,
        &mut table,
    )
    .await;

    // Carrier write fails with BrokenPipe
    assert!(res.is_err());
    assert!(
        !table.contains_key(&flow_id),
        "Flow must be removed from table on half-close drain expiry"
    );
    assert_eq!(
        global_flows.current(),
        0,
        "Permit must be released on half-close drain expiry"
    );
}

#[tokio::test]
async fn challenge_net03_carrier_disconnect_flushes_all_in_flight_target_data() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let relay_socket = TcpStream::connect(address).await.unwrap();
    let (mut target_server, _) = listener.accept().await.unwrap();
    let (_, target_writer) = relay_socket.into_split();

    let (commands_tx, commands_rx) = mpsc::channel(100);
    let flow_control = TargetFlowControl::default();
    let target_flow = TargetFlow::new(TEST_FLOW_TOKEN, commands_tx.clone(), flow_control.clone());

    // Generate 48KB of structured test pattern
    let mut payload = Vec::with_capacity(48 * 1024);
    for i in 0usize..(48 * 1024) {
        payload.push(u8::try_from(i % 251).unwrap());
    }

    // Enqueue 12 chunks of 4KB
    for chunk in payload.chunks(4096) {
        let buffered = BufferedTargetData {
            payload: Bytes::copy_from_slice(chunk),
            charged_bytes: chunk.len(),
            control: flow_control.clone(),
        };
        commands_tx
            .send(TargetCommand::Data(buffered))
            .await
            .unwrap();
    }

    let shutdown = SessionShutdown::default();
    let (event_tx, _event_rx) = mpsc::channel(10);
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    let mut tasks = SessionTasks::default();
    spawn_target_writer(
        &mut tasks,
        TargetWriterTask {
            identity: TargetFlowIdentity {
                flow_id: 1,
                token: TEST_FLOW_TOKEN,
            },
            target_writer,
            commands: commands_rx,
            flow_control,
            carrier_writer: writer.clone(),
            event_tx,
            shutdown: shutdown.clone(),
            write_timeout: Some(Duration::from_secs(2)),
        },
    );

    let mut state = ServerSessionState::Relaying;
    let mut table = FlowTable::new();
    table.insert(1, FlowSlot::Tcp(target_flow));

    // Simulate carrier disconnect: invoke close_session directly while in-flight bytes are queued
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(3)),
    )
    .await;

    // Read all flushed bytes from target server
    let mut received = Vec::new();
    let read_result = time::timeout(
        Duration::from_secs(3),
        target_server.read_to_end(&mut received),
    )
    .await;
    assert!(
        read_result.is_ok(),
        "Target server read must complete within timeout"
    );
    assert_eq!(
        received.len(),
        payload.len(),
        "Target server must receive 100% of queued in-flight data"
    );
    assert_eq!(
        received, payload,
        "Target server data must match exact bytes without corruption"
    );
}

#[tokio::test]
async fn challenge_net03_multi_flow_session_drain_clean_flush() {
    let flow_count = 5;
    let mut listeners = Vec::new();
    let mut target_servers = Vec::new();
    let mut relay_writers = Vec::new();

    for _ in 0..flow_count {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let relay_sock = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_, writer) = relay_sock.into_split();

        listeners.push(listener);
        target_servers.push(server);
        relay_writers.push(writer);
    }

    let shutdown = SessionShutdown::default();
    let (event_tx, _event_rx) = mpsc::channel(100);
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    let mut tasks = SessionTasks::default();
    let mut table = FlowTable::new();
    let mut expected_payloads = Vec::new();

    for (idx, target_writer) in relay_writers.into_iter().enumerate() {
        let flow_id = (idx as u64) + 1;
        let (tx, rx) = mpsc::channel(50);
        let flow_control = TargetFlowControl::default();
        let target_flow = TargetFlow::new(FlowToken(flow_id), tx.clone(), flow_control.clone());

        let test_data = format!("multi_flow_data_payload_for_flow_{flow_id}_remediation_test")
            .repeat(100)
            .into_bytes();
        expected_payloads.push(test_data.clone());

        let buffered = BufferedTargetData {
            payload: Bytes::copy_from_slice(&test_data),
            charged_bytes: test_data.len(),
            control: flow_control.clone(),
        };
        tx.send(TargetCommand::Data(buffered)).await.unwrap();

        spawn_target_writer(
            &mut tasks,
            TargetWriterTask {
                identity: TargetFlowIdentity {
                    flow_id,
                    token: FlowToken(flow_id),
                },
                target_writer,
                commands: rx,
                flow_control,
                carrier_writer: writer.clone(),
                event_tx: event_tx.clone(),
                shutdown: shutdown.clone(),
                write_timeout: Some(Duration::from_secs(2)),
            },
        );

        table.insert(flow_id, FlowSlot::Tcp(target_flow));
    }

    let mut state = ServerSessionState::Relaying;
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(3)),
    )
    .await;

    for (mut server, expected) in target_servers
        .into_iter()
        .zip(expected_payloads.into_iter())
    {
        let mut received = Vec::new();
        time::timeout(Duration::from_secs(2), server.read_to_end(&mut received))
            .await
            .expect("Read timed out")
            .expect("Read error");
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn challenge_net03_shutdown_ordering_invariant_stress_loop() {
    for iter in 0..50 {
        let shutdown = SessionShutdown::default();
        let mut table = FlowTable::new();
        let flow_count = 500;
        let mut controls = Vec::new();

        for i in 1..=flow_count {
            let target_flow = test_target_flow();
            controls.push(target_flow.control.clone());
            table.insert(i, FlowSlot::Tcp(target_flow));
        }

        let shutdown_clone = shutdown.clone();
        let all_closed_flag = Arc::new(AtomicBool::new(true));
        let all_closed_flag_clone = all_closed_flag.clone();

        let checker = tokio::spawn(async move {
            shutdown_clone.closed().await;
            for ctrl in &controls {
                if !ctrl.is_closed() {
                    all_closed_flag_clone.store(false, Ordering::SeqCst);
                    break;
                }
            }
        });

        let mut state = ServerSessionState::Relaying;
        let mut tasks = SessionTasks::default();
        let writer = CarrierWriter::new(
            Box::new(tokio::io::sink()),
            shutdown.clone(),
            Arc::new(ServerMetrics::default()),
            Some(Duration::from_secs(1)),
        );

        close_session(
            &mut state,
            &shutdown,
            &mut table,
            &mut tasks,
            &writer,
            Some(Duration::from_secs(1)),
        )
        .await;

        checker.await.unwrap();
        assert!(
            all_closed_flag.load(Ordering::SeqCst),
            "Failed ordering invariant on iteration {iter}: all flows must be closed before shutdown"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn challenge_net01_stress_concurrent_flow_churn_broken_carrier() {
    let flow_count = 100;
    let global_flows = GlobalFlowBudget::default();
    let mut table = FlowTable::new();

    // Pre-acquire permits and insert into table
    for id in 1..=flow_count {
        let permit = global_flows.try_acquire();
        assert!(permit.is_some());
        if id % 2 == 0 {
            table.insert(
                id,
                FlowSlot::OpeningTcp(OpenFlowCancel::with_permit(FlowToken(id), permit)),
            );
        } else {
            table.insert(
                id,
                FlowSlot::OpeningUdp(OpenFlowCancel::with_permit(FlowToken(id), permit)),
            );
        }
    }
    assert_eq!(global_flows.current(), flow_count as usize);

    let cred = uk_auth::Credential::active(
        b"user".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );

    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(writer),
        shutdown.clone(),
        metrics.clone(),
        Some(Duration::from_millis(50)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);
    let limits = test_relay_limits(flow_count);

    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: global_flows.clone(),
        open_dial_limiter: OpenDialLimiter::new(flow_count as usize),
        dns_limiter: DnsLookupLimiter::new(flow_count as usize),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut session_tasks = SessionTasks::default();

    // Handle all open completions across all flows concurrently
    for id in 1..=flow_count {
        if id % 2 == 0 {
            let res = handle_tcp_open_completed(
                id,
                FlowToken(id),
                Target::Ipv4(Ipv4Addr::LOCALHOST, 80),
                Err(OpenFailure::TargetUnavailable(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "churn test refused",
                ))),
                &context,
                &mut table,
                &mut session_tasks,
            )
            .await;
            assert!(res.is_err());
        } else {
            let res = handle_udp_open_completed(
                id,
                FlowToken(id),
                Target::Ipv4(Ipv4Addr::LOCALHOST, 53),
                Err(OpenFailure::PolicyDenied),
                &context,
                &mut table,
                &mut session_tasks,
            )
            .await;
            assert!(res.is_err());
        }
    }

    assert!(table.is_empty(), "All slots must be cleaned up");
    assert_eq!(
        global_flows.current(),
        0,
        "All permits must be completely released under churn"
    );
}

#[tokio::test]
async fn challenge_net03_full_queue_session_drain_flushes_all_and_shuts_down() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let relay_socket = TcpStream::connect(address).await.unwrap();
    let (mut target_server, _) = listener.accept().await.unwrap();
    let (_, target_writer) = relay_socket.into_split();

    // Channel capacity exactly 2
    let (commands_tx, commands_rx) = mpsc::channel(2);
    let flow_control = TargetFlowControl::default();
    let target_flow = TargetFlow::new(TEST_FLOW_TOKEN, commands_tx.clone(), flow_control.clone());

    let chunk1 = b"chunk-one-";
    let chunk2 = b"chunk-two-";
    commands_tx
        .send(TargetCommand::Data(BufferedTargetData {
            payload: Bytes::from_static(chunk1),
            charged_bytes: chunk1.len(),
            control: flow_control.clone(),
        }))
        .await
        .unwrap();
    commands_tx
        .send(TargetCommand::Data(BufferedTargetData {
            payload: Bytes::from_static(chunk2),
            charged_bytes: chunk2.len(),
            control: flow_control.clone(),
        }))
        .await
        .unwrap();

    let shutdown = SessionShutdown::default();
    let (event_tx, _event_rx) = mpsc::channel(10);
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    let mut tasks = SessionTasks::default();
    spawn_target_writer(
        &mut tasks,
        TargetWriterTask {
            identity: TargetFlowIdentity {
                flow_id: 1,
                token: TEST_FLOW_TOKEN,
            },
            target_writer,
            commands: commands_rx,
            flow_control,
            carrier_writer: writer.clone(),
            event_tx,
            shutdown: shutdown.clone(),
            write_timeout: Some(Duration::from_secs(1)),
        },
    );

    let mut state = ServerSessionState::Relaying;
    let mut table = FlowTable::new();
    table.insert(1, FlowSlot::Tcp(target_flow));

    // Drain session when channel queue is totally FULL
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(2)),
    )
    .await;

    let mut received = Vec::new();
    time::timeout(
        Duration::from_secs(2),
        target_server.read_to_end(&mut received),
    )
    .await
    .expect("Read timeout")
    .expect("Read error");

    let expected = b"chunk-one-chunk-two-";
    assert_eq!(
        received, expected,
        "Must receive all data even with full channel"
    );
}

#[tokio::test]
async fn challenge_net03_stalled_target_session_drain_timeout() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let relay_socket = TcpStream::connect(address).await.unwrap();
    let (_target_server, _) = listener.accept().await.unwrap();
    let (_, target_writer) = relay_socket.into_split();

    let (commands_tx, commands_rx) = mpsc::channel(100);
    let flow_control = TargetFlowControl::default();
    let target_flow = TargetFlow::new(TEST_FLOW_TOKEN, commands_tx.clone(), flow_control.clone());

    // Send large payload that will exceed socket buffer if target never reads
    let big_payload = vec![0x42; 512 * 1024];
    for chunk in big_payload.chunks(8192) {
        let _ = commands_tx
            .send(TargetCommand::Data(BufferedTargetData {
                payload: Bytes::copy_from_slice(chunk),
                charged_bytes: chunk.len(),
                control: flow_control.clone(),
            }))
            .await;
    }

    let shutdown = SessionShutdown::default();
    let (event_tx, _event_rx) = mpsc::channel(10);
    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_millis(50)),
    );

    let mut tasks = SessionTasks::default();
    spawn_target_writer(
        &mut tasks,
        TargetWriterTask {
            identity: TargetFlowIdentity {
                flow_id: 1,
                token: TEST_FLOW_TOKEN,
            },
            target_writer,
            commands: commands_rx,
            flow_control,
            carrier_writer: writer.clone(),
            event_tx,
            shutdown: shutdown.clone(),
            write_timeout: Some(Duration::from_millis(50)),
        },
    );

    let mut state = ServerSessionState::Relaying;
    let mut table = FlowTable::new();
    table.insert(1, FlowSlot::Tcp(target_flow));

    let start = time::Instant::now();
    // Must gracefully time out and abort instead of hanging forever
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_millis(300)),
    )
    .await;

    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "Session drain must not block indefinitely on a stalled target (took {elapsed:?})"
    );
}

#[tokio::test]
async fn challenge_net03_udp_flow_clean_abort_during_session_drain() {
    let global_flows = GlobalFlowBudget::default();
    let shutdown = SessionShutdown::default();
    let mut tasks = SessionTasks::default();
    let mut table = FlowTable::new();

    let writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let (event_tx, _event_rx) = mpsc::channel(10);

    for id in 1..=5 {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let permit = global_flows.try_acquire();
        let flow_control = TargetFlowControl::default();
        let flow = UdpTargetFlow::new(FlowToken(id), Arc::clone(&socket), flow_control.clone())
            .with_flow_permit(permit);

        spawn_udp_reader(
            &mut tasks,
            UdpReaderTask {
                flow_id: id,
                token: FlowToken(id),
                target_socket: socket,
                flow_control,
                carrier_writer: writer.clone(),
                datagrams: None,
                event_tx: event_tx.clone(),
                shutdown: shutdown.clone(),
                max_frame_size: 1024,
                allow_stream_fallback: true,
            },
        );

        table.insert(id, FlowSlot::Udp(flow));
    }

    assert_eq!(global_flows.current(), 5);

    let mut state = ServerSessionState::Relaying;
    close_session(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &writer,
        Some(Duration::from_secs(1)),
    )
    .await;

    assert!(table.is_empty(), "All UDP flows must be cleared");
    assert_eq!(
        global_flows.current(),
        0,
        "All UDP flow permits must be released"
    );
}

struct RecordingChunkWriter {
    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl AsyncWrite for RecordingChunkWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn accept_open_target_with_supports_padding_coalesces_empty_ack_and_padding() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let target_stream = TcpStream::connect(addr).await.unwrap();
    let (_peer, _) = listener.accept().await.unwrap();

    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let limits = test_relay_limits(8);
    let mut limits = limits;
    limits.supports_padding = true;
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
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );
    let metrics = Arc::new(ServerMetrics::default());
    let (event_tx, _event_rx) = mpsc::channel(8);
    let flow_tokens = FlowTokenAllocator::default();
    let session_buffer = SessionBufferControl::default();
    let global_buffer = GlobalBufferControl::default();
    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown: shutdown.clone(),
        session_buffer,
        global_buffer,
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(1),
        dns_limiter: DnsLookupLimiter::new(1),
        flow_tokens,
        metrics,
        datagrams: None,
    };
    let mut tasks = SessionTasks::default();
    let target = Target::Domain("example.com".to_owned(), 443);

    let flow = super::tcp::accept_open_target(1, target, target_stream, &context, &mut tasks, None)
        .await
        .unwrap();
    drop(flow);
    shutdown.close();
    tasks.abort_all();
    tasks.join_all().await;

    let recorded = writes.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        1,
        "empty TCP_DATA open-ack + PADDING must coalesce into 1 write"
    );
    let mut cursor = std::io::Cursor::new(recorded[0].clone());
    let f1 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    let f2 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    assert_eq!(f1.header.frame_type, FrameType::TcpData);
    assert_eq!(f1.header.id, 1);
    assert!(f1.payload.is_empty());
    assert_eq!(f2.header.frame_type, FrameType::Padding);
    assert_eq!(f2.header.id, 0);
    assert!(
        (FLOW_SHAPING_MIN_PAD_BYTES..=FLOW_SHAPING_MAX_PAD_BYTES).contains(&f2.payload.len()),
        "padding length {} outside [64, 512]",
        f2.payload.len()
    );
    assert_eq!(cursor.position() as usize, recorded[0].len());
}

#[tokio::test]
async fn accept_open_target_without_supports_padding_sends_single_empty_ack() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let target_stream = TcpStream::connect(addr).await.unwrap();
    let (_peer, _) = listener.accept().await.unwrap();

    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let limits = test_relay_limits(8);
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
        PolicySet::new(vec![]),
        Duration::from_secs(30),
    );
    let metrics = Arc::new(ServerMetrics::default());
    let (event_tx, _event_rx) = mpsc::channel(8);
    let flow_tokens = FlowTokenAllocator::default();
    let session_buffer = SessionBufferControl::default();
    let global_buffer = GlobalBufferControl::default();
    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown: shutdown.clone(),
        session_buffer,
        global_buffer,
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(1),
        dns_limiter: DnsLookupLimiter::new(1),
        flow_tokens,
        metrics,
        datagrams: None,
    };
    let mut tasks = SessionTasks::default();
    let target = Target::Domain("example.com".to_owned(), 443);

    let flow = super::tcp::accept_open_target(1, target, target_stream, &context, &mut tasks, None)
        .await
        .unwrap();
    drop(flow);
    shutdown.close();
    tasks.abort_all();
    tasks.join_all().await;

    let recorded = writes.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    let mut cursor = std::io::Cursor::new(recorded[0].clone());
    let f1 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    assert_eq!(f1.header.frame_type, FrameType::TcpData);
    assert_eq!(f1.header.id, 1);
    assert!(f1.payload.is_empty());
    assert_eq!(cursor.position() as usize, recorded[0].len());
}

// =========================================================================
// Wave 2b Remediation Regression Tests (SRV-RELAY-01..08 & VFY-RELAY-01)
// =========================================================================

fn test_auth_and_security(allow_private_loopback: bool) -> (AuthenticatedIdentity, SecurityState) {
    let cred = uk_auth::Credential::active(
        b"relay-test".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let rules = if allow_private_loopback {
        let mut rule = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
        rule.ports = Some(1..=65535);
        rule.private = Some(true);
        vec![rule]
    } else {
        vec![]
    };
    let security = SecurityState::new(
        Some(crate::security::test_tls_acceptor()),
        vec![cred],
        None,
        PolicySet::new(rules),
        Duration::from_secs(30),
    );
    (identity, security)
}

async fn decode_recorded_frames(writes: &Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> Vec<Frame> {
    let flat: Vec<u8> = writes
        .lock()
        .unwrap()
        .iter()
        .flat_map(|chunk| chunk.iter().copied())
        .collect();
    let mut cursor = io::Cursor::new(flat);
    let mut frames = Vec::new();
    while (cursor.position() as usize) < cursor.get_ref().len() {
        frames.push(
            read_frame(&mut cursor, FrameLimits::default())
                .await
                .expect("recorded frame must decode cleanly"),
        );
    }
    frames
}

fn tcp_open_frame(flow_id: u64, target: Target) -> Frame {
    let mut payload = BytesMut::new();
    TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
        .encode(&mut payload)
        .unwrap();
    Frame::new(FrameType::TcpOpen, 0, flow_id, payload.freeze()).unwrap()
}

fn udp_open_frame(flow_id: u64, target: Target) -> Frame {
    let mut payload = BytesMut::new();
    UdpOpen::new(target).encode(&mut payload).unwrap();
    Frame::new(FrameType::UdpOpen, 0, flow_id, payload.freeze()).unwrap()
}

fn v1_settings_frame(max_frame_size: u64, supports_udp_stream_fallback: bool) -> Frame {
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, max_frame_size);
    settings.set(
        SettingKey::SupportsUdpStreamFallback,
        u64::from(supports_udp_stream_fallback),
    );
    let mut payload = BytesMut::new();
    settings.encode(&mut payload).unwrap();
    Frame::new(FrameType::Settings, 0, 0, payload.freeze()).unwrap()
}

struct FailingWriteCarrier {
    kind: io::ErrorKind,
    write_attempts: Arc<AtomicUsize>,
}

impl AsyncWrite for FailingWriteCarrier {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_attempts.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Err(io::Error::new(
            self.kind,
            "injected carrier write error",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct ShutdownTrackingWriter {
    shutdown_called: Arc<AtomicBool>,
}

impl AsyncWrite for ShutdownTrackingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_called.store(true, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn srv_relay_01_cancelled_dns_lookup_retains_permits_until_blocking_returns() {
    let dial_limiter = OpenDialLimiter::new(1);
    let dns_limiter = DnsLookupLimiter::with_limits(1, 2);
    let shutdown = SessionShutdown::default();
    let cancel = OpenFlowCancel::new(TEST_FLOW_TOKEN);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

    let dial_for_task = dial_limiter.clone();
    let dns_for_task = dns_limiter.clone();
    let shutdown_for_task = shutdown.clone();
    let cancel_for_task = cancel.clone();
    let open_handle = tokio::spawn(async move {
        let target = Target::Domain("slow.example.invalid".to_owned(), 443);
        wait_for_open_task(
            resolve_target_with(&target, &dial_for_task, &dns_for_task, None, move |_, _| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))])
            }),
            &shutdown_for_task,
            &cancel_for_task,
        )
        .await
    });

    started_rx.await.expect("blocking lookup must start");
    cancel.cancel();
    let cancelled_outcome = open_handle.await.unwrap();
    assert!(cancelled_outcome.is_none());

    // Async cancellation happened, yet the blocking OS thread is still inside
    // `blocking_lookup`: all three permits MUST remain held until it returns.
    assert_eq!(dial_limiter.available_permits(), 0);
    assert_eq!(dns_limiter.session_available_permits(), 0);
    assert_eq!(dns_limiter.global_available_permits(), 1);

    let extra_invocations = Arc::new(AtomicUsize::new(0));
    let extra_counter = Arc::clone(&extra_invocations);
    let err = resolve_target_with(
        &Target::Domain("second.example.invalid".to_owned(), 443),
        &dial_limiter,
        &dns_limiter,
        None,
        move |_, _| {
            extra_counter.fetch_add(1, Ordering::SeqCst);
            Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))])
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OpenFailure::ResourceLimit));
    assert_eq!(
        extra_invocations.load(Ordering::SeqCst),
        0,
        "saturated DNS limiter must reject before spawning another blocking thread"
    );

    release_tx.send(()).unwrap();
    let deadline = Some(time::Instant::now() + Duration::from_secs(2));
    let resolved = resolve_target_with(
        &Target::Domain("recovered.example.invalid".to_owned(), 443),
        &dial_limiter,
        &dns_limiter,
        deadline,
        |_, port| Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
    )
    .await
    .expect("permits must be released once the blocking lookup returns");
    assert_eq!(resolved, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]);
    assert_eq!(dial_limiter.available_permits(), 1);
    assert_eq!(dns_limiter.session_available_permits(), 1);
    assert_eq!(dns_limiter.global_available_permits(), 2);
}

#[tokio::test]
async fn srv_relay_01_global_dns_cap_isolates_sessions_without_starving_ip_dials() {
    let shared_global = Arc::new(tokio::sync::Semaphore::new(1));
    let first_dns = DnsLookupLimiter {
        session: Arc::new(tokio::sync::Semaphore::new(2)),
        global: Arc::clone(&shared_global),
    };
    let second_dns = DnsLookupLimiter {
        session: Arc::new(tokio::sync::Semaphore::new(2)),
        global: Arc::clone(&shared_global),
    };
    let first_dial = OpenDialLimiter::new(2);
    let second_dial = OpenDialLimiter::new(2);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

    let a_dial = first_dial.clone();
    let a_dns = first_dns.clone();
    let blocking_task = tokio::spawn(async move {
        resolve_target_with(
            &Target::Domain("session-a.example.invalid".to_owned(), 443),
            &a_dial,
            &a_dns,
            None,
            move |_, port| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))])
            },
        )
        .await
    });

    started_rx.await.unwrap();
    assert_eq!(second_dns.global_available_permits(), 0);

    // Session B domain resolution fails closed on global DNS cap without
    // consuming any of Session B's dial permits, and IP targets still succeed.
    let err = resolve_target_with(
        &Target::Domain("session-b.example.invalid".to_owned(), 443),
        &second_dial,
        &second_dns,
        None,
        |_, _| panic!("must not spawn blocking task when global DNS cap is saturated"),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OpenFailure::ResourceLimit));
    assert_eq!(second_dial.available_permits(), 2);
    assert_eq!(second_dns.session_available_permits(), 2);

    let ip_addrs = resolve_target_with(
        &Target::Ipv4(Ipv4Addr::LOCALHOST, 8080),
        &second_dial,
        &second_dns,
        None,
        |_, _| panic!("IP literal must bypass blocking DNS"),
    )
    .await
    .unwrap();
    assert_eq!(
        ip_addrs,
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))]
    );

    release_tx.send(()).unwrap();
    blocking_task.await.unwrap().unwrap();
    assert_eq!(second_dns.global_available_permits(), 1);
}

#[test]
fn srv_relay_02_small_tcp_data_detaches_from_reader_slab_and_charges_minimum_budget() {
    let mut slab = BytesMut::with_capacity(65_536);
    slab.resize(65_536, 0xAB);
    let small_slice = slab.split_to(1).freeze();

    let session = SessionBufferControl::default();
    let global = GlobalBufferControl::new(
        MIN_BUFFERED_TARGET_FRAME_CHARGE * 4,
        Arc::new(AtomicUsize::new(0)),
    );
    let control = TargetFlowControl::with_global_buffer(session.clone(), global.clone());
    let buffered = BufferedTargetData::new(
        small_slice,
        control.clone(),
        MIN_BUFFERED_TARGET_FRAME_CHARGE * 2,
        MIN_BUFFERED_TARGET_FRAME_CHARGE * 4,
    )
    .expect("first 1B frame fits within budget");

    assert_eq!(buffered.payload(), &[0xAB]);
    // Because `BufferedTargetData::new` copies small payloads into a detached
    // buffer, the 64 KiB `FrameReader` slab is immediately reclaimable.
    slab.clear();
    assert!(
        slab.try_reclaim(65_536),
        "queued 1B TCP_DATA must not pin a 64 KiB FrameReader slab"
    );
    assert_eq!(control.buffered_bytes(), MIN_BUFFERED_TARGET_FRAME_CHARGE);
    assert_eq!(session.buffered_bytes(), MIN_BUFFERED_TARGET_FRAME_CHARGE);
    assert_eq!(global.buffered_bytes(), MIN_BUFFERED_TARGET_FRAME_CHARGE);
    drop(buffered);
    assert_eq!(control.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 0);
    assert_eq!(global.buffered_bytes(), 0);

    // Enqueueing 1-byte frames on a flow enforces `MIN_BUFFERED_TARGET_FRAME_CHARGE`
    // per frame rather than charging 1 byte.
    let (commands_tx, commands_rx) = mpsc::channel(8);
    let mut flow = TargetFlow::new(TEST_FLOW_TOKEN, commands_tx, control.clone());
    let flow_cap = MIN_BUFFERED_TARGET_FRAME_CHARGE * 2;
    let session_cap = MIN_BUFFERED_TARGET_FRAME_CHARGE * 4;
    flow.enqueue_data(Bytes::from_static(b"a"), flow_cap, session_cap)
        .unwrap();
    flow.enqueue_data(Bytes::from_static(b"b"), flow_cap, session_cap)
        .unwrap();
    assert_eq!(control.buffered_bytes(), flow_cap);
    assert!(matches!(
        flow.enqueue_data(Bytes::from_static(b"c"), flow_cap, session_cap),
        Err(EnqueueError::ResourceLimit)
    ));
    drop(commands_rx);
    drop(flow);
    assert_eq!(control.buffered_bytes(), 0);
    assert_eq!(session.buffered_bytes(), 0);
    assert_eq!(global.buffered_bytes(), 0);
}

#[tokio::test]
async fn srv_relay_03_dual_task_target_error_emits_single_coalesced_error_and_close() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    let flow_control = TargetFlowControl::default();
    let (commands_tx, _commands_rx) = mpsc::channel(4);
    let mut table = FlowTable::new();
    table.insert(
        1,
        FlowSlot::Tcp(TargetFlow::new(
            TEST_FLOW_TOKEN,
            commands_tx,
            flow_control.clone(),
        )),
    );

    // Hold the carrier write lock so both simulated reader & writer error paths
    // race concurrently while the winner is blocked waiting to emit `[ERROR, CLOSE]`.
    let lock_guard = carrier_writer.inner.lock().await;
    let fc_reader = flow_control.clone();
    let cw_reader = carrier_writer.clone();
    let fc_writer = flow_control.clone();
    let cw_writer = carrier_writer.clone();
    let won_count = Arc::new(AtomicUsize::new(0));
    let won_reader = Arc::clone(&won_count);
    let won_writer = Arc::clone(&won_count);

    let reader_task = tokio::spawn(async move {
        if fc_reader.try_abort_for_error() {
            won_reader.fetch_add(1, Ordering::SeqCst);
            send_flow_terminal_tcp_error(&cw_reader, 1, ErrorCode::TargetUnavailable, &fc_reader)
                .await
                .unwrap();
            fc_reader.finish_terminal_error();
        }
    });
    let writer_task = tokio::spawn(async move {
        if fc_writer.try_abort_for_error() {
            won_writer.fetch_add(1, Ordering::SeqCst);
            send_flow_terminal_tcp_error(&cw_writer, 1, ErrorCode::TargetUnavailable, &fc_writer)
                .await
                .unwrap();
            fc_writer.finish_terminal_error();
        }
    });

    // Wait deterministically until one task claims `SENDING_ERROR`.
    flow_control.aborted().await;
    assert!(flow_control.is_sending_terminal_error());

    // Even if the losing task's `WriteClosed` arrives first, the slot MUST
    // remain pinned while `is_sending_terminal_error()` is true so `flow_id`
    // cannot be reused before `[ERROR, TCP_CLOSE(ERROR)]` hits the wire.
    handle_target_write_closed(1, TEST_FLOW_TOKEN, &mut table);
    assert!(
        table.contains_key(&1),
        "slot must stay pinned while terminal [ERROR, CLOSE] is still in flight"
    );

    drop(lock_guard);
    reader_task.await.unwrap();
    writer_task.await.unwrap();
    assert_eq!(won_count.load(Ordering::SeqCst), 1);
    assert!(!flow_control.is_sending_terminal_error());

    // Once the winning task calls `finish_terminal_error()` and reports
    // `ReadClosed`, the slot is removed cleanly.
    let (event_tx, _event_rx) = mpsc::channel(4);
    let mut tasks = SessionTasks::default();
    handle_target_read_closed(
        1,
        TEST_FLOW_TOKEN,
        Some(Duration::from_secs(5)),
        &event_tx,
        &shutdown,
        &mut table,
        &mut tasks,
    );
    assert!(!table.contains_key(&1));
    assert!(tasks.is_empty());

    // Exactly ONE coalesced write chunk containing [Error(TargetUnavailable), TcpClose(ERROR)].
    let recorded_chunks = writes.lock().unwrap().len();
    assert_eq!(recorded_chunks, 1);
    let frames = decode_recorded_frames(&writes).await;
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].header.frame_type, FrameType::Error);
    assert_eq!(frames[0].header.id, 1);
    assert_eq!(
        ErrorPayload::decode(&mut frames[0].payload.clone())
            .unwrap()
            .code,
        ErrorCode::TargetUnavailable
    );
    assert_eq!(frames[1].header.frame_type, FrameType::TcpClose);
    assert_eq!(frames[1].header.id, 1);
    assert_eq!(
        TcpClose::decode(&mut frames[1].payload.clone())
            .unwrap()
            .close_code,
        TCP_CLOSE_ERROR
    );
}

#[tokio::test]
async fn srv_relay_03_aborted_eof_and_removed_slot_suppress_stale_frames() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(1)),
    );

    // Part 1: EOF `TCP_CLOSE(NORMAL)` waiting for carrier lock is suppressed
    // immediately if the flow is aborted.
    let eof_control = TargetFlowControl::default();
    let lock_guard = carrier_writer.inner.lock().await;
    let cw_eof = carrier_writer.clone();
    let fc_eof = eof_control.clone();
    let eof_task =
        tokio::spawn(
            async move { send_flow_tcp_close(&cw_eof, 1, TCP_CLOSE_NORMAL, &fc_eof).await },
        );
    eof_control.abort();
    let eof_written = eof_task
        .await
        .unwrap()
        .expect("aborted flow EOF close must return Ok(false) without writing");
    assert!(!eof_written);

    // Part 2: In-flight terminal `[ERROR, CLOSE]` waiting for carrier lock is
    // suppressed immediately if the client removes the flow slot (to reuse `flow_id`).
    let err_control = TargetFlowControl::default();
    let (commands_tx, _commands_rx) = mpsc::channel(4);
    let mut table = FlowTable::new();
    table.insert(
        3,
        FlowSlot::Tcp(TargetFlow::new(
            TEST_FLOW_TOKEN,
            commands_tx,
            err_control.clone(),
        )),
    );
    assert!(err_control.try_abort_for_error());
    let cw_err = carrier_writer.clone();
    let fc_err = err_control.clone();
    let err_task = tokio::spawn(async move {
        send_flow_terminal_tcp_error(&cw_err, 3, ErrorCode::TargetUnavailable, &fc_err).await
    });
    remove_flow_slot(&mut table, 3);
    err_task
        .await
        .unwrap()
        .expect("removed slot must cancel stale terminal error write immediately");

    drop(lock_guard);
    assert!(
        writes.lock().unwrap().is_empty(),
        "zero stale frames may be emitted for aborted EOF or removed flow slots"
    );
}

#[tokio::test]
async fn srv_relay_03_udp_write_error_respects_in_flight_reader_terminal_error() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(4),
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    // Unconnected UDP socket causes `try_send` to fail immediately with a
    // non-WouldBlock IO error (`EDESTADDRREQ` / `NotConnected`) once writable.
    let unconnected = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    unconnected.writable().await.unwrap();
    let probe_err = unconnected
        .try_send(b"probe")
        .expect_err("unconnected UDP socket must fail try_send");
    assert_ne!(
        probe_err.kind(),
        io::ErrorKind::WouldBlock,
        "test requires a real non-WouldBlock UDP send error"
    );
    let flow_control = TargetFlowControl::default();
    let mut table = FlowTable::new();
    table.insert(
        5,
        FlowSlot::Udp(UdpTargetFlow::new(
            TEST_FLOW_TOKEN,
            unconnected,
            flow_control.clone(),
        )),
    );

    // Simulate `spawn_udp_reader` having already won `try_abort_for_error()`
    // and currently waiting to emit `[ERROR, UDP_CLOSE(ERROR)]`.
    assert!(flow_control.try_abort_for_error());
    forward_udp_data_frame(5, Bytes::from_static(b"ping"), &context, &mut table)
        .await
        .unwrap();
    assert!(
        table.contains_key(&5),
        "UDP slot must stay pinned while reader's terminal error is in flight"
    );
    assert!(
        writes.lock().unwrap().is_empty(),
        "UDP write error must not emit duplicate [ERROR, CLOSE] when reader already won"
    );

    // Once reader finishes its terminal error, a subsequent write error drops
    // the slot without sending a second close.
    flow_control.finish_terminal_error();
    forward_udp_data_frame(5, Bytes::from_static(b"ping2"), &context, &mut table)
        .await
        .unwrap();
    assert!(!table.contains_key(&5));
    assert!(writes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn srv_relay_04_non_timeout_carrier_write_error_closes_session_shutdown() {
    for kind in [io::ErrorKind::ConnectionReset, io::ErrorKind::WriteZero] {
        let frame = control_frame(FrameType::Ping, 0);

        // 1) write_frame_locked
        let shutdown = SessionShutdown::default();
        let attempts = Arc::new(AtomicUsize::new(0));
        let cw = CarrierWriter::new(
            Box::new(FailingWriteCarrier {
                kind,
                write_attempts: Arc::clone(&attempts),
            }),
            shutdown.clone(),
            Arc::new(ServerMetrics::default()),
            Some(Duration::from_secs(5)),
        );
        assert!(write_frame_locked(&cw, &frame).await.is_err());
        assert!(shutdown.is_closed());

        // 2) write_flow_frame_locked
        let shutdown = SessionShutdown::default();
        let cw = CarrierWriter::new(
            Box::new(FailingWriteCarrier {
                kind,
                write_attempts: Arc::new(AtomicUsize::new(0)),
            }),
            shutdown.clone(),
            Arc::new(ServerMetrics::default()),
            Some(Duration::from_secs(5)),
        );
        let fc = TargetFlowControl::default();
        assert!(write_flow_frame_locked(&cw, &frame, &fc).await.is_err());
        assert!(shutdown.is_closed());

        // 3) write_flow_frames_locked
        let shutdown = SessionShutdown::default();
        let cw = CarrierWriter::new(
            Box::new(FailingWriteCarrier {
                kind,
                write_attempts: Arc::new(AtomicUsize::new(0)),
            }),
            shutdown.clone(),
            Arc::new(ServerMetrics::default()),
            Some(Duration::from_secs(5)),
        );
        assert!(
            write_flow_frames_locked(&cw, std::slice::from_ref(&frame), &fc)
                .await
                .is_err()
        );
        assert!(shutdown.is_closed());

        // 4) write_flow_terminal_frames_locked
        let shutdown = SessionShutdown::default();
        let cw = CarrierWriter::new(
            Box::new(FailingWriteCarrier {
                kind,
                write_attempts: Arc::new(AtomicUsize::new(0)),
            }),
            shutdown.clone(),
            Arc::new(ServerMetrics::default()),
            Some(Duration::from_secs(5)),
        );
        assert!(
            write_flow_terminal_frames_locked(&cw, std::slice::from_ref(&frame), &fc)
                .await
                .is_err()
        );
        assert!(shutdown.is_closed());
    }
}

#[tokio::test]
async fn srv_relay_04_reader_carrier_write_error_does_not_emit_target_unavailable() {
    // TCP reader path: target delivers payload, carrier write fails with
    // ConnectionReset -> must close `shutdown`, abort flow, and NEVER attempt a
    // second write (`Error(TargetUnavailable)` / `TcpClose`).
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    peer.write_all(b"target payload").await.unwrap();

    let (target_reader, _target_writer) = client.into_split();
    let write_attempts = Arc::new(AtomicUsize::new(0));
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(FailingWriteCarrier {
            kind: io::ErrorKind::ConnectionReset,
            write_attempts: Arc::clone(&write_attempts),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(5)),
    );
    let flow_control = TargetFlowControl::default();
    let (event_tx, _event_rx) = mpsc::channel(4);
    let mut tasks = SessionTasks::default();
    spawn_target_reader(
        &mut tasks,
        TargetReaderTask {
            identity: TargetFlowIdentity {
                flow_id: 1,
                token: TEST_FLOW_TOKEN,
            },
            target_reader,
            flow_control: flow_control.clone(),
            carrier_writer,
            event_tx,
            shutdown: shutdown.clone(),
            data_frame_size: 1024,
            supports_padding: false,
        },
    );
    tasks.join_all().await;
    assert!(shutdown.is_closed());
    assert!(flow_control.is_aborted());
    assert_eq!(
        write_attempts.load(Ordering::SeqCst),
        1,
        "carrier write error in TCP reader must not attempt follow-up TargetUnavailable frames"
    );

    // UDP reader path: same invariant.
    let target_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay_udp = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    relay_udp
        .connect(target_peer.local_addr().unwrap())
        .await
        .unwrap();
    target_peer
        .send_to(b"udp payload", relay_udp.local_addr().unwrap())
        .await
        .unwrap();

    let udp_attempts = Arc::new(AtomicUsize::new(0));
    let udp_shutdown = SessionShutdown::default();
    let udp_cw = CarrierWriter::new(
        Box::new(FailingWriteCarrier {
            kind: io::ErrorKind::ConnectionReset,
            write_attempts: Arc::clone(&udp_attempts),
        }),
        udp_shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(5)),
    );
    let udp_fc = TargetFlowControl::default();
    let (udp_event_tx, _udp_event_rx) = mpsc::channel(4);
    spawn_udp_reader(
        &mut tasks,
        UdpReaderTask {
            flow_id: 3,
            token: TEST_FLOW_TOKEN,
            target_socket: relay_udp,
            flow_control: udp_fc.clone(),
            carrier_writer: udp_cw,
            datagrams: None,
            event_tx: udp_event_tx,
            shutdown: udp_shutdown.clone(),
            max_frame_size: 1024,
            allow_stream_fallback: true,
        },
    );
    tasks.join_all().await;
    assert!(udp_shutdown.is_closed());
    assert!(udp_fc.is_aborted());
    assert_eq!(
        udp_attempts.load(Ordering::SeqCst),
        1,
        "carrier write error in UDP reader must not attempt follow-up TargetUnavailable frames"
    );
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn vfy_relay_01_draining_open_rejections_preserve_metrics_and_protocol_invariants() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(16);
    let mut context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(8),
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics: Arc::clone(&metrics),
        datagrams: None,
    };

    let mut table = FlowTable::new();
    table.insert(1, test_open_flow_slot());
    table.insert(3, FlowSlot::Udp(test_udp_flow().await));
    let mut tasks = SessionTasks::default();
    let mut settings_received = false;
    let mut any_flow_started = true;

    // 1) Unused TcpOpen during Draining -> ResourceLimit + TcpClose(ERROR).
    handle_session_frame(
        tcp_open_frame(5, Target::Ipv4(Ipv4Addr::LOCALHOST, 80)),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Draining,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();

    // 2) Unused UdpOpen during Draining -> ResourceLimit + UdpClose(ERROR).
    handle_session_frame(
        udp_open_frame(7, Target::Ipv4(Ipv4Addr::LOCALHOST, 53)),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Draining,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();

    // 3) Duplicate TcpOpen colliding with active Udp slot 3 -> removes slot 3,
    // emits Error(Protocol) + UdpClose(ERROR).
    handle_session_frame(
        tcp_open_frame(3, Target::Ipv4(Ipv4Addr::LOCALHOST, 80)),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Draining,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();
    assert!(!table.contains_key(&3));

    // 4) Duplicate UdpOpen colliding with active Tcp slot 1 -> removes slot 1,
    // emits Error(Protocol) + TcpClose(ERROR).
    handle_session_frame(
        udp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, 53)),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Draining,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();
    assert!(!table.contains_key(&1));

    // 5) flow_id == 0 on TcpOpen and UdpOpen during Draining -> fatal Err + Error(0, Protocol).
    assert!(
        handle_session_frame(
            tcp_open_frame(0, Target::Ipv4(Ipv4Addr::LOCALHOST, 80)),
            &mut context,
            &mut table,
            &mut tasks,
            ServerSessionState::Draining,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await
        .is_err()
    );
    assert!(
        handle_session_frame(
            udp_open_frame(0, Target::Ipv4(Ipv4Addr::LOCALHOST, 53)),
            &mut context,
            &mut table,
            &mut tasks,
            ServerSessionState::Draining,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await
        .is_err()
    );

    let frames = decode_recorded_frames(&writes).await;
    let summary: Vec<(FrameType, u64)> = frames
        .iter()
        .map(|f| (f.header.frame_type, f.header.id))
        .collect();
    assert_eq!(
        summary,
        vec![
            (FrameType::ResourceLimit, 5),
            (FrameType::TcpClose, 5),
            (FrameType::ResourceLimit, 7),
            (FrameType::UdpClose, 7),
            (FrameType::Error, 3),
            (FrameType::UdpClose, 3),
            (FrameType::Error, 1),
            (FrameType::TcpClose, 1),
            (FrameType::Error, 0),
            (FrameType::Error, 0),
        ]
    );

    let rendered = metrics.render();
    assert!(
        rendered.contains("uncrowned_king_server_flow_open_requests_total{protocol=\"tcp\"} 3\n")
    );
    assert!(
        rendered.contains("uncrowned_king_server_flow_open_requests_total{protocol=\"udp\"} 3\n")
    );
    assert!(rendered.contains(
        "uncrowned_king_server_flow_open_failures_total{protocol=\"tcp\",reason=\"resource_limit\"} 1\n"
    ));
    assert!(rendered.contains(
        "uncrowned_king_server_flow_open_failures_total{protocol=\"tcp\",reason=\"protocol\"} 2\n"
    ));
    assert!(rendered.contains(
        "uncrowned_king_server_flow_open_failures_total{protocol=\"udp\",reason=\"resource_limit\"} 1\n"
    ));
    assert!(rendered.contains(
        "uncrowned_king_server_flow_open_failures_total{protocol=\"udp\",reason=\"protocol\"} 2\n"
    ));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn srv_relay_05_peer_settings_tighten_frame_size_udp_fallback_and_reject_after_closed_flow() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let mut context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(8),
        shutdown: shutdown.clone(),
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics: Arc::clone(&metrics),
        datagrams: None,
    };
    let mut table = FlowTable::new();
    let mut tasks = SessionTasks::default();
    let mut settings_received = false;
    let mut any_flow_started = false;

    // 1) v1 SETTINGS lowers max_frame_size to 512 and disables UDP stream fallback.
    handle_session_frame(
        v1_settings_frame(512, false),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Relaying,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();
    assert!(settings_received);
    assert_eq!(context.limits.outbound_max_frame_size(), 512);
    assert_eq!(context.limits.data_frame_size, 512);
    assert!(!context.limits.peer_supports_udp_stream_fallback);

    let emit = emit_udp_to_client(
        &carrier_writer,
        None,
        1,
        b"dgram",
        context.limits.outbound_max_frame_size(),
        context.limits.peer_supports_udp_stream_fallback,
        &TargetFlowControl::default(),
    )
    .await
    .unwrap();
    assert!(matches!(emit, UdpEmit::DroppedFallbackDisabled));
    assert!(writes.lock().unwrap().is_empty());

    // 2) v3 `peer_max_frame_size = Some(300)` clamps both `data_frame_size` and
    // `send_open_ack` PADDING length.
    let v3_limits = RelayLimits::new(RelayLimitConfig {
        frame: FrameLimits::default(),
        peer_max_frame_size: Some(300),
        peer_supports_udp_stream_fallback: false,
        max_streams: 8,
        max_udp_flows: 8,
        max_outbound_dials_per_session: 4,
        max_buffered_bytes_per_session: 4096,
        max_buffered_bytes_per_flow: 4096,
        target_connect_timeout: None,
        tcp_half_close_timeout: None,
        carrier_write_timeout: None,
        udp_flow_idle_timeout: None,
        session_task_shutdown_timeout: None,
        post_drain_grace: None,
        relay_buffer_size: None,
        privacy_log: true,
        supports_padding: true,
        client_settings_pre_received: true,
    });
    assert_eq!(v3_limits.outbound_max_frame_size(), 300);
    assert_eq!(v3_limits.data_frame_size, 300);
    context.limits = v3_limits;
    let fc = TargetFlowControl::default();
    for _ in 0..16 {
        send_open_ack(&context, 1, &fc).await.unwrap();
    }
    let ack_frames = decode_recorded_frames(&writes).await;
    assert_eq!(ack_frames.len(), 32);
    for pair in ack_frames.chunks_exact(2) {
        assert_eq!(pair[0].header.frame_type, FrameType::TcpData);
        assert!(pair[0].payload.is_empty());
        assert_eq!(pair[1].header.frame_type, FrameType::Padding);
        assert!(
            (FLOW_SHAPING_MIN_PAD_BYTES..=300).contains(&pair[1].payload.len()),
            "padding length {} exceeded peer_max_frame_size 300",
            pair[1].payload.len()
        );
    }

    // 3) Reject SETTINGS arriving after a flow opened and closed (table empty again).
    writes.lock().unwrap().clear();
    settings_received = false;
    any_flow_started = false;
    context.limits = test_relay_limits(8);
    handle_session_frame(
        tcp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, 80)),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Relaying,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await
    .unwrap();
    assert!(any_flow_started);
    table.clear();
    tasks.abort_all();
    tasks.join_all().await;
    assert!(table.is_empty());

    let late_err = handle_session_frame(
        v1_settings_frame(512, true),
        &mut context,
        &mut table,
        &mut tasks,
        ServerSessionState::Relaying,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await;
    assert!(late_err.is_err());
    let late_frames = decode_recorded_frames(&writes).await;
    assert_eq!(late_frames.len(), 1);
    assert_eq!(late_frames[0].header.frame_type, FrameType::Error);
    assert_eq!(late_frames[0].header.id, 0);
}

#[tokio::test]
async fn srv_relay_06_cross_protocol_open_collision_removes_slot_and_sends_matching_close() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let mut context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(8),
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let opening_udp = OpenFlowCancel::new(FlowToken(3));
    let opening_tcp = OpenFlowCancel::new(FlowToken(7));
    let mut table = FlowTable::new();
    table.insert(1, FlowSlot::Udp(test_udp_flow().await));
    table.insert(3, FlowSlot::OpeningUdp(opening_udp.clone()));
    table.insert(5, test_open_flow_slot());
    table.insert(7, FlowSlot::OpeningTcp(opening_tcp.clone()));

    let mut tasks = SessionTasks::default();
    let mut settings_received = true;
    let mut any_flow_started = true;

    // Duplicate TCP_OPEN colliding with active Udp (1) and OpeningUdp (3).
    for flow_id in [1, 3] {
        handle_session_frame(
            tcp_open_frame(flow_id, Target::Ipv4(Ipv4Addr::LOCALHOST, 80)),
            &mut context,
            &mut table,
            &mut tasks,
            ServerSessionState::Relaying,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await
        .unwrap();
        assert!(!table.contains_key(&flow_id));
    }
    assert!(opening_udp.is_cancelled());

    // Duplicate UDP_OPEN colliding with active Tcp (5) and OpeningTcp (7).
    for flow_id in [5, 7] {
        handle_session_frame(
            udp_open_frame(flow_id, Target::Ipv4(Ipv4Addr::LOCALHOST, 53)),
            &mut context,
            &mut table,
            &mut tasks,
            ServerSessionState::Relaying,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await
        .unwrap();
        assert!(!table.contains_key(&flow_id));
    }
    assert!(opening_tcp.is_cancelled());
    assert!(table.is_empty());

    let frames = decode_recorded_frames(&writes).await;
    let summary: Vec<(FrameType, u64)> = frames
        .iter()
        .map(|f| (f.header.frame_type, f.header.id))
        .collect();
    assert_eq!(
        summary,
        vec![
            (FrameType::Error, 1),
            (FrameType::UdpClose, 1),
            (FrameType::Error, 3),
            (FrameType::UdpClose, 3),
            (FrameType::Error, 5),
            (FrameType::TcpClose, 5),
            (FrameType::Error, 7),
            (FrameType::TcpClose, 7),
        ]
    );
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn srv_relay_07_first_flow_open_on_empty_session_refreshes_idle_deadline() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let mut context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(8),
        shutdown: shutdown.clone(),
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let mut tasks = SessionTasks::default();
    let mut state = ServerSessionState::Relaying;
    let mut settings_received = true;
    let mut any_flow_started = false;

    // Non-flow & rejected frames on an empty session must NOT refresh idle_deadline.
    context.limits.supports_padding = true;
    assert!(matches!(
        handle_session_event(
            SessionEvent::Frame(
                Frame::new(FrameType::Padding, 0, 0, Bytes::from_static(b"xxxx")).unwrap()
            ),
            &mut context,
            &mut table,
            &mut tasks,
            &mut state,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await,
        SessionStep::Continue {
            counts_as_activity: false
        }
    ));
    assert!(matches!(
        handle_session_event(
            SessionEvent::Frame(
                Frame::new(FrameType::TcpData, 0, 99, Bytes::from_static(b"x")).unwrap()
            ),
            &mut context,
            &mut table,
            &mut tasks,
            &mut state,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await,
        SessionStep::Continue {
            counts_as_activity: false
        }
    ));
    assert!(matches!(
        handle_session_event(
            SessionEvent::Frame(tcp_open_frame(2, Target::Ipv4(Ipv4Addr::LOCALHOST, 80))),
            &mut context,
            &mut table,
            &mut tasks,
            &mut state,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await,
        SessionStep::Continue {
            counts_as_activity: false
        }
    ));

    // First valid TCP_OPEN on empty session MUST count as activity.
    assert!(matches!(
        handle_session_event(
            SessionEvent::Frame(tcp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, 80))),
            &mut context,
            &mut table,
            &mut tasks,
            &mut state,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await,
        SessionStep::Continue {
            counts_as_activity: true
        }
    ));
    assert!(table.contains_key(&1));
    table.clear();

    // First valid UDP_OPEN on empty session MUST also count as activity.
    assert!(matches!(
        handle_session_event(
            SessionEvent::Frame(udp_open_frame(3, Target::Ipv4(Ipv4Addr::LOCALHOST, 53))),
            &mut context,
            &mut table,
            &mut tasks,
            &mut state,
            &mut settings_received,
            &mut any_flow_started,
        )
        .await,
        SessionStep::Continue {
            counts_as_activity: true
        }
    ));
    assert!(table.contains_key(&3));

    shutdown.close();
    table.clear();
    tasks.abort_all();
    tasks.join_all().await;
}

#[tokio::test]
async fn srv_relay_08_compute_drain_deadlines_and_close_session_preserves_close_notify_budget() {
    let now = time::Instant::now();
    // Standard timeout >= 1s: full drain window + bounded post-drain grace.
    let (drain, teardown) = compute_drain_deadlines(
        now,
        Some(Duration::from_secs(30)),
        Some(Duration::from_secs(1)),
    );
    assert_eq!(drain.unwrap().duration_since(now), Duration::from_secs(30));
    assert_eq!(
        teardown.unwrap().duration_since(now),
        Duration::from_secs(31)
    );

    // Sub-second timeout: carves teardown grace inside `shutdown_timeout`.
    let (drain_short, teardown_short) = compute_drain_deadlines(
        now,
        Some(Duration::from_millis(400)),
        Some(Duration::from_secs(1)),
    );
    assert_eq!(
        drain_short.unwrap().duration_since(now),
        Duration::from_millis(300)
    );
    assert_eq!(
        teardown_short.unwrap().duration_since(now),
        Duration::from_millis(400)
    );

    // Even when `task_shutdown_timeout` is 30s and a background task is
    // permanently hung, `close_session_with_deadline` caps task drain to half
    // the remaining grace and STILL invokes carrier `poll_shutdown` (TLS `close_notify`).
    let shutdown = SessionShutdown::default();
    let shutdown_called = Arc::new(AtomicBool::new(false));
    let carrier_writer = CarrierWriter::new(
        Box::new(ShutdownTrackingWriter {
            shutdown_called: Arc::clone(&shutdown_called),
        }),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        Some(Duration::from_secs(10)),
    );
    let mut tasks = SessionTasks::default();
    tasks.spawn(SessionTaskKind::TargetWriter, async {
        std::future::pending::<()>().await;
    });
    let mut table = FlowTable::new();
    let mut state = ServerSessionState::Draining;
    let start = time::Instant::now();
    let teardown_deadline = Some(start + Duration::from_millis(120));

    close_session_with_deadline(
        &mut state,
        &shutdown,
        &mut table,
        &mut tasks,
        &carrier_writer,
        Some(Duration::from_secs(30)),
        teardown_deadline,
    )
    .await;

    assert_eq!(state, ServerSessionState::Closed);
    assert!(tasks.is_empty());
    assert!(
        shutdown_called.load(Ordering::SeqCst),
        "carrier poll_shutdown (TLS close_notify) must still run inside teardown deadline"
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "post-drain teardown must not wait a second full 30s task_shutdown_timeout"
    );
}

#[tokio::test]
async fn v1_session_without_supports_padding_rejects_padding_frame_with_protocol_error() {
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(1)),
    );
    let (identity, security) = test_auth_and_security(true);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let mut limits = test_relay_limits(8);
    limits.supports_padding = false;
    let mut context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits,
        shutdown: shutdown.clone(),
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(4),
        dns_limiter: DnsLookupLimiter::new(4),
        flow_tokens: FlowTokenAllocator::default(),
        metrics,
        datagrams: None,
    };

    let mut table = FlowTable::new();
    let mut tasks = SessionTasks::default();
    let mut state = ServerSessionState::Relaying;
    let mut settings_received = true;
    let mut any_flow_started = false;

    let step = handle_session_event(
        SessionEvent::Frame(
            Frame::new(FrameType::Padding, 0, 0, Bytes::from_static(b"xxxx")).unwrap(),
        ),
        &mut context,
        &mut table,
        &mut tasks,
        &mut state,
        &mut settings_received,
        &mut any_flow_started,
    )
    .await;
    assert!(
        matches!(step, SessionStep::Stop(Err(_))),
        "v1.0 session without supports_padding must reject FrameType::Padding as protocol error"
    );
    let written = writes.lock().unwrap().concat();
    let mut slice = written.as_slice();
    let error_frame = read_frame(&mut slice, FrameLimits::default())
        .await
        .expect("server must emit Error frame");
    assert_eq!(error_frame.header.frame_type, FrameType::Error);
    assert_eq!(error_frame.header.id, 0);
    assert_eq!(
        ErrorPayload::decode(&mut error_frame.payload.clone())
            .unwrap()
            .code,
        ErrorCode::Protocol
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pre_resolve_policy_check_closes_single_label_dns_oracle_under_broad_non_private_allow() {
    use super::dialer::pre_resolve_policy_check;
    use uk_policy::PolicySet;

    let (identity, _sec) = test_auth_and_security(false);

    // 1. Broad allow (no domains filter, private = false): single-label names
    //    (e.g. "localhost", "redis", "metadata", "db.") must be denied pre-resolve
    //    so clients cannot probe internal DNS existence via PolicyDenied vs
    //    TargetUnavailable, while normal FQDNs still proceed to resolution.
    let broad_public = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
port_start = 443
port_end = 443
private = false
"#,
    )
    .unwrap();
    for internal_name in ["localhost", "localhost.", "redis", "metadata", "db."] {
        let res = pre_resolve_policy_check(
            &Target::Domain(internal_name.to_owned(), 443),
            &identity,
            &broad_public,
        );
        assert!(
            matches!(res, Err(OpenFailure::PolicyDenied)),
            "expected pre-resolve PolicyDenied for single-label {internal_name:?}, got {res:?}"
        );
    }
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("example.com".to_owned(), 443),
            &identity,
            &broad_public,
        )
        .is_ok(),
        "public multi-label FQDN must still pass pre-resolve check"
    );

    // 2. Broad allow with private = true: single-label hostnames remain allowed.
    let broad_private = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
port_start = 443
port_end = 443
private = true
"#,
    )
    .unwrap();
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("redis".to_owned(), 443),
            &identity,
            &broad_private,
        )
        .is_ok(),
        "private = true policy must still permit single-label resolution"
    );

    // 3. Explicit domain allowlist (not broad): explicitly configured single-label
    //    domain still reaches resolution (while unlisted names are already denied
    //    by PolicySet::evaluate_pre_resolve).
    let explicit_domain = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
domain = "intranet"
port_start = 443
port_end = 443
private = false
"#,
    )
    .unwrap();
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("intranet".to_owned(), 443),
            &identity,
            &explicit_domain,
        )
        .is_ok()
    );
    assert!(matches!(
        pre_resolve_policy_check(
            &Target::Domain("other".to_owned(), 443),
            &identity,
            &explicit_domain,
        ),
        Err(OpenFailure::PolicyDenied)
    ));

    // 4. Trigger Path A: CIDR-scoped `private = true` (e.g. K8s ClusterIP CIDR
    //    `10.96.0.0/16`), both standalone and stacked with a broad public allow,
    //    must still allow single-label internal service names to resolve.
    let cidr_private_only = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
    )
    .unwrap();
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("redis".to_owned(), 6379),
            &identity,
            &cidr_private_only,
        )
        .is_ok(),
        "CIDR-scoped private=true rule must allow single-label internal hostnames"
    );

    let cidr_private_plus_broad_public = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true

[[rules]]
action = "allow"
private = false
"#,
    )
    .unwrap();
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("redis".to_owned(), 6379),
            &identity,
            &cidr_private_plus_broad_public,
        )
        .is_ok(),
        "CIDR-scoped private=true + broad public allow must allow single-label internal hostnames"
    );

    // 5. Trigger Path B: Explicit single-label `domain` rule stacked with a
    //    broad public fallback allow must still allow the explicitly named
    //    single-label host while denying unlisted single-label names pre-resolve.
    let explicit_plus_broad = PolicySet::from_toml(
        r#"
[[rules]]
action = "allow"
domain = "intranet"
port_start = 443
port_end = 443
private = false

[[rules]]
action = "allow"
port_start = 443
port_end = 443
private = false
"#,
    )
    .unwrap();
    assert!(
        pre_resolve_policy_check(
            &Target::Domain("intranet".to_owned(), 443),
            &identity,
            &explicit_plus_broad,
        )
        .is_ok(),
        "explicit single-label domain rule above broad public allow must not be shadowed"
    );
    assert!(
        matches!(
            pre_resolve_policy_check(
                &Target::Domain("other".to_owned(), 443),
                &identity,
                &explicit_plus_broad,
            ),
            Err(OpenFailure::PolicyDenied)
        ),
        "unlisted single-label name must still be denied pre-resolve under broad public allow"
    );

    // 6. Preceding `deny private = true` shadows a later CIDR `private = true` allow.
    let shadowed_private = PolicySet::from_toml(
        r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "allow"
cidr = "10.96.0.0/16"
private = true
"#,
    )
    .unwrap();
    assert!(matches!(
        pre_resolve_policy_check(
            &Target::Domain("redis".to_owned(), 6379),
            &identity,
            &shadowed_private,
        ),
        Err(OpenFailure::PolicyDenied)
    ));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn c1_sv_03_close_idle_udp_and_protocol_mismatch_remove_slot_before_sending_close() {
    use super::tcp::{handle_tcp_close_frame, handle_tcp_data_frame};
    use super::udp::{close_idle_udp_flows, handle_udp_close_frame, handle_udp_data_frame};

    let identity = AuthenticatedIdentity {
        key_id: b"alice".to_vec(),
        policy_group: None,
    };
    let security = SecurityState::new(
        None,
        Vec::new(),
        None,
        PolicySet::from_toml("rules = []").unwrap(),
        Duration::from_secs(30),
    );
    let (event_tx, _event_rx) = mpsc::channel(16);
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());

    // 1. If concurrent `UdpReader` already won `try_abort_for_error()`,
    //    `close_idle_udp_flows` must NOT emit a duplicate `UDP_CLOSE(NORMAL)`.
    {
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let mut limits = test_relay_limits(8);
        limits.udp_flow_idle_timeout = Some(Duration::ZERO);
        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits,
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
            global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics: Arc::clone(&metrics),
            datagrams: None,
        };
        let flow = test_udp_flow().await;
        assert!(flow.control.try_abort_for_error());
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Udp(flow));

        close_idle_udp_flows(&context, &mut table).await.unwrap();
        assert!(
            table.contains_key(&1),
            "slot must stay for UdpReader's UdpReadClosed cleanup while terminal error is in flight"
        );
        drop(carrier);
        let mut wire = Vec::new();
        reader.read_to_end(&mut wire).await.unwrap();
        assert!(
            wire.is_empty(),
            "close_idle_udp_flows must not emit duplicate UDP_CLOSE(NORMAL) when UdpReader owns terminal error"
        );
    }

    // 2. Active expired UDP flow: slot is removed & marked `slot_removed` + `aborted`
    //    BEFORE `send_udp_close` finishes, so a concurrent `UdpReader` write cannot
    //    emit `UDP_DATA` after `UDP_CLOSE(NORMAL)`.
    {
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        // Hold the carrier write mutex so `close_idle_udp_flows` yields at `send_udp_close`
        // AFTER it should already have aborted and removed the flow slot.
        let lock_guard = carrier.inner.lock().await;

        let mut limits = test_relay_limits(8);
        limits.udp_flow_idle_timeout = Some(Duration::ZERO);
        let flow = test_udp_flow().await;
        let flow_control = flow.control.clone();
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Udp(flow));

        let carrier_clone = carrier.clone();
        let identity_clone = identity.clone();
        let security_clone = security.clone();
        let event_tx_clone = event_tx.clone();
        let shutdown_clone = shutdown.clone();
        let metrics_clone = Arc::clone(&metrics);
        let idle_task = tokio::spawn(async move {
            let context = RelaySessionContext {
                identity: identity_clone,
                security: security_clone,
                carrier_writer: &carrier_clone,
                event_tx: &event_tx_clone,
                limits,
                shutdown: shutdown_clone,
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: metrics_clone,
                datagrams: None,
            };
            close_idle_udp_flows(&context, &mut table).await.unwrap();
            assert!(!table.contains_key(&1));
        });

        // Deterministically wait until `close_idle_udp_flows` has marked the slot removed
        // while `send_udp_close` is still parked on `carrier.inner.lock()`.
        time::timeout(Duration::from_secs(2), flow_control.slot_removed())
            .await
            .expect(
                "close_idle_udp_flows must remove & abort the slot BEFORE awaiting send_udp_close",
            );
        assert!(flow_control.is_aborted());
        assert!(
            !flow_control.try_abort_for_error(),
            "concurrent UdpReader must not be able to claim terminal error after idle close"
        );

        // Release carrier mutex; a concurrent `UdpReader` attempt to write `UDP_DATA`
        // must silently discard rather than emit after `UDP_CLOSE(NORMAL)`.
        drop(lock_guard);
        idle_task.await.unwrap();
        let late_data = Frame::new(FrameType::UdpData, 0, 1, Bytes::from_static(b"late")).unwrap();
        assert!(
            !write_flow_frame_locked(&carrier, &late_data, &flow_control)
                .await
                .unwrap(),
            "aborted/removed slot write must return Ok(false)"
        );
        drop(carrier);

        let f1 = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(f1.header.frame_type, FrameType::UdpClose);
        let mut p1 = f1.payload;
        assert_eq!(
            UdpClose::decode(&mut p1).unwrap().close_code,
            UDP_CLOSE_NORMAL
        );
        assert!(matches!(
            read_frame(&mut reader, FrameLimits::default()).await,
            Err(FrameIoError::Closed)
        ));
    }

    // 3. All 4 protocol-mismatch branches remove & abort the slot BEFORE awaiting
    //    `send_error` / `send_*_close`.
    for case in 0..4_u8 {
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let lock_guard = carrier.inner.lock().await;

        let mut table = FlowTable::new();
        let control = match case {
            0 | 1 => {
                let flow = test_target_flow();
                let ctrl = flow.control.clone();
                table.insert(1, FlowSlot::Tcp(flow));
                ctrl
            }
            _ => {
                let flow = test_udp_flow().await;
                let ctrl = flow.control.clone();
                table.insert(1, FlowSlot::Udp(flow));
                ctrl
            }
        };

        let carrier_clone = carrier.clone();
        let identity_clone = identity.clone();
        let security_clone = security.clone();
        let event_tx_clone = event_tx.clone();
        let shutdown_clone = shutdown.clone();
        let metrics_clone = Arc::clone(&metrics);
        let handle_task = tokio::spawn(async move {
            let context = RelaySessionContext {
                identity: identity_clone,
                security: security_clone,
                carrier_writer: &carrier_clone,
                event_tx: &event_tx_clone,
                limits: test_relay_limits(8),
                shutdown: shutdown_clone,
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: metrics_clone,
                datagrams: None,
            };
            match case {
                0 => {
                    let frame =
                        Frame::new(FrameType::UdpData, 0, 1, Bytes::from_static(b"x")).unwrap();
                    handle_udp_data_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                1 => {
                    let mut payload = BytesMut::new();
                    UdpClose::new(UDP_CLOSE_NORMAL)
                        .encode(&mut payload)
                        .unwrap();
                    let frame = Frame::new(FrameType::UdpClose, 0, 1, payload.freeze()).unwrap();
                    handle_udp_close_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                2 => {
                    let frame =
                        Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"x")).unwrap();
                    handle_tcp_data_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                _ => {
                    let mut payload = BytesMut::new();
                    TcpClose::new(TCP_CLOSE_NORMAL)
                        .encode(&mut payload)
                        .unwrap();
                    let frame = Frame::new(FrameType::TcpClose, 0, 1, payload.freeze()).unwrap();
                    let mut tasks = SessionTasks::default();
                    handle_tcp_close_frame(frame, &context, &mut table, &mut tasks)
                        .await
                        .unwrap();
                }
            }
            assert!(!table.contains_key(&1));
        });

        time::timeout(Duration::from_secs(2), control.slot_removed())
            .await
            .expect("mismatch branch must remove slot before awaiting carrier write");
        assert!(control.is_aborted());

        drop(lock_guard);
        handle_task.await.unwrap();
        drop(carrier);

        let err_f = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(err_f.header.frame_type, FrameType::Error);
        let close_f = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        let expected_close = if case <= 1 {
            FrameType::TcpClose
        } else {
            FrameType::UdpClose
        };
        assert_eq!(close_f.header.frame_type, expected_close);
    }

    // 4. All 4 protocol-mismatch branches respect `SENDING_ERROR` (slot pinned,
    //    0 bytes written) and post-`finish_terminal_error()` `ABORTED` (residual
    //    slot removed, 0 duplicate terminal bytes written).
    for case in 0..4_u8 {
        for sending_error in [true, false] {
            let (writer, mut reader) = tokio::io::duplex(4096);
            let carrier = CarrierWriter::new(
                Box::new(writer),
                shutdown.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(5)),
            );
            let context = RelaySessionContext {
                identity: identity.clone(),
                security: security.clone(),
                carrier_writer: &carrier,
                event_tx: &event_tx,
                limits: test_relay_limits(8),
                shutdown: shutdown.clone(),
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: Arc::clone(&metrics),
                datagrams: None,
            };

            let mut table = FlowTable::new();
            let control = match case {
                0 | 1 => {
                    let flow = test_target_flow();
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    if !sending_error {
                        ctrl.finish_terminal_error();
                    }
                    table.insert(1, FlowSlot::Tcp(flow));
                    ctrl
                }
                _ => {
                    let flow = test_udp_flow().await;
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    if !sending_error {
                        ctrl.finish_terminal_error();
                    }
                    table.insert(1, FlowSlot::Udp(flow));
                    ctrl
                }
            };

            match case {
                0 => {
                    let frame =
                        Frame::new(FrameType::UdpData, 0, 1, Bytes::from_static(b"x")).unwrap();
                    handle_udp_data_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                1 => {
                    let mut payload = BytesMut::new();
                    UdpClose::new(UDP_CLOSE_NORMAL)
                        .encode(&mut payload)
                        .unwrap();
                    let frame = Frame::new(FrameType::UdpClose, 0, 1, payload.freeze()).unwrap();
                    handle_udp_close_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                2 => {
                    let frame =
                        Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"x")).unwrap();
                    handle_tcp_data_frame(frame, &context, &mut table)
                        .await
                        .unwrap();
                }
                _ => {
                    let mut payload = BytesMut::new();
                    TcpClose::new(TCP_CLOSE_NORMAL)
                        .encode(&mut payload)
                        .unwrap();
                    let frame = Frame::new(FrameType::TcpClose, 0, 1, payload.freeze()).unwrap();
                    let mut tasks = SessionTasks::default();
                    handle_tcp_close_frame(frame, &context, &mut table, &mut tasks)
                        .await
                        .unwrap();
                }
            }

            if sending_error {
                assert!(
                    table.contains_key(&1),
                    "case {case}: SENDING_ERROR slot must stay pinned to prevent premature flow_id reuse"
                );
                assert!(control.is_sending_terminal_error());
                assert!(!control.is_slot_removed());
            } else {
                assert!(
                    !table.contains_key(&1),
                    "case {case}: ABORTED residual slot must be removed"
                );
                assert!(control.is_slot_removed());
            }

            drop(carrier);
            let mut wire = Vec::new();
            reader.read_to_end(&mut wire).await.unwrap();
            assert!(
                wire.is_empty(),
                "case {case} (sending_error={sending_error}): must emit 0 duplicate terminal bytes, got {} bytes",
                wire.len()
            );
        }
    }
}

#[tokio::test]
async fn c1_sv_05_elapsed_deadline_skips_dns_spawn_blocking_and_inner_poll() {
    let dial_limiter = OpenDialLimiter::new(2);
    let dns_limiter = DnsLookupLimiter::new(2);
    let invoked = Arc::new(AtomicBool::new(false));
    let invoked_clone = Arc::clone(&invoked);
    let past_deadline = time::Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(time::Instant::now);

    let err = resolve_target_with(
        &Target::Domain("example.com".to_owned(), 443),
        &dial_limiter,
        &dns_limiter,
        Some(past_deadline),
        move |_, _| {
            invoked_clone.store(true, Ordering::SeqCst);
            Ok(vec!["93.184.216.34:443".parse().unwrap()])
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OpenFailure::TargetTimeout));
    assert!(
        !invoked.load(Ordering::SeqCst),
        "elapsed deadline must not invoke spawn_blocking DNS lookup"
    );
    assert_eq!(dial_limiter.semaphore.available_permits(), 2);
    assert_eq!(dns_limiter.session.available_permits(), 2);

    // Direct check on `with_target_connect_deadline`: inner future must never be polled.
    let polled = Arc::new(AtomicBool::new(false));
    let polled_clone = Arc::clone(&polled);
    let err2 = with_target_connect_deadline(Some(past_deadline), async move {
        polled_clone.store(true, Ordering::SeqCst);
        Ok::<(), OpenFailure>(())
    })
    .await
    .unwrap_err();
    assert!(matches!(err2, OpenFailure::TargetTimeout));
    assert!(
        !polled.load(Ordering::SeqCst),
        "with_target_connect_deadline must short-circuit elapsed deadlines before polling future"
    );
}

fn c2_rust_01_test_identity_and_security() -> (AuthenticatedIdentity, SecurityState) {
    let cred = uk_auth::Credential::active(
        b"c2-rust-01".to_vec(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let identity = AuthenticatedIdentity::from(&cred);
    let mut policy = uk_policy::PolicyRule::new(uk_policy::PolicyDecision::Allow);
    policy.ports = Some(1..=65535);
    let security = SecurityState::new(
        None,
        vec![cred],
        None,
        PolicySet::new(vec![policy]),
        Duration::from_secs(30),
    );
    (identity, security)
}

fn c2_rust_01_encode_open_frame(is_udp: bool, flow_id: u64) -> Frame {
    let target = Target::Ipv4(Ipv4Addr::new(93, 184, 216, 34), 443);
    let mut payload = BytesMut::new();
    if is_udp {
        UdpOpen::new(target).encode(&mut payload).unwrap();
        Frame::new(FrameType::UdpOpen, 0, flow_id, payload.freeze()).unwrap()
    } else {
        TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
            .encode(&mut payload)
            .unwrap();
        Frame::new(FrameType::TcpOpen, 0, flow_id, payload.freeze()).unwrap()
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_rust_01_expire_half_close_drain_respects_sending_error_and_aborted_states() {
    let (identity, security) = c2_rust_01_test_identity_and_security();
    let (event_tx, _event_rx) = mpsc::channel(16);
    let shutdown = SessionShutdown::default();

    for closed_side in [HalfCloseSide::TargetToClient, HalfCloseSide::ClientToTarget] {
        // 1. SENDING_ERROR: must ignore, keep slot pinned, not clobber SENDING_ERROR, and write 0 bytes.
        {
            let metrics = Arc::new(ServerMetrics::default());
            let (writer, mut reader) = tokio::io::duplex(4096);
            let carrier = CarrierWriter::new(
                Box::new(writer),
                shutdown.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(5)),
            );
            let context = RelaySessionContext {
                identity: identity.clone(),
                security: security.clone(),
                carrier_writer: &carrier,
                event_tx: &event_tx,
                limits: test_relay_limits(8),
                shutdown: shutdown.clone(),
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: Arc::clone(&metrics),
                datagrams: None,
            };

            let mut flow = test_target_flow();
            match closed_side {
                HalfCloseSide::TargetToClient => flow.mark_target_to_client_closed(),
                HalfCloseSide::ClientToTarget => flow.close_client_to_target(),
            }
            let control = flow.control.clone();
            assert!(control.try_abort_for_error());
            let mut table = FlowTable::new();
            table.insert(1, FlowSlot::Tcp(flow));

            assert_eq!(
                expire_half_close_drain(1, TEST_FLOW_TOKEN, closed_side, &mut table),
                HalfCloseDrainDecision::Ignored
            );
            handle_half_close_drain_expired(1, TEST_FLOW_TOKEN, closed_side, &context, &mut table)
                .await
                .unwrap();

            assert!(
                table.contains_key(&1),
                "{closed_side:?}: SENDING_ERROR slot must stay pinned"
            );
            assert!(
                control.is_sending_terminal_error(),
                "{closed_side:?}: SENDING_ERROR state must not be clobbered"
            );
            assert!(!control.is_slot_removed());
            drop(carrier);
            let mut wire = Vec::new();
            reader.read_to_end(&mut wire).await.unwrap();
            assert!(
                wire.is_empty(),
                "{closed_side:?}: SENDING_ERROR must emit 0 wire bytes, got {}",
                wire.len()
            );
        }

        // 2. ABORTED (post finish_terminal_error): must remove residual slot silently with 0 wire bytes.
        {
            let metrics = Arc::new(ServerMetrics::default());
            let (writer, mut reader) = tokio::io::duplex(4096);
            let carrier = CarrierWriter::new(
                Box::new(writer),
                shutdown.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(5)),
            );
            let context = RelaySessionContext {
                identity: identity.clone(),
                security: security.clone(),
                carrier_writer: &carrier,
                event_tx: &event_tx,
                limits: test_relay_limits(8),
                shutdown: shutdown.clone(),
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: Arc::clone(&metrics),
                datagrams: None,
            };

            let mut flow = test_target_flow();
            match closed_side {
                HalfCloseSide::TargetToClient => flow.mark_target_to_client_closed(),
                HalfCloseSide::ClientToTarget => flow.close_client_to_target(),
            }
            let control = flow.control.clone();
            assert!(control.try_abort_for_error());
            control.finish_terminal_error();
            let mut table = FlowTable::new();
            table.insert(1, FlowSlot::Tcp(flow));

            handle_half_close_drain_expired(1, TEST_FLOW_TOKEN, closed_side, &context, &mut table)
                .await
                .unwrap();

            assert!(
                !table.contains_key(&1),
                "{closed_side:?}: ABORTED residual slot must be removed"
            );
            assert!(control.is_slot_removed());
            drop(carrier);
            let mut wire = Vec::new();
            reader.read_to_end(&mut wire).await.unwrap();
            assert!(
                wire.is_empty(),
                "{closed_side:?}: ABORTED residual cleanup must emit 0 wire bytes, got {}",
                wire.len()
            );
        }

        // 3. ACTIVE: wins try_abort(), removes & aborts slot BEFORE carrier write completes,
        //    blocking concurrent try_abort_for_error() and emitting exactly one TCP_CLOSE.
        {
            let metrics = Arc::new(ServerMetrics::default());
            let (writer, mut reader) = tokio::io::duplex(4096);
            let carrier = CarrierWriter::new(
                Box::new(writer),
                shutdown.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(5)),
            );
            let lock_guard = carrier.inner.lock().await;

            let mut flow = test_target_flow();
            match closed_side {
                HalfCloseSide::TargetToClient => flow.mark_target_to_client_closed(),
                HalfCloseSide::ClientToTarget => flow.close_client_to_target(),
            }
            let control = flow.control.clone();
            let mut table = FlowTable::new();
            table.insert(1, FlowSlot::Tcp(flow));

            let carrier_clone = carrier.clone();
            let identity_clone = identity.clone();
            let security_clone = security.clone();
            let event_tx_clone = event_tx.clone();
            let shutdown_clone = shutdown.clone();
            let metrics_clone = Arc::clone(&metrics);
            let task = tokio::spawn(async move {
                let context = RelaySessionContext {
                    identity: identity_clone,
                    security: security_clone,
                    carrier_writer: &carrier_clone,
                    event_tx: &event_tx_clone,
                    limits: test_relay_limits(8),
                    shutdown: shutdown_clone,
                    session_buffer: SessionBufferControl::default(),
                    global_buffer: GlobalBufferControl::new(
                        64 * 1024,
                        Arc::new(AtomicUsize::new(0)),
                    ),
                    global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                    open_dial_limiter: OpenDialLimiter::new(4),
                    dns_limiter: DnsLookupLimiter::new(4),
                    flow_tokens: FlowTokenAllocator::default(),
                    metrics: metrics_clone,
                    datagrams: None,
                };
                handle_half_close_drain_expired(
                    1,
                    TEST_FLOW_TOKEN,
                    closed_side,
                    &context,
                    &mut table,
                )
                .await
                .unwrap();
                assert!(!table.contains_key(&1));
            });

            time::timeout(Duration::from_secs(2), control.slot_removed())
                .await
                .expect("half-close drain expiry must remove slot before awaiting carrier write");
            assert!(control.is_aborted());
            assert!(
                !control.try_abort_for_error(),
                "background task must not claim terminal error after half-close expiry won try_abort"
            );

            drop(lock_guard);
            task.await.unwrap();
            drop(carrier);

            let close_frame = read_frame(&mut reader, FrameLimits::default())
                .await
                .unwrap();
            assert_eq!(close_frame.header.frame_type, FrameType::TcpClose);
            let mut payload = close_frame.payload;
            let expected_code = match closed_side {
                HalfCloseSide::TargetToClient => TCP_CLOSE_ERROR,
                HalfCloseSide::ClientToTarget => TCP_CLOSE_NORMAL,
            };
            assert_eq!(
                TcpClose::decode(&mut payload).unwrap().close_code,
                expected_code
            );
            assert!(matches!(
                read_frame(&mut reader, FrameLimits::default()).await,
                Err(FrameIoError::Closed)
            ));
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_rust_01_forward_tcp_data_resource_limit_respects_sending_error_and_aborted_states() {
    let (identity, security) = c2_rust_01_test_identity_and_security();
    let (event_tx, _event_rx) = mpsc::channel(16);
    let shutdown = SessionShutdown::default();

    // 1. Concurrent ResourceLimit race against SENDING_ERROR vs ABORTED.
    for sending_error in [true, false] {
        let metrics = Arc::new(ServerMetrics::default());
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits: test_relay_limits(8),
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
            global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics: Arc::clone(&metrics),
            datagrams: None,
        };

        let flow = test_target_flow();
        let control = flow.control.clone();
        assert!(control.try_abort_for_error());
        if !sending_error {
            control.finish_terminal_error();
        }
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        finish_tcp_data_enqueue(1, Err(EnqueueError::ResourceLimit), &context, &mut table)
            .await
            .unwrap();

        if sending_error {
            assert!(
                table.contains_key(&1),
                "ResourceLimit must keep SENDING_ERROR slot pinned"
            );
            assert!(control.is_sending_terminal_error());
            assert!(!control.is_slot_removed());
        } else {
            assert!(
                !table.contains_key(&1),
                "ResourceLimit must silently remove ABORTED residual slot"
            );
            assert!(control.is_slot_removed());
        }

        drop(carrier);
        let mut wire = Vec::new();
        reader.read_to_end(&mut wire).await.unwrap();
        assert!(
            wire.is_empty(),
            "sending_error={sending_error}: ResourceLimit must emit 0 duplicate wire bytes, got {}",
            wire.len()
        );
    }

    // 2. ACTIVE ResourceLimit wins try_abort(), removes slot BEFORE awaiting carrier write,
    //    and emits [RESOURCE_LIMIT, TCP_CLOSE(ERROR)].
    {
        let metrics = Arc::new(ServerMetrics::default());
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let lock_guard = carrier.inner.lock().await;

        let flow = test_target_flow();
        let control = flow.control.clone();
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        let carrier_clone = carrier.clone();
        let identity_clone = identity.clone();
        let security_clone = security.clone();
        let event_tx_clone = event_tx.clone();
        let shutdown_clone = shutdown.clone();
        let metrics_clone = Arc::clone(&metrics);
        let task = tokio::spawn(async move {
            let context = RelaySessionContext {
                identity: identity_clone,
                security: security_clone,
                carrier_writer: &carrier_clone,
                event_tx: &event_tx_clone,
                limits: test_relay_limits(8),
                shutdown: shutdown_clone,
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: metrics_clone,
                datagrams: None,
            };
            finish_tcp_data_enqueue(1, Err(EnqueueError::ResourceLimit), &context, &mut table)
                .await
                .unwrap();
            assert!(!table.contains_key(&1));
        });

        time::timeout(Duration::from_secs(2), control.slot_removed())
            .await
            .expect("ResourceLimit must remove slot before awaiting carrier write");
        assert!(control.is_aborted());
        assert!(!control.try_abort_for_error());

        drop(lock_guard);
        task.await.unwrap();
        drop(carrier);

        let f1 = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(f1.header.frame_type, FrameType::ResourceLimit);
        let mut p1 = f1.payload;
        assert_eq!(
            ErrorPayload::decode(&mut p1).unwrap().code,
            ErrorCode::ResourceLimit
        );
        let f2 = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(f2.header.frame_type, FrameType::TcpClose);
        let mut p2 = f2.payload;
        assert_eq!(
            TcpClose::decode(&mut p2).unwrap().close_code,
            TCP_CLOSE_ERROR
        );
        assert!(matches!(
            read_frame(&mut reader, FrameLimits::default()).await,
            Err(FrameIoError::Closed)
        ));
    }

    // 3. End-to-end `forward_tcp_data_frame` after `try_abort_for_error()`:
    //    hits `EnqueueError::Closed` and keeps `SENDING_ERROR` pinned even if target sides closed,
    //    then cleans up once `finish_terminal_error()` transitions to `ABORTED`.
    {
        let metrics = Arc::new(ServerMetrics::default());
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let mut limits = test_relay_limits(8);
        limits.max_buffered_bytes_per_flow = 1;
        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits,
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
            global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics: Arc::clone(&metrics),
            datagrams: None,
        };

        let mut flow = test_target_flow();
        flow.mark_target_to_client_closed();
        flow.mark_target_write_closed();
        let control = flow.control.clone();
        assert!(control.try_abort_for_error());
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        forward_tcp_data_frame(1, Bytes::from_static(b"overflow"), &context, &mut table)
            .await
            .unwrap();
        assert!(
            table.contains_key(&1),
            "Closed enqueue on SENDING_ERROR flow must keep slot pinned"
        );
        assert!(control.is_sending_terminal_error());
        assert!(!control.is_slot_removed());

        control.finish_terminal_error();
        forward_tcp_data_frame(1, Bytes::from_static(b"overflow"), &context, &mut table)
            .await
            .unwrap();
        assert!(
            !table.contains_key(&1),
            "Closed enqueue after finish_terminal_error must remove removable ABORTED slot"
        );
        assert!(control.is_slot_removed());

        drop(carrier);
        let mut wire = Vec::new();
        reader.read_to_end(&mut wire).await.unwrap();
        assert!(wire.is_empty());
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_rust_01_open_collision_respects_sending_error_and_reclaims_aborted_slots() {
    let (identity, security) = c2_rust_01_test_identity_and_security();
    let (event_tx, _event_rx) = mpsc::channel(16);
    let shutdown = SessionShutdown::default();
    let old_token = FlowToken(999);

    // 1. All 4 OPEN entry points (Relaying/Draining x TcpOpen/UdpOpen) colliding with
    //    existing Tcp/Udp slots in SENDING_ERROR keep the slot pinned and emit 0 wire bytes.
    for draining in [false, true] {
        for incoming_udp in [false, true] {
            for existing_udp in [false, true] {
                let metrics = Arc::new(ServerMetrics::default());
                let (writer, mut reader) = tokio::io::duplex(4096);
                let carrier = CarrierWriter::new(
                    Box::new(writer),
                    shutdown.clone(),
                    Arc::clone(&metrics),
                    Some(Duration::from_secs(5)),
                );
                let mut context = RelaySessionContext {
                    identity: identity.clone(),
                    security: security.clone(),
                    carrier_writer: &carrier,
                    event_tx: &event_tx,
                    limits: test_relay_limits(8),
                    shutdown: shutdown.clone(),
                    session_buffer: SessionBufferControl::default(),
                    global_buffer: GlobalBufferControl::new(
                        64 * 1024,
                        Arc::new(AtomicUsize::new(0)),
                    ),
                    global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                    open_dial_limiter: OpenDialLimiter::new(4),
                    dns_limiter: DnsLookupLimiter::new(4),
                    flow_tokens: FlowTokenAllocator::default(),
                    metrics: Arc::clone(&metrics),
                    datagrams: None,
                };

                let mut table = FlowTable::new();
                let control = if existing_udp {
                    let flow = test_udp_flow_with_token(old_token).await;
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    table.insert(1, FlowSlot::Udp(flow));
                    ctrl
                } else {
                    let flow = test_target_flow_with_token(old_token);
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    table.insert(1, FlowSlot::Tcp(flow));
                    ctrl
                };

                let frame = c2_rust_01_encode_open_frame(incoming_udp, 1);
                let mut session_tasks = SessionTasks::default();
                let mut client_settings_received = true;
                let mut any_flow_started = true;
                if draining {
                    handle_session_frame(
                        frame,
                        &mut context,
                        &mut table,
                        &mut session_tasks,
                        ServerSessionState::Draining,
                        &mut client_settings_received,
                        &mut any_flow_started,
                    )
                    .await
                    .unwrap();
                } else if incoming_udp {
                    handle_udp_open_frame(&context, frame, &mut table, &mut session_tasks)
                        .await
                        .unwrap();
                } else {
                    handle_tcp_open_frame(&context, frame, &mut table, &mut session_tasks)
                        .await
                        .unwrap();
                }
                session_tasks.abort_all();
                session_tasks.join_all().await;

                assert!(
                    table.contains_key(&1),
                    "draining={draining} incoming_udp={incoming_udp} existing_udp={existing_udp}: SENDING_ERROR slot must stay pinned"
                );
                assert!(control.is_sending_terminal_error());
                assert!(!control.is_slot_removed());
                let proto = if incoming_udp { "udp" } else { "tcp" };
                let rendered = metrics.render();
                assert!(
                    rendered.contains(&format!(
                        "uncrowned_king_server_flow_open_failures_total{{protocol=\"{proto}\",reason=\"protocol\"}} 1\n"
                    )),
                    "expected protocol open failure metric for {proto}, got:\n{rendered}"
                );

                drop(carrier);
                let mut wire = Vec::new();
                reader.read_to_end(&mut wire).await.unwrap();
                assert!(
                    wire.is_empty(),
                    "draining={draining} incoming_udp={incoming_udp} existing_udp={existing_udp}: SENDING_ERROR must emit 0 wire bytes"
                );
            }
        }
    }

    // 2. Anti-regression for post-finish_terminal_error() ABORTED residual slots:
    //    - Relaying (with max_streams = 1, max_udp_flows = 1): reclaims dead slot and admits new OPEN.
    //    - Draining: reclaims dead slot and replies [RESOURCE_LIMIT, *_CLOSE(ERROR)] (not Protocol).
    for draining in [false, true] {
        for incoming_udp in [false, true] {
            for existing_udp in [false, true] {
                let metrics = Arc::new(ServerMetrics::default());
                let (writer, mut reader) = tokio::io::duplex(4096);
                let carrier = CarrierWriter::new(
                    Box::new(writer),
                    shutdown.clone(),
                    Arc::clone(&metrics),
                    Some(Duration::from_secs(5)),
                );
                let mut limits = test_relay_limits(1);
                limits.max_udp_flows = 1;
                let open_dial_limiter = OpenDialLimiter::new(1);
                // Hold the sole dial permit so any admitted open task parks deterministically
                // before touching the network until we abort & join `session_tasks`.
                let _held_dial_permit = open_dial_limiter
                    .semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .unwrap();
                let mut context = RelaySessionContext {
                    identity: identity.clone(),
                    security: security.clone(),
                    carrier_writer: &carrier,
                    event_tx: &event_tx,
                    limits,
                    shutdown: shutdown.clone(),
                    session_buffer: SessionBufferControl::default(),
                    global_buffer: GlobalBufferControl::new(
                        64 * 1024,
                        Arc::new(AtomicUsize::new(0)),
                    ),
                    global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                    open_dial_limiter,
                    dns_limiter: DnsLookupLimiter::new(4),
                    flow_tokens: FlowTokenAllocator::default(),
                    metrics: Arc::clone(&metrics),
                    datagrams: None,
                };

                let mut table = FlowTable::new();
                let old_control = if existing_udp {
                    let flow = test_udp_flow_with_token(old_token).await;
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    ctrl.finish_terminal_error();
                    table.insert(1, FlowSlot::Udp(flow));
                    ctrl
                } else {
                    let flow = test_target_flow_with_token(old_token);
                    let ctrl = flow.control.clone();
                    assert!(ctrl.try_abort_for_error());
                    ctrl.finish_terminal_error();
                    table.insert(1, FlowSlot::Tcp(flow));
                    ctrl
                };

                let frame = c2_rust_01_encode_open_frame(incoming_udp, 1);
                let mut session_tasks = SessionTasks::default();
                let mut client_settings_received = true;
                let mut any_flow_started = true;
                if draining {
                    handle_session_frame(
                        frame,
                        &mut context,
                        &mut table,
                        &mut session_tasks,
                        ServerSessionState::Draining,
                        &mut client_settings_received,
                        &mut any_flow_started,
                    )
                    .await
                    .unwrap();
                } else if incoming_udp {
                    handle_udp_open_frame(&context, frame, &mut table, &mut session_tasks)
                        .await
                        .unwrap();
                } else {
                    handle_tcp_open_frame(&context, frame, &mut table, &mut session_tasks)
                        .await
                        .unwrap();
                }

                assert!(
                    old_control.is_slot_removed(),
                    "draining={draining} incoming_udp={incoming_udp} existing_udp={existing_udp}: dead ABORTED slot must be reclaimed"
                );
                let proto = if incoming_udp { "udp" } else { "tcp" };
                let rendered = metrics.render();

                if draining {
                    session_tasks.abort_all();
                    session_tasks.join_all().await;
                    assert!(!table.contains_key(&1));
                    assert!(rendered.contains(&format!(
                        "uncrowned_king_server_flow_open_failures_total{{protocol=\"{proto}\",reason=\"resource_limit\"}} 1\n"
                    )));
                    assert!(rendered.contains(&format!(
                        "uncrowned_king_server_flow_open_failures_total{{protocol=\"{proto}\",reason=\"protocol\"}} 0\n"
                    )));
                    drop(carrier);
                    let f1 = read_frame(&mut reader, FrameLimits::default())
                        .await
                        .unwrap();
                    assert_eq!(f1.header.frame_type, FrameType::ResourceLimit);
                    let mut p1 = f1.payload;
                    assert_eq!(
                        ErrorPayload::decode(&mut p1).unwrap().code,
                        ErrorCode::ResourceLimit
                    );
                    let f2 = read_frame(&mut reader, FrameLimits::default())
                        .await
                        .unwrap();
                    if incoming_udp {
                        assert_eq!(f2.header.frame_type, FrameType::UdpClose);
                        let mut p2 = f2.payload;
                        assert_eq!(
                            UdpClose::decode(&mut p2).unwrap().close_code,
                            UDP_CLOSE_ERROR
                        );
                    } else {
                        assert_eq!(f2.header.frame_type, FrameType::TcpClose);
                        let mut p2 = f2.payload;
                        assert_eq!(
                            TcpClose::decode(&mut p2).unwrap().close_code,
                            TCP_CLOSE_ERROR
                        );
                    }
                    assert!(matches!(
                        read_frame(&mut reader, FrameLimits::default()).await,
                        Err(FrameIoError::Closed)
                    ));
                } else {
                    match (incoming_udp, table.get(&1)) {
                        (false, Some(FlowSlot::OpeningTcp(cancel)))
                        | (true, Some(FlowSlot::OpeningUdp(cancel))) => {
                            assert_ne!(cancel.token, old_token);
                        }
                        other => panic!(
                            "Relaying OPEN must admit new flow after reclaiming dead ABORTED slot; got {other:?}"
                        ),
                    }
                    assert!(rendered.contains(&format!(
                        "uncrowned_king_server_flow_open_failures_total{{protocol=\"{proto}\",reason=\"protocol\"}} 0\n"
                    )));
                    assert!(rendered.contains(&format!(
                        "uncrowned_king_server_flow_open_failures_total{{protocol=\"{proto}\",reason=\"resource_limit\"}} 0\n"
                    )));
                    session_tasks.abort_all();
                    session_tasks.join_all().await;
                    drop(carrier);
                    let mut wire = Vec::new();
                    reader.read_to_end(&mut wire).await.unwrap();
                    assert!(
                        wire.is_empty(),
                        "Reclaiming dead ABORTED slot during Relaying OPEN must emit 0 duplicate frames for old flow"
                    );
                }
            }
        }
    }

    // 3. Direct check on `close_collided_flow_slot`:
    //    ACTIVE slot atomically wins try_abort(), removes slot BEFORE carrier write,
    //    and emits [ERROR(Protocol), *_CLOSE(ERROR)] matching the collided slot's protocol.
    for existing_udp in [false, true] {
        let metrics = Arc::new(ServerMetrics::default());
        let (writer, mut reader) = tokio::io::duplex(4096);
        let carrier = CarrierWriter::new(
            Box::new(writer),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let lock_guard = carrier.inner.lock().await;

        let mut table = FlowTable::new();
        let control = if existing_udp {
            let flow = test_udp_flow().await;
            let ctrl = flow.control.clone();
            table.insert(1, FlowSlot::Udp(flow));
            ctrl
        } else {
            let flow = test_target_flow();
            let ctrl = flow.control.clone();
            table.insert(1, FlowSlot::Tcp(flow));
            ctrl
        };

        let carrier_clone = carrier.clone();
        let identity_clone = identity.clone();
        let security_clone = security.clone();
        let event_tx_clone = event_tx.clone();
        let shutdown_clone = shutdown.clone();
        let metrics_clone = Arc::clone(&metrics);
        let task = tokio::spawn(async move {
            let context = RelaySessionContext {
                identity: identity_clone,
                security: security_clone,
                carrier_writer: &carrier_clone,
                event_tx: &event_tx_clone,
                limits: test_relay_limits(8),
                shutdown: shutdown_clone,
                session_buffer: SessionBufferControl::default(),
                global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
                global_flows: GlobalFlowBudget::new(16, Arc::new(AtomicUsize::new(0))),
                open_dial_limiter: OpenDialLimiter::new(4),
                dns_limiter: DnsLookupLimiter::new(4),
                flow_tokens: FlowTokenAllocator::default(),
                metrics: metrics_clone,
                datagrams: None,
            };
            let resolution = close_collided_flow_slot(&context, 1, &mut table)
                .await
                .unwrap();
            assert_eq!(resolution, OpenCollisionResolution::CollisionHandled);
            assert!(!table.contains_key(&1));
            // Absent slot returns ProceedWithOpen cleanly.
            let absent = close_collided_flow_slot(&context, 1, &mut table)
                .await
                .unwrap();
            assert_eq!(absent, OpenCollisionResolution::ProceedWithOpen);
        });

        time::timeout(Duration::from_secs(2), control.slot_removed())
            .await
            .expect("close_collided_flow_slot must remove ACTIVE slot before carrier write");
        assert!(control.is_aborted());
        assert!(!control.try_abort_for_error());

        drop(lock_guard);
        task.await.unwrap();
        drop(carrier);

        let err_f = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(err_f.header.frame_type, FrameType::Error);
        let mut p1 = err_f.payload;
        assert_eq!(
            ErrorPayload::decode(&mut p1).unwrap().code,
            ErrorCode::Protocol
        );
        let close_f = read_frame(&mut reader, FrameLimits::default())
            .await
            .unwrap();
        if existing_udp {
            assert_eq!(close_f.header.frame_type, FrameType::UdpClose);
            let mut p2 = close_f.payload;
            assert_eq!(
                UdpClose::decode(&mut p2).unwrap().close_code,
                UDP_CLOSE_ERROR
            );
        } else {
            assert_eq!(close_f.header.frame_type, FrameType::TcpClose);
            let mut p2 = close_f.payload;
            assert_eq!(
                TcpClose::decode(&mut p2).unwrap().close_code,
                TCP_CLOSE_ERROR
            );
        }
        assert!(matches!(
            read_frame(&mut reader, FrameLimits::default()).await,
            Err(FrameIoError::Closed)
        ));
    }
}

#[tokio::test]
async fn c5_02_saturated_session_open_dial_never_starves_global_dns_for_other_sessions() {
    let shared_global = Arc::new(tokio::sync::Semaphore::new(MAX_GLOBAL_DNS_LOOKUPS));
    let mut attacker_dials = Vec::new();
    let mut attacker_dns = Vec::new();
    let mut held_dial_permits = Vec::new();
    for _ in 0..4 {
        let dial = OpenDialLimiter::new(MAX_DNS_LOOKUPS_PER_SESSION);
        for _ in 0..MAX_DNS_LOOKUPS_PER_SESSION {
            held_dial_permits.push(
                dial.semaphore
                    .clone()
                    .try_acquire_owned()
                    .expect("fresh session dial permit"),
            );
        }
        let dns = DnsLookupLimiter {
            session: Arc::new(tokio::sync::Semaphore::new(MAX_DNS_LOOKUPS_PER_SESSION)),
            global: Arc::clone(&shared_global),
        };
        attacker_dials.push(dial);
        attacker_dns.push(dns);
    }

    let deadline = Some(time::Instant::now() + Duration::from_secs(10));
    let mut blocked_tasks = JoinSet::new();
    for idx in 0..4 {
        for slot in 0..MAX_DNS_LOOKUPS_PER_SESSION {
            let dial = attacker_dials[idx].clone();
            let dns = attacker_dns[idx].clone();
            blocked_tasks.spawn(async move {
                resolve_target_with(
                    &Target::Domain(format!("attacker-{idx}-{slot}.example.invalid"), 443),
                    &dial,
                    &dns,
                    deadline,
                    |_, port| Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
                )
                .await
            });
        }
    }

    // Deterministically wait until all 64 domain-open tasks across the 4 sessions
    // have acquired their per-session DNS permits and are parked waiting on
    // their own saturated `open_dial_limiter`.
    let wait_deadline = time::Instant::now() + Duration::from_secs(2);
    while attacker_dns
        .iter()
        .any(|dns| dns.session_available_permits() > 0)
    {
        assert!(
            time::Instant::now() < wait_deadline,
            "timed out waiting for attacker tasks to saturate per-session DNS slots"
        );
        tokio::task::yield_now().await;
    }

    // Not a single process-global DNS permit may be held idle by tasks blocked
    // on their own session's `open_dial_limiter`.
    assert_eq!(
        shared_global.available_permits(),
        MAX_GLOBAL_DNS_LOOKUPS,
        "waiting on per-session open_dial_limiter must not park GLOBAL_DNS_SEMAPHORE permits"
    );

    // Another tenant session must still resolve domains immediately.
    let victim_dial = OpenDialLimiter::new(4);
    let victim_dns = DnsLookupLimiter {
        session: Arc::new(tokio::sync::Semaphore::new(4)),
        global: Arc::clone(&shared_global),
    };
    let resolved = time::timeout(
        Duration::from_secs(2),
        resolve_target_with(
            &Target::Domain("victim.example.invalid".to_owned(), 443),
            &victim_dial,
            &victim_dns,
            Some(time::Instant::now() + Duration::from_secs(2)),
            |_, port| Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
        ),
    )
    .await
    .expect("victim domain resolution must not stall behind attacker dial backlog")
    .expect("victim domain resolution must succeed");
    assert_eq!(resolved, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]);

    // Release all held dial permits and verify all 64 parked tasks finish cleanly.
    drop(held_dial_permits);
    while let Some(joined) = time::timeout(Duration::from_secs(5), blocked_tasks.join_next())
        .await
        .expect("parked attacker tasks must finish once dial permits are released")
    {
        let addrs = joined.unwrap().unwrap();
        assert_eq!(addrs, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]);
    }
    assert_eq!(shared_global.available_permits(), MAX_GLOBAL_DNS_LOOKUPS);
    for idx in 0..4 {
        assert_eq!(
            attacker_dials[idx].available_permits(),
            MAX_DNS_LOOKUPS_PER_SESSION
        );
        assert_eq!(
            attacker_dns[idx].session_available_permits(),
            MAX_DNS_LOOKUPS_PER_SESSION
        );
    }
}

#[tokio::test]
async fn c5_02_saturated_global_dns_never_starves_same_session_open_dial_or_ip_dials() {
    let shared_global = Arc::new(tokio::sync::Semaphore::new(2));
    let held_global_permits = vec![
        shared_global.clone().try_acquire_owned().unwrap(),
        shared_global.clone().try_acquire_owned().unwrap(),
    ];

    let session_dial = OpenDialLimiter::new(4);
    let session_dns = DnsLookupLimiter {
        session: Arc::new(tokio::sync::Semaphore::new(4)),
        global: Arc::clone(&shared_global),
    };
    let deadline = Some(time::Instant::now() + Duration::from_secs(10));

    let mut blocked_tasks = JoinSet::new();
    for slot in 0..4 {
        let dial = session_dial.clone();
        let dns = session_dns.clone();
        blocked_tasks.spawn(async move {
            resolve_target_with(
                &Target::Domain(format!("queued-{slot}.example.invalid"), 443),
                &dial,
                &dns,
                deadline,
                |_, port| Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
            )
            .await
        });
    }

    let wait_deadline = time::Instant::now() + Duration::from_secs(2);
    while session_dns.session_available_permits() > 0 {
        assert!(time::Instant::now() < wait_deadline);
        tokio::task::yield_now().await;
    }

    // All 4 domain tasks are parked waiting on `global_dns`, so zero `open_dial`
    // permits may be held idle, leaving pure-IP dials on the same session free.
    assert_eq!(
        session_dial.available_permits(),
        4,
        "waiting on saturated global DNS must not hold per-session open_dial permits"
    );
    let ip_addrs = resolve_target_with(
        &Target::Ipv4(Ipv4Addr::LOCALHOST, 8443),
        &session_dial,
        &session_dns,
        Some(time::Instant::now() + Duration::from_secs(2)),
        |_, _| panic!("pure IP target must never invoke blocking DNS"),
    )
    .await
    .unwrap();
    assert_eq!(
        ip_addrs,
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 8443))]
    );

    drop(held_global_permits);
    while let Some(joined) = time::timeout(Duration::from_secs(5), blocked_tasks.join_next())
        .await
        .expect("domain tasks must finish once global DNS permits free")
    {
        assert_eq!(
            joined.unwrap().unwrap(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]
        );
    }
    assert_eq!(shared_global.available_permits(), 2);
    assert_eq!(session_dial.available_permits(), 4);
    assert_eq!(session_dns.session_available_permits(), 4);
}

#[tokio::test]
async fn c5_02_alternating_contention_completes_cleanly_and_times_out_without_leaks() {
    let shared_global = Arc::new(tokio::sync::Semaphore::new(1));
    let session_dial = OpenDialLimiter::new(1);
    let session_dns = DnsLookupLimiter {
        session: Arc::new(tokio::sync::Semaphore::new(2)),
        global: Arc::clone(&shared_global),
    };

    // 1. Hold `global_dns` first so the task drops `open_dial` and parks on
    //    `global_dns`; then swap contention to `open_dial` so it wakes, misses
    //    `open_dial`, drops `global_dns`, and parks on `open_dial`; finally
    //    release `open_dial` and verify completion.
    let held_global = shared_global.clone().try_acquire_owned().unwrap();
    let dial_for_task = session_dial.clone();
    let dns_for_task = session_dns.clone();
    let task = tokio::spawn(async move {
        resolve_target_with(
            &Target::Domain("flip.example.invalid".to_owned(), 443),
            &dial_for_task,
            &dns_for_task,
            Some(time::Instant::now() + Duration::from_secs(5)),
            |_, port| Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]),
        )
        .await
    });

    let wait_deadline = time::Instant::now() + Duration::from_secs(2);
    while session_dns.session_available_permits() != 1 {
        assert!(time::Instant::now() < wait_deadline);
        tokio::task::yield_now().await;
    }
    assert_eq!(session_dial.available_permits(), 1);

    let held_dial = session_dial.semaphore.clone().try_acquire_owned().unwrap();
    drop(held_global);

    // Wait until the task wakes on `global_dns`, observes `open_dial` contended,
    // releases `global_dns`, and switches to waiting on `open_dial`.
    let swap_deadline = time::Instant::now() + Duration::from_secs(2);
    while shared_global.available_permits() != 1 {
        assert!(time::Instant::now() < swap_deadline);
        tokio::task::yield_now().await;
    }
    assert_eq!(session_dial.available_permits(), 0);

    drop(held_dial);
    let resolved = time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(resolved, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]);
    assert_eq!(shared_global.available_permits(), 1);
    assert_eq!(session_dial.available_permits(), 1);
    assert_eq!(session_dns.session_available_permits(), 2);

    // 2. Contended wait hitting `deadline` returns `OpenFailure::ResourceLimit`
    //    and leaks zero permits.
    let _held_dial_2 = session_dial.semaphore.clone().try_acquire_owned().unwrap();
    let err = resolve_target_with(
        &Target::Domain("timeout.example.invalid".to_owned(), 443),
        &session_dial,
        &session_dns,
        Some(time::Instant::now() + Duration::from_millis(25)),
        |_, _| panic!("timed-out permit acquisition must not invoke blocking DNS"),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, OpenFailure::ResourceLimit));
    assert_eq!(shared_global.available_permits(), 1);
    assert_eq!(session_dns.session_available_permits(), 2);
}

#[tokio::test]
async fn c6_04_dialer_debug_logs_respect_privacy_log() {
    use tracing::instrument::WithSubscriber as _;

    struct CaptureWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn run_dial_and_capture_logs(privacy_log: bool) -> String {
        let failed_addr = SocketAddr::from(([198, 51, 100, 11], 4443));
        let ok_addr = SocketAddr::from(([198, 51, 100, 22], 4443));
        let addrs = [failed_addr, ok_addr];
        let limiter = OpenDialLimiter::new(1);
        let connector: TargetConnector<SocketAddr> =
            Arc::new(move |addr| -> BoxedConnectFuture<SocketAddr> {
                Box::pin(async move {
                    if addr == failed_addr {
                        (
                            addr,
                            Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "connection refused",
                            )),
                        )
                    } else {
                        (addr, Ok(addr))
                    }
                })
            });

        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_buf = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || CaptureWriter(Arc::clone(&writer_buf)))
            .finish();

        let connected = connect_first_successful(&addrs, &connector, &limiter, None, privacy_log)
            .with_subscriber(subscriber)
            .await
            .expect("second candidate should succeed");
        assert_eq!(connected, ok_addr);

        let bytes = buf.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    let private_logs = run_dial_and_capture_logs(true).await;
    assert!(
        private_logs.contains("target.connect.candidate_failed"),
        "expected candidate_failed debug event:\n{private_logs}"
    );
    assert!(
        private_logs.contains("target.connect.candidate_success"),
        "expected candidate_success debug event:\n{private_logs}"
    );
    assert!(
        !private_logs.contains("198.51.100.11") && !private_logs.contains("198.51.100.22"),
        "privacy_log=true must not log target candidate IPs at debug level:\n{private_logs}"
    );

    let verbose_logs = run_dial_and_capture_logs(false).await;
    assert!(
        verbose_logs.contains("target.connect.candidate_failed"),
        "expected candidate_failed debug event:\n{verbose_logs}"
    );
    assert!(
        verbose_logs.contains("target.connect.candidate_success"),
        "expected candidate_success debug event:\n{verbose_logs}"
    );
    assert!(
        verbose_logs.contains("198.51.100.11:4443"),
        "privacy_log=false must include failed candidate address:\n{verbose_logs}"
    );
    assert!(
        verbose_logs.contains("198.51.100.22:4443"),
        "privacy_log=false must include succeeded candidate address:\n{verbose_logs}"
    );
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn c10_01_open_close_burst_triggers_resource_limit_and_reaps_cancelled_zombies() {
    use super::context::max_in_flight_open_tasks;
    use super::session::next_session_event;
    use super::tcp::handle_tcp_close_frame;
    use super::udp::handle_udp_close_frame;

    let (identity, security) = c2_rust_01_test_identity_and_security();

    for is_udp in [false, true] {
        let max_streams = 2_u64;
        let global_flow_limit = 64_usize;
        let max_open = max_in_flight_open_tasks(max_streams, global_flow_limit);
        assert_eq!(max_open, 18);

        let metrics = Arc::new(ServerMetrics::default());
        let shutdown = SessionShutdown::default();
        let (event_tx, mut event_rx) = mpsc::channel(32);
        let (carrier_tx, mut carrier_rx) = tokio::io::duplex(64 * 1024);
        let (_silent_peer_tx, silent_carrier_rx) = tokio::io::duplex(1024);
        let carrier = CarrierWriter::new(
            Box::new(carrier_tx),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(5)),
        );
        let mut limits = test_relay_limits(max_streams);
        limits.max_udp_flows = max_streams;

        // Hold the sole dial permit so any spawned open task cannot complete
        // network work independently while we verify cancellation and reaping.
        let open_dial_limiter = OpenDialLimiter::new(1);
        let _held_dial_permit = open_dial_limiter
            .semaphore
            .clone()
            .try_acquire_owned()
            .unwrap();

        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits,
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::new(64 * 1024, Arc::new(AtomicUsize::new(0))),
            global_flows: GlobalFlowBudget::new(global_flow_limit, Arc::new(AtomicUsize::new(0))),
            open_dial_limiter,
            dns_limiter: DnsLookupLimiter::new(2),
            flow_tokens: FlowTokenAllocator::default(),
            metrics: Arc::clone(&metrics),
            datagrams: None,
        };

        let mut target_writers = FlowTable::new();
        let mut session_tasks = SessionTasks::default();

        // Burst `max_open` consecutive `[OPEN, CLOSE]` pairs on a single-threaded
        // runtime without yielding: each CLOSE removes the slot and aborts the
        // spawned open task, dropping `active_count` to 0 while leaving aborted
        // tasks un-reaped inside `session_tasks.tasks`.
        for idx in 0..max_open {
            let flow_id = u64::try_from(idx * 2 + 1).unwrap();
            let open_frame = c2_rust_01_encode_open_frame(is_udp, flow_id);
            if is_udp {
                handle_udp_open_frame(
                    &context,
                    open_frame,
                    &mut target_writers,
                    &mut session_tasks,
                )
                .await
                .unwrap();
                let mut close_payload = BytesMut::new();
                UdpClose::new(UDP_CLOSE_NORMAL)
                    .encode(&mut close_payload)
                    .unwrap();
                let close_frame =
                    Frame::new(FrameType::UdpClose, 0, flow_id, close_payload.freeze()).unwrap();
                handle_udp_close_frame(close_frame, &context, &mut target_writers)
                    .await
                    .unwrap();
            } else {
                handle_tcp_open_frame(
                    &context,
                    open_frame,
                    &mut target_writers,
                    &mut session_tasks,
                )
                .await
                .unwrap();
                let mut close_payload = BytesMut::new();
                TcpClose::new(TCP_CLOSE_NORMAL)
                    .encode(&mut close_payload)
                    .unwrap();
                let close_frame =
                    Frame::new(FrameType::TcpClose, 0, flow_id, close_payload.freeze()).unwrap();
                handle_tcp_close_frame(
                    close_frame,
                    &context,
                    &mut target_writers,
                    &mut session_tasks,
                )
                .await
                .unwrap();
            }
        }

        assert!(target_writers.is_empty());
        assert_eq!(
            session_tasks.len(),
            0,
            "is_udp={is_udp}: aborted open tasks must not count as active"
        );
        assert!(session_tasks.is_empty());
        assert!(
            session_tasks.has_tasks(),
            "is_udp={is_udp}: un-reaped aborted tasks must remain visible to has_tasks()"
        );
        assert_eq!(session_tasks.tracked_open_tasks(), max_open);
        assert_eq!(
            context.global_flows.current(),
            max_open,
            "is_udp={is_udp}: global flow budget must still have spare permits so max_open triggers first"
        );

        // Next OPEN must hit the per-session in-flight open task cap (`ResourceLimit`)
        // instead of allowing unbounded `JoinSet` growth.
        let overflow_flow_id = u64::try_from(max_open * 2 + 1).unwrap();
        let overflow_open = c2_rust_01_encode_open_frame(is_udp, overflow_flow_id);
        if is_udp {
            handle_udp_open_frame(
                &context,
                overflow_open,
                &mut target_writers,
                &mut session_tasks,
            )
            .await
            .unwrap();
        } else {
            handle_tcp_open_frame(
                &context,
                overflow_open,
                &mut target_writers,
                &mut session_tasks,
            )
            .await
            .unwrap();
        }
        assert!(
            !target_writers.contains_key(&overflow_flow_id),
            "is_udp={is_udp}: overflow open must be rejected without creating a flow slot"
        );
        assert_eq!(session_tasks.tracked_open_tasks(), max_open);
        assert_eq!(
            context.global_flows.current(),
            max_open,
            "is_udp={is_udp}: global flow budget must still have spare permits so max_open triggers first"
        );

        let err_frame = read_frame(&mut carrier_rx, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(err_frame.header.frame_type, FrameType::ResourceLimit);
        assert_eq!(err_frame.header.id, overflow_flow_id);
        let mut err_payload = err_frame.payload;
        assert_eq!(
            ErrorPayload::decode(&mut err_payload).unwrap().code,
            ErrorCode::ResourceLimit
        );
        let close_frame = read_frame(&mut carrier_rx, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(
            close_frame.header.frame_type,
            if is_udp {
                FrameType::UdpClose
            } else {
                FrameType::TcpClose
            }
        );
        assert_eq!(close_frame.header.id, overflow_flow_id);

        // Drive `next_session_event`: because it guards `join_next()` with
        // `session_tasks.has_tasks()` (not `!session_tasks.is_empty()`), every
        // cancelled zombie task is reaped promptly even while `len() == 0`.
        let mut frame_reader = FrameReader::new(
            Box::new(silent_carrier_rx) as BoxedCarrierReader,
            FrameLimits::default(),
        );
        let mut udp_idle_interval = None;
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        time::timeout(Duration::from_secs(2), async {
            while session_tasks.has_tasks() {
                let event = next_session_event(
                    &mut frame_reader,
                    &mut event_rx,
                    &mut session_tasks,
                    None,
                    &mut udp_idle_interval,
                    &mut shutdown_rx,
                    &shutdown,
                    false,
                    None,
                )
                .await
                .unwrap();
                assert!(
                    matches!(event, SessionEvent::SessionTaskCompleted),
                    "is_udp={is_udp}: expected SessionTaskCompleted while reaping zombies"
                );
                session_tasks.reap_completed();
            }
        })
        .await
        .expect("next_session_event must reap all cancelled zombie tasks without stalling");

        assert_eq!(session_tasks.tasks.len(), 0);
        assert_eq!(session_tasks.tracked_open_tasks(), 0);
        assert_eq!(session_tasks.len(), 0);
        assert!(!session_tasks.has_tasks());
        assert_eq!(
            context.global_flows.current(),
            0,
            "is_udp={is_udp}: reaping aborted open tasks must release all held global flow permits"
        );

        // Once zombies are reaped, new opens are accepted again.
        let retry_flow_id = overflow_flow_id + 2;
        let retry_open = c2_rust_01_encode_open_frame(is_udp, retry_flow_id);
        if is_udp {
            handle_udp_open_frame(
                &context,
                retry_open,
                &mut target_writers,
                &mut session_tasks,
            )
            .await
            .unwrap();
        } else {
            handle_tcp_open_frame(
                &context,
                retry_open,
                &mut target_writers,
                &mut session_tasks,
            )
            .await
            .unwrap();
        }
        assert!(target_writers.contains_key(&retry_flow_id));
        assert_eq!(session_tasks.tracked_open_tasks(), 1);
        assert_eq!(session_tasks.len(), 1);

        // Clean teardown.
        remove_flow_slot(&mut target_writers, retry_flow_id);
        session_tasks.join_all().await;
        assert_eq!(session_tasks.tasks.len(), 0);
        assert_eq!(session_tasks.tracked_open_tasks(), 0);
        assert_eq!(session_tasks.len(), 0);
    }
}

#[tokio::test]
async fn c10_01_open_flow_cancel_aborts_attached_and_late_attached_tasks() {
    struct DropSignal {
        dropped: Arc<AtomicBool>,
        notify: Arc<tokio::sync::Notify>,
    }

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }

    let mut session_tasks = SessionTasks::default();

    // 1. Attach handle first, let task start, then `cancel()` aborts it directly
    //    even though the task never polls `cancel.cancelled()`.
    let entered = Arc::new(tokio::sync::Notify::new());
    let entered_task = Arc::clone(&entered);
    let dropped_a = Arc::new(AtomicBool::new(false));
    let drop_notify_a = Arc::new(tokio::sync::Notify::new());
    let signal_a = DropSignal {
        dropped: Arc::clone(&dropped_a),
        notify: Arc::clone(&drop_notify_a),
    };
    let cancel_a = OpenFlowCancel::new(FlowToken(1));
    let handle_a = session_tasks.spawn(SessionTaskKind::TcpOpen, async move {
        let _guard = signal_a;
        entered_task.notify_waiters();
        std::future::pending::<()>().await;
    });
    cancel_a.attach_task_handle(handle_a);

    let entered_fut = entered.notified();
    tokio::task::yield_now().await;
    if !dropped_a.load(Ordering::SeqCst) {
        let _ = time::timeout(Duration::from_secs(2), entered_fut).await;
    }
    assert_eq!(session_tasks.len(), 1);
    assert_eq!(session_tasks.tracked_open_tasks(), 1);

    let drop_wait_a = drop_notify_a.notified();
    cancel_a.cancel();
    assert_eq!(session_tasks.len(), 0);
    if !dropped_a.load(Ordering::SeqCst) {
        time::timeout(Duration::from_secs(2), drop_wait_a)
            .await
            .expect("cancel() must abort attached task promptly");
    }
    assert!(dropped_a.load(Ordering::SeqCst));
    session_tasks.join_all().await;
    assert_eq!(session_tasks.len(), 0);
    assert_eq!(session_tasks.tracked_open_tasks(), 0);

    // 2. Cancel BEFORE `attach_task_handle()`: late attach aborts immediately
    //    without underflowing `active_count`.
    let dropped_b = Arc::new(AtomicBool::new(false));
    let drop_notify_b = Arc::new(tokio::sync::Notify::new());
    let signal_b = DropSignal {
        dropped: Arc::clone(&dropped_b),
        notify: Arc::clone(&drop_notify_b),
    };
    let cancel_b = OpenFlowCancel::new(FlowToken(2));
    cancel_b.cancel();
    let handle_b = session_tasks.spawn(SessionTaskKind::UdpOpen, async move {
        let _guard = signal_b;
        std::future::pending::<()>().await;
    });
    cancel_b.attach_task_handle(handle_b);
    assert_eq!(session_tasks.len(), 0);

    time::timeout(Duration::from_secs(2), session_tasks.join_all())
        .await
        .expect("late-attached task on cancelled OpenFlowCancel must abort promptly");
    assert!(dropped_b.load(Ordering::SeqCst));
    assert_eq!(session_tasks.len(), 0);
    assert_eq!(session_tasks.tracked_open_tasks(), 0);
    assert!(!session_tasks.has_tasks());

    // 3. Dropping `OpenFlowCancel` without calling `cancel()` (normal open
    //    completion replacing `FlowSlot::Opening*`) must NOT abort the task.
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let completed = Arc::new(AtomicBool::new(false));
    let completed_task = Arc::clone(&completed);
    let cancel_c = OpenFlowCancel::new(FlowToken(3));
    let handle_c = session_tasks.spawn(SessionTaskKind::TcpOpen, async move {
        let _ = done_rx.await;
        completed_task.store(true, Ordering::SeqCst);
    });
    cancel_c.attach_task_handle(handle_c);
    drop(cancel_c);
    done_tx.send(()).unwrap();
    time::timeout(Duration::from_secs(2), session_tasks.join_all())
        .await
        .expect("normal open task must complete after OpenFlowCancel drop");
    assert!(completed.load(Ordering::SeqCst));
    assert_eq!(session_tasks.len(), 0);
    assert_eq!(session_tasks.tracked_open_tasks(), 0);
}

#[tokio::test]
async fn c10_01_wait_for_open_task_biased_cancel_and_shutdown_never_polls_inner_future() {
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    struct CountingReadyFuture {
        polls: Arc<AtomicUsize>,
    }

    impl Future for CountingReadyFuture {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(42)
        }
    }

    struct CancelOnFirstPollFuture {
        polls: Arc<AtomicUsize>,
        cancel: OpenFlowCancel,
    }

    impl Future for CancelOnFirstPollFuture {
        type Output = u32;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let count = self.polls.fetch_add(1, Ordering::SeqCst);
            if count == 0 {
                self.cancel.cancel();
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(99)
            }
        }
    }

    let polls = Arc::new(AtomicUsize::new(0));
    let shutdown = SessionShutdown::default();
    let cancelled = OpenFlowCancel::new(FlowToken(1));
    cancelled.cancel();

    for _ in 0..100 {
        let res = wait_for_open_task(
            CountingReadyFuture {
                polls: Arc::clone(&polls),
            },
            &shutdown,
            &cancelled,
        )
        .await;
        assert!(res.is_none());
    }

    let closed_shutdown = SessionShutdown::default();
    closed_shutdown.close();
    let active_cancel = OpenFlowCancel::new(FlowToken(2));
    for _ in 0..100 {
        let res = wait_for_open_task(
            CountingReadyFuture {
                polls: Arc::clone(&polls),
            },
            &closed_shutdown,
            &active_cancel,
        )
        .await;
        assert!(res.is_none());
    }
    assert_eq!(
        polls.load(Ordering::SeqCst),
        0,
        "pre-cancelled/pre-closed wait_for_open_task must never poll inner future"
    );

    // Mid-flight race: even when both `cancel.cancelled()` and `future` become
    // ready on the same wakeup, `biased;` must select cancellation and avoid a
    // second poll of the inner future across 100 iterations.
    for idx in 0..100 {
        let mid_polls = Arc::new(AtomicUsize::new(0));
        let mid_cancel = OpenFlowCancel::new(FlowToken(10 + idx));
        let res = wait_for_open_task(
            CancelOnFirstPollFuture {
                polls: Arc::clone(&mid_polls),
                cancel: mid_cancel.clone(),
            },
            &shutdown,
            &mid_cancel,
        )
        .await;
        assert!(res.is_none());
        assert_eq!(
            mid_polls.load(Ordering::SeqCst),
            1,
            "biased select must return None before repolling inner future on cancellation"
        );
    }
}

struct TrackingMockDatagramChannel {
    max_size: Option<usize>,
    recv_calls: Arc<AtomicUsize>,
    recv_entered_tx: watch::Sender<bool>,
    recv_dropped_tx: watch::Sender<bool>,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    sent: Arc<std::sync::Mutex<Vec<Bytes>>>,
}

impl TrackingMockDatagramChannel {
    fn new(
        max_size: Option<usize>,
    ) -> (
        Arc<Self>,
        mpsc::Sender<Bytes>,
        watch::Receiver<bool>,
        watch::Receiver<bool>,
    ) {
        let (inbound_tx, inbound_rx) = mpsc::channel(16);
        let (recv_entered_tx, recv_entered_rx) = watch::channel(false);
        let (recv_dropped_tx, recv_dropped_rx) = watch::channel(false);
        let channel = Arc::new(Self {
            max_size,
            recv_calls: Arc::new(AtomicUsize::new(0)),
            recv_entered_tx,
            recv_dropped_tx,
            inbound_rx: tokio::sync::Mutex::new(inbound_rx),
            sent: Arc::new(std::sync::Mutex::new(Vec::new())),
        });
        (channel, inbound_tx, recv_entered_rx, recv_dropped_rx)
    }
}

impl DatagramChannel for TrackingMockDatagramChannel {
    fn send(&self, datagram: Bytes) -> DatagramSendOutcome {
        self.sent.lock().unwrap().push(datagram);
        DatagramSendOutcome::Sent
    }

    fn recv(&self) -> Pin<Box<dyn std::future::Future<Output = io::Result<Bytes>> + Send + '_>> {
        struct RecvDropGuard {
            dropped_tx: watch::Sender<bool>,
        }

        impl Drop for RecvDropGuard {
            fn drop(&mut self) {
                let _ = self.dropped_tx.send(true);
            }
        }

        self.recv_calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.recv_entered_tx.send(true);
        let dropped_tx = self.recv_dropped_tx.clone();
        Box::pin(async move {
            let _drop_guard = RecvDropGuard { dropped_tx };
            let mut rx = self.inbound_rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "mock datagram closed"))
        })
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.max_size
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn c11_05_peer_settings_without_udp_datagram_disables_datagrams_and_aborts_reader() {
    let (identity, security) = test_auth_and_security(true);
    let (mock_dg, _inbound_tx, mut recv_entered_rx, mut recv_dropped_rx) =
        TrackingMockDatagramChannel::new(Some(1200));

    // Loopback UDP echo server so we verify outbound UDP falls back to `UDP_DATA`
    // frames rather than invoking `DatagramChannel::send`.
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_socket.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        if let Ok((n, peer)) = echo_socket.recv_from(&mut buf).await {
            let _ = echo_socket.send_to(&buf[..n], peer).await;
        }
    });

    let (client_io, server_io) = tokio::io::duplex(16_384);
    let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let carrier = ServerCarrier::new(
        Box::new(server_reader),
        Box::new(server_writer),
        Some(Arc::clone(&mock_dg) as BoxedDatagramChannel),
    );
    let mut limits = test_relay_limits(4);
    limits.max_udp_flows = 4;
    limits.max_outbound_dials_per_session = 4;
    let (_shut_tx, shut_rx) = watch::channel(false);
    let session_task = tokio::spawn(relay_session(
        carrier,
        identity.clone(),
        security.clone(),
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shut_rx,
        Arc::new(ServerMetrics::default()),
    ));

    // `DatagramReader` starts initially before client `SETTINGS` arrives.
    time::timeout(
        Duration::from_secs(2),
        recv_entered_rx.wait_for(|&entered| entered),
    )
    .await
    .expect("DatagramReader must start initially on datagram-capable carrier")
    .unwrap();

    // Client sends `SETTINGS` disabling `SupportsUdpDatagram` (0) while keeping
    // `SupportsUdpStreamFallback` (1).
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, 65_536);
    settings.set(SettingKey::SupportsUdpDatagram, 0);
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);
    let mut settings_payload = BytesMut::new();
    settings.encode(&mut settings_payload).unwrap();
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).unwrap(),
    )
    .await
    .unwrap();

    // `DatagramReader` must be aborted promptly upon disabling datagrams.
    time::timeout(
        Duration::from_secs(2),
        recv_dropped_rx.wait_for(|&dropped| dropped),
    )
    .await
    .expect("DatagramReader must abort when peer SETTINGS disables supports_udp_datagram")
    .unwrap();

    // Open a UDP flow and relay a payload; server must return the echo via a
    // `UDP_DATA` stream frame and send ZERO QUIC datagrams.
    write_frame(
        &mut client_writer,
        &udp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, echo_addr.port())),
    )
    .await
    .unwrap();
    let open_ack = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("UDP_OPEN ack must arrive")
    .unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::UdpData);
    assert_eq!(open_ack.header.id, 1);
    assert!(open_ack.payload.is_empty());

    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::UdpData, 0, 1, Bytes::from_static(b"c11-05-echo")).unwrap(),
    )
    .await
    .unwrap();
    let echoed = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("echoed UDP_DATA frame must arrive on stream fallback")
    .unwrap();
    assert_eq!(echoed.header.frame_type, FrameType::UdpData);
    assert_eq!(echoed.header.id, 1);
    assert_eq!(echoed.payload.as_ref(), b"c11-05-echo");
    assert!(
        mock_dg.sent.lock().unwrap().is_empty(),
        "server must not emit QUIC datagrams after peer SETTINGS disabled supports_udp_datagram"
    );

    drop(client_writer);
    drop(client_reader);
    time::timeout(Duration::from_secs(2), session_task)
        .await
        .expect("relay_session must exit cleanly on peer close")
        .unwrap()
        .unwrap();
    let _ = time::timeout(Duration::from_secs(2), echo_task).await;

    // Direct `forward_udp_datagram` guard: any already-queued `InboundDatagram`
    // is dropped without touching the target socket when `context.datagrams` is None.
    let target_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client_sock
        .connect(target_peer.local_addr().unwrap())
        .await
        .unwrap();
    let mut target_writers = FlowTable::new();
    target_writers.insert(
        1,
        FlowSlot::Udp(UdpTargetFlow::new(
            TEST_FLOW_TOKEN,
            Arc::new(client_sock),
            TargetFlowControl::default(),
        )),
    );
    let (event_tx, _event_rx) = mpsc::channel(4);
    let shutdown = SessionShutdown::default();
    let carrier_writer = CarrierWriter::new(
        Box::new(tokio::io::sink()),
        shutdown.clone(),
        Arc::new(ServerMetrics::default()),
        None,
    );
    let context = RelaySessionContext {
        identity,
        security,
        carrier_writer: &carrier_writer,
        event_tx: &event_tx,
        limits: test_relay_limits(4),
        shutdown,
        session_buffer: SessionBufferControl::default(),
        global_buffer: GlobalBufferControl::default(),
        global_flows: GlobalFlowBudget::default(),
        open_dial_limiter: OpenDialLimiter::new(1),
        dns_limiter: DnsLookupLimiter::new(1),
        flow_tokens: FlowTokenAllocator::default(),
        metrics: Arc::new(ServerMetrics::default()),
        datagrams: None,
    };
    forward_udp_datagram(
        1,
        &Bytes::from_static(b"must-drop"),
        &context,
        &mut target_writers,
    );
    let mut recv_buf = [0_u8; 32];
    assert!(
        matches!(
            target_peer.try_recv(&mut recv_buf),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock
        ),
        "forward_udp_datagram must drop inbound datagrams when context.datagrams is None"
    );
}

#[tokio::test]
async fn c11_05_relay_session_with_zero_max_udp_flows_never_spawns_datagram_reader() {
    let (identity, security) = test_auth_and_security(true);
    let (mock_dg, _inbound_tx, _recv_entered_rx, _recv_dropped_rx) =
        TrackingMockDatagramChannel::new(Some(1200));

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let carrier = ServerCarrier::new(
        Box::new(server_reader),
        Box::new(server_writer),
        Some(Arc::clone(&mock_dg) as BoxedDatagramChannel),
    );
    let mut limits = test_relay_limits(4);
    limits.max_udp_flows = 0;
    let (_shut_tx, shut_rx) = watch::channel(false);
    let session_task = tokio::spawn(relay_session(
        carrier,
        identity,
        security,
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shut_rx,
        Arc::new(ServerMetrics::default()),
    ));

    // Exchange PING/PONG to confirm the session loop is actively running.
    write_frame(&mut client_writer, &control_frame(FrameType::Ping, 0))
        .await
        .unwrap();
    let pong = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("PONG must arrive")
    .unwrap();
    assert_eq!(pong.header.frame_type, FrameType::Pong);

    drop(client_writer);
    drop(client_reader);
    time::timeout(Duration::from_secs(2), session_task)
        .await
        .expect("relay_session must exit cleanly")
        .unwrap()
        .unwrap();
    assert_eq!(
        mock_dg.recv_calls.load(Ordering::SeqCst),
        0,
        "DatagramReader must never be spawned when max_udp_flows == 0"
    );
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn c11_05_peer_settings_with_udp_datagram_keeps_datagram_reader_active() {
    let (identity, security) = test_auth_and_security(true);
    let (mock_dg, inbound_tx, mut recv_entered_rx, recv_dropped_rx) =
        TrackingMockDatagramChannel::new(Some(1200));

    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_socket.local_addr().unwrap();
    let (echo_rx_tx, echo_rx_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        if let Ok((n, peer)) = echo_socket.recv_from(&mut buf).await {
            let _ = echo_rx_tx.send(buf[..n].to_vec());
            let _ = echo_socket.send_to(&buf[..n], peer).await;
        }
    });

    let (client_io, server_io) = tokio::io::duplex(16_384);
    let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let carrier = ServerCarrier::new(
        Box::new(server_reader),
        Box::new(server_writer),
        Some(Arc::clone(&mock_dg) as BoxedDatagramChannel),
    );
    let mut limits = test_relay_limits(4);
    limits.max_udp_flows = 4;
    limits.max_outbound_dials_per_session = 4;
    let (_shut_tx, shut_rx) = watch::channel(false);
    let session_task = tokio::spawn(relay_session(
        carrier,
        identity,
        security,
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shut_rx,
        Arc::new(ServerMetrics::default()),
    ));

    time::timeout(
        Duration::from_secs(2),
        recv_entered_rx.wait_for(|&entered| entered),
    )
    .await
    .expect("DatagramReader must start")
    .unwrap();

    // Client explicitly enables `SupportsUdpDatagram = 1`.
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, 65_536);
    settings.set(SettingKey::SupportsUdpDatagram, 1);
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);
    let mut settings_payload = BytesMut::new();
    settings.encode(&mut settings_payload).unwrap();
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).unwrap(),
    )
    .await
    .unwrap();

    write_frame(
        &mut client_writer,
        &udp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, echo_addr.port())),
    )
    .await
    .unwrap();
    let open_ack = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("UDP_OPEN ack must arrive")
    .unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::UdpData);
    assert!(open_ack.payload.is_empty());

    assert!(
        !*recv_dropped_rx.borrow(),
        "DatagramReader must stay alive when peer SETTINGS enables supports_udp_datagram"
    );

    // Send an inbound datagram over the mock channel and confirm it reaches the
    // UDP target and echoes back via `DatagramChannel::send`.
    let mut encoded = BytesMut::new();
    datagram::encode(1, b"dg-live", &mut encoded).unwrap();
    inbound_tx.send(encoded.freeze()).await.unwrap();
    let received_by_target = time::timeout(Duration::from_secs(2), echo_rx_rx)
        .await
        .expect("inbound datagram must reach UDP target")
        .unwrap();
    assert_eq!(received_by_target, b"dg-live");

    let send_deadline = time::Instant::now() + Duration::from_secs(2);
    loop {
        if !mock_dg.sent.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            time::Instant::now() < send_deadline,
            "outbound UDP echo must be sent over DatagramChannel"
        );
        tokio::task::yield_now().await;
    }
    let outbound = mock_dg.sent.lock().unwrap()[0].clone();
    let (dg_flow_id, dg_payload) = datagram::decode(outbound).unwrap();
    assert_eq!(dg_flow_id, 1);
    assert_eq!(dg_payload.as_ref(), b"dg-live");

    drop(client_writer);
    drop(client_reader);
    time::timeout(Duration::from_secs(2), session_task)
        .await
        .expect("relay_session must exit cleanly")
        .unwrap()
        .unwrap();
    let _ = time::timeout(Duration::from_secs(2), echo_task).await;
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn sr_01_udp_stream_fallback_uses_negotiated_max_frame_size_not_relay_buffer_size() {
    let (identity, security) = test_auth_and_security(true);
    let echo_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_socket.local_addr().unwrap();
    let (peer_addr_tx, peer_addr_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let (trigger_oversized_tx, trigger_oversized_rx) = tokio::sync::oneshot::channel::<()>();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 8192];
        if let Ok((n, peer)) = echo_socket.recv_from(&mut buf).await {
            let _ = peer_addr_tx.send(peer);
            let _ = echo_socket.send_to(&buf[..n], peer).await;
            if trigger_oversized_rx.await.is_ok() {
                // Send a 4097-byte datagram (> peer max_frame_size 4096) followed
                // by a sentinel 1400-byte datagram so we deterministically observe
                // the oversized drop without timing guesses.
                let oversized = vec![0xEE_u8; 4097];
                let _ = echo_socket.send_to(&oversized, peer).await;
                let sentinel = vec![0x5A_u8; 1400];
                let _ = echo_socket.send_to(&sentinel, peer).await;
            }
        }
    });

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (mut client_reader, mut client_writer) = tokio::io::split(client_io);
    let (server_reader, server_writer) = tokio::io::split(server_io);
    let carrier = ServerCarrier::new(Box::new(server_reader), Box::new(server_writer), None);
    let limits = RelayLimits::new(RelayLimitConfig {
        frame: FrameLimits {
            max_frame_size: 65_536,
        },
        peer_max_frame_size: Some(4096),
        peer_supports_udp_stream_fallback: true,
        max_streams: 4,
        max_udp_flows: 4,
        max_outbound_dials_per_session: 4,
        max_buffered_bytes_per_session: 65_536,
        max_buffered_bytes_per_flow: 16_384,
        target_connect_timeout: Some(Duration::from_secs(2)),
        tcp_half_close_timeout: None,
        carrier_write_timeout: Some(Duration::from_secs(2)),
        udp_flow_idle_timeout: None,
        session_task_shutdown_timeout: Some(Duration::from_secs(2)),
        post_drain_grace: None,
        relay_buffer_size: Some(1024),
        privacy_log: true,
        supports_padding: false,
        client_settings_pre_received: true,
    });
    // `data_frame_size` (TCP chunk read size) is clamped to `relay_buffer_size` (1024),
    // while `outbound_max_frame_size()` reflects negotiated `max_frame_size` (4096).
    assert_eq!(limits.data_frame_size, 1024);
    assert_eq!(limits.outbound_max_frame_size(), 4096);

    let (_shut_tx, shut_rx) = watch::channel(false);
    let session_task = tokio::spawn(relay_session(
        carrier,
        identity,
        security,
        limits,
        GlobalBufferControl::default(),
        GlobalFlowBudget::default(),
        None,
        shut_rx,
        Arc::new(ServerMetrics::default()),
    ));

    write_frame(
        &mut client_writer,
        &udp_open_frame(1, Target::Ipv4(Ipv4Addr::LOCALHOST, echo_addr.port())),
    )
    .await
    .unwrap();
    let open_ack = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_ack.header.frame_type, FrameType::UdpData);
    assert!(open_ack.payload.is_empty());

    // 1400-byte MTU-sized UDP payload exceeds `relay_buffer_size` (1024) but fits
    // within negotiated `max_frame_size` (4096) -> MUST NOT be dropped.
    let mtu_payload = vec![0xAB_u8; 1400];
    write_frame(
        &mut client_writer,
        &Frame::new(FrameType::UdpData, 0, 1, Bytes::from(mtu_payload.clone())).unwrap(),
    )
    .await
    .unwrap();
    let _ = time::timeout(Duration::from_secs(2), peer_addr_rx)
        .await
        .unwrap()
        .unwrap();
    let echoed = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("1400B UDP echo must arrive despite relay_buffer_size=1024")
    .unwrap();
    assert_eq!(echoed.header.frame_type, FrameType::UdpData);
    assert_eq!(echoed.payload.as_ref(), mtu_payload.as_slice());

    // 4097-byte payload exceeds peer `max_frame_size` (4096) -> must be dropped
    // while the immediately following 1400-byte sentinel arrives cleanly.
    trigger_oversized_tx.send(()).unwrap();
    let sentinel = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut client_reader, FrameLimits::default()),
    )
    .await
    .expect("sentinel UDP payload must arrive after oversized datagram drop")
    .unwrap();
    assert_eq!(sentinel.header.frame_type, FrameType::UdpData);
    assert_eq!(sentinel.payload.len(), 1400);
    assert!(sentinel.payload.iter().all(|&b| b == 0x5A));

    drop(client_writer);
    drop(client_reader);
    time::timeout(Duration::from_secs(2), session_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = time::timeout(Duration::from_secs(2), echo_task).await;
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn sr_02_aborted_flow_writes_do_not_increment_relay_bytes_or_activity() {
    use std::future::Future;
    use std::task::{Wake, Waker};
    use tokio::io::{AsyncRead, ReadBuf};

    use super::tasks::{
        TargetReadRelayError, UdpTargetRecv, relay_target_to_client_io,
        relay_udp_target_to_client_io,
    };

    struct FlagWake(Arc<AtomicBool>);

    impl Wake for FlagWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct WatchOnceReader {
        payload: Option<Vec<u8>>,
        eof_after_payload: bool,
        read_done_tx: watch::Sender<bool>,
    }

    impl AsyncRead for WatchOnceReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(payload) = self.payload.take() {
                buf.put_slice(&payload);
                let _ = self.read_done_tx.send(true);
                Poll::Ready(Ok(()))
            } else if self.eof_after_payload {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    struct WatchOnceDatagramRecv {
        payload: std::sync::Mutex<Option<Vec<u8>>>,
        recv_done_tx: watch::Sender<bool>,
    }

    impl UdpTargetRecv for WatchOnceDatagramRecv {
        fn poll_recv_datagram(
            &self,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let Some(payload) = self.payload.lock().unwrap().take() else {
                return Poll::Pending;
            };
            buf[..payload.len()].copy_from_slice(&payload);
            let _ = self.recv_done_tx.send(true);
            Poll::Ready(Ok(payload.len()))
        }
    }

    // 1a. TCP `relay_target_to_client_io` (both unshaped and shaped `supports_padding = true`):
    //     payload read completes deterministically via `watch::channel`, future parks inside
    //     `write_flow_frame[s]_locked` on the held `carrier_writer.inner` lock, then
    //     `flow_control.abort()` immediately wakes and completes the future WHILE `lock_guard`
    //     is still held -> 0 wire bytes, 0 relay_bytes_total, 0 Activity events.
    for supports_padding in [false, true] {
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shutdown = SessionShutdown::default();
        let metrics = Arc::new(ServerMetrics::default());
        let carrier_writer = CarrierWriter::new(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(2)),
        );
        let flow_control = TargetFlowControl::default();
        let (event_tx, mut event_rx) = mpsc::channel(8);
        let (read_done_tx, read_done_rx) = watch::channel(false);

        let lock_guard = carrier_writer.inner.lock().await;
        let reader = WatchOnceReader {
            payload: Some(b"discarded tcp bytes".to_vec()),
            eof_after_payload: false,
            read_done_tx,
        };
        let mut reader_fut = Box::pin(relay_target_to_client_io(
            1,
            reader,
            flow_control.clone(),
            &carrier_writer,
            &event_tx,
            &shutdown,
            1024,
            supports_padding,
        ));

        let woken = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(FlagWake(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);

        // Single poll delivers `WatchOnceReader`'s payload and parks inside
        // `write_flow_frame[s]_locked` waiting on the held `carrier_writer.inner` lock.
        assert!(
            reader_fut.as_mut().poll(&mut cx).is_pending(),
            "supports_padding={supports_padding}: relay_target_to_client_io must park on held carrier lock"
        );
        assert!(
            *read_done_rx.borrow(),
            "supports_padding={supports_padding}: mock reader must have delivered payload before parking"
        );
        assert!(
            !woken.load(Ordering::SeqCst),
            "supports_padding={supports_padding}: waker must remain quiet before abort"
        );

        // Abort while `lock_guard` is STILL HELD: must wake and return `Ok(())` immediately.
        flow_control.abort();
        assert!(
            woken.load(Ordering::SeqCst),
            "supports_padding={supports_padding}: abort must wake parked write path while lock_guard is still held"
        );
        assert!(
            matches!(reader_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "supports_padding={supports_padding}: aborted write path must complete immediately while lock_guard is still held"
        );
        assert!(
            writes.lock().unwrap().is_empty(),
            "supports_padding={supports_padding}: aborted TCP flow must emit 0 wire bytes"
        );
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "uncrowned_king_server_relay_bytes_total{protocol=\"tcp\",direction=\"target_to_client\"} 0\n"
            ),
            "supports_padding={supports_padding}: aborted TCP discard must not increment relay_bytes_total:\n{rendered}"
        );
        assert!(
            event_rx.try_recv().is_err(),
            "supports_padding={supports_padding}: aborted TCP discard must not emit FlowEvent::Activity"
        );
        drop(lock_guard);

        // 1b. Deterministic mid-batch abort in shaped TCP relay: a 1200B read
        //     (> FLOW_SHAPING_SPLIT_THRESHOLD) splits into 2–3 batches; aborting
        //     inside Batch 1's carrier write forces Batch 2..N to be discarded by
        //     `write_flow_frames_locked` returning `Ok(false)`. Recorded
        //     `relay_bytes_total` MUST match the exact `TCP_DATA` payload bytes
        //     written to the wire (strictly < 1200), never the full `read` size.
        if supports_padding {
            struct AbortAfterFirstWriteWriter {
                writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
                flow_control: TargetFlowControl,
            }

            impl AsyncWrite for AbortAfterFirstWriteWriter {
                fn poll_write(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    self.writes.lock().unwrap().push(buf.to_vec());
                    self.flow_control.abort();
                    Poll::Ready(Ok(buf.len()))
                }

                fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }

                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }

            let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
            let shutdown = SessionShutdown::default();
            let metrics = Arc::new(ServerMetrics::default());
            let flow_control = TargetFlowControl::default();
            let carrier_writer = CarrierWriter::new(
                Box::new(AbortAfterFirstWriteWriter {
                    writes: Arc::clone(&writes),
                    flow_control: flow_control.clone(),
                }),
                shutdown.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(2)),
            );
            let (event_tx, mut event_rx) = mpsc::channel(8);
            let (read_done_tx, _read_done_rx) = watch::channel(false);
            let reader = WatchOnceReader {
                payload: Some(vec![0xCD_u8; 1200]),
                eof_after_payload: true,
                read_done_tx,
            };

            relay_target_to_client_io(
                1,
                reader,
                flow_control,
                &carrier_writer,
                &event_tx,
                &shutdown,
                2048,
                true,
            )
            .await
            .unwrap();

            let frames = decode_recorded_frames(&writes).await;
            let written_tcp_bytes: usize = frames
                .iter()
                .filter(|f| f.header.frame_type == FrameType::TcpData)
                .map(|f| f.payload.len())
                .sum();
            assert!(
                written_tcp_bytes > 0 && written_tcp_bytes < 1200,
                "expected partial shaped batch write before abort, got {written_tcp_bytes}"
            );
            let rendered = metrics.render();
            assert!(
                rendered.contains(&format!(
                    "uncrowned_king_server_relay_bytes_total{{protocol=\"tcp\",direction=\"target_to_client\"}} {written_tcp_bytes}\n"
                )),
                "relay_bytes_total must equal actual wire payload bytes ({written_tcp_bytes}):\n{rendered}"
            );
            assert!(matches!(event_rx.try_recv(), Ok(FlowEvent::Activity)));

            // 1c. Shaped multi-batch partial failure: Batch 1 succeeds on the wire
            //     and Batch 2 fails with `CarrierWrite` -> Batch 1's actual payload
            //     bytes and `FlowEvent::Activity` MUST still be recorded immediately
            //     before returning `Err(TargetReadRelayError::CarrierWrite(_))`.
            {
                struct FailOnSecondWriteWriter {
                    writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
                    write_calls: Arc<AtomicUsize>,
                }

                impl AsyncWrite for FailOnSecondWriteWriter {
                    fn poll_write(
                        self: Pin<&mut Self>,
                        _cx: &mut Context<'_>,
                        buf: &[u8],
                    ) -> Poll<io::Result<usize>> {
                        if self.write_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            self.writes.lock().unwrap().push(buf.to_vec());
                            Poll::Ready(Ok(buf.len()))
                        } else {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "injected batch 2 carrier error",
                            )))
                        }
                    }

                    fn poll_flush(
                        self: Pin<&mut Self>,
                        _cx: &mut Context<'_>,
                    ) -> Poll<io::Result<()>> {
                        Poll::Ready(Ok(()))
                    }

                    fn poll_shutdown(
                        self: Pin<&mut Self>,
                        _cx: &mut Context<'_>,
                    ) -> Poll<io::Result<()>> {
                        Poll::Ready(Ok(()))
                    }
                }

                let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
                let shutdown = SessionShutdown::default();
                let metrics = Arc::new(ServerMetrics::default());
                let flow_control = TargetFlowControl::default();
                let carrier_writer = CarrierWriter::new(
                    Box::new(FailOnSecondWriteWriter {
                        writes: Arc::clone(&writes),
                        write_calls: Arc::new(AtomicUsize::new(0)),
                    }),
                    shutdown.clone(),
                    Arc::clone(&metrics),
                    Some(Duration::from_secs(2)),
                );
                let (event_tx, mut event_rx) = mpsc::channel(8);
                let (read_done_tx, _read_done_rx) = watch::channel(false);
                let reader = WatchOnceReader {
                    payload: Some(vec![0xEF_u8; 1200]),
                    eof_after_payload: true,
                    read_done_tx,
                };

                let err = relay_target_to_client_io(
                    1,
                    reader,
                    flow_control,
                    &carrier_writer,
                    &event_tx,
                    &shutdown,
                    2048,
                    true,
                )
                .await
                .expect_err(
                    "Batch 2 carrier failure must surface as TargetReadRelayError::CarrierWrite",
                );
                assert!(matches!(err, TargetReadRelayError::CarrierWrite(_)));

                let frames = decode_recorded_frames(&writes).await;
                let written_tcp_bytes: usize = frames
                    .iter()
                    .filter(|f| f.header.frame_type == FrameType::TcpData)
                    .map(|f| f.payload.len())
                    .sum();
                assert!(
                    written_tcp_bytes > 0 && written_tcp_bytes < 1200,
                    "expected Batch 1 wire bytes before Batch 2 error, got {written_tcp_bytes}"
                );
                let rendered = metrics.render();
                assert!(
                    rendered.contains(&format!(
                        "uncrowned_king_server_relay_bytes_total{{protocol=\"tcp\",direction=\"target_to_client\"}} {written_tcp_bytes}\n"
                    )),
                    "Batch 1 bytes ({written_tcp_bytes}) must not be dropped when Batch 2 errors:\n{rendered}"
                );
                assert!(matches!(event_rx.try_recv(), Ok(FlowEvent::Activity)));
            }
        }
    }

    // 2. UDP direct `emit_udp_to_client` and `relay_udp_target_to_client_io`:
    //    pre-aborted and mid-lock abort WHILE `lock_guard` is still held both
    //    return `UdpEmit::DiscardedAborted` / `Ok(())` with 0 wire bytes,
    //    0 relay_bytes_total, and 0 UdpActivity events.
    let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let shutdown = SessionShutdown::default();
    let metrics = Arc::new(ServerMetrics::default());
    let carrier_writer = CarrierWriter::new(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        shutdown.clone(),
        Arc::clone(&metrics),
        Some(Duration::from_secs(2)),
    );
    let (event_tx, mut event_rx) = mpsc::channel(8);

    // 2a. Pre-aborted `emit_udp_to_client`.
    let pre_aborted = TargetFlowControl::default();
    pre_aborted.abort();
    assert!(matches!(
        emit_udp_to_client(&carrier_writer, None, 3, b"x", 1024, true, &pre_aborted)
            .await
            .unwrap(),
        UdpEmit::DiscardedAborted
    ));

    // 2b. Direct `emit_udp_to_client` parked on held `lock_guard` -> abort wakes
    //     and returns `Ok(UdpEmit::DiscardedAborted)` while `lock_guard` is still held.
    {
        let flow_control = TargetFlowControl::default();
        let lock_guard = carrier_writer.inner.lock().await;
        let mut emit_fut = Box::pin(emit_udp_to_client(
            &carrier_writer,
            None,
            3,
            b"discarded direct udp",
            1024,
            true,
            &flow_control,
        ));
        let woken = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(FlagWake(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);

        assert!(emit_fut.as_mut().poll(&mut cx).is_pending());
        assert!(!woken.load(Ordering::SeqCst));
        flow_control.abort();
        assert!(woken.load(Ordering::SeqCst));
        assert!(matches!(
            emit_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(UdpEmit::DiscardedAborted))
        ));
        assert!(writes.lock().unwrap().is_empty());
        drop(lock_guard);
    }

    // 2c. Full `relay_udp_target_to_client_io`: deterministic datagram delivery via
    //     `watch::channel`, parked inside `emit_udp_to_client` on held `lock_guard`,
    //     then `flow_control.abort()` wakes and completes `Ok(())` WHILE `lock_guard`
    //     is still held with 0 wire bytes, 0 relay_bytes_total, 0 UdpActivity.
    {
        let flow_control = TargetFlowControl::default();
        let (recv_done_tx, recv_done_rx) = watch::channel(false);
        let mock_recv = WatchOnceDatagramRecv {
            payload: std::sync::Mutex::new(Some(b"discarded udp bytes".to_vec())),
            recv_done_tx,
        };
        let lock_guard = carrier_writer.inner.lock().await;
        let mut udp_fut = Box::pin(relay_udp_target_to_client_io(
            3,
            mock_recv,
            flow_control.clone(),
            &carrier_writer,
            None,
            &event_tx,
            &shutdown,
            1024,
            true,
        ));
        let woken = Arc::new(AtomicBool::new(false));
        let waker = Waker::from(Arc::new(FlagWake(Arc::clone(&woken))));
        let mut cx = Context::from_waker(&waker);

        assert!(
            udp_fut.as_mut().poll(&mut cx).is_pending(),
            "relay_udp_target_to_client_io must park inside emit_udp_to_client on held lock"
        );
        assert!(
            *recv_done_rx.borrow(),
            "mock UDP receiver must have delivered datagram before parking on carrier lock"
        );
        assert!(!woken.load(Ordering::SeqCst));

        flow_control.abort();
        assert!(
            woken.load(Ordering::SeqCst),
            "abort must wake UDP relay future while lock_guard is still held"
        );
        assert!(
            matches!(udp_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "aborted UDP relay must complete immediately while lock_guard is still held"
        );
        assert!(writes.lock().unwrap().is_empty());
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "uncrowned_king_server_relay_bytes_total{protocol=\"udp\",direction=\"target_to_client\"} 0\n"
            ),
            "aborted UDP discard must not increment relay_bytes_total:\n{rendered}"
        );
        assert!(
            event_rx.try_recv().is_err(),
            "aborted UDP discard must not emit FlowEvent::UdpActivity"
        );
        drop(lock_guard);
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn m_sr_01_half_close_timeout_and_target_eof_emit_single_tcp_close_normal() {
    use super::tasks::relay_target_to_client;

    let (identity, security) = c2_rust_01_test_identity_and_security();
    let (event_tx, _event_rx) = mpsc::channel(16);
    let shutdown = SessionShutdown::default();

    // Case 1: `TargetReader` claims EOF close first and parks on `carrier.inner.lock()`
    // (`EOF_CLOSE_SENDING`) while `HalfCloseDrainExpired(ClientToTarget)` fires ->
    // timeout returns `Ignored` (slot stays pinned), releasing lock lets `TargetReader`
    // emit the sole `TCP_CLOSE(NORMAL)`, and `ReadClosed` retires the slot.
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).await.unwrap();
        let (peer_stream, _) = listener.accept().await.unwrap();
        drop(peer_stream); // Immediate target EOF.
        let (target_reader, _target_writer) = client_stream.into_split();

        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let metrics = Arc::new(ServerMetrics::default());
        let carrier = CarrierWriter::new(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(2)),
        );
        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits: test_relay_limits(8),
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::default(),
            global_flows: GlobalFlowBudget::default(),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics,
            datagrams: None,
        };

        let mut flow = test_target_flow();
        flow.close_client_to_target();
        flow.mark_target_write_closed();
        let control = flow.control.clone();
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        let lock_guard = carrier.inner.lock().await;
        let cw = carrier.clone();
        let fc = control.clone();
        let tx = event_tx.clone();
        let sh = shutdown.clone();
        let eof_task = tokio::spawn(async move {
            relay_target_to_client(1, target_reader, fc, &cw, &tx, &sh, 1024, false).await
        });

        // Deterministically wait until `TargetReader` enters `EOF_CLOSE_SENDING`.
        let deadline = time::Instant::now() + Duration::from_secs(2);
        while !control.is_target_read_eof_close_in_flight() {
            assert!(
                time::Instant::now() < deadline,
                "timed out waiting for TargetReader to claim EOF_CLOSE_SENDING"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::Ignored
        );
        handle_half_close_drain_expired(
            1,
            TEST_FLOW_TOKEN,
            HalfCloseSide::ClientToTarget,
            &context,
            &mut table,
        )
        .await
        .unwrap();
        assert!(table.contains_key(&1));
        assert!(writes.lock().unwrap().is_empty());

        drop(lock_guard);
        time::timeout(Duration::from_secs(2), eof_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let mut tasks = SessionTasks::default();
        handle_target_read_closed(
            1,
            TEST_FLOW_TOKEN,
            Some(Duration::from_secs(5)),
            &event_tx,
            &shutdown,
            &mut table,
            &mut tasks,
        );
        assert!(!table.contains_key(&1));
        let frames = decode_recorded_frames(&writes).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header.frame_type, FrameType::TcpClose);
        assert_eq!(
            TcpClose::decode(&mut frames[0].payload.clone())
                .unwrap()
                .close_code,
            TCP_CLOSE_NORMAL
        );
    }

    // Case 2: `TargetReader` already finished writing `TCP_CLOSE(NORMAL)`
    // (`EOF_CLOSE_SENT`), then `HalfCloseDrainExpired(ClientToTarget)` fires
    // BEFORE `FlowEvent::ReadClosed` -> silently removes slot with 0 duplicate frames.
    {
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let metrics = Arc::new(ServerMetrics::default());
        let carrier = CarrierWriter::new(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(2)),
        );
        let context = RelaySessionContext {
            identity: identity.clone(),
            security: security.clone(),
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits: test_relay_limits(8),
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::default(),
            global_flows: GlobalFlowBudget::default(),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics,
            datagrams: None,
        };

        let mut flow = test_target_flow();
        flow.close_client_to_target();
        let control = flow.control.clone();
        assert!(control.try_begin_target_read_eof_close());
        // While `EOF_CLOSE_SENDING`, timeout must return `Ignored` and keep slot pinned.
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));
        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::Ignored
        );
        assert!(table.contains_key(&1));

        // Once `TargetReader` finishes writing (`EOF_CLOSE_SENT`), timeout must
        // atomically win `ACTIVE -> ABORTED`, return `RemoveSilent`, remove slot,
        // write 0 duplicate wire bytes, and block subsequent `try_abort_for_error()`.
        control.finish_target_read_eof_close();
        handle_half_close_drain_expired(
            1,
            TEST_FLOW_TOKEN,
            HalfCloseSide::ClientToTarget,
            &context,
            &mut table,
        )
        .await
        .unwrap();
        assert!(!table.contains_key(&1));
        assert!(writes.lock().unwrap().is_empty());
        assert!(
            !control.try_abort_for_error(),
            "AlreadySent winning try_abort() must prevent concurrent TargetWriter from entering SENDING_ERROR"
        );
    }

    // Case 2b: `AlreadySent` encountering an in-flight `SENDING_ERROR` (e.g.
    // `TargetWriter` won `try_abort_for_error()` before timeout fired) MUST
    // return `Ignored`, keep the slot pinned, and MUST NOT overwrite
    // `SENDING_ERROR -> ABORTED` until `finish_terminal_error()` completes.
    {
        let mut flow = test_target_flow();
        flow.close_client_to_target();
        let control = flow.control.clone();
        assert!(control.try_begin_target_read_eof_close());
        control.finish_target_read_eof_close();
        assert!(control.try_abort_for_error());
        assert!(control.is_sending_terminal_error());

        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::Ignored
        );
        assert!(
            table.contains_key(&1),
            "slot must stay pinned while TargetWriter is in SENDING_ERROR"
        );
        assert!(
            control.is_sending_terminal_error(),
            "AlreadySent must not clobber SENDING_ERROR to ABORTED"
        );

        // Once the terminal error write completes, timeout retires silently.
        control.finish_terminal_error();
        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::RemoveSilent
        );
    }

    // Case 3: `HalfCloseDrainExpired(ClientToTarget)` fires FIRST -> emits sole
    // `TCP_CLOSE(NORMAL)`, and subsequent `TargetReader` EOF sees claim taken
    // and emits 0 duplicate frames.
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_stream = TcpStream::connect(addr).await.unwrap();
        let (peer_stream, _) = listener.accept().await.unwrap();
        drop(peer_stream);
        let (target_reader, _target_writer) = client_stream.into_split();

        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let metrics = Arc::new(ServerMetrics::default());
        let carrier = CarrierWriter::new(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(2)),
        );
        let context = RelaySessionContext {
            identity,
            security,
            carrier_writer: &carrier,
            event_tx: &event_tx,
            limits: test_relay_limits(8),
            shutdown: shutdown.clone(),
            session_buffer: SessionBufferControl::default(),
            global_buffer: GlobalBufferControl::default(),
            global_flows: GlobalFlowBudget::default(),
            open_dial_limiter: OpenDialLimiter::new(4),
            dns_limiter: DnsLookupLimiter::new(4),
            flow_tokens: FlowTokenAllocator::default(),
            metrics,
            datagrams: None,
        };

        let mut flow = test_target_flow();
        flow.close_client_to_target();
        let control = flow.control.clone();
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        handle_half_close_drain_expired(
            1,
            TEST_FLOW_TOKEN,
            HalfCloseSide::ClientToTarget,
            &context,
            &mut table,
        )
        .await
        .unwrap();
        assert!(!table.contains_key(&1));

        // Even if `TargetReader` directly checks `try_begin_target_read_eof_close`
        // or runs `relay_target_to_client`, it cannot emit a second `TCP_CLOSE`.
        assert!(!control.try_begin_target_read_eof_close());
        relay_target_to_client(
            1,
            target_reader,
            control,
            &carrier,
            &event_tx,
            &shutdown,
            1024,
            false,
        )
        .await
        .unwrap();

        let frames = decode_recorded_frames(&writes).await;
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header.frame_type, FrameType::TcpClose);
        assert_eq!(
            TcpClose::decode(&mut frames[0].payload.clone())
                .unwrap()
                .close_code,
            TCP_CLOSE_NORMAL
        );
    }

    // Case 4: `TargetReadEofCloseGuard` drop/cancel safety — cancelling/dropping
    // `relay_target_to_client_io` while parked mid-await inside `send_flow_tcp_close`
    // (`EOF_CLOSE_SENDING`) MUST advance state to `EOF_CLOSE_SENT` so half-close
    // expiry does not remain permanently stranded in `InFlight`/`Ignored`.
    {
        use std::future::Future;
        use std::task::{Wake, Waker};
        use tokio::io::{AsyncRead, ReadBuf};

        use super::context::TargetReadEofCloseClaim;
        use super::tasks::relay_target_to_client_io;

        struct NoopWake;

        impl Wake for NoopWake {
            fn wake(self: Arc<Self>) {}
        }

        struct ImmediateEofReader;

        impl AsyncRead for ImmediateEofReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let metrics = Arc::new(ServerMetrics::default());
        let carrier = CarrierWriter::new(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            shutdown.clone(),
            Arc::clone(&metrics),
            Some(Duration::from_secs(2)),
        );

        let mut flow = test_target_flow();
        flow.close_client_to_target();
        let control = flow.control.clone();
        let mut table = FlowTable::new();
        table.insert(1, FlowSlot::Tcp(flow));

        let lock_guard = carrier.inner.lock().await;
        let mut eof_fut = Box::pin(relay_target_to_client_io(
            1,
            ImmediateEofReader,
            control.clone(),
            &carrier,
            &event_tx,
            &shutdown,
            1024,
            false,
        ));

        let waker = Waker::from(Arc::new(NoopWake));
        let mut cx = Context::from_waker(&waker);
        assert!(
            eof_fut.as_mut().poll(&mut cx).is_pending(),
            "EOF close write must park on held carrier lock"
        );
        assert!(control.is_target_read_eof_close_in_flight());
        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::Ignored
        );

        // Cancel/drop future mid-await: `TargetReadEofCloseGuard::drop` must
        // transition `EOF_CLOSE_SENDING -> EOF_CLOSE_SENT`.
        drop(eof_fut);
        assert!(
            !control.is_target_read_eof_close_in_flight(),
            "dropping TargetReadEofCloseGuard must clear EOF_CLOSE_SENDING"
        );
        assert_eq!(
            control.try_claim_target_read_eof_close_for_timeout(),
            TargetReadEofCloseClaim::AlreadySent
        );
        assert_eq!(
            expire_half_close_drain(
                1,
                TEST_FLOW_TOKEN,
                HalfCloseSide::ClientToTarget,
                &mut table
            ),
            HalfCloseDrainDecision::RemoveSilent
        );
        assert!(!control.try_abort_for_error());
        assert!(writes.lock().unwrap().is_empty());
        drop(lock_guard);
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn m_sr_02_target_writer_shutdown_tolerates_not_connected_and_propagates_other_errors() {
    use super::tasks::relay_client_to_target_io;

    struct ShutdownErrorWriter {
        shutdown_err_kind: io::ErrorKind,
        shutdown_calls: Arc<AtomicUsize>,
    }

    impl AsyncWrite for ShutdownErrorWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Err(io::Error::new(
                self.shutdown_err_kind,
                "injected target shutdown error",
            )))
        }
    }

    let (event_tx, _event_rx) = mpsc::channel(8);
    let metrics = ServerMetrics::default();

    // 1. `TargetCommand::Close` ignores `ErrorKind::NotConnected`.
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel(4);
        tx.send(TargetCommand::Close).await.unwrap();
        let fc = TargetFlowControl::default();
        let shutdown = SessionShutdown::default();
        relay_client_to_target_io(
            ShutdownErrorWriter {
                shutdown_err_kind: io::ErrorKind::NotConnected,
                shutdown_calls: Arc::clone(&calls),
            },
            rx,
            fc,
            &event_tx,
            &shutdown,
            &metrics,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect("TargetCommand::Close must tolerate NotConnected (ENOTCONN)");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // 2. `shutdown.closed()` drain path ignores `ErrorKind::NotConnected`.
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let (_tx, rx) = mpsc::channel(4);
        let fc = TargetFlowControl::default();
        fc.close();
        let shutdown = SessionShutdown::default();
        shutdown.close();
        relay_client_to_target_io(
            ShutdownErrorWriter {
                shutdown_err_kind: io::ErrorKind::NotConnected,
                shutdown_calls: Arc::clone(&calls),
            },
            rx,
            fc,
            &event_tx,
            &shutdown,
            &metrics,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect("shutdown drain path must tolerate NotConnected (ENOTCONN)");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // 3. Channel-closed exit path ignores `ErrorKind::NotConnected`.
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel(4);
        drop(tx);
        let fc = TargetFlowControl::default();
        fc.close();
        let shutdown = SessionShutdown::default();
        relay_client_to_target_io(
            ShutdownErrorWriter {
                shutdown_err_kind: io::ErrorKind::NotConnected,
                shutdown_calls: Arc::clone(&calls),
            },
            rx,
            fc,
            &event_tx,
            &shutdown,
            &metrics,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect("channel-closed exit path must tolerate NotConnected (ENOTCONN)");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // 4. Non-NotConnected shutdown errors (e.g. BrokenPipe) still propagate.
    {
        let calls = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel(4);
        tx.send(TargetCommand::Close).await.unwrap();
        let fc = TargetFlowControl::default();
        let shutdown = SessionShutdown::default();
        let err = relay_client_to_target_io(
            ShutdownErrorWriter {
                shutdown_err_kind: io::ErrorKind::BrokenPipe,
                shutdown_calls: Arc::clone(&calls),
            },
            rx,
            fc,
            &event_tx,
            &shutdown,
            &metrics,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect_err("non-NotConnected target shutdown errors must still propagate");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            err.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
