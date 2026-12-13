use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use super::carrier::*;
use super::context::*;
use super::listener::*;
use super::session_manager::*;
use super::tcp::*;
use super::udp::*;
use crate::{config::*, observability::*, socks5};
use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Notify, Semaphore, mpsc, watch},
    task::JoinSet,
    time,
};
use uk_proto::{varint::MAX_VARINT, *};

const FLOW_ID: u64 = 1;
const CONTROL_PEER_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn negotiated_settings_with_idle_timeout(idle_timeout_seconds: u64) -> NegotiatedSettings {
    NegotiatedSettings {
        max_frame_size: FrameLimits::default().max_frame_size,
        max_streams: 64,
        max_udp_flows: 64,
        supports_udp_datagram: false,
        supports_udp_stream_fallback: true,
        idle_timeout_seconds,
        supports_padding: false,
    }
}

fn minimal_config() -> ClientConfig {
    ClientConfig {
        server_addr: "127.0.0.1:443".to_owned(),
        server_addrs: None,
        server_name: "localhost".to_owned(),
        observability_listen: None,
        ca_cert_path: "missing-ca.pem".to_owned(),
        key_id: "client".to_owned(),
        secret: "0123456789abcdef0123456789abcdef".to_owned(),
        handshake_timeout_seconds: None,
        server_connect_retry_delay_millis: None,
        socks_handshake_timeout_seconds: None,
        tcp_open_timeout_seconds: None,
        udp_flow_idle_timeout_seconds: None,
        shutdown_timeout_seconds: None,
        max_pending_open_bytes: None,
        max_socks_connections: None,
        max_buffered_bytes_per_session: None,
        max_buffered_bytes_per_flow: None,
        max_carrier_sessions: None,
        relay_buffer_size: None,
        stealth: None,
        socks_auth: None,
        keep_health_session: None,
        max_session_lifetime_seconds: None,
    }
}

fn test_session_manager(config: ClientConfig) -> ClientSessionManager {
    ClientSessionManager::new(config, Arc::new(ClientMetrics::default()))
}

static NEXT_TEST_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Builds a session that is structurally complete but carries no live
/// carrier tasks, for exercising admission and teardown without a server.
fn test_session(max_streams: u64, max_udp_flows: u64) -> Arc<ClientSession> {
    let limits = FrameLimits::default();
    let (carrier_writer, _carrier_reader) = tokio::io::duplex(64);
    Arc::new(ClientSession {
        correlation_id: NEXT_TEST_SESSION_ID.fetch_add(1, Ordering::Relaxed),
        config_generation: 1,
        created_at: time::Instant::now(),
        established_failure_epoch: AtomicU64::new(0),
        stability_credited: AtomicBool::new(false),
        premature_failure_recorded: AtomicBool::new(false),
        writer: Arc::new(Mutex::new(Box::new(carrier_writer))),
        flows: Arc::new(Mutex::new(HashMap::new())),
        limits,
        data_frame_size: tcp_data_frame_size(limits, None),
        max_streams,
        max_udp_flows,
        admission: FlowAdmissionControl::new(max_streams, max_udp_flows),
        supports_udp_stream_fallback: true,
        supports_udp_datagram: false,
        supports_padding: false,
        datagrams: None,
        max_pending_open_bytes: 1024,
        max_buffered_bytes_per_session: 1024,
        max_buffered_bytes_per_flow: 1024,
        session_buffer: ClientSessionBufferControl::default(),
        open_timeout: None,
        task_shutdown_timeout: Some(Duration::from_millis(50)),
        tasks: Mutex::new(ClientSessionTasks::default()),
        shutdown: ClientSessionShutdown::default(),
        draining: AtomicBool::new(false),
        drain_notify: Arc::new(Notify::new()),
        health_session: AtomicBool::new(false),
        metrics: Arc::new(ClientMetrics::default()),
        metric_state: StdMutex::new(ClientSessionMetricState::Active),
        next_flow_id: AtomicU64::new(FIRST_CLIENT_FLOW_ID),
        next_ping_nonce: AtomicU64::new(0),
        outstanding_ping_nonce: AtomicU64::new(0),
        last_pong_nonce: AtomicU64::new(0),
        pong_notify: Notify::new(),
    })
}

/// Stands in for a server that never accepts another byte and never
/// completes a shutdown — a peer whose socket buffers are full, or a host
/// blackholing packets. `tokio::io::duplex` cannot model this because its
/// `poll_shutdown` completes immediately.
struct StallingWriter;

impl AsyncWrite for StallingWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// A session whose carrier never finishes closing.
fn test_session_with_stalled_carrier(
    task_shutdown_timeout: Option<Duration>,
) -> Arc<ClientSession> {
    let session = test_session(4, 4);
    let mut session = Arc::try_unwrap(session).ok().expect("sole owner");
    session.writer = Arc::new(Mutex::new(Box::new(StallingWriter)));
    session.task_shutdown_timeout = task_shutdown_timeout;
    Arc::new(session)
}

/// Closing must not hang on a server that cannot accept `close_notify`:
/// this runs from the listener's accept loop on config reload, and from
/// relay tasks when a draining session loses its last flow.
#[tokio::test]
async fn close_gives_up_on_a_carrier_that_never_finishes_closing() {
    let session = test_session_with_stalled_carrier(Some(Duration::from_millis(100)));

    tokio::time::timeout(Duration::from_secs(5), session.close())
        .await
        .expect("close must not block on an unresponsive carrier");

    assert!(session.is_closed());
}

/// Pruning a dead session must not be awaited on the flow-open path — two
/// of those call sites hold `connect_lock`, so one hung carrier would stall
/// every new SOCKS connection.
#[tokio::test]
async fn pruning_a_dead_session_does_not_block_the_flow_open_path() {
    let manager = test_session_manager(minimal_config());
    // No task-drain deadline and a task that never finishes, so this
    // session's teardown would block forever if it were awaited inline.
    let session = test_session_with_stalled_carrier(None);
    session
        .tasks
        .lock()
        .await
        .spawn(ClientSessionTaskKind::CarrierReader, async {
            std::future::pending::<()>().await;
        });
    // Mark it closed directly rather than via `close()`: with no drain
    // deadline `close()` would itself block on the stalled carrier, which
    // is the situation under test, not part of the setup.
    session.shutdown.close();
    assert!(session.is_closed());
    manager.pool.lock().await.push(session);

    let live = tokio::time::timeout(Duration::from_secs(5), manager.live_sessions())
        .await
        .expect("pruning must not await the stale session's teardown");

    assert!(live.is_empty(), "the closed session should be pruned");
}

fn boxed_io_error(kind: io::ErrorKind) -> AnyError {
    io::Error::new(kind, "test error").into()
}

fn expect_session_error(result: Result<Arc<ClientSession>, AnyError>) -> AnyError {
    match result {
        Ok(_) => panic!("session connect unexpectedly succeeded"),
        Err(err) => err,
    }
}

fn status_payload(code: ErrorCode) -> Bytes {
    let mut payload = BytesMut::new();
    ErrorPayload::new(code).encode(&mut payload).unwrap();
    payload.freeze()
}

fn error_frame_for(flow_id: u64, code: ErrorCode) -> Frame {
    Frame::new(FrameType::Error, 0, flow_id, status_payload(code)).unwrap()
}

fn error_frame(code: ErrorCode) -> Frame {
    error_frame_for(FLOW_ID, code)
}

fn data_frame(flow_id: u64, payload: Bytes) -> Frame {
    Frame::new(FrameType::TcpData, 0, flow_id, payload).unwrap()
}

fn close_frame(close_code: u16) -> Frame {
    let mut payload = BytesMut::new();
    TcpClose::new(close_code).encode(&mut payload).unwrap();
    Frame::new(FrameType::TcpClose, 0, FLOW_ID, payload.freeze()).unwrap()
}

fn udp_data_frame(flow_id: u64, payload: Bytes) -> Frame {
    Frame::new(FrameType::UdpData, 0, flow_id, payload).unwrap()
}

fn udp_close_frame(close_code: u16) -> Frame {
    let mut payload = BytesMut::new();
    UdpClose::new(close_code).encode(&mut payload).unwrap();
    Frame::new(FrameType::UdpClose, 0, FLOW_ID, payload.freeze()).unwrap()
}

fn control_frame(frame_type: FrameType, flow_id: u64) -> Frame {
    Frame::new(frame_type, 0, flow_id, Bytes::new()).unwrap()
}

fn route_test_flow_frame(
    frame: Frame,
    flows: &mut HashMap<u64, ClientFlowRoute>,
) -> (u64, FlowFrameRoute) {
    let (flow_id, _protocol, route) = route_flow_frame(
        frame,
        flows,
        ClientSessionBufferControl::default(),
        usize::MAX,
        usize::MAX,
    );
    (flow_id, route)
}

fn buffered_flow_frame(frame: Frame) -> BufferedFlowFrame {
    BufferedFlowFrame::new(
        frame,
        ClientFlowBufferControl::default(),
        ClientSessionBufferControl::default(),
        usize::MAX,
        usize::MAX,
    )
    .unwrap()
}

#[test]
fn reserve_flow_slot_allocates_route_when_capacity_is_available() {
    let mut flows = HashMap::new();
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (sender, _receiver) = mpsc::channel(1);

    assert_eq!(
        reserve_flow_slot(
            &mut flows,
            1,
            &next_flow_id,
            sender,
            FlowProtocol::Tcp,
            u64::MAX,
        )
        .unwrap(),
        Some(FIRST_CLIENT_FLOW_ID)
    );

    assert!(flows.contains_key(&FIRST_CLIENT_FLOW_ID));
    assert_eq!(
        next_flow_id.load(Ordering::Relaxed),
        FIRST_CLIENT_FLOW_ID + FLOW_ID_STEP
    );
}

#[test]
fn reserve_flow_slot_does_not_consume_id_when_stream_limit_is_full() {
    let mut flows = HashMap::new();
    let (existing_sender, _existing_receiver) = mpsc::channel(1);
    flows.insert(
        FLOW_ID,
        ClientFlowRoute::new(existing_sender, FlowProtocol::Tcp),
    );
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (sender, _receiver) = mpsc::channel(1);

    assert_eq!(
        reserve_flow_slot(
            &mut flows,
            1,
            &next_flow_id,
            sender,
            FlowProtocol::Tcp,
            u64::MAX,
        )
        .unwrap(),
        None
    );

    assert_eq!(flows.len(), 1);
    assert_eq!(next_flow_id.load(Ordering::Relaxed), FIRST_CLIENT_FLOW_ID);
}

#[test]
fn reserve_flow_slot_enforces_udp_flow_limit() {
    let mut flows = HashMap::new();
    let (existing_sender, _existing_receiver) = mpsc::channel(1);
    flows.insert(
        FLOW_ID,
        ClientFlowRoute::new(existing_sender, FlowProtocol::Udp),
    );
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (sender, _receiver) = mpsc::channel(1);

    assert_eq!(
        reserve_flow_slot(&mut flows, 8, &next_flow_id, sender, FlowProtocol::Udp, 1,).unwrap(),
        None
    );

    assert_eq!(flows.len(), 1);
    assert_eq!(next_flow_id.load(Ordering::Relaxed), FIRST_CLIENT_FLOW_ID);
}

#[test]
fn reserve_flow_slot_allows_tcp_when_udp_limit_is_full() {
    let mut flows = HashMap::new();
    let (existing_sender, _existing_receiver) = mpsc::channel(1);
    flows.insert(
        FLOW_ID,
        ClientFlowRoute::new(existing_sender, FlowProtocol::Udp),
    );
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (sender, _receiver) = mpsc::channel(1);

    assert_eq!(
        reserve_flow_slot(&mut flows, 8, &next_flow_id, sender, FlowProtocol::Tcp, 1,).unwrap(),
        Some(FIRST_CLIENT_FLOW_ID + FLOW_ID_STEP)
    );
}

#[test]
fn zero_udp_flow_limit_disables_client_udp_reservation() {
    let mut flows = HashMap::new();
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (sender, _receiver) = mpsc::channel(1);

    assert_eq!(
        reserve_flow_slot(&mut flows, 8, &next_flow_id, sender, FlowProtocol::Udp, 0,).unwrap(),
        None
    );

    assert!(flows.is_empty());
    assert_eq!(next_flow_id.load(Ordering::Relaxed), FIRST_CLIENT_FLOW_ID);
}

#[test]
fn routes_carrier_frame_to_existing_flow() {
    let (sender, mut receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));

    assert_eq!(
        route_test_flow_frame(
            data_frame(FLOW_ID, Bytes::from_static(b"hello")),
            &mut flows
        ),
        (FLOW_ID, FlowFrameRoute::Enqueued)
    );

    let frame = receiver.try_recv().unwrap().into_frame().unwrap();
    assert_eq!(frame.header.id, FLOW_ID);
    assert_eq!(frame.payload, Bytes::from_static(b"hello"));
    assert!(flows.contains_key(&FLOW_ID));
}

#[test]
fn rejects_udp_frame_for_tcp_flow_before_queueing() {
    let (sender, mut receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));

    assert_eq!(
        route_flow_frame(
            udp_data_frame(FLOW_ID, Bytes::from_static(b"wrong protocol")),
            &mut flows,
            ClientSessionBufferControl::default(),
            usize::MAX,
            usize::MAX,
        ),
        (
            FLOW_ID,
            Some(FlowProtocol::Tcp),
            FlowFrameRoute::ProtocolMismatch
        )
    );

    assert!(receiver.try_recv().is_err());
    assert!(!flows.contains_key(&FLOW_ID));
}

#[test]
fn rejects_tcp_frame_for_udp_flow_before_queueing() {
    let (sender, mut receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Udp));

    assert_eq!(
        route_flow_frame(
            data_frame(FLOW_ID, Bytes::from_static(b"wrong protocol")),
            &mut flows,
            ClientSessionBufferControl::default(),
            usize::MAX,
            usize::MAX,
        ),
        (
            FLOW_ID,
            Some(FlowProtocol::Udp),
            FlowFrameRoute::ProtocolMismatch
        )
    );

    assert!(receiver.try_recv().is_err());
    assert!(!flows.contains_key(&FLOW_ID));
}

#[test]
fn routes_flow_status_to_udp_flow() {
    let (sender, mut receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Udp));

    assert_eq!(
        route_test_flow_frame(error_frame(ErrorCode::Protocol), &mut flows),
        (FLOW_ID, FlowFrameRoute::Enqueued)
    );

    let frame = receiver.try_recv().unwrap().into_frame().unwrap();
    assert_eq!(frame.header.frame_type, FrameType::Error);
    assert!(flows.contains_key(&FLOW_ID));
}

#[test]
fn ignores_carrier_frame_for_unknown_flow() {
    let mut flows = HashMap::new();

    assert_eq!(
        route_test_flow_frame(data_frame(99, Bytes::from_static(b"late")), &mut flows),
        (99, FlowFrameRoute::UnknownFlow)
    );
    assert!(flows.is_empty());
}

#[test]
fn rejects_zero_id_carrier_flow_frame() {
    let mut flows = HashMap::new();

    assert_eq!(
        route_test_flow_frame(data_frame(0, Bytes::from_static(b"invalid")), &mut flows),
        (0, FlowFrameRoute::InvalidFlowId)
    );
    assert!(flows.is_empty());
}

#[test]
fn rejects_reserved_carrier_flow_frame() {
    let mut flows = HashMap::new();

    assert_eq!(
        route_test_flow_frame(data_frame(2, Bytes::from_static(b"reserved")), &mut flows),
        (2, FlowFrameRoute::InvalidFlowId)
    );
    assert!(flows.is_empty());
}

#[test]
fn removes_closed_flow_sender() {
    let (sender, receiver) = mpsc::channel(1);
    drop(receiver);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));

    assert_eq!(
        route_test_flow_frame(data_frame(FLOW_ID, Bytes::from_static(b"late")), &mut flows),
        (FLOW_ID, FlowFrameRoute::FlowClosed)
    );
    assert!(!flows.contains_key(&FLOW_ID));
}

#[test]
fn removes_full_flow_sender() {
    let (sender, mut receiver) = mpsc::channel(1);
    sender
        .try_send(buffered_flow_frame(data_frame(
            FLOW_ID,
            Bytes::from_static(b"queued"),
        )))
        .unwrap();
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));

    assert_eq!(
        route_test_flow_frame(
            data_frame(FLOW_ID, Bytes::from_static(b"overflow")),
            &mut flows
        ),
        (FLOW_ID, FlowFrameRoute::FlowQueueFull)
    );
    assert!(!flows.contains_key(&FLOW_ID));
    assert_eq!(
        receiver.try_recv().unwrap().into_frame().unwrap().payload,
        Bytes::from_static(b"queued")
    );
}

#[test]
fn removes_flow_when_flow_buffer_limit_is_exceeded() {
    let (sender, _receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));
    let session_buffer = ClientSessionBufferControl::default();

    assert_eq!(
        route_flow_frame(
            data_frame(FLOW_ID, Bytes::from_static(b"overflow")),
            &mut flows,
            session_buffer.clone(),
            4,
            usize::MAX,
        ),
        (
            FLOW_ID,
            Some(FlowProtocol::Tcp),
            FlowFrameRoute::FlowQueueFull
        )
    );

    assert!(!flows.contains_key(&FLOW_ID));
    assert_eq!(session_buffer.buffered_bytes(), 0);
}

#[test]
fn removes_flow_when_session_buffer_limit_is_exceeded() {
    let (sender, _receiver) = mpsc::channel(1);
    let mut flows = HashMap::new();
    flows.insert(FLOW_ID, ClientFlowRoute::new(sender, FlowProtocol::Tcp));
    let session_buffer = ClientSessionBufferControl::default();

    assert_eq!(
        route_flow_frame(
            data_frame(FLOW_ID, Bytes::from_static(b"overflow")),
            &mut flows,
            session_buffer.clone(),
            usize::MAX,
            4,
        ),
        (
            FLOW_ID,
            Some(FlowProtocol::Tcp),
            FlowFrameRoute::SessionQueueFull
        )
    );

    assert!(!flows.contains_key(&FLOW_ID));
    assert_eq!(session_buffer.buffered_bytes(), 0);
}

#[test]
fn buffered_flow_frame_releases_session_bytes_on_drop() {
    let flow_buffer = ClientFlowBufferControl::default();
    let session_buffer = ClientSessionBufferControl::default();
    let buffered = BufferedFlowFrame::new(
        data_frame(FLOW_ID, Bytes::from_static(b"queued")),
        flow_buffer.clone(),
        session_buffer.clone(),
        256,
        256,
    )
    .unwrap();

    assert_eq!(flow_buffer.buffered_bytes(), MIN_BUFFERED_FLOW_FRAME_CHARGE);
    assert_eq!(
        session_buffer.buffered_bytes(),
        MIN_BUFFERED_FLOW_FRAME_CHARGE
    );
    drop(buffered);
    assert_eq!(flow_buffer.buffered_bytes(), 0);
    assert_eq!(session_buffer.buffered_bytes(), 0);
}

#[test]
fn buffered_flow_frame_releases_session_bytes_on_into_frame() {
    let flow_buffer = ClientFlowBufferControl::default();
    let session_buffer = ClientSessionBufferControl::default();
    let buffered = BufferedFlowFrame::new(
        data_frame(FLOW_ID, Bytes::from_static(b"queued")),
        flow_buffer.clone(),
        session_buffer.clone(),
        256,
        256,
    )
    .unwrap();

    let frame = buffered.into_frame().unwrap();

    assert_eq!(frame.payload, Bytes::from_static(b"queued"));
    assert_eq!(flow_buffer.buffered_bytes(), 0);
    assert_eq!(session_buffer.buffered_bytes(), 0);
}

#[test]
fn buffered_flow_frame_missing_inner_frame_returns_error_after_release() {
    let flow_buffer = ClientFlowBufferControl::default();
    let session_buffer = ClientSessionBufferControl::default();
    let mut buffered = BufferedFlowFrame::new(
        data_frame(FLOW_ID, Bytes::from_static(b"queued")),
        flow_buffer.clone(),
        session_buffer.clone(),
        256,
        256,
    )
    .unwrap();

    let removed = buffered.frame.take();
    assert!(removed.is_some());
    assert_eq!(flow_buffer.buffered_bytes(), MIN_BUFFERED_FLOW_FRAME_CHARGE);
    assert_eq!(
        session_buffer.buffered_bytes(),
        MIN_BUFFERED_FLOW_FRAME_CHARGE
    );

    let error = buffered.into_frame().unwrap_err();

    assert_eq!(error.to_string(), "buffered frame missing");
    assert_eq!(flow_buffer.buffered_bytes(), 0);
    assert_eq!(session_buffer.buffered_bytes(), 0);
}

#[test]
fn decodes_open_ack() {
    let frame = Frame::new(FrameType::TcpData, 0, FLOW_ID, Bytes::new()).unwrap();

    assert_eq!(decode_open_response(frame).unwrap(), OpenResponse::Accepted);
}

#[test]
fn decodes_udp_open_ack() {
    let frame = udp_data_frame(FLOW_ID, Bytes::new());

    assert_eq!(
        decode_udp_open_response(frame).unwrap(),
        OpenResponse::Accepted
    );
}

#[test]
fn decodes_policy_denied_open_response() {
    let frame = Frame::new(
        FrameType::PolicyDenied,
        0,
        FLOW_ID,
        status_payload(ErrorCode::PolicyDenied),
    )
    .unwrap();

    assert_eq!(
        decode_open_response(frame).unwrap(),
        OpenResponse::Rejected(socks5::Reply::NotAllowed)
    );
}

#[test]
fn decodes_resource_limit_open_response() {
    let frame = Frame::new(
        FrameType::ResourceLimit,
        0,
        FLOW_ID,
        status_payload(ErrorCode::ResourceLimit),
    )
    .unwrap();

    assert_eq!(
        decode_open_response(frame).unwrap(),
        OpenResponse::Rejected(socks5::Reply::GeneralFailure)
    );
}

#[test]
fn maps_error_open_response_codes_to_socks_replies() {
    let cases = [
        (ErrorCode::UnsupportedVersion, socks5::Reply::GeneralFailure),
        (ErrorCode::UnsupportedFlag, socks5::Reply::GeneralFailure),
        (ErrorCode::OversizedFrame, socks5::Reply::GeneralFailure),
        (ErrorCode::TruncatedFrame, socks5::Reply::GeneralFailure),
        (ErrorCode::InvalidTarget, socks5::Reply::HostUnreachable),
        (ErrorCode::AuthFailed, socks5::Reply::GeneralFailure),
        (ErrorCode::PolicyDenied, socks5::Reply::NotAllowed),
        (ErrorCode::ResourceLimit, socks5::Reply::GeneralFailure),
        (ErrorCode::Protocol, socks5::Reply::GeneralFailure),
        (ErrorCode::TargetUnavailable, socks5::Reply::HostUnreachable),
        (ErrorCode::TargetTimeout, socks5::Reply::HostUnreachable),
    ];

    for (code, expected_reply) in cases {
        assert_eq!(
            decode_open_response(error_frame(code)).unwrap(),
            OpenResponse::Rejected(expected_reply),
            "error code {code:?}"
        );
    }
}

#[test]
fn accepts_matching_flow_status_payloads() {
    assert!(validate_flow_status(FrameType::Error, status_payload(ErrorCode::Protocol)).is_ok());
    assert!(
        validate_flow_status(
            FrameType::PolicyDenied,
            status_payload(ErrorCode::PolicyDenied)
        )
        .is_ok()
    );
    assert!(
        validate_flow_status(
            FrameType::ResourceLimit,
            status_payload(ErrorCode::ResourceLimit)
        )
        .is_ok()
    );
}

#[test]
fn status_frame_encodes_flow_resource_limit() {
    let frame = status_frame(FrameType::ResourceLimit, FLOW_ID, ErrorCode::ResourceLimit).unwrap();

    assert_eq!(frame.header.frame_type, FrameType::ResourceLimit);
    assert_eq!(frame.header.id, FLOW_ID);
    let mut payload = frame.payload;
    assert_eq!(
        ErrorPayload::decode(&mut payload).unwrap().code,
        ErrorCode::ResourceLimit
    );
}

#[test]
fn status_frame_encodes_connection_error() {
    let frame = status_frame(FrameType::Error, 0, ErrorCode::Protocol).unwrap();

    assert_eq!(frame.header.frame_type, FrameType::Error);
    assert_eq!(frame.header.id, 0);
    let mut payload = frame.payload;
    assert_eq!(
        ErrorPayload::decode(&mut payload).unwrap().code,
        ErrorCode::Protocol
    );
}

#[test]
fn rejects_mismatched_flow_status_payloads() {
    assert!(
        validate_flow_status(
            FrameType::PolicyDenied,
            status_payload(ErrorCode::ResourceLimit)
        )
        .is_err()
    );
    assert!(
        validate_flow_status(
            FrameType::ResourceLimit,
            status_payload(ErrorCode::PolicyDenied)
        )
        .is_err()
    );
}

#[test]
fn rejects_unexpected_flow_status_frame_type() {
    assert!(validate_flow_status(FrameType::TcpData, Bytes::new()).is_err());
}

#[test]
fn rejects_malformed_flow_status_payload() {
    assert!(validate_flow_status(FrameType::Error, Bytes::new()).is_err());
    assert!(validate_flow_status(FrameType::PolicyDenied, Bytes::new()).is_err());
    assert!(validate_flow_status(FrameType::ResourceLimit, Bytes::new()).is_err());
}

#[test]
fn validates_server_flow_frames_before_routing() {
    assert!(validate_server_flow_frame(&data_frame(FLOW_ID, Bytes::new())).is_ok());
    assert!(validate_server_flow_frame(&close_frame(TCP_CLOSE_NORMAL)).is_ok());
    assert!(validate_server_flow_frame(&udp_data_frame(FLOW_ID, Bytes::new())).is_ok());
    assert!(validate_server_flow_frame(&udp_close_frame(UDP_CLOSE_NORMAL)).is_ok());
    assert!(validate_server_flow_frame(&error_frame(ErrorCode::Protocol)).is_ok());
}

#[test]
fn rejects_malformed_server_flow_frames_before_routing() {
    let malformed_close = Frame::new(FrameType::TcpClose, 0, FLOW_ID, Bytes::new()).unwrap();
    let malformed_udp_close = Frame::new(FrameType::UdpClose, 0, FLOW_ID, Bytes::new()).unwrap();
    let malformed_status = Frame::new(FrameType::Error, 0, FLOW_ID, Bytes::new()).unwrap();
    let mismatched_policy_denied = Frame::new(
        FrameType::PolicyDenied,
        0,
        FLOW_ID,
        status_payload(ErrorCode::ResourceLimit),
    )
    .unwrap();

    assert!(validate_server_flow_frame(&malformed_close).is_err());
    assert!(validate_server_flow_frame(&malformed_udp_close).is_err());
    assert!(validate_server_flow_frame(&malformed_status).is_err());
    assert!(validate_server_flow_frame(&mismatched_policy_denied).is_err());
}

#[test]
fn classifies_connection_error_frames() {
    assert!(is_connection_error_frame(&error_frame_for(
        0,
        ErrorCode::Protocol
    )));
    assert!(!is_connection_error_frame(&error_frame(
        ErrorCode::Protocol
    )));
    assert!(!is_connection_error_frame(
        &Frame::new(
            FrameType::PolicyDenied,
            0,
            0,
            status_payload(ErrorCode::PolicyDenied)
        )
        .unwrap()
    ));
}

#[test]
fn decodes_tcp_close_open_response_as_connection_refused() {
    assert_eq!(
        decode_open_response(close_frame(TCP_CLOSE_NORMAL)).unwrap(),
        OpenResponse::Rejected(socks5::Reply::ConnectionRefused)
    );
}

#[test]
fn decodes_udp_close_open_response_as_connection_refused() {
    assert_eq!(
        decode_udp_open_response(udp_close_frame(UDP_CLOSE_NORMAL)).unwrap(),
        OpenResponse::Rejected(socks5::Reply::ConnectionRefused)
    );
}

#[test]
fn maps_tcp_close_error_open_response_to_general_failure() {
    assert_eq!(
        decode_open_response(close_frame(TCP_CLOSE_ERROR)).unwrap(),
        OpenResponse::Rejected(socks5::Reply::GeneralFailure)
    );
}

#[test]
fn rejects_policy_denied_with_wrong_error_code() {
    let frame = Frame::new(
        FrameType::PolicyDenied,
        0,
        FLOW_ID,
        status_payload(ErrorCode::Protocol),
    )
    .unwrap();

    assert!(decode_open_response(frame).is_err());
}

#[test]
fn rejects_resource_limit_with_wrong_error_code() {
    let frame = Frame::new(
        FrameType::ResourceLimit,
        0,
        FLOW_ID,
        status_payload(ErrorCode::PolicyDenied),
    )
    .unwrap();

    assert!(decode_open_response(frame).is_err());
}

#[test]
fn rejects_non_empty_tcp_data_as_open_ack() {
    let frame = Frame::new(
        FrameType::TcpData,
        0,
        FLOW_ID,
        Bytes::from_static(b"early data"),
    )
    .unwrap();

    assert!(decode_open_response(frame).is_err());
}

#[test]
fn rejects_non_empty_udp_data_as_open_ack() {
    let frame = udp_data_frame(FLOW_ID, Bytes::from_static(b"early data"));

    assert!(decode_udp_open_response(frame).is_err());
}

#[test]
fn rejects_unexpected_open_response_frame() {
    let frame = Frame::new(FrameType::Ping, 0, FLOW_ID, Bytes::new()).unwrap();

    assert!(decode_open_response(frame).is_err());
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
        validate_session_control_frame(&control_frame(FrameType::Ping, FLOW_ID), FrameType::Ping)
            .is_err()
    );
    assert!(
        validate_session_control_frame(&control_frame(FrameType::Pong, FLOW_ID), FrameType::Pong)
            .is_err()
    );
}

#[test]
fn rejects_invalid_socks_listen_endpoint() {
    assert!(validate_host_port_endpoint("socks listen", "127.0.0.1").is_err());
    assert!(validate_host_port_endpoint("socks listen", "127.0.0.1:0").is_err());
    assert!(validate_host_port_endpoint("socks listen", "::1:1080").is_err());
    assert!(validate_host_port_endpoint("socks listen", "tls://127.0.0.1:1080").is_err());
    assert!(validate_host_port_endpoint("socks listen", "quic://127.0.0.1:1080").is_err());
}

#[test]
fn udp_association_bind_addr_uses_tcp_local_ip_with_ephemeral_port() {
    let bind_addr = udp_association_bind_addr(SocketAddr::from(([127, 0, 0, 1], 1080)));

    assert_eq!(bind_addr, SocketAddr::from(([127, 0, 0, 1], 0)));
}

#[test]
fn udp_client_endpoint_learns_unspecified_peer() {
    let first_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let second_peer = SocketAddr::from(([127, 0, 0, 1], 41001));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
    );

    assert!(endpoint.accepts(first_peer));
    assert_eq!(endpoint.learned(), Some(first_peer));
    assert!(endpoint.accepts(first_peer));
    assert!(!endpoint.accepts(second_peer));
}

#[test]
fn udp_client_endpoint_ignores_peer_that_misses_declared_port() {
    let expected_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let wrong_peer = SocketAddr::from(([127, 0, 0, 1], 41001));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv4(std::net::Ipv4Addr::LOCALHOST, expected_peer.port()),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(wrong_peer));
    assert_eq!(endpoint.learned(), None);
    assert!(endpoint.accepts(expected_peer));
    assert_eq!(endpoint.learned(), Some(expected_peer));
}

#[test]
fn udp_client_endpoint_matches_declared_domain_port() {
    let expected_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let wrong_peer = SocketAddr::from(([127, 0, 0, 1], 41001));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Domain("client.local".to_owned(), 41000),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(wrong_peer));
    assert!(endpoint.accepts(expected_peer));
}

#[test]
fn udp_client_endpoint_rejects_foreign_source_for_unspecified_request() {
    // RFC 1928 lets the client advertise all zeros, but the association
    // socket is bound to the SOCKS listener's IP, so only the host that
    // opened the control connection may claim it.
    let foreign_peer = SocketAddr::from(([192, 0, 2, 10], 41000));
    let client_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(foreign_peer));
    assert_eq!(endpoint.learned(), None);
    assert!(endpoint.accepts(client_peer));
    assert_eq!(endpoint.learned(), Some(client_peer));
}

#[test]
fn udp_client_endpoint_rejects_foreign_source_for_unspecified_ipv6_request() {
    let foreign_peer = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 41000));
    let client_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv6(std::net::Ipv6Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(foreign_peer));
    assert!(endpoint.accepts(client_peer));
}

#[test]
fn udp_client_endpoint_rejects_foreign_source_for_domain_request() {
    // The domain form names the client but says nothing checkable about the
    // datagram source, so it falls back to the control connection's IP.
    let foreign_peer = SocketAddr::from(([192, 0, 2, 10], 41000));
    let client_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Domain("client.local".to_owned(), 0),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(foreign_peer));
    assert!(endpoint.accepts(client_peer));
}

#[test]
fn udp_client_endpoint_still_honours_an_explicit_client_address() {
    let declared_peer = SocketAddr::from(([203, 0, 113, 5], 41000));
    let control_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv4(std::net::Ipv4Addr::new(203, 0, 113, 5), 0),
        CONTROL_PEER_IP,
    );

    assert!(!endpoint.accepts(control_peer));
    assert!(endpoint.accepts(declared_peer));
}

#[test]
fn udp_client_endpoint_matches_an_ipv4_mapped_control_peer() {
    let client_peer = SocketAddr::from(([127, 0, 0, 1], 41000));
    let mapped_control_ip = IpAddr::V6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let mut endpoint = UdpClientEndpoint::new(
        socks5::SocksEndpoint::Ipv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
        mapped_control_ip,
    );

    assert!(endpoint.accepts(client_peer));
}

#[test]
fn classifies_clean_socks_disconnects() {
    assert!(is_clean_socks_disconnect(&boxed_io_error(
        io::ErrorKind::UnexpectedEof
    )));
    assert!(is_clean_socks_disconnect(&boxed_io_error(
        io::ErrorKind::ConnectionReset
    )));
    assert!(is_clean_socks_disconnect(&boxed_io_error(
        io::ErrorKind::BrokenPipe
    )));
    assert!(is_clean_socks_disconnect(&boxed_io_error(
        io::ErrorKind::NotConnected
    )));
    assert!(!is_clean_socks_disconnect(&boxed_io_error(
        io::ErrorKind::InvalidData
    )));
}

#[tokio::test]
async fn carrier_write_is_refused_once_the_session_is_closing() {
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    let shutdown = ClientSessionShutdown::default();
    shutdown.close();
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from_static(b"abc")).unwrap();

    let err = write_frame_or_shutdown(&mut writer, &frame, &shutdown, None)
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
    let shutdown = ClientSessionShutdown::default();
    let shutdown_handle = shutdown.clone();
    let payload = vec![0xaa_u8; 1024];
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from(payload.clone())).unwrap();
    let encoded_len = frame.encode().unwrap().len();

    let write_task =
        tokio::spawn(
            async move { write_frame_or_shutdown(&mut writer, &frame, &shutdown, None).await },
        );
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

#[tokio::test]
async fn carrier_write_times_out_when_stalled() {
    let (mut writer, _reader) = tokio::io::duplex(1);
    let shutdown = ClientSessionShutdown::default();
    let payload = vec![0xbb_u8; 1024];
    let frame = Frame::new(FrameType::TcpData, 0, 1, Bytes::from(payload)).unwrap();

    let err = write_frame_or_shutdown(
        &mut writer,
        &frame,
        &shutdown,
        Some(Duration::from_millis(50)),
    )
    .await
    .unwrap_err();

    let io_error = err.downcast_ref::<io::Error>().unwrap();
    assert_eq!(io_error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn client_session_tasks_reap_completed_tasks() {
    let mut tasks = ClientSessionTasks::default();

    tasks.spawn(ClientSessionTaskKind::Keepalive, async {});
    tokio::time::timeout(Duration::from_secs(1), tasks.join_next())
        .await
        .expect("completed client session task should be reaped");

    assert!(tasks.is_empty());
    assert!(tasks.kinds.is_empty());
}

#[tokio::test]
async fn client_session_task_drain_aborts_pending_tasks_after_timeout() {
    let mut tasks = ClientSessionTasks::default();

    tasks.spawn(ClientSessionTaskKind::CarrierReader, async {
        std::future::pending::<()>().await;
    });
    drain_client_session_tasks(&mut tasks, Some(Duration::from_millis(10))).await;

    assert!(tasks.is_empty());
    assert!(tasks.kinds.is_empty());
}

#[tokio::test]
async fn socks_shutdown_timeout_aborts_pending_connection_tasks() {
    let mut connections = JoinSet::new();
    connections.spawn(std::future::pending::<()>());

    tokio::time::timeout(
        Duration::from_secs(1),
        drain_socks_tasks(&mut connections, Some(Duration::from_millis(10))),
    )
    .await
    .unwrap();

    assert!(connections.is_empty());
}

#[tokio::test]
async fn socks_shutdown_drain_waits_for_completed_connection_tasks() {
    let mut connections = JoinSet::new();
    connections.spawn(async {});

    drain_socks_tasks(&mut connections, Some(Duration::from_secs(1))).await;

    assert!(connections.is_empty());
}

#[tokio::test]
async fn udp_target_queue_drops_datagrams_and_counts_metric_when_full() {
    let metrics = Arc::new(ClientMetrics::default());
    // A receiver that never drains models a stalled open or carrier write.
    let (tx, rx) = mpsc::channel(1);
    let stalled = tokio::spawn(async move {
        std::future::pending::<()>().await;
        drop(rx);
    });
    // Ensure the spawned task is actually polled and parked while keeping `rx`
    // open (not closed), so the test does not depend on single-threaded spawn order.
    tokio::task::yield_now().await;
    let target = Target::Domain("slow.example".to_owned(), 53);

    assert!(try_enqueue_datagram(
        &tx,
        &target,
        Bytes::from_static(b"first"),
        &metrics
    ));
    assert!(
        !try_enqueue_datagram(&tx, &target, Bytes::from_static(b"second"), &metrics),
        "queue of depth 1 must refuse the second datagram"
    );
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_udp_association_queue_full_total 1\n")
    );
    drop(tx);
    stalled.abort();
    let _ = stalled.await;
}

#[tokio::test]
async fn udp_association_enqueue_returns_without_awaiting_stalled_workers() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let metrics = Arc::new(ClientMetrics::default());
    let mut association = UdpAssociation::new(
        socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        metrics,
    );
    // Pretend a worker for one target exists but never drains its queue.
    let (stalled_tx, stalled_rx) = mpsc::channel(1);
    let stalled = tokio::spawn(async move {
        std::future::pending::<()>().await;
        drop(stalled_rx);
    });
    tokio::task::yield_now().await;
    let slow_target = Target::Domain("slow.example".to_owned(), 53);
    association.senders.insert(slow_target.clone(), stalled_tx);

    // Enqueue to the stalled target must complete immediately: the queue
    // accepts or drops synchronously, so the association's receive loop can
    // never be held up by worker progress.
    association.enqueue_datagram(
        &slow_target,
        Bytes::from_static(b"first"),
        &Arc::new(test_session_manager(minimal_config())),
    );
    association.enqueue_datagram(
        &slow_target,
        Bytes::from_static(b"second"),
        &Arc::new(test_session_manager(minimal_config())),
    );
    assert!(
        association
            .metrics
            .render()
            .contains("uncrowned_king_client_udp_association_queue_full_total 1\n"),
        "the overflowing datagram must be counted as dropped"
    );

    stalled.abort();
    let _ = stalled.await;
}

#[tokio::test]
async fn udp_idle_interval_first_tick_does_not_fire_immediately() {
    let mut interval = udp_idle_interval(Some(Duration::from_secs(1)));

    // A pending first tick leaves the worker free to process its queued first
    // datagram; an immediate one could win the select! race and end the worker
    // before it ever sends anything.
    assert!(
        time::timeout(
            Duration::from_millis(100),
            tick_udp_idle_interval(&mut interval),
        )
        .await
        .is_err(),
        "first idle tick must be one period away, not immediate"
    );
}

#[tokio::test]
async fn udp_association_replaces_dead_target_worker() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let metrics = Arc::new(ClientMetrics::default());
    let mut association = UdpAssociation::new(
        socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&metrics),
    );
    // A worker that has already exited: its queue feed is closed.
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    let target = Target::Domain("respawn.example".to_owned(), 53);
    association.senders.insert(target.clone(), dead_tx);

    association.enqueue_datagram(
        &target,
        Bytes::from_static(b"payload"),
        &Arc::new(test_session_manager(minimal_config())),
    );

    // The dead feed must be evicted (no learned client endpoint here, so no
    // replacement worker can spawn yet); a later datagram with a learned
    // endpoint would then spawn one instead of writing into the dead channel.
    assert!(
        !association.senders.contains_key(&target),
        "closed sender must be evicted so the target is not blackholed"
    );
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_udp_association_queue_full_total 0\n"),
        "a closed worker is a respawn, not a queue-full drop"
    );
}

#[test]
fn allocates_client_flow_ids_up_to_varint_limit() {
    let next_flow_id = AtomicU64::new(MAX_VARINT - FLOW_ID_STEP);

    assert_eq!(
        allocate_client_flow_id(&next_flow_id),
        Some(MAX_VARINT - FLOW_ID_STEP)
    );
    assert_eq!(allocate_client_flow_id(&next_flow_id), Some(MAX_VARINT));
    assert_eq!(allocate_client_flow_id(&next_flow_id), None);
}

#[test]
fn allocates_nonzero_keepalive_nonces() {
    let counter = AtomicU64::new(0);

    assert_eq!(next_keepalive_nonce(&counter), Some(1));
    assert_eq!(next_keepalive_nonce(&counter), Some(2));
}

#[test]
fn keepalive_nonce_exhaustion_does_not_wrap() {
    let counter = AtomicU64::new(u64::MAX - 1);

    assert_eq!(next_keepalive_nonce(&counter), Some(u64::MAX));
    assert_eq!(next_keepalive_nonce(&counter), None);
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
}

#[test]
fn decodes_keepalive_nonce_payloads() {
    let payload = keepalive_nonce_payload(42);

    assert!(payload.len() >= 24 && payload.len() <= 256);
    assert_eq!(decode_keepalive_nonce(&payload), Some(42));
    assert_eq!(decode_keepalive_nonce(&Bytes::new()), None);
    assert_eq!(
        decode_keepalive_nonce(&Bytes::from_static(b"short7!")),
        None
    );
    assert_eq!(decode_keepalive_nonce(&Bytes::from(vec![0_u8; 257])), None);
}

#[test]
fn records_only_the_outstanding_keepalive_pong() {
    let outstanding = AtomicU64::new(42);
    let last_pong = AtomicU64::new(0);

    assert_eq!(
        record_matching_pong(&outstanding, &last_pong, &keepalive_nonce_payload(42)),
        KeepalivePong::Matched(42)
    );
    assert_eq!(last_pong.load(Ordering::SeqCst), 42);
}

#[test]
fn stale_keepalive_pong_cannot_overwrite_a_match() {
    let outstanding = AtomicU64::new(42);
    let last_pong = AtomicU64::new(42);

    assert_eq!(
        record_matching_pong(&outstanding, &last_pong, &keepalive_nonce_payload(41)),
        KeepalivePong::Unexpected {
            nonce: 41,
            expected_nonce: 42
        }
    );
    assert_eq!(last_pong.load(Ordering::SeqCst), 42);
}

#[test]
fn unsolicited_keepalive_pong_is_ignored() {
    let outstanding = AtomicU64::new(0);
    let last_pong = AtomicU64::new(0);

    assert_eq!(
        record_matching_pong(&outstanding, &last_pong, &keepalive_nonce_payload(1)),
        KeepalivePong::Unexpected {
            nonce: 1,
            expected_nonce: 0
        }
    );
    assert_eq!(last_pong.load(Ordering::SeqCst), 0);
}

#[test]
fn stops_allocating_unrepresentable_client_flow_ids() {
    let next_flow_id = AtomicU64::new(MAX_VARINT + FLOW_ID_STEP);

    assert_eq!(allocate_client_flow_id(&next_flow_id), None);
}

#[tokio::test]
async fn socks_listener_rejects_invalid_backing_config_before_bind() {
    // Bind an already-occupied loopback port so attempting `TcpListener::bind`
    // before config validation would fail with `AddrInUse` instead of the
    // missing-CA config validation error (deterministic on both root and
    // non-root hosts).
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_addr = occupied.local_addr().unwrap().to_string();

    let err =
        run_socks5_listener_until_shutdown(minimal_config(), occupied_addr, std::future::pending())
            .await
            .unwrap_err()
            .to_string();

    assert!(
        err.contains("missing-ca.pem"),
        "config validation must fail before TcpListener::bind (got: {err})"
    );
    drop(occupied);
}

#[tokio::test]
async fn session_manager_reuses_recent_connect_failure_during_retry_delay() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(250);
    let manager = test_session_manager(config);

    let first = expect_session_error(manager.current_session().await);
    assert!(!first.to_string().contains("retry cooldown active"));

    let second = expect_session_error(manager.current_session().await);
    let text = second.to_string();

    assert!(text.contains("retry cooldown active"));
    assert!(text.contains("missing-ca.pem"));
}

#[tokio::test]
async fn session_manager_can_disable_connect_failure_retry_delay() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(0);
    let manager = test_session_manager(config);

    let first = expect_session_error(manager.current_session().await);
    let second = expect_session_error(manager.current_session().await);

    assert!(!first.to_string().contains("retry cooldown active"));
    assert!(!second.to_string().contains("retry cooldown active"));
}

#[tokio::test]
async fn expired_session_connect_failure_cache_is_cleared() {
    let manager = test_session_manager(minimal_config());
    *manager.recent_connect_failure.lock().await = Some(CachedConnectFailure {
        generation: 1,
        message: Arc::from("old failure"),
        expires_at: Some(time::Instant::now() - Duration::from_millis(1)),
    });

    assert!(manager.recent_connect_failure_if_active().await.is_none());
    assert!(manager.recent_connect_failure.lock().await.is_none());
}

#[tokio::test]
async fn previous_generation_connect_failure_cache_is_cleared() {
    let manager = test_session_manager(minimal_config());
    *manager.recent_connect_failure.lock().await = Some(CachedConnectFailure {
        generation: 1,
        message: Arc::from("old failure"),
        expires_at: None,
    });
    manager.config.replace(minimal_config());

    assert!(manager.recent_connect_failure_if_active().await.is_none());
    assert!(manager.recent_connect_failure.lock().await.is_none());
}

#[test]
fn exponential_backoff_calculation_scales_and_caps() {
    let base = 250_u64;
    let max_backoff = SERVER_CONNECT_RETRY_MAX_MILLIS; // 30_000

    assert_eq!(calculate_reconnect_backoff_ms(base, 0, max_backoff), 250);
    assert_eq!(calculate_reconnect_backoff_ms(base, 1, max_backoff), 500);
    assert_eq!(calculate_reconnect_backoff_ms(base, 2, max_backoff), 1000);
    assert_eq!(calculate_reconnect_backoff_ms(base, 3, max_backoff), 2000);
    assert_eq!(calculate_reconnect_backoff_ms(base, 4, max_backoff), 4000);
    assert_eq!(calculate_reconnect_backoff_ms(base, 5, max_backoff), 8000);
    assert_eq!(calculate_reconnect_backoff_ms(base, 6, max_backoff), 16000);
    // 250 * 2^7 = 32000 > 30000 -> capped at 30000
    assert_eq!(calculate_reconnect_backoff_ms(base, 7, max_backoff), 30000);
    assert_eq!(calculate_reconnect_backoff_ms(base, 10, max_backoff), 30000);
    // Beyond shift 10, shift remains capped at 10 and no overflow occurs
    assert_eq!(calculate_reconnect_backoff_ms(base, 11, max_backoff), 30000);
    assert_eq!(
        calculate_reconnect_backoff_ms(base, 100, max_backoff),
        30000
    );
    assert_eq!(
        calculate_reconnect_backoff_ms(base, u32::MAX, max_backoff),
        30000
    );
}

#[test]
fn reconnect_jitter_range_bounds_valid() {
    let (min, max) = calculate_reconnect_jitter_range(250);
    assert_eq!(min, 125);
    assert_eq!(max, 375);

    let (min_1, max_1) = calculate_reconnect_jitter_range(1);
    assert_eq!(min_1, 1);
    assert_eq!(max_1, 1);

    let (min_30k, max_30k) = calculate_reconnect_jitter_range(30_000);
    assert_eq!(min_30k, 15_000);
    assert_eq!(max_30k, 45_000);

    for backoff in [1, 2, 10, 100, 250, 1000, 30_000] {
        let (min, max) = calculate_reconnect_jitter_range(backoff);
        assert!(
            min <= max,
            "min {min} should be <= max {max} for backoff {backoff}"
        );
        assert!(min >= 1);
    }
}

#[tokio::test]
async fn session_manager_tracks_consecutive_failures_with_jitter_and_resets() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(250);
    let manager = test_session_manager(config);
    let snapshot = manager.config.snapshot();
    let test_err: AnyError = "test connect failure".into();

    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        0
    );

    // First failure: consecutive_failures transitions from 0 to 1
    assert!(manager.remember_connect_failure(&snapshot, &test_err).await);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        1
    );
    let first_recent = manager.recent_connect_failure.lock().await.clone().unwrap();
    let first_expiry = first_recent.expires_at.unwrap();

    // Verify expiry is in [now + 125ms, now + 375ms + delta]
    let now = time::Instant::now();
    assert!(first_expiry >= now - Duration::from_millis(50));
    assert!(first_expiry <= now + Duration::from_millis(450));

    // Simulate 4 more failures
    for i in 2..=5 {
        assert!(manager.remember_connect_failure(&snapshot, &test_err).await);
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::Relaxed),
            i
        );
    }

    // Success / clear clears failure and resets counter to 0
    manager.clear_connect_failure().await;
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        0
    );
    assert!(manager.recent_connect_failure.lock().await.is_none());

    // Next failure starts at consecutive_failures = 0 again
    assert!(manager.remember_connect_failure(&snapshot, &test_err).await);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        1
    );
}

#[test]
fn client_reload_rejects_static_listener_changes() {
    let current = minimal_config();
    let mut candidate = current.clone();
    candidate.max_socks_connections = Some(current.max_socks_connections() + 1);

    let error = ensure_reload_compatible(&current, &candidate)
        .unwrap_err()
        .to_string();

    assert!(error.contains("max_socks_connections"));
    assert!(error.contains("requires a restart"));
}

#[test]
fn client_reload_rejects_observability_listener_changes() {
    let current = minimal_config();
    let mut candidate = current.clone();
    candidate.observability_listen = Some("127.0.0.1:9091".to_owned());

    let error = ensure_reload_compatible(&current, &candidate)
        .unwrap_err()
        .to_string();

    assert!(error.contains("observability_listen"));
    assert!(error.contains("requires a restart"));
}

#[test]
fn client_reload_accepts_equivalent_effective_listener_settings() {
    let current = minimal_config();
    let mut candidate = current.clone();
    candidate.socks_handshake_timeout_seconds = Some(current.socks_handshake_timeout_seconds());
    candidate.shutdown_timeout_seconds = Some(current.shutdown_timeout_seconds());
    candidate.max_socks_connections = Some(current.max_socks_connections());

    assert!(ensure_reload_compatible(&current, &candidate).is_ok());
}

#[test]
fn unrepresentable_retry_delay_expiry_is_treated_as_non_expiring() {
    assert_eq!(retry_delay_expires_at(Duration::MAX), None);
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
fn caps_tcp_data_frame_size_to_peer_limit() {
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
fn late_udp_flow_completion_does_not_match_replacement() {
    assert!(!udp_flow_id_matches(Some(3), 1));
    assert!(udp_flow_id_matches(Some(3), 3));
    assert!(!udp_flow_id_matches(None, 3));
}

#[test]
fn derives_keepalive_interval_from_idle_timeout() {
    let settings = negotiated_settings_with_idle_timeout(30);

    assert_eq!(keepalive_interval(settings), Some(Duration::from_secs(15)));
}

#[test]
fn keeps_one_second_idle_timeout_before_deadline() {
    let settings = negotiated_settings_with_idle_timeout(1);

    assert_eq!(
        keepalive_interval(settings),
        Some(Duration::from_millis(500))
    );
}

#[test]
fn disables_keepalive_for_zero_idle_timeout() {
    let settings = negotiated_settings_with_idle_timeout(0);

    assert_eq!(keepalive_interval(settings), None);
}

#[test]
fn accepts_client_connection_state_transitions() {
    let valid = [
        (
            ClientConnectionState::NegotiatingSocks,
            ClientConnectionState::Opening,
        ),
        (
            ClientConnectionState::NegotiatingSocks,
            ClientConnectionState::Relaying,
        ),
        (
            ClientConnectionState::NegotiatingSocks,
            ClientConnectionState::Closed,
        ),
        (
            ClientConnectionState::Opening,
            ClientConnectionState::Relaying,
        ),
        (
            ClientConnectionState::Opening,
            ClientConnectionState::Closing,
        ),
        (
            ClientConnectionState::Opening,
            ClientConnectionState::Closed,
        ),
        (
            ClientConnectionState::Relaying,
            ClientConnectionState::Closing,
        ),
        (
            ClientConnectionState::Relaying,
            ClientConnectionState::Closed,
        ),
        (
            ClientConnectionState::Closing,
            ClientConnectionState::Closed,
        ),
    ];

    for (from, next) in valid {
        assert!(is_valid_connection_transition(from, next));
    }
}

#[test]
fn rejects_client_connection_state_regressions() {
    assert!(!is_valid_connection_transition(
        ClientConnectionState::Relaying,
        ClientConnectionState::Opening
    ));
    assert!(!is_valid_connection_transition(
        ClientConnectionState::Closed,
        ClientConnectionState::Relaying
    ));
}

#[test]
fn flow_frame_queue_capacity_tracks_byte_limit() {
    // A tiny byte limit falls back to the floor.
    assert_eq!(
        flow_frame_queue_capacity(1024),
        FLOW_FRAME_QUEUE_MIN_CAPACITY
    );
    // The default 2 MiB per-flow limit derives a queue the byte budget can
    // fill (2 MiB / 1 KiB), far above the old fixed depth of 32.
    assert_eq!(flow_frame_queue_capacity(2 * 1024 * 1024), 2048);
    // A large limit is clamped to the ceiling.
    assert_eq!(
        flow_frame_queue_capacity(64 * 1024 * 1024),
        FLOW_FRAME_QUEUE_MAX_CAPACITY
    );
}

#[test]
fn flow_admission_reserves_up_to_the_stream_ceiling() {
    let admission = FlowAdmissionControl::new(2, 2);

    let first = admission.try_admit(FlowProtocol::Tcp).unwrap();
    let second = admission.try_admit(FlowProtocol::Tcp).unwrap();

    assert_eq!(admission.available_streams(), 0);
    assert_eq!(
        admission.try_admit(FlowProtocol::Tcp).unwrap_err(),
        AdmissionRefusal::StreamLimit
    );

    drop(first);
    assert_eq!(admission.available_streams(), 1);
    assert!(admission.try_admit(FlowProtocol::Tcp).is_ok());
    drop(second);
}

#[test]
fn concurrent_flow_admission_never_oversubscribes_a_session() {
    // The old "read `flow_count()`, reserve later" shape let every waiting
    // opener observe spare capacity; reservation at selection time cannot.
    let admission = FlowAdmissionControl::new(64, 64);
    let slots: Vec<FlowSlot> = (0..200)
        .filter_map(|_| admission.try_admit(FlowProtocol::Tcp).ok())
        .collect();

    assert_eq!(slots.len(), 64);
    assert_eq!(admission.available_streams(), 0);

    drop(slots);
    assert_eq!(admission.available_streams(), 64);
}

#[test]
fn udp_admission_consumes_both_ceilings() {
    let admission = FlowAdmissionControl::new(4, 1);

    let slot = admission.try_admit(FlowProtocol::Udp).unwrap();

    assert_eq!(admission.available_streams(), 3);
    assert_eq!(admission.available_udp_flows(), 0);

    drop(slot);
    assert_eq!(admission.available_streams(), 4);
    assert_eq!(admission.available_udp_flows(), 1);
}

#[test]
fn refused_udp_admission_releases_the_stream_slot() {
    let admission = FlowAdmissionControl::new(4, 1);
    let _held = admission.try_admit(FlowProtocol::Udp).unwrap();

    assert_eq!(
        admission.try_admit(FlowProtocol::Udp).unwrap_err(),
        AdmissionRefusal::UdpFlowLimit
    );
    // The stream permit taken before the UDP ceiling was checked must not
    // be leaked, or repeated UDP refusals would starve TCP flows.
    assert_eq!(admission.available_streams(), 3);
    assert!(admission.try_admit(FlowProtocol::Tcp).is_ok());
}

#[test]
fn tcp_admission_ignores_the_udp_flow_ceiling() {
    let admission = FlowAdmissionControl::new(4, 0);

    assert_eq!(
        admission.try_admit(FlowProtocol::Udp).unwrap_err(),
        AdmissionRefusal::UdpFlowLimit
    );
    assert!(admission.try_admit(FlowProtocol::Tcp).is_ok());
}

#[test]
fn clamps_unrepresentable_flow_ceilings_to_the_semaphore_limit() {
    assert_eq!(semaphore_permits(0), 0);
    assert_eq!(semaphore_permits(64), 64);
    assert_eq!(semaphore_permits(u64::MAX), Semaphore::MAX_PERMITS);
}

#[tokio::test]
async fn session_admission_reserves_a_slot_on_a_live_session() {
    let session = test_session(1, 1);

    let admission = session.try_admit(FlowProtocol::Tcp).unwrap();

    assert!(Arc::ptr_eq(&admission.session, &session));
    assert!(matches!(
        session.try_admit(FlowProtocol::Tcp),
        Err(AdmissionRefusal::StreamLimit)
    ));

    drop(admission);
    assert!(session.try_admit(FlowProtocol::Tcp).is_ok());
}

#[tokio::test]
async fn draining_or_closed_sessions_admit_no_flows() {
    let draining = test_session(4, 4);
    draining.begin_drain().await;
    assert!(matches!(
        draining.try_admit(FlowProtocol::Tcp),
        Err(AdmissionRefusal::Unavailable)
    ));

    let closed = test_session(4, 4);
    closed.close().await;
    assert!(matches!(
        closed.try_admit(FlowProtocol::Tcp),
        Err(AdmissionRefusal::Unavailable)
    ));
}

#[tokio::test]
async fn manager_admits_flows_on_the_least_loaded_pooled_session() {
    let manager = test_session_manager(minimal_config());
    let busy = test_session(4, 4);
    let idle = test_session(4, 4);
    // Give `busy` a live flow so the ranking has something to order by.
    let _busy_flow = busy
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .expect("reserve live flow on busy session");
    manager
        .pool
        .lock()
        .await
        .extend([Arc::clone(&busy), Arc::clone(&idle)]);

    let admission = manager.admit_flow(FlowProtocol::Tcp).await.unwrap();

    assert!(Arc::ptr_eq(&admission.session, &idle));
}

#[tokio::test]
async fn manager_falls_through_to_the_next_session_when_one_is_saturated() {
    let manager = test_session_manager(minimal_config());
    let full = test_session(1, 1);
    let spare = test_session(4, 4);
    let _held = full.try_admit(FlowProtocol::Tcp).unwrap();
    manager
        .pool
        .lock()
        .await
        .extend([Arc::clone(&full), Arc::clone(&spare)]);

    let admission = manager.admit_flow(FlowProtocol::Tcp).await.unwrap();

    assert!(Arc::ptr_eq(&admission.session, &spare));
}

#[tokio::test]
async fn manager_rejects_new_flows_when_the_whole_pool_is_saturated() {
    let mut config = minimal_config();
    config.max_carrier_sessions = Some(1);
    let manager = test_session_manager(config);
    let full = test_session(1, 1);
    let _held = full.try_admit(FlowProtocol::Tcp).unwrap();
    manager.pool.lock().await.push(Arc::clone(&full));

    // Genuine exhaustion, not a lost race: no dial past
    // `max_carrier_sessions` and no error, so the caller replies to SOCKS.
    let admission = manager
        .admission_for_new_flow(FlowProtocol::Tcp)
        .await
        .unwrap();

    assert!(admission.is_none());
}

#[tokio::test]
async fn manager_rejects_udp_flows_at_the_per_session_udp_ceiling() {
    // `max_carrier_sessions` still has room, but `max_udp_flows` is a
    // per-session server limit: dialling another carrier to get around it
    // would work around the server's policy, so reject instead. (The pool
    // is deliberately left able to grow, and `minimal_config` cannot dial,
    // so a dial attempt would surface as an error rather than `None`.)
    let manager = test_session_manager(minimal_config());
    let session = test_session(4, 1);
    let _held = session.try_admit(FlowProtocol::Udp).unwrap();
    manager.pool.lock().await.push(Arc::clone(&session));

    let admission = manager
        .admission_for_new_flow(FlowProtocol::Udp)
        .await
        .unwrap();

    assert!(admission.is_none());
    // A TCP flow is still admitted on the same session.
    assert!(
        manager
            .admission_for_new_flow(FlowProtocol::Tcp)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn manager_admits_without_dialling_while_the_pool_has_capacity() {
    // `minimal_config` cannot connect (its CA file is missing), so an
    // admission that succeeds here proves no dial was attempted.
    let manager = test_session_manager(minimal_config());
    manager.pool.lock().await.push(test_session(4, 4));

    assert!(
        manager
            .admission_for_new_flow(FlowProtocol::Udp)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn cancelled_pending_session_is_torn_down() {
    let session = test_session(4, 4);

    drop(PendingClientSession::new(Arc::clone(&session)));

    // `Drop` cannot await, so the teardown is handed to the runtime.
    for _ in 0..100 {
        if session.is_closed() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(session.is_closed());
}

#[tokio::test]
async fn pooled_pending_session_is_not_torn_down() {
    let session = test_session(4, 4);
    let pending = PendingClientSession::new(Arc::clone(&session));

    let published = pending.into_session();

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(Arc::ptr_eq(&published, &session));
    assert!(!session.is_closed());
}

#[tokio::test]
async fn explicitly_closed_pending_session_is_torn_down() {
    let session = test_session(4, 4);

    PendingClientSession::new(Arc::clone(&session))
        .close_and_wait()
        .await;

    assert!(session.is_closed());
}

#[tokio::test]
async fn local_write_finishes_the_payload_before_honouring_shutdown() {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (mut writer, mut reader) = tokio::io::duplex(4);
    let payload = vec![0x42_u8; 1024];
    let task = tokio::spawn(async move {
        write_all_or_shutdown(&mut writer, &payload, &mut shutdown_rx).await
    });

    shutdown_tx
        .send(ShutdownSignal::ShuttingDown(None))
        .unwrap();

    // The whole payload lands even though shutdown was signalled mid-write;
    // a cancelled `write_all` would have left a short, unknown-length prefix
    // behind an otherwise clean FIN.
    let mut received = vec![0_u8; 1024];
    tokio::time::timeout(Duration::from_secs(1), reader.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, vec![0x42_u8; 1024]);

    let keep_relaying = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!keep_relaying);
}

/// A local peer that stops reading must not hold shutdown open forever: the
/// in-flight write gets a bounded grace period and then fails the flow,
/// rather than blocking or capping a short write with a clean FIN.
#[tokio::test]
async fn local_write_gives_up_on_a_local_peer_that_stops_reading() {
    let grace = Duration::from_millis(50);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (mut writer, _reader) = tokio::io::duplex(1);
    let payload = vec![0x42_u8; 1024];
    let task = tokio::spawn(async move {
        write_all_or_shutdown_within(&mut writer, &payload, &mut shutdown_rx, grace).await
    });

    shutdown_tx
        .send(ShutdownSignal::ShuttingDown(None))
        .unwrap();

    let err = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the write must not outlive the grace period")
        .unwrap()
        .unwrap_err();

    assert!(
        err.to_string().contains("timed out flushing local socket"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn local_write_keeps_relaying_without_shutdown() {
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (mut writer, mut reader) = tokio::io::duplex(64);

    let keep_relaying = write_all_or_shutdown(&mut writer, b"payload", &mut shutdown_rx)
        .await
        .unwrap();

    let mut received = [0_u8; 7];
    reader.read_exact(&mut received).await.unwrap();
    assert!(keep_relaying);
    assert_eq!(&received, b"payload");
}

#[tokio::test]
async fn shutdown_flushes_already_buffered_frames_before_closing_local() {
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    let (sender, mut frames) = mpsc::channel(4);
    let metrics = ClientMetrics::default();
    for payload in [b"first".as_slice(), b"second".as_slice()] {
        sender
            .try_send(buffered_flow_frame(data_frame(
                FLOW_ID,
                Bytes::copy_from_slice(payload),
            )))
            .unwrap();
    }
    drop(sender);

    flush_buffered_frames_before_shutdown(&mut writer, &mut frames, &metrics)
        .await
        .unwrap();
    writer.shutdown().await.unwrap();

    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"firstsecond");
}

#[tokio::test]
async fn shutdown_flush_stops_at_a_non_data_frame() {
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    let (sender, mut frames) = mpsc::channel(4);
    let metrics = ClientMetrics::default();
    sender
        .try_send(buffered_flow_frame(data_frame(
            FLOW_ID,
            Bytes::from_static(b"first"),
        )))
        .unwrap();
    sender
        .try_send(buffered_flow_frame(close_frame(TCP_CLOSE_NORMAL)))
        .unwrap();
    drop(sender);

    flush_buffered_frames_before_shutdown(&mut writer, &mut frames, &metrics)
        .await
        .unwrap();
    writer.shutdown().await.unwrap();

    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"first");
}

#[tokio::test]
async fn shutdown_flush_is_a_no_op_without_buffered_frames() {
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    let (_sender, mut frames) = mpsc::channel(1);
    let metrics = ClientMetrics::default();

    flush_buffered_frames_before_shutdown(&mut writer, &mut frames, &metrics)
        .await
        .unwrap();
    writer.shutdown().await.unwrap();

    let mut received = Vec::new();
    reader.read_to_end(&mut received).await.unwrap();
    assert!(received.is_empty(), "expected no bytes received");
}

#[tokio::test]
async fn audit_udp_control_reset_leaves_orphan_route() {
    let session = test_session(8, 8);
    let mut raw = Arc::try_unwrap(session).ok().unwrap();
    let (writer, mut mock_peer) = tokio::io::duplex(65536);
    raw.writer = Arc::new(Mutex::new(Box::new(writer)));
    let session = Arc::new(raw);
    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(session.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut control = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let relay = tokio::spawn(relay_udp_association(
        accepted.into(),
        manager.clone(),
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        shutdown_rx,
    ));
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    let relay_addr = SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 12345);
    udp.send_to(
        &socks5::encode_udp_datagram(&target, b"ping").unwrap(),
        relay_addr,
    )
    .await
    .unwrap();
    let open = time::timeout(
        Duration::from_secs(1),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open.header.frame_type, FrameType::UdpOpen);
    handle_carrier_frame(
        &session,
        Frame::new(FrameType::UdpData, 0, open.header.id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let data = time::timeout(
        Duration::from_secs(1),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data.header.frame_type, FrameType::UdpData);
    socket2::SockRef::from(&control)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(control);
    let result = time::timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err(), "RST must be an error to reproduce");
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    let retained = session.flows.lock().await.len();
    eprintln!(
        "audit control RST: routes retained={retained}, available_udp_permits={}",
        session.admission.available_udp_flows()
    );
    assert_eq!(retained, 0, "association error must remove its routes");
    drop(shutdown_tx);
}

#[tokio::test]
async fn standalone_dial_revalidates_ca_even_when_the_path_was_cached() {
    let path = std::env::temp_dir().join(format!("uk-standalone-ca-{}.pem", std::process::id()));
    std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-one.pem")).unwrap();
    let mut config = minimal_config();
    config.ca_cert_path = path.to_string_lossy().into_owned();
    crate::tls::shared_client_config(&config.ca_cert_path)
        .await
        .unwrap();
    std::fs::remove_file(path).unwrap();
    let expected = crate::check_config(&config).unwrap_err().to_string();
    let err = crate::connect_authenticated_carrier(config)
        .await
        .err()
        .expect("removed CA must prevent dialing");
    assert_eq!(err.to_string(), expected);
}

#[tokio::test]
async fn audit_rejected_reload_must_preserve_active_ca_cache() {
    let path = std::env::temp_dir().join(format!(
        "audit-ca-rejected-reload-{}.pem",
        std::process::id()
    ));
    std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-one.pem")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut config = minimal_config();
    config.ca_cert_path = path.to_string_lossy().into_owned();
    crate::check_config(&config).unwrap();
    let old_tls = crate::tls::shared_client_config(&config.ca_cert_path)
        .await
        .unwrap();
    let manager = test_session_manager(config.clone());
    std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-two.pem")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    config.max_socks_connections = Some(config.max_socks_connections() + 1);
    let error = manager.reload(config.clone()).await.unwrap_err();
    assert!(error.to_string().contains("requires a restart"));
    assert_eq!(manager.config.generation(), 1);
    let active_tls = crate::tls::shared_client_config(&config.ca_cert_path)
        .await
        .unwrap();
    eprintln!(
        "audit rejected reload: error={error}, generation={}, CA cache same={}",
        manager.config.generation(),
        Arc::ptr_eq(&old_tls, &active_tls)
    );
    std::fs::remove_file(path).unwrap();
    assert!(
        Arc::ptr_eq(&old_tls, &active_tls),
        "rejected reload replaced active cached TLS trust"
    );
}

#[tokio::test]
async fn rejected_stealth_reload_preserves_active_ca_cert_bundle_cache() {
    let path = std::env::temp_dir().join(format!(
        "stealth-ca-rejected-reload-{}.pem",
        std::process::id()
    ));
    std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-one.pem")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let mut config = minimal_config();
    config.ca_cert_path = path.to_string_lossy().into_owned();
    config.stealth = Some(ClientStealthConfig {
        mode: "own_cert".to_owned(),
        fingerprint: Some("chrome".to_owned()),
        server_public_key: "11".repeat(32),
        short_id: "0102030405060708".to_owned(),
        pinned_cert_sha256: Some(vec![uk_stealth::CertSha256([0xAB; 32]).to_colon_hex()]),
        spider_path: None,
    });
    crate::check_config(&config).unwrap();
    let old_certs = crate::tls::shared_ca_certs(&config.ca_cert_path)
        .await
        .unwrap();

    let manager = test_session_manager(config.clone());
    std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-two.pem")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    config.max_socks_connections = Some(config.max_socks_connections() + 1);
    let error = manager.reload(config.clone()).await.unwrap_err();
    assert!(error.to_string().contains("requires a restart"));
    assert_eq!(manager.config.generation(), 1);

    let active_certs = crate::tls::shared_ca_certs(&config.ca_cert_path)
        .await
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        Arc::ptr_eq(&old_certs, &active_certs),
        "rejected stealth reload must preserve active CA_CERT_BUNDLES entry"
    );
}

#[tokio::test]
async fn c13_03_stealth_reload_rejects_corrupt_der_and_preserves_cache_and_live_pool() {
    const CORRUPT_DER_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMAYBAgM=\n-----END CERTIFICATE-----\n";

    for (mode, pinned_cert_sha256) in [
        (
            "own_cert",
            Some(vec![uk_stealth::CertSha256([0xAB; 32]).to_colon_hex()]),
        ),
        ("reality", None),
    ] {
        let path = std::env::temp_dir().join(format!(
            "c13-03-stealth-corrupt-der-reload-{mode}-{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, include_str!("../../tests/fixtures/audit-ca-one.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let mut config = minimal_config();
        config.ca_cert_path = path.to_string_lossy().into_owned();
        config.stealth = Some(ClientStealthConfig {
            mode: mode.to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: "11".repeat(32),
            short_id: "0102030405060708".to_owned(),
            pinned_cert_sha256,
            spider_path: None,
        });
        crate::check_config(&config).unwrap();
        let old_certs = crate::tls::shared_ca_certs(&config.ca_cert_path)
            .await
            .unwrap();

        let manager = test_session_manager(config.clone());
        let live_session = test_session(8, 8);
        manager.pool.lock().await.push(Arc::clone(&live_session));

        // Overwrite the active CA path with syntactically valid PEM armor
        // wrapping invalid X.509 DER, then attempt SIGHUP reload.
        std::fs::write(&path, CORRUPT_DER_PEM).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let err = manager
            .reload(config.clone())
            .await
            .expect_err("stealth SIGHUP reload must reject corrupt X.509 DER");
        let _ = std::fs::remove_file(&path);

        assert!(
            err.to_string().contains("invalid CA certificate"),
            "unexpected reload error for {mode}: {err}"
        );
        assert_eq!(
            manager.config.generation(),
            1,
            "rejected corrupt-DER reload must not advance config generation ({mode})"
        );
        let active_certs = crate::tls::shared_ca_certs(&config.ca_cert_path)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&old_certs, &active_certs),
            "rejected corrupt-DER reload must preserve active CA_CERT_BUNDLES entry ({mode})"
        );
        assert!(
            !live_session.is_draining() && !live_session.is_closed(),
            "rejected corrupt-DER reload must not drain or close live sessions ({mode})"
        );
        let pooled = manager
            .first_live_session()
            .await
            .expect("live pooled session must remain available after rejected reload");
        assert!(
            Arc::ptr_eq(&live_session, &pooled),
            "live pooled session must remain unchanged after rejected reload ({mode})"
        );
        let rendered = manager.metrics.render();
        assert!(
            rendered.contains("uncrowned_king_client_config_reload_failures_total 1\n")
                && rendered.contains("uncrowned_king_client_config_reload_successes_total 0\n"),
            "expected reload failure counter increment for {mode}, got:\n{rendered}"
        );
    }
}

#[tokio::test]
async fn first_live_session_filters_out_draining_sessions() {
    let manager = test_session_manager(minimal_config());
    let draining_session = test_session(8, 8);
    let _active_flow = draining_session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    draining_session.begin_drain().await;
    assert!(draining_session.is_draining());
    assert!(!draining_session.is_closed());

    let active_session = test_session(8, 8);

    {
        let mut pool = manager.pool.lock().await;
        pool.push(Arc::clone(&draining_session));
        pool.push(Arc::clone(&active_session));
    }

    let selected = manager
        .first_live_session()
        .await
        .expect("should find non-draining live session");
    assert_eq!(selected.correlation_id, active_session.correlation_id);

    let _active_flow2 = active_session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    active_session.begin_drain().await;
    assert!(
        manager.first_live_session().await.is_none(),
        "must return None when all live sessions are draining"
    );
}

#[tokio::test]
async fn client_handle_reload_request_load_failure_increments_metric() {
    let config = minimal_config();
    let manager = test_session_manager(config);
    let (response, rx) = tokio::sync::oneshot::channel();
    let request = crate::ClientReloadRequest {
        config: Err("failed to read client.toml".to_string()),
        response,
    };

    crate::relay::listener::handle_reload_request(&manager, request).await;

    let result = rx.await.unwrap();
    assert!(result.is_err());
    assert_eq!(result.unwrap_err(), "failed to read client.toml");
    let metrics = manager.metrics.render();
    assert!(
        metrics.contains("uncrowned_king_client_config_reload_failures_total 1\n"),
        "metrics should report reload failure, got:\n{metrics}"
    );
    assert_eq!(manager.config.generation(), 1);
}

fn shutdown_drain_session(
    carrier_writer: BoxedCarrierWriter,
    metrics: Arc<ClientMetrics>,
    shutdown_timeout: Option<Duration>,
) -> Arc<ClientSession> {
    let limits = FrameLimits::default();
    Arc::new(ClientSession {
        correlation_id: NEXT_TEST_SESSION_ID.fetch_add(1, Ordering::Relaxed),
        config_generation: 1,
        created_at: time::Instant::now(),
        established_failure_epoch: AtomicU64::new(0),
        stability_credited: AtomicBool::new(false),
        premature_failure_recorded: AtomicBool::new(false),
        writer: Arc::new(Mutex::new(carrier_writer)),
        flows: Arc::new(Mutex::new(HashMap::new())),
        limits,
        data_frame_size: tcp_data_frame_size(limits, None),
        max_streams: 64,
        max_udp_flows: 64,
        admission: FlowAdmissionControl::new(64, 64),
        supports_udp_stream_fallback: true,
        supports_udp_datagram: false,
        supports_padding: false,
        datagrams: None,
        max_pending_open_bytes: 1024,
        max_buffered_bytes_per_session: 1024,
        max_buffered_bytes_per_flow: 1024,
        session_buffer: ClientSessionBufferControl::default(),
        open_timeout: None,
        task_shutdown_timeout: shutdown_timeout,
        tasks: Mutex::new(ClientSessionTasks::default()),
        shutdown: ClientSessionShutdown::default(),
        draining: AtomicBool::new(false),
        drain_notify: Arc::new(Notify::new()),
        health_session: AtomicBool::new(false),
        metrics,
        metric_state: StdMutex::new(ClientSessionMetricState::Active),
        next_flow_id: AtomicU64::new(FIRST_CLIENT_FLOW_ID),
        next_ping_nonce: AtomicU64::new(0),
        outstanding_ping_nonce: AtomicU64::new(0),
        last_pong_nonce: AtomicU64::new(0),
        pong_notify: Notify::new(),
    })
}

fn test_flow(session: Arc<ClientSession>, frames: mpsc::Receiver<BufferedFlowFrame>) -> ClientFlow {
    ClientFlow {
        id: FLOW_ID,
        frames,
        session,
        pending_local_data: Vec::new(),
        metric_guard: None,
        _slot: FlowSlot {
            _stream: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            _udp_flow: None,
        },
    }
}

fn buffered_data_frame(payload: Bytes) -> BufferedFlowFrame {
    BufferedFlowFrame {
        frame: Some(Frame::new(FrameType::TcpData, 0, FLOW_ID, payload).unwrap()),
        payload_len: 8,
        flow_control: ClientFlowBufferControl::default(),
        session_control: ClientSessionBufferControl::default(),
    }
}

#[tokio::test]
async fn shutdown_drains_upload_then_sends_single_close_and_flushes_downlink() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(4096);
    let metrics = Arc::new(ClientMetrics::default());
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::clone(&metrics),
        Some(Duration::from_millis(300)),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();

    // One downlink frame already queued when shutdown fires: it must still be
    // handed to the local application behind the upload drain.
    let (frames_tx, frames_rx) = mpsc::channel(16);
    frames_tx
        .send(buffered_data_frame(Bytes::from_static(b"downlink")))
        .await
        .unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    // The application pushes an upload tail and keeps its socket open, so
    // only the drain deadline can end the upload phase.
    app.write_all(b"upload-tail").await.unwrap();
    shutdown_tx
        .send(ShutdownSignal::from_timeout(session.task_shutdown_timeout))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // The upload tail must have been relayed before the FIN...
    let data = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data.header.frame_type, FrameType::TcpData);
    assert_eq!(&data.payload[..], b"upload-tail");

    // ...followed by exactly one TCP_CLOSE(NORMAL), and nothing after it.
    let close = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close.header.frame_type, FrameType::TcpClose);
    let mut close_payload = close.payload;
    assert_eq!(
        TcpClose::decode(&mut close_payload).unwrap().close_code,
        TCP_CLOSE_NORMAL
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            read_frame(&mut carrier_reader, FrameLimits::default())
        )
        .await
        .is_err(),
        "the close frame must be the last frame on the carrier"
    );

    // The deadline ended an upload that never EOF'd: the loss must be visible.
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_shutdown_upload_truncated_total 1\n")
    );

    // The queued downlink bytes reached the application before its FIN.
    let mut app_buf = [0_u8; 8];
    tokio::time::timeout(Duration::from_secs(2), app.read_exact(&mut app_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&app_buf, b"downlink");
}

#[tokio::test]
async fn shutdown_upload_drain_completes_cleanly_on_local_eof() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(4096);
    let metrics = Arc::new(ClientMetrics::default());
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::clone(&metrics),
        Some(Duration::from_secs(5)),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();
    let (_frames_tx, frames_rx) = mpsc::channel(16);

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    app.write_all(b"tail").await.unwrap();
    app.shutdown().await.unwrap();
    shutdown_tx
        .send(ShutdownSignal::from_timeout(session.task_shutdown_timeout))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let data = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&data.payload[..], b"tail");

    let close = tokio::time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close.header.frame_type, FrameType::TcpClose);

    // A clean EOF drains within the deadline: no truncation is recorded.
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_shutdown_upload_truncated_total 0\n")
    );
}

#[test]
fn keepalive_jitter_stays_within_expected_bounds() {
    let (min, max) = super::context::keepalive_interval_bounds(300).unwrap();
    assert_eq!(min, Duration::from_secs(105));
    assert_eq!(max, Duration::from_secs(225));
    for _ in 0..32 {
        let sampled = super::context::sample_keepalive_interval(300).unwrap();
        assert!(sampled >= min && sampled <= max);
    }
    assert_eq!(super::context::sample_keepalive_interval(0), None);
}

#[test]
fn session_lifetime_sampler_respects_bounds_and_zero() {
    assert_eq!(super::context::sample_session_lifetime(0), None);
    for _ in 0..32 {
        let sampled = super::context::sample_session_lifetime(3600).unwrap();
        assert!(sampled >= Duration::from_secs(1200) && sampled <= Duration::from_secs(3600));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socks_listener_sets_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("uk-socks-uds-test-{}.sock", std::process::id()));
    let (_listener, bound_path) = super::listener::bind_unix_socks_listener(&path).unwrap();
    let mode = std::fs::metadata(&bound_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let _ = std::fs::remove_file(&bound_path);
}

struct RecordingChunkWriter {
    writes: Arc<StdMutex<Vec<Vec<u8>>>>,
}

impl AsyncWrite for RecordingChunkWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.writes.lock().unwrap().push(buf.to_vec());
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn test_session_with_writer(
    writer: BoxedCarrierWriter,
    supports_padding: bool,
) -> Arc<ClientSession> {
    let limits = FrameLimits::default();
    Arc::new(ClientSession {
        correlation_id: NEXT_TEST_SESSION_ID.fetch_add(1, Ordering::Relaxed),
        config_generation: 1,
        created_at: time::Instant::now(),
        established_failure_epoch: AtomicU64::new(0),
        stability_credited: AtomicBool::new(false),
        premature_failure_recorded: AtomicBool::new(false),
        writer: Arc::new(Mutex::new(writer)),
        flows: Arc::new(Mutex::new(HashMap::new())),
        limits,
        data_frame_size: tcp_data_frame_size(limits, None),
        max_streams: 64,
        max_udp_flows: 64,
        admission: FlowAdmissionControl::new(64, 64),
        supports_udp_stream_fallback: true,
        supports_udp_datagram: false,
        supports_padding,
        datagrams: None,
        max_pending_open_bytes: 1024,
        max_buffered_bytes_per_session: 1024,
        max_buffered_bytes_per_flow: 1024,
        session_buffer: ClientSessionBufferControl::default(),
        open_timeout: None,
        task_shutdown_timeout: Some(Duration::from_millis(50)),
        tasks: Mutex::new(ClientSessionTasks::default()),
        shutdown: ClientSessionShutdown::default(),
        draining: AtomicBool::new(false),
        drain_notify: Arc::new(Notify::new()),
        health_session: AtomicBool::new(false),
        metrics: Arc::new(ClientMetrics::default()),
        metric_state: StdMutex::new(ClientSessionMetricState::Active),
        next_flow_id: AtomicU64::new(FIRST_CLIENT_FLOW_ID),
        next_ping_nonce: AtomicU64::new(0),
        outstanding_ping_nonce: AtomicU64::new(0),
        last_pong_nonce: AtomicU64::new(0),
        pong_notify: Notify::new(),
    })
}

#[tokio::test]
async fn send_tcp_open_with_supports_padding_coalesces_open_and_padding_into_single_write() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let session = test_session_with_writer(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        true,
    );
    let target = Target::Domain("example.com".to_owned(), 443);
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);

    session
        .send_tcp_open(FLOW_ID, target, &mut shutdown_rx)
        .await
        .unwrap();

    let recorded = writes.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        1,
        "TCP_OPEN + PADDING must be written in a single coalesced write"
    );
    let mut cursor = std::io::Cursor::new(recorded[0].clone());
    let f1 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    let f2 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    assert_eq!(f1.header.frame_type, FrameType::TcpOpen);
    assert_eq!(f1.header.id, FLOW_ID);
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
async fn send_tcp_open_without_supports_padding_sends_unpadded_frame() {
    let writes = Arc::new(StdMutex::new(Vec::new()));
    let session = test_session_with_writer(
        Box::new(RecordingChunkWriter {
            writes: Arc::clone(&writes),
        }),
        false,
    );
    let target = Target::Domain("example.com".to_owned(), 443);
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);

    session
        .send_tcp_open(FLOW_ID, target, &mut shutdown_rx)
        .await
        .unwrap();

    let recorded = writes.lock().unwrap().concat();
    let mut cursor = std::io::Cursor::new(recorded.clone());
    let f1 = read_frame(&mut cursor, FrameLimits::default())
        .await
        .unwrap();
    assert_eq!(f1.header.frame_type, FrameType::TcpOpen);
    assert_eq!(f1.header.id, FLOW_ID);
    assert_eq!(cursor.position() as usize, recorded.len());
}

// ===== CLIENT-01 regression tests =====

#[tokio::test]
async fn draining_rotated_session_is_evicted_from_pool_and_does_not_exhaust_capacity() {
    let mut config = minimal_config();
    config.max_carrier_sessions = Some(1);
    let manager = test_session_manager(config);

    // Pooled session holds a long-lived flow and enters draining (as happens on
    // `spawn_session_lifetime_timer` expiry).
    let rotated = test_session(4, 4);
    let _active_flow = rotated
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    rotated.begin_drain().await;
    assert!(rotated.is_draining());
    assert!(!rotated.is_closed());
    manager.pool.lock().await.push(Arc::clone(&rotated));

    // `live_sessions()` must evict draining sessions so they never consume a
    // `max_carrier_sessions` slot.
    assert!(manager.live_sessions().await.is_empty());
    assert!(manager.pool.lock().await.is_empty());

    // `admission_for_new_flow` must attempt to dial a fresh session (failing on
    // missing CA in `minimal_config`) rather than returning `Ok(None)`
    // capacity exhaustion.
    let res = manager.admission_for_new_flow(FlowProtocol::Tcp).await;
    assert!(
        res.is_err(),
        "draining rotated session must not trigger capacity exhaustion (Ok(None))"
    );

    // Once a replacement live session exists in the pool, new flows succeed
    // while the rotated session remains alive for its existing flow.
    let replacement = test_session(4, 4);
    manager.pool.lock().await.push(Arc::clone(&replacement));
    let admission = manager
        .admission_for_new_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .expect("replacement session must admit new flow");
    assert!(Arc::ptr_eq(&admission.session, &replacement));
    assert!(!rotated.is_closed());
}

#[tokio::test]
async fn health_session_maintainer_wakes_immediately_when_session_drains() {
    let manager = Arc::new(test_session_manager(minimal_config()));
    let initial = test_session(4, 4);
    let _active_flow = initial
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    manager.pool.lock().await.push(Arc::clone(&initial));

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let maintainer_mgr = Arc::clone(&manager);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr.maintain_health_session(shutdown_rx).await;
    });

    // Wait deterministically until maintainer adopts `initial` as health session.
    let adopt_deadline = time::Instant::now() + Duration::from_secs(2);
    while !initial.is_health_session() {
        assert!(
            time::Instant::now() < adopt_deadline,
            "maintainer did not adopt initial session"
        );
        tokio::task::yield_now().await;
    }

    // Drain `initial` while it still holds an active flow (so `!is_closed()`).
    initial.begin_drain().await;
    assert!(initial.is_draining());
    assert!(!initial.is_closed());

    // Maintainer must wake immediately on `drain_notify` and attempt to dial a
    // replacement session (observable via `session_connect_attempts_total >= 1`).
    let connect_deadline = time::Instant::now() + Duration::from_secs(2);
    while !manager
        .metrics
        .render()
        .contains("uncrowned_king_client_session_connect_attempts_total 1\n")
    {
        assert!(
            time::Instant::now() < connect_deadline,
            "maintainer did not wake on session drain; metrics:\n{}",
            manager.metrics.render()
        );
        tokio::task::yield_now().await;
    }
    assert!(!initial.is_closed());

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    tokio::time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shutdown_closes_draining_sessions_removed_from_pool() {
    let manager = test_session_manager(minimal_config());
    let draining = test_session(4, 4);
    let _active_flow = draining
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    let shutdown_clone = draining.shutdown.clone();
    draining
        .tasks
        .lock()
        .await
        .spawn(ClientSessionTaskKind::CarrierReader, async move {
            shutdown_clone.closed().await;
        });
    draining.begin_drain().await;
    manager.pool.lock().await.push(Arc::clone(&draining));

    // Evict draining session from pool (as happens on reload or rotation).
    assert!(manager.live_sessions().await.is_empty());
    assert!(!draining.is_closed());

    // Manager shutdown must still find and tear down the evicted draining session.
    manager.shutdown().await;
    assert!(draining.is_closed());
    assert!(draining.tasks.lock().await.is_empty());
}

// ===== CLIENT-02 regression tests =====

struct GatedCloseWriter {
    close_entered: Arc<Notify>,
    waker: Arc<StdMutex<Option<std::task::Waker>>>,
    released: Arc<AtomicBool>,
}

impl AsyncWrite for GatedCloseWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.close_entered.notify_one();
        if self.released.load(Ordering::Acquire) {
            return std::task::Poll::Ready(Ok(buf.len()));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.released.load(Ordering::Acquire) {
            std::task::Poll::Ready(Ok(buf.len()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tcp_teardown_keeps_flow_slot_until_remove_flow_completes() {
    let close_entered = Arc::new(Notify::new());
    let waker = Arc::new(StdMutex::new(None::<std::task::Waker>));
    let released = Arc::new(AtomicBool::new(false));
    let mut raw = Arc::try_unwrap(test_session(1, 1)).ok().unwrap();
    raw.task_shutdown_timeout = Some(Duration::from_secs(5));
    raw.writer = Arc::new(Mutex::new(Box::new(GatedCloseWriter {
        close_entered: Arc::clone(&close_entered),
        waker: Arc::clone(&waker),
        released: Arc::clone(&released),
    })));
    let session = Arc::new(raw);

    let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    let (flow_id, frames) = session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    let mut flow = ClientFlow {
        id: flow_id,
        frames,
        session: Arc::clone(&session),
        pending_local_data: Vec::new(),
        metric_guard: None,
        _slot: admission.slot,
    };

    // Feed an invalid frame so `relay_tcp` exits with `Err` and triggers
    // `send_tcp_close` + `remove_flow` in the teardown path.
    let bad_frame = BufferedFlowFrame {
        frame: Some(Frame::new(FrameType::Ping, 0, flow_id, Bytes::new()).unwrap()),
        payload_len: 0,
        flow_control: ClientFlowBufferControl::default(),
        session_control: ClientSessionBufferControl::default(),
    };
    session
        .flows
        .lock()
        .await
        .get(&flow_id)
        .unwrap()
        .sender
        .send(bad_frame)
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_app, _) = listener.accept().await.unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let teardown_session = Arc::clone(&session);
    let teardown = tokio::spawn(async move {
        let res = relay_tcp(local.into(), &mut flow, shutdown_rx).await;
        assert!(res.is_err());
        let _ = teardown_session
            .send_tcp_close(flow_id, TCP_CLOSE_ERROR)
            .await;
        teardown_session.remove_flow(flow_id).await;
        drop(flow);
    });

    // While `send_tcp_close` is in flight, `flows` still contains `flow_id`, so
    // `try_admit` MUST still refuse with `StreamLimit` (slot has not dropped yet).
    tokio::time::timeout(Duration::from_secs(2), close_entered.notified())
        .await
        .unwrap();
    assert_eq!(
        session.try_admit(FlowProtocol::Tcp).err(),
        Some(AdmissionRefusal::StreamLimit),
        "FlowSlot must remain held until remove_flow completes"
    );

    // Let `send_tcp_close` finish -> `remove_flow` runs -> `drop(flow)` frees slot.
    released.store(true, Ordering::Release);
    if let Some(task_waker) = waker.lock().unwrap().take() {
        task_waker.wake();
    }
    tokio::time::timeout(Duration::from_secs(2), teardown)
        .await
        .unwrap()
        .unwrap();

    // Immediately upon acquiring the freed slot, `reserve_flow` MUST succeed.
    let _next_admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    assert!(
        session
            .reserve_flow(FlowProtocol::Tcp)
            .await
            .unwrap()
            .is_some(),
        "reserve_flow must never hit unreachable None after try_admit succeeds"
    );
}

#[tokio::test]
async fn udp_inbound_close_removes_route_before_releasing_admission_slot() {
    let session = test_session(1, 1);
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer = socket.local_addr().unwrap();

    for _ in 0..32 {
        let admission = session.try_admit(FlowProtocol::Udp).unwrap();
        let (flow_id, frames) = session
            .reserve_flow(FlowProtocol::Udp)
            .await
            .unwrap()
            .unwrap();
        let flow = ClientFlow {
            id: flow_id,
            frames,
            session: Arc::clone(&session),
            pending_local_data: Vec::new(),
            metric_guard: None,
            _slot: admission.slot,
        };
        let (_cancel_tx, cancel_rx) = watch::channel(ShutdownSignal::Running);
        let activity = Arc::new(StdMutex::new(time::Instant::now()));
        let relay = tokio::spawn(relay_udp_flow_to_client(
            flow,
            Target::Ipv4(Ipv4Addr::LOCALHOST, 53),
            Arc::clone(&socket),
            peer,
            cancel_rx,
            activity,
        ));

        // Deliver remote UDP_CLOSE so `relay_udp_flow_to_client` exits on its own.
        let close = BufferedFlowFrame {
            frame: Some(udp_close_frame(UDP_CLOSE_NORMAL)),
            payload_len: 0,
            flow_control: ClientFlowBufferControl::default(),
            session_control: ClientSessionBufferControl::default(),
        };
        session
            .flows
            .lock()
            .await
            .get(&flow_id)
            .unwrap()
            .sender
            .send(close)
            .await
            .unwrap();

        // Race `try_admit` concurrently with teardown: the instant `try_admit`
        // succeeds, `reserve_flow` MUST find room in `session.flows`.
        let next = loop {
            match session.try_admit(FlowProtocol::Udp) {
                Ok(next) => break next,
                Err(AdmissionRefusal::StreamLimit | AdmissionRefusal::UdpFlowLimit) => {
                    tokio::task::yield_now().await;
                }
                Err(other) => panic!("unexpected refusal: {other:?}"),
            }
        };
        let (next_id, _next_frames) = session
            .reserve_flow(FlowProtocol::Udp)
            .await
            .unwrap()
            .expect("reserve_flow must succeed immediately after UDP FlowSlot is released");
        session.remove_flow(next_id).await;
        drop(next);
        relay.await.unwrap();
    }
}

// ===== CLIENT-03 regression tests =====

#[tokio::test]
async fn udp_association_reaps_exited_worker_and_enforces_target_limit() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let metrics = Arc::new(ClientMetrics::default());
    let mut association = UdpAssociation::new(
        socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&metrics),
    );
    association.update_max_targets(2);
    assert!(association.accept_client_endpoint(SocketAddr::from(([127, 0, 0, 1], 45000))));

    // Insert two live senders (filling the cap of 2).
    let (tx1, _rx1) = mpsc::channel(1);
    let (tx2, _rx2) = mpsc::channel(1);
    let t1 = Target::Ipv4(Ipv4Addr::LOCALHOST, 5301);
    let t2 = Target::Ipv4(Ipv4Addr::LOCALHOST, 5302);
    let t3 = Target::Ipv4(Ipv4Addr::LOCALHOST, 5303);
    association.senders.insert(t1.clone(), tx1);
    association.senders.insert(t2.clone(), tx2);

    // Third distinct target must be rejected at `max_targets` without spawning.
    let manager = Arc::new(test_session_manager(minimal_config()));
    association.enqueue_datagram(&t3, Bytes::from_static(b"drop-me"), &manager);
    assert_eq!(association.senders.len(), 2);
    assert!(!association.senders.contains_key(&t3));
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_udp_association_queue_full_total 1\n")
    );

    // Reaping a closed worker immediately deletes its entry from `senders`.
    let (dead_tx, dead_rx) = mpsc::channel(1);
    drop(dead_rx);
    association.senders.insert(t1.clone(), dead_tx);
    association.reap_ended_worker(&t1);
    assert!(!association.senders.contains_key(&t1));
    assert_eq!(association.senders.len(), 1);
}

#[tokio::test]
async fn udp_worker_exits_immediately_on_open_rejection_even_without_idle_timeout() {
    let mut config = minimal_config();
    config.udp_flow_idle_timeout_seconds = Some(0);
    let manager = Arc::new(test_session_manager(config));
    // Session supports TCP only (`max_udp_flows = 0`), so `open_udp_flow` is rejected.
    let session = test_session(4, 0);
    manager.pool.lock().await.push(session);

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let metrics = Arc::new(ClientMetrics::default());
    let mut association = UdpAssociation::new(
        socket,
        None, // idle_timeout disabled
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        metrics,
    );
    assert!(association.accept_client_endpoint(SocketAddr::from(([127, 0, 0, 1], 45001))));

    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5353);
    association.enqueue_datagram(&target, Bytes::from_static(b"hello"), &manager);
    assert!(association.senders.contains_key(&target));

    // Even with `idle_timeout = None`, the rejected flow-less worker must exit
    // promptly and close its queue feed.
    let sender = association.senders.get(&target).unwrap().clone();
    tokio::time::timeout(Duration::from_secs(2), sender.closed())
        .await
        .expect("rejected UDP worker must exit immediately without waiting for idle timeout");
    association.reap_ended_worker(&target);
    assert!(association.senders.is_empty());
    association.close().await;
}

// ===== CLIENT-04 regression tests =====

#[cfg(unix)]
#[tokio::test]
async fn unix_socks_listener_rejects_non_sockets_and_atomically_replaces_stale_socket() {
    use std::os::unix::fs::PermissionsExt;

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("uk-uds-atomic-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Existing regular file is rejected and left untouched.
    let regular = dir.join("regular.sock");
    std::fs::write(&regular, b"preserve-me").unwrap();
    let err = super::listener::bind_unix_socks_listener(&regular)
        .unwrap_err()
        .to_string();
    assert!(err.contains("non-socket"), "unexpected error: {err}");
    assert_eq!(std::fs::read(&regular).unwrap(), b"preserve-me");

    // 2. Existing symlink is rejected and neither link nor target is modified.
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&regular, &link).unwrap();
    let err = super::listener::bind_unix_socks_listener(&link)
        .unwrap_err()
        .to_string();
    assert!(err.contains("non-socket"), "unexpected error: {err}");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read(&regular).unwrap(), b"preserve-me");

    // 3. Stale owner-owned socket is atomically replaced with a 0600 socket and
    //    leaves no `.u*` staging directories behind.
    let sock_path = dir.join("socks.sock");
    let first = super::listener::bind_unix_socks_listener(&sock_path).unwrap();
    drop(first);
    let (_second_listener, bound_path) =
        super::listener::bind_unix_socks_listener(&sock_path).unwrap();
    let mode = std::fs::symlink_metadata(&bound_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let leftover_staging: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".u"))
        .collect();
    assert!(
        leftover_staging.is_empty(),
        "staging directories must be cleaned up: {leftover_staging:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ===== CLIENT-05 regression test =====

#[cfg(unix)]
#[tokio::test]
async fn unix_socks_listener_rejects_udp_associate_with_command_not_supported() {
    let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
    let manager = Arc::new(test_session_manager(minimal_config()));
    let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let handler = tokio::spawn(handle_socks_connection(
        LocalSocksStream::from(server),
        manager,
        Some(Duration::from_secs(2)),
        shutdown_rx,
    ));

    // SOCKS5 greeting (NO_AUTH) + UDP ASSOCIATE (0.0.0.0:0).
    client
        .write_all(&[
            0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00,
        ])
        .await
        .unwrap();

    let mut method = [0_u8; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(
        reply[1],
        socks5::Reply::CommandNotSupported as u8,
        "UDS SOCKS5 must fail-closed reject UDP ASSOCIATE with CommandNotSupported"
    );

    handler.await.unwrap().unwrap();
}

// ===== CLIENT-06 regression tests =====

#[tokio::test]
async fn shutdown_during_in_flight_downlink_write_flushes_remaining_frames_and_upload() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(4096);
    let metrics = Arc::new(ClientMetrics::default());
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::clone(&metrics),
        Some(Duration::from_secs(2)),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();

    // Queue a large frame1 (larger than typical loopback socket send+recv buffers
    // so `write_all_or_shutdown` suspends mid-write, or shutdown is already active
    // on return) followed by a queued frame2 that MUST NOT be dropped behind FIN.
    let frame1_payload = Bytes::from(vec![0xAA_u8; 64 * 1024]);
    let frame2_payload = Bytes::from_static(b"second-queued-frame");
    let (frames_tx, frames_rx) = mpsc::channel(16);
    frames_tx
        .send(BufferedFlowFrame {
            frame: Some(
                Frame::new(FrameType::TcpData, 0, FLOW_ID, frame1_payload.clone()).unwrap(),
            ),
            payload_len: frame1_payload.len(),
            flow_control: ClientFlowBufferControl::default(),
            session_control: ClientSessionBufferControl::default(),
        })
        .await
        .unwrap();
    frames_tx
        .send(BufferedFlowFrame {
            frame: Some(
                Frame::new(FrameType::TcpData, 0, FLOW_ID, frame2_payload.clone()).unwrap(),
            ),
            payload_len: frame2_payload.len(),
            flow_control: ClientFlowBufferControl::default(),
            session_control: ClientSessionBufferControl::default(),
        })
        .await
        .unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    // Signal shutdown immediately so `write_all_or_shutdown` sees `shutting_down = true`
    // while processing frame 1 (both the pre-fired and mid-write branches hit
    // `!keep_relaying` in `relay_tcp`).
    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    app.write_all(b"upload-final").await.unwrap();
    app.shutdown().await.unwrap();
    shutdown_tx
        .send(ShutdownSignal::from_timeout(session.task_shutdown_timeout))
        .unwrap();

    // Local application must receive ALL of frame1 + frame2 before clean EOF.
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    let mut expected = frame1_payload.to_vec();
    expected.extend_from_slice(&frame2_payload);
    assert_eq!(
        received.len(),
        expected.len(),
        "shutdown during write_all_or_shutdown must not silently truncate queued frames"
    );
    assert_eq!(received, expected);

    tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // Carrier must receive uploaded tail + TCP_CLOSE_NORMAL.
    let mut uploaded = Vec::new();
    let mut saw_close = false;
    while !saw_close {
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame(&mut carrier_reader, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        match frame.header.frame_type {
            FrameType::TcpData => uploaded.extend_from_slice(&frame.payload),
            FrameType::TcpClose => {
                let mut payload = frame.payload;
                assert_eq!(
                    TcpClose::decode(&mut payload).unwrap().close_code,
                    TCP_CLOSE_NORMAL
                );
                saw_close = true;
            }
            other => panic!("unexpected carrier frame: {other:?}"),
        }
    }
    assert_eq!(uploaded, b"upload-final");

    // Metrics must count BOTH frame1 and frame2.
    let rendered = metrics.render();
    let expected_metric = format!(
        "uncrowned_king_client_relay_bytes_total{{protocol=\"tcp\",direction=\"server_to_local\"}} {}\n",
        expected.len()
    );
    assert!(
        rendered.contains(&expected_metric),
        "expected {expected_metric}, got:\n{rendered}"
    );
}

#[tokio::test]
async fn shutdown_flush_buffered_frames_times_out_when_local_peer_stalls() {
    let (mut writer, _reader) = tokio::io::duplex(1);
    let (sender, mut frames) = mpsc::channel(4);
    let metrics = ClientMetrics::default();
    sender
        .try_send(buffered_flow_frame(data_frame(
            FLOW_ID,
            Bytes::from(vec![0x55_u8; 1024]),
        )))
        .unwrap();
    drop(sender);

    let err = super::tcp::flush_buffered_frames_before_shutdown_within(
        &mut writer,
        &mut frames,
        &metrics,
        Duration::from_millis(40),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("timed out flushing buffered downlink frames"),
        "unexpected error: {err}"
    );
}

// ===== CLIENT-07 regression test =====

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn reload_offloads_stalled_session_drain_without_blocking_caller() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ca_path = std::env::temp_dir().join(format!(
        "uk-client-reload-offload-ca-{}-{stamp}.pem",
        std::process::id()
    ));
    std::fs::write(
        &ca_path,
        include_str!("../../tests/fixtures/audit-ca-one.pem"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let mut cfg = minimal_config();
    cfg.ca_cert_path = ca_path.to_string_lossy().into_owned();
    let manager = test_session_manager(cfg.clone());

    // Place an idle session whose carrier writer stalls `poll_shutdown` for 5s.
    let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(StallingWriter)));
    raw.task_shutdown_timeout = Some(Duration::from_secs(5));
    let stalled_session = Arc::new(raw);
    manager.pool.lock().await.push(Arc::clone(&stalled_session));

    // Reload must succeed quickly without awaiting the stalled 5s `poll_shutdown`,
    // while immediately marking the old session draining and clearing the pool.
    // Serialize the succeeding reload (which calls `clear_degraded_endpoints`)
    // against parallel `session::tests` that assert on `DEGRADED_EPOCH`.
    let mut candidate = cfg;
    candidate.tcp_open_timeout_seconds = Some(7);
    let degraded_guard = crate::session::lock_degraded_state();
    let generation = tokio::time::timeout(Duration::from_secs(1), manager.reload(candidate))
        .await
        .expect("reload must not stall on blackholed carrier shutdown")
        .unwrap();
    drop(degraded_guard);
    assert_eq!(generation, 2);
    assert!(stalled_session.is_draining());
    assert!(manager.pool.lock().await.is_empty());

    let _ = std::fs::remove_file(&ca_path);
}

// ===== CLIENT-08 regression test =====

#[test]
fn udp_association_bind_addr_canonicalizes_ipv4_mapped_ipv6() {
    let mapped_loopback = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 1080);
    assert_eq!(
        udp_association_bind_addr(mapped_loopback),
        SocketAddr::from(([127, 0, 0, 1], 0))
    );

    let mapped_lan = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped()),
        1080,
    );
    assert_eq!(
        udp_association_bind_addr(mapped_lan),
        SocketAddr::from(([192, 0, 2, 10], 0))
    );

    let pure_v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1080));
    assert_eq!(
        udp_association_bind_addr(pure_v6),
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0))
    );
}

// ===== CLIENT-01 / CLIENT-06 rework regression tests =====

#[tokio::test]
async fn closed_manager_never_spawns_orphan_reapers_or_tracks_draining() {
    let manager = test_session_manager(minimal_config());
    manager.shutdown().await;
    assert!(manager.is_closed());

    let s1 = test_session(4, 4);
    let s2 = test_session(4, 4);
    let s3 = test_session(4, 4);
    s1.mark_draining();
    s3.mark_draining();

    manager.track_draining(&[Arc::clone(&s1)]).await;
    manager.spawn_reaper(Arc::clone(&s2)).await;
    manager.spawn_drain_cleanup(Arc::clone(&s3)).await;

    assert!(manager.draining_sessions.lock().await.is_empty());
    assert!(manager.reapers.lock().await.is_empty());
    assert!(s2.is_closed());
    assert!(s3.is_closed());

    s1.close_and_wait().await;
}

#[tokio::test]
async fn concurrent_live_sessions_and_shutdown_closes_all_draining_and_stale_sessions() {
    let manager = Arc::new(test_session_manager(minimal_config()));
    let mut all_sessions = Vec::new();
    for idx in 0..4 {
        let session = test_session(4, 4);
        let shutdown = session.shutdown.clone();
        session
            .tasks
            .lock()
            .await
            .spawn(ClientSessionTaskKind::CarrierReader, async move {
                shutdown.closed().await;
            });
        if idx % 2 == 0 {
            session.mark_draining();
        } else {
            session.close().await;
        }
        manager.pool.lock().await.push(Arc::clone(&session));
        all_sessions.push(session);
    }

    let (live, ()) = tokio::join!(manager.live_sessions(), manager.shutdown());
    assert!(live.is_empty());
    assert!(manager.pool.lock().await.is_empty());
    assert!(manager.draining_sessions.lock().await.is_empty());
    assert!(manager.reapers.lock().await.is_empty());
    for session in all_sessions {
        assert!(session.is_closed(), "every session must be closed");
        assert!(
            session.tasks.lock().await.is_empty(),
            "no background session tasks may leak"
        );
    }
}

#[tokio::test]
async fn shutdown_with_short_timeout_clamps_in_flight_write_and_buffered_flush_within_budget() {
    // Part A: in-flight local write must clamp `LOCAL_WRITE_SHUTDOWN_GRACE` (5s)
    // down to `task_shutdown_timeout` (120ms) when the local peer stalls.
    let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (mut writer, _reader) = tokio::io::duplex(1);
    let payload = vec![0x42_u8; 1024];
    let started = tokio::time::Instant::now();
    let task = tokio::spawn(async move {
        super::tcp::write_all_or_shutdown_with_deadline(
            &mut writer,
            &payload,
            &mut shutdown_rx,
            super::tcp::LOCAL_WRITE_SHUTDOWN_GRACE,
            Some(Duration::from_millis(120)),
        )
        .await
    });
    shutdown_tx
        .send(ShutdownSignal::from_timeout(Some(Duration::from_millis(
            120,
        ))))
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("in-flight write must be clamped to task_shutdown_timeout, not 5s grace")
        .unwrap()
        .unwrap_err();
    assert!(
        err.to_string().contains("timed out flushing local socket"),
        "unexpected error: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "elapsed {:?} exceeded clamped short timeout",
        started.elapsed()
    );

    // Part B: full `relay_tcp` shutdown with `task_shutdown_timeout = 200ms`
    // (< 5s `LOCAL_WRITE_SHUTDOWN_GRACE`) shares one deadline across upload
    // draining AND buffered downlink flushing instead of spending 5s on flush.
    #[cfg(unix)]
    {
        let (carrier_writer, _carrier_reader) = tokio::io::duplex(4096);
        let metrics = Arc::new(ClientMetrics::default());
        let session = shutdown_drain_session(
            Box::new(carrier_writer),
            Arc::clone(&metrics),
            Some(Duration::from_millis(200)),
        );
        let (local, _stalled_app) = tokio::net::UnixStream::pair().unwrap();
        let (frames_tx, frames_rx) = mpsc::channel(4);
        let big_downlink = Bytes::from(vec![0xAB_u8; 512 * 1024]);
        frames_tx
            .send(BufferedFlowFrame {
                frame: Some(
                    Frame::new(FrameType::TcpData, 0, FLOW_ID, big_downlink.clone()).unwrap(),
                ),
                payload_len: big_downlink.len(),
                flow_control: ClientFlowBufferControl::default(),
                session_control: ClientSessionBufferControl::default(),
            })
            .await
            .unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let mut flow = test_flow(Arc::clone(&session), frames_rx);
        let started = tokio::time::Instant::now();
        let relay = tokio::spawn(async move {
            relay_tcp(LocalSocksStream::Unix(local), &mut flow, shutdown_rx).await
        });
        shutdown_tx
            .send(ShutdownSignal::from_timeout(session.task_shutdown_timeout))
            .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("shutdown phases must share the 200ms deadline instead of adding 5s grace")
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out flushing"),
            "unexpected shutdown error: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "elapsed {:?} exceeded shared 200ms shutdown budget",
            started.elapsed()
        );
    }
}

#[tokio::test]
async fn shutdown_upload_carrier_stall_respects_upload_budget_flushes_downlink_without_clean_fin() {
    let metrics = Arc::new(ClientMetrics::default());
    let session = shutdown_drain_session(
        Box::new(StallingWriter),
        Arc::clone(&metrics),
        Some(Duration::from_millis(200)),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();

    // Queue a downlink frame that has already arrived from the server and send
    // upload bytes that will stall on `StallingWriter` during shutdown drain.
    let downlink_payload = Bytes::from_static(b"already-received-downlink");
    let (frames_tx, frames_rx) = mpsc::channel(4);
    frames_tx
        .send(BufferedFlowFrame {
            frame: Some(
                Frame::new(FrameType::TcpData, 0, FLOW_ID, downlink_payload.clone()).unwrap(),
            ),
            payload_len: downlink_payload.len(),
            flow_control: ClientFlowBufferControl::default(),
            session_control: ClientSessionBufferControl::default(),
        })
        .await
        .unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    // Signal shutdown before starting `relay_tcp` (marking the watch receiver
    // dirty) so `shutdown_rx` fires immediately and exercises the upload-drain
    // carrier write timeout path deterministically.
    let _ = shutdown_rx.borrow();
    shutdown_tx
        .send(ShutdownSignal::from_timeout(session.task_shutdown_timeout))
        .unwrap();
    app.write_all(b"stuck-on-carrier").await.unwrap();

    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    let started = tokio::time::Instant::now();
    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    let mut received = vec![0_u8; downlink_payload.len()];
    tokio::time::timeout(Duration::from_secs(1), app.read_exact(&mut received))
        .await
        .expect("already-buffered downlink frame must still flush after upload stall")
        .unwrap();
    assert_eq!(received, downlink_payload.as_ref());

    let err = tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("stalled carrier upload drain must stay within the 200ms shutdown budget")
        .unwrap()
        .unwrap_err();
    assert!(
        err.to_string().contains("timed out") || err.to_string().contains("shutdown"),
        "unexpected carrier stall error: {err}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "elapsed {:?} exceeded shared 200ms budget",
        started.elapsed()
    );
    assert!(
        session.is_closed(),
        "timed-out carrier session must be closed"
    );
    let rendered = metrics.render();
    assert!(
        rendered.contains("uncrowned_king_client_shutdown_upload_truncated_total 1\n"),
        "expected upload truncation metric, got:\n{rendered}"
    );
    let expected_bytes = format!(
        "uncrowned_king_client_relay_bytes_total{{protocol=\"tcp\",direction=\"server_to_local\"}} {}\n",
        downlink_payload.len()
    );
    assert!(
        rendered.contains(&expected_bytes),
        "expected flushed downlink bytes metric {expected_bytes}, got:\n{rendered}"
    );
}

// ===== Wave 2 hardening regression tests =====

#[test]
fn rcio_01_buffered_flow_frame_detaches_slab_and_enforces_minimum_charge() {
    let mut slab = BytesMut::with_capacity(256 * 1024);
    slab.resize(256 * 1024, 0x55);
    let one_byte = slab.split_to(1).freeze();
    slab.clear();
    assert!(
        !slab.try_reclaim(256 * 1024),
        "while one_byte pins the shared slab, reclaim must fail"
    );

    let flow_control = ClientFlowBufferControl::default();
    let session_control = ClientSessionBufferControl::default();
    let limit = MIN_BUFFERED_FLOW_FRAME_CHARGE * 2;

    let buffered_one = BufferedFlowFrame::new(
        Frame::new(FrameType::TcpData, 0, FLOW_ID, one_byte).unwrap(),
        flow_control.clone(),
        session_control.clone(),
        limit,
        limit * 2,
    )
    .expect("first 1-byte frame must fit under 2x minimum charge limit");
    assert!(
        slab.try_reclaim(256 * 1024),
        "BufferedFlowFrame must detach payload from FrameReader's shared BytesMut slab"
    );
    assert_eq!(
        flow_control.buffered_bytes(),
        MIN_BUFFERED_FLOW_FRAME_CHARGE
    );
    assert_eq!(
        session_control.buffered_bytes(),
        MIN_BUFFERED_FLOW_FRAME_CHARGE
    );

    let buffered_zero = BufferedFlowFrame::new(
        Frame::new(FrameType::TcpData, 0, FLOW_ID, Bytes::new()).unwrap(),
        flow_control.clone(),
        session_control.clone(),
        limit,
        limit * 2,
    )
    .expect("second 0-byte frame must fit within flow limit");
    assert_eq!(flow_control.buffered_bytes(), limit);
    assert_eq!(session_control.buffered_bytes(), limit);

    let overflow = BufferedFlowFrame::new(
        Frame::new(FrameType::TcpData, 0, FLOW_ID, Bytes::new()).unwrap(),
        flow_control.clone(),
        session_control.clone(),
        limit,
        limit * 2,
    )
    .unwrap_err();
    assert_eq!(overflow, BufferReserveError::FlowLimit);

    drop(buffered_one);
    drop(buffered_zero);
    assert_eq!(flow_control.buffered_bytes(), 0);
    assert_eq!(session_control.buffered_bytes(), 0);
}

#[tokio::test]
async fn rcio_03_aborting_in_flight_write_poisons_carrier_before_releasing_lock() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(1);
    let metrics = Arc::new(ClientMetrics::default());
    metrics.record_session_established();
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::clone(&metrics),
        Some(Duration::from_secs(2)),
    );

    let large_frame = Frame::new(
        FrameType::TcpData,
        0,
        FLOW_ID,
        Bytes::from(vec![0xAB_u8; 2048]),
    )
    .unwrap();
    let writer_session = Arc::clone(&session);
    let write_task = tokio::spawn(async move { writer_session.write_frame(&large_frame).await });

    // Observing the first wire byte deterministically proves `write_task`
    // holds the carrier writer lock and is suspended mid-frame on `duplex(1)`.
    let mut first_byte = [0_u8; 1];
    time::timeout(
        Duration::from_secs(2),
        carrier_reader.read_exact(&mut first_byte),
    )
    .await
    .expect("in-flight carrier write must emit partial bytes before abort")
    .unwrap();

    write_task.abort();
    let _ = write_task.await;

    assert!(
        session.is_closed(),
        "aborting a mid-frame write must synchronously poison the carrier session before releasing the writer lock"
    );
    let sibling_err = session
        .write_frame(&Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(&[1; 8])).unwrap())
        .await
        .unwrap_err();
    assert!(
        sibling_err.to_string().contains("closed")
            || sibling_err.to_string().contains("interrupted")
            || sibling_err.to_string().contains("shutdown"),
        "sibling write on poisoned carrier must fail closed, got: {sibling_err}"
    );
    let rendered = metrics.render();
    assert!(
        rendered.contains("uncrowned_king_client_active_sessions 0\n"),
        "poison cleanup guard must decrement active_sessions once:\n{rendered}"
    );

    // Calling `close()` afterwards must remain idempotent and never underflow metrics.
    session.close().await;
    let rendered_after = metrics.render();
    assert!(
        rendered_after.contains("uncrowned_king_client_active_sessions 0\n"),
        "repeated close after poison must not underflow active_sessions:\n{rendered_after}"
    );
}

#[tokio::test]
async fn rcio_03_zombie_udp_routes_pruned_on_reserve_and_drain() {
    // Part A: `reserve_flow_slot` prunes closed zombie routes left behind by an
    // aborted worker before enforcing `max_streams` / `max_udp_flows`.
    let mut flows = HashMap::new();
    let next_flow_id = AtomicU64::new(FIRST_CLIENT_FLOW_ID);
    let (tx1, rx1) = mpsc::channel(4);
    let id1 = reserve_flow_slot(&mut flows, 1, &next_flow_id, tx1, FlowProtocol::Udp, 1)
        .unwrap()
        .expect("initial UDP route must be admitted");
    assert_eq!(flows.len(), 1);
    drop(rx1);

    let (tx2, _rx2) = mpsc::channel(4);
    let id2 = reserve_flow_slot(&mut flows, 1, &next_flow_id, tx2, FlowProtocol::Udp, 1)
        .unwrap()
        .expect("closed zombie route must be pruned so new UDP route succeeds");
    assert_ne!(id1, id2);
    assert_eq!(flows.len(), 1);
    assert!(flows.contains_key(&id2));

    // Part B: `close_if_drained` prunes closed zombie routes so a draining
    // session cannot remain pinned forever after a worker abort.
    let session = test_session(1, 1);
    let (_flow_id, rx) = session
        .reserve_flow(FlowProtocol::Udp)
        .await
        .unwrap()
        .expect("UDP flow slot reserved");
    session.mark_draining();
    assert!(
        !session.close_if_drained().await,
        "live receiver must keep draining session open"
    );
    drop(rx);
    assert!(
        !session.has_open_flows().await,
        "has_open_flows must prune closed zombie routes"
    );
    assert_eq!(
        session.flow_count().await,
        0,
        "flow_count must ignore closed zombie routes"
    );
    assert!(
        session.close_if_drained().await,
        "draining session with only closed zombie routes must close cleanly"
    );
    assert!(session.is_closed());

    // Part C: `remove_flow` on a draining session closes the session even when
    // the requested `flow_id` was already removed upstream and only zombie
    // routes were pruned to empty the table.
    let session_c = test_session(2, 2);
    let (_zombie_id, zombie_rx) = session_c
        .reserve_flow(FlowProtocol::Udp)
        .await
        .unwrap()
        .expect("zombie UDP route reserved");
    session_c.mark_draining();
    drop(zombie_rx);
    session_c.remove_flow(999_999).await;
    assert!(
        session_c.is_closed(),
        "remove_flow pruning the final zombie route on a draining session must close it"
    );

    // Part D: Dropping the sole `ClientFlow` on a draining session without
    // calling `remove_flow` (e.g. abrupt worker abort with `idle_timeout == 0`)
    // removes the route and closes the draining session automatically.
    let session_d = test_session(2, 2);
    let (flow_id_d, frames_d) = session_d
        .reserve_flow(FlowProtocol::Udp)
        .await
        .unwrap()
        .expect("sole UDP route reserved");
    let flow_d = ClientFlow {
        id: flow_id_d,
        frames: frames_d,
        session: Arc::clone(&session_d),
        pending_local_data: Vec::new(),
        metric_guard: None,
        _slot: FlowSlot {
            _stream: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            _udp_flow: None,
        },
    };
    session_d.mark_draining();
    assert!(!session_d.is_closed());
    drop(flow_d);
    time::timeout(Duration::from_secs(2), session_d.shutdown.closed())
        .await
        .expect("dropping the sole ClientFlow on a draining session must close the session");
    assert!(session_d.is_closed());
    assert_eq!(session_d.flow_count().await, 0);
}

#[tokio::test]
async fn rcio_05_unpublished_pending_session_drop_never_inflates_metrics() {
    let metrics = Arc::new(ClientMetrics::default());
    metrics.set_ready(true);

    let make_pending = |metrics: Arc<ClientMetrics>| {
        let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
        raw.metrics = metrics;
        raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
        let session = Arc::new(raw);
        let pending = PendingClientSession::new(Arc::clone(&session));
        let shutdown = session.shutdown.clone();
        session
            .tasks
            .try_lock()
            .expect("fresh session tasks lock uncontended")
            .spawn(ClientSessionTaskKind::CarrierReader, async move {
                shutdown.closed().await;
            });
        (session, pending)
    };

    // 1. Dropping an unpublished `PendingClientSession` closes the session and
    // exits its background task without ever touching `ready_sessions` or
    // `active_sessions`.
    let (unpublished, pending) = make_pending(Arc::clone(&metrics));
    assert!(!metrics.is_ready());
    let before = metrics.render();
    assert!(
        before.contains("uncrowned_king_client_active_sessions 0\n"),
        "{before}"
    );
    assert!(
        before.contains("uncrowned_king_client_established_sessions_total 0\n"),
        "{before}"
    );

    drop(pending);
    assert!(unpublished.is_closed());
    {
        let mut tasks = unpublished.tasks.lock().await;
        drain_client_session_tasks(&mut tasks, Some(Duration::from_secs(2))).await;
        assert!(
            tasks.is_empty(),
            "unpublished session task must exit promptly"
        );
    }
    assert!(!metrics.is_ready());
    let after_drop = metrics.render();
    assert!(
        after_drop.contains("uncrowned_king_client_active_sessions 0\n"),
        "{after_drop}"
    );
    assert!(
        after_drop.contains("uncrowned_king_client_established_sessions_total 0\n"),
        "{after_drop}"
    );

    // 2. Committing via `try_mark_established()` + `into_session()` advances
    // metrics once, and `close_and_wait()` returns them cleanly to zero.
    let (_session2, pending2) = make_pending(Arc::clone(&metrics));
    assert!(pending2.try_mark_established());
    let published = pending2.into_session();
    assert!(metrics.is_ready());
    let active = metrics.render();
    assert!(
        active.contains("uncrowned_king_client_active_sessions 1\n"),
        "{active}"
    );
    assert!(
        active.contains("uncrowned_king_client_established_sessions_total 1\n"),
        "{active}"
    );

    published.close_and_wait().await;
    assert!(!metrics.is_ready());
    let closed = metrics.render();
    assert!(
        closed.contains("uncrowned_king_client_active_sessions 0\n"),
        "{closed}"
    );

    // 3. If `LifetimeRotation` marks a `Pending` session draining before pool
    // commit, `try_mark_established()` refuses to transition it to `Active` and
    // never increments `ready_sessions` or `active_sessions`.
    let (raced, pending3) = make_pending(Arc::clone(&metrics));
    assert!(raced.mark_draining());
    assert!(
        !pending3.try_mark_established(),
        "already-draining pending session must never be marked established"
    );
    assert!(!metrics.is_ready());
    drop(pending3);
    assert!(raced.is_closed());
    let after_race = metrics.render();
    assert!(
        after_race.contains("uncrowned_king_client_active_sessions 0\n"),
        "{after_race}"
    );
    assert!(
        after_race.contains("uncrowned_king_client_draining_sessions 0\n"),
        "{after_race}"
    );
    assert!(
        after_race.contains("uncrowned_king_client_established_sessions_total 1\n"),
        "{after_race}"
    );
}

#[tokio::test]
async fn rcio_06_shutdown_shares_single_deadline_across_parallel_blackholed_sessions_and_reapers() {
    let manager = test_session_manager(minimal_config());

    let make_stuck_session = || {
        let session = test_session_with_stalled_carrier(Some(Duration::from_secs(10)));
        session.tasks.try_lock().expect("fresh tasks lock").spawn(
            ClientSessionTaskKind::CarrierReader,
            async {
                std::future::pending::<()>().await;
            },
        );
        session
    };

    let s_live = make_stuck_session();
    let s_draining = make_stuck_session();
    let s_reaper = make_stuck_session();

    manager.pool.lock().await.push(Arc::clone(&s_live));
    s_draining.mark_draining();
    manager.track_draining(&[Arc::clone(&s_draining)]).await;
    manager.spawn_reaper(Arc::clone(&s_reaper)).await;

    let started = time::Instant::now();
    manager
        .shutdown_until(Some(started + Duration::from_millis(200)))
        .await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "shutdown_until must close live, draining, and reaped blackholed sessions in parallel under one 200ms deadline, took {elapsed:?}"
    );
    for (label, session) in [
        ("live", &s_live),
        ("draining", &s_draining),
        ("reaper", &s_reaper),
    ] {
        assert!(session.is_closed(), "{label} session must be closed");
        assert!(
            session.tasks.lock().await.is_empty(),
            "{label} session background tasks must be explicitly aborted and joined"
        );
    }
    assert!(
        manager.reapers.lock().await.is_empty(),
        "background reapers must be drained or aborted within the shared shutdown deadline"
    );
}

#[tokio::test]
async fn missed_rust_01_reload_task_races_shutdown_and_does_not_block_accept() {
    let (reload_handle, reload_rx) = crate::client_reload_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));

    let reload_task = spawn_reload_task_with_handler(reload_rx, shutdown_rx, move |_req| {
        let entered_tx = Arc::clone(&entered_tx);
        async move {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            // Simulate a reload stalled on filesystem I/O.
            std::future::pending::<()>().await;
        }
    });

    let cfg = minimal_config();
    let caller = tokio::spawn(async move { reload_handle.reload(cfg).await });

    time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("reload_task must pick up queued request")
        .unwrap();

    shutdown_tx
        .send(ShutdownSignal::ShuttingDown(None))
        .unwrap();
    time::timeout(Duration::from_secs(2), reload_task)
        .await
        .expect("reload_task must exit promptly when shutdown fires")
        .unwrap();

    let caller_res = time::timeout(Duration::from_secs(2), caller)
        .await
        .expect("reload caller must unblock when reload_task exits")
        .unwrap();
    assert!(
        matches!(caller_res, Err(crate::ClientReloadError::ClientStopped)),
        "expected ClientStopped after shutdown preemption, got: {caller_res:?}"
    );
}

#[tokio::test]
async fn rpp_06_rejects_padding_frame_when_padding_not_negotiated() {
    // 1. v1.0 session (`supports_padding == false`) rejects FrameType::Padding
    // and reports ErrorCode::Protocol to the server.
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(4096);
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::new(ClientMetrics::default()),
        Some(Duration::from_secs(1)),
    );
    assert!(!session.supports_padding);

    let padding = Frame::new(FrameType::Padding, 0, 0, Bytes::from_static(&[0_u8; 16])).unwrap();
    let err = handle_carrier_frame(&session, padding.clone())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("padding"),
        "expected padding protocol rejection, got: {err}"
    );
    let wire_err = time::timeout(
        Duration::from_secs(1),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(wire_err.header.frame_type, FrameType::Error);
    let mut payload = wire_err.payload;
    assert_eq!(
        ErrorPayload::decode(&mut payload).unwrap().code,
        ErrorCode::Protocol
    );

    // 2. v3.0 session (`supports_padding == true`) accepts FrameType::Padding.
    let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw.supports_padding = true;
    let v3_session = Arc::new(raw);
    handle_carrier_frame(&v3_session, padding)
        .await
        .expect("v3 session with supports_padding=true must accept PADDING frames");
}

#[test]
fn rpp_08_socks_auth_rate_limiter_throttles_non_loopback_and_exempts_loopback() {
    use std::net::Ipv6Addr;
    use std::time::Instant as StdInstant;

    let limiter = SocksAuthRateLimiter::default();
    let t0 = StdInstant::now();

    // 1. Loopback addresses (IPv4, IPv6, IPv4-mapped IPv6) are exempt.
    for loopback in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
    ] {
        for _ in 0..10 {
            assert_eq!(limiter.record_failure_at(loopback, t0), Duration::ZERO);
            assert_eq!(limiter.check_at(loopback, t0), None);
        }
    }
    assert_eq!(limiter.tracked_len(), 0);

    // 2. Non-loopback IPv4 and its IPv4-mapped IPv6 form share one bucket,
    // apply progressive backoff, and ban on the 5th failure.
    let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let v4_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 10).to_ipv6_mapped());
    assert_eq!(
        limiter.record_failure_at(v4, t0),
        Duration::from_millis(250)
    );
    assert_eq!(
        limiter.record_failure_at(v4_mapped, t0),
        Duration::from_millis(500)
    );
    assert_eq!(limiter.record_failure_at(v4, t0), Duration::from_secs(1));
    assert_eq!(limiter.record_failure_at(v4, t0), Duration::from_secs(2));
    assert_eq!(limiter.check_at(v4, t0), None);
    assert_eq!(
        limiter.record_failure_at(v4_mapped, t0),
        Duration::from_secs(2)
    );
    assert_eq!(limiter.check_at(v4, t0), Some(Duration::from_secs(5)));
    assert_eq!(
        limiter.check_at(v4_mapped, t0),
        Some(Duration::from_secs(5))
    );

    // 3. Repeat ban after expiry escalates ban duration (5s -> 10s).
    let t1 = t0 + Duration::from_secs(5);
    assert_eq!(limiter.check_at(v4, t1), None);
    for _ in 0..5 {
        let _ = limiter.record_failure_at(v4, t1);
    }
    assert_eq!(limiter.check_at(v4, t1), Some(Duration::from_secs(10)));

    // 4. Successful auth clears the source record.
    limiter.record_success(v4);
    assert_eq!(limiter.check_at(v4, t1), None);
    assert_eq!(limiter.tracked_len(), 0);

    // 5. IPv6 sources share a /64 bucket.
    let v6_a = IpAddr::V6("2001:db8:abcd:1::1".parse().unwrap());
    let v6_b = IpAddr::V6("2001:db8:abcd:1::ffff".parse().unwrap());
    for i in 0..5 {
        let ip = if i % 2 == 0 { v6_a } else { v6_b };
        let _ = limiter.record_failure_at(ip, t1);
    }
    assert_eq!(limiter.check_at(v6_b, t1), Some(Duration::from_secs(5)));

    // 6. Table saturation never evicts active bans and bounds tracked entries.
    for idx in 1..MAX_SOCKS_AUTH_TRACKED_SOURCES {
        let octet2 = u8::try_from((idx >> 8) & 0xff).unwrap();
        let octet3 = u8::try_from(idx & 0xff).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, octet2, octet3));
        let _ = limiter.record_failure_at(ip, t1);
    }
    assert_eq!(limiter.tracked_len(), MAX_SOCKS_AUTH_TRACKED_SOURCES);
    let extra = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
    let _ = limiter.record_failure_at(extra, t1);
    assert!(limiter.tracked_len() <= MAX_SOCKS_AUTH_TRACKED_SOURCES);
    assert!(
        limiter.check_at(v6_a, t1).is_some(),
        "table saturation must never evict active bans"
    );
}

#[tokio::test]
async fn rcio_06_expired_deadline_shutdown_aborts_reaped_session_tasks_deterministically() {
    let manager = test_session_manager(minimal_config());
    let s_reaper = test_session_with_stalled_carrier(Some(Duration::from_secs(10)));
    s_reaper.tasks.try_lock().expect("fresh tasks lock").spawn(
        ClientSessionTaskKind::CarrierReader,
        async {
            std::future::pending::<()>().await;
        },
    );
    manager.spawn_reaper(Arc::clone(&s_reaper)).await;

    // Passing an already-expired deadline models `drain_socks_tasks_until`
    // consuming the entire shutdown budget before `reapers` begins draining.
    manager.shutdown_until(Some(time::Instant::now())).await;

    assert!(
        s_reaper.is_closed(),
        "reaped session must be force-closed even when reaper was aborted on an expired deadline"
    );
    assert!(
        s_reaper.tasks.lock().await.is_empty(),
        "reaped session background tasks must be explicitly aborted and joined without leaking"
    );
    assert!(
        manager.reapers.lock().await.is_empty(),
        "reaper registry must be empty after shutdown"
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn rpp_08_socks_auth_handler_counts_early_rst_delays_reply_blocks_concurrent_ban_and_exempts_loopback()
 {
    let mut cfg = minimal_config();
    cfg.socks_auth = Some(SocksAuthConfig {
        username: "alice".to_owned(),
        password: "correct-password".to_owned(),
    });
    let sessions = Arc::new(test_session_manager(cfg));
    let limiter = Arc::new(SocksAuthRateLimiter::default());

    let encode_auth = |user: &str, pass: &str| -> Vec<u8> {
        let mut buf = Vec::with_capacity(3 + user.len() + pass.len());
        buf.push(0x01);
        buf.push(u8::try_from(user.len()).unwrap());
        buf.extend_from_slice(user.as_bytes());
        buf.push(u8::try_from(pass.len()).unwrap());
        buf.extend_from_slice(pass.as_bytes());
        buf
    };

    // 1. Non-loopback peer sending wrong credentials then immediately RSTing
    // must still be counted in `SocksAuthRateLimiter` (never masked by BrokenPipe).
    {
        let peer_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let s = Arc::clone(&sessions);
        let l = Arc::clone(&limiter);
        let handler = tokio::spawn(async move {
            handle_socks_connection_with_peer_ip(
                server.into(),
                Some(peer_a),
                s,
                Some(Duration::from_secs(5)),
                shutdown_rx,
                Some(l.as_ref()),
            )
            .await
        });

        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x02]);
        client
            .write_all(&encode_auth("alice", "wrong"))
            .await
            .unwrap();
        let _ = socket2::SockRef::from(&client).set_linger(Some(Duration::ZERO));
        drop(client);

        let err = time::timeout(Duration::from_secs(2), handler)
            .await
            .expect("handler must exit after backoff")
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid socks username or password"),
            "early RST must not mask PermissionDenied auth failure, got: {err}"
        );
        assert_eq!(
            limiter.tracked_len(),
            1,
            "failed auth before early RST must be recorded"
        );
    }

    // 2. Backoff executes BEFORE flushing `AUTH_STATUS_FAILURE` (`[0x01, 0x01]`).
    {
        let peer_b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 78));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let s = Arc::clone(&sessions);
        let l = Arc::clone(&limiter);
        let handler = tokio::spawn(async move {
            handle_socks_connection_with_peer_ip(
                server.into(),
                Some(peer_b),
                s,
                Some(Duration::from_secs(5)),
                shutdown_rx,
                Some(l.as_ref()),
            )
            .await
        });

        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [0x05, 0x02]);

        let started = time::Instant::now();
        client
            .write_all(&encode_auth("alice", "wrong"))
            .await
            .unwrap();
        let mut reply = [0_u8; 2];
        time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(reply, [0x01, 0x01]);
        assert!(
            elapsed >= Duration::from_millis(200),
            "250ms backoff must occur before sending AUTH_STATUS_FAILURE, took {elapsed:?}"
        );
        let _ = time::timeout(Duration::from_secs(2), handler)
            .await
            .unwrap();
    }

    // 3. Concurrent pre-established connections cannot keep verifying
    // credentials once another connection from the same source triggers a ban.
    {
        let peer_c = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 79));
        for _ in 0..4 {
            let _ = limiter.record_failure(peer_c);
        }
        assert!(limiter.check(peer_c).is_none());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client_a = TcpStream::connect(addr).await.unwrap();
        let (server_a, _) = listener.accept().await.unwrap();
        let mut client_b = TcpStream::connect(addr).await.unwrap();
        let (server_b, _) = listener.accept().await.unwrap();

        let (shutdown_a_tx, shutdown_a_rx) = watch::channel(ShutdownSignal::Running);
        let (_shutdown_b_tx, shutdown_b_rx) = watch::channel(ShutdownSignal::Running);
        let handler_a = {
            let s = Arc::clone(&sessions);
            let l = Arc::clone(&limiter);
            tokio::spawn(async move {
                handle_socks_connection_with_peer_ip(
                    server_a.into(),
                    Some(peer_c),
                    s,
                    Some(Duration::from_secs(5)),
                    shutdown_a_rx,
                    Some(l.as_ref()),
                )
                .await
            })
        };
        let handler_b = {
            let s = Arc::clone(&sessions);
            let l = Arc::clone(&limiter);
            tokio::spawn(async move {
                handle_socks_connection_with_peer_ip(
                    server_b.into(),
                    Some(peer_c),
                    s,
                    Some(Duration::from_secs(5)),
                    shutdown_b_rx,
                    Some(l.as_ref()),
                )
                .await
            })
        };

        // Both connections pass the initial pre-greeting check simultaneously.
        for c in [&mut client_a, &mut client_b] {
            c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0_u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
        }

        // Connection A submits wrong credentials -> 5th failure activates ban immediately.
        client_a
            .write_all(&encode_auth("alice", "wrong"))
            .await
            .unwrap();
        let ban_deadline = time::Instant::now() + Duration::from_secs(2);
        while limiter.check(peer_c).is_none() {
            assert!(
                time::Instant::now() < ban_deadline,
                "5th failure must activate ban before backoff completes"
            );
            tokio::task::yield_now().await;
        }

        // Connection B (already past greeting) now submits the VALID password,
        // yet must be rejected immediately by the pre-verify ban re-check.
        client_b
            .write_all(&encode_auth("alice", "correct-password"))
            .await
            .unwrap();
        let mut reply_b = [0_u8; 2];
        time::timeout(Duration::from_secs(2), client_b.read_exact(&mut reply_b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply_b,
            [0x01, 0x01],
            "banned concurrent socket must receive AUTH_STATUS_FAILURE even for valid credentials"
        );
        let err_b = time::timeout(Duration::from_secs(2), handler_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            err_b.to_string().contains("rate-limited"),
            "expected rate-limited rejection, got: {err_b}"
        );

        // Preempt connection A's 2s backoff via shutdown.
        shutdown_a_tx
            .send(ShutdownSignal::ShuttingDown(None))
            .unwrap();
        let _ = time::timeout(Duration::from_secs(2), handler_a)
            .await
            .unwrap();
    }

    // 4. Loopback peers via real `handle_socks_connection_with_auth_limiter`
    // remain completely exempt even after 6 failed auth attempts.
    {
        let loopback_limiter = Arc::new(SocksAuthRateLimiter::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for _ in 0..6 {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
            let s = Arc::clone(&sessions);
            let l = Arc::clone(&loopback_limiter);
            let handler = tokio::spawn(async move {
                handle_socks_connection_with_auth_limiter(
                    server.into(),
                    s,
                    Some(Duration::from_secs(5)),
                    shutdown_rx,
                    Some(l.as_ref()),
                )
                .await
            });
            client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0_u8; 2];
            client.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            client
                .write_all(&encode_auth("alice", "wrong"))
                .await
                .unwrap();
            let mut r = [0_u8; 2];
            client.read_exact(&mut r).await.unwrap();
            assert_eq!(r, [0x01, 0x01]);
            let _ = time::timeout(Duration::from_secs(2), handler)
                .await
                .unwrap();
        }
        assert_eq!(
            loopback_limiter.tracked_len(),
            0,
            "loopback peers must never be tracked or banned"
        );
    }
}

#[tokio::test]
async fn c1_cl_01_draining_health_session_closes_on_zombie_prune_and_open_cancellation() {
    // Part A: `mark_draining` clears `health_session`, `mark_health_session`
    // rejects draining sessions, and pruning the last zombie route via
    // `has_open_flows` or a contended `ClientFlow::drop` closes the draining
    // session instead of stranding it behind the old `had_entries` guard.
    let session = test_session(2, 2);
    assert!(session.mark_health_session());
    assert!(session.is_health_session());

    let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    let (flow_id, frames) = session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    let flow = ClientFlow {
        id: flow_id,
        frames,
        session: Arc::clone(&session),
        pending_local_data: Vec::new(),
        metric_guard: None,
        _slot: admission.slot,
    };

    assert!(session.mark_draining());
    assert!(
        !session.is_health_session(),
        "draining session must immediately lose health_session status"
    );
    assert!(
        !session.mark_health_session(),
        "mark_health_session must refuse a draining session"
    );

    // Hold `session.flows` while dropping `flow` so `ClientFlow::drop` hits the
    // contended path, closes `frames`, and spawns `session.remove_flow(flow_id)`.
    let flows_guard = session.flows.lock().await;
    drop(flow);
    drop(flows_guard);

    // Calling `has_open_flows` immediately (even before spawned `remove_flow`)
    // prunes the closed zombie route and MUST close the draining session.
    assert!(!session.has_open_flows().await);
    assert!(
        session.is_closed(),
        "pruning the final zombie route on a draining session via has_open_flows must close it"
    );

    // Part B: Dropping `ClientSession::open_flow` and `open_udp_flow` while
    // suspended in `send_*_open` (waiting on `writer.lock()`) must clean up the
    // reserved route and close a draining session automatically.
    for is_udp in [false, true] {
        let s = test_session(2, 2);
        let writer_guard = s.writer.lock().await;
        let protocol = if is_udp {
            FlowProtocol::Udp
        } else {
            FlowProtocol::Tcp
        };
        let admission = s.try_admit(protocol).unwrap();
        let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 8080);

        let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let open_task = if is_udp {
            let s_clone = Arc::clone(&s);
            tokio::spawn(async move {
                let _ = s_clone
                    .open_udp_flow(target, admission, &mut cancel_rx)
                    .await;
            })
        } else {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_peer, _) = listener.accept().await.unwrap();
            let s_clone = Arc::clone(&s);
            tokio::spawn(async move {
                let mut local = LocalSocksStream::from(local);
                let mut pending = PendingOpenLocalData::default();
                let _ = s_clone
                    .open_flow(target, admission, &mut local, &mut pending, &mut cancel_rx)
                    .await;
            })
        };

        // Wait deterministically until `reserve_flow` has inserted the route
        // and the task is parked on `writer.lock()`.
        let reserve_deadline = time::Instant::now() + Duration::from_secs(2);
        while s.flows.lock().await.is_empty() {
            assert!(
                time::Instant::now() < reserve_deadline,
                "open task did not reserve flow route (is_udp={is_udp})"
            );
            tokio::task::yield_now().await;
        }

        s.mark_draining();
        assert!(!s.is_closed());

        // Abort the task mid-`send_*_open` (before `wait_for_*_open_frame`).
        open_task.abort();
        let _ = open_task.await;
        drop(cancel_tx);
        drop(writer_guard);

        time::timeout(Duration::from_secs(2), s.shutdown.closed())
            .await
            .expect("aborting open_flow/open_udp_flow must close the drained session");
        assert!(s.is_closed());
        assert!(s.flows.lock().await.is_empty());
    }
}

#[tokio::test]
async fn c1_cl_02_deadline_write_lock_timeout_does_not_kill_healthy_shared_carrier() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(65_536);
    let metrics = Arc::new(ClientMetrics::default());
    let session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::clone(&metrics),
        Some(Duration::from_secs(5)),
    );

    let ping = Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(&[7; 8])).unwrap();

    // Hold `session.writer` to simulate Flow A performing a healthy write.
    let writer_guard = session.writer.lock().await;
    let err_single = session
        .write_frame_with_deadline(
            &ping,
            Some(time::Instant::now() + Duration::from_millis(30)),
        )
        .await
        .expect_err("lock contention past deadline must time out");
    assert!(
        err_single.to_string().contains("timed out"),
        "unexpected single-frame timeout error: {err_single}"
    );
    assert!(
        !session.is_closed(),
        "pre-write lock timeout in write_frame_with_deadline must NOT close healthy shared carrier"
    );

    let err_batch = session
        .write_frames_with_deadline(
            std::slice::from_ref(&ping),
            Some(time::Instant::now() + Duration::from_millis(30)),
        )
        .await
        .expect_err("batch lock contention past deadline must time out");
    assert!(
        err_batch.to_string().contains("timed out"),
        "unexpected batch timeout error: {err_batch}"
    );
    assert!(
        !session.is_closed(),
        "pre-write lock timeout in write_frames_with_deadline must NOT close healthy shared carrier"
    );
    drop(writer_guard);

    // Zero timeout on `write_frame_or_shutdown` must also reject before arming
    // `WriteInFlightGuard` (leaving `session.is_closed() == false`).
    {
        let mut writer = session.writer.lock().await;
        let err_zero =
            write_frame_or_shutdown(&mut *writer, &ping, &session.shutdown, Some(Duration::ZERO))
                .await
                .expect_err("zero write timeout must reject pre-write");
        assert!(err_zero.to_string().contains("timed out"), "{err_zero}");
    }
    assert!(
        !session.is_closed(),
        "zero write timeout must not poison carrier before writing bytes"
    );

    // Flow A can still cleanly transmit `TCP_CLOSE_NORMAL` over the intact carrier.
    session
        .send_tcp_close(FLOW_ID, TCP_CLOSE_NORMAL)
        .await
        .expect("healthy shared carrier must remain usable after sibling lock timeout");
    let close_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close_frame.header.frame_type, FrameType::TcpClose);
    assert_eq!(close_frame.header.id, FLOW_ID);

    // Contrast: a real mid-write stall DOES poison and close the session.
    let stalled_session = shutdown_drain_session(
        Box::new(StallingWriter),
        Arc::new(ClientMetrics::default()),
        Some(Duration::from_secs(5)),
    );
    let stall_err = stalled_session
        .write_frame_with_deadline(
            &ping,
            Some(time::Instant::now() + Duration::from_millis(40)),
        )
        .await
        .expect_err("stalled mid-write must time out");
    assert!(stall_err.to_string().contains("timed out"), "{stall_err}");
    assert!(
        stalled_session.is_closed(),
        "real mid-write timeout must still poison and close the carrier session"
    );
}

struct MockDatagramChannel {
    max_size: std::sync::atomic::AtomicUsize,
    force_too_large: AtomicBool,
    force_unavailable: AtomicBool,
    sent: StdMutex<Vec<Bytes>>,
    sent_notify: Notify,
}

impl MockDatagramChannel {
    fn new(max_size: usize) -> Self {
        Self {
            max_size: std::sync::atomic::AtomicUsize::new(max_size),
            force_too_large: AtomicBool::new(false),
            force_unavailable: AtomicBool::new(false),
            sent: StdMutex::new(Vec::new()),
            sent_notify: Notify::new(),
        }
    }

    fn take_sent(&self) -> Vec<Bytes> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

impl DatagramChannel for MockDatagramChannel {
    fn send(&self, datagram: Bytes) -> DatagramSendOutcome {
        if self.force_unavailable.load(Ordering::Acquire) {
            return DatagramSendOutcome::Unavailable;
        }
        if self.force_too_large.swap(false, Ordering::AcqRel) {
            return DatagramSendOutcome::TooLarge;
        }
        if datagram.len() > self.max_size.load(Ordering::Acquire) {
            return DatagramSendOutcome::TooLarge;
        }
        self.sent.lock().unwrap().push(datagram);
        self.sent_notify.notify_waiters();
        DatagramSendOutcome::Sent
    }

    fn recv(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Bytes>> + Send + '_>> {
        Box::pin(std::future::pending())
    }

    fn max_datagram_size(&self) -> Option<usize> {
        Some(self.max_size.load(Ordering::Acquire))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c1_cl_03_datagram_only_oversized_reused_flow_preserves_flow_and_send_error_sends_udp_close()
 {
    let mock_dgram = Arc::new(MockDatagramChannel::new(100));
    let (carrier_writer, mut mock_peer) = tokio::io::duplex(65_536);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(carrier_writer)));
    raw.supports_udp_datagram = true;
    raw.supports_udp_stream_fallback = false;
    raw.datagrams = Some(Arc::clone(&mock_dgram) as BoxedDatagramChannel);
    // Start at flow_id = 65 (2-byte varint overhead vs 1-byte for flow_id = 1).
    raw.next_flow_id = AtomicU64::new(65);
    let session = Arc::new(raw);

    assert_eq!(session.max_udp_payload_len_for(FIRST_CLIENT_FLOW_ID), 99);
    assert_eq!(session.max_udp_payload_len_for(65), 98);

    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(Arc::clone(&session));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut control = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let relay = tokio::spawn(relay_udp_association(
        accepted.into(),
        Arc::clone(&manager),
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        shutdown_rx,
    ));

    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    let relay_addr = SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5353);

    // 1. First datagram (50 bytes) opens flow_id = 65 and sends over DATAGRAM.
    udp.send_to(
        &socks5::encode_udp_datagram(&target, &[0x11; 50]).unwrap(),
        relay_addr,
    )
    .await
    .unwrap();
    let open = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open.header.frame_type, FrameType::UdpOpen);
    assert_eq!(open.header.id, 65);
    handle_carrier_frame(
        &session,
        Frame::new(FrameType::UdpData, 0, open.header.id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();

    let dgram_deadline = time::Instant::now() + Duration::from_secs(2);
    while mock_dgram.sent.lock().unwrap().is_empty() {
        assert!(time::Instant::now() < dgram_deadline);
        tokio::task::yield_now().await;
    }
    let first_sent = mock_dgram.take_sent();
    assert_eq!(first_sent.len(), 1);
    let (decoded_id, decoded_payload) = datagram::decode(first_sent[0].clone()).unwrap();
    assert_eq!(decoded_id, 65);
    assert_eq!(decoded_payload.len(), 50);

    // 2. Send a 99-byte datagram (passes `FIRST_CLIENT_FLOW_ID` 99-byte pre-screen,
    // exceeds `flow_id = 65` 98-byte limit) AND a mid-flight `TooLarge` datagram
    // (PMTU shrink during `channel.send`), followed by a valid 40-byte datagram.
    // Neither oversized packet may tear down flow 65 or trigger a second UDP_OPEN.
    udp.send_to(
        &socks5::encode_udp_datagram(&target, &[0x22; 99]).unwrap(),
        relay_addr,
    )
    .await
    .unwrap();
    mock_dgram.force_too_large.store(true, Ordering::Release);
    udp.send_to(
        &socks5::encode_udp_datagram(&target, &[0x33; 45]).unwrap(),
        relay_addr,
    )
    .await
    .unwrap();
    udp.send_to(
        &socks5::encode_udp_datagram(&target, &[0x44; 40]).unwrap(),
        relay_addr,
    )
    .await
    .unwrap();

    let second_deadline = time::Instant::now() + Duration::from_secs(2);
    while mock_dgram.sent.lock().unwrap().is_empty() {
        assert!(
            time::Instant::now() < second_deadline,
            "valid 40-byte datagram was not delivered on preserved flow 65"
        );
        tokio::task::yield_now().await;
    }
    let second_sent = mock_dgram.take_sent();
    assert_eq!(second_sent.len(), 1);
    let (decoded_id, decoded_payload) = datagram::decode(second_sent[0].clone()).unwrap();
    assert_eq!(
        decoded_id, 65,
        "flow 65 must be preserved across oversized drops"
    );
    assert_eq!(decoded_payload.as_ref(), &[0x44; 40]);

    // 3. Real send failure (`Unavailable`) on a live carrier must emit
    // `UDP_CLOSE(UDP_CLOSE_ERROR)` for flow 65 before removing the route.
    mock_dgram.force_unavailable.store(true, Ordering::Release);
    udp.send_to(
        &socks5::encode_udp_datagram(&target, &[0x55; 20]).unwrap(),
        relay_addr,
    )
    .await
    .unwrap();
    let close = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .expect("send error on live carrier must emit UDP_CLOSE")
    .unwrap();
    assert_eq!(
        close.header.frame_type,
        FrameType::UdpClose,
        "expected UDP_CLOSE for failed flow 65 (not a duplicate UDP_OPEN)"
    );
    assert_eq!(close.header.id, 65);
    let mut close_payload = close.payload;
    assert_eq!(
        UdpClose::decode(&mut close_payload).unwrap().close_code,
        UDP_CLOSE_ERROR
    );

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    let _ = time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("udp association must exit on shutdown");
}

#[tokio::test]
async fn c1_cl_04_relay_tcp_honors_broadcast_shutdown_deadline_after_in_flight_upload() {
    let close_entered = Arc::new(Notify::new());
    let waker = Arc::new(StdMutex::new(None::<std::task::Waker>));
    let released = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(ClientMetrics::default());
    // Session `task_shutdown_timeout` is intentionally long (10s); the listener
    // broadcasts a much shorter shared deadline (80ms) while an upload write is
    // in flight.
    let session = shutdown_drain_session(
        Box::new(GatedCloseWriter {
            close_entered: Arc::clone(&close_entered),
            waker: Arc::clone(&waker),
            released: Arc::clone(&released),
        }),
        Arc::clone(&metrics),
        Some(Duration::from_secs(10)),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();
    let (_frames_tx, frames_rx) = mpsc::channel(4);
    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    // Start an upload write and wait deterministically until `relay_tcp` is
    // suspended inside `flow.session.send_tcp_data_shaped(...)`.
    app.write_all(b"in-flight-upload").await.unwrap();
    time::timeout(Duration::from_secs(2), close_entered.notified())
        .await
        .expect("upload write must enter GatedCloseWriter");

    // Broadcast a shared listener shutdown deadline 80ms from now, wait until
    // that deadline has elapsed, and THEN release the in-flight upload write.
    let shared_deadline = time::Instant::now() + Duration::from_millis(80);
    shutdown_tx
        .send(ShutdownSignal::ShuttingDown(Some(shared_deadline)))
        .unwrap();
    time::sleep_until(shared_deadline + Duration::from_millis(15)).await;

    let resumed = time::Instant::now();
    released.store(true, Ordering::Release);
    if let Some(task_waker) = waker.lock().unwrap().take() {
        task_waker.wake();
    }

    // `relay_tcp` must observe the already-elapsed shared deadline immediately
    // on the next loop iteration (never resetting a fresh 10s budget!) and
    // fail closed without sending a clean local FIN.
    let err = time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("relay_tcp must honor the broadcast shutdown_deadline instead of recomputing 10s")
        .unwrap()
        .expect_err("already-elapsed broadcast deadline must fail closed without a clean FIN");
    assert!(
        err.to_string().contains("timed out"),
        "unexpected shutdown error after elapsed broadcast deadline: {err}"
    );
    assert!(
        resumed.elapsed() < Duration::from_secs(1),
        "relay_tcp took {:?} after in-flight upload finished past shared deadline",
        resumed.elapsed()
    );
    assert!(
        metrics
            .render()
            .contains("uncrowned_king_client_shutdown_upload_truncated_total 1\n"),
        "expected upload truncation metric after shared deadline expiry, got:\n{}",
        metrics.render()
    );
}

struct GatedFirstFlushWriter {
    inner: tokio::io::DuplexStream,
    gate_armed: AtomicBool,
    flush_entered: Arc<Notify>,
    released: Arc<AtomicBool>,
    waker: Arc<StdMutex<Option<std::task::Waker>>>,
}

impl AsyncWrite for GatedFirstFlushWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
            std::task::Poll::Pending => return std::task::Poll::Pending,
            std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
            std::task::Poll::Ready(Ok(())) => {}
        }
        if !self.gate_armed.load(Ordering::Acquire) {
            return std::task::Poll::Ready(Ok(()));
        }
        self.flush_entered.notify_one();
        if self.released.load(Ordering::Acquire) {
            self.gate_armed.store(false, Ordering::Release);
            return std::task::Poll::Ready(Ok(()));
        }
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.released.load(Ordering::Acquire) {
            self.gate_armed.store(false, Ordering::Release);
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn c1_cl_04_pending_local_data_shutdown_preserves_order_and_drains_local_tail() {
    let (carrier_writer, mut carrier_reader) = tokio::io::duplex(65_536);
    let flush_entered = Arc::new(Notify::new());
    let released = Arc::new(AtomicBool::new(false));
    let waker = Arc::new(StdMutex::new(None::<std::task::Waker>));
    let metrics = Arc::new(ClientMetrics::default());

    let mut raw = Arc::try_unwrap(shutdown_drain_session(
        Box::new(GatedFirstFlushWriter {
            inner: carrier_writer,
            gate_armed: AtomicBool::new(true),
            flush_entered: Arc::clone(&flush_entered),
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        }),
        Arc::clone(&metrics),
        Some(Duration::from_secs(5)),
    ))
    .ok()
    .unwrap();
    // Force chunking inside `flush_pending_local_data_or_shutdown` so both the
    // inner slice continuation (`offset..`) and subsequent queued `Bytes` items
    // are handed off to `drain_upload_before_shutdown_until`.
    raw.data_frame_size = 9;
    let session = Arc::new(raw);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut app, _) = listener.accept().await.unwrap();
    let (_frames_tx, frames_rx) = mpsc::channel(4);
    let mut flow = test_flow(Arc::clone(&session), frames_rx);
    flow.pending_local_data = vec![
        Bytes::from_static(b"pending-1pending-2"),
        Bytes::from_static(b"pending-3"),
    ];
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let relay = tokio::spawn(async move { relay_tcp(local.into(), &mut flow, shutdown_rx).await });

    // Wait deterministically until the first 9-byte chunk ("pending-1") is
    // mid-flush inside `flush_pending_local_data_or_shutdown`.
    time::timeout(Duration::from_secs(2), flush_entered.notified())
        .await
        .expect("first pending chunk must reach carrier flush");

    // Queue a local tail + EOF, then broadcast shutdown before releasing chunk 1.
    app.write_all(b"tail-eof!").await.unwrap();
    app.shutdown().await.unwrap();
    shutdown_tx
        .send(ShutdownSignal::from_timeout(Some(Duration::from_secs(2))))
        .unwrap();

    released.store(true, Ordering::Release);
    if let Some(task_waker) = waker.lock().unwrap().take() {
        task_waker.wake();
    }

    time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("relay_tcp must finish draining pending_local_data and local tail")
        .unwrap()
        .expect("clean local EOF within shutdown deadline must succeed");

    // Verify all chunks arrive in strict wire order, followed by TCP_CLOSE_NORMAL.
    let mut received_data = Vec::new();
    for _ in 0..4 {
        let frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut carrier_reader, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(frame.header.frame_type, FrameType::TcpData);
        assert_eq!(frame.header.id, FLOW_ID);
        received_data.push(frame.payload);
    }
    assert_eq!(
        received_data,
        vec![
            Bytes::from_static(b"pending-1"),
            Bytes::from_static(b"pending-2"),
            Bytes::from_static(b"pending-3"),
            Bytes::from_static(b"tail-eof!"),
        ],
        "remaining pending_local_data chunks and local tail must arrive intact and in order"
    );

    let close = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut carrier_reader, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close.header.frame_type, FrameType::TcpClose);
    let mut close_payload = close.payload;
    assert_eq!(
        TcpClose::decode(&mut close_payload).unwrap().close_code,
        TCP_CLOSE_NORMAL
    );

    // Local peer must receive clean EOF after shutdown completes.
    let mut eof = [0_u8; 1];
    assert_eq!(
        time::timeout(Duration::from_secs(2), app.read(&mut eof))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn c1_cl_04_maintain_health_session_exits_when_shutdown_sender_drops_while_running() {
    // Case A: sender dropped while `Running` before the first loop iteration ->
    // exits immediately without dialing.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        drop(shutdown_tx);
        let mgr = Arc::clone(&manager);
        let maintainer = tokio::spawn(async move {
            mgr.maintain_health_session(shutdown_rx).await;
        });
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .expect("maintainer must exit immediately when shutdown_tx is already dropped")
            .unwrap();
        assert!(
            manager
                .metrics
                .render()
                .contains("uncrowned_king_client_session_connect_attempts_total 0\n"),
            "maintainer must not dial after shutdown channel closed:\n{}",
            manager.metrics.render()
        );
    }

    // Case B: connect fails into `wait_before_maintainer_retry`, then
    // `shutdown_tx` is dropped while still `Running` -> must exit promptly
    // instead of spinning at 0ms.
    {
        let mut cfg = minimal_config();
        cfg.server_connect_retry_delay_millis = Some(10_000);
        let manager = Arc::new(test_session_manager(cfg));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let mgr = Arc::clone(&manager);
        let maintainer = tokio::spawn(async move {
            mgr.maintain_health_session(shutdown_rx).await;
        });

        // Wait deterministically until the first failing connect attempt has
        // entered `wait_before_maintainer_retry`.
        let attempt_deadline = time::Instant::now() + Duration::from_secs(2);
        while !manager
            .metrics
            .render()
            .contains("uncrowned_king_client_session_connect_failures_total 1\n")
        {
            assert!(
                time::Instant::now() < attempt_deadline,
                "maintainer did not complete initial failing connect attempt; metrics:\n{}",
                manager.metrics.render()
            );
            tokio::task::yield_now().await;
        }

        // Drop `shutdown_tx` without sending `ShuttingDown` (simulating outer
        // listener future drop/abort).
        drop(shutdown_tx);
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .expect("maintainer must exit cleanly when shutdown_tx drops during retry wait")
            .unwrap();
        assert!(
            manager
                .metrics
                .render()
                .contains("uncrowned_king_client_session_connect_attempts_total 1\n"),
            "maintainer must not spin extra connect attempts after shutdown_tx drops:\n{}",
            manager.metrics.render()
        );
    }
}

#[tokio::test]
async fn c1_cl_01_flow_count_and_empty_remove_flow_close_draining_session_without_metric_drift() {
    // Part A: `flow_count()` pruning the last zombie route on a draining
    // session synchronously closes it via `finalize_closed_state()` with zero
    // drift on `active_sessions`, `draining_sessions`, and `ready_sessions`.
    {
        let metrics = Arc::new(ClientMetrics::default());
        metrics.set_ready(true);
        let mut raw = Arc::try_unwrap(test_session(2, 2)).ok().unwrap();
        raw.metrics = Arc::clone(&metrics);
        raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
        let session = Arc::new(raw);

        assert!(session.mark_established());
        assert!(metrics.is_ready(), "active session must make client ready");
        let (_flow_id, rx) = session
            .reserve_flow(FlowProtocol::Tcp)
            .await
            .unwrap()
            .unwrap();
        assert!(session.mark_draining());
        assert!(
            !metrics.is_ready(),
            "draining sole session must clear ready_sessions"
        );
        let mid = metrics.render();
        assert!(
            mid.contains("uncrowned_king_client_active_sessions 1\n"),
            "{mid}"
        );
        assert!(
            mid.contains("uncrowned_king_client_draining_sessions 1\n"),
            "{mid}"
        );

        // Drop receiver so the route becomes a closed zombie route, then call `flow_count()`.
        drop(rx);
        assert_eq!(session.flow_count().await, 0);
        assert!(
            session.is_closed(),
            "flow_count pruning the final zombie route on a draining session must close it"
        );
        assert!(!metrics.is_ready());
        let after = metrics.render();
        assert!(
            after.contains("uncrowned_king_client_active_sessions 0\n"),
            "{after}"
        );
        assert!(
            after.contains("uncrowned_king_client_draining_sessions 0\n"),
            "{after}"
        );

        // Subsequent `close()` must remain idempotent without underflowing metrics.
        session.close().await;
        let idempotent = metrics.render();
        assert!(
            idempotent.contains("uncrowned_king_client_active_sessions 0\n"),
            "{idempotent}"
        );
        assert!(
            idempotent.contains("uncrowned_king_client_draining_sessions 0\n"),
            "{idempotent}"
        );
    }

    // Part B: Calling `remove_flow` on a draining session whose `flows` table
    // is already empty still closes it cleanly (no `had_entries` wedge).
    {
        let metrics = Arc::new(ClientMetrics::default());
        metrics.set_ready(true);
        let mut raw = Arc::try_unwrap(test_session(2, 2)).ok().unwrap();
        raw.metrics = Arc::clone(&metrics);
        raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
        let session = Arc::new(raw);

        assert!(session.mark_established());
        assert!(session.mark_draining());
        assert!(!session.is_closed());
        assert!(session.flows.lock().await.is_empty());

        session.remove_flow(42).await;
        assert!(
            session.is_closed(),
            "remove_flow on an already-empty draining session must close it"
        );
        assert!(!metrics.is_ready());
        let rendered = metrics.render();
        assert!(
            rendered.contains("uncrowned_king_client_active_sessions 0\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("uncrowned_king_client_draining_sessions 0\n"),
            "{rendered}"
        );
    }
}

#[test]
fn c1_cl_05_socks_auth_rate_limiter_preserves_ban_escalation_after_ban_expiry_under_saturation() {
    let limiter = SocksAuthRateLimiter::default();
    let target = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let mut now = std::time::Instant::now();

    // Seed one genuinely stale unbanned entry at t0 so at t_post_ban
    // `entries.retain` frees a slot without needing the fallback unbanned-victim scan.
    let stale_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let _ = limiter.record_failure_at(stale_ip, now);

    // Escalate through bans 5s -> 10s -> 20s -> 40s -> 80s (ban_count == 5).
    for expected_secs in [5_u64, 10, 20, 40, 80] {
        for _ in 0..SOCKS_AUTH_FAILURES_BEFORE_BAN {
            let _ = limiter.record_failure_at(target, now);
        }
        assert_eq!(
            limiter.check_at(target, now),
            Some(Duration::from_secs(expected_secs)),
            "expected {expected_secs}s ban during escalation"
        );
        now += Duration::from_secs(expected_secs + 1);
    }

    // `now` is 1 second after the 80s ban expired: `now - window_start == 81s >= 60s`,
    // while `now - banned_until == 1s < 60s`. Fill the remaining slots up to
    // `MAX_SOCKS_AUTH_TRACKED_SOURCES` and insert one more source to trigger
    // `entries.retain(|_, rec| !rec.is_stale(now))`. Under the old bug, `target`
    // was evicted alongside `stale_ip` and its `ban_count` reset to 0.
    let t_post_ban = now;
    assert!(limiter.check_at(target, t_post_ban).is_none());
    for idx in 1..=(MAX_SOCKS_AUTH_TRACKED_SOURCES - 2) {
        let ip = IpAddr::V4(Ipv4Addr::new(
            203,
            0,
            u8::try_from((idx >> 8) & 0xff).unwrap(),
            u8::try_from(idx & 0xff).unwrap(),
        ));
        for _ in 0..SOCKS_AUTH_FAILURES_BEFORE_BAN {
            let _ = limiter.record_failure_at(ip, t_post_ban);
        }
    }
    assert_eq!(limiter.tracked_len(), MAX_SOCKS_AUTH_TRACKED_SOURCES);
    let trigger_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let _ = limiter.record_failure_at(trigger_ip, t_post_ban);
    assert_eq!(limiter.tracked_len(), MAX_SOCKS_AUTH_TRACKED_SOURCES);

    // Next 5 failures from `target` inside the 60s post-ban window MUST still
    // see `ban_count == 5` and escalate to Ban #6 (160s), NOT reset to 5s.
    for _ in 0..SOCKS_AUTH_FAILURES_BEFORE_BAN {
        let _ = limiter.record_failure_at(target, t_post_ban);
    }
    assert_eq!(
        limiter.check_at(target, t_post_ban),
        Some(Duration::from_secs(160)),
        "ban_count must survive table-saturation stale pruning during post-ban escalation window"
    );

    // After 61s of quiet past Ban #6's expiry, `target` becomes genuinely stale
    // and IS pruned when a fresh source arrives at capacity.
    let t_quiet = t_post_ban + Duration::from_secs(160 + 61);
    let fresh_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let _ = limiter.record_failure_at(fresh_ip, t_quiet);
    assert!(limiter.tracked_len() <= MAX_SOCKS_AUTH_TRACKED_SOURCES);
    for _ in 0..SOCKS_AUTH_FAILURES_BEFORE_BAN {
        let _ = limiter.record_failure_at(target, t_quiet);
    }
    assert_eq!(
        limiter.check_at(target, t_quiet),
        Some(Duration::from_secs(5)),
        "after a full 60s quiet window post-ban, escalation must reset cleanly to 5s"
    );
}

#[tokio::test]
async fn c1_cl_07_huge_shutdown_timeout_never_panics_on_instant_overflow() {
    assert!(
        checked_deadline_after(Some(Duration::from_secs(u64::MAX))).is_none(),
        "overflowing Duration must degrade to None rather than panicking"
    );

    // 1. `drain_socks_tasks` with `Duration::from_secs(u64::MAX)`.
    let mut connections = JoinSet::new();
    connections.spawn(async {});
    drain_socks_tasks(&mut connections, Some(Duration::from_secs(u64::MAX))).await;
    assert!(connections.is_empty());

    // 2. `ClientSessionManager::shutdown` with `shutdown_timeout_seconds = Some(u64::MAX)`.
    let mut cfg = minimal_config();
    cfg.shutdown_timeout_seconds = Some(u64::MAX);
    let manager = test_session_manager(cfg);
    let session = test_session(2, 2);
    manager.pool.lock().await.push(Arc::clone(&session));
    manager.shutdown().await;
    assert!(session.is_closed());

    // 3. `ClientSession::close_and_wait_with_deadline_watch` with `task_shutdown_timeout = Some(u64::MAX)`.
    let (carrier_writer, _carrier_reader) = tokio::io::duplex(64);
    let huge_session = shutdown_drain_session(
        Box::new(carrier_writer),
        Arc::new(ClientMetrics::default()),
        Some(Duration::from_secs(u64::MAX)),
    );
    let (_tx, mut deadline_rx) = watch::channel(ManagerShutdownSignal::Running);
    huge_session
        .close_and_wait_with_deadline_watch(&mut deadline_rx)
        .await;
    assert!(huge_session.is_closed());

    // 4. `flush_buffered_frames_before_shutdown_within` with `Duration::from_secs(u64::MAX)`.
    let (mut writer, mut reader) = tokio::io::duplex(256);
    let (tx, mut frames) = mpsc::channel(4);
    tx.send(buffered_data_frame(Bytes::from_static(b"ok")))
        .await
        .unwrap();
    drop(tx);
    flush_buffered_frames_before_shutdown_within(
        &mut writer,
        &mut frames,
        &ClientMetrics::default(),
        Duration::from_secs(u64::MAX),
    )
    .await
    .unwrap();
    let mut buf = [0_u8; 2];
    reader.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
}

#[tokio::test]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn c2_rust_02_session_manager_reload_caps_concurrent_hung_validations() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
        mpsc as std_mpsc,
    };

    let manager = test_session_manager(minimal_config());
    let permits = Arc::new(Semaphore::new(
        super::session_manager::MAX_IN_FLIGHT_RELOAD_VALIDATIONS,
    ));
    let invocations = Arc::new(AtomicUsize::new(0));
    let (tx1, rx1) = std_mpsc::channel::<()>();
    let (tx2, rx2) = std_mpsc::channel::<()>();
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

    for rx in [rx1, rx2] {
        let inv = Arc::clone(&invocations);
        let started = started_tx.clone();
        let err = manager
            .reload_with_validator_and_permits(
                minimal_config(),
                Duration::from_millis(50),
                &permits,
                move |_| {
                    inv.fetch_add(1, AtomicOrdering::SeqCst);
                    let _ = started.send(());
                    let _ = rx.recv();
                    Ok(super::session_manager::ValidatedReloadTls::None)
                },
            )
            .await
            .expect_err("stalled reload validator must time out");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected timeout error: {err}"
        );
    }

    for _ in 0..2 {
        time::timeout(Duration::from_secs(5), started_rx.recv())
            .await
            .expect("blocking reload validator thread must enter closure")
            .expect("started channel must remain open");
    }
    assert_eq!(invocations.load(AtomicOrdering::SeqCst), 2);
    assert_eq!(permits.available_permits(), 0);
    assert_eq!(manager.config.snapshot().generation, 1);

    let inv3 = Arc::clone(&invocations);
    let saturated_err = time::timeout(
        Duration::from_secs(2),
        manager.reload_with_validator_and_permits(
            minimal_config(),
            Duration::from_secs(5),
            &permits,
            move |_| {
                inv3.fetch_add(1, AtomicOrdering::SeqCst);
                Ok(super::session_manager::ValidatedReloadTls::None)
            },
        ),
    )
    .await
    .expect("saturated reload validation must fail fast without waiting for timeout")
    .expect_err("saturated reload validation must reject");
    assert!(
        saturated_err.to_string().contains("already in flight"),
        "unexpected saturated error: {saturated_err}"
    );
    assert_eq!(
        invocations.load(AtomicOrdering::SeqCst),
        2,
        "saturated reload validation must not spawn another blocking thread"
    );
    assert_eq!(manager.config.snapshot().generation, 1);
    let rendered = manager.metrics.render();
    assert!(
        rendered.contains("uncrowned_king_client_config_reload_failures_total 3\n"),
        "2 timeouts + 1 saturated rejection must all record reload failures: {rendered}"
    );

    // Unblock both hung threads and verify permits return and reload recovers.
    let _ = tx1.send(());
    let _ = tx2.send(());
    let recovered = time::timeout(Duration::from_secs(5), permits.acquire_many(2))
        .await
        .expect("permits must return after hung validators unblock")
        .unwrap();
    drop(recovered);

    let inv4 = Arc::clone(&invocations);
    // Serialize the final succeeding reload (which calls `clear_degraded_endpoints`)
    // against parallel `session::tests` that assert on `DEGRADED_EPOCH`.
    let degraded_state = crate::session::lock_degraded_state();
    let new_gen = manager
        .reload_with_validator_and_permits(
            minimal_config(),
            Duration::from_secs(5),
            &permits,
            move |_| {
                inv4.fetch_add(1, AtomicOrdering::SeqCst);
                Ok(super::session_manager::ValidatedReloadTls::None)
            },
        )
        .await
        .expect("reload must recover once permits are released");
    drop(degraded_state);
    assert_eq!(new_gen, 2);
    assert_eq!(invocations.load(AtomicOrdering::SeqCst), 3);
    let rendered_after = manager.metrics.render();
    assert!(
        rendered_after.contains("uncrowned_king_client_config_reload_successes_total 1\n"),
        "{rendered_after}"
    );
}

fn c5_04_make_pending_session(
    generation: u64,
    metrics: Arc<ClientMetrics>,
) -> (Arc<ClientSession>, PendingClientSession) {
    let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw.config_generation = generation;
    raw.metrics = metrics;
    raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
    let session = Arc::new(raw);
    let pending = PendingClientSession::new(Arc::clone(&session));
    (session, pending)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c5_04_current_session_stops_and_records_backoff_on_immediate_post_handshake_close() {
    // 1. Carrier closes before `try_mark_established()`: must return Err after a
    //    single connect attempt, record backoff cooldown, and block an immediate
    //    second dial.
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(250);
    let manager = test_session_manager(config);
    let attempts = Arc::new(AtomicU64::new(0));

    let attempts_1 = Arc::clone(&attempts);
    let err1 = expect_session_error(
        manager
            .current_session_with_connector(move |snapshot, metrics| {
                let attempts = Arc::clone(&attempts_1);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (session, pending) =
                        c5_04_make_pending_session(snapshot.generation, metrics);
                    session.finalize_closed_state();
                    Ok(pending)
                }
            })
            .await,
    );
    assert!(
        err1.to_string().contains("closed immediately"),
        "unexpected error: {err1}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        1
    );
    assert!(manager.recent_connect_failure_if_active().await.is_some());

    let attempts_2 = Arc::clone(&attempts);
    let err2 = expect_session_error(
        manager
            .current_session_with_connector(move |snapshot, metrics| {
                let attempts = Arc::clone(&attempts_2);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (_session, pending) =
                        c5_04_make_pending_session(snapshot.generation, metrics);
                    Ok(pending)
                }
            })
            .await,
    );
    assert!(
        err2.to_string().contains("retry cooldown active"),
        "expected cooldown rejection on immediate retry, got: {err2}"
    );
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "cooldown must suppress immediate redial"
    );

    // 2. A session drained by local rotation before publication retries within
    //    the bounded limit and recovers without recording a connect failure.
    let recovery_mgr = test_session_manager(minimal_config());
    let recovery_attempts = Arc::new(AtomicU64::new(0));
    let recovery_attempts_clone = Arc::clone(&recovery_attempts);
    let recovered = recovery_mgr
        .current_session_with_connector(move |snapshot, metrics| {
            let attempts = Arc::clone(&recovery_attempts_clone);
            async move {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let (session, pending) = c5_04_make_pending_session(snapshot.generation, metrics);
                if attempt == 1 {
                    assert!(session.mark_draining());
                }
                Ok(pending)
            }
        })
        .await
        .expect("single pre-publish drain must recover on retry");
    assert!(!recovered.is_closed());
    assert_eq!(recovery_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        recovery_mgr
            .consecutive_connect_failures
            .load(Ordering::Relaxed),
        0
    );
    recovery_mgr.shutdown().await;

    // 3. Repeated pre-publish drains must hit `MAX_CONNECT_PUBLISH_RETRIES`
    //    rather than looping forever.
    let bounded_mgr = test_session_manager(minimal_config());
    let bounded_attempts = Arc::new(AtomicU64::new(0));
    let bounded_attempts_clone = Arc::clone(&bounded_attempts);
    let bounded_err = expect_session_error(
        bounded_mgr
            .current_session_with_connector(move |snapshot, metrics| {
                let attempts = Arc::clone(&bounded_attempts_clone);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let (session, pending) =
                        c5_04_make_pending_session(snapshot.generation, metrics);
                    assert!(session.mark_draining());
                    Ok(pending)
                }
            })
            .await,
    );
    assert!(
        bounded_err.to_string().contains("maximum retry attempts"),
        "expected bounded retry error, got: {bounded_err}"
    );
    assert_eq!(
        bounded_attempts.load(Ordering::SeqCst),
        u64::try_from(MAX_CONNECT_PUBLISH_RETRIES).unwrap()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c5_04_admission_for_new_flow_bounds_immediate_post_publish_close_and_escalates_backoff() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(250);
    let manager = Arc::new(test_session_manager(config));
    let attempts = Arc::new(AtomicU64::new(0));

    // Sub-path A: carrier closes before `try_mark_established()`.
    let attempts_a = Arc::clone(&attempts);
    let Err(err_a) = manager
        .admission_for_new_flow_with_connector(FlowProtocol::Tcp, move |snapshot, metrics| {
            let attempts = Arc::clone(&attempts_a);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                let (session, pending) = c5_04_make_pending_session(snapshot.generation, metrics);
                session.finalize_closed_state();
                Ok(pending)
            }
        })
        .await
    else {
        panic!("expected error when carrier closes before publication");
    };
    assert!(
        err_a.to_string().contains("closed immediately"),
        "unexpected Sub-path A error: {err_a}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        1
    );
    assert!(manager.recent_connect_failure_if_active().await.is_some());

    // Simulate cooldown expiry while preserving `consecutive_connect_failures == 1`.
    *manager.recent_connect_failure.lock().await = None;

    // Sub-path B: session commits into `pool` (`try_mark_established() == true`),
    // then closes right before `session.try_admit()` runs. Use the test-only
    // post-publication hook to deterministically close the session right after
    // atomic cooldown-clear + pool publication and before `try_admit()`.
    *manager.after_connect_and_pool_hook.lock().unwrap() = Some(Box::new(|session| {
        assert_eq!(
            *session.metric_state.lock().unwrap(),
            ClientSessionMetricState::Active
        );
        session.finalize_closed_state();
    }));
    let attempts_b = Arc::clone(&attempts);
    let Err(err_b) = manager
        .admission_for_new_flow_with_connector(FlowProtocol::Tcp, move |snapshot, metrics| {
            let attempts = Arc::clone(&attempts_b);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                let (_session, pending) = c5_04_make_pending_session(snapshot.generation, metrics);
                Ok(pending)
            }
        })
        .await
    else {
        panic!("expected error when carrier closes before flow admission");
    };

    assert!(
        err_b.to_string().contains("before flow admission"),
        "unexpected Sub-path B error: {err_b}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        2,
        "connect_and_pool must not reset consecutive_connect_failures before stability"
    );
    assert!(manager.recent_connect_failure_if_active().await.is_some());
    manager.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c5_04_maintain_health_session_backs_off_on_premature_close_and_resets_after_stability() {
    // 1. Repeated immediate post-SETTINGS EOF on real `CarrierReader` must back
    //    off and escalate `consecutive_connect_failures` instead of spinning.
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(200);
    let manager = Arc::new(test_session_manager(config));
    let (attempt_tx, mut attempt_rx) = mpsc::unbounded_channel::<(u64, time::Instant, u32)>();
    let attempt_counter = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let maintainer_mgr = Arc::clone(&manager);
    let mgr_for_read = Arc::clone(&manager);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr
            .maintain_health_session_with_connector(
                shutdown_rx,
                MIN_STABLE_SESSION_DURATION,
                move |snapshot, metrics| {
                    let attempt_tx = attempt_tx.clone();
                    let counter = Arc::clone(&attempt_counter);
                    let mgr = Arc::clone(&mgr_for_read);
                    async move {
                        let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        let prior_failures =
                            mgr.consecutive_connect_failures.load(Ordering::Relaxed);
                        let _ = attempt_tx.send((attempt, time::Instant::now(), prior_failures));
                        let (session, pending) =
                            c5_04_make_pending_session(snapshot.generation, metrics);
                        // Drop the peer write half immediately so `CarrierReader`
                        // hits EOF right after handshake, just like a server that
                        // closes the carrier right after `SETTINGS`.
                        let (client_read, server_write) = tokio::io::duplex(64);
                        drop(server_write);
                        {
                            let mut tasks = session
                                .tasks
                                .try_lock()
                                .expect("fresh session tasks lock uncontended");
                            spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
                        }
                        Ok(pending)
                    }
                },
            )
            .await;
    });

    let (a1, t1, f1) = time::timeout(Duration::from_secs(2), attempt_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((a1, f1), (1, 0));

    let (a2, t2, f2) = time::timeout(Duration::from_secs(2), attempt_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a2, 2);
    assert_eq!(
        f2, 1,
        "first premature close must increment consecutive_connect_failures"
    );
    assert!(
        t2.saturating_duration_since(t1) >= Duration::from_millis(90),
        "maintainer must back off after premature close, delta was {:?}",
        t2.saturating_duration_since(t1)
    );

    let (a3, t3, f3) = time::timeout(Duration::from_secs(2), attempt_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a3, 3);
    assert_eq!(
        f3, 2,
        "consecutive premature closes must escalate consecutive_connect_failures"
    );
    assert!(
        t3.saturating_duration_since(t2) >= Duration::from_millis(180),
        "second premature close must apply escalated backoff, delta was {:?}",
        t3.saturating_duration_since(t2)
    );

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();

    // 2. Once a session survives `min_stable_duration`, closing it resets
    //    `consecutive_connect_failures` back to 0 and reconnects cleanly.
    let stable_mgr = Arc::new(test_session_manager(minimal_config()));
    stable_mgr
        .consecutive_connect_failures
        .store(3, Ordering::Relaxed);
    let (stable_tx, mut stable_rx) = mpsc::unbounded_channel::<(u64, Arc<ClientSession>)>();
    let stable_counter = Arc::new(AtomicU64::new(0));
    let (stable_shutdown_tx, stable_shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let stable_mgr_task = Arc::clone(&stable_mgr);
    let stable_maintainer = tokio::spawn(async move {
        stable_mgr_task
            .maintain_health_session_with_connector(
                stable_shutdown_rx,
                Duration::ZERO,
                move |snapshot, metrics| {
                    let tx = stable_tx.clone();
                    let counter = Arc::clone(&stable_counter);
                    async move {
                        let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        let (session, pending) =
                            c5_04_make_pending_session(snapshot.generation, metrics);
                        let _ = tx.send((attempt, Arc::clone(&session)));
                        Ok(pending)
                    }
                },
            )
            .await;
    });

    let (attempt_1, session_1) = time::timeout(Duration::from_secs(2), stable_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attempt_1, 1);
    let health_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session_1.is_health_session() {
        assert!(time::Instant::now() < health_deadline);
        tokio::task::yield_now().await;
    }
    session_1.close().await;

    let (attempt_2, _session_2) = time::timeout(Duration::from_secs(2), stable_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attempt_2, 2);
    assert_eq!(
        stable_mgr
            .consecutive_connect_failures
            .load(Ordering::Relaxed),
        0,
        "closing a stable session must reset consecutive_connect_failures"
    );

    let _ = stable_shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    stable_mgr.shutdown().await;
    time::timeout(Duration::from_secs(2), stable_maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn c5_04_maintain_health_session_wakes_immediately_on_empty_session_drain() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(5_000);
    let manager = Arc::new(test_session_manager(config));
    let initial = test_session(4, 4);
    manager.pool.lock().await.push(Arc::clone(&initial));

    let (dialed_tx, mut dialed_rx) = mpsc::unbounded_channel::<u32>();
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let maintainer_mgr = Arc::clone(&manager);
    let mgr_for_connector = Arc::clone(&manager);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr
            .maintain_health_session_with_connector(
                shutdown_rx,
                Duration::from_secs(60),
                move |_snapshot, _metrics| {
                    let tx = dialed_tx.clone();
                    let mgr = Arc::clone(&mgr_for_connector);
                    async move {
                        let _ = tx.send(mgr.consecutive_connect_failures.load(Ordering::Relaxed));
                        Err("expected replacement dial".into())
                    }
                },
            )
            .await;
    });

    let adopt_deadline = time::Instant::now() + Duration::from_secs(2);
    while !initial.is_health_session() {
        assert!(time::Instant::now() < adopt_deadline);
        tokio::task::yield_now().await;
    }

    // Drain an empty health session (0 open flows): `begin_drain()` marks BOTH
    // `draining = true` and `closed = true`, yet the maintainer must still
    // recognize it as a local drain and redial immediately with zero backoff.
    initial.begin_drain().await;
    assert!(initial.is_draining());
    assert!(initial.is_closed());

    let failures_before_dial = time::timeout(Duration::from_secs(1), dialed_rx.recv())
        .await
        .expect("draining an empty health session must wake maintainer immediately without backoff")
        .unwrap();
    assert_eq!(
        failures_before_dial, 0,
        "local drain must not record a connect failure before replacement dial"
    );

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c5_04_live_sessions_never_clears_concurrent_scale_out_backoff() {
    let mut config = minimal_config();
    config.max_carrier_sessions = Some(4);
    config.server_connect_retry_delay_millis = Some(250);
    let manager = test_session_manager(config);

    // 1. Seed a mature (`>= MIN_STABLE_SESSION_DURATION`), saturated session `S1`
    //    into a pool that can still grow (`max_carrier_sessions = 4`).
    let mut s1_raw = Arc::try_unwrap(test_session(1, 1)).ok().unwrap();
    s1_raw.created_at = time::Instant::now()
        .checked_sub(MIN_STABLE_SESSION_DURATION + Duration::from_secs(1))
        .expect("monotonic clock supports subtracting 2s");
    let s1 = Arc::new(s1_raw);
    manager.pool.lock().await.push(Arc::clone(&s1));
    assert_eq!(manager.live_sessions().await.len(), 1);
    assert!(s1.is_stability_credited());
    let s1_slot = s1.try_admit(FlowProtocol::Tcp).unwrap();

    // 2. Repeated scale-out dial failures for `S2` must monotonically escalate
    //    `consecutive_connect_failures` (`1 -> 2 -> 3`) and never be wiped by
    //    `live_sessions()` / `admit_flow()` observing mature `S1`.
    for expected_failures in 1_u32..=3 {
        *manager.recent_connect_failure.lock().await = None;
        let Err(err) = manager
            .admission_for_new_flow_with_connector(FlowProtocol::Tcp, |_snapshot, _metrics| async {
                Err("scale-out dial failed".into())
            })
            .await
        else {
            panic!("scale-out dial must propagate connect error");
        };
        assert!(err.to_string().contains("scale-out dial failed"), "{err}");
        // Explicitly invoke `live_sessions()` as concurrent requests do.
        assert_eq!(manager.live_sessions().await.len(), 1);
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::Relaxed),
            expected_failures,
            "mature S1 in pool must never reset scale-out failure count"
        );
        assert_eq!(
            manager.connect_failure_epoch.load(Ordering::SeqCst),
            u64::from(expected_failures)
        );
        assert!(manager.recent_connect_failure_if_active().await.is_some());
    }

    // 3. Even an older *uncredited* session (`established_failure_epoch = 0 < 3`)
    //    crossing `MIN_STABLE_SESSION_DURATION` after scale-out failures must not
    //    overwrite the newer failure count.
    *manager.recent_connect_failure.lock().await = None;
    let mut late_s1_raw = Arc::try_unwrap(test_session(1, 1)).ok().unwrap();
    late_s1_raw.created_at = time::Instant::now()
        .checked_sub(MIN_STABLE_SESSION_DURATION + Duration::from_secs(1))
        .expect("monotonic clock supports subtracting 2s");
    let late_s1 = Arc::new(late_s1_raw);
    let late_slot = late_s1.try_admit(FlowProtocol::Tcp).unwrap();
    manager.pool.lock().await.push(Arc::clone(&late_s1));

    assert_eq!(manager.live_sessions().await.len(), 2);
    assert!(late_s1.is_stability_credited());
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        3,
        "stale-epoch session proving stable must not wipe newer scale-out backoff"
    );

    // 4. Once a fresh scale-out session `S2` establishes at epoch 3 and proves
    //    stable with no newer failures, `consecutive_connect_failures` resets to 0.
    let admission = manager
        .admission_for_new_flow_with_connector(FlowProtocol::Tcp, |snapshot, metrics| async move {
            let (_session, pending) = c5_04_make_pending_session(snapshot.generation, metrics);
            Ok(pending)
        })
        .await
        .expect("fresh scale-out session must admit flow")
        .expect("pool has capacity for scale-out session");
    let s2 = Arc::clone(&admission.session);
    assert_eq!(s2.established_failure_epoch.load(Ordering::SeqCst), 3);
    assert!(!s2.is_stability_credited());
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        3,
        "fresh session must not reset backoff before proving stable"
    );

    manager.mark_session_stable(&s2).await;
    assert!(s2.is_stability_credited());
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::Relaxed),
        0,
        "current-epoch session proving stable must reset consecutive_connect_failures"
    );
    drop(admission);
    drop(s1_slot);
    drop(late_slot);
    manager.shutdown().await;
}

fn c5_04_make_duplex_session(
    generation: u64,
    metrics: Arc<ClientMetrics>,
    pending_state: bool,
) -> (
    Arc<ClientSession>,
    Option<PendingClientSession>,
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
) {
    let (client_read, server_write) = tokio::io::duplex(4096);
    let (client_write, server_read) = tokio::io::duplex(4096);
    let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw.config_generation = generation;
    raw.metrics = metrics;
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.metric_state = StdMutex::new(if pending_state {
        ClientSessionMetricState::Pending
    } else {
        ClientSessionMetricState::Active
    });
    let session = Arc::new(raw);
    let pending = pending_state.then(|| PendingClientSession::new(Arc::clone(&session)));
    {
        let mut tasks = session
            .tasks
            .try_lock()
            .expect("fresh session tasks lock uncontended");
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }
    (session, pending, server_read, server_write)
}

async fn c5_04_local_tcp_pair() -> (LocalSocksStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (LocalSocksStream::from(server.unwrap().0), client.unwrap())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c5_04_open_flow_and_udp_open_record_backoff_on_premature_eof_and_retry_stable_sessions() {
    let target = Target::Domain("example.com".to_owned(), 443);

    // Part A: TCP `open_flow` — carrier completes handshake + `try_admit`, then
    // 1 RTT later server responds to v1 `SETTINGS` with `ERROR(0)` + EOF while
    // `session.open_flow` awaits the open ack. Must dial only once, return Err,
    // increment `consecutive_connect_failures`, and engage cooldown.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(250);
        let manager = test_session_manager(config);
        let attempts = Arc::new(AtomicU64::new(0));
        let (mut local, _peer) = c5_04_local_tcp_pair().await;
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let attempts_1 = Arc::clone(&attempts);
        let Err(err1) = manager
            .open_flow_with_connector(
                target.clone(),
                &mut local,
                &mut shutdown_rx,
                move |snapshot, metrics| {
                    let attempts = Arc::clone(&attempts_1);
                    let (_session, pending, mut server_read, mut server_write) =
                        c5_04_make_duplex_session(snapshot.generation, metrics, true);
                    tokio::spawn(async move {
                        let _ = read_frame(&mut server_read, FrameLimits::default()).await;
                        let mut payload = BytesMut::new();
                        ErrorPayload::new(ErrorCode::Protocol)
                            .encode(&mut payload)
                            .unwrap();
                        let err_frame =
                            Frame::new(FrameType::Error, 0, 0, payload.freeze()).unwrap();
                        let _ = write_frame(&mut server_write, &err_frame).await;
                        drop(server_write);
                    });
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Ok(pending.unwrap())
                    }
                },
            )
            .await
        else {
            panic!("premature post-try_admit EOF must fail open_flow");
        };
        assert!(
            err1.to_string().contains("closed") || err1.to_string().contains("error"),
            "unexpected TCP premature open error: {err1}"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "premature EOF on fresh carrier must block attempt=1 zero-backoff redial"
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::Relaxed),
            1
        );
        assert!(manager.recent_connect_failure_if_active().await.is_some());

        let attempts_2 = Arc::clone(&attempts);
        let Err(err2) = manager
            .open_flow_with_connector(
                target.clone(),
                &mut local,
                &mut shutdown_rx,
                move |_snapshot, _metrics| {
                    let attempts = Arc::clone(&attempts_2);
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Err("should be blocked by cooldown".into())
                    }
                },
            )
            .await
        else {
            panic!("immediate retry after premature TCP open EOF must hit cooldown");
        };
        assert!(err2.to_string().contains("retry cooldown active"), "{err2}");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        manager.shutdown().await;
    }

    // Part B: UDP `open_udp_flow` — same 1-RTT premature `ERROR(0)` + EOF after
    // `try_admit` + `UDP_OPEN`. Must dial once, record backoff, and engage cooldown.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(250);
        let manager = test_session_manager(config);
        let attempts = Arc::new(AtomicU64::new(0));
        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);

        let attempts_1 = Arc::clone(&attempts);
        let Err(err1) = manager
            .open_udp_flow_with_connector(
                target.clone(),
                &mut cancel_rx,
                move |snapshot, metrics| {
                    let attempts = Arc::clone(&attempts_1);
                    let (_session, pending, mut server_read, mut server_write) =
                        c5_04_make_duplex_session(snapshot.generation, metrics, true);
                    tokio::spawn(async move {
                        let _ = read_frame(&mut server_read, FrameLimits::default()).await;
                        let mut payload = BytesMut::new();
                        ErrorPayload::new(ErrorCode::Protocol)
                            .encode(&mut payload)
                            .unwrap();
                        let err_frame =
                            Frame::new(FrameType::Error, 0, 0, payload.freeze()).unwrap();
                        let _ = write_frame(&mut server_write, &err_frame).await;
                        drop(server_write);
                    });
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Ok(pending.unwrap())
                    }
                },
            )
            .await
        else {
            panic!("premature post-try_admit EOF must fail open_udp_flow");
        };
        assert!(
            err1.to_string().contains("closed") || err1.to_string().contains("error"),
            "unexpected UDP premature open error: {err1}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::Relaxed),
            1
        );
        assert!(manager.recent_connect_failure_if_active().await.is_some());

        let attempts_2 = Arc::clone(&attempts);
        let Err(err2) = manager
            .open_udp_flow_with_connector(target.clone(), &mut cancel_rx, move |_, _| {
                let attempts = Arc::clone(&attempts_2);
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err("should be blocked by cooldown".into())
                }
            })
            .await
        else {
            panic!("immediate retry after premature UDP open EOF must hit cooldown");
        };
        assert!(err2.to_string().contains("retry cooldown active"), "{err2}");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        manager.shutdown().await;
    }

    // Part C: Previously stable session (`is_stability_credited() == true`) that
    // disconnects during a new flow open must seamlessly retry on `attempt = 1`
    // and succeed without recording a connect failure or cooldown.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(250);
        let manager = test_session_manager(config);
        let (stale_session, _, mut stale_server_read, stale_server_write) =
            c5_04_make_duplex_session(1, Arc::clone(&manager.metrics), false);
        manager.mark_session_stable(&stale_session).await;
        assert!(stale_session.is_stability_credited());
        manager.pool.lock().await.push(Arc::clone(&stale_session));
        tokio::spawn(async move {
            let _ = read_frame(&mut stale_server_read, FrameLimits::default()).await;
            drop(stale_server_write);
        });

        let attempts = Arc::new(AtomicU64::new(0));
        let (mut local, _peer) = c5_04_local_tcp_pair().await;
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let attempts_clone = Arc::clone(&attempts);
        let outcome = manager
            .open_flow_with_connector(
                target,
                &mut local,
                &mut shutdown_rx,
                move |snapshot, metrics| {
                    let attempts = Arc::clone(&attempts_clone);
                    let (_session, pending, mut server_read, mut server_write) =
                        c5_04_make_duplex_session(snapshot.generation, metrics, true);
                    tokio::spawn(async move {
                        let open_frame = read_frame(&mut server_read, FrameLimits::default())
                            .await
                            .unwrap();
                        let ack =
                            Frame::new(FrameType::TcpData, 0, open_frame.header.id, Bytes::new())
                                .unwrap();
                        write_frame(&mut server_write, &ack).await.unwrap();
                        let _ = read_frame(&mut server_read, FrameLimits::default()).await;
                    });
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Ok(pending.unwrap())
                    }
                },
            )
            .await
            .expect("stable session disconnect must recover on attempt=1");

        let OpenOutcome::Open(flow) = outcome else {
            panic!("expected OpenOutcome::Open on recovered replacement session");
        };
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(flow.session.is_stability_credited());
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::Relaxed),
            0
        );
        assert!(manager.recent_connect_failure_if_active().await.is_none());
        drop(flow);
        manager.shutdown().await;
    }
}

fn c6_make_duplex_session(
    generation: u64,
    metrics: Arc<ClientMetrics>,
    max_streams: u64,
    pending_state: bool,
) -> (
    Arc<ClientSession>,
    Option<PendingClientSession>,
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
) {
    let (client_read, server_write) = tokio::io::duplex(65_536);
    let (client_write, server_read) = tokio::io::duplex(65_536);
    let mut raw = Arc::try_unwrap(test_session(max_streams, max_streams))
        .ok()
        .unwrap();
    raw.config_generation = generation;
    raw.metrics = metrics;
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.metric_state = StdMutex::new(if pending_state {
        ClientSessionMetricState::Pending
    } else {
        ClientSessionMetricState::Active
    });
    let session = Arc::new(raw);
    let pending = pending_state.then(|| PendingClientSession::new(Arc::clone(&session)));
    {
        let mut tasks = session
            .tasks
            .try_lock()
            .expect("fresh session tasks lock uncontended");
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }
    (session, pending, server_read, server_write)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c6_02_concurrent_premature_open_and_health_close_deduplicates_backoff_and_metrics() {
    let target = Target::Domain("example.com".to_owned(), 443);

    // Part A: N = 8 concurrent `open_flow` tasks plus an active health session
    // maintainer share one freshly established session that dies on its first
    // RTT (`ERROR(0)` + EOF). Failure count, failure epoch, and connect-failure
    // metrics must advance by exactly 1 (never 8x/9x or jumping straight to the
    // 15–45s max backoff cap), no concurrent open may retry without backoff,
    // and the maintainer must honor the single-failure cooldown before attempt 2.
    {
        const CONCURRENT_OPENS: usize = 8;

        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(300);
        config.max_carrier_sessions = Some(1);
        let manager = Arc::new(test_session_manager(config));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let (session1_tx, session1_rx) = tokio::sync::oneshot::channel::<(
            Arc<ClientSession>,
            tokio::sync::oneshot::Receiver<time::Instant>,
        )>();
        let session1_tx = Arc::new(StdMutex::new(Some(session1_tx)));
        let (attempt2_tx, mut attempt2_rx) =
            mpsc::unbounded_channel::<(u32, String, time::Instant)>();
        let health_attempts = Arc::new(AtomicU64::new(0));
        let hold_attempt2_write = Arc::new(StdMutex::new(None::<tokio::io::DuplexStream>));

        let maintainer_mgr = Arc::clone(&manager);
        let mgr_for_connector = Arc::clone(&manager);
        let health_attempts_clone = Arc::clone(&health_attempts);
        let session1_tx_clone = Arc::clone(&session1_tx);
        let hold_attempt2_clone = Arc::clone(&hold_attempt2_write);
        let maintainer = tokio::spawn(async move {
            maintainer_mgr
                .maintain_health_session_with_connector(
                    shutdown_rx,
                    MIN_STABLE_SESSION_DURATION,
                    move |snapshot, metrics| {
                        let attempt = health_attempts_clone.fetch_add(1, Ordering::SeqCst) + 1;
                        let mgr = Arc::clone(&mgr_for_connector);
                        let session1_tx = Arc::clone(&session1_tx_clone);
                        let attempt2_tx = attempt2_tx.clone();
                        let hold_attempt2 = Arc::clone(&hold_attempt2_clone);
                        async move {
                            if attempt == 1 {
                                let (session, pending, mut server_read, mut server_write) =
                                    c6_make_duplex_session(snapshot.generation, metrics, 16, true);
                                let (close_sent_tx, close_sent_rx) =
                                    tokio::sync::oneshot::channel();
                                tokio::spawn(async move {
                                    for _ in 0..CONCURRENT_OPENS {
                                        let frame = read_frame(
                                            &mut server_read,
                                            FrameLimits::default(),
                                        )
                                        .await
                                        .expect(
                                            "server must receive all concurrent TCP_OPEN frames",
                                        );
                                        assert_eq!(frame.header.frame_type, FrameType::TcpOpen);
                                    }
                                    let mut payload = BytesMut::new();
                                    ErrorPayload::new(ErrorCode::Protocol)
                                        .encode(&mut payload)
                                        .unwrap();
                                    let err_frame =
                                        Frame::new(FrameType::Error, 0, 0, payload.freeze())
                                            .unwrap();
                                    let _ = write_frame(&mut server_write, &err_frame).await;
                                    let _ = close_sent_tx.send(time::Instant::now());
                                    drop(server_write);
                                });
                                if let Some(tx) = session1_tx.lock().unwrap().take() {
                                    let _ = tx.send((Arc::clone(&session), close_sent_rx));
                                }
                                Ok(pending.unwrap())
                            } else {
                                let prior_failures =
                                    mgr.consecutive_connect_failures.load(Ordering::SeqCst);
                                let rendered = mgr.metrics.render();
                                let _ = attempt2_tx.send((
                                    prior_failures,
                                    rendered,
                                    time::Instant::now(),
                                ));
                                let (_session, pending, _server_read, server_write) =
                                    c6_make_duplex_session(snapshot.generation, metrics, 16, true);
                                *hold_attempt2.lock().unwrap() = Some(server_write);
                                Ok(pending.unwrap())
                            }
                        }
                    },
                )
                .await;
        });

        let (session1, close_sent_rx) = time::timeout(Duration::from_secs(2), session1_rx)
            .await
            .expect("health session 1 must establish")
            .unwrap();
        let health_deadline = time::Instant::now() + Duration::from_secs(2);
        while !session1.is_health_session() {
            assert!(
                time::Instant::now() < health_deadline,
                "timed out waiting for maintainer to mark session 1 as health session"
            );
            tokio::task::yield_now().await;
        }

        let open_dials = Arc::new(AtomicU64::new(0));
        let mut open_tasks = JoinSet::new();
        for _ in 0..CONCURRENT_OPENS {
            let mgr = Arc::clone(&manager);
            let target = target.clone();
            let open_dials = Arc::clone(&open_dials);
            let mut open_shutdown_rx = shutdown_tx.subscribe();
            let (mut local, peer) = c5_04_local_tcp_pair().await;
            open_tasks.spawn(async move {
                let result = mgr
                    .open_flow_with_connector(
                        target,
                        &mut local,
                        &mut open_shutdown_rx,
                        move |_snapshot, _metrics| {
                            let open_dials = Arc::clone(&open_dials);
                            async move {
                                open_dials.fetch_add(1, Ordering::SeqCst);
                                Err("unexpected zero-backoff redial from concurrent open_flow"
                                    .into())
                            }
                        },
                    )
                    .await;
                drop(peer);
                result
            });
        }

        let close_sent_at = time::timeout(Duration::from_secs(5), close_sent_rx)
            .await
            .expect("mock server must observe all 8 concurrent opens and send ERROR(0)+EOF")
            .unwrap();

        let mut open_errors = 0_usize;
        while let Some(joined) = time::timeout(Duration::from_secs(5), open_tasks.join_next())
            .await
            .expect("concurrent open_flow tasks must complete promptly")
        {
            let outcome = joined.expect("open_flow task must not panic");
            assert!(
                outcome.is_err(),
                "every concurrent open_flow on dying session 1 must fail closed"
            );
            open_errors += 1;
        }
        assert_eq!(open_errors, CONCURRENT_OPENS);
        assert_eq!(
            open_dials.load(Ordering::SeqCst),
            0,
            "concurrent premature open failures must not trigger attempt=1 redials"
        );
        assert!(session1.premature_failure_recorded.load(Ordering::SeqCst));
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            1,
            "8 concurrent opens + health maintainer must record exactly 1 failure"
        );
        assert_eq!(
            manager.connect_failure_epoch.load(Ordering::SeqCst),
            1,
            "failure epoch must advance exactly once per dying session"
        );

        let (prior_failures_2, rendered_at_2, attempt2_at) =
            time::timeout(Duration::from_secs(5), attempt2_rx.recv())
                .await
                .expect("maintainer must redial after 1x [150ms, 450ms] cooldown, not 15-45s cliff")
                .unwrap();
        assert_eq!(
            prior_failures_2, 1,
            "maintainer must not double-count premature close before attempt 2"
        );
        assert!(
            rendered_at_2.contains("uncrowned_king_client_session_connect_attempts_total 2\n"),
            "expected 2 connect attempts at attempt 2, got:\n{rendered_at_2}"
        );
        assert!(
            rendered_at_2.contains("uncrowned_king_client_session_connect_failures_total 1\n"),
            "expected exactly 1 connect failure across 8 opens + maintainer, got:\n{rendered_at_2}"
        );
        let retry_delta = attempt2_at.saturating_duration_since(close_sent_at);
        assert!(
            retry_delta >= Duration::from_millis(100),
            "maintainer must honor winner's single-failure cooldown, delta was {retry_delta:?}"
        );
        assert_eq!(health_attempts.load(Ordering::SeqCst), 2);

        let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
        manager.shutdown().await;
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .unwrap()
            .unwrap();
        drop(hold_attempt2_write);
    }

    // Part B: With `server_connect_retry_delay_millis = 0` (cooldown disabled),
    // concurrent premature open failures on one session must still record
    // `session_connect_failures_total == 1` and suppress zero-backoff retries.
    {
        const CONCURRENT_OPENS: usize = 4;

        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(0);
        let manager = Arc::new(test_session_manager(config));
        let (session, _pending, mut server_read, mut server_write) =
            c6_make_duplex_session(1, Arc::clone(&manager.metrics), 16, false);
        manager.pool.lock().await.push(Arc::clone(&session));
        tokio::spawn(async move {
            for _ in 0..CONCURRENT_OPENS {
                let frame = read_frame(&mut server_read, FrameLimits::default())
                    .await
                    .expect("server must receive all 4 TCP_OPEN frames");
                assert_eq!(frame.header.frame_type, FrameType::TcpOpen);
            }
            let mut payload = BytesMut::new();
            ErrorPayload::new(ErrorCode::Protocol)
                .encode(&mut payload)
                .unwrap();
            let err_frame = Frame::new(FrameType::Error, 0, 0, payload.freeze()).unwrap();
            let _ = write_frame(&mut server_write, &err_frame).await;
            drop(server_write);
        });

        let open_dials = Arc::new(AtomicU64::new(0));
        let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let mut tasks = JoinSet::new();
        for _ in 0..CONCURRENT_OPENS {
            let mgr = Arc::clone(&manager);
            let target = target.clone();
            let open_dials = Arc::clone(&open_dials);
            let mut rx = shutdown_rx.clone();
            let (mut local, peer) = c5_04_local_tcp_pair().await;
            tasks.spawn(async move {
                let result = mgr
                    .open_flow_with_connector(target, &mut local, &mut rx, move |_, _| {
                        let open_dials = Arc::clone(&open_dials);
                        async move {
                            open_dials.fetch_add(1, Ordering::SeqCst);
                            Err("unexpected retry when retry_delay is zero".into())
                        }
                    })
                    .await;
                drop(peer);
                result
            });
        }
        while let Some(joined) = time::timeout(Duration::from_secs(5), tasks.join_next())
            .await
            .expect("concurrent opens must complete")
        {
            assert!(joined.unwrap().is_err());
        }
        assert_eq!(open_dials.load(Ordering::SeqCst), 0);
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            0
        );
        let rendered = manager.metrics.render();
        assert!(
            rendered.contains("uncrowned_king_client_session_connect_failures_total 1\n"),
            "base_delay_ms=0 must still deduplicate connect failure metric to 1, got:\n{rendered}"
        );
        manager.shutdown().await;
    }

    // Part C: Cancellation while awaiting `recent_connect_failure` must NOT
    // flip `premature_failure_recorded`, so a surviving sibling caller still
    // records the failure and installs the cooldown cleanly.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(5_000);
        let manager = Arc::new(test_session_manager(config));
        let session = test_session(4, 4);

        let rcf_guard = manager.recent_connect_failure.lock().await;
        let mgr_task = Arc::clone(&manager);
        let session_task = Arc::clone(&session);
        let cancelled = tokio::spawn(async move {
            let err: AnyError = "premature close while lock contended".into();
            mgr_task
                .record_premature_session_failure(&session_task, &err, true)
                .await
        });

        let wait_deadline = time::Instant::now() + Duration::from_secs(2);
        while manager.config_publish_lock.try_lock().is_ok() {
            assert!(
                time::Instant::now() < wait_deadline,
                "timed out waiting for cancelled caller to acquire config_publish_lock"
            );
            tokio::task::yield_now().await;
        }
        cancelled.abort();
        let _ = cancelled.await;

        assert!(
            !session.premature_failure_recorded.load(Ordering::SeqCst),
            "abort while awaiting recent_connect_failure must leave flag unset"
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            0
        );
        drop(rcf_guard);

        let err: AnyError = "surviving caller records premature close".into();
        assert!(
            manager
                .record_premature_session_failure(&session, &err, true)
                .await
        );
        assert!(session.premature_failure_recorded.load(Ordering::SeqCst));
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            1
        );
        assert!(manager.recent_connect_failure_if_active().await.is_some());
        let rendered = manager.metrics.render();
        assert!(
            rendered.contains("uncrowned_king_client_session_connect_failures_total 1\n"),
            "surviving caller must record exactly 1 failure after cancellation, got:\n{rendered}"
        );
        manager.shutdown().await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c6_03_maintain_health_session_credits_stability_on_lifetime_rotation_drain() {
    // Part A + Part B:
    // - Part A: An idle health session that survives `>= min_stable_duration`
    //   and drains via `LifetimeRotation` (`begin_drain()`) must credit
    //   stability, resetting stale `consecutive_connect_failures` (5 -> 0) and
    //   reconnecting immediately with zero backoff.
    // - Part B: If a newer scale-out failure bumped `connect_failure_epoch`
    //   after `session_2` was published, draining `session_2` must NOT wipe
    //   that newer failure count while still reconnecting with zero backoff.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(5_000);
        let manager = Arc::new(test_session_manager(config));
        manager
            .consecutive_connect_failures
            .store(5, Ordering::SeqCst);
        manager.connect_failure_epoch.store(5, Ordering::SeqCst);

        let (attempt_tx, mut attempt_rx) =
            mpsc::unbounded_channel::<(u64, Arc<ClientSession>, u32)>();
        let attempt_counter = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let maintainer_mgr = Arc::clone(&manager);
        let mgr_for_connector = Arc::clone(&manager);
        let maintainer = tokio::spawn(async move {
            maintainer_mgr
                .maintain_health_session_with_connector(
                    shutdown_rx,
                    Duration::ZERO,
                    move |snapshot, metrics| {
                        let tx = attempt_tx.clone();
                        let counter = Arc::clone(&attempt_counter);
                        let mgr = Arc::clone(&mgr_for_connector);
                        async move {
                            let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let prior_failures =
                                mgr.consecutive_connect_failures.load(Ordering::SeqCst);
                            let (session, pending) =
                                c5_04_make_pending_session(snapshot.generation, metrics);
                            let _ = tx.send((attempt, Arc::clone(&session), prior_failures));
                            Ok(pending)
                        }
                    },
                )
                .await;
        });

        let (a1, session_1, f1) = time::timeout(Duration::from_secs(2), attempt_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((a1, f1), (1, 5));
        let health_deadline = time::Instant::now() + Duration::from_secs(2);
        while !session_1.is_health_session() {
            assert!(time::Instant::now() < health_deadline);
            tokio::task::yield_now().await;
        }
        assert_eq!(
            session_1.established_failure_epoch.load(Ordering::SeqCst),
            5
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            5,
            "publishing session 1 must preserve failures until stability is credited"
        );

        // Simulate `LifetimeRotation` draining the idle health session.
        session_1.begin_drain().await;
        assert!(session_1.is_draining());

        let (a2, session_2, f2) = time::timeout(Duration::from_secs(1), attempt_rx.recv())
            .await
            .expect("LifetimeRotation drain must replace health session with zero backoff")
            .unwrap();
        assert_eq!(a2, 2);
        assert!(
            session_1.is_stability_credited(),
            "stable idle health session must be credited on LifetimeRotation drain"
        );
        assert_eq!(
            f2, 0,
            "LifetimeRotation drain after min_stable_duration must reset stale backoff count"
        );

        let health_deadline_2 = time::Instant::now() + Duration::from_secs(2);
        while !session_2.is_health_session() {
            assert!(time::Instant::now() < health_deadline_2);
            tokio::task::yield_now().await;
        }
        assert_eq!(
            session_2.established_failure_epoch.load(Ordering::SeqCst),
            5
        );

        // Part B: Simulate a newer scale-out failure advancing the epoch after
        // `session_2` was published (cooldown already expired).
        manager.connect_failure_epoch.fetch_add(1, Ordering::SeqCst);
        manager
            .consecutive_connect_failures
            .store(2, Ordering::SeqCst);
        session_2.begin_drain().await;

        let (a3, _session_3, f3) = time::timeout(Duration::from_secs(1), attempt_rx.recv())
            .await
            .expect("draining session 2 must still replace with zero backoff")
            .unwrap();
        assert_eq!(a3, 3);
        assert!(session_2.is_stability_credited());
        assert_eq!(
            f3, 2,
            "draining an older-epoch health session must not wipe newer scale-out backoff"
        );

        let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
        manager.shutdown().await;
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .unwrap()
            .unwrap();
    }

    // Part C: A short-lived health session drained BEFORE `min_stable_duration`
    // must still be replaced immediately with zero backoff, without prematurely
    // wiping `consecutive_connect_failures`.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(5_000);
        let manager = Arc::new(test_session_manager(config));
        manager
            .consecutive_connect_failures
            .store(4, Ordering::SeqCst);
        manager.connect_failure_epoch.store(4, Ordering::SeqCst);

        let (attempt_tx, mut attempt_rx) =
            mpsc::unbounded_channel::<(u64, Arc<ClientSession>, u32)>();
        let attempt_counter = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let maintainer_mgr = Arc::clone(&manager);
        let mgr_for_connector = Arc::clone(&manager);
        let maintainer = tokio::spawn(async move {
            maintainer_mgr
                .maintain_health_session_with_connector(
                    shutdown_rx,
                    Duration::from_secs(60),
                    move |snapshot, metrics| {
                        let tx = attempt_tx.clone();
                        let counter = Arc::clone(&attempt_counter);
                        let mgr = Arc::clone(&mgr_for_connector);
                        async move {
                            let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            let prior_failures =
                                mgr.consecutive_connect_failures.load(Ordering::SeqCst);
                            let (session, pending) =
                                c5_04_make_pending_session(snapshot.generation, metrics);
                            let _ = tx.send((attempt, Arc::clone(&session), prior_failures));
                            Ok(pending)
                        }
                    },
                )
                .await;
        });

        let (a1, session_1, f1) = time::timeout(Duration::from_secs(2), attempt_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((a1, f1), (1, 4));
        let health_deadline = time::Instant::now() + Duration::from_secs(2);
        while !session_1.is_health_session() {
            assert!(time::Instant::now() < health_deadline);
            tokio::task::yield_now().await;
        }

        session_1.begin_drain().await;

        let (a2, _session_2, f2) = time::timeout(Duration::from_secs(1), attempt_rx.recv())
            .await
            .expect("short-lived drain must still replace with zero backoff")
            .unwrap();
        assert_eq!(a2, 2);
        assert!(
            !session_1.is_stability_credited(),
            "drain before min_stable_duration must not credit stability"
        );
        assert_eq!(
            f2, 4,
            "drain before min_stable_duration must preserve consecutive_connect_failures"
        );

        let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
        manager.shutdown().await;
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn c7_01_maintain_health_session_wakes_immediately_on_reload_during_backoff() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(30_000);
    let manager = Arc::new(test_session_manager(config));
    manager.metrics.set_ready(true);
    manager
        .consecutive_connect_failures
        .store(7, Ordering::SeqCst);
    manager.connect_failure_epoch.store(7, Ordering::SeqCst);

    let (attempt1_tx, attempt1_rx) = tokio::sync::oneshot::channel::<()>();
    let attempt1_tx = Arc::new(StdMutex::new(Some(attempt1_tx)));
    let (attempt2_tx, mut attempt2_rx) =
        mpsc::unbounded_channel::<(u64, u64, u32, Arc<ClientSession>)>();
    let attempt_counter = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let maintainer_mgr = Arc::clone(&manager);
    let mgr_for_connector = Arc::clone(&manager);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr
            .maintain_health_session_with_connector(
                shutdown_rx,
                MIN_STABLE_SESSION_DURATION,
                move |snapshot, metrics| {
                    let a1_tx = Arc::clone(&attempt1_tx);
                    let a2_tx = attempt2_tx.clone();
                    let counter = Arc::clone(&attempt_counter);
                    let mgr = Arc::clone(&mgr_for_connector);
                    async move {
                        let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        if attempt == 1 {
                            if let Some(tx) = a1_tx.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            return Err("gen-1 server endpoint unavailable".into());
                        }
                        let prior_failures =
                            mgr.consecutive_connect_failures.load(Ordering::SeqCst);
                        let (session, pending) =
                            c5_04_make_pending_session(snapshot.generation, metrics);
                        let _ = a2_tx.send((
                            attempt,
                            snapshot.generation,
                            prior_failures,
                            Arc::clone(&session),
                        ));
                        Ok(pending)
                    }
                },
            )
            .await;
    });

    time::timeout(Duration::from_secs(2), attempt1_rx)
        .await
        .expect("maintainer must run initial connect attempt")
        .unwrap();

    // Deterministically confirm attempt 1 installed its 15-45s backoff cooldown
    // and released `connect_lock`, then yield so the maintainer parks inside
    // `wait_before_maintainer_retry`'s `select!`.
    let cooldown_deadline = time::Instant::now() + Duration::from_secs(2);
    loop {
        if manager.recent_connect_failure_if_active().await.is_some()
            && manager.connect_lock.try_lock().is_ok()
        {
            break;
        }
        assert!(
            time::Instant::now() < cooldown_deadline,
            "timed out waiting for gen-1 connect failure cooldown to be recorded"
        );
        tokio::task::yield_now().await;
    }
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert!(!manager.metrics.is_ready());
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::SeqCst),
        8
    );

    let mut fixed = minimal_config();
    fixed.server_addr = "127.0.0.1:9444".to_owned();
    fixed.server_connect_retry_delay_millis = Some(30_000);
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
    let degraded_state = crate::session::lock_degraded_state();
    let new_gen = manager
        .reload_with_validator_and_permits(fixed, Duration::from_secs(5), &permits, |_| {
            Ok(ValidatedReloadTls::None)
        })
        .await
        .expect("reload must succeed");
    drop(degraded_state);
    assert_eq!(new_gen, 2);

    // Maintainer must wake immediately (well under the 15-45s backoff), see
    // cleared backoff state (`consecutive_connect_failures == 0`), and bring
    // `/readyz` back to ready with generation 2.
    let (attempt, generation, prior_failures, session_2) =
        time::timeout(Duration::from_secs(2), attempt2_rx.recv())
            .await
            .expect("SIGHUP reload must wake maintainer out of 15-45s backoff immediately")
            .unwrap();
    assert_eq!(attempt, 2);
    assert_eq!(generation, 2);
    assert_eq!(
        prior_failures, 0,
        "reload must clear consecutive_connect_failures before waking maintainer"
    );

    let ready_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session_2.is_health_session() || !manager.metrics.is_ready() {
        assert!(
            time::Instant::now() < ready_deadline,
            "timed out waiting for gen-2 health session to publish readiness"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(session_2.config_generation, 2);

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn c7_01_ensure_health_session_retries_immediately_on_mid_dial_reload() {
    // Part A: Direct `ensure_health_session_with_connector` retries internally
    // when a mid-dial SIGHUP causes `connect_and_pool_with_connector` to return
    // `Ok(None)`, publishing the gen-2 health session without returning `Err`.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(30_000);
        let manager = Arc::new(test_session_manager(config));
        manager.metrics.set_ready(true);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let attempts = Arc::new(AtomicU64::new(0));

        let ensure_mgr = Arc::clone(&manager);
        let attempts_task = Arc::clone(&attempts);
        let ensure_task = tokio::spawn(async move {
            let mut connector = move |snapshot: crate::config_state::ClientConfigSnapshot,
                                      metrics: Arc<ClientMetrics>| {
                let entered = Arc::clone(&entered_tx);
                let release = Arc::clone(&release_rx);
                let counter = Arc::clone(&attempts_task);
                async move {
                    let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                    if attempt == 1 {
                        if let Some(tx) = entered.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release.lock().await.take() {
                            let _ = rx.await;
                        }
                    }
                    let (_session, pending) =
                        c5_04_make_pending_session(snapshot.generation, metrics);
                    Ok(pending)
                }
            };
            ensure_mgr
                .ensure_health_session_with_connector(&mut connector)
                .await
        });

        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("attempt 1 must enter connector")
            .unwrap();

        let mut updated = minimal_config();
        updated.server_addr = "127.0.0.1:9445".to_owned();
        updated.server_connect_retry_delay_millis = Some(30_000);
        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
        let degraded_state = crate::session::lock_degraded_state();
        let new_gen = manager
            .reload_with_validator_and_permits(updated, Duration::from_secs(5), &permits, |_| {
                Ok(ValidatedReloadTls::None)
            })
            .await
            .expect("mid-dial reload must succeed");
        drop(degraded_state);
        assert_eq!(new_gen, 2);

        let _ = release_tx.send(());
        let session = time::timeout(Duration::from_secs(2), ensure_task)
            .await
            .expect("ensure_health_session must retry immediately after mid-dial reload")
            .unwrap()
            .expect("ensure_health_session must succeed on generation 2 without erroring");

        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(session.config_generation, 2);
        assert!(session.is_health_session());
        assert!(manager.metrics.is_ready());
        manager.shutdown().await;
    }

    // Part B: End-to-end `maintain_health_session_with_connector` handles a
    // mid-dial reload without recording a failure or entering backoff sleep.
    {
        let mut config = minimal_config();
        config.server_connect_retry_delay_millis = Some(30_000);
        let manager = Arc::new(test_session_manager(config));
        manager.metrics.set_ready(true);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let (attempt2_tx, mut attempt2_rx) = mpsc::unbounded_channel::<(u64, Arc<ClientSession>)>();
        let attempts = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let maintainer_mgr = Arc::clone(&manager);
        let attempts_task = Arc::clone(&attempts);
        let maintainer = tokio::spawn(async move {
            maintainer_mgr
                .maintain_health_session_with_connector(
                    shutdown_rx,
                    MIN_STABLE_SESSION_DURATION,
                    move |snapshot, metrics| {
                        let entered = Arc::clone(&entered_tx);
                        let release = Arc::clone(&release_rx);
                        let a2_tx = attempt2_tx.clone();
                        let counter = Arc::clone(&attempts_task);
                        async move {
                            let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            if attempt == 1 {
                                if let Some(tx) = entered.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                if let Some(rx) = release.lock().await.take() {
                                    let _ = rx.await;
                                }
                                let (_session, pending) =
                                    c5_04_make_pending_session(snapshot.generation, metrics);
                                return Ok(pending);
                            }
                            let (session, pending) =
                                c5_04_make_pending_session(snapshot.generation, metrics);
                            let _ = a2_tx.send((snapshot.generation, Arc::clone(&session)));
                            Ok(pending)
                        }
                    },
                )
                .await;
        });

        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("maintainer attempt 1 must enter connector")
            .unwrap();

        let mut updated = minimal_config();
        updated.server_addr = "127.0.0.1:9446".to_owned();
        updated.server_connect_retry_delay_millis = Some(30_000);
        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
        let degraded_state = crate::session::lock_degraded_state();
        let new_gen = manager
            .reload_with_validator_and_permits(updated, Duration::from_secs(5), &permits, |_| {
                Ok(ValidatedReloadTls::None)
            })
            .await
            .expect("mid-dial reload must succeed");
        drop(degraded_state);
        assert_eq!(new_gen, 2);

        let _ = release_tx.send(());
        let (generation, session_2) = time::timeout(Duration::from_secs(2), attempt2_rx.recv())
            .await
            .expect("maintainer must immediately retry with generation 2 instead of sleeping")
            .unwrap();
        assert_eq!(generation, 2);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);

        let ready_deadline = time::Instant::now() + Duration::from_secs(2);
        while !session_2.is_health_session() || !manager.metrics.is_ready() {
            assert!(time::Instant::now() < ready_deadline);
            tokio::task::yield_now().await;
        }
        let rendered = manager.metrics.render();
        assert!(
            rendered.contains("uncrowned_king_client_session_connect_failures_total 0\n"),
            "mid-dial reload must not count as a connect failure:\n{rendered}"
        );

        let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
        manager.shutdown().await;
        time::timeout(Duration::from_secs(2), maintainer)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn c7_02_mark_session_stable_cancel_safe_when_aborted_awaiting_lock() {
    use std::future::Future as _;

    // Part A: Deterministically cancel `mark_session_stable` on the exact first
    // `Poll::Pending` while awaiting `recent_connect_failure`.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        manager
            .consecutive_connect_failures
            .store(5, Ordering::SeqCst);
        manager.connect_failure_epoch.store(5, Ordering::SeqCst);

        let session = test_session(1, 1);
        session.established_failure_epoch.store(5, Ordering::SeqCst);

        let rcf_guard = manager.recent_connect_failure.lock().await;
        let mut fut = Box::pin(manager.mark_session_stable(&session));
        let first_poll =
            std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
        assert!(
            first_poll.is_pending(),
            "mark_session_stable must suspend while recent_connect_failure is held"
        );
        drop(fut);

        assert!(
            !session.is_stability_credited(),
            "cancelling mark_session_stable before lock acquisition must not flip stability_credited"
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            5
        );
        drop(rcf_guard);

        manager.mark_session_stable(&session).await;
        assert!(session.is_stability_credited());
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            0,
            "successor caller must clear consecutive_connect_failures after prior cancellation"
        );
        manager.shutdown().await;
    }

    // Part B: Abort a spawned task blocked on `recent_connect_failure` inside
    // `mark_session_stable` and verify the flag stays unset for a successor.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        manager
            .consecutive_connect_failures
            .store(4, Ordering::SeqCst);
        manager.connect_failure_epoch.store(4, Ordering::SeqCst);

        let session = test_session(1, 1);
        session.established_failure_epoch.store(4, Ordering::SeqCst);

        let rcf_guard = manager.recent_connect_failure.lock().await;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let mgr_task = Arc::clone(&manager);
        let session_task = Arc::clone(&session);
        let cancelled = tokio::spawn(async move {
            let _ = started_tx.send(());
            mgr_task.mark_session_stable(&session_task).await;
        });

        time::timeout(Duration::from_secs(2), started_rx)
            .await
            .unwrap()
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        cancelled.abort();
        let _ = cancelled.await;

        assert!(
            !session.is_stability_credited(),
            "aborting task awaiting recent_connect_failure must leave stability_credited false"
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            4
        );
        drop(rcf_guard);

        manager.mark_session_stable(&session).await;
        assert!(session.is_stability_credited());
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            0
        );
        manager.shutdown().await;
    }
}

#[tokio::test]
async fn c7_02_connect_and_pool_clears_stale_cooldown_before_pool_publication() {
    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.metrics.set_ready(true);
    manager
        .consecutive_connect_failures
        .store(3, Ordering::SeqCst);
    manager.connect_failure_epoch.store(3, Ordering::SeqCst);
    *manager.recent_connect_failure.lock().await = Some(CachedConnectFailure {
        generation: 1,
        message: Arc::from("prior premature failure cooldown"),
        expires_at: Some(time::Instant::now() + Duration::from_secs(30)),
    });

    // Hold `recent_connect_failure` so `connect_and_pool_with_connector` blocks
    // after acquiring `config_publish_lock` and `pool` — before marking
    // `pending` established or publishing the session into `pool`.
    let rcf_guard = manager.recent_connect_failure.lock().await;
    let (dialed_tx, dialed_rx) = tokio::sync::oneshot::channel::<()>();
    let dialed_tx = Arc::new(StdMutex::new(Some(dialed_tx)));

    let mgr_connect = Arc::clone(&manager);
    let connect_task = tokio::spawn(async move {
        let mut connector = move |snapshot: crate::config_state::ClientConfigSnapshot,
                                  metrics: Arc<ClientMetrics>| {
            let tx = Arc::clone(&dialed_tx);
            async move {
                if let Some(sender) = tx.lock().unwrap().take() {
                    let _ = sender.send(());
                }
                let (_session, pending) = c5_04_make_pending_session(snapshot.generation, metrics);
                Ok(pending)
            }
        };
        mgr_connect
            .connect_and_pool_with_connector(false, &mut connector)
            .await
    });

    time::timeout(Duration::from_secs(2), dialed_rx)
        .await
        .expect("connector must run")
        .unwrap();

    // Deterministically wait until `connect_task` acquires `pool` and parks on
    // `recent_connect_failure`.
    let pool_deadline = time::Instant::now() + Duration::from_secs(2);
    while manager.pool.try_lock().is_ok() {
        assert!(
            time::Instant::now() < pool_deadline,
            "timed out waiting for connect_and_pool to acquire pool before recent_connect_failure"
        );
        tokio::task::yield_now().await;
    }
    assert!(
        !manager.metrics.is_ready(),
        "pending session must not be marked established before acquiring recent_connect_failure"
    );

    // A concurrent pool reader must block on `pool` until cooldown clearing and
    // publication complete atomically, never observing the session alongside a
    // stale cooldown.
    let (reader_started_tx, reader_started_rx) = tokio::sync::oneshot::channel::<()>();
    let mgr_reader = Arc::clone(&manager);
    let reader_task = tokio::spawn(async move {
        let _ = reader_started_tx.send(());
        let session = mgr_reader.first_live_session().await;
        let saw_stale_cooldown = mgr_reader.recent_connect_failure.lock().await.is_some();
        (session, saw_stale_cooldown)
    });

    time::timeout(Duration::from_secs(2), reader_started_rx)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !reader_task.is_finished(),
        "pool reader must not observe session before recent_connect_failure is cleared"
    );

    drop(rcf_guard);

    let published = time::timeout(Duration::from_secs(2), connect_task)
        .await
        .expect("connect_and_pool must complete once recent_connect_failure is released")
        .unwrap()
        .expect("connect_and_pool must succeed")
        .expect("connect_and_pool must publish session");
    let (observed, saw_stale_cooldown) = time::timeout(Duration::from_secs(2), reader_task)
        .await
        .expect("concurrent pool reader must complete once publication finishes")
        .unwrap();
    let observed = observed.expect("concurrent pool reader must observe published session");

    assert!(Arc::ptr_eq(&published, &observed));
    assert!(
        !saw_stale_cooldown,
        "concurrent pool reader must never observe a stale cooldown after session publication"
    );
    assert!(manager.metrics.is_ready());

    manager.mark_session_stable(&observed).await;
    assert!(observed.is_stability_credited());
    assert_eq!(observed.established_failure_epoch.load(Ordering::SeqCst), 3);
    assert_eq!(
        manager.consecutive_connect_failures.load(Ordering::SeqCst),
        0,
        "stability credit immediately after pool read must reset consecutive_connect_failures"
    );
    manager.shutdown().await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn c8_02_record_draining_retains_closed_session_with_live_tasks_for_shutdown() {
    // Path A: A draining session whose `is_closed()` has flipped while a
    // background task in `session.tasks` is still blocked (e.g. inside
    // `shutdown_carrier_within` or a stalled carrier write) must NOT be evicted
    // by a subsequent `record_draining_locked`, and `shutdown_until` must abort
    // and join its orphaned task within the deadline.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        let s1 = test_session(4, 4);
        s1.mark_draining();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let s1_task_ref = Arc::clone(&s1);
        s1.tasks
            .lock()
            .await
            .spawn(ClientSessionTaskKind::CarrierReader, async move {
                // Keep a strong `Arc<ClientSession>` inside the running task and
                // intentionally ignore `shutdown.closed()` to model a task
                // blocked inside `shutdown_carrier_within` on a blackholed peer.
                let _keep_alive = s1_task_ref;
                let _ = entered_tx.send(());
                std::future::pending::<()>().await;
            });
        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("blocked session task must start")
            .unwrap();

        manager.track_draining(&[Arc::clone(&s1)]).await;
        // Flip `is_closed()` while `s1.tasks` is still running.
        assert!(s1.finalize_closed_state());
        assert!(s1.is_closed());
        assert!(!s1.tasks.lock().await.is_empty());

        // Another session entering draining invokes `record_draining_locked`.
        let s2 = test_session(4, 4);
        s2.mark_draining();
        manager.track_draining(&[Arc::clone(&s2)]).await;

        let retained_s1 = {
            let tracked = manager.draining_sessions.lock().await;
            tracked
                .iter()
                .any(|weak| weak.upgrade().is_some_and(|s| Arc::ptr_eq(&s, &s1)))
        };
        assert!(
            retained_s1,
            "closed draining session with live background tasks must remain tracked in draining_sessions"
        );

        let deadline = time::Instant::now() + Duration::from_millis(50);
        time::timeout(
            Duration::from_secs(2),
            manager.shutdown_until(Some(deadline)),
        )
        .await
        .expect("shutdown_until must abort blocked task within deadline");
        assert!(
            s1.tasks.lock().await.is_empty(),
            "shutdown_until must force-abort and join orphaned tasks on closed draining session"
        );
        assert!(manager.draining_sessions.lock().await.is_empty());
    }

    // Zero-leak invariant: once every strong reference to a drained session
    // drops (flows + background tasks finished), the next `record_draining_locked`
    // prunes its dead `Weak` handle.
    {
        let manager = test_session_manager(minimal_config());
        let s_finished = test_session(4, 4);
        s_finished.mark_draining();
        manager.track_draining(&[Arc::clone(&s_finished)]).await;
        assert_eq!(manager.draining_sessions.lock().await.len(), 1);
        drop(s_finished);

        let s_next = test_session(4, 4);
        s_next.mark_draining();
        manager.track_draining(&[Arc::clone(&s_next)]).await;
        assert_eq!(
            manager.draining_sessions.lock().await.len(),
            1,
            "dropped draining session weak handle must be pruned automatically"
        );
        manager.shutdown().await;
    }

    // Path B: Single `SIGHUP` reload where a pooled session with an active flow
    // route already transitioned `is_closed() == true` before `flows.clear()`
    // ran. Both `record_draining_locked` and the reload reaper (`only_if_drained
    // = !session.is_closed()`) must keep tracking it so `shutdown_until`
    // cleanly aborts and joins `session.tasks`.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        let s1 = test_session(4, 4);
        let (_flow_id, _flow_rx) = s1
            .reserve_flow(FlowProtocol::Tcp)
            .await
            .unwrap()
            .expect("flow reservation must succeed");

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let s1_task_ref = Arc::clone(&s1);
        s1.tasks
            .lock()
            .await
            .spawn(ClientSessionTaskKind::Keepalive, async move {
                let _keep_alive = s1_task_ref;
                let _ = entered_tx.send(());
                std::future::pending::<()>().await;
            });
        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("blocked keepalive task must start")
            .unwrap();

        manager.pool.lock().await.push(Arc::clone(&s1));
        // Race: `finalize_closed_state()` ran before `flows.clear()` while the
        // session still sat in `pool` with an active flow route.
        assert!(s1.finalize_closed_state());
        assert!(s1.is_closed());
        assert!(!s1.flows.lock().await.is_empty());

        let mut next_cfg = minimal_config();
        next_cfg.server_addr = "127.0.0.1:9447".to_owned();
        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
        let degraded_state = crate::session::lock_degraded_state();
        let new_gen = manager
            .reload_with_validator_and_permits(next_cfg, Duration::from_secs(5), &permits, |_| {
                Ok(ValidatedReloadTls::None)
            })
            .await
            .expect("reload must succeed");
        drop(degraded_state);
        assert_eq!(new_gen, 2);
        assert!(manager.pool.lock().await.is_empty());

        let tracked_after_reload = {
            let tracked = manager.draining_sessions.lock().await;
            tracked
                .iter()
                .any(|weak| weak.upgrade().is_some_and(|s| Arc::ptr_eq(&s, &s1)))
        };
        assert!(
            tracked_after_reload,
            "single SIGHUP reload must retain already-closed pooled session with live tasks"
        );

        let deadline = time::Instant::now() + Duration::from_millis(50);
        time::timeout(
            Duration::from_secs(2),
            manager.shutdown_until(Some(deadline)),
        )
        .await
        .expect("shutdown_until must abort reload-reaped task within deadline");
        assert!(
            s1.tasks.lock().await.is_empty(),
            "shutdown_until must leave zero orphaned tasks after single-reload race"
        );
        assert!(manager.reapers.lock().await.is_empty());
    }
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn c8_03_reload_binds_degraded_epoch_to_config_snapshot() {
    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let _degraded_state = crate::session::lock_degraded_state();
    let _ = crate::session::clear_degraded_endpoints();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ca_file = TempFileGuard(std::env::temp_dir().join(format!(
        "uk-client-c8-03-mgr-ca-{}-{stamp}.pem",
        std::process::id()
    )));
    std::fs::write(
        &ca_file.0,
        include_str!("../../tests/fixtures/audit-ca-one.pem"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_file.0, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let quic_ep = "quic://127.0.0.1:1";
    let mut cfg1 = minimal_config();
    cfg1.server_addr = quic_ep.to_owned();
    cfg1.ca_cert_path = ca_file.0.to_string_lossy().into_owned();
    cfg1.handshake_timeout_seconds = Some(1);
    cfg1.server_connect_retry_delay_millis = Some(0);

    let manager = test_session_manager(cfg1.clone());
    let snap1 = manager.config.snapshot();

    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
    let new_gen = manager
        .reload_with_validator_and_permits(cfg1, Duration::from_secs(5), &permits, |_| {
            Ok(ValidatedReloadTls::None)
        })
        .await
        .expect("reload must succeed");
    assert_eq!(new_gen, 2);

    let snap2 = manager.config.snapshot();
    assert_eq!(snap2.generation, 2);
    assert_ne!(
        snap1.degraded_epoch, snap2.degraded_epoch,
        "reload must advance and bind a distinct degraded_epoch onto generation 2"
    );

    // Late failure of the pre-reload snapshot must never degrade generation 2's
    // reused endpoint.
    assert!(
        crate::session::connect_authenticated_observed_with_epoch(
            &snap1.config,
            snap1.degraded_epoch,
            |_| {},
        )
        .await
        .is_err()
    );
    assert!(
        !crate::session::is_endpoint_degraded(quic_ep, snap2.degraded_epoch),
        "stale gen-1 snapshot failure must not mark gen-2 endpoint degraded"
    );

    manager.shutdown().await;
    let _ = crate::session::clear_degraded_endpoints();
}

#[tokio::test]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn c8_07_maintain_health_session_refreshes_observed_gen_across_mid_dial_reload() {
    // Use `server_connect_retry_delay_millis = 0` so `wait_before_maintainer_retry`
    // sleeps 1000ms (with no cached cooldown) when `observed_gen == 2`. Before
    // refreshing `observed_gen` on internal retry, attempt 2 failing on gen 2
    // saw stale `observed_gen == 1 != 2` and immediately fired a spurious 3rd
    // dial with zero backoff.
    let mut cfg1 = minimal_config();
    cfg1.server_connect_retry_delay_millis = Some(0);
    let manager = Arc::new(test_session_manager(cfg1));
    manager.metrics.set_ready(true);

    let (entered1_tx, entered1_rx) = tokio::sync::oneshot::channel::<()>();
    let entered1_tx = Arc::new(StdMutex::new(Some(entered1_tx)));
    let (release1_tx, release1_rx) = tokio::sync::oneshot::channel::<()>();
    let release1_rx = Arc::new(Mutex::new(Some(release1_rx)));
    let (attempt2_tx, attempt2_rx) = tokio::sync::oneshot::channel::<u64>();
    let attempt2_tx = Arc::new(StdMutex::new(Some(attempt2_tx)));
    let (attempt3_tx, mut attempt3_rx) = mpsc::unbounded_channel::<(u64, Arc<ClientSession>)>();
    let attempts = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    let maintainer_mgr = Arc::clone(&manager);
    let attempts_task = Arc::clone(&attempts);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr
            .maintain_health_session_with_connector(
                shutdown_rx,
                MIN_STABLE_SESSION_DURATION,
                move |snapshot, metrics| {
                    let entered1 = Arc::clone(&entered1_tx);
                    let release1 = Arc::clone(&release1_rx);
                    let a2_tx = Arc::clone(&attempt2_tx);
                    let a3_tx = attempt3_tx.clone();
                    let counter = Arc::clone(&attempts_task);
                    async move {
                        let attempt = counter.fetch_add(1, Ordering::SeqCst) + 1;
                        match attempt {
                            1 => {
                                if let Some(tx) = entered1.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                if let Some(rx) = release1.lock().await.take() {
                                    let _ = rx.await;
                                }
                                Err("gen-1 failed mid-reload".into())
                            }
                            2 => {
                                if let Some(tx) = a2_tx.lock().unwrap().take() {
                                    let _ = tx.send(snapshot.generation);
                                }
                                Err("gen-2 endpoint unavailable".into())
                            }
                            _ => {
                                let (session, pending) =
                                    c5_04_make_pending_session(snapshot.generation, metrics);
                                let _ = a3_tx.send((snapshot.generation, Arc::clone(&session)));
                                Ok(pending)
                            }
                        }
                    }
                },
            )
            .await;
    });

    // Wait for attempt 1 (gen 1) to block mid-dial, then reload to gen 2.
    time::timeout(Duration::from_secs(2), entered1_rx)
        .await
        .expect("attempt 1 must enter connector")
        .unwrap();

    let mut cfg2 = minimal_config();
    cfg2.server_addr = "127.0.0.1:9448".to_owned();
    cfg2.server_connect_retry_delay_millis = Some(0);
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_RELOAD_VALIDATIONS));
    let degraded_state = crate::session::lock_degraded_state();
    let gen2 = manager
        .reload_with_validator_and_permits(cfg2, Duration::from_secs(5), &permits, |_| {
            Ok(ValidatedReloadTls::None)
        })
        .await
        .expect("reload to gen 2 must succeed");
    drop(degraded_state);
    assert_eq!(gen2, 2);

    // Release attempt 1; internal retry immediately attempts gen 2 and fails.
    let _ = release1_tx.send(());
    let attempt2_gen = time::timeout(Duration::from_secs(2), attempt2_rx)
        .await
        .expect("internal retry must attempt generation 2 immediately")
        .unwrap();
    assert_eq!(attempt2_gen, 2);

    // Wait until `connect_lock` is released and yield generously so any
    // spurious immediate retry (before `C8-07` fix) would have fired.
    let lock_deadline = time::Instant::now() + Duration::from_secs(2);
    while manager.connect_lock.try_lock().is_err() {
        assert!(time::Instant::now() < lock_deadline);
        tokio::task::yield_now().await;
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "gen-2 failure after internal gen-1->gen-2 retry must enter backoff without an immediate extra dial"
    );

    // A subsequent SIGHUP reload to gen 3 must STILL wake `wait_before_maintainer_retry`
    // immediately with zero lost wakeups.
    let mut cfg3 = minimal_config();
    cfg3.server_addr = "127.0.0.1:9449".to_owned();
    cfg3.server_connect_retry_delay_millis = Some(0);
    let degraded_state = crate::session::lock_degraded_state();
    let gen3 = manager
        .reload_with_validator_and_permits(cfg3, Duration::from_secs(5), &permits, |_| {
            Ok(ValidatedReloadTls::None)
        })
        .await
        .expect("reload to gen 3 must succeed");
    drop(degraded_state);
    assert_eq!(gen3, 3);

    let (attempt3_gen, session3) = time::timeout(Duration::from_secs(2), attempt3_rx.recv())
        .await
        .expect("reload to gen 3 must wake maintainer immediately out of gen-2 backoff")
        .unwrap();
    assert_eq!(attempt3_gen, 3);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    let ready_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session3.is_health_session() || !manager.metrics.is_ready() {
        assert!(time::Instant::now() < ready_deadline);
        tokio::task::yield_now().await;
    }

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn c9_01_udp_association_enqueue_datagram_reaps_finished_workers_under_churn() {
    let mut config = minimal_config();
    config.udp_flow_idle_timeout_seconds = Some(0);
    let manager = Arc::new(test_session_manager(config));
    // TCP-only session (`max_udp_flows = 0`), so every UDP open is rejected immediately.
    let session = test_session(4, 0);
    manager.pool.lock().await.push(session);

    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let metrics = Arc::new(ClientMetrics::default());
    let mut association = UdpAssociation::new(
        socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        metrics,
    );
    association.update_max_targets(4);
    assert!(association.accept_client_endpoint(SocketAddr::from(([127, 0, 0, 1], 45010))));

    // Repeatedly feed datagrams to rejected targets without driving the
    // outer `select!` `join_next()` branch: `enqueue_datagram` must reap
    // completed workers non-blockingly so `workers.len()` never grows unboundedly.
    for idx in 0..64_u16 {
        let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5400 + idx);
        association.enqueue_datagram(&target, Bytes::from_static(b"probe"), &manager);
        assert!(
            association.worker_count() <= 4,
            "UDP worker JoinSet grew past max_targets (4) at iteration {idx}: {}",
            association.worker_count()
        );
        let sender = association
            .senders
            .get(&target)
            .expect("new target worker must be registered")
            .clone();
        time::timeout(Duration::from_secs(2), sender.closed())
            .await
            .expect("rejected UDP worker must exit promptly");
        tokio::task::yield_now().await;
    }

    association.reap_finished_workers();
    assert_eq!(
        association.worker_count(),
        0,
        "all finished UDP workers must be drained non-blockingly"
    );
    assert!(association.senders.is_empty());
    association.close().await;
    manager.shutdown().await;
}

#[tokio::test]
async fn c9_01_socks_spawn_accepted_reaps_completed_tasks_under_churn() {
    let max_connections = 4_usize;
    let manager = Arc::new(test_session_manager(minimal_config()));
    let runtime = SocksConnectionRuntime {
        sessions: Arc::clone(&manager),
        metrics: Arc::clone(&manager.metrics),
        connection_slots: Arc::new(Semaphore::new(max_connections)),
        auth_limiter: Arc::new(SocksAuthRateLimiter::default()),
        handshake_timeout: Some(Duration::from_secs(2)),
        max_connections,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let mut connections = JoinSet::new();

    // Repeatedly spawn short-lived connections that immediately EOF without
    // driving `connections.join_next()`: `spawn_accepted` must reap completed
    // tasks before acquiring/spawning so `connections.len()` stays bounded.
    for idx in 0..64 {
        let client = TcpStream::connect(listen_addr).await.unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        drop(client);

        runtime
            .spawn_accepted(
                &mut connections,
                LocalSocksStream::from(server),
                peer.to_string(),
                shutdown_rx.clone(),
            )
            .await;
        assert!(
            connections.len() <= max_connections,
            "SOCKS connection JoinSet grew past max_connections ({max_connections}) at iteration {idx}: {}",
            connections.len()
        );

        let deadline = time::Instant::now() + Duration::from_secs(2);
        while runtime.connection_slots.available_permits() < max_connections {
            assert!(time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
    }

    reap_completed_socks_tasks(&mut connections);
    assert_eq!(
        connections.len(),
        0,
        "all completed SOCKS connection tasks must be drained non-blockingly"
    );
    manager.shutdown().await;
}

#[tokio::test]
async fn c9_01_reaper_registry_spawn_reaps_completed_tasks_under_churn() {
    let mut registry = ReaperRegistry::default();
    let session = test_session(1, 1);

    for idx in 0..64 {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        registry.spawn(&session, async move {
            let _ = done_tx.send(());
        });
        assert!(
            registry.len() <= 2,
            "ReaperRegistry::spawn must pre-reap completed tasks at iteration {idx}: {}",
            registry.len()
        );
        time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("reaper task must complete promptly")
            .unwrap();
        tokio::task::yield_now().await;
    }

    registry.drain_finished();
    assert!(
        registry.is_empty(),
        "all completed reaper tasks must be drained non-blockingly"
    );
    session.close().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c9_02_maintain_health_session_backs_off_after_adopting_concurrent_new_gen_session() {
    let mut cfg1 = minimal_config();
    cfg1.server_connect_retry_delay_millis = Some(30_000);
    let manager = Arc::new(test_session_manager(cfg1));
    manager.metrics.set_ready(true);

    let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<(u64, Arc<ClientSession>)>();
    let attempts = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);

    // Hold `pool` lock before spawning the maintainer so it records `observed_gen = 1`
    // via `config_rx.borrow_and_update()` and parks inside `first_live_session()`.
    let mut pool_guard = manager.pool.lock().await;
    let maintainer_mgr = Arc::clone(&manager);
    let attempts_task = Arc::clone(&attempts);
    let maintainer = tokio::spawn(async move {
        maintainer_mgr
            .maintain_health_session_with_connector(
                shutdown_rx,
                MIN_STABLE_SESSION_DURATION,
                move |snapshot, metrics| {
                    let tx = dial_tx.clone();
                    let counter = Arc::clone(&attempts_task);
                    async move {
                        counter.fetch_add(1, Ordering::SeqCst);
                        let (session, pending) =
                            c5_04_make_pending_session(snapshot.generation, metrics);
                        let _ = tx.send((snapshot.generation, Arc::clone(&session)));
                        Ok(pending)
                    }
                },
            )
            .await;
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // While the maintainer is suspended on `pool.lock()` with `config_rx` still
    // at gen 1, advance config to gen 2 and publish a gen-2 session into `pool`.
    let mut cfg2 = minimal_config();
    cfg2.server_addr = "127.0.0.1:9452".to_owned();
    cfg2.server_connect_retry_delay_millis = Some(30_000);
    let gen2 = manager.config.replace(cfg2);
    assert_eq!(gen2, 2);

    let (session_gen2, pending_gen2) =
        c5_04_make_pending_session(gen2, Arc::clone(&manager.metrics));
    assert!(pending_gen2.try_mark_established());
    pool_guard.push(pending_gen2.into_session());
    drop(pool_guard);

    // Maintainer adopts the pooled gen-2 session without dialling.
    let adopt_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session_gen2.is_health_session() {
        assert!(time::Instant::now() < adopt_deadline);
        tokio::task::yield_now().await;
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 0);

    // Prematurely close the adopted gen-2 session: maintainer must observe
    // `observed_gen == 2`, record the premature failure, mark gen 2 seen on
    // `config_rx`, and enter backoff (neither skipping via `2 != 1` nor
    // spuriously waking on unseen gen 2).
    session_gen2.close().await;
    let recorded_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session_gen2
        .premature_failure_recorded
        .load(Ordering::SeqCst)
    {
        assert!(time::Instant::now() < recorded_deadline);
        tokio::task::yield_now().await;
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        0,
        "premature close of adopted concurrent gen-2 session must enter backoff rather than immediately redialling"
    );

    // A subsequent gen-3 reload must still wake `wait_before_maintainer_retry`
    // immediately out of the gen-2 backoff sleep with zero lost wakeup.
    let mut cfg3 = minimal_config();
    cfg3.server_addr = "127.0.0.1:9453".to_owned();
    cfg3.server_connect_retry_delay_millis = Some(30_000);
    let gen3 = manager.config.replace(cfg3);
    assert_eq!(gen3, 3);

    let (dial_gen, session_gen3) = time::timeout(Duration::from_secs(2), dial_rx.recv())
        .await
        .expect("gen-3 reload must wake maintainer immediately out of gen-2 backoff")
        .unwrap();
    assert_eq!(dial_gen, 3);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    let ready_deadline = time::Instant::now() + Duration::from_secs(2);
    while !session_gen3.is_health_session() || !manager.metrics.is_ready() {
        assert!(time::Instant::now() < ready_deadline);
        tokio::task::yield_now().await;
    }

    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(None));
    manager.shutdown().await;
    time::timeout(Duration::from_secs(2), maintainer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c11_04_inbound_datagram_during_udp_open_dropped_and_delivers_after_open() {
    let (carrier_writer, mut mock_peer) = tokio::io::duplex(65_536);
    let mut raw = Arc::try_unwrap(test_session(16, 16)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(carrier_writer)));
    raw.supports_udp_datagram = true;
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5353);

    // Part A: Non-empty QUIC DATAGRAM arriving during UDP_OPEN is silently dropped,
    // emits no ERROR(Protocol), does not close the carrier, and post-open datagrams
    // are delivered once reliable UDP_DATA(empty) transitions the route to Open.
    let admission_a = session.try_admit(FlowProtocol::Udp).unwrap();
    let (_cancel_tx_a, mut cancel_rx_a) = watch::channel(ShutdownSignal::Running);
    let open_session_a = Arc::clone(&session);
    let target_a = target.clone();
    let open_task_a = tokio::spawn(async move {
        open_session_a
            .open_udp_flow(target_a, admission_a, &mut cancel_rx_a)
            .await
    });

    let open_a = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_a.header.frame_type, FrameType::UdpOpen);
    let flow_id_a = open_a.header.id;
    assert_eq!(
        session.flows.lock().await.get(&flow_id_a).unwrap().state,
        FlowRouteState::Opening
    );
    {
        let mut flows = session.flows.lock().await;
        assert!(
            !route_inbound_datagram(
                flow_id_a,
                Bytes::from_static(b"early-non-empty"),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            ),
            "non-empty QUIC datagram must be dropped while UDP route is Opening"
        );
    }
    assert!(!session.is_closed());
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(!open_task_a.is_finished());

    handle_carrier_frame(
        &session,
        Frame::new(FrameType::UdpData, 0, flow_id_a, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let OpenOutcome::Open(mut flow_a) = time::timeout(Duration::from_secs(2), open_task_a)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("expected UDP flow A to open cleanly after dropping early datagram");
    };
    assert_eq!(
        session.flows.lock().await.get(&flow_id_a).unwrap().state,
        FlowRouteState::Open
    );

    deliver_inbound_udp_datagram(&session, flow_id_a, Bytes::from_static(b"post-open-a")).await;
    let delivered_a = flow_a.frames.try_recv().unwrap().into_frame().unwrap();
    assert_eq!(delivered_a.header.frame_type, FrameType::UdpData);
    assert_eq!(delivered_a.payload, Bytes::from_static(b"post-open-a"));

    // Part B: 0-byte QUIC DATAGRAM arriving during UDP_OPEN must neither spoof
    // OpenResponse::Accepted nor leave a spurious empty UDP_DATA frame queued after
    // the real reliable open-ack arrives.
    let admission_b = session.try_admit(FlowProtocol::Udp).unwrap();
    let (_cancel_tx_b, mut cancel_rx_b) = watch::channel(ShutdownSignal::Running);
    let open_session_b = Arc::clone(&session);
    let target_b = target.clone();
    let open_task_b = tokio::spawn(async move {
        open_session_b
            .open_udp_flow(target_b, admission_b, &mut cancel_rx_b)
            .await
    });

    // Reading UdpOpen directly (not Error) also proves Part A wrote zero ERROR frames.
    let open_b = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_b.header.frame_type, FrameType::UdpOpen);
    let flow_id_b = open_b.header.id;
    assert_eq!(
        session.flows.lock().await.get(&flow_id_b).unwrap().state,
        FlowRouteState::Opening
    );

    deliver_inbound_udp_datagram(&session, flow_id_b, Bytes::new()).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !open_task_b.is_finished(),
        "0-byte QUIC datagram must not spoof UDP_OPEN acceptance"
    );
    assert_eq!(
        session.flows.lock().await.get(&flow_id_b).unwrap().state,
        FlowRouteState::Opening
    );

    handle_carrier_frame(
        &session,
        Frame::new(FrameType::UdpData, 0, flow_id_b, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let OpenOutcome::Open(mut flow_b) = time::timeout(Duration::from_secs(2), open_task_b)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("expected UDP flow B to open cleanly on real reliable open-ack");
    };
    assert_eq!(
        session.flows.lock().await.get(&flow_id_b).unwrap().state,
        FlowRouteState::Open
    );
    assert!(
        flow_b.frames.try_recv().is_err(),
        "no spurious 0-byte UDP frame may remain queued after real open-ack"
    );
    deliver_inbound_udp_datagram(&session, flow_id_b, Bytes::from_static(b"post-open-b")).await;
    let delivered_b = flow_b.frames.try_recv().unwrap().into_frame().unwrap();
    assert_eq!(delivered_b.payload, Bytes::from_static(b"post-open-b"));

    // Part C: 0-byte QUIC DATAGRAM arriving before a reliable PolicyDenied rejection
    // still observes the rejection cleanly.
    let admission_c = session.try_admit(FlowProtocol::Udp).unwrap();
    let (_cancel_tx_c, mut cancel_rx_c) = watch::channel(ShutdownSignal::Running);
    let open_session_c = Arc::clone(&session);
    let target_c = target.clone();
    let open_task_c = tokio::spawn(async move {
        open_session_c
            .open_udp_flow(target_c, admission_c, &mut cancel_rx_c)
            .await
    });
    let open_c = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_c.header.frame_type, FrameType::UdpOpen);
    let flow_id_c = open_c.header.id;
    deliver_inbound_udp_datagram(&session, flow_id_c, Bytes::new()).await;
    handle_carrier_frame(
        &session,
        status_frame(FrameType::PolicyDenied, flow_id_c, ErrorCode::PolicyDenied).unwrap(),
    )
    .await
    .unwrap();
    let outcome_c = time::timeout(Duration::from_secs(2), open_task_c)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        outcome_c,
        OpenOutcome::Rejected(socks5::Reply::NotAllowed)
    ));

    // Part D: Symmetric TCP `open_flow` transitions Opening -> Open on acceptance
    // and never accepts inbound UDP datagrams.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _local_peer = TcpStream::connect(tcp_listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted_local, _) = tcp_listener.accept().await.unwrap();
    let mut local_stream: LocalSocksStream = accepted_local.into();
    let mut pending_local = PendingOpenLocalData::default();
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let tcp_admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    let open_session_tcp = Arc::clone(&session);
    let open_task_tcp = tokio::spawn(async move {
        open_session_tcp
            .open_flow(
                target,
                tcp_admission,
                &mut local_stream,
                &mut pending_local,
                &mut shutdown_rx,
            )
            .await
    });
    let open_tcp = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut mock_peer, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_tcp.header.frame_type, FrameType::TcpOpen);
    let flow_id_tcp = open_tcp.header.id;
    assert_eq!(
        session.flows.lock().await.get(&flow_id_tcp).unwrap().state,
        FlowRouteState::Opening
    );
    handle_carrier_frame(
        &session,
        Frame::new(FrameType::TcpData, 0, flow_id_tcp, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let OpenOutcome::Open(tcp_flow) = time::timeout(Duration::from_secs(2), open_task_tcp)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!("expected TCP flow to open cleanly");
    };
    assert_eq!(
        session.flows.lock().await.get(&flow_id_tcp).unwrap().state,
        FlowRouteState::Open
    );
    {
        let mut flows = session.flows.lock().await;
        assert!(!route_inbound_datagram(
            flow_id_tcp,
            Bytes::from_static(b"wrong-proto"),
            &mut flows,
            session.session_buffer.clone(),
            session.max_buffered_bytes_per_flow,
            session.max_buffered_bytes_per_session,
        ));
    }

    drop(flow_a);
    drop(flow_b);
    drop(tcp_flow);
    session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c11_05_session_skips_datagram_reader_when_negotiation_disables_datagrams_or_udp_flows() {
    struct InspectableDatagramChannel {
        max_size: Option<usize>,
        recv_calls: Arc<std::sync::atomic::AtomicUsize>,
        recv_notify: Arc<Notify>,
        inbound_rx: Mutex<mpsc::UnboundedReceiver<Bytes>>,
    }

    impl DatagramChannel for InspectableDatagramChannel {
        fn send(&self, _datagram: Bytes) -> DatagramSendOutcome {
            DatagramSendOutcome::Sent
        }

        fn recv(
            &self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Bytes>> + Send + '_>>
        {
            Box::pin(async move {
                self.recv_calls.fetch_add(1, Ordering::SeqCst);
                self.recv_notify.notify_waiters();
                let mut rx = self.inbound_rx.lock().await;
                rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionReset, "mock datagram closed")
                })
            })
        }

        fn max_datagram_size(&self) -> Option<usize> {
            self.max_size
        }
    }

    let build_session =
        |supports_udp_datagram: bool, max_udp_flows: u64, max_datagram_size: Option<usize>| {
            let snapshot = crate::config_state::ClientConfigState::new(minimal_config()).snapshot();
            let (client_stream, peer_stream) = tokio::io::duplex(65_536);
            let (client_reader, client_writer) = tokio::io::split(client_stream);
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let recv_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let recv_notify = Arc::new(Notify::new());
            let channel = Arc::new(InspectableDatagramChannel {
                max_size: max_datagram_size,
                recv_calls: Arc::clone(&recv_calls),
                recv_notify: Arc::clone(&recv_notify),
                inbound_rx: Mutex::new(inbound_rx),
            });
            let carrier = crate::session::ClientCarrier::new(
                Box::new(client_reader),
                Box::new(client_writer),
                Some(channel as BoxedDatagramChannel),
            );
            let mut settings = Settings::default();
            settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
            settings.set(SettingKey::MaxStreams, 64);
            settings.set(SettingKey::MaxUdpFlows, max_udp_flows);
            settings.set(
                SettingKey::SupportsUdpDatagram,
                u64::from(supports_udp_datagram),
            );
            settings.set(SettingKey::SupportsUdpStreamFallback, 1);
            settings.set(SettingKey::IdleTimeoutSeconds, 0);
            let pending = ClientSession::from_authenticated_carrier(
                &snapshot,
                Arc::new(ClientMetrics::default()),
                carrier,
                &settings,
            )
            .unwrap();
            (
                pending.into_session(),
                peer_stream,
                inbound_tx,
                recv_calls,
                recv_notify,
            )
        };

    let encode_dgram = |flow_id: u64, payload: &[u8]| {
        let mut buf = BytesMut::new();
        datagram::encode(flow_id, payload, &mut buf).unwrap();
        buf.freeze()
    };

    // Disabled matrix: peer disables datagrams, peer sets max_udp_flows=0, or
    // transport reports max_datagram_size() == None. None may spawn DatagramReader
    // or poll inbound datagrams.
    for (supports_dgram, max_udp, max_size) in [
        (false, 64_u64, Some(1200_usize)),
        (true, 0_u64, Some(1200_usize)),
        (true, 64_u64, None),
    ] {
        let (session, _peer_stream, inbound_tx, recv_calls, _recv_notify) =
            build_session(supports_dgram, max_udp, max_size);
        let _ = inbound_tx.send(encode_dgram(FIRST_CLIENT_FLOW_ID, b"blocked"));
        assert!(session.datagrams.is_none());
        assert!(!session.supports_udp_datagram);
        assert!(
            !session
                .tasks
                .lock()
                .await
                .kinds
                .values()
                .any(|kind| *kind == ClientSessionTaskKind::DatagramReader),
            "DatagramReader must not be spawned for ({supports_dgram}, {max_udp}, {max_size:?})"
        );
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            recv_calls.load(Ordering::SeqCst),
            0,
            "disabled datagram channel must never be polled"
        );
        session.close_and_wait().await;
    }

    // Positive control: all three preconditions satisfied -> DatagramReader runs,
    // drops datagrams for Opening flows, and delivers datagrams once Open.
    let (session, _peer_stream, inbound_tx, recv_calls, recv_notify) =
        build_session(true, 64, Some(1200));
    assert!(session.datagrams.is_some());
    assert!(session.supports_udp_datagram);
    assert!(
        session
            .tasks
            .lock()
            .await
            .kinds
            .values()
            .any(|kind| *kind == ClientSessionTaskKind::DatagramReader)
    );

    let wait_for_recv_calls = |target_calls: usize| {
        let calls = Arc::clone(&recv_calls);
        let notify = Arc::clone(&recv_notify);
        async move {
            time::timeout(Duration::from_secs(2), async {
                loop {
                    let notified = notify.notified();
                    if calls.load(Ordering::SeqCst) >= target_calls {
                        return;
                    }
                    notified.await;
                }
            })
            .await
            .unwrap();
        }
    };

    wait_for_recv_calls(1).await;
    let (flow_id, mut frames) = session
        .reserve_flow(FlowProtocol::Udp)
        .await
        .unwrap()
        .unwrap();
    inbound_tx
        .send(encode_dgram(flow_id, b"early-via-reader"))
        .unwrap();
    // Waiting for the 2nd `recv()` call proves `DatagramReader` finished processing
    // the 1st datagram before we assert it was dropped.
    wait_for_recv_calls(2).await;
    assert!(frames.try_recv().is_err());
    assert!(!session.is_closed());

    assert_eq!(
        session.mark_flow_open(flow_id).await,
        MarkFlowOpenOutcome::Opened
    );
    inbound_tx
        .send(encode_dgram(flow_id, b"live-via-reader"))
        .unwrap();
    let frame = time::timeout(Duration::from_secs(2), frames.recv())
        .await
        .unwrap()
        .unwrap()
        .into_frame()
        .unwrap();
    assert_eq!(frame.header.frame_type, FrameType::UdpData);
    assert_eq!(frame.header.id, flow_id);
    assert_eq!(frame.payload, Bytes::from_static(b"live-via-reader"));

    drop(inbound_tx);
    drop(frames);
    session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c15_02_socks_auth_clone_is_dropped_and_zeroized_before_relay_and_across_sighup() {
    const PW_INITIAL: &str = "c15-02-initial-socks-password-unique-token";
    const PW_ROTATED: &str = "c15-02-rotated-socks-password-unique-token";

    let encode_auth = |user: &str, pass: &str| -> Vec<u8> {
        let mut buf = Vec::with_capacity(3 + user.len() + pass.len());
        buf.push(0x01);
        buf.push(u8::try_from(user.len()).unwrap());
        buf.extend_from_slice(user.as_bytes());
        buf.push(u8::try_from(pass.len()).unwrap());
        buf.extend_from_slice(pass.as_bytes());
        buf
    };

    let mut cfg = minimal_config();
    cfg.socks_auth = Some(SocksAuthConfig {
        username: "alice".to_owned(),
        password: PW_INITIAL.to_owned(),
    });
    let initial_watcher = watch_socks_auth_drops(PW_INITIAL);
    let rotated_watcher = watch_socks_auth_drops(PW_ROTATED);
    assert_eq!(initial_watcher.count(), 0);
    assert_eq!(rotated_watcher.count(), 0);

    let sessions = Arc::new(test_session_manager(cfg));

    // Attach one live duplex-backed carrier session so `handle_socks_connection_with_peer_ip`
    // enters real `open_flow`, `relay_tcp`, and `relay_udp_association` states.
    let (client_carrier_stream, mut peer_carrier_stream) = tokio::io::duplex(65_536);
    let (carrier_reader, carrier_writer) = tokio::io::split(client_carrier_stream);
    let carrier = crate::session::ClientCarrier::new(
        Box::new(carrier_reader),
        Box::new(carrier_writer),
        None,
    );
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxStreams, 64);
    settings.set(SettingKey::MaxUdpFlows, 64);
    settings.set(SettingKey::SupportsUdpDatagram, 0);
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);
    settings.set(SettingKey::IdleTimeoutSeconds, 0);
    let session = {
        let snapshot = sessions.config.snapshot();
        ClientSession::from_authenticated_carrier(
            &snapshot,
            Arc::clone(&sessions.metrics),
            carrier,
            &settings,
        )
        .unwrap()
        .into_session()
    };
    sessions.pool.lock().await.push(Arc::clone(&session));
    assert_eq!(initial_watcher.count(), 0);

    // 1. TCP CONNECT path: cloned `socks_auth` must be dropped and zeroized BEFORE
    //    `open_flow` even receives its open-ack, and before/during `relay_tcp` —
    //    including releasing the old config generation immediately upon SIGHUP rotation.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let mut local_tcp = TcpStream::connect(listen_addr).await.unwrap();
    let (accepted_tcp, _) = listener.accept().await.unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let tcp_handler = tokio::spawn(handle_socks_connection_with_peer_ip(
        accepted_tcp.into(),
        Some(CONTROL_PEER_IP),
        Arc::clone(&sessions),
        Some(Duration::from_secs(5)),
        shutdown_rx,
        None,
    ));

    local_tcp.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut method = [0_u8; 2];
    local_tcp.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);
    local_tcp
        .write_all(&encode_auth("alice", PW_INITIAL))
        .await
        .unwrap();
    let mut auth_reply = [0_u8; 2];
    local_tcp.read_exact(&mut auth_reply).await.unwrap();
    assert_eq!(auth_reply, [0x01, 0x00]);
    // CONNECT 127.0.0.1:8080
    local_tcp
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90])
        .await
        .unwrap();

    // Waiting for `TcpOpen` on the carrier deterministically proves the handler
    // exited SOCKS5 negotiation and is now suspended inside `sessions.open_flow`.
    let open_frame = time::timeout(
        Duration::from_secs(5),
        read_frame(&mut peer_carrier_stream, FrameLimits::default()),
    )
    .await
    .expect("carrier must receive TcpOpen")
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::TcpOpen);
    let flow_id = open_frame.header.id;
    assert_eq!(
        initial_watcher.count(),
        1,
        "cloned socks_auth must be dropped and zeroized immediately after negotiation before open_flow"
    );

    // Send empty `TcpData` open-ack so the handler transitions into `relay_tcp`.
    let open_ack = Frame::new(FrameType::TcpData, 0, flow_id, Bytes::new()).unwrap();
    write_frame(&mut peer_carrier_stream, &open_ack)
        .await
        .unwrap();
    let mut connect_reply = [0_u8; 10];
    local_tcp.read_exact(&mut connect_reply).await.unwrap();
    assert_eq!(connect_reply[0..2], [0x05, 0x00]);

    local_tcp.write_all(b"ping").await.unwrap();
    let upload_frame = time::timeout(
        Duration::from_secs(5),
        read_frame(&mut peer_carrier_stream, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(upload_frame.header.frame_type, FrameType::TcpData);
    assert_eq!(upload_frame.payload, Bytes::from_static(b"ping"));

    // Simulate SIGHUP credential rotation while the TCP relay is actively open:
    // the old config generation must also drop immediately (total 2 drops of
    // `PW_INITIAL`: 1 connection clone + 1 superseded config generation).
    let mut rotated_cfg = minimal_config();
    rotated_cfg.socks_auth = Some(SocksAuthConfig {
        username: "alice".to_owned(),
        password: PW_ROTATED.to_owned(),
    });
    sessions.config.replace(rotated_cfg);
    assert_eq!(
        initial_watcher.count(),
        2,
        "active TCP connection must hold neither cloned socks_auth nor old config generation after SIGHUP"
    );

    // Confirm the active TCP relay still forwards downlink data and closes cleanly.
    let downlink = Frame::new(FrameType::TcpData, 0, flow_id, Bytes::from_static(b"pong")).unwrap();
    write_frame(&mut peer_carrier_stream, &downlink)
        .await
        .unwrap();
    let mut pong = [0_u8; 4];
    local_tcp.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");

    let mut close_payload = BytesMut::new();
    TcpClose::new(TCP_CLOSE_NORMAL)
        .encode(&mut close_payload)
        .unwrap();
    let remote_close = Frame::new(FrameType::TcpClose, 0, flow_id, close_payload.freeze()).unwrap();
    write_frame(&mut peer_carrier_stream, &remote_close)
        .await
        .unwrap();
    drop(local_tcp);
    time::timeout(Duration::from_secs(5), tcp_handler)
        .await
        .expect("TCP handler must exit cleanly")
        .unwrap()
        .unwrap();

    // 2. UDP ASSOCIATE path: cloned rotated `socks_auth` must be dropped and
    //    zeroized before `relay_udp_association` parks on the long-lived control socket.
    let mut local_udp_ctrl = TcpStream::connect(listen_addr).await.unwrap();
    let (accepted_udp_ctrl, _) = listener.accept().await.unwrap();
    let (_udp_shutdown_tx, udp_shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let udp_handler = tokio::spawn(handle_socks_connection_with_peer_ip(
        accepted_udp_ctrl.into(),
        Some(CONTROL_PEER_IP),
        Arc::clone(&sessions),
        Some(Duration::from_secs(5)),
        udp_shutdown_rx,
        None,
    ));

    local_udp_ctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    local_udp_ctrl.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02]);
    local_udp_ctrl
        .write_all(&encode_auth("alice", PW_ROTATED))
        .await
        .unwrap();
    local_udp_ctrl.read_exact(&mut auth_reply).await.unwrap();
    assert_eq!(auth_reply, [0x01, 0x00]);
    // UDP ASSOCIATE 0.0.0.0:0
    local_udp_ctrl
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00])
        .await
        .unwrap();
    let mut udp_reply = [0_u8; 10];
    time::timeout(
        Duration::from_secs(5),
        local_udp_ctrl.read_exact(&mut udp_reply),
    )
    .await
    .expect("UDP ASSOCIATE must send reply")
    .unwrap();
    assert_eq!(udp_reply[0..2], [0x05, 0x00]);
    assert_eq!(
        rotated_watcher.count(),
        1,
        "cloned socks_auth must be dropped and zeroized before long-lived relay_udp_association"
    );

    drop(local_udp_ctrl);
    time::timeout(Duration::from_secs(5), udp_handler)
        .await
        .expect("UDP handler must exit when control socket closes")
        .unwrap()
        .unwrap();

    drop(peer_carrier_stream);
    session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_01_opening_session_queue_full_sheds_only_opening_flow_preserving_shared_carrier() {
    let mut config = minimal_config();
    config.server_connect_retry_delay_millis = Some(250);
    let manager = Arc::new(test_session_manager(config));
    let metrics = Arc::clone(&manager.metrics);
    metrics.set_ready(true);

    let (client_carrier, server_carrier) = tokio::io::duplex(65_536);
    let (client_read, client_write) = tokio::io::split(client_carrier);
    let (mut server_read, mut server_write) = tokio::io::split(server_carrier);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.metrics = Arc::clone(&metrics);
    raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
    raw.max_buffered_bytes_per_session = 256;
    raw.max_buffered_bytes_per_flow = 256;
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    assert!(session.mark_established());
    {
        let mut tasks = session.tasks.lock().await;
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }
    manager.pool.lock().await.push(Arc::clone(&session));

    // Occupy the entire 256-byte session buffer with one healthy sibling flow.
    let sibling_admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    let (sibling_id, mut sibling_rx) = session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        session.mark_flow_open(sibling_id).await,
        MarkFlowOpenOutcome::Opened
    );
    let sibling_frame = Frame::new(
        FrameType::TcpData,
        0,
        sibling_id,
        Bytes::from(vec![0x5a_u8; 256]),
    )
    .unwrap();
    write_frame(&mut server_write, &sibling_frame)
        .await
        .unwrap();
    let sibling_held = time::timeout(Duration::from_secs(2), async {
        while session.session_buffer.buffered_bytes() < 256 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        sibling_held.is_ok(),
        "sibling frame must saturate session_buffer"
    );

    // Part A: Opening a TCP flow while `session_buffer` is full sheds ONLY the
    // opening flow (`Rejected(GeneralFailure)`), without invalidating the healthy
    // shared carrier or recording a premature connect failure.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut local = LocalSocksStream::from(
        TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap(),
    );
    let (_peer, _) = listener.accept().await.unwrap();
    let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let dial_count = Arc::new(AtomicU64::new(0));
    let dial_count_tcp = Arc::clone(&dial_count);
    let manager_tcp = Arc::clone(&manager);
    let tcp_open_task = tokio::spawn(async move {
        manager_tcp
            .open_flow_with_connector(
                Target::Ipv4(Ipv4Addr::LOCALHOST, 8080),
                &mut local,
                &mut shutdown_rx,
                move |_, _| {
                    let dial_count = Arc::clone(&dial_count_tcp);
                    async move {
                        dial_count.fetch_add(1, Ordering::SeqCst);
                        Err("unexpected reconnect on healthy shared carrier".into())
                    }
                },
            )
            .await
    });

    let tcp_open = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(tcp_open.header.frame_type, FrameType::TcpOpen);
    let tcp_flow_id = tcp_open.header.id;
    let tcp_ack = Frame::new(FrameType::TcpData, 0, tcp_flow_id, Bytes::new()).unwrap();
    write_frame(&mut server_write, &tcp_ack).await.unwrap();

    let tcp_outcome = time::timeout(Duration::from_secs(2), tcp_open_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        tcp_outcome,
        OpenOutcome::Rejected(socks5::Reply::GeneralFailure)
    ));
    let rl_tcp = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rl_tcp.header.frame_type, FrameType::ResourceLimit);
    assert_eq!(rl_tcp.header.id, tcp_flow_id);
    let close_tcp = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close_tcp.header.frame_type, FrameType::TcpClose);
    assert_eq!(close_tcp.header.id, tcp_flow_id);
    assert_eq!(
        TcpClose::decode(&mut close_tcp.payload.clone())
            .unwrap()
            .close_code,
        TCP_CLOSE_ERROR
    );
    assert!(
        !session.is_closed(),
        "healthy shared carrier must stay open"
    );
    assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    assert!(manager.recent_connect_failure_if_active().await.is_none());
    assert_eq!(manager.live_sessions().await.len(), 1);

    // Part B: Same scenario for `open_udp_flow_with_connector`.
    let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
    let dial_count_udp = Arc::clone(&dial_count);
    let manager_udp = Arc::clone(&manager);
    let udp_open_task = tokio::spawn(async move {
        manager_udp
            .open_udp_flow_with_connector(
                Target::Ipv4(Ipv4Addr::LOCALHOST, 5353),
                &mut cancel_rx,
                move |_, _| {
                    let dial_count = Arc::clone(&dial_count_udp);
                    async move {
                        dial_count.fetch_add(1, Ordering::SeqCst);
                        Err("unexpected reconnect on healthy shared carrier".into())
                    }
                },
            )
            .await
    });

    let udp_open = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(udp_open.header.frame_type, FrameType::UdpOpen);
    let udp_flow_id = udp_open.header.id;
    let udp_ack = Frame::new(FrameType::UdpData, 0, udp_flow_id, Bytes::new()).unwrap();
    write_frame(&mut server_write, &udp_ack).await.unwrap();

    let udp_outcome = time::timeout(Duration::from_secs(2), udp_open_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        udp_outcome,
        OpenOutcome::Rejected(socks5::Reply::GeneralFailure)
    ));
    let rl_udp = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rl_udp.header.frame_type, FrameType::ResourceLimit);
    assert_eq!(rl_udp.header.id, udp_flow_id);
    let close_udp = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(close_udp.header.frame_type, FrameType::UdpClose);
    assert_eq!(close_udp.header.id, udp_flow_id);
    assert_eq!(
        UdpClose::decode(&mut close_udp.payload.clone())
            .unwrap()
            .close_code,
        UDP_CLOSE_ERROR
    );
    assert!(
        !session.is_closed(),
        "healthy shared carrier must stay open"
    );
    assert_eq!(dial_count.load(Ordering::SeqCst), 0);
    assert!(manager.recent_connect_failure_if_active().await.is_none());
    assert_eq!(manager.live_sessions().await.len(), 1);

    // Drain the healthy sibling flow and confirm it continues receiving traffic intact.
    let first = sibling_rx.recv().await.unwrap().into_frame().unwrap();
    assert_eq!(first.payload.len(), 256);
    assert_eq!(session.session_buffer.buffered_bytes(), 0);
    let follow_up = Frame::new(
        FrameType::TcpData,
        0,
        sibling_id,
        Bytes::from_static(b"alive"),
    )
    .unwrap();
    write_frame(&mut server_write, &follow_up).await.unwrap();
    let second = time::timeout(Duration::from_secs(2), sibling_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .into_frame()
        .unwrap();
    assert_eq!(second.payload, Bytes::from_static(b"alive"));

    drop(sibling_rx);
    drop(sibling_admission);
    drop(server_write);
    drop(server_read);
    manager.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn cr_02_unix_listener_preserves_live_socket_on_invalid_config_and_observability_conflict() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        % 1_000_000_000;
    let dir = std::env::temp_dir().join(format!("uk-cr02-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("s.sock");

    let (live_listener, bound_path) =
        super::listener::bind_unix_socks_listener(&sock_path).unwrap();
    let orig_meta = std::fs::symlink_metadata(&bound_path).unwrap();

    // Part A: Invalid config (`missing-ca.pem`) must fail before staging/renaming
    // over the live socket, leaving inode and connectivity untouched.
    let err_a = run_socks5_unix_listener_until_shutdown(
        minimal_config(),
        sock_path.clone(),
        std::future::pending(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err_a.contains("missing-ca.pem"),
        "expected missing CA config error before UDS bind, got: {err_a}"
    );
    let meta_after_a = std::fs::symlink_metadata(&sock_path).unwrap();
    assert_eq!(
        (meta_after_a.dev(), meta_after_a.ino()),
        (orig_meta.dev(), orig_meta.ino()),
        "invalid config startup must not overwrite or delete live UDS socket"
    );
    let probe_a = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let (_accepted_a, _) = time::timeout(Duration::from_secs(2), live_listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(probe_a);

    // Part B: Valid config with an already-bound `observability_listen` port
    // (e.g. accidental duplicate daemon launch) must also preserve the live UDS socket.
    let ca_path = dir.join("ca.pem");
    std::fs::write(
        &ca_path,
        include_str!("../../tests/fixtures/audit-ca-one.pem"),
    )
    .unwrap();
    std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let occupied_obs = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut dup_config = minimal_config();
    dup_config.ca_cert_path = ca_path.to_string_lossy().into_owned();
    dup_config.observability_listen = Some(occupied_obs.local_addr().unwrap().to_string());

    let err_b = run_socks5_unix_listener_until_shutdown(
        dup_config,
        sock_path.clone(),
        std::future::pending(),
    )
    .await
    .unwrap_err();
    assert!(
        !err_b.to_string().is_empty(),
        "colliding observability_listen must fail startup"
    );
    let meta_after_b = std::fs::symlink_metadata(&sock_path).unwrap();
    assert_eq!(
        (meta_after_b.dev(), meta_after_b.ino()),
        (orig_meta.dev(), orig_meta.ino()),
        "observability bind conflict must not overwrite or delete live UDS socket"
    );
    let probe_b = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let (_accepted_b, _) = time::timeout(Duration::from_secs(2), live_listener.accept())
        .await
        .unwrap()
        .unwrap();
    drop(probe_b);

    drop(occupied_obs);
    drop(live_listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_03_udp_association_shutdown_deadline_bounds_close_without_poisoning_shared_carrier() {
    // Part A: `UdpAssociation::close_until` with a short deadline while a sibling
    // flow holds `session.writer.lock()` must time out `send_udp_close_watching_cancel`
    // pre-write, remove the flow cleanly, and leave the shared carrier healthy.
    let (client_carrier, server_carrier) = tokio::io::duplex(65_536);
    let (client_read, client_write) = tokio::io::split(client_carrier);
    let (mut server_read, mut server_write) = tokio::io::split(server_carrier);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.task_shutdown_timeout = Some(Duration::from_secs(30));
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    {
        let mut tasks = session.tasks.lock().await;
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }

    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(Arc::clone(&session));

    let assoc_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let assoc_addr = assoc_socket.local_addr().unwrap();
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_udp.local_addr().unwrap();
    let mut association = UdpAssociation::new(
        assoc_socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&manager.metrics),
    );

    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5353);
    let packet = socks5::encode_udp_datagram(&target, b"hello-udp").unwrap();
    association
        .handle_local_udp_datagram(client_addr, &packet, &manager)
        .await
        .unwrap();

    let open_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::UdpOpen);
    let flow_id = open_frame.header.id;
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpData, 0, flow_id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();

    let data_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data_frame.header.frame_type, FrameType::UdpData);
    assert_eq!(data_frame.payload, Bytes::from_static(b"hello-udp"));
    let _ = assoc_addr;

    // Hold the shared carrier writer mutex (simulating a busy sibling TCP flow).
    let writer_guard = session.writer.lock().await;
    let deadline = time::Instant::now() + Duration::from_millis(180);
    time::timeout(
        Duration::from_secs(2),
        association.close_until(Some(deadline)),
    )
    .await
    .expect("UDP association close_until must honor shutdown_deadline instead of 30s");

    assert!(
        !session.is_closed(),
        "pre-write deadline timeout on UDP_CLOSE must not poison healthy shared carrier"
    );
    assert!(
        session.flows.lock().await.is_empty(),
        "worker must still remove its flow route cleanly before exit"
    );
    drop(writer_guard);

    // Part B: `open_udp_flow` cancelled with a bounded `ShutdownSignal` while
    // `session.writer` is busy must also return promptly without poisoning `session`.
    let admission = session.try_admit(FlowProtocol::Udp).unwrap();
    let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
    let open_session = Arc::clone(&session);
    let open_task = tokio::spawn(async move {
        open_session
            .open_udp_flow(target, admission, &mut cancel_rx)
            .await
    });

    let open_frame_b = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_frame_b.header.frame_type, FrameType::UdpOpen);

    let writer_guard_b = session.writer.lock().await;
    cancel_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_millis(60),
        )))
        .unwrap();
    let cancelled = time::timeout(Duration::from_secs(2), open_task)
        .await
        .expect("cancelled UDP_OPEN must respect shutdown deadline instead of 30s")
        .unwrap()
        .unwrap();
    assert!(matches!(cancelled, OpenOutcome::Cancelled));
    assert!(
        !session.is_closed(),
        "pre-write deadline timeout on cancel_pending_udp_open must not poison shared carrier"
    );
    assert!(session.flows.lock().await.is_empty());
    drop(writer_guard_b);

    // Shared carrier remains usable for new writes.
    session
        .write_frame(&Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"still-ok")).unwrap())
        .await
        .unwrap();
    let ping = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ping.header.frame_type, FrameType::Ping);

    drop(server_write);
    drop(server_read);
    session.close_and_wait().await;
}

struct GatedShutdownWriter {
    shutdown_entered: watch::Sender<bool>,
    released: Arc<AtomicBool>,
    waker: Arc<StdMutex<Option<std::task::Waker>>>,
}

impl AsyncWrite for GatedShutdownWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let _ = self.shutdown_entered.send(true);
        if self.released.load(Ordering::Acquire) {
            return std::task::Poll::Ready(Ok(()));
        }
        *self
            .waker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
        if self.released.load(Ordering::Acquire) {
            std::task::Poll::Ready(Ok(()))
        } else {
            std::task::Poll::Pending
        }
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_04_invalidate_synchronously_closes_session_blocks_admit_and_offloads_reaper() {
    let manager = test_session_manager(minimal_config());
    manager.metrics.set_ready(true);

    // Part A: Pooled open session invalidated before reaper completes `writer.shutdown()`.
    let (shutdown_entered_tx_a, mut shutdown_observer_a) = watch::channel(false);
    let released_a = Arc::new(AtomicBool::new(false));
    let waker_a: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
    let mut raw_a = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw_a.writer = Arc::new(Mutex::new(Box::new(GatedShutdownWriter {
        shutdown_entered: shutdown_entered_tx_a,
        released: Arc::clone(&released_a),
        waker: Arc::clone(&waker_a),
    })));
    raw_a.metrics = Arc::clone(&manager.metrics);
    raw_a.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
    raw_a.task_shutdown_timeout = Some(Duration::from_secs(30));
    let session_a = Arc::new(raw_a);
    assert!(session_a.mark_established());
    manager.pool.lock().await.push(Arc::clone(&session_a));
    assert!(manager.metrics.is_ready());

    // Simulate a concurrent `admit_flow` holding a pre-invalidate snapshot.
    let snapshot_a = Arc::clone(&session_a);
    time::timeout(Duration::from_secs(1), manager.invalidate(&session_a))
        .await
        .expect(
            "invalidate on pooled session must return immediately without awaiting writer shutdown",
        );

    assert!(
        session_a.is_closed(),
        "invalidate must synchronously mark session closed before returning"
    );
    assert_eq!(
        snapshot_a.try_admit(FlowProtocol::Tcp).err(),
        Some(AdmissionRefusal::Unavailable),
        "concurrent admit_flow snapshot must immediately observe Unavailable"
    );
    assert!(
        !manager.metrics.is_ready(),
        "ready_sessions must decrement synchronously inside invalidate"
    );
    // Background reaper must still perform carrier `writer.shutdown()` because
    // `first_close == true` was handed off.
    time::timeout(Duration::from_secs(2), async {
        while !*shutdown_observer_a.borrow() {
            shutdown_observer_a.changed().await.unwrap();
        }
    })
    .await
    .expect("background reaper must still execute carrier writer.shutdown()");
    released_a.store(true, Ordering::Release);
    if let Some(waker) = waker_a.lock().unwrap().take() {
        waker.wake();
    }

    // Part B: Already-removed (`!present`, e.g. displaced by reload/rotation)
    // open session must also be finalized synchronously and offloaded to a
    // reaper instead of blocking the request path for 30s.
    let (shutdown_entered_tx_b, mut shutdown_observer_b) = watch::channel(false);
    let released_b = Arc::new(AtomicBool::new(false));
    let waker_b: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
    let mut raw_b = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    raw_b.writer = Arc::new(Mutex::new(Box::new(GatedShutdownWriter {
        shutdown_entered: shutdown_entered_tx_b,
        released: Arc::clone(&released_b),
        waker: Arc::clone(&waker_b),
    })));
    raw_b.metrics = Arc::clone(&manager.metrics);
    raw_b.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
    raw_b.task_shutdown_timeout = Some(Duration::from_secs(30));
    let session_b = Arc::new(raw_b);
    assert!(session_b.mark_established());

    time::timeout(Duration::from_secs(1), manager.invalidate(&session_b))
        .await
        .expect("invalidate on off-pool open session must offload carrier shutdown to reaper");
    assert!(session_b.is_closed());
    time::timeout(Duration::from_secs(2), async {
        while !*shutdown_observer_b.borrow() {
            shutdown_observer_b.changed().await.unwrap();
        }
    })
    .await
    .expect("reaper must execute carrier writer.shutdown() for off-pool session");
    released_b.store(true, Ordering::Release);
    if let Some(waker) = waker_b.lock().unwrap().take() {
        waker.wake();
    }

    manager.shutdown().await;
}

struct ShutdownResultWriter {
    error_kind: Option<io::ErrorKind>,
}

impl AsyncWrite for ShutdownResultWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.error_kind {
            Some(kind) => std::task::Poll::Ready(Err(io::Error::new(kind, "mock shutdown error"))),
            None => std::task::Poll::Ready(Ok(())),
        }
    }
}

#[tokio::test]
async fn cr_05_shutdown_write_tolerates_not_connected_and_propagates_other_errors() {
    let mut ok_writer = ShutdownResultWriter { error_kind: None };
    shutdown_write_tolerating_not_connected(&mut ok_writer)
        .await
        .unwrap();

    let mut not_connected = ShutdownResultWriter {
        error_kind: Some(io::ErrorKind::NotConnected),
    };
    shutdown_write_tolerating_not_connected(&mut not_connected)
        .await
        .expect("ENOTCONN on local socket shutdown must be tolerated cleanly");

    let mut broken_pipe = ShutdownResultWriter {
        error_kind: Some(io::ErrorKind::BrokenPipe),
    };
    let err = shutdown_write_tolerating_not_connected(&mut broken_pipe)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn sr_01_client_udp_stream_fallback_limit_uses_negotiated_max_frame_size_not_relay_buffer_size()
 {
    let mut config = minimal_config();
    config.relay_buffer_size = Some(1024);
    let config_state = crate::config_state::ClientConfigState::new(config);
    let snapshot = config_state.snapshot();
    let metrics = Arc::new(ClientMetrics::default());

    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, 65_536);
    settings.set(SettingKey::MaxStreams, 8);
    settings.set(SettingKey::MaxUdpFlows, 8);
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);

    let (client_io, _server_io) = tokio::io::duplex(4096);
    let (read_half, write_half) = tokio::io::split(client_io);
    let carrier =
        crate::session::ClientCarrier::new(Box::new(read_half), Box::new(write_half), None);
    let pending = ClientSession::from_authenticated_carrier(
        &snapshot,
        Arc::clone(&metrics),
        carrier,
        &settings,
    )
    .unwrap();
    let session = pending.into_session();

    assert_eq!(
        session.data_frame_size, 1024,
        "TCP relay chunk size must remain governed by relay_buffer_size"
    );
    assert_eq!(
        session.max_udp_payload_len_for(FIRST_CLIENT_FLOW_ID),
        65_536,
        "UDP stream fallback must allow up to negotiated max_frame_size even when relay_buffer_size is 1024"
    );
    session.close_and_wait().await;

    // Negotiated small max_frame_size (512) must still bound UDP payloads.
    let mut small_settings = settings.clone();
    small_settings.set(SettingKey::MaxFrameSize, 512);
    let (client_io2, _server_io2) = tokio::io::duplex(4096);
    let (read_half2, write_half2) = tokio::io::split(client_io2);
    let carrier2 =
        crate::session::ClientCarrier::new(Box::new(read_half2), Box::new(write_half2), None);
    let session2 = ClientSession::from_authenticated_carrier(
        &snapshot,
        Arc::clone(&metrics),
        carrier2,
        &small_settings,
    )
    .unwrap()
    .into_session();
    assert_eq!(session2.max_udp_payload_len_for(FIRST_CLIENT_FLOW_ID), 512);
    session2.close_and_wait().await;

    // Datagram-only session must cap to datagram_limit.min(max_frame_size), not relay_buffer_size.
    let mut dgram_settings = Settings::default();
    dgram_settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    dgram_settings.set(SettingKey::MaxFrameSize, 65_536);
    dgram_settings.set(SettingKey::MaxStreams, 8);
    dgram_settings.set(SettingKey::MaxUdpFlows, 8);
    dgram_settings.set(SettingKey::SupportsUdpDatagram, 1);
    dgram_settings.set(SettingKey::SupportsUdpStreamFallback, 0);
    let mock_dgram = Arc::new(MockDatagramChannel::new(1400));
    let (client_io3, _server_io3) = tokio::io::duplex(4096);
    let (read_half3, write_half3) = tokio::io::split(client_io3);
    let carrier3 = crate::session::ClientCarrier::new(
        Box::new(read_half3),
        Box::new(write_half3),
        Some(Arc::clone(&mock_dgram) as BoxedDatagramChannel),
    );
    let session3 = ClientSession::from_authenticated_carrier(
        &snapshot,
        Arc::clone(&metrics),
        carrier3,
        &dgram_settings,
    )
    .unwrap()
    .into_session();
    assert_eq!(
        session3.max_udp_payload_len_for(FIRST_CLIENT_FLOW_ID),
        1399,
        "datagram-only UDP payload limit must not be clamped down to relay_buffer_size (1024)"
    );
    session3.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_03_running_udp_close_watches_late_shutdown_and_prewrite_timeout_preserves_carrier() {
    use std::future::Future;

    // Part A: `send_udp_close_watching_cancel` enters `writer.lock()` while
    // `cancel_rx` is still `Running` (30s timeout), then receives a late
    // `ShuttingDown(short_deadline)`. It must tighten immediately, exit cleanly
    // without poisoning the healthy shared carrier, and leave the carrier usable.
    let (client_carrier, server_carrier) = tokio::io::duplex(65_536);
    let (client_read, client_write) = tokio::io::split(client_carrier);
    let (mut server_read, mut server_write) = tokio::io::split(server_carrier);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.task_shutdown_timeout = Some(Duration::from_secs(30));
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    {
        let mut tasks = session.tasks.lock().await;
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }

    let writer_guard = session.writer.lock().await;
    let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
    let mut close_fut = Box::pin(session.send_udp_close_watching_cancel(
        FIRST_CLIENT_FLOW_ID,
        UDP_CLOSE_NORMAL,
        &mut cancel_rx,
    ));
    let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        close_fut.as_mut().poll(&mut noop_cx).is_pending(),
        "Running-state UDP_CLOSE must park pre-write on contended writer.lock()"
    );
    cancel_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_millis(60),
        )))
        .unwrap();
    let result = time::timeout(Duration::from_secs(2), close_fut)
        .await
        .expect("late ShuttingDown must tighten Running-state UDP_CLOSE instead of waiting 30s");
    assert!(result.is_err());
    assert!(
        !session.is_closed(),
        "pre-write tightened timeout on Running-state UDP_CLOSE must not poison healthy carrier"
    );
    drop(writer_guard);

    // Part B: End-to-end `UdpAssociation` worker entering `close_worker_flow` in
    // `Running` state (triggered by remote `UDP_CLOSE` ending the inbound task)
    // while `writer` is busy must still tighten immediately when late
    // `close_until(Some(short_deadline))` arrives.
    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(Arc::clone(&session));
    let assoc_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_udp.local_addr().unwrap();
    let mut association = UdpAssociation::new(
        assoc_socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&manager.metrics),
    );
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5354);
    let packet = socks5::encode_udp_datagram(&target, b"probe-close").unwrap();
    association
        .handle_local_udp_datagram(client_addr, &packet, &manager)
        .await
        .unwrap();
    let open_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::UdpOpen);
    let flow_id = open_frame.header.id;
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpData, 0, flow_id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let data_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data_frame.header.frame_type, FrameType::UdpData);

    let writer_guard_assoc = session.writer.lock().await;
    let mut close_payload = BytesMut::new();
    UdpClose::new(UDP_CLOSE_NORMAL)
        .encode(&mut close_payload)
        .unwrap();
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpClose, 0, flow_id, close_payload.freeze()).unwrap(),
    )
    .await
    .unwrap();
    // Wait until inbound relay drains and removes the flow route (meaning the
    // worker has received the ended-inbound event and entered `close_worker_flow`
    // in `Running` state).
    time::timeout(Duration::from_secs(2), async {
        while !session.flows.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::task::yield_now().await;
    time::timeout(
        Duration::from_secs(2),
        association.close_until(Some(time::Instant::now() + Duration::from_millis(180))),
    )
    .await
    .expect(
        "association close_until must tighten worker already parked in Running close_worker_flow",
    );
    assert!(!session.is_closed());
    drop(writer_guard_assoc);

    // Part C: `Running`-state `UDP_CLOSE` hitting `task_shutdown_timeout`
    // pre-write (with no shutdown signal) must NOT poison the healthy carrier.
    let (short_client, mut short_server) = tokio::io::duplex(65_536);
    let mut short_raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    short_raw.writer = Arc::new(Mutex::new(Box::new(short_client)));
    short_raw.task_shutdown_timeout = Some(Duration::from_millis(60));
    let short_session = Arc::new(short_raw);
    let short_writer_guard = short_session.writer.lock().await;
    let (_running_tx, mut running_rx) = watch::channel(ShutdownSignal::Running);
    let running_res = time::timeout(
        Duration::from_secs(2),
        short_session.send_udp_close_watching_cancel(
            FIRST_CLIENT_FLOW_ID,
            UDP_CLOSE_NORMAL,
            &mut running_rx,
        ),
    )
    .await
    .expect("Running-state UDP_CLOSE must time out at task_shutdown_timeout");
    assert!(running_res.is_err());
    assert!(
        !short_session.is_closed(),
        "Running-state pre-write lock timeout on UDP_CLOSE must not close healthy shared carrier"
    );
    drop(short_writer_guard);

    short_session
        .write_frame(&Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"alive")).unwrap())
        .await
        .unwrap();
    let ping = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut short_server, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ping.header.frame_type, FrameType::Ping);

    drop(server_write);
    drop(server_read);
    session.close_and_wait().await;
    short_session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_03_running_udp_data_and_open_cancel_prewrite_without_poisoning_carrier() {
    use std::future::Future;

    let (client_carrier, server_carrier) = tokio::io::duplex(65_536);
    let (client_read, client_write) = tokio::io::split(client_carrier);
    let (mut server_read, mut server_write) = tokio::io::split(server_carrier);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.task_shutdown_timeout = Some(Duration::from_secs(30));
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    {
        let mut tasks = session.tasks.lock().await;
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }

    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5355);

    // Part A: `open_udp_flow` parked pre-write inside `send_udp_open` on a busy
    // `writer.lock()` must cancel immediately on late `ShuttingDown` without
    // poisoning `session` or leaking the reserved flow route.
    let writer_guard_open = session.writer.lock().await;
    let admission = session.try_admit(FlowProtocol::Udp).unwrap();
    let (open_cancel_tx, mut open_cancel_rx) = watch::channel(ShutdownSignal::Running);
    let mut open_fut =
        Box::pin(session.open_udp_flow(target.clone(), admission, &mut open_cancel_rx));
    let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        open_fut.as_mut().poll(&mut noop_cx).is_pending(),
        "open_udp_flow must reserve flow and park pre-write on writer.lock()"
    );
    assert_eq!(
        session.flows.lock().await.len(),
        1,
        "flow route must already be reserved before send_udp_open parks"
    );
    open_cancel_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_secs(5),
        )))
        .unwrap();
    let open_outcome = time::timeout(Duration::from_secs(1), open_fut)
        .await
        .expect("CancelPreWrite on send_udp_open must abort immediately on ShuttingDown")
        .unwrap();
    assert!(matches!(open_outcome, OpenOutcome::Cancelled));
    assert!(session.flows.lock().await.is_empty());
    assert!(!session.is_closed());
    drop(writer_guard_open);

    // Part B: `send_udp_open` pre-write lock timeout while `Running` must reject
    // only this flow (`OpenOutcome::Rejected`) without closing or invalidating
    // the healthy pooled carrier.
    let (short_client, _short_server) = tokio::io::duplex(4096);
    let mut short_raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
    short_raw.writer = Arc::new(Mutex::new(Box::new(short_client)));
    short_raw.task_shutdown_timeout = Some(Duration::from_millis(60));
    short_raw.supports_udp_stream_fallback = true;
    let short_session = Arc::new(short_raw);
    let short_manager = Arc::new(test_session_manager(minimal_config()));
    short_manager
        .pool
        .lock()
        .await
        .push(Arc::clone(&short_session));
    let short_writer_guard = short_session.writer.lock().await;
    let (_running_open_tx, mut running_open_rx) = watch::channel(ShutdownSignal::Running);
    let rejected = time::timeout(
        Duration::from_secs(2),
        short_manager.open_udp_flow(target.clone(), &mut running_open_rx),
    )
    .await
    .expect("Running-state send_udp_open pre-write timeout must finish promptly")
    .unwrap();
    assert!(matches!(
        rejected,
        OpenOutcome::Rejected(socks5::Reply::GeneralFailure)
    ));
    assert!(
        !short_session.is_closed(),
        "pre-write lock timeout on send_udp_open must not poison shared carrier"
    );
    assert_eq!(
        short_manager.pool.lock().await.len(),
        1,
        "healthy shared carrier must remain pooled"
    );
    assert!(short_session.flows.lock().await.is_empty());
    drop(short_writer_guard);
    short_manager.shutdown().await;

    // Part C: `send_udp_data` (stream fallback) parked pre-write on `writer.lock()`
    // both directly and inside a `UdpAssociation` worker must cancel immediately
    // on late `ShuttingDown`, remove the flow cleanly, and leave the carrier healthy.
    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(Arc::clone(&session));
    let assoc_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_udp.local_addr().unwrap();
    let mut association = UdpAssociation::new(
        assoc_socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&manager.metrics),
    );
    let first_pkt = socks5::encode_udp_datagram(&target, b"first-udp").unwrap();
    association
        .handle_local_udp_datagram(client_addr, &first_pkt, &manager)
        .await
        .unwrap();
    let open_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::UdpOpen);
    let flow_id = open_frame.header.id;
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpData, 0, flow_id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let first_data = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(first_data.payload, Bytes::from_static(b"first-udp"));

    // Hold `writer.lock()` while queuing a 2nd datagram and also probing
    // `send_udp_data` directly via single-poll.
    let writer_guard_data = session.writer.lock().await;
    let (data_cancel_tx, mut data_cancel_rx) = watch::channel(ShutdownSignal::Running);
    let mut direct_send = Box::pin(session.send_udp_data(
        flow_id,
        Bytes::from_static(b"direct-second"),
        &mut data_cancel_rx,
    ));
    assert!(direct_send.as_mut().poll(&mut noop_cx).is_pending());
    data_cancel_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_secs(5),
        )))
        .unwrap();
    let direct_err = time::timeout(Duration::from_secs(1), direct_send)
        .await
        .expect("CancelPreWrite on send_udp_data must abort immediately on ShuttingDown")
        .unwrap_err();
    assert!(is_cancelled_carrier_write_error(&direct_err));
    assert!(!session.is_closed());

    let second_pkt = socks5::encode_udp_datagram(&target, b"worker-second").unwrap();
    association
        .handle_local_udp_datagram(client_addr, &second_pkt, &manager)
        .await
        .unwrap();
    tokio::task::yield_now().await;
    time::timeout(
        Duration::from_secs(2),
        association.close_until(Some(time::Instant::now() + Duration::from_millis(180))),
    )
    .await
    .expect("association close_until must cancel worker blocked pre-write in send_udp_data");
    assert!(!session.is_closed());
    assert!(session.flows.lock().await.is_empty());
    drop(writer_guard_data);

    // Shared carrier remains fully operational.
    session
        .write_frame(&Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"post-udp")).unwrap())
        .await
        .unwrap();
    let ping = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ping.header.frame_type, FrameType::Ping);

    drop(server_write);
    drop(server_read);
    session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_03_relay_udp_association_control_eof_race_preserves_shutdown_deadline() {
    use std::future::Future;

    let (client_carrier, server_carrier) = tokio::io::duplex(65_536);
    let (client_read, client_write) = tokio::io::split(client_carrier);
    let (mut server_read, mut server_write) = tokio::io::split(server_carrier);

    let mut raw = Arc::try_unwrap(test_session(8, 8)).ok().unwrap();
    raw.writer = Arc::new(Mutex::new(Box::new(client_write)));
    raw.task_shutdown_timeout = Some(Duration::from_secs(30));
    raw.supports_udp_stream_fallback = true;
    let session = Arc::new(raw);
    {
        let mut tasks = session.tasks.lock().await;
        spawn_carrier_reader_into(&mut tasks, Box::new(client_read), &session);
    }
    let manager = Arc::new(test_session_manager(minimal_config()));
    manager.pool.lock().await.push(Arc::clone(&session));

    // Part A: Control-TCP EOF racing `ShuttingDown(Some(short_deadline))` in
    // `relay_udp_association` must still honor `short_deadline` (not 10s).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut control = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let relay = tokio::spawn(relay_udp_association(
        accepted.into(),
        Arc::clone(&manager),
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        shutdown_rx,
    ));
    let mut reply = [0_u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    let relay_addr = SocketAddr::from((
        Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5356);
    client_udp
        .send_to(
            &socks5::encode_udp_datagram(&target, b"race-eof").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    let open = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(open.header.frame_type, FrameType::UdpOpen);
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpData, 0, open.header.id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let data = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data.header.frame_type, FrameType::UdpData);

    // Hold `writer.lock()`, then close TCP control socket and broadcast a short
    // shutdown deadline simultaneously.
    let writer_guard_a = session.writer.lock().await;
    drop(control);
    shutdown_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_millis(180),
        )))
        .unwrap();
    time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("simultaneous control-EOF + ShuttingDown must not fall back to 10s join timeout")
        .unwrap()
        .unwrap();
    assert!(!session.is_closed());
    assert!(session.flows.lock().await.is_empty());
    drop(writer_guard_a);

    // Part B: `close_until_watching_shutdown(None, ...)` (already entered via
    // control-EOF with 10s join budget) must dynamically tighten when a late
    // `ShuttingDown(Some(short_deadline))` arrives.
    let assoc_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut association = UdpAssociation::new(
        assoc_socket,
        None,
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        CONTROL_PEER_IP,
        Arc::clone(&manager.metrics),
    );
    association
        .handle_local_udp_datagram(
            udp_peer.local_addr().unwrap(),
            &socks5::encode_udp_datagram(&target, b"late-sigterm").unwrap(),
            &manager,
        )
        .await
        .unwrap();
    let open_b = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    write_frame(
        &mut server_write,
        &Frame::new(FrameType::UdpData, 0, open_b.header.id, Bytes::new()).unwrap(),
    )
    .await
    .unwrap();
    let data_b = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(data_b.header.frame_type, FrameType::UdpData);

    let writer_guard_b = session.writer.lock().await;
    let (late_tx, mut late_rx) = watch::channel(ShutdownSignal::Running);
    let mut close_fut = Box::pin(association.close_until_watching_shutdown(None, &mut late_rx));
    let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(
        close_fut.as_mut().poll(&mut noop_cx).is_pending(),
        "control-EOF teardown must enter close_until_watching_shutdown with 10s budget"
    );
    tokio::task::yield_now().await;
    late_tx
        .send(ShutdownSignal::ShuttingDown(Some(
            time::Instant::now() + Duration::from_millis(180),
        )))
        .unwrap();
    time::timeout(Duration::from_secs(2), close_fut)
        .await
        .expect("late ShuttingDown must dynamically tighten ongoing control-EOF teardown");
    assert!(!session.is_closed());
    assert!(session.flows.lock().await.is_empty());
    drop(writer_guard_b);

    drop(server_write);
    drop(server_read);
    session.close_and_wait().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn cr_04_invalidate_cancelled_while_awaiting_reapers_lock_preserves_session_and_flows() {
    use std::future::Future;

    let manager = test_session_manager(minimal_config());
    manager.metrics.set_ready(true);

    // Prepare both an off-pool open session and a pooled open session, each
    // holding an active sibling flow in `session.flows`.
    let make_open_session = |metrics: Arc<ClientMetrics>| {
        let (entered_tx, entered_rx) = watch::channel(false);
        let released = Arc::new(AtomicBool::new(false));
        let waker: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
        let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
        raw.writer = Arc::new(Mutex::new(Box::new(GatedShutdownWriter {
            shutdown_entered: entered_tx,
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        })));
        raw.metrics = metrics;
        raw.metric_state = StdMutex::new(ClientSessionMetricState::Pending);
        raw.task_shutdown_timeout = Some(Duration::from_secs(30));
        let session = Arc::new(raw);
        assert!(session.mark_established());
        (session, entered_rx, released, waker)
    };

    let (offpool_session, mut offpool_entered, offpool_released, offpool_waker) =
        make_open_session(Arc::clone(&manager.metrics));
    let (_, mut offpool_frames) = offpool_session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();

    let (pooled_session, mut pooled_entered, pooled_released, pooled_waker) =
        make_open_session(Arc::clone(&manager.metrics));
    let (_, mut pooled_frames) = pooled_session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    manager.pool.lock().await.push(Arc::clone(&pooled_session));

    // Hold `reapers.lock()` so `invalidate` acquires uncontended `pool.lock()`
    // and suspends at `self.reapers.lock().await`.
    let reapers_guard = manager.reapers.lock().await;
    let mut noop_cx = std::task::Context::from_waker(std::task::Waker::noop());

    {
        let mut offpool_fut = Box::pin(manager.invalidate(&offpool_session));
        assert!(
            offpool_fut.as_mut().poll(&mut noop_cx).is_pending(),
            "invalidate must suspend at reapers.lock() before finalizing off-pool session"
        );
        // Drop `offpool_fut` (cancel) while `reapers_guard` is still held.
    }
    assert!(
        !offpool_session.is_closed(),
        "cancelling invalidate while awaiting reapers.lock() must not finalize closed state"
    );
    assert_eq!(offpool_session.flows.lock().await.len(), 1);
    assert!(
        matches!(
            offpool_frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "sibling flow channel must remain open when invalidate is cancelled"
    );
    assert!(manager.metrics.is_ready());

    {
        let mut pooled_fut = Box::pin(manager.invalidate(&pooled_session));
        assert!(
            pooled_fut.as_mut().poll(&mut noop_cx).is_pending(),
            "invalidate must suspend at reapers.lock() before mutating pool or finalizing"
        );
        // Drop `pooled_fut` (cancel) while `reapers_guard` is still held.
    }
    assert!(!pooled_session.is_closed());
    assert_eq!(pooled_session.flows.lock().await.len(), 1);
    assert!(matches!(
        pooled_frames.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        manager.pool.lock().await.len(),
        1,
        "cancelling invalidate at reapers.lock() must not remove session from pool"
    );
    assert!(manager.metrics.is_ready());

    drop(reapers_guard);

    // Once uncontended, `invalidate` atomically finalizes, removes from pool,
    // and spawns reapers that clear `flows` and execute `writer.shutdown()`.
    time::timeout(Duration::from_secs(1), manager.invalidate(&offpool_session))
        .await
        .unwrap();
    time::timeout(Duration::from_secs(1), manager.invalidate(&pooled_session))
        .await
        .unwrap();
    assert!(offpool_session.is_closed());
    assert!(pooled_session.is_closed());
    assert!(manager.pool.lock().await.is_empty());
    assert!(!manager.metrics.is_ready());

    assert!(
        time::timeout(Duration::from_secs(2), offpool_frames.recv())
            .await
            .unwrap()
            .is_none(),
        "reaper must clear off-pool session flows so sibling flows wake promptly"
    );
    assert!(
        time::timeout(Duration::from_secs(2), pooled_frames.recv())
            .await
            .unwrap()
            .is_none(),
        "reaper must clear pooled session flows so sibling flows wake promptly"
    );
    for (observer, released, waker) in [
        (&mut offpool_entered, &offpool_released, &offpool_waker),
        (&mut pooled_entered, &pooled_released, &pooled_waker),
    ] {
        time::timeout(Duration::from_secs(2), async {
            while !*observer.borrow() {
                observer.changed().await.unwrap();
            }
        })
        .await
        .expect("reaper must execute carrier writer.shutdown()");
        released.store(true, Ordering::Release);
        if let Some(task_waker) = waker.lock().unwrap().take() {
            task_waker.wake();
        }
    }

    manager.shutdown().await;
}

/// Mock carrier writer that lets `pass_through_frames` complete (tracked via
/// `poll_flush`, supporting vectored frame writes in one call) and parks the
/// next frame's `poll_write` (signalling `gated_entered`) until `released` is
/// flipped and its stored waker is woken.
struct GatedAfterNWriteStream {
    written: Arc<StdMutex<Vec<u8>>>,
    pass_through_frames: usize,
    flushed_frames: usize,
    flushed_tx: watch::Sender<usize>,
    gated_entered: watch::Sender<bool>,
    released: Arc<AtomicBool>,
    waker: Arc<StdMutex<Option<std::task::Waker>>>,
}

impl AsyncWrite for GatedAfterNWriteStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.flushed_frames >= self.pass_through_frames && !self.released.load(Ordering::Acquire)
        {
            let _ = self.gated_entered.send(true);
            *self
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
            if !self.released.load(Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
        }
        self.written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.flushed_frames >= self.pass_through_frames && !self.released.load(Ordering::Acquire)
        {
            let _ = self.gated_entered.send(true);
            *self
                .waker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cx.waker().clone());
            if !self.released.load(Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
        }
        let mut total = 0usize;
        let mut out = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slice in bufs {
            out.extend_from_slice(slice);
            total += slice.len();
        }
        std::task::Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        self.flushed_frames += 1;
        let _ = self.flushed_tx.send(self.flushed_frames);
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_cr_01_open_timeout_during_cancel_write_does_not_poison_shared_carrier() {
    // Part A: TCP `open_flow` local close starts `cancel_pending_open_watching_shutdown`
    // and blocks inside `poll_write`; `open_timeout` elapses while the close write
    // is in flight. Because `cancel_pending_*` runs outside `time::timeout(open_timeout)`,
    // `WriteInFlightGuard` must NOT drop/poison the healthy shared carrier, and the
    // outcome must remain `OpenOutcome::Cancelled` (never `TimedOut` / `GeneralFailure`).
    {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let (flushed_tx, mut flushed_rx) = watch::channel(0usize);
        let (gated_tx, mut gated_rx) = watch::channel(false);
        let released = Arc::new(AtomicBool::new(false));
        let waker: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
        let writer = GatedAfterNWriteStream {
            written: Arc::clone(&written),
            pass_through_frames: 1,
            flushed_frames: 0,
            flushed_tx,
            gated_entered: gated_tx,
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        };
        let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(writer), false))
            .ok()
            .unwrap();
        raw.open_timeout = Some(Duration::from_millis(80));
        raw.task_shutdown_timeout = Some(Duration::from_secs(5));
        let session = Arc::new(raw);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_sock = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _) = listener.accept().await.unwrap();
        let mut local = LocalSocksStream::from(server_sock);

        let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
        let open_session = Arc::clone(&session);
        let open_task = tokio::spawn(async move {
            let mut pending = PendingOpenLocalData::default();
            open_session
                .open_flow(
                    Target::Domain("example.com".to_owned(), 443),
                    admission,
                    &mut local,
                    &mut pending,
                    &mut shutdown_rx,
                )
                .await
        });

        // Wait until `TCP_OPEN` has completely flushed, then close the local socket
        // to trigger `PendingOpenLocalRead::Closed` -> `cancel_pending_open_watching_shutdown`.
        time::timeout(Duration::from_secs(2), async {
            while *flushed_rx.borrow() < 1 {
                flushed_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("TCP_OPEN must finish flushing");
        drop(client_sock);

        time::timeout(Duration::from_secs(2), async {
            while !*gated_rx.borrow() {
                gated_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("TCP_CLOSE_ERROR write must enter gated poll_write");

        // Wait well past `open_timeout` (80ms) while `TCP_CLOSE_ERROR` is mid-write.
        time::sleep(Duration::from_millis(160)).await;
        assert!(
            !session.is_closed(),
            "open_timeout elapsing during TCP cancel write must not poison shared carrier"
        );

        released.store(true, Ordering::Release);
        if let Some(task_waker) = waker.lock().unwrap().take() {
            task_waker.wake();
        }
        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .expect("open_flow must complete once close write unblocks")
            .unwrap()
            .unwrap();
        assert!(
            matches!(outcome, OpenOutcome::Cancelled),
            "TCP cancel must return Cancelled rather than TimedOut/Rejected"
        );
        assert!(!session.is_closed());
        assert!(session.flows.lock().await.is_empty());

        let mut cursor = std::io::Cursor::new(written.lock().unwrap().clone());
        let first = read_frame(&mut cursor, FrameLimits::default())
            .await
            .unwrap();
        let second = read_frame(&mut cursor, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(first.header.frame_type, FrameType::TcpOpen);
        assert_eq!(second.header.frame_type, FrameType::TcpClose);
        session.close_and_wait().await;
    }

    // Part B: Same invariant for UDP `open_udp_flow` when `cancel_rx` fires and
    // `UDP_CLOSE_ERROR` is mid-write across `open_timeout`.
    {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let (flushed_tx, mut flushed_rx) = watch::channel(0usize);
        let (gated_tx, mut gated_rx) = watch::channel(false);
        let released = Arc::new(AtomicBool::new(false));
        let waker: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
        let writer = GatedAfterNWriteStream {
            written: Arc::clone(&written),
            pass_through_frames: 1,
            flushed_frames: 0,
            flushed_tx,
            gated_entered: gated_tx,
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        };
        let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(writer), false))
            .ok()
            .unwrap();
        raw.open_timeout = Some(Duration::from_millis(80));
        raw.task_shutdown_timeout = Some(Duration::from_secs(5));
        let session = Arc::new(raw);

        let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let admission = session.try_admit(FlowProtocol::Udp).unwrap();
        let open_session = Arc::clone(&session);
        let open_task = tokio::spawn(async move {
            open_session
                .open_udp_flow(
                    Target::Domain("example.com".to_owned(), 53),
                    admission,
                    &mut cancel_rx,
                )
                .await
        });

        time::timeout(Duration::from_secs(2), async {
            while *flushed_rx.borrow() < 1 {
                flushed_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("UDP_OPEN must finish flushing");
        cancel_tx.send(ShutdownSignal::ShuttingDown(None)).unwrap();

        time::timeout(Duration::from_secs(2), async {
            while !*gated_rx.borrow() {
                gated_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("UDP_CLOSE_ERROR write must enter gated poll_write");

        time::sleep(Duration::from_millis(160)).await;
        assert!(
            !session.is_closed(),
            "open_timeout elapsing during UDP cancel write must not poison shared carrier"
        );

        released.store(true, Ordering::Release);
        if let Some(task_waker) = waker.lock().unwrap().take() {
            task_waker.wake();
        }
        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .expect("open_udp_flow must complete once close write unblocks")
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, OpenOutcome::Cancelled));
        assert!(!session.is_closed());
        assert!(session.flows.lock().await.is_empty());

        let mut cursor = std::io::Cursor::new(written.lock().unwrap().clone());
        let first = read_frame(&mut cursor, FrameLimits::default())
            .await
            .unwrap();
        let second = read_frame(&mut cursor, FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(first.header.frame_type, FrameType::UdpOpen);
        assert_eq!(second.header.frame_type, FrameType::UdpClose);
        session.close_and_wait().await;
    }

    // Part C: Pre-write writer-lock timeout on TCP `cancel_pending_open_watching_shutdown`
    // (0 bytes on wire) must respect a late shutdown deadline and never close the
    // healthy shared carrier.
    {
        let (client_write, mut server_read) = tokio::io::duplex(4096);
        let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(client_write), false))
            .ok()
            .unwrap();
        raw.open_timeout = Some(Duration::from_secs(10));
        raw.task_shutdown_timeout = Some(Duration::from_secs(30));
        let session = Arc::new(raw);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_sock = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _) = listener.accept().await.unwrap();
        let mut local = LocalSocksStream::from(server_sock);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
        let open_session = Arc::clone(&session);
        let open_task = tokio::spawn(async move {
            let mut pending = PendingOpenLocalData::default();
            open_session
                .open_flow(
                    Target::Domain("example.com".to_owned(), 443),
                    admission,
                    &mut local,
                    &mut pending,
                    &mut shutdown_rx,
                )
                .await
        });

        let open_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut server_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(open_frame.header.frame_type, FrameType::TcpOpen);

        let writer_guard = session.writer.lock().await;
        drop(client_sock);
        shutdown_tx
            .send(ShutdownSignal::ShuttingDown(Some(
                time::Instant::now() + Duration::from_millis(60),
            )))
            .unwrap();
        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .expect("TCP cancel must honor late shutdown deadline instead of 30s")
            .unwrap()
            .unwrap();
        assert!(matches!(outcome, OpenOutcome::Cancelled));
        assert!(
            !session.is_closed(),
            "pre-write lock timeout on TCP cancel must not poison healthy shared carrier"
        );
        assert!(session.flows.lock().await.is_empty());
        drop(writer_guard);

        // Shared carrier remains usable after lock release.
        session
            .write_frame(
                &Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"still-live")).unwrap(),
            )
            .await
            .unwrap();
        let ping = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut server_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ping.header.frame_type, FrameType::Ping);
        session.close_and_wait().await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_cr_02_live_sessions_and_reload_when_closed_leave_pool_intact_for_shutdown() {
    // Helper creating a pooled session whose `writer.shutdown()` blocks until
    // explicitly released, with a live background reader task.
    let make_gated_session = || async {
        let (entered_tx, entered_rx) = watch::channel(false);
        let released = Arc::new(AtomicBool::new(false));
        let waker: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
        let mut raw = Arc::try_unwrap(test_session(4, 4)).ok().unwrap();
        raw.task_shutdown_timeout = Some(Duration::from_secs(5));
        raw.writer = Arc::new(Mutex::new(Box::new(GatedShutdownWriter {
            shutdown_entered: entered_tx,
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        })));
        let session = Arc::new(raw);
        let shutdown = session.shutdown.clone();
        session
            .tasks
            .lock()
            .await
            .spawn(ClientSessionTaskKind::CarrierReader, async move {
                shutdown.closed().await;
            });
        (session, entered_rx, released, waker)
    };

    // Part A: `live_sessions()` observing `manager.closed == true` must return
    // immediately without draining `pool` into a cancellable `close_inline`.
    {
        let manager = test_session_manager(minimal_config());
        let (s1, _entered1, released1, waker1) = make_gated_session().await;
        let (s2, _entered2, released2, waker2) = make_gated_session().await;
        {
            let mut pool = manager.pool.lock().await;
            pool.push(Arc::clone(&s1));
            pool.push(Arc::clone(&s2));
        }

        // Simulate `shutdown_until()` after setting `closed = true` and before
        // locking `pool`.
        manager.closed.store(true, Ordering::SeqCst);

        let live = time::timeout(Duration::from_secs(1), manager.live_sessions())
            .await
            .expect("live_sessions must not block on inline close_and_wait when closed");
        assert!(live.is_empty());
        assert_eq!(
            manager.pool.lock().await.len(),
            2,
            "live_sessions must leave pooled sessions intact for shutdown_until"
        );
        assert!(!s1.is_closed());
        assert!(!s2.is_closed());

        released1.store(true, Ordering::Release);
        released2.store(true, Ordering::Release);
        for waker in [&waker1, &waker2] {
            if let Some(task_waker) = waker.lock().unwrap().take() {
                task_waker.wake();
            }
        }
        manager.shutdown().await;
        assert!(manager.pool.lock().await.is_empty());
        assert!(s1.is_closed() && s1.tasks.lock().await.is_empty());
        assert!(s2.is_closed() && s2.tasks.lock().await.is_empty());
    }

    // Part B: `reload_with_validator_and_permits()` observing `manager.closed == true`
    // must fail cleanly without mutating config generation or stealing `pool`.
    {
        let manager = test_session_manager(minimal_config());
        let (s1, _entered1, released1, waker1) = make_gated_session().await;
        manager.pool.lock().await.push(Arc::clone(&s1));
        manager.closed.store(true, Ordering::SeqCst);

        let permits = Arc::new(Semaphore::new(2));
        let err = time::timeout(
            Duration::from_secs(1),
            manager.reload_with_validator_and_permits(
                minimal_config(),
                Duration::from_secs(5),
                &permits,
                |_| Ok(ValidatedReloadTls::None),
            ),
        )
        .await
        .expect("reload must not block on inline close_and_wait when closed")
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("shutting down"),
            "unexpected reload error on closed manager: {err}"
        );
        assert_eq!(
            manager.config.generation(),
            1,
            "closed manager must not publish a new config generation"
        );
        assert_eq!(
            manager.pool.lock().await.len(),
            1,
            "reload on closed manager must leave pooled sessions intact for shutdown_until"
        );
        assert!(!s1.is_closed());

        released1.store(true, Ordering::Release);
        if let Some(task_waker) = waker1.lock().unwrap().take() {
            task_waker.wake();
        }
        manager.shutdown().await;
        assert!(manager.pool.lock().await.is_empty());
        assert!(s1.is_closed() && s1.tasks.lock().await.is_empty());
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_cr_m01_mark_flow_open_rejects_evicted_and_retries_closed_after_queued_open_ack() {
    // Part A: Full SOCKS5 CONNECT where Frame 1 (Open-Ack) is enqueued and
    // Frame 2 immediately triggers `SessionQueueFull` eviction on a live shared
    // carrier BEFORE `open_flow` calls `mark_flow_open`. Client must reply with
    // `SOCKS5 Reply::GeneralFailure`, must NOT send `pending_local_data` on the
    // evicted flow, and must preserve the healthy shared carrier.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        let (client_write, mut server_read) = tokio::io::duplex(4096);
        let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(client_write), false))
            .ok()
            .unwrap();
        raw.max_buffered_bytes_per_session = 256;
        raw.max_buffered_bytes_per_flow = 256;
        let session = Arc::new(raw);
        manager.pool.lock().await.push(Arc::clone(&session));

        // Hold 128 bytes in the session buffer on a healthy sibling flow so
        // Open-Ack (128B min charge) fills the 256B budget and Frame 2 overflows it.
        let sibling_admission = session.try_admit(FlowProtocol::Tcp).unwrap();
        let (sibling_id, mut sibling_rx) = session
            .reserve_flow(FlowProtocol::Tcp)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            session.mark_flow_open(sibling_id).await,
            MarkFlowOpenOutcome::Opened
        );
        {
            let mut flows = session.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(
                    FrameType::TcpData,
                    0,
                    sibling_id,
                    Bytes::from(vec![0x5a; 128]),
                )
                .unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut socks_client = TcpStream::connect(addr).await.unwrap();
        let (socks_server, _) = listener.accept().await.unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let handler_manager = Arc::clone(&manager);
        let socks_task = tokio::spawn(async move {
            handle_socks_connection(
                LocalSocksStream::from(socks_server),
                handler_manager,
                Some(Duration::from_secs(2)),
                shutdown_rx,
            )
            .await
        });

        // SOCKS5 greeting + CONNECT 127.0.0.1:8080 + pipelined early bytes.
        socks_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_reply = [0_u8; 2];
        socks_client.read_exact(&mut method_reply).await.unwrap();
        assert_eq!(method_reply, [0x05, 0x00]);
        socks_client
            .write_all(&[
                0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90, b'e', b'a', b'r', b'l', b'y',
            ])
            .await
            .unwrap();

        let open_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut server_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(open_frame.header.frame_type, FrameType::TcpOpen);
        let opening_id = open_frame.header.id;

        // Atomically enqueue Open-Ack (Frame 1) and immediately evict on Frame 2
        // under the same `flows` lock before `open_flow` can wake and call
        // `mark_flow_open`.
        {
            let mut flows = session.flows.lock().await;
            let (_, _, r1) = route_flow_frame(
                Frame::new(FrameType::TcpData, 0, opening_id, Bytes::new()).unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(r1, FlowFrameRoute::Enqueued);
            let (_, _, r2) = route_flow_frame(
                Frame::new(
                    FrameType::TcpData,
                    0,
                    opening_id,
                    Bytes::from_static(b"server-banner"),
                )
                .unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(r2, FlowFrameRoute::SessionQueueFull);
        }

        let mut connect_reply = [0_u8; 10];
        time::timeout(
            Duration::from_secs(2),
            socks_client.read_exact(&mut connect_reply),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            connect_reply[1],
            socks5::Reply::GeneralFailure as u8,
            "evicted opening flow must reply GeneralFailure, never Succeeded"
        );
        time::timeout(Duration::from_secs(2), socks_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            !session.is_closed(),
            "shedding one evicted opening flow must not close healthy shared carrier"
        );
        // No `TCP_DATA` carrying early bytes may have been sent on `opening_id`.
        session
            .write_frame(
                &Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"sentinel")).unwrap(),
            )
            .await
            .unwrap();
        let next_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut server_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            next_frame.header.frame_type,
            FrameType::Ping,
            "pending_local_data must never be sent to an evicted flow_id"
        );

        let sibling_data = sibling_rx.try_recv().unwrap().into_frame().unwrap();
        assert_eq!(sibling_data.payload.len(), 128);
        drop(sibling_admission);
        session.remove_flow(sibling_id).await;
        manager.shutdown().await;
    }

    // Part B: TCP & UDP `open_*_flow_with_connector` when Open-Ack was enqueued
    // right before carrier `s1` closed. Must NOT falsely return `Open(s1)` or
    // credit `s1` stability; must retry `attempt = 1` onto fresh carrier `s2`.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        manager
            .consecutive_connect_failures
            .store(2, Ordering::SeqCst);

        let (s1_write, mut s1_read) = tokio::io::duplex(4096);
        let mut raw_s1 = Arc::try_unwrap(test_session_with_writer(Box::new(s1_write), false))
            .ok()
            .unwrap();
        raw_s1.created_at = time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(time::Instant::now);
        let s1 = Arc::new(raw_s1);
        manager.pool.lock().await.push(Arc::clone(&s1));

        let (s2_write, mut s2_read) = tokio::io::duplex(4096);
        let s2 = test_session_with_writer(Box::new(s2_write), false);
        *s2.metric_state.lock().unwrap() = ClientSessionMetricState::Pending;
        let s2_for_connector = Arc::clone(&s2);
        let s2_for_driver = Arc::clone(&s2);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _) = listener.accept().await.unwrap();
        let mut local = LocalSocksStream::from(server_sock);
        client_sock.write_all(b"preserve-me").await.unwrap();

        let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let open_manager = Arc::clone(&manager);
        let mut connector_calls = 0usize;
        let open_task = tokio::spawn(async move {
            open_manager
                .open_flow_with_connector(
                    Target::Domain("example.com".to_owned(), 443),
                    &mut local,
                    &mut shutdown_rx,
                    |_snapshot, _metrics| {
                        connector_calls += 1;
                        assert_eq!(connector_calls, 1, "expected exactly one failover dial");
                        let replacement = Arc::clone(&s2_for_connector);
                        async move { Ok(PendingClientSession::new(replacement)) }
                    },
                )
                .await
        });

        // Enqueue Open-Ack on `s1`, then close `s1` BEFORE `open_flow` marks it open.
        let s1_open = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut s1_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(s1_open.header.frame_type, FrameType::TcpOpen);
        {
            let mut flows = s1.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(FrameType::TcpData, 0, s1_open.header.id, Bytes::new()).unwrap(),
                &mut flows,
                s1.session_buffer.clone(),
                s1.max_buffered_bytes_per_flow,
                s1.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
            s1.finalize_closed_state();
            flows.clear();
        }

        // Expect failover retry onto `s2`.
        let s2_open = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut s2_read, FrameLimits::default()),
        )
        .await
        .expect("must retry TCP_OPEN on replacement carrier s2")
        .unwrap();
        assert_eq!(s2_open.header.frame_type, FrameType::TcpOpen);
        {
            let mut flows = s2_for_driver.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(FrameType::TcpData, 0, s2_open.header.id, Bytes::new()).unwrap(),
                &mut flows,
                s2_for_driver.session_buffer.clone(),
                s2_for_driver.max_buffered_bytes_per_flow,
                s2_for_driver.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
        }

        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let OpenOutcome::Open(flow) = outcome else {
            panic!("expected failover open on s2 to succeed");
        };
        assert!(
            Arc::ptr_eq(&flow.session, &s2),
            "returned flow must belong to replacement carrier s2"
        );
        let preserved: Vec<u8> = flow
            .pending_local_data
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        assert_eq!(preserved, b"preserve-me");
        drop(flow);
        drop(client_sock);
        manager.shutdown().await;
    }

    // Part B1b: Fresh (unstable) carrier `s1` closing after Open-Ack is enqueued
    // must NOT falsely return `Open(s1)` or wipe `consecutive_connect_failures`
    // via `mark_session_stable`; it must record premature failure instead.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        manager
            .consecutive_connect_failures
            .store(2, Ordering::SeqCst);
        let (s1_write, mut s1_read) = tokio::io::duplex(4096);
        let s1 = test_session_with_writer(Box::new(s1_write), false);
        manager.pool.lock().await.push(Arc::clone(&s1));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _client_sock = TcpStream::connect(addr).await.unwrap();
        let (server_sock, _) = listener.accept().await.unwrap();
        let mut local = LocalSocksStream::from(server_sock);

        let (_shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);
        let open_manager = Arc::clone(&manager);
        let open_task = tokio::spawn(async move {
            open_manager
                .open_flow_with_connector(
                    Target::Domain("example.com".to_owned(), 443),
                    &mut local,
                    &mut shutdown_rx,
                    |_snapshot, _metrics| async {
                        panic!("premature open failure must stop before retrying")
                    },
                )
                .await
        });

        let s1_open = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut s1_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(s1_open.header.frame_type, FrameType::TcpOpen);
        {
            let mut flows = s1.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(FrameType::TcpData, 0, s1_open.header.id, Bytes::new()).unwrap(),
                &mut flows,
                s1.session_buffer.clone(),
                s1.max_buffered_bytes_per_flow,
                s1.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
            s1.finalize_closed_state();
            flows.clear();
        }

        let result = time::timeout(Duration::from_secs(2), open_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.is_err(),
            "closed fresh carrier after queued Open-Ack must return Err"
        );
        assert!(
            !s1.is_stability_credited(),
            "dead fresh carrier s1 must never be credited stability"
        );
        assert_eq!(
            manager.consecutive_connect_failures.load(Ordering::SeqCst),
            3,
            "premature close after queued Open-Ack must escalate backoff instead of clearing it"
        );
        manager.shutdown().await;
    }

    // Part B2: UDP `open_udp_flow_with_connector` when UDP Open-Ack was enqueued
    // right before mature carrier `s1` closed must likewise fail over to `s2`.
    {
        let manager = Arc::new(test_session_manager(minimal_config()));
        let (s1_write, mut s1_read) = tokio::io::duplex(4096);
        let mut raw_s1 = Arc::try_unwrap(test_session_with_writer(Box::new(s1_write), false))
            .ok()
            .unwrap();
        raw_s1.created_at = time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(time::Instant::now);
        let s1 = Arc::new(raw_s1);
        manager.pool.lock().await.push(Arc::clone(&s1));

        let (s2_write, mut s2_read) = tokio::io::duplex(4096);
        let s2 = test_session_with_writer(Box::new(s2_write), false);
        *s2.metric_state.lock().unwrap() = ClientSessionMetricState::Pending;
        let s2_for_connector = Arc::clone(&s2);
        let s2_for_driver = Arc::clone(&s2);

        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let open_manager = Arc::clone(&manager);
        let mut connector_calls = 0usize;
        let open_task = tokio::spawn(async move {
            open_manager
                .open_udp_flow_with_connector(
                    Target::Domain("example.com".to_owned(), 53),
                    &mut cancel_rx,
                    |_snapshot, _metrics| {
                        connector_calls += 1;
                        assert_eq!(connector_calls, 1, "expected exactly one UDP failover dial");
                        let replacement = Arc::clone(&s2_for_connector);
                        async move { Ok(PendingClientSession::new(replacement)) }
                    },
                )
                .await
        });

        let s1_open = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut s1_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(s1_open.header.frame_type, FrameType::UdpOpen);
        {
            let mut flows = s1.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(FrameType::UdpData, 0, s1_open.header.id, Bytes::new()).unwrap(),
                &mut flows,
                s1.session_buffer.clone(),
                s1.max_buffered_bytes_per_flow,
                s1.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
            s1.finalize_closed_state();
            flows.clear();
        }

        let s2_open = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut s2_read, FrameLimits::default()),
        )
        .await
        .expect("must retry UDP_OPEN on replacement carrier s2")
        .unwrap();
        assert_eq!(s2_open.header.frame_type, FrameType::UdpOpen);
        {
            let mut flows = s2_for_driver.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(FrameType::UdpData, 0, s2_open.header.id, Bytes::new()).unwrap(),
                &mut flows,
                s2_for_driver.session_buffer.clone(),
                s2_for_driver.max_buffered_bytes_per_flow,
                s2_for_driver.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
        }

        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let OpenOutcome::Open(flow) = outcome else {
            panic!("expected UDP failover open on s2 to succeed");
        };
        assert!(Arc::ptr_eq(&flow.session, &s2));
        drop(flow);
        manager.shutdown().await;
    }

    // Part C: UDP `open_udp_flow` where Frame 1 (UDP Open-Ack) is enqueued and
    // Frame 2 triggers `SessionQueueFull` eviction on a live carrier.
    {
        let (client_write, mut server_read) = tokio::io::duplex(4096);
        let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(client_write), false))
            .ok()
            .unwrap();
        raw.max_buffered_bytes_per_session = 256;
        raw.max_buffered_bytes_per_flow = 256;
        let session = Arc::new(raw);

        let sibling_admission = session.try_admit(FlowProtocol::Udp).unwrap();
        let (sibling_id, _sibling_rx) = session
            .reserve_flow(FlowProtocol::Udp)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            session.mark_flow_open(sibling_id).await,
            MarkFlowOpenOutcome::Opened
        );
        {
            let mut flows = session.flows.lock().await;
            let (_, _, routed) = route_flow_frame(
                Frame::new(
                    FrameType::UdpData,
                    0,
                    sibling_id,
                    Bytes::from(vec![0x33; 128]),
                )
                .unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(routed, FlowFrameRoute::Enqueued);
        }

        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let admission = session.try_admit(FlowProtocol::Udp).unwrap();
        let open_session = Arc::clone(&session);
        let open_task = tokio::spawn(async move {
            open_session
                .open_udp_flow(
                    Target::Domain("example.com".to_owned(), 53),
                    admission,
                    &mut cancel_rx,
                )
                .await
        });

        let open_frame = time::timeout(
            Duration::from_secs(2),
            read_frame(&mut server_read, FrameLimits::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(open_frame.header.frame_type, FrameType::UdpOpen);
        {
            let mut flows = session.flows.lock().await;
            let (_, _, r1) = route_flow_frame(
                Frame::new(FrameType::UdpData, 0, open_frame.header.id, Bytes::new()).unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(r1, FlowFrameRoute::Enqueued);
            let (_, _, r2) = route_flow_frame(
                Frame::new(
                    FrameType::UdpData,
                    0,
                    open_frame.header.id,
                    Bytes::from_static(b"udp-reply"),
                )
                .unwrap(),
                &mut flows,
                session.session_buffer.clone(),
                session.max_buffered_bytes_per_flow,
                session.max_buffered_bytes_per_session,
            );
            assert_eq!(r2, FlowFrameRoute::SessionQueueFull);
        }

        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                outcome,
                OpenOutcome::Rejected(socks5::Reply::GeneralFailure)
            ),
            "evicted opening UDP flow must be rejected without returning Open"
        );
        assert!(!session.is_closed());
        drop(sibling_admission);
        session.remove_flow(sibling_id).await;
        session.close_and_wait().await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_cr_03_pending_open_local_data_coalesces_tiny_reads_without_amplification() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.set_nodelay(true).unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let mut local = LocalSocksStream::from(server);

    let mut pending = PendingOpenLocalData::default();
    let byte_limit = 256;
    let mut expected = Vec::with_capacity(byte_limit);
    for idx in 0..byte_limit {
        let byte = u8::try_from(idx).unwrap();
        expected.push(byte);
        client.write_all(&[byte]).await.unwrap();
        let read = time::timeout(
            Duration::from_secs(2),
            pending.read_from(&mut local, 16_364, byte_limit),
        )
        .await
        .unwrap();
        assert!(matches!(read, PendingOpenLocalRead::Buffered));
    }

    assert_eq!(pending.queued_bytes(), byte_limit);
    assert!(
        pending.buffer.capacity() <= byte_limit * 2,
        "contiguous buffer capacity {} exceeded bounded limit {}",
        pending.buffer.capacity(),
        byte_limit * 2
    );

    // Next byte past `byte_limit` must report `ResourceLimit`.
    client.write_all(&[0xff]).await.unwrap();
    let overflow = time::timeout(
        Duration::from_secs(2),
        pending.read_from(&mut local, 16_364, byte_limit),
    )
    .await
    .unwrap();
    assert!(matches!(overflow, PendingOpenLocalRead::ResourceLimit));

    let chunks = pending.take_chunks();
    assert_eq!(pending.queued_bytes(), 0);
    assert_eq!(
        chunks.len(),
        1,
        "256 1-byte reads must coalesce into a single contiguous Bytes chunk"
    );
    assert_eq!(&chunks[0][..], expected.as_slice());

    // Flushing through `relay_tcp` with `data_frame_size = 128` must emit
    // exactly 2 `TCP_DATA` frames (128B each) rather than 256 1-byte frames.
    let (carrier_write, mut server_read) = tokio::io::duplex(4096);
    let mut raw = Arc::try_unwrap(test_session_with_writer(Box::new(carrier_write), false))
        .ok()
        .unwrap();
    raw.data_frame_size = 128;
    let session = Arc::new(raw);
    let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
    let (flow_id, frames) = session
        .reserve_flow(FlowProtocol::Tcp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        session.mark_flow_open(flow_id).await,
        MarkFlowOpenOutcome::Opened
    );
    let mut flow = ClientFlow {
        id: flow_id,
        frames,
        session: Arc::clone(&session),
        pending_local_data: chunks,
        metric_guard: None,
        _slot: admission.slot,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let (relay_local_a, mut relay_local_b) = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (LocalSocksStream::from(b), a)
    };
    let relay_task =
        tokio::spawn(async move { relay_tcp(relay_local_a, &mut flow, shutdown_rx).await });

    let f1 = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    let f2 = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut server_read, FrameLimits::default()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(f1.header.frame_type, FrameType::TcpData);
    assert_eq!(f2.header.frame_type, FrameType::TcpData);
    assert_eq!(f1.payload.len(), 128);
    assert_eq!(f2.payload.len(), 128);
    let mut combined = Vec::with_capacity(256);
    combined.extend_from_slice(&f1.payload);
    combined.extend_from_slice(&f2.payload);
    assert_eq!(combined, expected);

    let _ = shutdown_tx.send(ShutdownSignal::from_timeout(Some(Duration::from_secs(1))));
    relay_local_b.shutdown().await.unwrap();
    time::timeout(Duration::from_secs(2), relay_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    session.close_and_wait().await;
}

/// Mock writer that succeeds for `succeed_writes` `poll_write` calls (recording
/// written wire bytes) and fails subsequent writes with `BrokenPipe`.
struct FailAfterNWritesWriter {
    written: Arc<StdMutex<Vec<u8>>>,
    succeed_writes: usize,
    seen_writes: usize,
}

impl AsyncWrite for FailAfterNWritesWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.seen_writes >= self.succeed_writes {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected mid-batch failure",
            )));
        }
        self.seen_writes += 1;
        self.written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn c2_cr_m02_shaped_tcp_data_records_sent_batches_on_mid_batch_failure() {
    for use_deadline in [false, true] {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let writer = FailAfterNWritesWriter {
            written: Arc::clone(&written),
            // `write_frames` coalesces each batch into one `write_all` call, so
            // allowing 1 write lets batch 0 complete and fails batch 1.
            succeed_writes: 1,
            seen_writes: 0,
        };
        let session = test_session_with_writer(Box::new(writer), true);
        let mut shaper = FlowShapingState::new(true);
        // Exceed `FLOW_SHAPING_SPLIT_THRESHOLD` (600 bytes) so active shaping
        // deterministically splits into 2–3 batches, each paired with Padding.
        let payload_len = 1024usize;
        let payload = Bytes::from(vec![0xab_u8; payload_len]);

        let result = if use_deadline {
            session
                .send_tcp_data_shaped_with_deadline(
                    FLOW_ID,
                    payload,
                    &mut shaper,
                    Some(time::Instant::now() + Duration::from_secs(2)),
                )
                .await
        } else {
            session
                .send_tcp_data_shaped(FLOW_ID, payload, &mut shaper)
                .await
        };
        assert!(
            result.is_err(),
            "second shaped batch must fail with injected BrokenPipe (use_deadline={use_deadline})"
        );

        // Decode every frame sent in batch 0 and sum only `TcpData` payload bytes
        // (never `Padding`).
        let mut cursor = std::io::Cursor::new(written.lock().unwrap().clone());
        let mut sent_tcp_bytes = 0usize;
        while (cursor.position() as usize) < cursor.get_ref().len() {
            let frame = read_frame(&mut cursor, FrameLimits::default())
                .await
                .unwrap();
            if frame.header.frame_type == FrameType::TcpData {
                sent_tcp_bytes += frame.payload.len();
            }
        }
        assert!(
            sent_tcp_bytes > 0 && sent_tcp_bytes < payload_len,
            "expected partial shaped batch to land on wire, got {sent_tcp_bytes} bytes"
        );

        let rendered = session.metrics.render();
        let expected_metric = format!(
            "uncrowned_king_client_relay_bytes_total{{protocol=\"tcp\",direction=\"local_to_server\"}} {sent_tcp_bytes}\n"
        );
        assert!(
            rendered.contains(&expected_metric),
            "sent batch 0 bytes must be accounted on mid-batch failure (use_deadline={use_deadline}); expected `{expected_metric}` in:\n{rendered}"
        );
        session.close_and_wait().await;
    }
}

struct CountingPendingWriter {
    poll_write_calls: Arc<std::sync::atomic::AtomicUsize>,
    always_pending: bool,
}

impl AsyncWrite for CountingPendingWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.poll_write_calls.fetch_add(1, Ordering::SeqCst);
        if self.always_pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(buf.len()))
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c2_cr_m03_watching_cancel_write_arms_guard_only_on_first_write_poll() {
    let frame = Frame::new(FrameType::Ping, 0, 0, Bytes::from_static(b"probe")).unwrap();

    // Part A: Already-expired deadline at post-lock entry must return TimedOut
    // with 0 `poll_write` calls and MUST NOT poison `shutdown`.
    {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut writer = CountingPendingWriter {
            poll_write_calls: Arc::clone(&calls),
            always_pending: true,
        };
        let shutdown = ClientSessionShutdown::default();
        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let expired = time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(time::Instant::now);

        let err = write_frame_with_lock_watching_cancel(
            &mut writer,
            &frame,
            &shutdown,
            Some(expired),
            &mut cancel_rx,
            CancelWritePolicy::TightenDeadline,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            !shutdown.is_closed(),
            "expired pre-poll deadline must not poison shutdown when zero bytes touched wire"
        );
    }

    // Part B: Already-signalled `CancelPreWrite` at post-lock entry must return
    // `CancelledCarrierWriteError` with 0 `poll_write` calls and zero poisoning.
    {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut writer = CountingPendingWriter {
            poll_write_calls: Arc::clone(&calls),
            always_pending: true,
        };
        let shutdown = ClientSessionShutdown::default();
        let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        cancel_tx.send(ShutdownSignal::ShuttingDown(None)).unwrap();

        let err = write_frame_with_lock_watching_cancel(
            &mut writer,
            &frame,
            &shutdown,
            Some(time::Instant::now() + Duration::from_secs(5)),
            &mut cancel_rx,
            CancelWritePolicy::CancelPreWrite,
        )
        .await
        .unwrap_err();
        assert!(is_cancelled_carrier_write_error(&err));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            !shutdown.is_closed(),
            "pre-poll cancellation must not poison shutdown"
        );
    }

    // Part C: Positive control — once `poll_write` actually starts and yields
    // `Pending`, an expiring deadline MUST arm `WriteInFlightGuard` and poison
    // `shutdown` to protect sibling flows from a truncated wire frame.
    {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut writer = CountingPendingWriter {
            poll_write_calls: Arc::clone(&calls),
            always_pending: true,
        };
        let shutdown = ClientSessionShutdown::default();
        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);

        let err = write_frame_with_lock_watching_cancel(
            &mut writer,
            &frame,
            &shutdown,
            Some(time::Instant::now() + Duration::from_millis(40)),
            &mut cancel_rx,
            CancelWritePolicy::TightenDeadline,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(
            calls.load(Ordering::SeqCst) >= 1,
            "write_fut must have been polled at least once"
        );
        assert!(
            shutdown.is_closed(),
            "mid-write timeout after poll_write started must poison shutdown"
        );
    }

    // Part D: `CancelPreWrite` observing `ShuttingDown(None)` AFTER `poll_write`
    // has already started (returning `Pending` on poll 1) must NOT abort mid-write
    // and poison `shutdown`; it must tighten deadline and let the in-flight write
    // finish cleanly.
    {
        let written = Arc::new(StdMutex::new(Vec::new()));
        let (flushed_tx, _flushed_rx) = watch::channel(0usize);
        let (gated_tx, mut gated_rx) = watch::channel(false);
        let released = Arc::new(AtomicBool::new(false));
        let waker: Arc<StdMutex<Option<std::task::Waker>>> = Arc::new(StdMutex::new(None));
        let mut writer = GatedAfterNWriteStream {
            written: Arc::clone(&written),
            pass_through_frames: 0,
            flushed_frames: 0,
            flushed_tx,
            gated_entered: gated_tx,
            released: Arc::clone(&released),
            waker: Arc::clone(&waker),
        };
        let shutdown = ClientSessionShutdown::default();
        let shutdown_task = shutdown.clone();
        let (cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let frame_clone = frame.clone();
        let write_task = tokio::spawn(async move {
            write_frame_with_lock_watching_cancel(
                &mut writer,
                &frame_clone,
                &shutdown_task,
                Some(time::Instant::now() + Duration::from_secs(5)),
                &mut cancel_rx,
                CancelWritePolicy::CancelPreWrite,
            )
            .await
        });

        time::timeout(Duration::from_secs(2), async {
            while !*gated_rx.borrow() {
                gated_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("write must enter poll_write");

        cancel_tx.send(ShutdownSignal::ShuttingDown(None)).unwrap();
        tokio::task::yield_now().await;
        assert!(
            !shutdown.is_closed(),
            "CancelPreWrite arriving mid-write with ShuttingDown(None) must not abort or poison"
        );

        released.store(true, Ordering::Release);
        if let Some(task_waker) = waker.lock().unwrap().take() {
            task_waker.wake();
        }
        time::timeout(Duration::from_secs(2), write_task)
            .await
            .unwrap()
            .unwrap()
            .expect("in-flight write must complete cleanly after unblocking");
        assert!(!shutdown.is_closed());
    }
}

struct ShutdownOnWriteFailWriter {
    shutdown_tx: Option<watch::Sender<ShutdownSignal>>,
}

impl AsyncWrite for ShutdownOnWriteFailWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(ShutdownSignal::ShuttingDown(None));
        }
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "simulated attempt-0 carrier break",
        )))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn c3_cr_01_open_flow_shutdown_attempt1_and_cancel_pre_write_single_and_padded() {
    let target = Target::Domain("example.com".to_owned(), 443);

    // Part A: If shutdown arrives while attempt 0 fails against a stable session
    // and another healthy session sits ready in the pool, attempt 1 must return
    // `Cancelled` deterministically (never admitting or writing `TCP_OPEN` on
    // the second session). Repeat 32 times to rule out unbiased `select!` luck.
    for _ in 0..32 {
        let mut config = minimal_config();
        config.max_carrier_sessions = Some(2);
        let manager = test_session_manager(config);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let failing = test_session_with_writer(
            Box::new(ShutdownOnWriteFailWriter {
                shutdown_tx: Some(shutdown_tx),
            }),
            false,
        );
        manager.mark_session_stable(&failing).await;

        let healthy_writes = Arc::new(StdMutex::new(Vec::new()));
        let healthy = test_session_with_writer(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&healthy_writes),
            }),
            true,
        );
        {
            let mut pool = manager.pool.lock().await;
            pool.push(Arc::clone(&failing));
            pool.push(Arc::clone(&healthy));
        }

        let (mut local, _peer) = c5_04_local_tcp_pair().await;
        let outcome = manager
            .open_flow_with_connector(target.clone(), &mut local, &mut shutdown_rx, |_, _| async {
                Err("connector must not be invoked during shutdown".into())
            })
            .await
            .expect("shutdown during attempt-0 retry must return Cancelled");
        assert!(
            matches!(outcome, OpenOutcome::Cancelled),
            "attempt-1 after shutdown must deterministically cancel"
        );
        assert!(
            healthy_writes.lock().unwrap().is_empty(),
            "zero TCP_OPEN bytes may touch the healthy sibling session after shutdown"
        );
        assert!(!healthy.is_closed());
        assert!(healthy.flows.lock().await.is_empty());
        manager.shutdown().await;
    }

    // Part B: `open_flow` -> `send_tcp_open` waiting on a busy carrier writer
    // lock must cancel pre-write cleanly on shutdown (both unpadded single-frame
    // and `supports_padding` coalesced two-frame writes), without releasing the
    // writer lock, without writing bytes, and without poisoning the carrier.
    for supports_padding in [false, true] {
        let writes = Arc::new(StdMutex::new(Vec::new()));
        let session = test_session_with_writer(
            Box::new(RecordingChunkWriter {
                writes: Arc::clone(&writes),
            }),
            supports_padding,
        );
        let writer_guard = session.writer.lock().await;
        let admission = session.try_admit(FlowProtocol::Tcp).unwrap();
        let (mut local, _peer) = c5_04_local_tcp_pair().await;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(ShutdownSignal::Running);

        let open_session = Arc::clone(&session);
        let open_target = target.clone();
        let open_task = tokio::spawn(async move {
            let mut pending_local = PendingOpenLocalData::default();
            open_session
                .open_flow(
                    open_target,
                    admission,
                    &mut local,
                    &mut pending_local,
                    &mut shutdown_rx,
                )
                .await
        });

        // Wait deterministically until `open_flow` has reserved its flow route
        // and entered `send_tcp_open`'s writer-lock wait.
        time::timeout(Duration::from_secs(2), async {
            while session.flows.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("open_flow must reserve a flow slot before awaiting writer lock");
        tokio::task::yield_now().await;

        // Trigger shutdown while `writer_guard` is STILL held.
        shutdown_tx
            .send(ShutdownSignal::ShuttingDown(None))
            .unwrap();

        let outcome = time::timeout(Duration::from_secs(2), open_task)
            .await
            .expect("send_tcp_open must cancel pre-write without waiting for writer lock")
            .unwrap()
            .unwrap();
        assert!(
            matches!(outcome, OpenOutcome::Cancelled),
            "supports_padding={supports_padding}: pre-write shutdown must return Cancelled"
        );
        assert!(
            writes.lock().unwrap().is_empty(),
            "supports_padding={supports_padding}: zero bytes may reach the wire"
        );
        assert!(
            !session.is_closed(),
            "supports_padding={supports_padding}: pre-write cancellation must not poison shared carrier"
        );
        assert!(session.flows.lock().await.is_empty());

        drop(writer_guard);
        session.close_and_wait().await;
    }

    // Part C: `write_frames_with_lock_watching_cancel` shares lazy guard
    // semantics for multi-frame `[TCP_OPEN, PADDING]` writes.
    let mut open_payload = BytesMut::new();
    TcpOpen::new(target, TCP_OPEN_FLAGS_NONE)
        .encode(&mut open_payload)
        .unwrap();
    let open_frame = Frame::new(FrameType::TcpOpen, 0, FLOW_ID, open_payload.freeze()).unwrap();
    let pad_frame = Frame::new(FrameType::Padding, 0, 0, Bytes::from(vec![0_u8; 64])).unwrap();
    let batch = [open_frame, pad_frame];

    // Pre-poll expired deadline -> TimedOut, 0 poll_write calls, no poison.
    {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut writer = CountingPendingWriter {
            poll_write_calls: Arc::clone(&calls),
            always_pending: true,
        };
        let shutdown = ClientSessionShutdown::default();
        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);
        let expired = time::Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(time::Instant::now);

        let err = write_frames_with_lock_watching_cancel(
            &mut writer,
            &batch,
            &shutdown,
            Some(expired),
            &mut cancel_rx,
            CancelWritePolicy::CancelPreWrite,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!shutdown.is_closed());
    }

    // Mid-write timeout after `poll_write` yields `Pending` -> TimedOut + poison.
    {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut writer = CountingPendingWriter {
            poll_write_calls: Arc::clone(&calls),
            always_pending: true,
        };
        let shutdown = ClientSessionShutdown::default();
        let (_cancel_tx, mut cancel_rx) = watch::channel(ShutdownSignal::Running);

        let err = write_frames_with_lock_watching_cancel(
            &mut writer,
            &batch,
            &shutdown,
            Some(time::Instant::now() + Duration::from_millis(40)),
            &mut cancel_rx,
            CancelWritePolicy::CancelPreWrite,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(calls.load(Ordering::SeqCst) >= 1);
        assert!(shutdown.is_closed());
    }
}

#[tokio::test]
async fn c3_cr_02_run_socks5_listener_rejects_scheme_prefixed_listen_before_prepare() {
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = minimal_config();
    config.ca_cert_path = "definitely-missing-ca.pem".to_owned();
    config.observability_listen = Some(occupied.local_addr().unwrap().to_string());

    for listen in ["tls://127.0.0.1:1080", "quic://127.0.0.1:1080"] {
        let err = run_socks5_listener_until_shutdown(
            config.clone(),
            listen.to_owned(),
            std::future::pending(),
        )
        .await
        .expect_err("scheme-prefixed socks listen must be rejected before prepare()");
        let message = err.to_string();
        assert!(
            message.contains("socks listen"),
            "expected endpoint validation error for {listen}, got: {message}"
        );
        assert!(
            !message.contains("definitely-missing-ca.pem"),
            "scheme validation must fail before PreparedSocksRuntime::prepare() loads CA: {message}"
        );
    }
}

async fn make_duplex_backed_test_session_manager()
-> (Arc<ClientSessionManager>, tokio::io::DuplexStream) {
    let sessions = Arc::new(test_session_manager(minimal_config()));
    let (client_carrier_stream, peer_carrier_stream) = tokio::io::duplex(65_536);
    let (carrier_reader, carrier_writer) = tokio::io::split(client_carrier_stream);
    let carrier = crate::session::ClientCarrier::new(
        Box::new(carrier_reader),
        Box::new(carrier_writer),
        None,
    );
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxStreams, 64);
    settings.set(SettingKey::MaxUdpFlows, 64);
    settings.set(SettingKey::SupportsUdpDatagram, 0);
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);
    settings.set(SettingKey::IdleTimeoutSeconds, 0);
    let session = {
        let snapshot = sessions.config.snapshot();
        ClientSession::from_authenticated_carrier(
            &snapshot,
            Arc::clone(&sessions.metrics),
            carrier,
            &settings,
        )
        .unwrap()
        .into_session()
    };
    session.mark_established();
    sessions.pool.lock().await.push(session);
    (sessions, peer_carrier_stream)
}

async fn wait_for_client_ready_metric(metrics: &ClientMetrics, expected_ready: bool) {
    let needle = if expected_ready {
        "uncrowned_king_client_ready 1\n"
    } else {
        "uncrowned_king_client_ready 0\n"
    };
    time::timeout(Duration::from_secs(2), async {
        while !metrics.render().contains(needle) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("client ready metric never reached {expected_ready}"));
}

async fn open_active_socks_connect_over_duplex<S>(
    local: &mut S,
    peer_carrier: &mut tokio::io::DuplexStream,
) -> u64
where
    S: tokio::io::AsyncRead + AsyncWrite + Unpin,
{
    local
        .write_all(&[
            0x05, 0x01, 0x00, // greeting: v5, 1 method, no-auth
            0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50, // CONNECT 127.0.0.1:80
        ])
        .await
        .unwrap();
    let mut method = [0_u8; 2];
    local.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let open_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(peer_carrier, FrameLimits::default()),
    )
    .await
    .expect("timed out waiting for TCP_OPEN on carrier")
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::TcpOpen);
    let flow_id = open_frame.header.id;

    let open_ack = Frame::new(FrameType::TcpData, 0, flow_id, Bytes::new()).unwrap();
    write_frame(peer_carrier, &open_ack).await.unwrap();

    let mut reply = [0_u8; 10];
    time::timeout(Duration::from_secs(2), local.read_exact(&mut reply))
        .await
        .expect("timed out waiting for SOCKS5 CONNECT reply")
        .unwrap();
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00);
    flow_id
}

async fn assert_carrier_receives_tail_and_normal_close(
    peer_carrier: &mut tokio::io::DuplexStream,
    flow_id: u64,
    expected_tail: &[u8],
) {
    let mut received = Vec::new();
    loop {
        let frame = time::timeout(
            Duration::from_secs(2),
            read_frame(peer_carrier, FrameLimits::default()),
        )
        .await
        .expect("timed out waiting for drained upload/close frame")
        .unwrap();
        assert_eq!(frame.header.id, flow_id);
        match frame.header.frame_type {
            FrameType::TcpData => received.extend_from_slice(&frame.payload),
            FrameType::TcpClose => {
                let mut payload = frame.payload;
                let close = TcpClose::decode(&mut payload).unwrap();
                assert_eq!(close.close_code, TCP_CLOSE_NORMAL);
                break;
            }
            other => panic!("unexpected carrier frame during drain: {other:?}"),
        }
    }
    assert_eq!(received, expected_tail);
}

#[tokio::test]
async fn c4_cr_01_tcp_listener_closes_before_graceful_drain_while_active_flow_finishes() {
    let (sessions, mut peer_carrier) = make_duplex_backed_test_session_manager().await;
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listen_addr = tcp_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let listener_sessions = Arc::clone(&sessions);
    let listener_task = tokio::spawn(async move {
        run_tcp_listener_with_sessions_for_test(
            listener_sessions,
            tcp_listener,
            Some(Duration::from_secs(10)),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    wait_for_client_ready_metric(&sessions.metrics, true).await;

    let mut active_socks = TcpStream::connect(listen_addr).await.unwrap();
    let flow_id = open_active_socks_connect_over_duplex(&mut active_socks, &mut peer_carrier).await;

    // Trigger shutdown while the accepted SOCKS5 stream keeps graceful drain active.
    shutdown_tx.send(()).unwrap();
    wait_for_client_ready_metric(&sessions.metrics, false).await;

    // The listener must already be closed BEFORE `drain_socks_tasks_until` completes,
    // so new TCP clients fail fast with `ConnectionRefused` instead of hanging in the
    // kernel listen backlog while `active_socks` is still draining.
    assert!(
        !listener_task.is_finished(),
        "listener task must still be draining the active flow"
    );
    let err = time::timeout(Duration::from_secs(2), TcpStream::connect(listen_addr))
        .await
        .expect("new TCP connect during drain must not hang")
        .expect_err("TCP listener must reject new connections immediately upon shutdown");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        !listener_task.is_finished(),
        "active flow must still be open until its upload finishes"
    );

    // Finish the existing flow cleanly after the listening socket was dropped.
    let tail = b"drain-tail-after-tcp-listener-drop";
    active_socks.write_all(tail).await.unwrap();
    active_socks.shutdown().await.unwrap();

    assert_carrier_receives_tail_and_normal_close(&mut peer_carrier, flow_id, tail).await;
    let mut eof = [0_u8; 1];
    assert_eq!(
        time::timeout(Duration::from_secs(2), active_socks.read(&mut eof))
            .await
            .expect("existing flow must observe clean EOF after drain")
            .unwrap(),
        0
    );
    time::timeout(Duration::from_secs(2), listener_task)
        .await
        .expect("listener task must finish promptly once active flow drains")
        .unwrap()
        .unwrap();
}

#[cfg(unix)]
struct TempUnixSocketCleanupGuard(std::path::PathBuf);

#[cfg(unix)]
impl Drop for TempUnixSocketCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn c4_cr_01_unix_listener_closes_before_graceful_drain_while_active_flow_finishes() {
    let (sessions, mut peer_carrier) = make_duplex_backed_test_session_manager().await;
    let sock_path = std::env::temp_dir().join(format!("uk-c4-cr01-{}.sock", std::process::id()));
    let _cleanup = TempUnixSocketCleanupGuard(sock_path.clone());
    let _ = std::fs::remove_file(&sock_path);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let listener_sessions = Arc::clone(&sessions);
    let task_path = sock_path.clone();
    let listener_task = tokio::spawn(async move {
        run_unix_listener_with_sessions_for_test(
            listener_sessions,
            &task_path,
            Some(Duration::from_secs(10)),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    wait_for_client_ready_metric(&sessions.metrics, true).await;
    assert!(
        sock_path.exists(),
        "unix socket path must exist while listening"
    );

    let mut active_socks = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let flow_id = open_active_socks_connect_over_duplex(&mut active_socks, &mut peer_carrier).await;

    // Trigger shutdown while the accepted Unix stream keeps graceful drain active.
    shutdown_tx.send(()).unwrap();
    wait_for_client_ready_metric(&sessions.metrics, false).await;

    // Both the Unix listener FD and its `(dev, ino)`-checked socket file must be
    // released BEFORE `drain_socks_tasks_until` finishes.
    assert!(
        !listener_task.is_finished(),
        "unix listener task must still be draining the active flow"
    );
    assert!(
        !sock_path.exists(),
        "unix socket path must be unlinked before graceful drain begins"
    );
    let err = time::timeout(
        Duration::from_secs(2),
        tokio::net::UnixStream::connect(&sock_path),
    )
    .await
    .expect("new Unix connect during drain must not hang")
    .expect_err("Unix listener must reject new connections immediately upon shutdown");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(
        !listener_task.is_finished(),
        "active Unix flow must still be open until its upload finishes"
    );

    // Finish the existing Unix flow cleanly after the listening socket was dropped.
    let tail = b"drain-tail-after-uds-listener-drop";
    active_socks.write_all(tail).await.unwrap();
    active_socks.shutdown().await.unwrap();

    assert_carrier_receives_tail_and_normal_close(&mut peer_carrier, flow_id, tail).await;
    let mut eof = [0_u8; 1];
    assert_eq!(
        time::timeout(Duration::from_secs(2), active_socks.read(&mut eof))
            .await
            .expect("existing Unix flow must observe clean EOF after drain")
            .unwrap(),
        0
    );
    time::timeout(Duration::from_secs(2), listener_task)
        .await
        .expect("unix listener task must finish promptly once active flow drains")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn c4_cr_02_malformed_udp_datagram_does_not_lock_client_endpoint() {
    let (sessions, mut peer_carrier) = make_duplex_backed_test_session_manager().await;
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let mut association = UdpAssociation::new(
        socket,
        Some(Duration::from_secs(30)),
        socks5::SocksEndpoint::Ipv4(Ipv4Addr::UNSPECIFIED, 0),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Arc::clone(&sessions.metrics),
    );

    let stray_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 45_101));
    let real_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 45_102));
    let other_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 45_103));
    let target = Target::Ipv4(Ipv4Addr::LOCALHOST, 5353);

    // Malformed packets from another port on `control_peer_ip` must be dropped
    // without locking `client_endpoint.learned`.
    for malformed in [
        &[0x00, 0x00, 0x00][..],
        &[0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x14, 0xe9, b'x'][..],
        &[0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x14, 0xe9, b'x'][..],
    ] {
        association
            .handle_local_udp_datagram(stray_peer, malformed, &sessions)
            .await
            .unwrap();
        assert_eq!(
            association.client_endpoint.learned(),
            None,
            "malformed SOCKS5 UDP datagram must never lock learned client endpoint"
        );
        assert_eq!(association.worker_count(), 0);
    }

    // A subsequent valid SOCKS5 UDP datagram from the real client port must
    // still learn `real_peer` and forward cleanly over the carrier.
    let first_valid = socks5::encode_udp_datagram(&target, b"legit-after-malformed").unwrap();
    association
        .handle_local_udp_datagram(real_peer, &first_valid, &sessions)
        .await
        .unwrap();
    assert_eq!(association.client_endpoint.learned(), Some(real_peer));

    let open_frame = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut peer_carrier, FrameLimits::default()),
    )
    .await
    .expect("timed out waiting for UDP_OPEN")
    .unwrap();
    assert_eq!(open_frame.header.frame_type, FrameType::UdpOpen);
    let flow_id = open_frame.header.id;
    let mut open_payload = open_frame.payload;
    assert_eq!(UdpOpen::decode(&mut open_payload).unwrap().target, target);

    let open_ack = Frame::new(FrameType::UdpData, 0, flow_id, Bytes::new()).unwrap();
    write_frame(&mut peer_carrier, &open_ack).await.unwrap();

    let first_data = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut peer_carrier, FrameLimits::default()),
    )
    .await
    .expect("timed out waiting for first forwarded UDP_DATA")
    .unwrap();
    assert_eq!(first_data.header.frame_type, FrameType::UdpData);
    assert_eq!(first_data.header.id, flow_id);
    assert_eq!(
        first_data.payload,
        Bytes::from_static(b"legit-after-malformed")
    );

    // Once `real_peer` is learned, valid datagrams from other ports on the same
    // host must still be rejected.
    let hijack_packet = socks5::encode_udp_datagram(&target, b"wrong-port-must-drop").unwrap();
    for rejected_peer in [stray_peer, other_peer] {
        association
            .handle_local_udp_datagram(rejected_peer, &hijack_packet, &sessions)
            .await
            .unwrap();
    }
    assert_eq!(association.client_endpoint.learned(), Some(real_peer));

    // Confirm a second datagram from `real_peer` arrives immediately with zero
    // rejected-port datagrams forwarded ahead of it.
    let second_valid = socks5::encode_udp_datagram(&target, b"second-legit").unwrap();
    association
        .handle_local_udp_datagram(real_peer, &second_valid, &sessions)
        .await
        .unwrap();
    let second_data = time::timeout(
        Duration::from_secs(2),
        read_frame(&mut peer_carrier, FrameLimits::default()),
    )
    .await
    .expect("timed out waiting for second forwarded UDP_DATA")
    .unwrap();
    assert_eq!(second_data.header.frame_type, FrameType::UdpData);
    assert_eq!(second_data.header.id, flow_id);
    assert_eq!(second_data.payload, Bytes::from_static(b"second-legit"));

    association.close().await;
    sessions.shutdown().await;
}
