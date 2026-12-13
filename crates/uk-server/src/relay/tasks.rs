use std::{
    collections::HashMap,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use rand::RngCore;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{
        UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::mpsc,
    task::{Id, JoinSet},
};
use tracing::{Instrument, Span, debug, warn};
use uk_auth::AuthenticatedIdentity;
use uk_policy::PolicySet;
use uk_proto::{
    BoxedDatagramChannel, ErrorCode, FlowShapingState, FrameType, TCP_CLOSE_NORMAL, Target,
    datagram, is_client_initiated_flow_id,
};

use super::context::{
    AnyError, CarrierWriter, DnsLookupLimiter, FlowEvent, FlowEventSender, FlowToken,
    HalfCloseSide, OpenDialLimiter, OpenDialPermit, OpenFlowCancel, SessionShutdown,
    SessionTaskHandle, SessionTaskKind, TargetCommand, TargetFlowControl, TargetFlowIdentity,
    UDP_TARGET_BUFFER_SIZE, mark_task_inactive,
};
use super::dialer::{connect_allowed_target, connect_allowed_udp_target};
use super::session::{
    log_session_task_error, send_flow_event_or_shutdown, try_record_flow_activity,
    write_flow_frames_locked,
};
use super::tcp::{send_flow_tcp_close, send_flow_terminal_tcp_error, send_tcp_data};
use super::udp::{UdpEmit, emit_udp_to_client, send_flow_terminal_udp_error};

use crate::observability::{RelayDirection, RelayProtocol, ServerMetrics};

/// Distinguishes per-flow outbound target read failures from session-wide
/// carrier write failures in background relay reader tasks.
#[derive(Debug)]
pub(crate) enum TargetReadRelayError {
    TargetRead(io::Error),
    CarrierWrite(AnyError),
}
pub(crate) struct ConnectTasks<T: 'static> {
    pub(crate) tasks: JoinSet<(SocketAddr, io::Result<T>)>,
    pub(crate) permits: HashMap<Id, OpenDialPermit>,
}

impl<T: 'static> Drop for ConnectTasks<T> {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

const fn is_open_task_kind(kind: SessionTaskKind) -> bool {
    matches!(kind, SessionTaskKind::TcpOpen | SessionTaskKind::UdpOpen)
}

struct TaskActiveGuard {
    cancelled: Arc<AtomicBool>,
    active_count: Arc<AtomicUsize>,
}

impl Drop for TaskActiveGuard {
    fn drop(&mut self) {
        mark_task_inactive(&self.cancelled, &self.active_count);
    }
}

pub(crate) struct SessionTasks {
    pub(crate) tasks: JoinSet<SessionTaskKind>,
    pub(crate) kinds: HashMap<Id, SessionTaskKind>,
    pub(crate) cancelled: HashMap<Id, Arc<AtomicBool>>,
    pub(crate) active_count: Arc<AtomicUsize>,
    pub(crate) tracked_open_tasks: usize,
    pub(crate) datagram_reader: Option<(Id, SessionTaskHandle)>,
}

impl Drop for SessionTasks {
    fn drop(&mut self) {
        self.abort_all();
    }
}

impl Default for SessionTasks {
    fn default() -> Self {
        Self {
            tasks: JoinSet::new(),
            kinds: HashMap::new(),
            cancelled: HashMap::new(),
            active_count: Arc::new(AtomicUsize::new(0)),
            tracked_open_tasks: 0,
            datagram_reader: None,
        }
    }
}

impl SessionTasks {
    pub(crate) fn spawn<F>(&mut self, kind: SessionTaskKind, task: F) -> SessionTaskHandle
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.reap_completed();
        let span = Span::current();
        let cancelled = Arc::new(AtomicBool::new(false));
        self.active_count.fetch_add(1, Ordering::AcqRel);
        if is_open_task_kind(kind) {
            self.tracked_open_tasks += 1;
        }
        let active_guard = TaskActiveGuard {
            cancelled: Arc::clone(&cancelled),
            active_count: Arc::clone(&self.active_count),
        };
        let handle = self.tasks.spawn(
            async move {
                let _active_guard = active_guard;
                task.await;
                kind
            }
            .instrument(span),
        );
        let task_handle = SessionTaskHandle::new(
            handle.clone(),
            Arc::clone(&cancelled),
            Arc::clone(&self.active_count),
        );
        self.kinds.insert(handle.id(), kind);
        self.cancelled.insert(handle.id(), cancelled);
        if kind == SessionTaskKind::DatagramReader {
            if let Some((_, previous)) = self
                .datagram_reader
                .replace((handle.id(), task_handle.clone()))
            {
                previous.abort();
            }
        }
        task_handle
    }

    fn remove_task_metadata(&mut self, id: Id) -> Option<SessionTaskKind> {
        let kind = self.kinds.remove(&id);
        if kind.is_some_and(is_open_task_kind) {
            self.tracked_open_tasks = self.tracked_open_tasks.saturating_sub(1);
        }
        if self
            .datagram_reader
            .as_ref()
            .is_some_and(|(reader_id, _)| *reader_id == id)
        {
            self.datagram_reader = None;
        }
        if let Some(cancelled) = self.cancelled.remove(&id) {
            mark_task_inactive(&cancelled, &self.active_count);
        }
        kind
    }

    fn finish_reaped_task(
        &mut self,
        result: Result<(Id, SessionTaskKind), tokio::task::JoinError>,
    ) {
        match result {
            Ok((id, kind)) => {
                let _ = self.remove_task_metadata(id);
                debug!(event = "server.session.task.done", kind = ?kind);
            }
            Err(err) => {
                let kind = self.remove_task_metadata(err.id());
                log_session_task_error(kind, &err);
            }
        }
    }

    pub(crate) fn reap_completed(&mut self) {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            self.finish_reaped_task(result);
        }
    }

    pub(crate) fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    pub(crate) fn tracked_open_tasks(&mut self) -> usize {
        self.reap_completed();
        self.tracked_open_tasks
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&mut self) -> bool {
        self.len() == 0
    }

    pub(crate) fn len(&mut self) -> usize {
        self.reap_completed();
        self.active_count.load(Ordering::Acquire)
    }

    pub(crate) async fn join_next(&mut self) {
        let Some(result) = self.tasks.join_next_with_id().await else {
            return;
        };
        self.finish_reaped_task(result);
    }

    pub(crate) async fn join_all(&mut self) {
        while !self.tasks.is_empty() {
            self.join_next().await;
        }
    }

    pub(crate) fn abort_datagram_reader(&mut self) {
        if let Some((_, handle)) = self.datagram_reader.take() {
            handle.abort();
        }
    }

    pub(crate) fn abort_all(&mut self) {
        self.datagram_reader = None;
        for cancelled in self.cancelled.values() {
            mark_task_inactive(cancelled, &self.active_count);
        }
        self.tasks.abort_all();
    }
}

pub(crate) struct TargetOpenTask {
    pub(crate) flow_id: u64,
    pub(crate) target: Target,
    pub(crate) identity: AuthenticatedIdentity,
    pub(crate) policy_set: Arc<PolicySet>,
    pub(crate) open_dial_limiter: OpenDialLimiter,
    pub(crate) dns_limiter: DnsLookupLimiter,
    pub(crate) target_connect_timeout: Option<Duration>,
    pub(crate) privacy_log: bool,
    pub(crate) event_tx: FlowEventSender,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) cancel: OpenFlowCancel,
}

pub(crate) struct UdpOpenTask {
    pub(crate) flow_id: u64,
    pub(crate) target: Target,
    pub(crate) identity: AuthenticatedIdentity,
    pub(crate) policy_set: Arc<PolicySet>,
    pub(crate) open_dial_limiter: OpenDialLimiter,
    pub(crate) dns_limiter: DnsLookupLimiter,
    pub(crate) target_connect_timeout: Option<Duration>,
    pub(crate) privacy_log: bool,
    pub(crate) event_tx: FlowEventSender,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) cancel: OpenFlowCancel,
}

pub(crate) struct TargetReaderTask {
    pub(crate) identity: TargetFlowIdentity,
    pub(crate) target_reader: OwnedReadHalf,
    pub(crate) flow_control: TargetFlowControl,
    pub(crate) carrier_writer: CarrierWriter,
    pub(crate) event_tx: FlowEventSender,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) data_frame_size: usize,
    pub(crate) supports_padding: bool,
}

pub(crate) struct UdpReaderTask {
    pub(crate) flow_id: u64,
    pub(crate) token: FlowToken,
    pub(crate) target_socket: Arc<UdpSocket>,
    pub(crate) flow_control: TargetFlowControl,
    pub(crate) carrier_writer: CarrierWriter,
    pub(crate) datagrams: Option<BoxedDatagramChannel>,
    pub(crate) event_tx: FlowEventSender,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) max_frame_size: usize,
    pub(crate) allow_stream_fallback: bool,
}

pub(crate) struct TargetWriterTask {
    pub(crate) identity: TargetFlowIdentity,
    pub(crate) target_writer: OwnedWriteHalf,
    pub(crate) commands: mpsc::Receiver<TargetCommand>,
    pub(crate) flow_control: TargetFlowControl,
    pub(crate) carrier_writer: CarrierWriter,
    pub(crate) event_tx: FlowEventSender,
    pub(crate) shutdown: SessionShutdown,
    pub(crate) write_timeout: Option<Duration>,
}

pub(crate) fn spawn_target_open(
    session_tasks: &mut SessionTasks,
    task: TargetOpenTask,
) -> SessionTaskHandle {
    session_tasks.spawn(SessionTaskKind::TcpOpen, async move {
        if task.shutdown.is_closed() || task.cancel.is_cancelled() {
            return;
        }
        let result = wait_for_open_task(
            connect_allowed_target(
                &task.target,
                &task.identity,
                &task.policy_set,
                &task.open_dial_limiter,
                &task.dns_limiter,
                task.target_connect_timeout,
                task.privacy_log,
            ),
            &task.shutdown,
            &task.cancel,
        )
        .await;
        if let Some(result) = result {
            if task.cancel.is_cancelled() {
                return;
            }
            send_flow_event_or_shutdown(
                &task.event_tx,
                FlowEvent::OpenCompleted {
                    flow_id: task.flow_id,
                    token: task.cancel.token,
                    target: task.target,
                    result,
                },
                &task.shutdown,
            )
            .await;
        }
    })
}

pub(crate) fn spawn_udp_open(
    session_tasks: &mut SessionTasks,
    task: UdpOpenTask,
) -> SessionTaskHandle {
    session_tasks.spawn(SessionTaskKind::UdpOpen, async move {
        if task.shutdown.is_closed() || task.cancel.is_cancelled() {
            return;
        }
        let result = wait_for_open_task(
            connect_allowed_udp_target(
                &task.target,
                &task.identity,
                &task.policy_set,
                &task.open_dial_limiter,
                &task.dns_limiter,
                task.target_connect_timeout,
                task.privacy_log,
            ),
            &task.shutdown,
            &task.cancel,
        )
        .await;
        if let Some(result) = result {
            if task.cancel.is_cancelled() {
                return;
            }
            send_flow_event_or_shutdown(
                &task.event_tx,
                FlowEvent::UdpOpenCompleted {
                    flow_id: task.flow_id,
                    token: task.cancel.token,
                    target: task.target,
                    result,
                },
                &task.shutdown,
            )
            .await;
        }
    })
}

pub(crate) async fn wait_for_open_task<F, T>(
    future: F,
    shutdown: &SessionShutdown,
    cancel: &OpenFlowCancel,
) -> Option<T>
where
    F: Future<Output = T>,
{
    if shutdown.is_closed() || cancel.is_cancelled() {
        return None;
    }
    tokio::select! {
        biased;
        () = shutdown.closed() => None,
        () = cancel.cancelled() => None,
        result = future => Some(result),
    }
}

pub(crate) fn spawn_target_reader(session_tasks: &mut SessionTasks, task: TargetReaderTask) {
    session_tasks.spawn(SessionTaskKind::TargetReader, async move {
        let flow_id = task.identity.flow_id;
        let flow_control = task.flow_control.clone();
        match relay_target_to_client(
            flow_id,
            task.target_reader,
            task.flow_control,
            &task.carrier_writer,
            &task.event_tx,
            &task.shutdown,
            task.data_frame_size,
            task.supports_padding,
        )
        .await
        {
            Err(TargetReadRelayError::TargetRead(err)) if !task.shutdown.is_closed() => {
                if flow_control.try_abort_for_error() {
                    warn!(event = "tcp.target.read.error", flow_id, error = %err);
                    let _ = send_flow_terminal_tcp_error(
                        &task.carrier_writer,
                        flow_id,
                        ErrorCode::TargetUnavailable,
                        &flow_control,
                    )
                    .await;
                    flow_control.finish_terminal_error();
                }
            }
            Err(TargetReadRelayError::CarrierWrite(err)) => {
                debug!(event = "tcp.carrier.write.error", flow_id, error = %err);
                flow_control.abort();
            }
            Ok(()) | Err(TargetReadRelayError::TargetRead(_)) => {}
        }
        send_flow_event_or_shutdown(
            &task.event_tx,
            FlowEvent::ReadClosed {
                flow_id,
                token: task.identity.token,
            },
            &task.shutdown,
        )
        .await;
    });
}

/// Starts the datagram receiver before the session loop when the carrier
/// exposes a datagram channel, so inbound datagrams reach the flow table
/// through the same event channel as `UDP_DATA` frames. The reliable control
/// channel still carries `UDP_OPEN`/`UDP_CLOSE`.
pub(crate) fn maybe_spawn_datagram_reader(
    session_tasks: &mut SessionTasks,
    datagrams: Option<&BoxedDatagramChannel>,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
) {
    if let Some(channel) = datagrams {
        spawn_datagram_reader(
            session_tasks,
            channel.clone(),
            event_tx.clone(),
            shutdown.clone(),
        );
    }
}

/// Receives inbound QUIC datagrams for the session and routes each to the flow
/// table via the shared flow-event channel, alongside `UDP_DATA` frames.
pub(crate) fn spawn_datagram_reader(
    session_tasks: &mut SessionTasks,
    channel: BoxedDatagramChannel,
    event_tx: FlowEventSender,
    shutdown: SessionShutdown,
) {
    session_tasks.spawn(SessionTaskKind::DatagramReader, async move {
        loop {
            if shutdown.is_closed() {
                return;
            }
            let datagram = tokio::select! {
                result = channel.recv() => match result {
                    Ok(datagram) => datagram,
                    Err(_) => return,
                },
                () = shutdown.closed() => return,
            };
            match datagram::decode(datagram) {
                Ok((flow_id, payload)) => {
                    if !is_client_initiated_flow_id(flow_id) {
                        debug!(event = "udp.datagram.invalid_flow_id", flow_id);
                        continue;
                    }
                    send_flow_event_or_shutdown(
                        &event_tx,
                        FlowEvent::InboundDatagram { flow_id, payload },
                        &shutdown,
                    )
                    .await;
                }
                Err(err) => {
                    debug!(event = "udp.datagram.decode_error", error = %err);
                }
            }
        }
    });
}

pub(crate) fn spawn_udp_reader(session_tasks: &mut SessionTasks, task: UdpReaderTask) {
    session_tasks.spawn(SessionTaskKind::UdpReader, async move {
        let flow_id = task.flow_id;
        let flow_control = task.flow_control.clone();
        match relay_udp_target_to_client(
            flow_id,
            task.target_socket,
            task.flow_control,
            &task.carrier_writer,
            task.datagrams.as_ref(),
            &task.event_tx,
            &task.shutdown,
            task.max_frame_size,
            task.allow_stream_fallback,
        )
        .await
        {
            Err(TargetReadRelayError::TargetRead(err)) if !task.shutdown.is_closed() => {
                if flow_control.try_abort_for_error() {
                    warn!(event = "udp.target.read.error", flow_id, error = %err);
                    let _ = send_flow_terminal_udp_error(
                        &task.carrier_writer,
                        flow_id,
                        ErrorCode::TargetUnavailable,
                        &flow_control,
                    )
                    .await;
                    flow_control.finish_terminal_error();
                }
            }
            Err(TargetReadRelayError::CarrierWrite(err)) => {
                debug!(event = "udp.carrier.write.error", flow_id, error = %err);
                flow_control.abort();
            }
            Ok(()) | Err(TargetReadRelayError::TargetRead(_)) => {}
        }
        send_flow_event_or_shutdown(
            &task.event_tx,
            FlowEvent::UdpReadClosed {
                flow_id,
                token: task.token,
            },
            &task.shutdown,
        )
        .await;
    });
}

pub(crate) fn spawn_target_writer(session_tasks: &mut SessionTasks, task: TargetWriterTask) {
    session_tasks.spawn(SessionTaskKind::TargetWriter, async move {
        let flow_id = task.identity.flow_id;
        let flow_control = task.flow_control.clone();
        match relay_client_to_target(
            task.target_writer,
            task.commands,
            task.flow_control,
            &task.event_tx,
            &task.shutdown,
            &task.carrier_writer.metrics,
            task.write_timeout,
        )
        .await
        {
            Err(err) if !task.shutdown.is_closed() && flow_control.try_abort_for_error() => {
                warn!(event = "tcp.target.write.error", flow_id, error = %err);
                let _ = send_flow_terminal_tcp_error(
                    &task.carrier_writer,
                    flow_id,
                    ErrorCode::TargetUnavailable,
                    &flow_control,
                )
                .await;
                flow_control.finish_terminal_error();
            }
            _ => {}
        }
        send_flow_event_or_shutdown(
            &task.event_tx,
            FlowEvent::WriteClosed {
                flow_id,
                token: task.identity.token,
            },
            &task.shutdown,
        )
        .await;
    });
}

pub(crate) fn spawn_half_close_timer(
    session_tasks: &mut SessionTasks,
    flow_id: u64,
    token: FlowToken,
    closed_side: HalfCloseSide,
    timeout: Duration,
    event_tx: FlowEventSender,
    shutdown: SessionShutdown,
) -> SessionTaskHandle {
    session_tasks.spawn(SessionTaskKind::HalfCloseTimer, async move {
        tokio::select! {
            () = tokio::time::sleep(timeout) => {
                send_flow_event_or_shutdown(
                    &event_tx,
                    FlowEvent::HalfCloseDrainExpired {
                        flow_id,
                        token,
                        closed_side,
                    },
                    &shutdown,
                )
                .await;
            }
            () = shutdown.closed() => {}
        }
    })
}

/// Half-closes the outbound target write half while tolerating `NotConnected`
/// (`ENOTCONN`), which macOS/BSD (and Linux after peer RST) return when the
/// target closed the connection before the server flushed FIN.
async fn shutdown_target_writer<W>(target_writer: &mut W) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    match target_writer.shutdown().await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
        Err(err) => Err(err),
    }
}

async fn write_target_command<W>(
    command: TargetCommand,
    target_writer: &mut W,
    flow_control: &TargetFlowControl,
    event_tx: &FlowEventSender,
    metrics: &ServerMetrics,
    write_timeout: Option<Duration>,
) -> Result<bool, AnyError>
where
    W: AsyncWrite + Unpin,
{
    match command {
        TargetCommand::Data(buffered_data) => {
            if flow_control.is_aborted() {
                return Ok(true);
            }
            let payload_len = buffered_data.payload().len();
            let write_fut = target_writer.write_all(buffered_data.payload());
            let write_result: Result<(), AnyError> = match write_timeout {
                Some(timeout) => {
                    tokio::select! {
                        res = write_fut => res.map_err(|e| -> AnyError { e.into() }),
                        () = flow_control.aborted() => return Ok(true),
                        () = tokio::time::sleep(timeout) => {
                            Err(io::Error::new(io::ErrorKind::TimedOut, "target write timed out").into())
                        }
                    }
                }
                None => {
                    tokio::select! {
                        res = write_fut => res.map_err(|e| -> AnyError { e.into() }),
                        () = flow_control.aborted() => return Ok(true),
                    }
                }
            };
            write_result?;
            metrics.record_relay_bytes(
                RelayProtocol::Tcp,
                RelayDirection::ClientToTarget,
                payload_len,
            );
            try_record_flow_activity(event_tx, FlowEvent::Activity);
            Ok(false)
        }
        TargetCommand::Close => {
            flow_control.close();
            shutdown_target_writer(target_writer).await?;
            Ok(true)
        }
    }
}

pub(crate) async fn relay_client_to_target(
    target_writer: OwnedWriteHalf,
    commands: mpsc::Receiver<TargetCommand>,
    flow_control: TargetFlowControl,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    metrics: &ServerMetrics,
    write_timeout: Option<Duration>,
) -> Result<(), AnyError> {
    relay_client_to_target_io(
        target_writer,
        commands,
        flow_control,
        event_tx,
        shutdown,
        metrics,
        write_timeout,
    )
    .await
}

pub(crate) async fn relay_client_to_target_io<W>(
    mut target_writer: W,
    mut commands: mpsc::Receiver<TargetCommand>,
    flow_control: TargetFlowControl,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    metrics: &ServerMetrics,
    write_timeout: Option<Duration>,
) -> Result<(), AnyError>
where
    W: AsyncWrite + Unpin,
{
    loop {
        if flow_control.is_aborted() {
            return Ok(());
        }
        let command = tokio::select! {
            biased;
            () = flow_control.aborted() => return Ok(()),
            command = commands.recv() => command,
            () = shutdown.closed() => {
                while let Ok(command) = commands.try_recv() {
                    if write_target_command(
                        command,
                        &mut target_writer,
                        &flow_control,
                        event_tx,
                        metrics,
                        write_timeout,
                    )
                    .await?
                    {
                        return Ok(());
                    }
                }
                if flow_control.is_closed() && !flow_control.is_aborted() {
                    shutdown_target_writer(&mut target_writer).await?;
                }
                return Ok(());
            }
        };
        let Some(command) = command else {
            break;
        };
        if write_target_command(
            command,
            &mut target_writer,
            &flow_control,
            event_tx,
            metrics,
            write_timeout,
        )
        .await?
        {
            return Ok(());
        }
    }
    if flow_control.is_closed() && !flow_control.is_aborted() {
        shutdown_target_writer(&mut target_writer).await?;
    }
    Ok(())
}

/// Ensures `EOF_CLOSE_SENDING -> EOF_CLOSE_SENT` runs even if the EOF close
/// write errors or its future is dropped/cancelled mid-await.
struct TargetReadEofCloseGuard<'a> {
    flow_control: &'a TargetFlowControl,
}

impl Drop for TargetReadEofCloseGuard<'_> {
    fn drop(&mut self) {
        self.flow_control.finish_target_read_eof_close();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_target_to_client(
    flow_id: u64,
    target_reader: OwnedReadHalf,
    flow_control: TargetFlowControl,
    carrier_writer: &CarrierWriter,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    data_frame_size: usize,
    supports_padding: bool,
) -> Result<(), TargetReadRelayError> {
    relay_target_to_client_io(
        flow_id,
        target_reader,
        flow_control,
        carrier_writer,
        event_tx,
        shutdown,
        data_frame_size,
        supports_padding,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_target_to_client_io<R: AsyncRead + Unpin>(
    flow_id: u64,
    mut target_reader: R,
    flow_control: TargetFlowControl,
    carrier_writer: &CarrierWriter,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    data_frame_size: usize,
    supports_padding: bool,
) -> Result<(), TargetReadRelayError> {
    let mut target_buf = vec![0_u8; data_frame_size].into_boxed_slice();
    let mut shaper = FlowShapingState::new(supports_padding);
    loop {
        if shutdown.is_closed() || flow_control.is_aborted() {
            return Ok(());
        }
        let read = tokio::select! {
            read = target_reader.read(target_buf.as_mut()) => {
                read.map_err(TargetReadRelayError::TargetRead)?
            }
            () = shutdown.closed() => return Ok(()),
            () = flow_control.aborted() => return Ok(()),
        };
        if shutdown.is_closed() || flow_control.is_aborted() {
            return Ok(());
        }
        if read == 0 {
            if flow_control.try_begin_target_read_eof_close() {
                let _eof_guard = TargetReadEofCloseGuard {
                    flow_control: &flow_control,
                };
                let _ =
                    send_flow_tcp_close(carrier_writer, flow_id, TCP_CLOSE_NORMAL, &flow_control)
                        .await
                        .map_err(TargetReadRelayError::CarrierWrite)?;
            }
            return Ok(());
        }
        let payload = Bytes::copy_from_slice(&target_buf[..read]);
        if shaper.is_active() {
            let batches = shaper
                .shape_tcp_data(flow_id, payload, data_frame_size, || {
                    rand::thread_rng().next_u64()
                })
                .map_err(|err| TargetReadRelayError::CarrierWrite(err.into()))?;
            for batch in batches {
                let batch_payload_bytes: usize = batch
                    .iter()
                    .filter(|frame| frame.header.frame_type == FrameType::TcpData)
                    .map(|frame| frame.payload.len())
                    .sum();
                if write_flow_frames_locked(carrier_writer, &batch, &flow_control)
                    .await
                    .map_err(TargetReadRelayError::CarrierWrite)?
                {
                    if batch_payload_bytes > 0 {
                        carrier_writer.metrics.record_relay_bytes(
                            RelayProtocol::Tcp,
                            RelayDirection::TargetToClient,
                            batch_payload_bytes,
                        );
                        try_record_flow_activity(event_tx, FlowEvent::Activity);
                    }
                } else {
                    return Ok(());
                }
            }
        } else if send_tcp_data(carrier_writer, flow_id, payload, &flow_control)
            .await
            .map_err(TargetReadRelayError::CarrierWrite)?
        {
            carrier_writer.metrics.record_relay_bytes(
                RelayProtocol::Tcp,
                RelayDirection::TargetToClient,
                read,
            );
            try_record_flow_activity(event_tx, FlowEvent::Activity);
        } else {
            return Ok(());
        }
    }
}

pub(crate) trait UdpTargetRecv {
    fn poll_recv_datagram(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
}

impl UdpTargetRecv for Arc<UdpSocket> {
    fn poll_recv_datagram(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut read_buf = ReadBuf::new(buf);
        std::task::ready!(UdpSocket::poll_recv(self, cx, &mut read_buf))?;
        Poll::Ready(Ok(read_buf.filled().len()))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_udp_target_to_client(
    flow_id: u64,
    target_socket: Arc<UdpSocket>,
    flow_control: TargetFlowControl,
    carrier_writer: &CarrierWriter,
    datagrams: Option<&BoxedDatagramChannel>,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    max_frame_size: usize,
    allow_stream_fallback: bool,
) -> Result<(), TargetReadRelayError> {
    relay_udp_target_to_client_io(
        flow_id,
        target_socket,
        flow_control,
        carrier_writer,
        datagrams,
        event_tx,
        shutdown,
        max_frame_size,
        allow_stream_fallback,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_udp_target_to_client_io<S: UdpTargetRecv>(
    flow_id: u64,
    target_socket: S,
    flow_control: TargetFlowControl,
    carrier_writer: &CarrierWriter,
    datagrams: Option<&BoxedDatagramChannel>,
    event_tx: &FlowEventSender,
    shutdown: &SessionShutdown,
    max_frame_size: usize,
    allow_stream_fallback: bool,
) -> Result<(), TargetReadRelayError> {
    let mut target_buf = vec![0_u8; UDP_TARGET_BUFFER_SIZE].into_boxed_slice();
    loop {
        if shutdown.is_closed() || flow_control.is_aborted() {
            return Ok(());
        }
        let read = tokio::select! {
            read = poll_fn(|cx| target_socket.poll_recv_datagram(cx, target_buf.as_mut())) => {
                read.map_err(TargetReadRelayError::TargetRead)?
            }
            () = shutdown.closed() => return Ok(()),
            () = flow_control.aborted() => return Ok(()),
        };
        if shutdown.is_closed() || flow_control.is_aborted() {
            return Ok(());
        }
        let payload = &target_buf[..read];
        match emit_udp_to_client(
            carrier_writer,
            datagrams,
            flow_id,
            payload,
            max_frame_size,
            allow_stream_fallback,
            &flow_control,
        )
        .await
        .map_err(TargetReadRelayError::CarrierWrite)?
        {
            UdpEmit::Sent => {
                carrier_writer.metrics.record_relay_bytes(
                    RelayProtocol::Udp,
                    RelayDirection::TargetToClient,
                    read,
                );
                try_record_flow_activity(event_tx, FlowEvent::UdpActivity(flow_id));
            }
            UdpEmit::DiscardedAborted => return Ok(()),
            UdpEmit::DroppedTooLarge => {
                warn!(
                    event = "udp.target.datagram.too_large",
                    flow_id,
                    payload_len = read,
                    max_payload_len = max_frame_size
                );
            }
            UdpEmit::DroppedFallbackDisabled => {
                debug!(
                    event = "udp.target.datagram.fallback_disabled",
                    flow_id,
                    payload_len = read
                );
            }
        }
    }
}
