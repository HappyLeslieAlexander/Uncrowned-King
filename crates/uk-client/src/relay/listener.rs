use std::{future::Future, io, sync::Arc, time::Duration};

#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[cfg(unix)]
use rand::RngCore;

use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::{JoinError, JoinSet},
    time,
};
use tracing::{debug, info, warn};

use super::context::{
    AnyError, ClientSessionTaskKind, ClientSessionTasks, ListenerAcceptBackoff, LocalSocksStream,
    ShutdownSignal, SocksAuthRateLimiter, checked_deadline_after, timeout, usize_limit,
    wait_for_shutdown_signal,
};
use super::session_manager::{ClientSessionManager, SocksConnectionRuntime};
use crate::{
    ClientReloadReceiver, ClientReloadRequest, config::ClientConfig, observability::ClientMetrics,
};

enum LocalSocksListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        _guard: UnixSocketGuard,
        display_path: String,
    },
}

#[cfg(unix)]
struct UnixSocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(unix)]
struct StagingDirGuard(PathBuf);

#[cfg(unix)]
impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl LocalSocksListener {
    fn describe(&self) -> io::Result<String> {
        match self {
            Self::Tcp(listener) => Ok(listener.local_addr()?.to_string()),
            #[cfg(unix)]
            Self::Unix { display_path, .. } => Ok(format!("unix://{display_path}")),
        }
    }

    async fn accept(&self) -> io::Result<(LocalSocksStream, String)> {
        match self {
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept().await?;
                Ok((LocalSocksStream::from(stream), peer.to_string()))
            }
            #[cfg(unix)]
            Self::Unix { listener, .. } => {
                let (stream, _addr) = listener.accept().await?;
                Ok((LocalSocksStream::from(stream), "unix-peer".to_owned()))
            }
        }
    }
}

#[cfg(unix)]
fn check_replaceable_unix_socket_path(path: &Path, owner_uid: u32) -> Result<(), AnyError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!("refusing to overwrite non-socket path {}", path.display()).into());
        }
        if meta.uid() != owner_uid {
            return Err(format!(
                "refusing to overwrite unix socket {} owned by uid {}",
                path.display(),
                meta.uid()
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_staging_dir(parent: &Path) -> Result<(StagingDirGuard, u32), AnyError> {
    let mut rng = rand::rngs::OsRng;
    for _ in 0..16 {
        let suffix = rng.next_u32();
        let candidate = parent.join(format!(".u{suffix:08x}"));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&candidate) {
            Ok(()) => {
                let guard = StagingDirGuard(candidate);
                let meta = fs::symlink_metadata(&guard.0).map_err(|err| {
                    format!(
                        "failed to stat staging directory {}: {err}",
                        guard.0.display()
                    )
                })?;
                if !meta.file_type().is_dir() {
                    return Err(
                        format!("staging path {} is not a directory", guard.0.display()).into(),
                    );
                }
                return Ok((guard, meta.uid()));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed to create 0700 staging directory under {}: {err}",
                    parent.display()
                )
                .into());
            }
        }
    }
    Err(format!(
        "failed to allocate unique 0700 staging directory under {}",
        parent.display()
    )
    .into())
}

/// Upper bound for binding a SOCKS5 TCP listener address during startup
/// (protecting callers that pass a non-numeric hostname against hung DNS).
const STARTUP_BIND_TIMEOUT: Duration = Duration::from_secs(10);

struct PreparedSocksRuntime {
    socks_handshake_timeout: Option<Duration>,
    shutdown_timeout: Option<Duration>,
    max_socks_connections: usize,
    keep_health_session: bool,
    metrics: Arc<ClientMetrics>,
    sessions: Arc<ClientSessionManager>,
    observability_shutdown_tx: watch::Sender<bool>,
    observability_task: Option<tokio::task::JoinHandle<()>>,
}

impl PreparedSocksRuntime {
    async fn prepare(config: ClientConfig) -> Result<Self, AnyError> {
        let socks_handshake_timeout = timeout(config.socks_handshake_timeout_seconds());
        let shutdown_timeout = timeout(config.shutdown_timeout_seconds());
        let max_socks_connections = usize_limit(config.max_socks_connections())?;
        let keep_health_session = config.keep_health_session();
        let metrics = Arc::new(ClientMetrics::default());
        let sessions = Arc::new(
            ClientSessionManager::from_validated_config(config, Arc::clone(&metrics)).await?,
        );
        let (observability_shutdown_tx, observability_shutdown_rx) = watch::channel(false);
        let initial_config = sessions.config.snapshot();
        let observability_task = start_observability(
            &initial_config.config,
            Arc::clone(&metrics),
            observability_shutdown_rx,
        )
        .await?;
        drop(initial_config);
        Ok(Self {
            socks_handshake_timeout,
            shutdown_timeout,
            max_socks_connections,
            keep_health_session,
            metrics,
            sessions,
            observability_shutdown_tx,
            observability_task,
        })
    }

    async fn abort_startup(self) {
        stop_observability(self.observability_shutdown_tx, self.observability_task).await;
    }

    #[cfg(test)]
    fn from_test_sessions(
        sessions: Arc<ClientSessionManager>,
        shutdown_timeout: Option<Duration>,
    ) -> Self {
        let (observability_shutdown_tx, _observability_shutdown_rx) = watch::channel(false);
        Self {
            socks_handshake_timeout: Some(Duration::from_secs(5)),
            shutdown_timeout,
            max_socks_connections: 64,
            keep_health_session: false,
            metrics: Arc::clone(&sessions.metrics),
            sessions,
            observability_shutdown_tx,
            observability_task: None,
        }
    }
}

#[cfg(unix)]
fn validate_unix_socket_path(path: &Path) -> Result<(), AnyError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err("unix socket path must name a file".into());
    }
    Ok(())
}

#[cfg(unix)]
fn bind_unix_socks_listener_with_identity(
    path: &Path,
) -> Result<(tokio::net::UnixListener, PathBuf, u64, u64), AnyError> {
    validate_unix_socket_path(path)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Stage the listening socket inside a freshly created 0700 owner-only
    // directory on the same filesystem so `bind()` + `chmod 0600` complete
    // before the socket is atomically exposed at `path` via `rename()`.
    let (staging_dir, owner_uid) = create_private_staging_dir(parent)?;
    check_replaceable_unix_socket_path(path, owner_uid)?;

    let staging_socket = staging_dir.0.join("s");
    let listener = tokio::net::UnixListener::bind(&staging_socket)
        .map_err(|err| format!("failed to bind unix socket {}: {err}", path.display()))?;
    fs::set_permissions(&staging_socket, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("failed to chmod 0600 unix socket {}: {err}", path.display()))?;
    let bound_meta = fs::symlink_metadata(&staging_socket)
        .map_err(|err| format!("failed to stat bound unix socket {}: {err}", path.display()))?;
    check_replaceable_unix_socket_path(path, owner_uid)?;
    fs::rename(&staging_socket, path).map_err(|err| {
        format!(
            "failed to publish unix socket {} atomically: {err}",
            path.display()
        )
    })?;
    drop(staging_dir);
    Ok((
        listener,
        path.to_path_buf(),
        bound_meta.dev(),
        bound_meta.ino(),
    ))
}

#[cfg(all(unix, test))]
pub(crate) fn bind_unix_socks_listener(
    path: &Path,
) -> Result<(tokio::net::UnixListener, PathBuf), AnyError> {
    let (listener, path, _, _) = bind_unix_socks_listener_with_identity(path)?;
    Ok((listener, path))
}

#[cfg(unix)]
pub(crate) async fn run_socks5_unix_listener_until_shutdown<F>(
    config: ClientConfig,
    path: PathBuf,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_unix_listener_until_shutdown_inner(config, path, None, shutdown).await
}

#[cfg(unix)]
pub(crate) async fn run_socks5_unix_listener_until_shutdown_with_reload<F>(
    config: ClientConfig,
    path: PathBuf,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_unix_listener_until_shutdown_inner(config, path, Some(reload_rx), shutdown).await
}

#[cfg(unix)]
async fn run_socks5_unix_listener_until_shutdown_inner<F>(
    config: ClientConfig,
    path: PathBuf,
    reload_rx: Option<ClientReloadReceiver>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    validate_unix_socket_path(&path)?;
    // Validate config/CA and bind observability BEFORE staging or atomically
    // replacing `path`, so a bad config or colliding observability port never
    // overwrites and deletes a live running daemon's Unix domain socket.
    let runtime = PreparedSocksRuntime::prepare(config).await?;
    let (listener, path, dev, ino) = match bind_unix_socks_listener_with_identity(&path) {
        Ok(bound) => bound,
        Err(err) => {
            runtime.abort_startup().await;
            return Err(err);
        }
    };
    let display_path = path.display().to_string();
    run_socks5_listener_prepared(
        runtime,
        LocalSocksListener::Unix {
            listener,
            _guard: UnixSocketGuard { path, dev, ino },
            display_path,
        },
        reload_rx,
        shutdown,
    )
    .await
}

pub(crate) async fn run_socks5_listener_until_shutdown<F>(
    config: ClientConfig,
    listen: String,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_listener_until_shutdown_inner(config, listen, None, shutdown).await
}

pub(crate) async fn run_socks5_listener_until_shutdown_with_reload<F>(
    config: ClientConfig,
    listen: String,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_listener_until_shutdown_inner(config, listen, Some(reload_rx), shutdown).await
}

async fn run_socks5_listener_until_shutdown_inner<F>(
    config: ClientConfig,
    listen: String,
    reload_rx: Option<ClientReloadReceiver>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    uk_proto::validate_host_port_endpoint("socks listen", &listen)?;
    // Validate config/CA and bind observability BEFORE opening the TCP SOCKS5
    // listener so invalid backing configs never briefly expose a listening port.
    let runtime = PreparedSocksRuntime::prepare(config).await?;
    let listener = match time::timeout(STARTUP_BIND_TIMEOUT, TcpListener::bind(&listen)).await {
        Ok(Ok(listener)) => listener,
        Ok(Err(err)) => {
            runtime.abort_startup().await;
            return Err(err.into());
        }
        Err(_) => {
            runtime.abort_startup().await;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out binding socks listen {listen}"),
            )
            .into());
        }
    };
    run_socks5_listener_prepared(
        runtime,
        LocalSocksListener::Tcp(listener),
        reload_rx,
        shutdown,
    )
    .await
}

pub(crate) async fn run_socks5_listener_on_until_shutdown<F>(
    config: ClientConfig,
    listener: TcpListener,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_listener_on_until_shutdown_inner(config, listener, None, shutdown).await
}

pub(crate) async fn run_socks5_listener_on_until_shutdown_with_reload<F>(
    config: ClientConfig,
    listener: TcpListener,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    run_socks5_listener_on_until_shutdown_inner(config, listener, Some(reload_rx), shutdown).await
}

pub(crate) async fn run_socks5_listener_on_until_shutdown_inner<F>(
    config: ClientConfig,
    listener: TcpListener,
    reload_rx: Option<ClientReloadReceiver>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let runtime = PreparedSocksRuntime::prepare(config).await?;
    run_socks5_listener_prepared(
        runtime,
        LocalSocksListener::Tcp(listener),
        reload_rx,
        shutdown,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn run_tcp_listener_with_sessions_for_test<F>(
    sessions: Arc<ClientSessionManager>,
    listener: TcpListener,
    shutdown_timeout: Option<Duration>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let runtime = PreparedSocksRuntime::from_test_sessions(sessions, shutdown_timeout);
    run_socks5_listener_prepared(runtime, LocalSocksListener::Tcp(listener), None, shutdown).await
}

#[cfg(all(unix, test))]
pub(crate) async fn run_unix_listener_with_sessions_for_test<F>(
    sessions: Arc<ClientSessionManager>,
    path: &Path,
    shutdown_timeout: Option<Duration>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let runtime = PreparedSocksRuntime::from_test_sessions(sessions, shutdown_timeout);
    let (listener, path, dev, ino) = match bind_unix_socks_listener_with_identity(path) {
        Ok(bound) => bound,
        Err(err) => {
            runtime.abort_startup().await;
            return Err(err);
        }
    };
    let display_path = path.display().to_string();
    run_socks5_listener_prepared(
        runtime,
        LocalSocksListener::Unix {
            listener,
            _guard: UnixSocketGuard { path, dev, ino },
            display_path,
        },
        None,
        shutdown,
    )
    .await
}

async fn run_socks5_listener_prepared<F>(
    runtime: PreparedSocksRuntime,
    listener: LocalSocksListener,
    reload_rx: Option<ClientReloadReceiver>,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    let listen = match listener.describe() {
        Ok(listen) => listen,
        Err(err) => {
            runtime.abort_startup().await;
            return Err(err.into());
        }
    };
    let PreparedSocksRuntime {
        socks_handshake_timeout,
        shutdown_timeout,
        max_socks_connections,
        keep_health_session,
        metrics,
        sessions,
        observability_shutdown_tx,
        observability_task,
    } = runtime;
    let connection_runtime = SocksConnectionRuntime {
        sessions: Arc::clone(&sessions),
        metrics: Arc::clone(&metrics),
        connection_slots: Arc::new(Semaphore::new(max_socks_connections)),
        auth_limiter: Arc::new(SocksAuthRateLimiter::default()),
        handshake_timeout: socks_handshake_timeout,
        max_connections: max_socks_connections,
    };
    info!(event = "socks5.listen", listen = %listen);

    let (shutdown_tx, _shutdown_rx) = watch::channel(ShutdownSignal::Running);
    let maintainer = keep_health_session.then(|| {
        let sessions = Arc::clone(&sessions);
        let shutdown_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            sessions.maintain_health_session(shutdown_rx).await;
        })
    });
    // Run config reloads in a dedicated task racing shutdown (mirroring
    // `uk-server`'s `reload_task`) so a stalled CA filesystem cannot block new
    // SOCKS5 `accept()` calls or delay `SIGTERM` handling.
    let reload_task = reload_rx.map(|reload_rx| {
        let reload_sessions = Arc::clone(&sessions);
        spawn_reload_task_with_handler(reload_rx, shutdown_tx.subscribe(), move |request| {
            let sessions = Arc::clone(&reload_sessions);
            async move {
                handle_reload_request(&sessions, request).await;
            }
        })
    });
    metrics.set_ready(true);
    let mut connections = JoinSet::new();
    let mut accept_backoff = ListenerAcceptBackoff::default();
    tokio::pin!(shutdown);

    let shutdown_deadline = loop {
        tokio::select! {
            () = &mut shutdown => {
                info!(event = "socks5.shutdown");
                // One shared shutdown deadline governs SOCKS task drain,
                // in-flight flow teardown, live/draining session teardown, and
                // background reapers so shutdown cannot multiply
                // `shutdown_timeout` across sequential phases.
                break checked_deadline_after(shutdown_timeout);
            }
            accepted = listener.accept() => {
                let (local, peer) = match accepted {
                    Ok(connection) => {
                        accept_backoff.reset();
                        connection
                    }
                    Err(err) => {
                        let retry_delay = accept_backoff.next_delay();
                        warn!(
                            event = "socks5.accept.error",
                            error = %err,
                            retry_delay_ms = retry_delay.as_millis()
                        );
                        time::sleep(retry_delay).await;
                        continue;
                    }
                };
                connection_runtime
                    .spawn_accepted(
                        &mut connections,
                        local,
                        peer,
                        shutdown_tx.subscribe(),
                    )
                    .await;
            }
            joined = connections.join_next(), if !connections.is_empty() => {
                log_socks_task_result(joined);
                reap_completed_socks_tasks(&mut connections);
            }
        }
    };

    // Release the listening socket (and unlink our own `(dev, ino)`-verified
    // Unix socket path, if any) immediately upon exiting the accept loop —
    // BEFORE marking `/readyz` unready or broadcasting shutdown — so observing
    // `ready == 0` establishes a strict cross-thread happens-before guarantee
    // that new local clients already fail fast (`ECONNREFUSED`/`ENOENT`)
    // instead of hanging in the unserviced kernel listen backlog.
    // Already-accepted streams and UDP association sockets remain unaffected.
    drop(listener);
    metrics.set_ready(false);
    let _ = shutdown_tx.send(ShutdownSignal::ShuttingDown(shutdown_deadline));

    drain_socks_tasks_until(&mut connections, shutdown_deadline).await;
    // Stop and join background tasks before `sessions.shutdown_until()` so
    // neither reloads nor health maintenance can mutate pool/reaper state
    // concurrently with teardown.
    stop_background_task(reload_task).await;
    stop_background_task(maintainer).await;
    sessions.shutdown_until(shutdown_deadline).await;
    stop_observability(observability_shutdown_tx, observability_task).await;

    Ok(())
}

async fn stop_background_task(task: Option<tokio::task::JoinHandle<()>>) {
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
}

pub(crate) async fn start_observability(
    config: &ClientConfig,
    metrics: Arc<ClientMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Option<tokio::task::JoinHandle<()>>, AnyError> {
    let Some(listen) = &config.observability_listen else {
        return Ok(None);
    };
    // Bind the resolved — wildcard-checked — addresses rather than the raw
    // string: resolver semantics accept numeric forms ("0:9090") the static
    // validator cannot see, and those bind 0.0.0.0.
    let addrs = uk_proto::resolve_startup_observability_bind(listen.clone()).await?;
    let listener = TcpListener::bind(addrs.as_slice()).await?;
    Ok(Some(tokio::spawn(crate::observability::serve(
        listener,
        metrics,
        shutdown_rx,
    ))))
}

pub(crate) async fn stop_observability(
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
) {
    let _ = shutdown_tx.send(true);
    if let Some(task) = task {
        if let Err(err) = task.await {
            warn!(event = "client.observability.task_error", error = %err);
        }
    }
}

pub(crate) fn spawn_reload_task_with_handler<F, Fut>(
    mut reload_rx: ClientReloadReceiver,
    mut shutdown_rx: watch::Receiver<ShutdownSignal>,
    mut handler: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(ClientReloadRequest) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        loop {
            if shutdown_rx.borrow().is_shutting_down() || shutdown_rx.has_changed().is_err() {
                break;
            }
            let request = tokio::select! {
                biased;
                _ = wait_for_shutdown_signal(&mut shutdown_rx) => break,
                maybe_request = reload_rx.rx.recv() => {
                    let Some(request) = maybe_request else {
                        debug!(event = "client.config.reload_channel_closed");
                        break;
                    };
                    request
                }
            };
            tokio::select! {
                biased;
                _ = wait_for_shutdown_signal(&mut shutdown_rx) => break,
                () = handler(request) => {}
            }
        }
    })
}

pub(crate) async fn handle_reload_request(
    sessions: &ClientSessionManager,
    request: ClientReloadRequest,
) {
    let result = match request.config {
        Ok(config) => sessions.reload(config).await,
        Err(reason) => {
            sessions.record_reload_failure();
            Err(reason.into())
        }
    };
    match &result {
        Ok(generation) => info!(
            event = "client.config.reload_success",
            config_generation = generation
        ),
        Err(err) => warn!(event = "client.config.reload_failure", error = %err),
    }
    let _ = request.response.send(result.map_err(|err| err.to_string()));
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn drain_socks_tasks(
    connections: &mut JoinSet<()>,
    shutdown_timeout: Option<Duration>,
) {
    let deadline = checked_deadline_after(shutdown_timeout);
    drain_socks_tasks_until(connections, deadline).await;
}

pub(crate) async fn drain_socks_tasks_until(
    connections: &mut JoinSet<()>,
    deadline: Option<time::Instant>,
) {
    if connections.is_empty() {
        return;
    }
    if let Some(deadline) = deadline {
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        let timed_out = if remaining.is_zero() {
            true
        } else {
            time::timeout(remaining, join_socks_tasks(connections))
                .await
                .is_err()
        };
        if timed_out {
            warn!(
                event = "socks5.shutdown.timeout",
                remaining_connections = connections.len(),
                timeout_seconds = remaining.as_secs()
            );
            connections.abort_all();
            join_socks_tasks(connections).await;
        }
    } else {
        join_socks_tasks(connections).await;
    }
}

pub(crate) async fn drain_client_session_tasks(
    tasks: &mut ClientSessionTasks,
    shutdown_timeout: Option<Duration>,
) {
    if tasks.is_empty() {
        return;
    }
    if let Some(timeout) = shutdown_timeout {
        let timed_out = if timeout.is_zero() {
            true
        } else {
            time::timeout(timeout, tasks.join_all()).await.is_err()
        };
        if timed_out {
            warn!(
                event = "client.session.task_shutdown.timeout",
                remaining_tasks = tasks.len(),
                timeout_seconds = timeout.as_secs()
            );
            tasks.abort_all();
            tasks.join_all().await;
        }
    } else {
        tasks.join_all().await;
    }
}

pub(crate) fn log_client_session_task_error(kind: Option<ClientSessionTaskKind>, err: &JoinError) {
    if err.is_cancelled() {
        debug!(event = "client.session.task.cancelled", kind = ?kind, error = %err);
    } else {
        warn!(event = "client.session.task.error", kind = ?kind, error = %err);
    }
}

pub(crate) async fn join_socks_tasks(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.join_next().await {
        log_socks_task_result(Some(joined));
    }
}

pub(crate) fn reap_completed_socks_tasks(connections: &mut JoinSet<()>) {
    while let Some(joined) = connections.try_join_next() {
        log_socks_task_result(Some(joined));
    }
}

pub(crate) fn log_socks_task_result(result: Option<Result<(), tokio::task::JoinError>>) {
    if let Some(Err(err)) = result {
        warn!(event = "socks5.connection.task_error", error = %err);
    }
}

pub(crate) fn is_clean_socks_disconnect(error: &AnyError) -> bool {
    error
        .as_ref()
        .downcast_ref::<io::Error>()
        .is_some_and(|error| {
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected
            )
        })
}
