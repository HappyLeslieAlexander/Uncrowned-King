//! Uncrowned King client binary.

use std::net::SocketAddr;

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;
use uk_client::{
    AnyError, ClientReloadError, ClientReloadHandle, check_config, client_reload_channel,
    config::ClientConfig, run_handshake, run_socks5_listener_on_until_shutdown_with_reload,
};
use uk_proto::validate_host_port_endpoint;

/// UK client command line.
#[derive(Debug, Parser)]
#[command(name = "uk-client", version, about = "Uncrowned King client")]
struct Args {
    /// Path to client TOML config.
    #[arg(long, global = true)]
    config: Option<String>,
    /// Log output format.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    /// Require `[stealth]` mode to be configured and refuse plaintext `uk/1` startup or reload.
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    require_stealth: bool,
    /// Client subcommand.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// Client mode.
#[derive(Debug, Subcommand)]
enum Command {
    /// Validate config and TLS trust files without connecting.
    ConfigCheck,
    /// Connect to the server and complete UK authentication.
    Handshake,
    /// Start a local SOCKS5 listener.
    Socks5 {
        /// Local TCP listen address (ignored when `--unix-socket` is set).
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: String,
        /// Bind the SOCKS5 listener to a `0600` Unix domain socket instead of a
        /// local TCP port (Unix only; avoids exposing any local TCP port).
        #[arg(long, conflicts_with = "allow_non_loopback")]
        unix_socket: Option<std::path::PathBuf>,
        /// Explicitly allow an unauthenticated SOCKS listener outside loopback.
        #[arg(long, action = ArgAction::SetTrue)]
        allow_non_loopback: bool,
    },
}

fn main() -> Result<(), AnyError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

async fn run() -> Result<(), AnyError> {
    let args = Args::parse();
    init_tracing(args.log_format);
    let config_path = config_path(&args)?.to_owned();
    let path = config_path.clone();
    let config = uk_proto::local_file::startup_io(move || ClientConfig::load(&path)).await?;
    ensure_require_stealth(args.require_stealth, &config)?;
    match args.command {
        Command::ConfigCheck => {
            uk_proto::local_file::startup_io(move || check_config(&config)).await?;
            println!("uk-client config ok");
        }
        Command::Handshake => {
            run_handshake(config).await?;
            println!("uk-client handshake ok");
        }
        Command::Socks5 {
            listen,
            unix_socket,
            allow_non_loopback,
        } => {
            if let Some(socket_path) = unix_socket {
                #[cfg(unix)]
                {
                    let (reload_handle, reload_rx) = client_reload_channel();
                    Box::pin(
                        uk_client::run_socks5_unix_listener_until_shutdown_with_reload(
                            config,
                            socket_path,
                            reload_rx,
                            shutdown_signal(config_path, reload_handle, args.require_stealth),
                        ),
                    )
                    .await?;
                    return Ok(());
                }
                #[cfg(not(unix))]
                {
                    let _ = socket_path;
                    return Err("--unix-socket is only supported on Unix platforms".into());
                }
            }
            let listener =
                prepare_socks5_tcp_listener(&config, &listen, allow_non_loopback).await?;
            let (reload_handle, reload_rx) = client_reload_channel();
            Box::pin(run_socks5_listener_on_until_shutdown_with_reload(
                config,
                listener,
                reload_rx,
                shutdown_signal(config_path, reload_handle, args.require_stealth),
            ))
            .await?;
        }
    }
    Ok(())
}

/// Validates config, resolves `--listen` with a bounded startup timeout, checks
/// exposure scope on every resolved address, and binds the local SOCKS5 TCP
/// listener.
async fn prepare_socks5_tcp_listener(
    config: &ClientConfig,
    listen: &str,
    allow_non_loopback: bool,
) -> Result<TcpListener, AnyError> {
    validate_host_port_endpoint("socks listen", listen)?;
    // Validate config & TLS trust material before resolving or binding a local
    // TCP port so an invalid config never briefly exposes an unauthenticated
    // SOCKS5 socket.
    let config_for_check = config.clone();
    uk_proto::local_file::startup_io(move || check_config(&config_for_check)).await?;
    // Resolve before the socket exists and validate every address the
    // name maps to: binding first and validating after would briefly
    // expose an unauthenticated SOCKS5 listener the operator did not
    // approve. Binding the resolved address (not the name) also
    // removes the resolution gap between this check and the bind.
    let resolved = resolve_socks_listen(listen).await?;
    for addr in &resolved {
        validate_socks_listener_scope(*addr, allow_non_loopback)?;
    }
    let listener = bind_socks_listener(&resolved).await?;
    let bound = listener.local_addr()?;
    validate_socks_listener_scope(bound, allow_non_loopback)?;
    if allow_non_loopback && !bound.ip().is_loopback() {
        warn!(event = "socks5.non_loopback_allowed", listen = %bound);
    }
    Ok(listener)
}

/// Startup DNS resolution timeout for `--listen` hostnames (matches `startup_io`).
const SOCKS_LISTEN_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Resolves a validated `--listen` `host:port` string into concrete socket
/// addresses under `startup_io`'s 10s startup timeout.
async fn resolve_socks_listen(listen: &str) -> Result<Vec<SocketAddr>, AnyError> {
    resolve_socks_listen_with(listen, SOCKS_LISTEN_RESOLVE_TIMEOUT, |host_port| {
        use std::net::ToSocketAddrs;
        let addrs: Vec<SocketAddr> = host_port
            .to_socket_addrs()
            .map_err(|err| -> AnyError {
                format!("failed to resolve socks listen {host_port}: {err}").into()
            })?
            .collect();
        Ok(addrs)
    })
    .await
}

async fn resolve_socks_listen_with<F>(
    listen: &str,
    resolve_timeout: std::time::Duration,
    resolver: F,
) -> Result<Vec<SocketAddr>, AnyError>
where
    F: FnOnce(&str) -> Result<Vec<SocketAddr>, AnyError> + Send + 'static,
{
    if let Ok(addr) = listen.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    let listen_owned = listen.to_owned();
    let addrs = tokio::time::timeout(
        resolve_timeout,
        uk_proto::local_file::startup_io(move || resolver(&listen_owned)),
    )
    .await
    .map_err(|_| -> AnyError {
        format!("timed out resolving socks listen {listen} after {resolve_timeout:?}").into()
    })?
    .map_err(|err| -> AnyError {
        if err
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::TimedOut)
        {
            format!("timed out resolving socks listen {listen}: {err}").into()
        } else {
            err
        }
    })?;
    if addrs.is_empty() {
        return Err(format!("socks listen {listen} resolved to no addresses").into());
    }
    Ok(addrs)
}

/// Attempts to bind a TCP listener across candidate addresses, returning the
/// first successful listener. If all candidates fail, returns an aggregated error.
async fn bind_socks_listener(candidates: &[SocketAddr]) -> Result<TcpListener, AnyError> {
    if candidates.is_empty() {
        return Err("socks listen resolved to no addresses".into());
    }
    let mut errors = Vec::with_capacity(candidates.len());
    for &addr in candidates {
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(err) => {
                debug!(event = "socks5.bind_candidate_failed", candidate = %addr, error = %err);
                errors.push((addr, err));
            }
        }
    }
    if errors.len() == 1 {
        let (addr, err) = &errors[0];
        Err(format!("failed to bind socks listener on {addr}: {err}").into())
    } else {
        let aggregated = errors
            .iter()
            .map(|(addr, err)| format!("{addr}: {err}"))
            .collect::<Vec<_>>()
            .join("; ");
        Err(
            format!("failed to bind socks listener on any candidate address: [{aggregated}]")
                .into(),
        )
    }
}

fn validate_socks_listener_scope(
    listen: SocketAddr,
    allow_non_loopback: bool,
) -> Result<(), AnyError> {
    if listen.ip().is_loopback() || allow_non_loopback {
        Ok(())
    } else {
        Err(format!(
            "refusing unauthenticated SOCKS5 listener on {listen}; use --allow-non-loopback to acknowledge the exposure"
        )
        .into())
    }
}

fn config_path(args: &Args) -> Result<&str, AnyError> {
    args.config
        .as_deref()
        .ok_or_else(|| "--config is required".into())
}

fn ensure_require_stealth(require_stealth: bool, config: &ClientConfig) -> Result<(), AnyError> {
    if require_stealth && !config.stealth_enabled() {
        return Err("--require-stealth is set, but [stealth] is not configured".into());
    }
    Ok(())
}

fn init_tracing(log_format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match log_format {
        LogFormat::Text => tracing_subscriber::fmt().with_env_filter(filter).init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init(),
    }
}

async fn shutdown_signal(
    config_path: String,
    reload_handle: ClientReloadHandle,
    require_stealth: bool,
) {
    #[cfg(unix)]
    {
        let terminate =
            install_unix_signal("SIGTERM", tokio::signal::unix::SignalKind::terminate());
        let hangup = install_unix_signal("SIGHUP", tokio::signal::unix::SignalKind::hangup());
        let ctrl_c = wait_for_ctrl_c();
        drive_unix_signal_loop(ctrl_c, terminate, hangup, move || {
            let path = config_path.clone();
            let handle = reload_handle.clone();
            tokio::spawn(async move { queue_config_reload(&path, &handle, require_stealth).await })
        })
        .await;
    }

    #[cfg(not(unix))]
    {
        let _ = (config_path, reload_handle, require_stealth);
        wait_for_ctrl_c().await;
    }
}

#[cfg(unix)]
trait UnixSignalStream {
    async fn next_signal(&mut self) -> bool;
}

#[cfg(unix)]
impl UnixSignalStream for Option<tokio::signal::unix::Signal> {
    async fn next_signal(&mut self) -> bool {
        receive_optional_unix_signal(self).await
    }
}

#[cfg(unix)]
async fn drive_unix_signal_loop<FCtrl, TTerm, THup, FSpawn>(
    ctrl_c: FCtrl,
    mut terminate: TTerm,
    mut hangup: THup,
    mut spawn_reload: FSpawn,
) where
    FCtrl: std::future::Future<Output = ()>,
    TTerm: UnixSignalStream,
    THup: UnixSignalStream,
    FSpawn: FnMut() -> tokio::task::JoinHandle<bool>,
{
    tokio::pin!(ctrl_c);
    let mut term_enabled = true;
    let mut hup_enabled = true;
    let mut active_reload: Option<tokio::task::JoinHandle<bool>> = None;
    let mut pending_reload = false;

    loop {
        tokio::select! {
            () = &mut ctrl_c => {
                if let Some(task) = active_reload.take() {
                    task.abort();
                }
                break;
            }
            received = terminate.next_signal(), if term_enabled => {
                if received {
                    if let Some(task) = active_reload.take() {
                        task.abort();
                    }
                    break;
                }
                term_enabled = false;
            }
            received = hangup.next_signal(), if hup_enabled => {
                if !received {
                    hup_enabled = false;
                    continue;
                }
                if active_reload.is_some() {
                    pending_reload = true;
                } else {
                    active_reload = Some(spawn_reload());
                }
            }
            finished = wait_active_reload(&mut active_reload), if active_reload.is_some() => {
                active_reload = None;
                if !finished {
                    break;
                }
                if pending_reload {
                    pending_reload = false;
                    active_reload = Some(spawn_reload());
                }
            }
        }
    }
}

#[cfg(unix)]
async fn wait_active_reload(active: &mut Option<tokio::task::JoinHandle<bool>>) -> bool {
    match active {
        Some(handle) => match handle.await {
            Ok(keep_running) => keep_running,
            Err(err) => {
                warn!(event = "client.config.reload_join_error", error = %err);
                true
            }
        },
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
fn install_unix_signal(
    name: &'static str,
    kind: tokio::signal::unix::SignalKind,
) -> Option<tokio::signal::unix::Signal> {
    match tokio::signal::unix::signal(kind) {
        Ok(signal) => Some(signal),
        Err(err) => {
            warn!(event = "client.signal.install_error", signal = name, error = %err);
            None
        }
    }
}

#[cfg(unix)]
async fn receive_optional_unix_signal(signal: &mut Option<tokio::signal::unix::Signal>) -> bool {
    match signal {
        Some(signal) => signal.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
const CONFIG_RELOAD_LOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Hard cap on concurrent blocking `ClientConfig::load` threads so repeated
/// `SIGHUP` signals against a hung config filesystem cannot leak unbounded OS
/// threads into Tokio's blocking pool.
#[cfg(unix)]
const MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS: usize = 2;

#[cfg(unix)]
static CONFIG_RELOAD_LOAD_PERMITS: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(
            MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
        ))
    });

#[cfg(unix)]
async fn queue_config_reload(
    config_path: &str,
    reload_handle: &ClientReloadHandle,
    require_stealth: bool,
) -> bool {
    let load_path = config_path.to_owned();
    queue_config_reload_with_loader_and_permits(
        move || ClientConfig::load(&load_path),
        CONFIG_RELOAD_LOAD_TIMEOUT,
        reload_handle,
        require_stealth,
        &CONFIG_RELOAD_LOAD_PERMITS,
    )
    .await
}

#[cfg(all(unix, test))]
async fn queue_config_reload_with_loader<F>(
    loader: F,
    load_timeout: std::time::Duration,
    reload_handle: &ClientReloadHandle,
    require_stealth: bool,
) -> bool
where
    F: FnOnce() -> Result<ClientConfig, AnyError> + Send + 'static,
{
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(
        MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
    ));
    queue_config_reload_with_loader_and_permits(
        loader,
        load_timeout,
        reload_handle,
        require_stealth,
        &permits,
    )
    .await
}

#[cfg(unix)]
async fn queue_config_reload_with_loader_and_permits<F>(
    loader: F,
    load_timeout: std::time::Duration,
    reload_handle: &ClientReloadHandle,
    require_stealth: bool,
    load_permits: &std::sync::Arc<tokio::sync::Semaphore>,
) -> bool
where
    F: FnOnce() -> Result<ClientConfig, AnyError> + Send + 'static,
{
    let Ok(load_permit) = std::sync::Arc::clone(load_permits).try_acquire_owned() else {
        let reason = "too many blocking config reload reads already in flight".to_owned();
        warn!(
            event = "client.config.reload_load_saturated",
            max_in_flight = MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
            "rejecting SIGHUP config reload: previous blocking config loads are still hung"
        );
        return !matches!(
            reload_handle.report_load_failure(reason).await,
            Err(ClientReloadError::ClientStopped)
        );
    };
    let load_result = tokio::time::timeout(
        load_timeout,
        tokio::task::spawn_blocking(move || {
            let _permit = load_permit;
            loader()
        }),
    )
    .await;
    let config = match load_result {
        Ok(Ok(Ok(config))) => config,
        Ok(Ok(Err(err))) => {
            warn!(event = "client.config.reload_load_failure", error = %err);
            return !matches!(
                reload_handle.report_load_failure(err.to_string()).await,
                Err(ClientReloadError::ClientStopped)
            );
        }
        Ok(Err(err)) => {
            warn!(event = "client.config.reload_task_failure", error = %err);
            return !matches!(
                reload_handle.report_load_failure(err.to_string()).await,
                Err(ClientReloadError::ClientStopped)
            );
        }
        Err(_) => {
            let reason = format!(
                "config reload disk read timed out after {}s (stalled filesystem?)",
                load_timeout.as_secs()
            );
            warn!(event = "client.config.reload_load_timeout", error = %reason);
            return !matches!(
                reload_handle.report_load_failure(reason).await,
                Err(ClientReloadError::ClientStopped)
            );
        }
    };
    if let Err(err) = ensure_require_stealth(require_stealth, &config) {
        warn!(
            event = "client.config.reload_require_stealth_rejected",
            error = %err
        );
        return !matches!(
            reload_handle.report_load_failure(err.to_string()).await,
            Err(ClientReloadError::ClientStopped)
        );
    }
    match reload_handle.reload(config).await {
        Ok(generation) => {
            info!(
                event = "client.config.reload_applied",
                config_generation = generation
            );
            true
        }
        Err(ClientReloadError::Rejected(reason)) => {
            warn!(event = "client.config.reload_rejected", error = %reason);
            true
        }
        Err(ClientReloadError::ClientStopped) => false,
    }
}

async fn wait_for_ctrl_c() {
    wait_for_ctrl_c_result(tokio::signal::ctrl_c()).await;
}

async fn wait_for_ctrl_c_result<F>(ctrl_c: F)
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    if let Err(err) = ctrl_c.await {
        warn!(event = "client.signal.ctrl_c_error", error = %err);
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_definition_is_valid() {
        Args::command().debug_assert();
    }

    #[test]
    fn parses_config_before_subcommand() {
        let args =
            Args::try_parse_from(["uk-client", "--config", "client.toml", "config-check"]).unwrap();

        assert_eq!(args.config.as_deref(), Some("client.toml"));
        assert!(matches!(args.command, Command::ConfigCheck));
    }

    #[test]
    fn parses_config_after_subcommand() {
        let args =
            Args::try_parse_from(["uk-client", "config-check", "--config", "client.toml"]).unwrap();

        assert_eq!(args.config.as_deref(), Some("client.toml"));
        assert!(matches!(args.command, Command::ConfigCheck));
    }

    #[test]
    fn parses_json_log_format_after_subcommand() {
        let args = Args::try_parse_from([
            "uk-client",
            "config-check",
            "--config",
            "client.toml",
            "--log-format",
            "json",
        ])
        .unwrap();

        assert_eq!(args.log_format, LogFormat::Json);
    }

    #[test]
    fn rejects_missing_config_path() {
        let args = Args::try_parse_from(["uk-client", "config-check"]).unwrap();

        assert!(config_path(&args).is_err());
    }

    #[test]
    fn socks5_defaults_to_loopback_without_exposure_override() {
        let args =
            Args::try_parse_from(["uk-client", "--config", "client.toml", "socks5"]).unwrap();

        assert!(matches!(
            args.command,
            Command::Socks5 {
                ref listen,
                unix_socket: None,
                allow_non_loopback: false
            } if listen == "127.0.0.1:1080"
        ));
    }

    #[test]
    fn parses_unix_socket_option() {
        let args = Args::try_parse_from([
            "uk-client",
            "--config",
            "client.toml",
            "socks5",
            "--unix-socket",
            "/tmp/uk.sock",
        ])
        .unwrap();

        assert!(matches!(
            args.command,
            Command::Socks5 {
                unix_socket: Some(ref path),
                allow_non_loopback: false,
                ..
            } if path == std::path::Path::new("/tmp/uk.sock")
        ));
    }

    #[test]
    fn parses_non_loopback_exposure_override() {
        let args = Args::try_parse_from([
            "uk-client",
            "--config",
            "client.toml",
            "socks5",
            "--listen",
            "0.0.0.0:1080",
            "--allow-non-loopback",
        ])
        .unwrap();

        assert!(matches!(
            args.command,
            Command::Socks5 {
                ref listen,
                unix_socket: None,
                allow_non_loopback: true
            } if listen == "0.0.0.0:1080"
        ));
    }

    #[test]
    fn rejects_non_loopback_listener_without_override() {
        let listen = SocketAddr::from(([0, 0, 0, 0], 1080));

        let error = validate_socks_listener_scope(listen, false).unwrap_err();

        assert!(error.to_string().contains("--allow-non-loopback"));
    }

    #[test]
    fn accepts_loopback_and_explicit_non_loopback_listener() {
        let loopback = SocketAddr::from(([127, 0, 0, 1], 1080));
        let non_loopback = SocketAddr::from(([0, 0, 0, 0], 1080));

        assert!(validate_socks_listener_scope(loopback, false).is_ok());
        assert!(validate_socks_listener_scope(non_loopback, true).is_ok());
    }

    #[tokio::test]
    async fn bind_socks_listener_succeeds_on_single_candidate() {
        let free_candidate = SocketAddr::from(([127, 0, 0, 1], 0));
        let listener = bind_socks_listener(&[free_candidate]).await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_loopback());
    }

    #[tokio::test]
    async fn bind_socks_listener_falls_back_when_first_candidate_fails() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let free_candidate = SocketAddr::from(([127, 0, 0, 1], 0));

        let listener = bind_socks_listener(&[occupied_addr, free_candidate])
            .await
            .expect("should fall back to second candidate");

        let bound_addr = listener.local_addr().unwrap();
        assert_ne!(bound_addr, occupied_addr);
        assert!(bound_addr.ip().is_loopback());
        drop(occupied);
    }

    #[tokio::test]
    async fn bind_socks_listener_aggregates_all_errors_when_all_fail() {
        let occupied1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = occupied1.local_addr().unwrap();
        let addr2 = occupied2.local_addr().unwrap();

        let err = bind_socks_listener(&[addr1, addr2])
            .await
            .expect_err("all occupied candidates must fail");

        let err_msg = err.to_string();
        assert!(err_msg.contains("failed to bind socks listener on any candidate address"));
        assert!(err_msg.contains(&addr1.to_string()));
        assert!(err_msg.contains(&addr2.to_string()));

        drop(occupied1);
        drop(occupied2);
    }

    #[tokio::test]
    async fn bind_socks_listener_fails_on_empty_candidates() {
        let err = bind_socks_listener(&[])
            .await
            .expect_err("empty candidates must fail");
        assert!(err.to_string().contains("no addresses"));
    }

    #[test]
    fn parses_require_stealth_globally_before_and_after_subcommands() {
        let omitted =
            Args::try_parse_from(["uk-client", "--config", "client.toml", "config-check"]).unwrap();
        assert!(!omitted.require_stealth);

        for argv in [
            [
                "uk-client",
                "--require-stealth",
                "--config",
                "client.toml",
                "config-check",
            ]
            .as_slice(),
            &[
                "uk-client",
                "config-check",
                "--require-stealth",
                "--config",
                "client.toml",
            ],
            &[
                "uk-client",
                "--require-stealth",
                "handshake",
                "--config",
                "client.toml",
            ],
            &[
                "uk-client",
                "handshake",
                "--require-stealth",
                "--config",
                "client.toml",
            ],
            &[
                "uk-client",
                "--require-stealth",
                "socks5",
                "--config",
                "client.toml",
            ],
            &[
                "uk-client",
                "socks5",
                "--require-stealth",
                "--config",
                "client.toml",
                "--unix-socket",
                "/tmp/uk.sock",
            ],
        ] {
            let parsed = Args::try_parse_from(argv).unwrap();
            assert!(parsed.require_stealth, "failed for {argv:?}");
        }
    }

    #[test]
    fn ensure_require_stealth_enforces_stealth_config() {
        let non_stealth: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
        )
        .unwrap();
        assert!(!non_stealth.stealth_enabled());
        assert!(ensure_require_stealth(false, &non_stealth).is_ok());
        let err = ensure_require_stealth(true, &non_stealth)
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "--require-stealth is set, but [stealth] is not configured"
        );

        let stealth: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"

[stealth]
mode = "reality"
server_public_key = "1111111111111111111111111111111111111111111111111111111111111111"
short_id = "0123456789abcdef"
"#,
        )
        .unwrap();
        assert!(stealth.stealth_enabled());
        assert!(ensure_require_stealth(true, &stealth).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn queue_config_reload_rejects_stealth_removal_when_require_stealth_is_set() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::PathBuf,
            sync::Arc,
            time::{Duration, SystemTime, UNIX_EPOCH},
        };

        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpStream,
            sync::Notify,
            time,
        };

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        async fn scrape_metrics(addr: SocketAddr) -> String {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            conn.write_all(
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            let mut body = String::new();
            conn.read_to_string(&mut body).await.unwrap();
            body
        }

        fn write_owner_only(path: &std::path::Path, content: &str) {
            fs::write(path, content).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "uk-client-req-stealth-{}-{stamp}",
            std::process::id()
        )));
        fs::create_dir_all(&dir.0).unwrap();

        let ca_path = dir.0.join("ca.pem");
        fs::write(&ca_path, include_str!("../tests/fixtures/audit-ca-one.pem")).unwrap();
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644)).unwrap();
        let config_path = dir.0.join("client.toml");

        let obs_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let obs_addr = obs_probe.local_addr().unwrap();
        drop(obs_probe);

        let stealth_toml = |short_id: &str| {
            format!(
                r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
observability_listen = "{obs_addr}"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"

[stealth]
mode = "reality"
server_public_key = "1111111111111111111111111111111111111111111111111111111111111111"
short_id = "{short_id}"
"#
            )
        };
        let non_stealth_toml = format!(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
observability_listen = "{obs_addr}"
ca_cert_path = "{}"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
            ca_path.display()
        );

        write_owner_only(&config_path, &stealth_toml("0123456789abcdef"));
        let initial_config = ClientConfig::load(&config_path).unwrap();
        let config_path_str = config_path.to_string_lossy().into_owned();

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (reload_handle, reload_rx) = client_reload_channel();
        let shutdown = Arc::new(Notify::new());
        let shutdown_wait = Arc::clone(&shutdown);
        let listener_task = tokio::spawn(async move {
            run_socks5_listener_on_until_shutdown_with_reload(
                initial_config,
                socks_listener,
                reload_rx,
                async move {
                    shutdown_wait.notified().await;
                },
            )
            .await
        });

        let ready_deadline = time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(mut conn) = TcpStream::connect(obs_addr).await {
                conn.write_all(
                    b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut body = String::new();
                conn.read_to_string(&mut body).await.unwrap();
                if body.contains("uncrowned_king_client_config_generation 1\n") {
                    break;
                }
            }
            assert!(!listener_task.is_finished(), "listener exited unexpectedly");
            assert!(
                time::Instant::now() < ready_deadline,
                "client observability /metrics did not become ready"
            );
            tokio::task::yield_now().await;
        }

        // 1. Removing [stealth] with require_stealth=true is rejected before reload() and increments failure count.
        write_owner_only(&config_path, &non_stealth_toml);
        assert!(queue_config_reload(&config_path_str, &reload_handle, true).await);
        let m1 = scrape_metrics(obs_addr).await;
        assert!(
            m1.contains("uncrowned_king_client_config_generation 1\n"),
            "{m1}"
        );
        assert!(
            m1.contains("uncrowned_king_client_config_reload_attempts_total 1\n"),
            "{m1}"
        );
        assert!(
            m1.contains("uncrowned_king_client_config_reload_successes_total 0\n"),
            "{m1}"
        );
        assert!(
            m1.contains("uncrowned_king_client_config_reload_failures_total 1\n"),
            "{m1}"
        );

        // 2. Valid stealth reload advances generation with require_stealth=true.
        write_owner_only(&config_path, &stealth_toml("fedcba9876543210"));
        assert!(queue_config_reload(&config_path_str, &reload_handle, true).await);
        let m2 = scrape_metrics(obs_addr).await;
        assert!(
            m2.contains("uncrowned_king_client_config_generation 2\n"),
            "{m2}"
        );
        assert!(
            m2.contains("uncrowned_king_client_config_reload_attempts_total 2\n"),
            "{m2}"
        );
        assert!(
            m2.contains("uncrowned_king_client_config_reload_successes_total 1\n"),
            "{m2}"
        );
        assert!(
            m2.contains("uncrowned_king_client_config_reload_failures_total 1\n"),
            "{m2}"
        );

        // 3. Removing [stealth] with require_stealth=false is permitted.
        write_owner_only(&config_path, &non_stealth_toml);
        assert!(queue_config_reload(&config_path_str, &reload_handle, false).await);
        let m3 = scrape_metrics(obs_addr).await;
        assert!(
            m3.contains("uncrowned_king_client_config_generation 3\n"),
            "{m3}"
        );
        assert!(
            m3.contains("uncrowned_king_client_config_reload_successes_total 2\n"),
            "{m3}"
        );

        // 4. After listener shutdown, queue_config_reload returns false (ClientStopped).
        shutdown.notify_one();
        time::timeout(Duration::from_secs(2), listener_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!queue_config_reload(&config_path_str, &reload_handle, true).await);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_signal_loop_preempts_in_flight_reload_on_terminate() {
        use std::{sync::Arc, time::Duration};
        use tokio::sync::{Notify, mpsc};

        struct ChannelSignal(mpsc::Receiver<()>);
        impl UnixSignalStream for ChannelSignal {
            async fn next_signal(&mut self) -> bool {
                self.0.recv().await.is_some()
            }
        }

        let (term_tx, term_rx) = mpsc::channel::<()>(1);
        let (hup_tx, hup_rx) = mpsc::channel::<()>(1);
        let reload_started = Arc::new(Notify::new());
        let reload_started_clone = Arc::clone(&reload_started);

        let loop_task = tokio::spawn(async move {
            drive_unix_signal_loop(
                std::future::pending(),
                ChannelSignal(term_rx),
                ChannelSignal(hup_rx),
                move || {
                    let started = Arc::clone(&reload_started_clone);
                    tokio::spawn(async move {
                        started.notify_one();
                        // Models a reload blocked on a stalled FS or slow handler.
                        std::future::pending::<bool>().await
                    })
                },
            )
            .await;
        });

        hup_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), reload_started.notified())
            .await
            .expect("reload task must start after SIGHUP");

        // SIGTERM must abort the stalled reload and exit immediately.
        term_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), loop_task)
            .await
            .expect("SIGTERM must preempt an in-flight reload promptly")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn missed_rust_01_queue_config_reload_times_out_on_stalled_config_load() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::PathBuf,
            sync::{Arc, mpsc as std_mpsc},
            time::{Duration, SystemTime, UNIX_EPOCH},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpStream,
            sync::{Notify, oneshot},
            time,
        };

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "uk-client-reload-timeout-{}-{stamp}",
            std::process::id()
        )));
        fs::create_dir_all(&dir.0).unwrap();

        let ca_path = dir.0.join("ca.pem");
        fs::write(&ca_path, include_str!("../tests/fixtures/audit-ca-one.pem")).unwrap();
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644)).unwrap();
        let config_path = dir.0.join("client.toml");

        let obs_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let obs_addr = obs_probe.local_addr().unwrap();
        drop(obs_probe);

        let config_toml = format!(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
observability_listen = "{obs_addr}"
ca_cert_path = "{}"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
            ca_path.display()
        );
        fs::write(&config_path, &config_toml).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
        let initial_config = ClientConfig::load(&config_path).unwrap();

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (reload_handle, reload_rx) = client_reload_channel();
        let shutdown = Arc::new(Notify::new());
        let shutdown_wait = Arc::clone(&shutdown);
        let listener_task = tokio::spawn(async move {
            run_socks5_listener_on_until_shutdown_with_reload(
                initial_config,
                socks_listener,
                reload_rx,
                async move {
                    shutdown_wait.notified().await;
                },
            )
            .await
        });

        let ready_deadline = time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(mut conn) = TcpStream::connect(obs_addr).await {
                conn.write_all(
                    b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut body = String::new();
                conn.read_to_string(&mut body).await.unwrap();
                if body.contains("uncrowned_king_client_config_generation 1\n") {
                    break;
                }
            }
            assert!(!listener_task.is_finished(), "listener exited unexpectedly");
            assert!(
                time::Instant::now() < ready_deadline,
                "client observability /metrics did not become ready"
            );
            tokio::task::yield_now().await;
        }

        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        let reload_task = tokio::spawn(async move {
            queue_config_reload_with_loader(
                move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Err("stalled loader".into())
                },
                Duration::from_millis(50),
                &reload_handle,
                false,
            )
            .await
        });

        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("blocking loader must start")
            .unwrap();
        let keep_running = time::timeout(Duration::from_secs(2), reload_task)
            .await
            .expect("stalled Config::load must time out promptly instead of wedging active_reload")
            .unwrap();
        assert!(keep_running);

        let mut conn = TcpStream::connect(obs_addr).await.unwrap();
        conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut metrics = String::new();
        conn.read_to_string(&mut metrics).await.unwrap();
        assert!(
            metrics.contains("uncrowned_king_client_config_generation 1\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("uncrowned_king_client_config_reload_failures_total 1\n"),
            "{metrics}"
        );

        shutdown.notify_one();
        time::timeout(Duration::from_secs(2), listener_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = release_tx.send(());
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c2_rust_02_queue_config_reload_caps_concurrent_hung_loads() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::PathBuf,
            sync::{
                Arc, Mutex,
                atomic::{AtomicUsize, Ordering},
                mpsc as std_mpsc,
            },
            time::{Duration, SystemTime, UNIX_EPOCH},
        };
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpStream,
            sync::Notify,
            time,
        };
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "uk-client-reload-cap-{}-{stamp}",
            std::process::id()
        )));
        fs::create_dir_all(&dir.0).unwrap();

        let ca_path = dir.0.join("ca.pem");
        fs::write(&ca_path, include_str!("../tests/fixtures/audit-ca-one.pem")).unwrap();
        fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644)).unwrap();
        let config_path = dir.0.join("client.toml");

        let obs_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let obs_addr = obs_probe.local_addr().unwrap();
        drop(obs_probe);

        let config_toml = format!(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
observability_listen = "{obs_addr}"
ca_cert_path = "{}"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
            ca_path.display()
        );
        fs::write(&config_path, &config_toml).unwrap();
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
        let initial_config = ClientConfig::load(&config_path).unwrap();

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (reload_handle, reload_rx) = client_reload_channel();
        let shutdown = Arc::new(Notify::new());
        let shutdown_wait = Arc::clone(&shutdown);
        let listener_task = tokio::spawn(async move {
            run_socks5_listener_on_until_shutdown_with_reload(
                initial_config,
                socks_listener,
                reload_rx,
                async move {
                    shutdown_wait.notified().await;
                },
            )
            .await
        });

        let ready_deadline = time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(mut conn) = TcpStream::connect(obs_addr).await {
                conn.write_all(
                    b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut body = String::new();
                conn.read_to_string(&mut body).await.unwrap();
                if body.contains("uncrowned_king_client_config_generation 1\n") {
                    break;
                }
            }
            assert!(!listener_task.is_finished(), "listener exited unexpectedly");
            assert!(
                time::Instant::now() < ready_deadline,
                "client observability /metrics did not become ready"
            );
            tokio::task::yield_now().await;
        }

        let permits = Arc::new(tokio::sync::Semaphore::new(
            MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
        ));
        let invocations = Arc::new(AtomicUsize::new(0));
        let (tx1, rx1) = std_mpsc::channel::<()>();
        let (tx2, rx2) = std_mpsc::channel::<()>();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

        for rx in [rx1, rx2] {
            let inv = Arc::clone(&invocations);
            let started = started_tx.clone();
            let keep_running = queue_config_reload_with_loader_and_permits(
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    let _ = started.send(());
                    let _ = rx.recv();
                    Err("stalled loader released".into())
                },
                Duration::from_millis(50),
                &reload_handle,
                false,
                &permits,
            )
            .await;
            assert!(keep_running);
        }
        for _ in 0..2 {
            time::timeout(Duration::from_secs(5), started_rx.recv())
                .await
                .expect("blocking config loader thread must enter closure")
                .expect("started channel must remain open");
        }
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(permits.available_permits(), 0);

        let logs = SharedBuf::default();
        let writer_buf = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();

        let inv3 = Arc::clone(&invocations);
        let keep_running_3 = time::timeout(
            Duration::from_secs(2),
            queue_config_reload_with_loader_and_permits(
                move || {
                    inv3.fetch_add(1, Ordering::SeqCst);
                    Err("must not run while saturated".into())
                },
                Duration::from_secs(5),
                &reload_handle,
                false,
                &permits,
            )
            .with_subscriber(subscriber),
        )
        .await
        .expect("saturated reload must fail fast without waiting for load_timeout");
        assert!(keep_running_3);
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            2,
            "saturated reload must fail fast without spawning another blocking loader thread"
        );
        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            captured.contains("client.config.reload_load_saturated"),
            "expected reload_load_saturated log, got: {captured}"
        );

        let mut conn = TcpStream::connect(obs_addr).await.unwrap();
        conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut metrics = String::new();
        conn.read_to_string(&mut metrics).await.unwrap();
        assert!(
            metrics.contains("uncrowned_king_client_config_generation 1\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("uncrowned_king_client_config_reload_failures_total 3\n"),
            "all 2 timeouts + 1 saturated rejection must increment reload failure counter: {metrics}"
        );

        let _ = tx1.send(());
        let _ = tx2.send(());
        let recovered = time::timeout(Duration::from_secs(5), permits.acquire_many(2))
            .await
            .expect("permits must be returned after stalled loaders unblock")
            .unwrap();
        drop(recovered);

        let inv4 = Arc::clone(&invocations);
        let load_path = config_path.clone();
        let keep_running_4 = queue_config_reload_with_loader_and_permits(
            move || {
                inv4.fetch_add(1, Ordering::SeqCst);
                ClientConfig::load(&load_path)
            },
            Duration::from_secs(5),
            &reload_handle,
            false,
            &permits,
        )
        .await;
        assert!(keep_running_4);
        assert_eq!(invocations.load(Ordering::SeqCst), 3);

        let mut conn2 = TcpStream::connect(obs_addr).await.unwrap();
        conn2
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut metrics2 = String::new();
        conn2.read_to_string(&mut metrics2).await.unwrap();
        assert!(
            metrics2.contains("uncrowned_king_client_config_generation 2\n"),
            "{metrics2}"
        );
        assert!(
            metrics2.contains("uncrowned_king_client_config_reload_successes_total 1\n"),
            "{metrics2}"
        );

        // After shutdown, saturated rejection still observes `ClientStopped` and returns false.
        shutdown.notify_one();
        time::timeout(Duration::from_secs(2), listener_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let held = permits.acquire_many(2).await.unwrap();
        assert!(
            !queue_config_reload_with_loader_and_permits(
                || Err("unreachable".into()),
                Duration::from_secs(5),
                &reload_handle,
                false,
                &permits,
            )
            .await
        );
        drop(held);
    }

    #[tokio::test]
    async fn m_cc_01_resolve_socks_listen_literal_bypasses_dns_and_rejects_empty() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Duration,
        };

        let called = Arc::new(AtomicBool::new(false));
        let called_clone = Arc::clone(&called);
        let v4 = resolve_socks_listen_with("127.0.0.1:1080", Duration::from_secs(1), move |_| {
            called_clone.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .await
        .expect("IPv4 literal must resolve without invoking DNS");
        assert_eq!(v4, vec![SocketAddr::from(([127, 0, 0, 1], 1080))]);
        assert!(!called.load(Ordering::SeqCst));

        let called_clone = Arc::clone(&called);
        let v6 = resolve_socks_listen_with("[::1]:1080", Duration::from_secs(1), move |_| {
            called_clone.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .await
        .expect("IPv6 literal must resolve without invoking DNS");
        assert_eq!(
            v6,
            vec![SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 1080))]
        );
        assert!(!called.load(Ordering::SeqCst));

        let empty_err =
            resolve_socks_listen_with("empty.invalid:1080", Duration::from_secs(1), |_| {
                Ok(Vec::new())
            })
            .await
            .expect_err("empty DNS result must fail closed");
        assert!(empty_err.to_string().contains("resolved to no addresses"));

        let localhost = resolve_socks_listen("localhost:1080")
            .await
            .expect("localhost must resolve via startup_io");
        assert_ne!(localhost, [] as [std::net::SocketAddr; 0]);
        assert!(localhost.iter().all(|addr| addr.port() == 1080));
    }

    #[tokio::test]
    async fn m_cc_01_resolve_socks_listen_times_out_via_startup_io_on_stalled_dns() {
        use std::{sync::mpsc as std_mpsc, time::Duration};
        use tokio::sync::oneshot;

        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        let (done_tx, done_rx) = std_mpsc::channel::<()>();

        let resolve_task = tokio::spawn(async move {
            resolve_socks_listen_with(
                "stalled.invalid:1080",
                Duration::from_millis(50),
                move |_| {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    let _ = done_tx.send(());
                    Ok(Vec::new())
                },
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("blocking resolver must start")
            .expect("entered channel must stay open");

        let err = tokio::time::timeout(Duration::from_secs(2), resolve_task)
            .await
            .expect("stalled DNS resolution must time out promptly")
            .expect("resolve task must not panic")
            .expect_err("stalled DNS lookup must fail with timeout error");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("timed out resolving socks listen stalled.invalid:1080"),
            "unexpected timeout error: {err_msg}"
        );

        drop(release_tx);
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("blocked resolver thread must exit cleanly after release");
    }

    #[tokio::test]
    async fn cr_02_prepare_socks5_tcp_listener_validates_config_before_binding() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let invalid_config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = ""
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
max_socks_connections = 0
"#,
        )
        .unwrap();

        let err = prepare_socks5_tcp_listener(&invalid_config, &occupied_addr.to_string(), false)
            .await
            .expect_err("invalid config must fail before binding TCP listener");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("max_socks_connections") || err_msg.contains("ca_cert_path"),
            "expected config validation error before bind, got: {err_msg}"
        );
        assert!(
            !err_msg.contains("failed to bind socks listener"),
            "listener bind must not run before config validation: {err_msg}"
        );
        drop(occupied);
    }

    #[tokio::test]
    async fn c5_08_wait_for_ctrl_c_result_stays_pending_on_error_and_resolves_on_ok() {
        let err_fut = wait_for_ctrl_c_result(async {
            Err(std::io::Error::other("ctrl_c handler unavailable"))
        });
        tokio::pin!(err_fut);
        tokio::select! {
            biased;
            () = &mut err_fut => {
                panic!("wait_for_ctrl_c_result must stay pending when signal registration fails");
            }
            () = tokio::task::yield_now() => {}
        }

        let ok_fut = wait_for_ctrl_c_result(async { Ok(()) });
        tokio::pin!(ok_fut);
        tokio::select! {
            biased;
            () = &mut ok_fut => {}
            () = tokio::task::yield_now() => {
                panic!("wait_for_ctrl_c_result must resolve when Ctrl-C succeeds");
            }
        }
    }
}
