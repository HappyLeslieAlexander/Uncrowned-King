//! Uncrowned King client library.

pub mod config;

mod config_state;
mod observability;
#[doc(hidden)]
pub mod quic;
mod relay;
mod session;
mod socks5;
mod tls;

use std::{error::Error, fmt, future, future::Future};

use tokio::sync::{mpsc, oneshot};

use crate::config::ClientConfig;
pub use crate::quic::QuicTransportOverrides;
pub use crate::session::ClientCarrier;

const RELOAD_CHANNEL_CAPACITY: usize = 1;

/// Client error type.
pub type AnyError = Box<dyn std::error::Error + Send + Sync>;

/// Sends validated config reloads to a running SOCKS5 client.
#[derive(Clone, Debug)]
pub struct ClientReloadHandle {
    tx: mpsc::Sender<ClientReloadRequest>,
}

/// Receives config reloads inside the SOCKS5 listener loop.
#[derive(Debug)]
pub struct ClientReloadReceiver {
    rx: mpsc::Receiver<ClientReloadRequest>,
}

#[derive(Debug)]
pub(crate) struct ClientReloadRequest {
    pub(crate) config: Result<ClientConfig, String>,
    pub(crate) response: oneshot::Sender<Result<u64, String>>,
}

/// Error returned when a client config reload cannot be applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientReloadError {
    /// The client stopped before it could apply the reload.
    ClientStopped,
    /// The candidate config was rejected without changing the active generation.
    Rejected(String),
}

impl fmt::Display for ClientReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientStopped => formatter.write_str("client stopped before config reload"),
            Self::Rejected(reason) => write!(formatter, "client rejected config reload: {reason}"),
        }
    }
}

impl Error for ClientReloadError {}

impl ClientReloadHandle {
    /// Queues a candidate config and waits until the listener accepts or rejects it.
    pub async fn reload(&self, config: ClientConfig) -> Result<u64, ClientReloadError> {
        let (response, result) = oneshot::channel();
        self.tx
            .send(ClientReloadRequest {
                config: Ok(config),
                response,
            })
            .await
            .map_err(|_| ClientReloadError::ClientStopped)?;
        result
            .await
            .map_err(|_| ClientReloadError::ClientStopped)?
            .map_err(ClientReloadError::Rejected)
    }

    /// Reports a disk-load or parse failure so the reload failure counter is incremented.
    pub async fn report_load_failure(&self, reason: String) -> Result<(), ClientReloadError> {
        let (response, result) = oneshot::channel();
        self.tx
            .send(ClientReloadRequest {
                config: Err(reason),
                response,
            })
            .await
            .map_err(|_| ClientReloadError::ClientStopped)?;
        result
            .await
            .map_err(|_| ClientReloadError::ClientStopped)?
            .map(|_| ())
            .map_err(ClientReloadError::Rejected)
    }
}

/// Creates a bounded client config reload channel.
pub fn client_reload_channel() -> (ClientReloadHandle, ClientReloadReceiver) {
    let (tx, rx) = mpsc::channel(RELOAD_CHANNEL_CAPACITY);
    (ClientReloadHandle { tx }, ClientReloadReceiver { rx })
}

/// Validates client config and TLS trust material without connecting or mutating shared state.
pub fn check_config(config: &ClientConfig) -> Result<(), AnyError> {
    config.validate_network_endpoints()?;
    config.validate_resource_limits()?;
    config.validate_auth_material()?;
    if config.stealth_enabled() {
        if !config.ca_cert_path.trim().is_empty() {
            let _certs = tls::load_ca_certs(&config.ca_cert_path)?;
        }
    } else {
        let _connector = tls::connector(&config.ca_cert_path)?;
    }
    let _server_name = tls::server_name(config.server_name.clone())?;
    Ok(())
}

/// Connects to the server and completes UK authentication.
pub async fn run_handshake(config: ClientConfig) -> Result<(), AnyError> {
    connect_authenticated_carrier(config).await?;
    Ok(())
}

async fn validate_startup_config(
    config: ClientConfig,
) -> Result<(ClientConfig, config_state::ValidatedTrust), AnyError> {
    uk_proto::local_file::startup_io(move || {
        let trust = relay::session_manager::validate_reload_config_and_tls(&config)?;
        Ok((config, trust))
    })
    .await
}

/// Internal fuzzing entry point forwarding to RFC 1928 SOCKS5 UDP datagram decoding.
#[doc(hidden)]
pub fn fuzz_decode_socks5_udp_datagram(packet: &[u8]) -> std::io::Result<()> {
    socks5::decode_udp_datagram(packet).map(|_| ())
}

/// Connects to the server, authenticates, and returns the live UK carrier.
pub async fn connect_authenticated_carrier(
    config: ClientConfig,
) -> Result<(ClientCarrier, uk_proto::Settings), AnyError> {
    connect_authenticated_carrier_with_quic_overrides(config, None).await
}

/// Connects to the server, authenticates, and returns the live UK carrier with
/// optional QUIC transport parameter overrides.
pub async fn connect_authenticated_carrier_with_quic_overrides(
    config: ClientConfig,
    overrides: Option<QuicTransportOverrides>,
) -> Result<(ClientCarrier, uk_proto::Settings), AnyError> {
    let epoch = session::degraded_epoch();
    let (config, trust) = validate_startup_config(config).await?;
    Box::pin(session::connect_authenticated_with_trust(
        &config,
        epoch,
        Some(&trust),
        overrides,
        |_| {},
    ))
    .await
}

/// Starts a SOCKS5 listener backed by UK TCP and UDP relay.
///
/// This library API does not add SOCKS authentication or restrict the listen
/// address. Callers should use loopback or enforce separate network access
/// controls. The `uk-client` binary requires an explicit override for
/// non-loopback addresses.
pub async fn run_socks5_listener(config: ClientConfig, listen: String) -> Result<(), AnyError> {
    run_socks5_listener_until_shutdown(config, listen, future::pending()).await
}

/// Starts a SOCKS5 listener until `shutdown` resolves.
///
/// This library API does not add SOCKS authentication or restrict the listen
/// address. Callers should use loopback or enforce separate network access
/// controls.
pub async fn run_socks5_listener_until_shutdown<F>(
    config: ClientConfig,
    listen: String,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_listener_until_shutdown(config, listen, shutdown).await
}

/// Starts a SOCKS5 listener until shutdown and applies validated config reloads.
pub async fn run_socks5_listener_until_shutdown_with_reload<F>(
    config: ClientConfig,
    listen: String,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_listener_until_shutdown_with_reload(config, listen, reload_rx, shutdown).await
}

/// Starts a SOCKS5 service on an already-bound listener.
///
/// The caller owns listener exposure and access control. SOCKS authentication
/// is not provided by this API.
pub async fn run_socks5_listener_on(
    config: ClientConfig,
    listener: tokio::net::TcpListener,
) -> Result<(), AnyError> {
    run_socks5_listener_on_until_shutdown(config, listener, future::pending()).await
}

/// Starts a SOCKS5 service on an already-bound listener until `shutdown` resolves.
///
/// The caller owns listener exposure and access control. SOCKS authentication
/// is not provided by this API.
pub async fn run_socks5_listener_on_until_shutdown<F>(
    config: ClientConfig,
    listener: tokio::net::TcpListener,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_listener_on_until_shutdown(config, listener, shutdown).await
}

/// Starts an already-bound SOCKS5 service until shutdown and applies config reloads.
///
/// The caller owns listener exposure and access control. SOCKS authentication
/// is enforced when `config.socks_auth` is configured.
pub async fn run_socks5_listener_on_until_shutdown_with_reload<F>(
    config: ClientConfig,
    listener: tokio::net::TcpListener,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_listener_on_until_shutdown_with_reload(config, listener, reload_rx, shutdown)
        .await
}

/// Starts a SOCKS5 listener bound to a `0600` Unix domain socket until `shutdown` resolves.
#[cfg(unix)]
pub async fn run_socks5_unix_listener_until_shutdown<F>(
    config: ClientConfig,
    path: std::path::PathBuf,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_unix_listener_until_shutdown(config, path, shutdown).await
}

/// Starts a SOCKS5 listener bound to a `0600` Unix domain socket until shutdown
/// and applies validated config reloads.
#[cfg(unix)]
pub async fn run_socks5_unix_listener_until_shutdown_with_reload<F>(
    config: ClientConfig,
    path: std::path::PathBuf,
    reload_rx: ClientReloadReceiver,
    shutdown: F,
) -> Result<(), AnyError>
where
    F: Future<Output = ()> + Send,
{
    relay::run_socks5_unix_listener_until_shutdown_with_reload(config, path, reload_rx, shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rpp_08_run_handshake_reuses_check_config_validation() {
        let config = ClientConfig {
            server_addr: "127.0.0.1:443".to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            ca_cert_path: "   ".to_owned(),
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: None,
            socks_handshake_timeout_seconds: None,
            tcp_open_timeout_seconds: None,
            udp_flow_idle_timeout_seconds: None,
            shutdown_timeout_seconds: None,
            max_socks_connections: Some(0),
            max_pending_open_bytes: None,
            max_buffered_bytes_per_session: None,
            max_buffered_bytes_per_flow: None,
            max_carrier_sessions: None,
            server_connect_retry_delay_millis: None,
            relay_buffer_size: None,
            observability_listen: None,
            stealth: None,
            socks_auth: None,
            keep_health_session: None,
            max_session_lifetime_seconds: None,
        };
        let err = run_handshake(config)
            .await
            .expect_err("run_handshake must fail closed via check_config before dialing");
        assert!(
            err.to_string().contains("ca_cert_path")
                || err.to_string().contains("max_socks_connections"),
            "unexpected validation error: {err}"
        );

        // Also validate resource limits (max_socks_connections = 0) when stealth avoids CA.
        let stealth_bad_limits = ClientConfig {
            server_addr: "127.0.0.1:443".to_owned(),
            server_addrs: None,
            server_name: "example.com".to_owned(),
            ca_cert_path: String::new(),
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: None,
            socks_handshake_timeout_seconds: None,
            tcp_open_timeout_seconds: None,
            udp_flow_idle_timeout_seconds: None,
            shutdown_timeout_seconds: None,
            max_socks_connections: Some(0),
            max_pending_open_bytes: None,
            max_buffered_bytes_per_session: None,
            max_buffered_bytes_per_flow: None,
            max_carrier_sessions: None,
            server_connect_retry_delay_millis: None,
            relay_buffer_size: None,
            observability_listen: None,
            stealth: Some(crate::config::ClientStealthConfig {
                mode: "reality".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: "11".repeat(32),
                short_id: "0102030405060708".to_owned(),
                pinned_cert_sha256: None,
                spider_path: None,
            }),
            socks_auth: None,
            keep_health_session: None,
            max_session_lifetime_seconds: None,
        };
        let err = run_handshake(stealth_bad_limits)
            .await
            .expect_err("run_handshake must reject invalid resource limits before dialing");
        assert!(
            err.to_string().contains("max_socks_connections"),
            "expected max_socks_connections validation failure, got: {err}"
        );
    }

    #[test]
    fn fuzz_decode_socks5_udp_datagram_forwards_valid_and_invalid_packets() {
        let valid = [
            0x00, 0x00, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb, b'o', b'k',
        ];
        fuzz_decode_socks5_udp_datagram(&valid).expect("valid SOCKS5 UDP packet must decode");
        assert!(
            fuzz_decode_socks5_udp_datagram(&[0x00, 0x00, 0x01, 0x01, 1, 2, 3, 4, 0, 53]).is_err(),
            "fragmented SOCKS5 UDP packet must be rejected"
        );
    }
}
