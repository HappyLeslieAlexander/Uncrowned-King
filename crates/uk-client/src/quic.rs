//! QUIC carrier connector for the client.
//!
//! Dials a UK server over QUIC using the shared rustls TLS 1.3 material and
//! `uk/1` ALPN, then hands the server-opened control stream to the
//! carrier-neutral authentication path. The connector resolves the endpoint to
//! a socket address itself (quinn dials socket addresses, not host names) while
//! still presenting the configured server name for certificate verification.

use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::ClientConfig as RustlsClientConfig;
use uk_auth::EXPORTER_LABEL;
use uk_proto::{
    ALPN_PROTOCOL, BoxedCarrierReader, BoxedCarrierWriter, BoxedDatagramChannel, DatagramChannel,
    DatagramSendOutcome,
};
use zeroize::Zeroizing;

type QuicError = Box<dyn std::error::Error + Send + Sync>;

/// Client QUIC transport keep-alive interval (15s).
///
/// Keeps NAT bindings, edge firewalls, and QUIC connection state active.
pub const DEFAULT_CLIENT_QUIC_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Client QUIC transport maximum idle timeout (60s).
///
/// Under RFC 9000 §10.1, the effective idle timeout is min(client, server).
/// Setting this to 60s avoids quinn's default 30s timeout while allowing
/// the server's setting (default 300s) to govern, or cleanly detecting
/// dead paths in 60s.
pub const DEFAULT_CLIENT_QUIC_MAX_IDLE: Duration = Duration::from_secs(60);

/// Stream receive window for QUIC client control stream (1 MiB).
pub const CLIENT_QUIC_STREAM_RECEIVE_WINDOW: u32 = 1024 * 1024;

/// Connection receive window for QUIC client connection (1 MiB).
pub const CLIENT_QUIC_CONNECTION_RECEIVE_WINDOW: u32 = 1024 * 1024;

const _: () = assert!(
    CLIENT_QUIC_CONNECTION_RECEIVE_WINDOW >= CLIENT_QUIC_STREAM_RECEIVE_WINDOW,
    "Invariant violation: QUIC connection receive window must be >= stream receive window"
);

/// Datagram receive buffer size for QUIC client UDP datagram relay (256 KiB).
pub const CLIENT_QUIC_DATAGRAM_RECEIVE_BUFFER_SIZE: usize = 256 * 1024;

/// Floor for one address's share of the endpoint handshake budget when the
/// endpoint resolves to several addresses (see
/// `per_address_attempt_timeout`).
const MIN_QUIC_PER_ADDRESS_ATTEMPT: Duration = Duration::from_secs(1);

/// Optional overrides for QUIC transport keep-alive and idle timeout.
#[derive(Clone, Debug)]
pub struct QuicTransportOverrides {
    /// Keep-alive packet interval. `None` disables transport keep-alives.
    pub keep_alive: Option<Duration>,
    /// Maximum idle timeout before declaring path failure.
    pub max_idle: Duration,
}

impl Default for QuicTransportOverrides {
    fn default() -> Self {
        Self {
            keep_alive: Some(DEFAULT_CLIENT_QUIC_KEEP_ALIVE),
            max_idle: DEFAULT_CLIENT_QUIC_MAX_IDLE,
        }
    }
}

/// A [`DatagramChannel`] backed by a QUIC connection, used for UDP relay over
/// QUIC DATAGRAM.
struct QuicDatagramChannel {
    connection: quinn::Connection,
}

impl DatagramChannel for QuicDatagramChannel {
    fn send(&self, datagram: Bytes) -> DatagramSendOutcome {
        match self.connection.send_datagram(datagram) {
            Ok(()) => DatagramSendOutcome::Sent,
            Err(quinn::SendDatagramError::TooLarge) => DatagramSendOutcome::TooLarge,
            Err(_) => DatagramSendOutcome::Unavailable,
        }
    }

    fn recv(&self) -> Pin<Box<dyn Future<Output = io::Result<Bytes>> + Send + '_>> {
        Box::pin(async move {
            self.connection
                .read_datagram()
                .await
                .map_err(io::Error::other)
        })
    }

    fn max_datagram_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }
}

fn datagram_channel(connection: &quinn::Connection) -> BoxedDatagramChannel {
    Arc::new(QuicDatagramChannel {
        connection: connection.clone(),
    })
}

/// Connects to `endpoint` over QUIC, verifies the UK ALPN, and returns the
/// server-opened control stream as carrier-neutral halves plus the exporter.
pub async fn connect(
    rustls_config: RustlsClientConfig,
    endpoint: &str,
    server_name: &str,
) -> Result<
    (
        BoxedCarrierReader,
        BoxedCarrierWriter,
        Zeroizing<[u8; 32]>,
        BoxedDatagramChannel,
    ),
    QuicError,
> {
    let quinn_client_config = client_config(rustls_config)?;
    connect_with_client_config(quinn_client_config, endpoint, server_name, None).await
}

/// Connects to `endpoint` over QUIC with optional transport parameter overrides.
///
/// `attempt_budget` is the endpoint-level handshake deadline; it is split
/// across the resolved addresses so one unreachable address cannot starve the
/// rest (see `per_address_attempt_timeout`). `None` leaves each attempt
/// unbounded.
pub async fn connect_with_overrides(
    rustls_config: RustlsClientConfig,
    endpoint: &str,
    server_name: &str,
    overrides: Option<QuicTransportOverrides>,
    attempt_budget: Option<Duration>,
) -> Result<
    (
        BoxedCarrierReader,
        BoxedCarrierWriter,
        Zeroizing<[u8; 32]>,
        BoxedDatagramChannel,
    ),
    QuicError,
> {
    match overrides {
        Some(opts) => {
            let quinn_client_config =
                client_config_with_transport(rustls_config, opts.keep_alive, opts.max_idle)?;
            connect_with_client_config(quinn_client_config, endpoint, server_name, attempt_budget)
                .await
        }
        None => {
            connect_with_client_config(
                client_config(rustls_config)?,
                endpoint,
                server_name,
                attempt_budget,
            )
            .await
        }
    }
}

/// Splits an endpoint-level handshake budget across the addresses it
/// resolved to.
///
/// The dial loop is sequential, so without a per-address bound a single
/// blackholed address (the typical dual-stack v6-before-v4 failure) consumes
/// the whole budget and the remaining addresses are never dialled — exactly
/// when the fallback is needed. Single-address endpoints keep the full
/// budget; the floor keeps a tiny split (e.g. short test budgets) from
/// preempting handshakes to live servers. The outer endpoint timeout still
/// governs the total.
fn per_address_attempt_timeout(budget: Option<Duration>, address_count: usize) -> Option<Duration> {
    let budget = budget?;
    if address_count <= 1 {
        return Some(budget);
    }
    Some(
        (budget / u32::try_from(address_count).unwrap_or(u32::MAX))
            .max(MIN_QUIC_PER_ADDRESS_ATTEMPT),
    )
}

async fn timeout_at<F>(
    deadline: Option<tokio::time::Instant>,
    fut: F,
) -> Result<F::Output, tokio::time::error::Elapsed>
where
    F: Future,
{
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, fut).await,
        None => Ok(fut.await),
    }
}

fn map_resolve_error(endpoint: &str, timeout: Option<Duration>, err: &io::Error) -> QuicError {
    let message = format!("failed to resolve QUIC endpoint {endpoint}: {err}");
    if timeout.is_some() && err.kind() == io::ErrorKind::TimedOut {
        io::Error::new(io::ErrorKind::TimedOut, message).into()
    } else {
        message.into()
    }
}

fn remaining_budget_or_timeout(
    endpoint: &str,
    attempt_budget: Option<Duration>,
    elapsed: Duration,
) -> Result<Option<Duration>, QuicError> {
    let remaining_budget = crate::session::remaining_budget_after_resolve(attempt_budget, elapsed);
    if remaining_budget == Some(Duration::ZERO) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "DNS resolution for QUIC endpoint {endpoint} exhausted budget {:?}",
                attempt_budget.unwrap_or_default()
            ),
        )
        .into());
    }
    Ok(remaining_budget)
}

async fn handshake_with_deadline<Conn, E, Fut>(
    addr: SocketAddr,
    per_address_deadline: Option<Duration>,
    addr_deadline: Option<tokio::time::Instant>,
    connecting: Fut,
) -> Result<Conn, QuicError>
where
    E: std::fmt::Display,
    Fut: Future<Output = Result<Conn, E>>,
{
    if addr_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "QUIC handshake with {addr} exceeded per-address budget {:?}",
                per_address_deadline.unwrap_or_default()
            ),
        )
        .into());
    }
    match timeout_at(addr_deadline, connecting).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(err)) => Err(format!("QUIC handshake with {addr} failed: {err}").into()),
        Err(elapsed) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "QUIC handshake with {addr} exceeded per-address budget {:?} ({elapsed})",
                per_address_deadline.unwrap_or_default()
            ),
        )
        .into()),
    }
}

/// Awaits the server-opened control stream under the shared per-address
/// `addr_deadline`.
///
/// Explicitly checks `tokio::time::Instant::now() >= deadline` before creating
/// or polling `accept_bi` because Tokio's `Timeout::poll` polls the inner
/// future once before checking an already-elapsed timer.
async fn accept_bi_with_deadline<Bi, E, F, Fut>(
    addr: SocketAddr,
    per_address_deadline: Option<Duration>,
    addr_deadline: Option<tokio::time::Instant>,
    accept_bi: F,
) -> Result<Bi, QuicError>
where
    E: std::fmt::Display,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Bi, E>>,
{
    if addr_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "accepting QUIC control stream from {addr} exceeded budget {:?}",
                per_address_deadline.unwrap_or_default()
            ),
        )
        .into());
    }
    match timeout_at(addr_deadline, accept_bi()).await {
        Ok(Ok(bi)) => Ok(bi),
        Ok(Err(err)) => {
            Err(format!("failed to accept QUIC control stream from {addr}: {err}").into())
        }
        Err(elapsed) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "accepting QUIC control stream from {addr} exceeded budget {:?} ({elapsed})",
                per_address_deadline.unwrap_or_default()
            ),
        )
        .into()),
    }
}

async fn connect_addrs_with_budget_using<T, F, Fut>(
    endpoint: &str,
    addrs: &[SocketAddr],
    per_address_deadline: Option<Duration>,
    mut attempt_addr: F,
) -> Result<T, QuicError>
where
    F: FnMut(SocketAddr, Option<tokio::time::Instant>) -> Fut,
    Fut: Future<Output = Result<T, QuicError>>,
{
    let mut last_err = None;
    for &addr in addrs {
        let addr_deadline =
            per_address_deadline.and_then(|budget| tokio::time::Instant::now().checked_add(budget));
        match attempt_addr(addr, addr_deadline).await {
            Ok(conn) => return Ok(conn),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("failed to connect to QUIC endpoint {endpoint}").into()))
}

/// Connects to `endpoint` over QUIC with a custom Quinn client configuration.
///
/// `attempt_budget` bounds the whole address loop and is split per address
/// (see `per_address_attempt_timeout`); `None` leaves attempts unbounded.
pub async fn connect_with_client_config(
    quinn_client_config: QuinnClientConfig,
    endpoint: &str,
    server_name: &str,
    attempt_budget: Option<Duration>,
) -> Result<
    (
        BoxedCarrierReader,
        BoxedCarrierWriter,
        Zeroizing<[u8; 32]>,
        BoxedDatagramChannel,
    ),
    QuicError,
> {
    let resolve_started = tokio::time::Instant::now();
    let addrs = resolve(endpoint, attempt_budget).await?;
    let remaining_budget =
        remaining_budget_or_timeout(endpoint, attempt_budget, resolve_started.elapsed())?;
    let per_address_deadline = per_address_attempt_timeout(remaining_budget, addrs.len());

    connect_addrs_with_budget_using(
        endpoint,
        &addrs,
        per_address_deadline,
        |addr, addr_deadline| {
            let quinn_client_config = quinn_client_config.clone();
            async move {
                let mut client_endpoint = Endpoint::client(unspecified_addr(addr))
                    .map_err(|err| format!("failed to bind local QUIC socket for {addr}: {err}"))?;
                client_endpoint.set_default_client_config(quinn_client_config);

                let connection = match client_endpoint.connect(addr, server_name) {
                    Ok(connecting) => match handshake_with_deadline(
                        addr,
                        per_address_deadline,
                        addr_deadline,
                        connecting,
                    )
                    .await
                    {
                        Ok(conn) => conn,
                        Err(err) => {
                            client_endpoint.close(0u32.into(), b"");
                            return Err(err);
                        }
                    },
                    Err(err) => {
                        client_endpoint.close(0u32.into(), b"");
                        return Err(
                            format!("failed to start QUIC connection to {addr}: {err}").into()
                        );
                    }
                };

                if let Err(err) = verify_alpn(&connection) {
                    connection.close(0u32.into(), b"");
                    client_endpoint.close(0u32.into(), b"");
                    return Err(err);
                }
                let exporter = match exporter(&connection) {
                    Ok(exp) => exp,
                    Err(err) => {
                        connection.close(0u32.into(), b"");
                        client_endpoint.close(0u32.into(), b"");
                        return Err(err);
                    }
                };

                let (send, recv) =
                    match accept_bi_with_deadline(addr, per_address_deadline, addr_deadline, || {
                        connection.accept_bi()
                    })
                    .await
                    {
                        Ok(bi) => bi,
                        Err(err) => {
                            connection.close(0u32.into(), b"");
                            client_endpoint.close(0u32.into(), b"");
                            return Err(err);
                        }
                    };
                let datagrams = datagram_channel(&connection);
                // Hold the connection open for the session lifetime by leaking it into the
                // endpoint's driver; the send/recv halves keep the connection state alive,
                // and the endpoint is kept alive by the spawned driver task.
                keep_endpoint_alive(client_endpoint);
                let reader: BoxedCarrierReader = Box::new(recv);
                let writer: BoxedCarrierWriter = Box::new(send);
                Ok((reader, writer, exporter, datagrams))
            }
        },
    )
    .await
}

/// Builds a transport config for the QUIC client with keep-alive, idle timeout,
/// and flow control bounds.
pub fn client_transport_config(
    keep_alive: Option<Duration>,
    max_idle: Duration,
) -> Result<quinn::TransportConfig, QuicError> {
    let mut transport = quinn::TransportConfig::default();
    // The server opens exactly one bidirectional control stream; nothing else.
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    transport.stream_receive_window(quinn::VarInt::from_u32(CLIENT_QUIC_STREAM_RECEIVE_WINDOW));
    transport.receive_window(quinn::VarInt::from_u32(
        CLIENT_QUIC_CONNECTION_RECEIVE_WINDOW,
    ));
    transport.datagram_receive_buffer_size(Some(CLIENT_QUIC_DATAGRAM_RECEIVE_BUFFER_SIZE));
    transport.keep_alive_interval(keep_alive);
    let quic_idle_timeout = quinn::IdleTimeout::try_from(max_idle)
        .map_err(|err| format!("invalid QUIC client idle timeout: {err}"))?;
    transport.max_idle_timeout(Some(quic_idle_timeout));
    Ok(transport)
}

/// Builds a Quinn client config with standard production transport parameters.
pub fn client_config(rustls_config: RustlsClientConfig) -> Result<QuinnClientConfig, QuicError> {
    client_config_with_transport(
        rustls_config,
        Some(DEFAULT_CLIENT_QUIC_KEEP_ALIVE),
        DEFAULT_CLIENT_QUIC_MAX_IDLE,
    )
}

/// Builds a Quinn client config with specified keep-alive and idle timeouts.
pub fn client_config_with_transport(
    rustls_config: RustlsClientConfig,
    keep_alive: Option<Duration>,
    max_idle: Duration,
) -> Result<QuinnClientConfig, QuicError> {
    let crypto = QuicClientConfig::try_from(rustls_config)
        .map_err(|err| format!("QUIC client crypto config rejected: {err}"))?;
    let mut config = QuinnClientConfig::new(Arc::new(crypto));
    let transport = client_transport_config(keep_alive, max_idle)?;
    config.transport_config(Arc::new(transport));
    Ok(config)
}

async fn resolve(endpoint: &str, timeout: Option<Duration>) -> Result<Vec<SocketAddr>, QuicError> {
    let addrs = crate::session::resolve_carrier_endpoint(endpoint, timeout)
        .await
        .map_err(|err| map_resolve_error(endpoint, timeout, &err))?;
    if addrs.is_empty() {
        return Err(format!("QUIC endpoint {endpoint} resolved to no addresses").into());
    }
    Ok(addrs)
}

fn unspecified_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0)),
    }
}

fn verify_alpn(connection: &quinn::Connection) -> Result<(), QuicError> {
    let handshake = connection
        .handshake_data()
        .ok_or("QUIC connection is missing handshake data")?;
    let negotiated = handshake
        .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
        .and_then(|data| data.protocol.as_deref());
    if negotiated == Some(ALPN_PROTOCOL) {
        Ok(())
    } else {
        Err("UK ALPN protocol was not negotiated".into())
    }
}

fn exporter(connection: &quinn::Connection) -> Result<Zeroizing<[u8; 32]>, QuicError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    connection
        .export_keying_material(out.as_mut(), EXPORTER_LABEL, &[])
        .map_err(|err| format!("QUIC keying-material export failed: {err:?}"))?;
    Ok(out)
}

/// Keeps the client endpoint alive for the connection's lifetime. quinn drives
/// I/O from the endpoint; dropping it would close the connection. The stream
/// halves hold the connection state, so we retain the endpoint driver until
/// all connections on it have completed and gone idle.
fn keep_endpoint_alive(endpoint: Endpoint) {
    tokio::spawn(async move {
        endpoint.wait_idle().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_config_sets_expected_defaults() {
        let transport = client_transport_config(
            Some(DEFAULT_CLIENT_QUIC_KEEP_ALIVE),
            DEFAULT_CLIENT_QUIC_MAX_IDLE,
        )
        .expect("valid default transport config");
        let debug = format!("{transport:?}");
        assert!(debug.contains("max_idle_timeout"));
        assert!(debug.contains("keep_alive_interval"));
    }

    #[test]
    fn transport_config_rejects_overflow_idle() {
        let too_large = Duration::from_secs(u64::MAX);
        assert!(client_transport_config(None, too_large).is_err());
    }

    #[test]
    fn transport_config_supports_custom_keep_alive() {
        let transport =
            client_transport_config(Some(Duration::from_millis(300)), Duration::from_secs(5))
                .expect("valid custom transport config");
        let debug = format!("{transport:?}");
        assert!(debug.contains("300ms") || debug.contains("keep_alive_interval"));
    }

    #[test]
    fn transport_config_allows_disabling_keep_alive() {
        let transport = client_transport_config(None, Duration::from_secs(5))
            .expect("valid transport config without keep alive");
        let debug = format!("{transport:?}");
        assert!(debug.contains("keep_alive_interval: None"));
    }

    #[test]
    fn per_address_budget_splits_across_addresses_with_floor() {
        // Single address keeps the whole endpoint budget.
        assert_eq!(
            per_address_attempt_timeout(Some(Duration::from_secs(10)), 1),
            Some(Duration::from_secs(10))
        );
        // Two addresses split the budget so a blackholed first address leaves
        // room for the second within the same overall deadline.
        assert_eq!(
            per_address_attempt_timeout(Some(Duration::from_secs(10)), 2),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            per_address_attempt_timeout(Some(Duration::from_secs(10)), 4),
            Some(Duration::from_millis(2500))
        );
        // Tiny budgets clamp to the floor rather than preempting live
        // handshakes; the outer endpoint timeout still bounds the total.
        assert_eq!(
            per_address_attempt_timeout(Some(Duration::from_millis(300)), 3),
            Some(MIN_QUIC_PER_ADDRESS_ATTEMPT)
        );
        // No endpoint budget: per-address attempts stay unbounded.
        assert_eq!(per_address_attempt_timeout(None, 4), None);
    }

    #[test]
    fn quic_receive_window_invariants() {
        const {
            assert!(
                CLIENT_QUIC_CONNECTION_RECEIVE_WINDOW >= CLIENT_QUIC_STREAM_RECEIVE_WINDOW,
                "connection receive window must be >= stream receive window"
            );
        }
        let transport =
            client_transport_config(None, Duration::from_secs(5)).expect("valid transport config");
        let debug = format!("{transport:?}");
        assert!(debug.contains(&format!(
            "stream_receive_window: {CLIENT_QUIC_STREAM_RECEIVE_WINDOW}"
        )));
        assert!(debug.contains(&format!(
            "receive_window: {CLIENT_QUIC_CONNECTION_RECEIVE_WINDOW}"
        )));
    }

    #[tokio::test]
    async fn c15_01_quic_resolve_uses_bounded_resolver_and_deducts_dns_budget() {
        assert_eq!(
            resolve("127.0.0.1:443", Some(Duration::from_secs(1)))
                .await
                .unwrap(),
            vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve("[::1]:8443", None).await.unwrap(),
            vec!["[::1]:8443".parse::<SocketAddr>().unwrap()]
        );

        let err = resolve("example.invalid:443", Some(Duration::ZERO))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("failed to resolve QUIC endpoint example.invalid:443"),
            "unexpected QUIC resolve timeout error: {err}"
        );

        let remaining = crate::session::remaining_budget_after_resolve(
            Some(Duration::from_secs(10)),
            Duration::from_secs(4),
        );
        assert_eq!(
            per_address_attempt_timeout(remaining, 2),
            Some(Duration::from_secs(3))
        );
    }

    fn assert_is_io_timed_out(err: &QuicError) {
        let io_err = err
            .downcast_ref::<io::Error>()
            .unwrap_or_else(|| panic!("expected io::Error, got: {err}"));
        assert_eq!(
            io_err.kind(),
            io::ErrorKind::TimedOut,
            "expected io::ErrorKind::TimedOut, got: {io_err}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_02_quic_timeout_errors_preserve_io_timed_out_and_messages() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        // 1. DNS timeout with active budget yields io::ErrorKind::TimedOut and keeps message.
        let resolve_err = resolve("example.invalid:443", Some(Duration::ZERO))
            .await
            .unwrap_err();
        assert_is_io_timed_out(&resolve_err);
        assert!(
            resolve_err
                .to_string()
                .contains("failed to resolve QUIC endpoint example.invalid:443"),
            "unexpected resolve timeout error: {resolve_err}"
        );

        // Unbudgeted or non-TimedOut resolve errors must NOT produce io::ErrorKind::TimedOut.
        let unbudgeted_timeout = map_resolve_error(
            "example.invalid:443",
            None,
            &io::Error::from(io::ErrorKind::TimedOut),
        );
        assert!(unbudgeted_timeout.downcast_ref::<io::Error>().is_none());
        let non_timeout = map_resolve_error(
            "example.invalid:443",
            Some(Duration::from_secs(1)),
            &io::Error::from(io::ErrorKind::NotFound),
        );
        assert!(non_timeout.downcast_ref::<io::Error>().is_none());

        // 2. Post-resolve exhausted budget yields io::ErrorKind::TimedOut.
        let exhausted_err = remaining_budget_or_timeout(
            "example.invalid:443",
            Some(Duration::from_secs(2)),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_is_io_timed_out(&exhausted_err);
        assert!(
            exhausted_err
                .to_string()
                .contains("DNS resolution for QUIC endpoint example.invalid:443 exhausted budget"),
            "unexpected exhausted budget error: {exhausted_err}"
        );
        assert_eq!(
            remaining_budget_or_timeout(
                "example.invalid:443",
                Some(Duration::from_secs(2)),
                Duration::from_secs(1),
            )
            .unwrap(),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            remaining_budget_or_timeout("example.invalid:443", None, Duration::from_secs(5))
                .unwrap(),
            None
        );

        // 3. Per-address handshake timeout yields io::ErrorKind::TimedOut; non-timeout does not.
        let hs_timeout = handshake_with_deadline(
            addr,
            Some(Duration::from_millis(20)),
            Some(tokio::time::Instant::now() + Duration::from_millis(20)),
            std::future::pending::<Result<(), &str>>(),
        )
        .await
        .unwrap_err();
        assert_is_io_timed_out(&hs_timeout);
        assert!(
            hs_timeout
                .to_string()
                .contains("exceeded per-address budget"),
            "unexpected handshake timeout error: {hs_timeout}"
        );
        let hs_non_timeout = handshake_with_deadline(
            addr,
            Some(Duration::from_secs(5)),
            Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            std::future::ready(Err::<(), &str>("tls alert")),
        )
        .await
        .unwrap_err();
        assert!(hs_non_timeout.downcast_ref::<io::Error>().is_none());

        // 4. Per-address accept_bi timeout yields io::ErrorKind::TimedOut; non-timeout does not.
        let accept_timeout = accept_bi_with_deadline(
            addr,
            Some(Duration::from_millis(20)),
            Some(tokio::time::Instant::now() + Duration::from_millis(20)),
            std::future::pending::<Result<(), &str>>,
        )
        .await
        .unwrap_err();
        assert_is_io_timed_out(&accept_timeout);
        assert!(
            accept_timeout.to_string().contains("exceeded budget"),
            "unexpected accept_bi timeout error: {accept_timeout}"
        );
        let accept_non_timeout = accept_bi_with_deadline(
            addr,
            Some(Duration::from_secs(5)),
            Some(tokio::time::Instant::now() + Duration::from_secs(5)),
            || std::future::ready(Err::<(), &str>("connection lost")),
        )
        .await
        .unwrap_err();
        assert!(accept_non_timeout.downcast_ref::<io::Error>().is_none());

        // 5. Unbudgeted helpers (`None` deadline) execute futures directly.
        handshake_with_deadline(addr, None, None, std::future::ready(Ok::<(), &str>(())))
            .await
            .unwrap();
        accept_bi_with_deadline(addr, None, None, || std::future::ready(Ok::<(), &str>(())))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn c16_03_shared_addr_deadline_bounds_accept_bi_to_remaining_budget() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        // Part A: `accept_bi_with_deadline` enforces the remaining `addr_deadline`
        // (40ms) rather than opening a fresh `per_address_deadline` (10s). A 5s
        // control-stream delay would succeed under a fresh 10s budget, but must
        // time out promptly against the remaining deadline.
        let slow_accept_completed = Arc::new(AtomicBool::new(false));
        let slow_accept_completed_ref = Arc::clone(&slow_accept_completed);
        let remaining_deadline = tokio::time::Instant::now() + Duration::from_millis(40);
        let err = accept_bi_with_deadline(
            addr,
            Some(Duration::from_secs(10)),
            Some(remaining_deadline),
            move || async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                slow_accept_completed_ref.store(true, Ordering::SeqCst);
                Ok::<(), &str>(())
            },
        )
        .await
        .unwrap_err();
        assert_is_io_timed_out(&err);
        assert!(err.to_string().contains("accepting QUIC control stream"));
        assert!(err.to_string().contains("exceeded budget 10s"));
        assert!(!slow_accept_completed.load(Ordering::SeqCst));

        // Part B: Two-stage per-address loop shares one `addr_deadline` across
        // `connecting` and `accept_bi`. With a 600ms per-address budget, after
        // `connecting` consumes 250ms, `accept_bi` waiting 500ms (< 600ms full
        // budget, but > 350ms remaining) must NOT succeed and must fail with
        // TimedOut instead of doubling to 2 * per_address_deadline.
        let handshake_done = Arc::new(AtomicBool::new(false));
        let accept_entered = Arc::new(AtomicBool::new(false));
        let accept_done = Arc::new(AtomicBool::new(false));
        let budget = Some(Duration::from_millis(600));
        let err = connect_addrs_with_budget_using("shared.example:443", &[addr], budget, {
            let handshake_done = Arc::clone(&handshake_done);
            let accept_entered = Arc::clone(&accept_entered);
            let accept_done = Arc::clone(&accept_done);
            move |target, addr_deadline| {
                let handshake_done = Arc::clone(&handshake_done);
                let accept_entered = Arc::clone(&accept_entered);
                let accept_done = Arc::clone(&accept_done);
                async move {
                    handshake_with_deadline(target, budget, addr_deadline, async {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        Ok::<(), &str>(())
                    })
                    .await?;
                    handshake_done.store(true, Ordering::SeqCst);
                    accept_bi_with_deadline(target, budget, addr_deadline, || async {
                        accept_entered.store(true, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        accept_done.store(true, Ordering::SeqCst);
                        Ok::<(), &str>(())
                    })
                    .await
                }
            }
        })
        .await
        .unwrap_err();

        assert_is_io_timed_out(&err);
        assert!(handshake_done.load(Ordering::SeqCst));
        assert!(accept_entered.load(Ordering::SeqCst));
        assert!(
            !accept_done.load(Ordering::SeqCst),
            "accept_bi must not receive a fresh full budget after connecting consumed part of it"
        );
        assert!(
            err.to_string().contains("accepting QUIC control stream")
                && err.to_string().contains("exceeded budget"),
            "unexpected shared-deadline error: {err}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_03_pre_expired_addr_deadline_skips_accept_bi_and_fails_over_to_next_address() {
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let addr1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:443".parse().unwrap();

        // Part A: An already-expired deadline must short-circuit before calling
        // or polling an immediately-ready `accept_bi` future (guarding against
        // tokio `Timeout::poll` polling the inner future once before checking
        // the expired timer).
        let now = tokio::time::Instant::now();
        let past = now.checked_sub(Duration::from_millis(1)).unwrap_or(now);
        for expired in [now, past] {
            let calls = Arc::new(AtomicUsize::new(0));
            let calls_ref = Arc::clone(&calls);
            let err = accept_bi_with_deadline(
                addr1,
                Some(Duration::from_millis(50)),
                Some(expired),
                move || {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok::<(), &str>(()))
                },
            )
            .await
            .unwrap_err();
            assert_is_io_timed_out(&err);
            assert!(err.to_string().contains("accepting QUIC control stream"));
            assert!(err.to_string().contains("exceeded budget"));
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "pre-expired deadline must never invoke or poll accept_bi"
            );
        }

        // Part B: Multi-address failover — when address 1 finishes `connecting`
        // and reaches `addr_deadline` before `accept_bi`, it skips `accept_bi`
        // immediately (0 invocations), runs cleanup, and advances to address 2
        // with a fresh per-address deadline.
        let addr1_accept_calls = Arc::new(AtomicUsize::new(0));
        let addr1_closed = Arc::new(AtomicBool::new(false));
        let attempted = Arc::new(Mutex::new(Vec::<(SocketAddr, tokio::time::Instant)>::new()));
        let budget = Some(Duration::from_millis(30));

        let winner =
            connect_addrs_with_budget_using("dual-stack.example:443", &[addr1, addr2], budget, {
                let addr1_accept_calls = Arc::clone(&addr1_accept_calls);
                let addr1_closed = Arc::clone(&addr1_closed);
                let attempted = Arc::clone(&attempted);
                move |target, addr_deadline| {
                    let addr1_accept_calls = Arc::clone(&addr1_accept_calls);
                    let addr1_closed = Arc::clone(&addr1_closed);
                    let attempted = Arc::clone(&attempted);
                    async move {
                        let deadline = addr_deadline.expect("budgeted address must have deadline");
                        attempted.lock().unwrap().push((target, deadline));
                        handshake_with_deadline(
                            target,
                            budget,
                            addr_deadline,
                            std::future::ready(Ok::<(), &str>(())),
                        )
                        .await?;
                        if target == addr1 {
                            // Deterministically advance past `addr1`'s deadline before `accept_bi`.
                            tokio::time::sleep_until(deadline).await;
                            let res =
                                accept_bi_with_deadline(target, budget, addr_deadline, || {
                                    addr1_accept_calls.fetch_add(1, Ordering::SeqCst);
                                    std::future::ready(Ok::<SocketAddr, &str>(target))
                                })
                                .await;
                            if res.is_err() {
                                addr1_closed.store(true, Ordering::SeqCst);
                            }
                            res
                        } else {
                            accept_bi_with_deadline(target, budget, addr_deadline, || {
                                std::future::ready(Ok::<SocketAddr, &str>(target))
                            })
                            .await
                        }
                    }
                }
            })
            .await
            .expect("second address must succeed after first address pre-expires before accept_bi");

        assert_eq!(winner, addr2);
        assert_eq!(addr1_accept_calls.load(Ordering::SeqCst), 0);
        assert!(addr1_closed.load(Ordering::SeqCst));
        {
            let log = attempted.lock().unwrap();
            assert_eq!(log.len(), 2);
            assert_eq!(log[0].0, addr1);
            assert_eq!(log[1].0, addr2);
            assert!(
                log[1].1 > log[0].1,
                "second address must receive a fresh per-address deadline"
            );
        }

        // Part C: Single-address pre-exhaustion surfaces TimedOut directly.
        let single_calls = Arc::new(AtomicUsize::new(0));
        let single_err = connect_addrs_with_budget_using("single.example:443", &[addr1], budget, {
            let single_calls = Arc::clone(&single_calls);
            move |target, addr_deadline| {
                let single_calls = Arc::clone(&single_calls);
                async move {
                    let deadline = addr_deadline.expect("budgeted address must have deadline");
                    tokio::time::sleep_until(deadline).await;
                    accept_bi_with_deadline(target, budget, addr_deadline, || {
                        single_calls.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Ok::<(), &str>(()))
                    })
                    .await
                }
            }
        })
        .await
        .unwrap_err();
        assert_is_io_timed_out(&single_err);
        assert_eq!(single_calls.load(Ordering::SeqCst), 0);
        assert!(
            single_err
                .to_string()
                .contains("accepting QUIC control stream")
                && single_err.to_string().contains("exceeded budget"),
            "unexpected single-address pre-expired error: {single_err}"
        );
    }
}
