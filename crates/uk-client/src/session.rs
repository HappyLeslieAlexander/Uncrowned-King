//! Client-side UK session setup.

use std::{
    collections::HashMap,
    error::Error,
    fmt,
    future::Future,
    io,
    net::{SocketAddr, ToSocketAddrs as _},
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use rand::RngCore;
use rustls::{ClientConfig as TlsClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{Semaphore, watch},
    time,
};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};
use uk_auth::{AuthAck, AuthChallenge, AuthResponse, AuthResponseV3, EXPORTER_LABEL_V3, unix_now};
use uk_proto::{
    BoxedCarrierReader, BoxedCarrierWriter, BoxedDatagramChannel, ErrorCode, ErrorPayload, Frame,
    FrameLimits, FrameType, MAX_FRAME_PAYLOAD_SIZE, MAX_NEGOTIATED_FLOWS, PROTOCOL_REVISION_V1_0,
    PROTOCOL_REVISION_V3_0, SettingKey, Settings, random_padding_frame, read_frame,
    validate_connection_frame, write_frame, write_frames,
};
use zeroize::Zeroizing;

use crate::{
    config::{CarrierKind, ClientConfig},
    tls,
};

type AnyError = Box<dyn Error + Send + Sync>;

#[derive(Clone)]
enum CarrierTlsMaterial {
    Standard {
        tls_config: Arc<TlsClientConfig>,
        server_name: ServerName<'static>,
    },
    Stealth(Arc<uk_stealth::StealthClientConfig>),
}

/// A live, authenticated client carrier presented as a single duplex stream.
///
/// Wraps carrier-neutral boxed channel halves so the relay layer and tests can
/// treat every carrier (TLS/TCP, QUIC) as one `AsyncRead + AsyncWrite` value
/// and split it with [`tokio::io::split`].
pub struct ClientCarrier {
    reader: BoxedCarrierReader,
    writer: BoxedCarrierWriter,
    datagrams: Option<BoxedDatagramChannel>,
}

impl ClientCarrier {
    pub(crate) fn new(
        reader: BoxedCarrierReader,
        writer: BoxedCarrierWriter,
        datagrams: Option<BoxedDatagramChannel>,
    ) -> Self {
        Self {
            reader,
            writer,
            datagrams,
        }
    }

    /// Splits the carrier into its reliable channel halves and optional
    /// datagram channel for the relay to drive.
    pub(crate) fn into_parts(
        self,
    ) -> (
        BoxedCarrierReader,
        BoxedCarrierWriter,
        Option<BoxedDatagramChannel>,
    ) {
        (self.reader, self.writer, self.datagrams)
    }
}

impl AsyncRead for ClientCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.writer).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.writer).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.writer).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndpointAttemptOutcome {
    Succeeded,
    Failed(EndpointFailurePhase),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndpointFailurePhase {
    Tcp,
    Tls,
    FallbackDetected,
    Auth,
    Settings,
    Timeout,
    Protocol,
    Other,
}

impl EndpointFailurePhase {
    pub(crate) const ALL: [Self; 8] = [
        Self::Tcp,
        Self::Tls,
        Self::FallbackDetected,
        Self::Auth,
        Self::Settings,
        Self::Timeout,
        Self::Protocol,
        Self::Other,
    ];

    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Tcp => 0,
            Self::Tls => 1,
            Self::FallbackDetected => 2,
            Self::Auth => 3,
            Self::Settings => 4,
            Self::Timeout => 5,
            Self::Protocol => 6,
            Self::Other => 7,
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::FallbackDetected => "fallback_detected",
            Self::Auth => "auth",
            Self::Settings => "settings",
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
            Self::Other => "other",
        }
    }
}

#[derive(Debug)]
struct EndpointAttemptError {
    index: usize,
    endpoint: String,
    error: AnyError,
}

#[derive(Debug)]
struct ConnectAttemptsError {
    attempts: Vec<EndpointAttemptError>,
    /// Set when the endpoint loop stopped early because the server definitively
    /// rejected the configured credentials, so the remaining endpoints were
    /// never dialled.
    credential_rejection: bool,
}

impl fmt::Display for ConnectAttemptsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.attempts.is_empty() {
            return formatter.write_str("no server endpoints configured");
        }

        write!(
            formatter,
            "failed to establish authenticated UK session after {} endpoint attempt(s)",
            self.attempts.len()
        )?;
        for attempt in &self.attempts {
            write!(
                formatter,
                "; [{}] {}: {}",
                attempt.index, attempt.endpoint, attempt.error
            )?;
        }
        if self.credential_rejection {
            formatter.write_str(
                "; the server rejected these credentials, so the remaining endpoints were not tried",
            )?;
        }
        Ok(())
    }
}

impl Error for ConnectAttemptsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.attempts
            .last()
            .map(|attempt| attempt.error.as_ref() as &(dyn Error + 'static))
    }
}

#[derive(Debug)]
struct HandshakePhaseError {
    phase: &'static str,
    failure_phase: EndpointFailurePhase,
    source: AnyError,
}

#[derive(Debug)]
struct ServerHandshakeError {
    code: ErrorCode,
}

impl fmt::Display for HandshakePhaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} failed: {}", self.phase, self.source)
    }
}

impl Error for HandshakePhaseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

impl fmt::Display for ServerHandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            ErrorCode::AuthFailed => formatter.write_str("authentication failed"),
            code => write!(formatter, "server returned handshake error: {code:?}"),
        }
    }
}

impl Error for ServerHandshakeError {}

/// Connects to the configured server and completes UK authentication.
#[cfg(test)]
pub async fn connect_authenticated(
    config: &ClientConfig,
) -> Result<(ClientCarrier, Settings), AnyError> {
    connect_authenticated_observed(config, |_| {}).await
}

#[cfg(test)]
pub(crate) async fn connect_authenticated_observed<F>(
    config: &ClientConfig,
    observe: F,
) -> Result<(ClientCarrier, Settings), AnyError>
where
    F: FnMut(EndpointAttemptOutcome),
{
    let epoch = degraded_epoch();
    connect_authenticated_observed_with_epoch(config, epoch, observe).await
}

#[cfg(test)]
pub(crate) async fn connect_authenticated_observed_with_epoch<F>(
    config: &ClientConfig,
    epoch: u64,
    observe: F,
) -> Result<(ClientCarrier, Settings), AnyError>
where
    F: FnMut(EndpointAttemptOutcome),
{
    connect_authenticated_with_trust(config, epoch, None, None, observe).await
}

pub(crate) async fn connect_authenticated_with_trust<F>(
    config: &ClientConfig,
    epoch: u64,
    trust: Option<&crate::config_state::ValidatedTrust>,
    overrides: Option<crate::quic::QuicTransportOverrides>,
    observe: F,
) -> Result<(ClientCarrier, Settings), AnyError>
where
    F: FnMut(EndpointAttemptOutcome),
{
    config.validate_network_endpoints()?;
    config.validate_auth_material()?;
    connect_authenticated_inner_with_tls_loader(
        config,
        handshake_timeout(config.handshake_timeout_seconds()),
        overrides,
        epoch,
        load_snapshot_tls(config, trust),
        observe,
    )
    .await
}

/// `(cooldown deadline, config epoch that recorded the penalty)`.
type DegradedEndpointEntry = (Instant, u64);

static DEGRADED_ENDPOINTS: LazyLock<StdMutex<HashMap<String, DegradedEndpointEntry>>> =
    LazyLock::new(|| StdMutex::new(HashMap::new()));
static DEGRADED_EPOCH: AtomicU64 = AtomicU64::new(0);
const DEGRADED_COOLDOWN: Duration = Duration::from_secs(180);

pub(crate) fn degraded_epoch() -> u64 {
    DEGRADED_EPOCH.load(Ordering::Acquire)
}

pub(crate) fn is_endpoint_degraded(endpoint: &str, epoch: u64) -> bool {
    let Ok(mut map) = DEGRADED_ENDPOINTS.lock() else {
        return false;
    };
    let now = Instant::now();
    map.retain(|_, (until, _)| *until > now);
    // Penalties belong to the config generation that observed the failure:
    // after a reload, an old-generation connect still in flight must not
    // impose its 180s cooldown on the new configuration's endpoints.
    map.get(endpoint)
        .is_some_and(|(_, marked_epoch)| *marked_epoch == epoch)
}

fn mark_endpoint_degraded(endpoint: &str, epoch: u64) {
    if let Ok(mut map) = DEGRADED_ENDPOINTS.lock() {
        // `clear_degraded_endpoints()` advances `DEGRADED_EPOCH` while holding
        // this same lock, so checking here prevents a stale in-flight dial from
        // overwriting a newer generation's degradation entry.
        if DEGRADED_EPOCH.load(Ordering::Acquire) != epoch {
            return;
        }
        map.insert(
            endpoint.to_owned(),
            (Instant::now() + DEGRADED_COOLDOWN, epoch),
        );
    }
}

fn clear_endpoint_degraded(endpoint: &str, epoch: u64) {
    if let Ok(mut map) = DEGRADED_ENDPOINTS.lock() {
        if DEGRADED_EPOCH.load(Ordering::Acquire) != epoch {
            return;
        }
        map.remove(endpoint);
    }
}

/// Clears all degraded-endpoint cooldowns and starts a new degradation epoch,
/// returning the newly active epoch so config reload can bind it atomically to
/// the new config generation.
///
/// Called when a config reload is applied: the operator just changed the
/// network posture (possibly fixing whatever degraded the endpoint), so
/// penalties recorded under the old config must not linger for up to
/// `DEGRADED_COOLDOWN` on reused endpoints — including penalties that an
/// old-generation connect writes *after* this clear.
pub(crate) fn clear_degraded_endpoints() -> u64 {
    let mut map = DEGRADED_ENDPOINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.clear();
    DEGRADED_EPOCH
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
}

/// Serializes unit tests that mutate the process-global degraded-endpoint
/// state (including `ClientSessionManager::reload`, which calls
/// [`clear_degraded_endpoints`]) so a parallel reload test cannot bump
/// `DEGRADED_EPOCH` between another test's epoch capture and its assertion.
#[cfg(test)]
static DEGRADED_STATE_LOCK: LazyLock<StdMutex<()>> = LazyLock::new(|| StdMutex::new(()));

#[cfg(test)]
pub(crate) fn lock_degraded_state() -> std::sync::MutexGuard<'static, ()> {
    DEGRADED_STATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
async fn load_carrier_tls_material(config: &ClientConfig) -> Result<CarrierTlsMaterial, AnyError> {
    load_snapshot_tls(config, None).await
}

async fn load_snapshot_tls(
    config: &ClientConfig,
    trust: Option<&crate::config_state::ValidatedTrust>,
) -> Result<CarrierTlsMaterial, AnyError> {
    use crate::config_state::ValidatedTrust;
    if config.stealth_enabled() {
        let custom_roots = if let Some(ValidatedTrust::StealthCa(roots)) = trust {
            Some(roots.as_ref().clone())
        } else if config.ca_cert_path.trim().is_empty() {
            None
        } else {
            Some(
                tls::shared_ca_certs(&config.ca_cert_path)
                    .await?
                    .as_ref()
                    .clone(),
            )
        };
        let stealth = config
            .build_stealth_client_config(custom_roots)?
            .ok_or("stealth configuration unexpectedly absent")?;
        Ok(CarrierTlsMaterial::Stealth(Arc::new(stealth)))
    } else {
        let tls_config = if let Some(ValidatedTrust::Standard(roots)) = trust {
            Arc::clone(roots)
        } else {
            tls::shared_client_config(&config.ca_cert_path).await?
        };
        let server_name = tls::server_name(config.server_name.clone())?;
        Ok(CarrierTlsMaterial::Standard {
            tls_config,
            server_name,
        })
    }
}

async fn connect_authenticated_inner_with_tls_loader<LFut, F>(
    config: &ClientConfig,
    endpoint_timeout: Option<Duration>,
    overrides: Option<crate::quic::QuicTransportOverrides>,
    epoch: u64,
    load_tls: LFut,
    mut observe: F,
) -> Result<(ClientCarrier, Settings), AnyError>
where
    LFut: Future<Output = Result<CarrierTlsMaterial, AnyError>>,
    F: FnMut(EndpointAttemptOutcome),
{
    // Loaded once per connect, off the runtime worker, and reused by every
    // endpoint attempt below: neither the TLS/TCP nor the QUIC carrier may
    // re-read the CA bundle while dialling. `epoch` was captured BEFORE this
    // await (or bound to the config snapshot) so a concurrent SIGHUP reload
    // while CA loading is suspended can never let this dial adopt the new
    // generation's degradation epoch.
    let tls_material = load_tls.await?;
    let mut attempts = Vec::new();
    let mut credential_rejection = false;

    let raw_endpoints = config.server_endpoints();
    let mut healthy = Vec::new();
    let mut degraded = Vec::new();
    for ep in raw_endpoints {
        if is_endpoint_degraded(ep, epoch) {
            degraded.push(ep);
        } else {
            healthy.push(ep);
        }
    }
    let ordered_endpoints = if healthy.is_empty() {
        degraded
    } else {
        healthy.extend(degraded);
        healthy
    };

    for (index, endpoint) in ordered_endpoints.into_iter().enumerate() {
        match connect_authenticated_endpoint_with_timeout(
            config,
            &tls_material,
            endpoint,
            endpoint_timeout,
            overrides.clone(),
        )
        .await
        {
            Ok(session) => {
                clear_endpoint_degraded(endpoint, epoch);
                observe(EndpointAttemptOutcome::Succeeded);
                return Ok(session);
            }
            Err(err) => {
                let failure_phase = endpoint_failure_phase(&err);
                credential_rejection = is_credential_rejection(&err);
                let is_quic_transport_failure = matches!(
                    crate::config::parse_endpoint(endpoint),
                    Ok((CarrierKind::Quic, _))
                ) && matches!(
                    failure_phase,
                    EndpointFailurePhase::Tls
                        | EndpointFailurePhase::Tcp
                        | EndpointFailurePhase::Timeout
                );
                if (failure_phase == EndpointFailurePhase::Timeout || is_quic_transport_failure)
                    && !credential_rejection
                {
                    mark_endpoint_degraded(endpoint, epoch);
                }
                observe(EndpointAttemptOutcome::Failed(failure_phase));
                warn!(
                    event = "client.session.connect_endpoint_failed",
                    attempt = index,
                    server_addr = %endpoint,
                    failure_phase = failure_phase.label(),
                    credential_rejection,
                    error = %err
                );
                attempts.push(EndpointAttemptError {
                    index,
                    endpoint: endpoint.to_owned(),
                    error: err,
                });
                if credential_rejection {
                    // The credentials, not this carrier, are what the server
                    // refused. Every remaining endpoint would replay the same
                    // full handshake only to be rejected identically, costing
                    // another `handshake_timeout` per SOCKS connection.
                    break;
                }
            }
        }
    }

    Err(Box::new(ConnectAttemptsError {
        attempts,
        credential_rejection,
    }))
}

async fn connect_authenticated_endpoint_with_timeout(
    config: &ClientConfig,
    tls_material: &CarrierTlsMaterial,
    endpoint: &str,
    endpoint_timeout: Option<Duration>,
    overrides: Option<crate::quic::QuicTransportOverrides>,
) -> Result<(ClientCarrier, Settings), AnyError> {
    if let Some(timeout) = endpoint_timeout {
        match time::timeout(
            timeout,
            connect_authenticated_endpoint(
                config,
                tls_material,
                endpoint,
                overrides,
                endpoint_timeout,
            ),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(phase_error(
                "client handshake",
                EndpointFailurePhase::Timeout,
                format!("deadline exceeded for {endpoint} after {timeout:?}"),
            )),
        }
    } else {
        connect_authenticated_endpoint(config, tls_material, endpoint, overrides, endpoint_timeout)
            .await
    }
}

async fn connect_authenticated_endpoint(
    config: &ClientConfig,
    tls_material: &CarrierTlsMaterial,
    endpoint: &str,
    overrides: Option<crate::quic::QuicTransportOverrides>,
    endpoint_timeout: Option<Duration>,
) -> Result<(ClientCarrier, Settings), AnyError> {
    let (carrier, addr) = crate::config::parse_endpoint(endpoint)
        .map_err(|err| phase_error("parse endpoint", EndpointFailurePhase::Other, err))?;
    match tls_material {
        CarrierTlsMaterial::Stealth(stealth_config) => {
            if carrier != CarrierKind::Tls {
                return Err(phase_error(
                    "stealth carrier selection",
                    EndpointFailurePhase::Other,
                    "stealth mode supports TCP/TLS endpoints only",
                ));
            }
            let (reader, writer, exporter) =
                establish_stealth_tls_carrier(stealth_config, addr, endpoint_timeout).await?;
            authenticate_stealth_v3_over_carrier(config, reader, writer, exporter).await
        }
        CarrierTlsMaterial::Standard {
            tls_config,
            server_name,
        } => {
            let (reader, writer, exporter, datagrams) = match carrier {
                CarrierKind::Tls => {
                    // Wrapping the shared config in a connector is a pointer copy, so
                    // each attempt can have its own without re-reading the CA bundle.
                    let connector = tls::connector_from(Arc::clone(tls_config));
                    establish_tls_carrier(&connector, server_name.clone(), addr, endpoint_timeout)
                        .await?
                }
                CarrierKind::Quic => {
                    establish_quic_carrier(config, tls_config, addr, overrides, endpoint_timeout)
                        .await?
                }
            };
            authenticate_over_carrier(config, reader, writer, exporter, datagrams).await
        }
    }
}

/// Floor for one address's share of the TCP handshake budget when an endpoint
/// resolves to multiple addresses (mirrors `quic::MIN_QUIC_PER_ADDRESS_ATTEMPT`).
const MIN_TCP_PER_ADDRESS_ATTEMPT: Duration = Duration::from_secs(1);

/// Maximum concurrent blocking OS DNS lookups for carrier endpoints across the
/// client process. Each `OwnedSemaphorePermit` is moved inside `spawn_blocking`
/// so caller cancellations or timeouts never release a permit while
/// `getaddrinfo` is still running on a blocking worker thread.
const CARRIER_DNS_MAX_CONCURRENT_LOOKUPS: usize = 8;

type CarrierDnsResult = Result<Vec<SocketAddr>, (io::ErrorKind, String)>;
type CarrierDnsInFlightMap = HashMap<String, Arc<watch::Sender<Option<CarrierDnsResult>>>>;

struct CarrierDnsCleanupGuard {
    in_flight: Arc<StdMutex<CarrierDnsInFlightMap>>,
    key: String,
    tx: Arc<watch::Sender<Option<CarrierDnsResult>>>,
    published: bool,
}

impl CarrierDnsCleanupGuard {
    fn remove_if_current(&self) {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .get(&self.key)
            .is_some_and(|current| Arc::ptr_eq(current, &self.tx))
        {
            guard.remove(&self.key);
        }
    }

    fn abandon_if_no_waiters(&mut self) -> bool {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.tx.receiver_count() == 0 {
            if guard
                .get(&self.key)
                .is_some_and(|current| Arc::ptr_eq(current, &self.tx))
            {
                guard.remove(&self.key);
            }
            self.published = true;
            return true;
        }
        false
    }
}

impl Drop for CarrierDnsCleanupGuard {
    fn drop(&mut self) {
        if !self.published {
            self.remove_if_current();
            let _ = self.tx.send(Some(Err((
                io::ErrorKind::Other,
                "carrier DNS lookup task aborted".to_owned(),
            ))));
        }
    }
}

/// Process-wide bounded single-flight DNS resolver for carrier endpoints.
///
/// Coalesces concurrent lookups for the same normalized `(host, port)` key
/// without caching completed results (so DNS rotation and `SIGHUP` endpoint
/// changes take effect immediately), and bounds in-flight blocking
/// `getaddrinfo` calls behind a semaphore whose `OwnedSemaphorePermit` stays
/// inside `spawn_blocking` until resolution returns.
struct CarrierDnsResolver {
    permits: Arc<Semaphore>,
    in_flight: Arc<StdMutex<CarrierDnsInFlightMap>>,
}

static CARRIER_DNS_RESOLVER: LazyLock<CarrierDnsResolver> =
    LazyLock::new(|| CarrierDnsResolver::new(CARRIER_DNS_MAX_CONCURRENT_LOOKUPS));

impl CarrierDnsResolver {
    fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
            in_flight: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    async fn resolve(
        &self,
        endpoint: &str,
        timeout: Option<Duration>,
    ) -> Result<Vec<SocketAddr>, io::Error> {
        self.resolve_with_lookup(endpoint, timeout, |target| {
            target
                .to_socket_addrs()
                .map(Iterator::collect)
                .map_err(|err| (err.kind(), err.to_string()))
        })
        .await
    }

    async fn resolve_with_lookup<F>(
        &self,
        endpoint: &str,
        timeout: Option<Duration>,
        lookup_fn: F,
    ) -> Result<Vec<SocketAddr>, io::Error>
    where
        F: FnOnce(String) -> CarrierDnsResult + Send + 'static,
    {
        // Fast path for IPv4/IPv6 socket literals: never acquire a semaphore
        // permit or touch Tokio's blocking thread pool.
        if let Ok(addr) = endpoint.parse::<SocketAddr>() {
            return Ok(vec![addr]);
        }
        if timeout == Some(Duration::ZERO) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS lookup for carrier endpoint '{endpoint}' timed out"),
            ));
        }

        let key = endpoint.trim().to_ascii_lowercase();
        let mut rx = {
            let mut guard = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(&key) {
                existing.subscribe()
            } else {
                let (tx, rx) = watch::channel(None);
                let tx = Arc::new(tx);
                guard.insert(key.clone(), Arc::clone(&tx));
                Self::spawn_lookup_worker(
                    Arc::clone(&self.permits),
                    Arc::clone(&self.in_flight),
                    key,
                    endpoint.to_owned(),
                    tx,
                    lookup_fn,
                );
                rx
            }
        };

        let waited = if let Some(limit) = timeout {
            match time::timeout(limit, rx.wait_for(Option::is_some)).await {
                Ok(res) => res,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("DNS lookup for carrier endpoint '{endpoint}' timed out"),
                    ));
                }
            }
        } else {
            rx.wait_for(Option::is_some).await
        };

        match waited {
            Ok(value) => match value.as_ref().cloned() {
                Some(Ok(addrs)) => Ok(addrs),
                Some(Err((kind, msg))) => Err(io::Error::new(kind, msg)),
                None => Err(io::Error::other("carrier DNS lookup produced no result")),
            },
            Err(_) => Err(io::Error::other(format!(
                "DNS lookup for carrier endpoint '{endpoint}' channel closed"
            ))),
        }
    }

    fn spawn_lookup_worker<F>(
        permits: Arc<Semaphore>,
        in_flight: Arc<StdMutex<CarrierDnsInFlightMap>>,
        key: String,
        endpoint: String,
        tx: Arc<watch::Sender<Option<CarrierDnsResult>>>,
        lookup_fn: F,
    ) where
        F: FnOnce(String) -> CarrierDnsResult + Send + 'static,
    {
        tokio::spawn(async move {
            let mut cleanup = CarrierDnsCleanupGuard {
                in_flight,
                key,
                tx,
                published: false,
            };
            // Wait for a semaphore permit unless every caller waiting on this
            // key has already cancelled or timed out before we enter
            // `spawn_blocking`.
            let permit = loop {
                tokio::select! {
                    biased;
                    acquired = Arc::clone(&permits).acquire_owned() => {
                        break acquired.ok();
                    }
                    () = cleanup.tx.closed() => {
                        if cleanup.abandon_if_no_waiters() {
                            return;
                        }
                    }
                }
            };
            let result = if let Some(permit) = permit {
                // Re-check under the in-flight lock before committing a
                // blocking worker thread so abandoned lookups never launch
                // orphaned `getaddrinfo` calls after permits free up.
                if cleanup.abandon_if_no_waiters() {
                    drop(permit);
                    return;
                }
                // Once `spawn_blocking` starts, `permit` stays moved inside
                // the closure until `lookup_fn` returns, even if all async
                // callers cancel or time out.
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    lookup_fn(endpoint)
                })
                .await
                .unwrap_or_else(|err| {
                    Err((
                        io::ErrorKind::Other,
                        format!("carrier DNS lookup worker failed: {err}"),
                    ))
                })
            } else {
                Err((
                    io::ErrorKind::Other,
                    "carrier DNS semaphore closed".to_owned(),
                ))
            };
            cleanup.remove_if_current();
            cleanup.published = true;
            let _ = cleanup.tx.send(Some(result));
        });
    }

    #[cfg(test)]
    fn in_flight_waiter_count(&self, endpoint: &str) -> usize {
        let key = endpoint.trim().to_ascii_lowercase();
        let guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tx) = guard.get(&key) else {
            return 0;
        };
        tx.receiver_count()
    }

    #[cfg(test)]
    fn has_in_flight(&self, endpoint: &str) -> bool {
        let key = endpoint.trim().to_ascii_lowercase();
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key)
    }

    #[cfg(test)]
    fn in_flight_len(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Resolves a carrier `host:port` endpoint via the process-wide bounded
/// single-flight resolver.
///
/// IP literals (`127.0.0.1:443`, `[::1]:443`) return synchronously without
/// acquiring a semaphore permit or touching Tokio's blocking pool. Domain
/// lookups coalesce concurrent callers for the same normalized endpoint, never
/// cache completed results, and keep their semaphore permit inside
/// `spawn_blocking` until OS resolution returns.
pub(crate) async fn resolve_carrier_endpoint(
    endpoint: &str,
    timeout: Option<Duration>,
) -> Result<Vec<SocketAddr>, io::Error> {
    CARRIER_DNS_RESOLVER.resolve(endpoint, timeout).await
}

/// Subtracts DNS resolution time from an optional endpoint handshake budget
/// before dividing the remaining budget across resolved addresses.
pub(crate) fn remaining_budget_after_resolve(
    budget: Option<Duration>,
    elapsed: Duration,
) -> Option<Duration> {
    budget.map(|limit| limit.saturating_sub(elapsed))
}

fn per_address_tcp_timeout(budget: Option<Duration>, address_count: usize) -> Option<Duration> {
    let budget = budget?;
    if address_count <= 1 {
        return Some(budget);
    }
    Some(
        (budget / u32::try_from(address_count).unwrap_or(u32::MAX))
            .max(MIN_TCP_PER_ADDRESS_ATTEMPT),
    )
}

async fn connect_addrs_with_per_addr_deadline_using<T, F, Fut>(
    endpoint: &str,
    addrs: &[SocketAddr],
    per_addr_deadline: Option<Duration>,
    mut dial: F,
) -> Result<T, AnyError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    if addrs.is_empty() {
        return Err(phase_error(
            "tcp resolve",
            EndpointFailurePhase::Tcp,
            format!("endpoint {endpoint} resolved to no addresses"),
        ));
    }
    let mut last_err = None;
    for &sock_addr in addrs {
        let attempt = if let Some(deadline) = per_addr_deadline {
            match time::timeout(deadline, dial(sock_addr)).await {
                Ok(res) => res.map_err(|err| {
                    phase_error(
                        "tcp connect",
                        EndpointFailurePhase::Tcp,
                        format!("{sock_addr}: {err}"),
                    )
                }),
                Err(_) => Err(phase_error(
                    "tcp connect",
                    EndpointFailurePhase::Timeout,
                    format!("TCP connect to {sock_addr} exceeded per-address budget {deadline:?}"),
                )),
            }
        } else {
            dial(sock_addr).await.map_err(|err| {
                phase_error(
                    "tcp connect",
                    EndpointFailurePhase::Tcp,
                    format!("{sock_addr}: {err}"),
                )
            })
        };
        match attempt {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        phase_error(
            "tcp connect",
            EndpointFailurePhase::Tcp,
            format!("failed to connect to {endpoint}"),
        )
    }))
}

async fn connect_addrs_with_budget_using<T, F, Fut>(
    endpoint: &str,
    addrs: &[SocketAddr],
    attempt_budget: Option<Duration>,
    dial: F,
) -> Result<T, AnyError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let per_addr_deadline = per_address_tcp_timeout(attempt_budget, addrs.len());
    connect_addrs_with_per_addr_deadline_using(endpoint, addrs, per_addr_deadline, dial).await
}

async fn connect_tcp_with_budget(
    addr: &str,
    attempt_budget: Option<Duration>,
) -> Result<TcpStream, AnyError> {
    let resolve_started = Instant::now();
    let addrs = resolve_carrier_endpoint(addr, attempt_budget)
        .await
        .map_err(|err| {
            let phase = if attempt_budget.is_some() && err.kind() == io::ErrorKind::TimedOut {
                EndpointFailurePhase::Timeout
            } else {
                EndpointFailurePhase::Tcp
            };
            phase_error("tcp resolve", phase, err)
        })?;
    let remaining_budget =
        remaining_budget_after_resolve(attempt_budget, resolve_started.elapsed());
    if remaining_budget == Some(Duration::ZERO) {
        return Err(phase_error(
            "tcp resolve",
            EndpointFailurePhase::Timeout,
            format!(
                "DNS resolution for {addr} exhausted endpoint budget {:?}",
                attempt_budget.unwrap_or_default()
            ),
        ));
    }
    connect_addrs_with_budget_using(addr, &addrs, remaining_budget, |sock_addr| async move {
        let tcp = TcpStream::connect(sock_addr).await?;
        if let Err(err) = tcp.set_nodelay(true) {
            drop(tcp);
            return Err(err);
        }
        Ok(tcp)
    })
    .await
}

async fn establish_stealth_tls_carrier(
    stealth_config: &uk_stealth::StealthClientConfig,
    addr: &str,
    endpoint_timeout: Option<Duration>,
) -> Result<(BoxedCarrierReader, BoxedCarrierWriter, Zeroizing<[u8; 32]>), AnyError> {
    let tcp = connect_tcp_with_budget(addr, endpoint_timeout).await?;
    let stream = uk_stealth::connect_stealth_tls(tcp, stealth_config)
        .await
        .map_err(|err| {
            let phase = match err {
                uk_stealth::StealthError::FallbackDetected => {
                    EndpointFailurePhase::FallbackDetected
                }
                _ => EndpointFailurePhase::Tls,
            };
            phase_error("stealth tls connect", phase, err)
        })?;
    let exporter = stream
        .export_keying_material(EXPORTER_LABEL_V3)
        .map_err(|err| phase_error("stealth tls exporter", EndpointFailurePhase::Tls, err))?;
    let (reader, writer) = tokio::io::split(stream);
    Ok((Box::new(reader), Box::new(writer), exporter))
}

type EstablishedCarrierParts = (
    BoxedCarrierReader,
    BoxedCarrierWriter,
    Zeroizing<[u8; 32]>,
    Option<BoxedDatagramChannel>,
);

async fn establish_tls_carrier(
    connector: &TlsConnector,
    server_name: ServerName<'static>,
    addr: &str,
    endpoint_timeout: Option<Duration>,
) -> Result<EstablishedCarrierParts, AnyError> {
    let tcp = connect_tcp_with_budget(addr, endpoint_timeout).await?;
    let stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|err| phase_error("tls connect", EndpointFailurePhase::Tls, err))?;
    finish_tls_carrier(stream)
}

fn finish_tls_carrier<S>(
    stream: tokio_rustls::client::TlsStream<S>,
) -> Result<EstablishedCarrierParts, AnyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tls::verify_alpn(&stream)
        .map_err(|err| phase_error("tls alpn verify", EndpointFailurePhase::Tls, err))?;
    let exporter = tls::exporter(&stream)
        .map_err(|err| phase_error("tls exporter", EndpointFailurePhase::Tls, err))?;
    let (reader, writer) = tokio::io::split(stream);
    // The TLS/TCP carrier has no datagram channel.
    Ok((Box::new(reader), Box::new(writer), exporter, None))
}

async fn establish_quic_carrier(
    config: &ClientConfig,
    tls_config: &Arc<TlsClientConfig>,
    addr: &str,
    overrides: Option<crate::quic::QuicTransportOverrides>,
    endpoint_timeout: Option<Duration>,
) -> Result<
    (
        BoxedCarrierReader,
        BoxedCarrierWriter,
        Zeroizing<[u8; 32]>,
        Option<BoxedDatagramChannel>,
    ),
    AnyError,
> {
    let overrides = overrides.unwrap_or_default();
    let (reader, writer, exporter, datagrams) = crate::quic::connect_with_overrides(
        tls_config.as_ref().clone(),
        addr,
        &config.server_name,
        Some(overrides),
        endpoint_timeout,
    )
    .await
    .map_err(|err| {
        let phase = if endpoint_timeout.is_some()
            && err
                .downcast_ref::<io::Error>()
                .is_some_and(|io_err| io_err.kind() == io::ErrorKind::TimedOut)
        {
            EndpointFailurePhase::Timeout
        } else {
            EndpointFailurePhase::Tls
        };
        phase_error("quic connect", phase, err)
    })?;
    Ok((reader, writer, exporter, Some(datagrams)))
}

/// Runs UK v3 client-speaks-first mutual authentication (`AuthResponseV3` +
/// `Settings` + `Padding` -> `AuthAck` + `Settings` + `Padding`) over an
/// established stealth TLS 1.3 carrier.
#[allow(clippy::too_many_lines)]
async fn authenticate_stealth_v3_over_carrier(
    config: &ClientConfig,
    mut reader: BoxedCarrierReader,
    mut writer: BoxedCarrierWriter,
    exporter: Zeroizing<[u8; 32]>,
) -> Result<(ClientCarrier, Settings), AnyError> {
    let response = AuthResponseV3::new(
        config.key_id.as_bytes(),
        config.secret.as_bytes(),
        &exporter,
        unix_now(),
        Vec::new(),
    )
    .map_err(|err| phase_error("build v3 auth response", EndpointFailurePhase::Auth, err))?;
    let mut response_payload = BytesMut::new();
    response
        .encode(&mut response_payload)
        .map_err(|err| phase_error("encode v3 auth response", EndpointFailurePhase::Auth, err))?;
    let response_frame = Frame::new(FrameType::AuthResponse, 0, 0, response_payload.freeze())
        .map_err(|err| {
            phase_error(
                "build v3 auth response frame",
                EndpointFailurePhase::Auth,
                err,
            )
        })?;

    let client_settings = client_settings_v3(config);
    let mut settings_payload = BytesMut::new();
    client_settings
        .encode(&mut settings_payload)
        .map_err(|err| {
            phase_error(
                "encode v3 client settings",
                EndpointFailurePhase::Settings,
                err,
            )
        })?;
    let settings_frame =
        Frame::new(FrameType::Settings, 0, 0, settings_payload.freeze()).map_err(|err| {
            phase_error(
                "build v3 client settings frame",
                EndpointFailurePhase::Settings,
                err,
            )
        })?;

    let mut rng = rand::rngs::OsRng;
    let padding_frame = random_padding_frame(64, 256, || rng.next_u64()).map_err(|err| {
        phase_error(
            "build v3 handshake padding",
            EndpointFailurePhase::Protocol,
            err,
        )
    })?;

    write_frames(
        &mut writer,
        &[response_frame, settings_frame, padding_frame],
    )
    .await
    .map_err(|err| phase_error("write v3 auth flight", EndpointFailurePhase::Auth, err))?;

    let ack_frame = read_v3_handshake_frame(&mut reader, "read v3 auth ack").await?;
    match ack_frame.header.frame_type {
        FrameType::AuthAck => {
            validate_connection_frame(&ack_frame, FrameType::AuthAck).map_err(|err| {
                phase_error("validate v3 auth ack", EndpointFailurePhase::Protocol, err)
            })?;
            let mut payload = ack_frame.payload;
            let ack = AuthAck::decode(&mut payload).map_err(|err| {
                phase_error("decode v3 auth ack", EndpointFailurePhase::Protocol, err)
            })?;
            ack.verify(config.secret.as_bytes(), &exporter, &response.tag)
                .map_err(|err| {
                    phase_error("verify v3 auth ack", EndpointFailurePhase::Auth, err)
                })?;
        }
        FrameType::Error => return Err(decode_handshake_error_frame(ack_frame)),
        _ => {
            return Err(phase_error(
                "validate v3 auth ack",
                EndpointFailurePhase::Protocol,
                "expected AUTH_ACK from stealth server",
            ));
        }
    }

    let server_settings_frame =
        read_v3_handshake_frame(&mut reader, "read v3 server settings").await?;
    let (settings, negotiated) = match server_settings_frame.header.frame_type {
        FrameType::Settings => {
            validate_connection_frame(&server_settings_frame, FrameType::Settings).map_err(
                |err| {
                    phase_error(
                        "validate v3 server settings",
                        EndpointFailurePhase::Protocol,
                        err,
                    )
                },
            )?;
            let mut payload = server_settings_frame.payload;
            let settings = Settings::decode(&mut payload).map_err(|err| {
                phase_error(
                    "decode v3 server settings",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            let negotiated = settings.negotiated_v3_0().map_err(|err| {
                phase_error(
                    "negotiate v3 server settings",
                    EndpointFailurePhase::Settings,
                    err,
                )
            })?;
            (settings, negotiated)
        }
        FrameType::Error => return Err(decode_handshake_error_frame(server_settings_frame)),
        _ => {
            return Err(phase_error(
                "validate v3 server settings",
                EndpointFailurePhase::Protocol,
                "expected SETTINGS after AUTH_ACK",
            ));
        }
    };

    info!(
        event = "auth.success",
        protocol = "v3",
        max_frame_size = negotiated.max_frame_size,
        supports_padding = negotiated.supports_padding
    );
    Ok((ClientCarrier::new(reader, writer, None), settings))
}

async fn read_v3_handshake_frame(
    reader: &mut BoxedCarrierReader,
    phase: &'static str,
) -> Result<Frame, AnyError> {
    let mut padding_seen = 0_usize;
    loop {
        let frame = read_frame(reader, FrameLimits::default())
            .await
            .map_err(|err| phase_error(phase, EndpointFailurePhase::Auth, err))?;
        if frame.header.frame_type == FrameType::Padding {
            validate_connection_frame(&frame, FrameType::Padding).map_err(|err| {
                phase_error("validate v3 padding", EndpointFailurePhase::Protocol, err)
            })?;
            padding_seen += 1;
            if padding_seen > 4 {
                return Err(phase_error(
                    "v3 padding flood",
                    EndpointFailurePhase::Protocol,
                    "too many padding frames during v3 handshake",
                ));
            }
            continue;
        }
        return Ok(frame);
    }
}

fn decode_handshake_error_frame(frame: Frame) -> AnyError {
    if let Err(err) = validate_connection_frame(&frame, FrameType::Error) {
        return phase_error(
            "validate server handshake error",
            EndpointFailurePhase::Protocol,
            err,
        );
    }
    let mut payload = frame.payload;
    match ErrorPayload::decode(&mut payload) {
        Ok(status) => Box::new(ServerHandshakeError { code: status.code }),
        Err(err) => phase_error(
            "decode server handshake error",
            EndpointFailurePhase::Protocol,
            err,
        ),
    }
}

fn client_settings_v3(config: &ClientConfig) -> Settings {
    let mut settings = client_settings(config, false);
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V3_0);
    settings.set(SettingKey::SupportsPadding, 1);
    settings
}

/// Runs the UK challenge-response authentication over an established,
/// ALPN-verified carrier. Carrier-neutral: the TLS/TCP and QUIC connectors both
/// establish their transport and exporter binding, then delegate here.
async fn authenticate_over_carrier(
    config: &ClientConfig,
    mut reader: BoxedCarrierReader,
    mut writer: BoxedCarrierWriter,
    exporter: Zeroizing<[u8; 32]>,
    datagrams: Option<BoxedDatagramChannel>,
) -> Result<(ClientCarrier, Settings), AnyError> {
    let challenge_frame = read_frame(&mut reader, FrameLimits::default())
        .await
        .map_err(|err| phase_error("read auth challenge", EndpointFailurePhase::Auth, err))?;
    validate_connection_frame(&challenge_frame, FrameType::AuthChallenge).map_err(|err| {
        phase_error(
            "validate auth challenge",
            EndpointFailurePhase::Protocol,
            err,
        )
    })?;
    let mut challenge_payload = challenge_frame.payload;
    let challenge = AuthChallenge::decode(&mut challenge_payload)
        .map_err(|err| phase_error("decode auth challenge", EndpointFailurePhase::Protocol, err))?;

    let response = AuthResponse::for_challenge(
        config.key_id.as_bytes(),
        config.secret.as_bytes(),
        &exporter,
        &challenge,
        unix_now(),
        Vec::new(),
    )
    .map_err(|err| phase_error("build auth response", EndpointFailurePhase::Auth, err))?;
    let mut response_payload = BytesMut::new();
    response
        .encode(&mut response_payload)
        .map_err(|err| phase_error("encode auth response", EndpointFailurePhase::Auth, err))?;
    let response_frame = Frame::new(FrameType::AuthResponse, 0, 0, response_payload.freeze())
        .map_err(|err| phase_error("build auth response frame", EndpointFailurePhase::Auth, err))?;
    write_frame(&mut writer, &response_frame)
        .await
        .map_err(|err| phase_error("write auth response", EndpointFailurePhase::Auth, err))?;

    let settings_frame = read_frame(&mut reader, FrameLimits::default())
        .await
        .map_err(|err| phase_error("read server settings", EndpointFailurePhase::Auth, err))?;
    let settings = decode_server_settings_frame(settings_frame)?;
    let negotiated = settings.negotiated_v1_0().map_err(|err| {
        phase_error(
            "negotiate server settings",
            EndpointFailurePhase::Settings,
            err,
        )
    })?;
    // The 1.0 contract says peers exchange SETTINGS. The server has already
    // advertised its receive limits; announce ours before entering relay so a
    // conforming peer does not wait for this frame.
    let client_supports_udp_datagram = datagrams
        .as_ref()
        .is_some_and(|channel| channel.max_datagram_size().is_some());
    let client_settings = client_settings(config, client_supports_udp_datagram);
    let mut client_settings_payload = BytesMut::new();
    client_settings
        .encode(&mut client_settings_payload)
        .map_err(|err| {
            phase_error(
                "encode client settings",
                EndpointFailurePhase::Settings,
                err,
            )
        })?;
    let client_settings_frame =
        Frame::new(FrameType::Settings, 0, 0, client_settings_payload.freeze()).map_err(|err| {
            phase_error(
                "build client settings frame",
                EndpointFailurePhase::Settings,
                err,
            )
        })?;
    write_frame(&mut writer, &client_settings_frame)
        .await
        .map_err(|err| phase_error("write client settings", EndpointFailurePhase::Settings, err))?;

    info!(
        event = "auth.success",
        max_frame_size = negotiated.max_frame_size
    );
    Ok((ClientCarrier::new(reader, writer, datagrams), settings))
}

fn client_settings(config: &ClientConfig, supports_udp_datagram: bool) -> Settings {
    let mut settings = Settings::default();
    settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
    settings.set(SettingKey::MaxFrameSize, MAX_FRAME_PAYLOAD_SIZE);
    let streams = config.max_socks_connections().min(MAX_NEGOTIATED_FLOWS);
    settings.set(SettingKey::MaxStreams, streams);
    settings.set(SettingKey::MaxUdpFlows, streams);
    settings.set(
        SettingKey::SupportsUdpDatagram,
        u64::from(supports_udp_datagram),
    );
    settings.set(SettingKey::SupportsUdpStreamFallback, 1);
    // The client does not impose a protocol idle timeout on the server.
    settings.set(SettingKey::IdleTimeoutSeconds, 0);
    settings
}

fn decode_server_settings_frame(frame: Frame) -> Result<Settings, AnyError> {
    match frame.header.frame_type {
        FrameType::Settings => {
            validate_connection_frame(&frame, FrameType::Settings).map_err(|err| {
                phase_error(
                    "validate server settings",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            let mut settings_payload = frame.payload;
            let settings = Settings::decode(&mut settings_payload).map_err(|err| {
                phase_error(
                    "decode server settings",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            settings.negotiated_v1_0().map_err(|err| {
                phase_error(
                    "negotiate server settings",
                    EndpointFailurePhase::Settings,
                    err,
                )
            })?;
            Ok(settings)
        }
        FrameType::Error => {
            validate_connection_frame(&frame, FrameType::Error).map_err(|err| {
                phase_error(
                    "validate server handshake error",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            let mut payload = frame.payload;
            let status = ErrorPayload::decode(&mut payload).map_err(|err| {
                phase_error(
                    "decode server handshake error",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            Err(Box::new(ServerHandshakeError { code: status.code }))
        }
        _ => {
            validate_connection_frame(&frame, FrameType::Settings).map_err(|err| {
                phase_error(
                    "validate server response",
                    EndpointFailurePhase::Protocol,
                    err,
                )
            })?;
            Err("unexpected connection frame type".into())
        }
    }
}

fn phase_error<E>(phase: &'static str, failure_phase: EndpointFailurePhase, source: E) -> AnyError
where
    E: Into<AnyError>,
{
    Box::new(HandshakePhaseError {
        phase,
        failure_phase,
        source: source.into(),
    })
}

fn endpoint_failure_phase(error: &AnyError) -> EndpointFailurePhase {
    let mut current = Some(error.as_ref() as &(dyn Error + 'static));
    while let Some(source) = current {
        if source.downcast_ref::<ServerHandshakeError>().is_some() {
            return EndpointFailurePhase::Auth;
        }
        current = source.source();
    }

    let mut current = Some(error.as_ref() as &(dyn Error + 'static));
    while let Some(source) = current {
        if let Some(error) = source.downcast_ref::<HandshakePhaseError>() {
            return error.failure_phase;
        }
        current = source.source();
    }
    EndpointFailurePhase::Other
}

/// Reports whether the server structurally refused the configured credentials,
/// i.e. answered the `AuthResponse` with `ERROR{AuthFailed}`.
///
/// Keyed on [`ServerHandshakeError`] rather than [`EndpointFailurePhase::Auth`]
/// on purpose: that phase is also produced by plain I/O failures while reading
/// or writing the auth frames (a reset carrier, a truncated challenge), which
/// are per-endpoint problems and must still fall back to the next carrier. Only
/// a decoded rejection from the server proves the next endpoint would fail the
/// same way.
fn is_credential_rejection(error: &AnyError) -> bool {
    let mut current = Some(error.as_ref() as &(dyn Error + 'static));
    while let Some(source) = current {
        if let Some(rejection) = source.downcast_ref::<ServerHandshakeError>() {
            return matches!(rejection.code, ErrorCode::AuthFailed);
        }
        current = source.source();
    }
    false
}

fn handshake_timeout(seconds: u64) -> Option<Duration> {
    (seconds != 0).then(|| Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use uk_proto::{MAX_FRAME_PAYLOAD_SIZE, MIN_TCP_RELAY_FRAME_SIZE, SettingKey};

    fn settings_frame(settings: &Settings) -> Frame {
        let mut payload = BytesMut::new();
        settings.encode(&mut payload).unwrap();
        Frame::new(FrameType::Settings, 0, 0, payload.freeze()).unwrap()
    }

    fn error_frame(code: ErrorCode) -> Frame {
        let mut payload = BytesMut::new();
        ErrorPayload::new(code).encode(&mut payload).unwrap();
        Frame::new(FrameType::Error, 0, 0, payload.freeze()).unwrap()
    }

    fn attempt_error(index: usize, endpoint: &str, error: &str) -> EndpointAttemptError {
        EndpointAttemptError {
            index,
            endpoint: endpoint.to_owned(),
            error: error.to_owned().into(),
        }
    }

    #[test]
    fn accepts_supported_protocol_revision() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);

        assert!(settings.negotiated_v1_0().is_ok());
    }

    #[test]
    fn decodes_server_settings_frame() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxFrameSize, 4096);
        settings.set(SettingKey::MaxStreams, 8);

        assert_eq!(
            decode_server_settings_frame(settings_frame(&settings)).unwrap(),
            settings
        );
    }

    #[test]
    fn endpoint_attempt_error_reports_every_failure() {
        let error = ConnectAttemptsError {
            attempts: vec![
                attempt_error(0, "127.0.0.1:1", "connection refused"),
                attempt_error(1, "127.0.0.1:2", "handshake timeout"),
            ],
            credential_rejection: false,
        };
        let text = error.to_string();

        assert!(text.contains("2 endpoint attempt"));
        assert!(text.contains("[0] 127.0.0.1:1: connection refused"));
        assert!(text.contains("[1] 127.0.0.1:2: handshake timeout"));
        assert!(!text.contains("remaining endpoints were not tried"));
    }

    #[test]
    fn endpoint_attempt_error_reports_an_abandoned_endpoint_fallback() {
        let error = ConnectAttemptsError {
            attempts: vec![attempt_error(
                0,
                "quic://127.0.0.1:1",
                "authentication failed",
            )],
            credential_rejection: true,
        };
        let text = error.to_string();

        assert!(text.contains("1 endpoint attempt"));
        assert!(text.contains("[0] quic://127.0.0.1:1: authentication failed"));
        assert!(text.contains("the server rejected these credentials"));
        assert!(text.contains("remaining endpoints were not tried"));
    }

    #[test]
    fn empty_endpoint_attempt_error_reports_no_endpoints() {
        let error = ConnectAttemptsError {
            attempts: Vec::new(),
            credential_rejection: false,
        };

        assert_eq!(error.to_string(), "no server endpoints configured");
    }

    #[test]
    fn handshake_phase_error_reports_phase_and_source() {
        let error = phase_error(
            "tls connect",
            EndpointFailurePhase::Tls,
            "certificate verify failed",
        );

        assert_eq!(
            error.to_string(),
            "tls connect failed: certificate verify failed"
        );
        assert!(error.source().is_some());
        assert_eq!(endpoint_failure_phase(&error), EndpointFailurePhase::Tls);
    }

    #[test]
    fn classifies_nested_server_rejection_as_auth_failure() {
        let rejection: AnyError = Box::new(ServerHandshakeError {
            code: ErrorCode::AuthFailed,
        });
        let error = phase_error(
            "decode server settings",
            EndpointFailurePhase::Settings,
            rejection,
        );

        assert_eq!(endpoint_failure_phase(&error), EndpointFailurePhase::Auth);
    }

    #[test]
    fn classifies_unstructured_endpoint_error_as_other() {
        let error: AnyError = "unstructured failure".into();

        assert_eq!(endpoint_failure_phase(&error), EndpointFailurePhase::Other);
    }

    #[test]
    fn maps_auth_failed_error_frame() {
        let error = decode_server_settings_frame(error_frame(ErrorCode::AuthFailed)).unwrap_err();

        assert!(error.to_string().contains("authentication failed"));
        assert_eq!(endpoint_failure_phase(&error), EndpointFailurePhase::Auth);
    }

    #[test]
    fn rejects_non_auth_handshake_error_frame() {
        let error = decode_server_settings_frame(error_frame(ErrorCode::Protocol)).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("server returned handshake error")
        );
    }

    #[test]
    fn treats_server_auth_rejection_as_a_credential_rejection() {
        let error = decode_server_settings_frame(error_frame(ErrorCode::AuthFailed)).unwrap_err();

        assert!(is_credential_rejection(&error));
    }

    #[test]
    fn treats_nested_server_auth_rejection_as_a_credential_rejection() {
        let rejection: AnyError = Box::new(ServerHandshakeError {
            code: ErrorCode::AuthFailed,
        });
        let error = phase_error(
            "decode server settings",
            EndpointFailurePhase::Settings,
            rejection,
        );

        assert!(is_credential_rejection(&error));
    }

    #[test]
    fn does_not_treat_auth_phase_io_errors_as_a_credential_rejection() {
        // These are the `EndpointFailurePhase::Auth` errors that a broken
        // carrier produces; the next endpoint must still be tried.
        for phase in [
            "read auth challenge",
            "write auth response",
            "read server settings",
        ] {
            let error = phase_error(
                phase,
                EndpointFailurePhase::Auth,
                std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            );

            assert_eq!(endpoint_failure_phase(&error), EndpointFailurePhase::Auth);
            assert!(
                !is_credential_rejection(&error),
                "{phase} must stay retryable"
            );
        }
    }

    #[test]
    fn does_not_treat_other_server_handshake_errors_as_a_credential_rejection() {
        let error = decode_server_settings_frame(error_frame(ErrorCode::Protocol)).unwrap_err();

        assert!(!is_credential_rejection(&error));
    }

    #[test]
    fn rejects_missing_protocol_revision() {
        let settings = Settings::default();

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn classifies_invalid_negotiated_settings() {
        let settings = Settings::default();

        let error = decode_server_settings_frame(settings_frame(&settings)).unwrap_err();

        assert_eq!(
            endpoint_failure_phase(&error),
            EndpointFailurePhase::Settings
        );
    }

    #[test]
    fn rejects_unsupported_protocol_revision() {
        let mut settings = Settings::default();
        // Revision 1 is the retired 0.x experimental wire format.
        settings.set(SettingKey::ProtocolRevision, 1);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn rejects_zero_max_frame_size() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxFrameSize, 0);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn rejects_too_small_max_frame_size() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxFrameSize, MIN_TCP_RELAY_FRAME_SIZE - 1);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn rejects_too_large_max_frame_size() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxFrameSize, MAX_FRAME_PAYLOAD_SIZE + 1);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn rejects_zero_max_streams() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxStreams, 0);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn rejects_udp_flow_limit_above_stream_limit() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxStreams, 8);
        settings.set(SettingKey::MaxUdpFlows, 9);

        let error = settings.negotiated_v1_0().unwrap_err();
        assert!(error.to_string().contains("max_udp_flows"));
    }

    #[test]
    fn rejects_udp_flow_limit_above_default_stream_limit() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::MaxUdpFlows, uk_proto::DEFAULT_MAX_STREAMS + 1);

        let error = settings.negotiated_v1_0().unwrap_err();
        assert!(error.to_string().contains("max_udp_flows"));
    }

    #[test]
    fn accepts_boolean_udp_support_settings() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::SupportsUdpDatagram, 0);
        settings.set(SettingKey::SupportsUdpStreamFallback, 1);

        assert!(settings.negotiated_v1_0().is_ok());
    }

    #[test]
    fn rejects_non_boolean_udp_support_settings() {
        let mut settings = Settings::default();
        settings.set(SettingKey::ProtocolRevision, 2);
        settings.set(SettingKey::SupportsUdpStreamFallback, 2);

        assert!(settings.negotiated_v1_0().is_err());
    }

    #[test]
    fn tracks_and_clears_degraded_endpoints() {
        let _degraded_state = lock_degraded_state();
        clear_degraded_endpoints();
        let epoch = degraded_epoch();
        let ep = "quic://127.0.0.1:9443";
        assert!(!is_endpoint_degraded(ep, epoch));
        mark_endpoint_degraded(ep, epoch);
        assert!(is_endpoint_degraded(ep, epoch));
        clear_endpoint_degraded(ep, epoch);
        assert!(!is_endpoint_degraded(ep, epoch));
        mark_endpoint_degraded(ep, epoch);
        clear_degraded_endpoints();
        assert!(!is_endpoint_degraded(ep, epoch));
    }

    #[test]
    fn stale_epoch_cannot_overwrite_or_clear_new_epoch_degradation() {
        let _degraded_state = lock_degraded_state();
        clear_degraded_endpoints();
        let old_epoch = degraded_epoch();
        let ep = "quic://127.0.0.1:9443";

        // Reload advances epoch and new generation marks `ep` degraded.
        clear_degraded_endpoints();
        let new_epoch = degraded_epoch();
        mark_endpoint_degraded(ep, new_epoch);
        assert!(is_endpoint_degraded(ep, new_epoch));

        // A late old-generation failure must NOT overwrite `new_epoch`'s entry.
        mark_endpoint_degraded(ep, old_epoch);
        assert!(
            is_endpoint_degraded(ep, new_epoch),
            "stale-epoch failure must not overwrite current-epoch degradation"
        );

        // A late old-generation success must NOT clear `new_epoch`'s entry.
        clear_endpoint_degraded(ep, old_epoch);
        assert!(
            is_endpoint_degraded(ep, new_epoch),
            "stale-epoch success must not clear current-epoch degradation"
        );

        // Same-epoch clear still removes it.
        clear_endpoint_degraded(ep, new_epoch);
        assert!(!is_endpoint_degraded(ep, new_epoch));
        clear_degraded_endpoints();
    }

    #[test]
    fn per_address_tcp_timeout_splits_budget_with_floor() {
        assert_eq!(
            per_address_tcp_timeout(Some(Duration::from_secs(10)), 1),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            per_address_tcp_timeout(Some(Duration::from_secs(10)), 2),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            per_address_tcp_timeout(Some(Duration::from_millis(300)), 3),
            Some(MIN_TCP_PER_ADDRESS_ATTEMPT)
        );
        assert_eq!(per_address_tcp_timeout(None, 2), None);
    }

    #[tokio::test]
    async fn tcp_connect_budget_falls_back_from_stalled_first_address_to_second() {
        let blackholed = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 443));
        let reachable = SocketAddr::from(([127, 0, 0, 1], 443));
        let start = Instant::now();

        let winner = connect_addrs_with_per_addr_deadline_using(
            "dual-stack.example:443",
            &[blackholed, reachable],
            Some(Duration::from_millis(50)),
            |addr| async move {
                if addr == blackholed {
                    std::future::pending::<io::Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .expect("second reachable address must succeed after per-address budget fires");

        assert_eq!(winner, reachable);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "fallback must finish promptly after per-address budget, took {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn tcp_connect_with_budget_fails_over_to_live_listener() {
        let refused_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = refused_listener.local_addr().unwrap();
        drop(refused_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();

        let stream = connect_addrs_with_budget_using(
            "multi-addr.example",
            &[closed_addr, live_addr],
            Some(Duration::from_secs(4)),
            |addr| async move {
                let tcp = TcpStream::connect(addr).await?;
                tcp.set_nodelay(true)?;
                Ok(tcp)
            },
        )
        .await
        .expect("live second address must succeed after first address fails");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
    }

    #[test]
    fn degraded_endpoints_do_not_leak_across_reload_epochs() {
        let _degraded_state = lock_degraded_state();
        clear_degraded_endpoints();
        let old_epoch = degraded_epoch();
        let ep = "quic://127.0.0.1:9443";

        // A reload lands while an old-generation connect is still in flight...
        clear_degraded_endpoints();
        let new_epoch = degraded_epoch();
        assert_ne!(old_epoch, new_epoch);

        // ...and the old connect only reports its failure afterwards.
        mark_endpoint_degraded(ep, old_epoch);
        assert!(
            !is_endpoint_degraded(ep, new_epoch),
            "a late old-generation penalty must not degrade the new config"
        );
        // Same-epoch penalties still apply.
        mark_endpoint_degraded(ep, new_epoch);
        assert!(is_endpoint_degraded(ep, new_epoch));
        assert!(!is_endpoint_degraded(ep, new_epoch + 1));
        clear_degraded_endpoints();
    }

    #[tokio::test]
    // The guard must span the whole connect, including its awaits, to keep
    // parallel tests out of the global degraded-endpoint map. `#[tokio::test]`
    // runs on a single-threaded runtime and no other task in it contends on
    // this lock, so holding it across the await is safe here.
    #[allow(clippy::await_holding_lock)]
    async fn quic_transport_failure_marks_endpoint_degraded() {
        let _degraded_state = lock_degraded_state();
        clear_degraded_endpoints();
        let path =
            std::env::temp_dir().join(format!("quic-degraded-test-ca-{}.pem", std::process::id()));
        std::fs::write(&path, include_str!("../tests/fixtures/audit-ca-one.pem")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let quic_ep = "quic://127.0.0.1:1";
        let config = ClientConfig {
            server_addr: quic_ep.to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: path.to_string_lossy().into_owned(),
            key_id: "client-a".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: Some(1),
            server_connect_retry_delay_millis: Some(0),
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
        };
        // Capture the epoch the connect will run under: parallel tests bump
        // it via clear_degraded_endpoints(), which must not mask this mark.
        let connect_epoch = degraded_epoch();
        assert!(!is_endpoint_degraded(quic_ep, connect_epoch));
        let res = connect_authenticated(&config).await;
        std::fs::remove_file(&path).ok();
        assert!(res.is_err());
        assert!(
            is_endpoint_degraded(quic_ep, connect_epoch),
            "failed QUIC connection attempt must mark endpoint as degraded"
        );
        clear_degraded_endpoints();
    }

    struct VectoredRecorder {
        slice_counts: Arc<StdMutex<Vec<usize>>>,
        written: Arc<StdMutex<Vec<u8>>>,
    }

    impl AsyncWrite for VectoredRecorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            self.slice_counts.lock().unwrap().push(bufs.len());
            let mut total = 0_usize;
            let mut out = self.written.lock().unwrap();
            for slice in bufs {
                out.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn client_carrier_forwards_vectored_write() {
        use tokio::io::AsyncWriteExt as _;

        let slice_counts = Arc::new(StdMutex::new(Vec::new()));
        let written = Arc::new(StdMutex::new(Vec::new()));
        let (duplex_reader, _) = tokio::io::duplex(64);
        let mut carrier = ClientCarrier::new(
            Box::new(duplex_reader),
            Box::new(VectoredRecorder {
                slice_counts: Arc::clone(&slice_counts),
                written: Arc::clone(&written),
            }),
            None,
        );
        assert!(carrier.is_write_vectored());

        let bufs = [
            std::io::IoSlice::new(b"hello "),
            std::io::IoSlice::new(b"world"),
        ];
        let n = carrier.write_vectored(&bufs).await.unwrap();
        assert_eq!(n, 11);
        assert_eq!(*slice_counts.lock().unwrap(), vec![2]);
        assert_eq!(written.lock().unwrap().as_slice(), b"hello world");
    }

    #[test]
    fn endpoint_failure_phase_classifies_stealth_fallback_detected() {
        let err = phase_error(
            "stealth tls connect",
            EndpointFailurePhase::FallbackDetected,
            uk_stealth::StealthError::FallbackDetected,
        );
        assert_eq!(
            endpoint_failure_phase(&err),
            EndpointFailurePhase::FallbackDetected
        );
        assert!(!is_credential_rejection(&err));
    }

    const FALLBACK_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUEX51v2igsFngMQTuqhBx+gKL2MswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcwMzEzNTM0MVoXDTM2MDYz
MDEzNTM0MVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAhf3zqFeac7mRJTkyoPMwXUtvgnKcY3ydON4Q3cMrxrd0
qn2leXJObMP846YgGBtKYu3cDo01qK+cN1rY4l/3iNqa4VOYJ3ckmUTEQhmCG78i
XIxR9+488rWsxrhJ4GtGj/jd7UaJM9RMs2bb+7KzSj8t6t+Q1MEKsPeqQZ1wBW9S
wgYLMmrP5eNYFgEgt8KI2r/p+Lf2rbGqu/OdzWkekDbuJq+wqUsEtEnE4x5ELJEE
axEv+savJVWGSvBUkU6sWU8s0iLNiQKMBjAd/vTbqD+NVGihNrE0S0o0S4oxtHhu
wwPbfk3bkGV2Z5QwTMI48AhrcoELMuQjO9wZygLHKQIDAQABo4GSMIGPMB0GA1Ud
DgQWBBT8yAuXKconl4iNVuGmhUJIuVZW5zAfBgNVHSMEGDAWgBT8yAuXKconl4iN
VuGmhUJIuVZW5zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI
hvcNAQELBQADggEBAESMmK/ln9SXy8uevLxfdf0oKE4UC9CyyMj2FPOWSnpvwLJ4
KI5axpyV3uP4Afd/lH6W47OcvQ9Ah0hSEVY/Xi+sAfLdjPmp3YpTtHP605Bj0y+A
O2F21JkBh/ZVA2SbI9MCg13XBPfrmqarPxIVlye4kxbD4ZDN5Zp0DLjoIIWWGv2n
6MuVnlvftL6nyPvc8EyPLM6wxiisxlB/D7jx9tL+GuLHcvXDuxQIkjB7MMWWfERM
hpwf7QVVYCCnRNdlxk/xa6pr54CMysA75BlDBaVjyqK8Uy74DHL7APCN9opoV5ws
vX1BONgh2gSRGBFiii6imzEAwefkUtYAvAQy1xw=
-----END CERTIFICATE-----
";

    const FALLBACK_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCF/fOoV5pzuZEl
OTKg8zBdS2+CcpxjfJ043hDdwyvGt3SqfaV5ck5sw/zjpiAYG0pi7dwOjTWor5w3
WtjiX/eI2prhU5gndySZRMRCGYIbvyJcjFH37jzytazGuEnga0aP+N3tRokz1Eyz
Ztv7srNKPy3q35DUwQqw96pBnXAFb1LCBgsyas/l41gWASC3wojav+n4t/atsaq7
853NaR6QNu4mr7CpSwS0ScTjHkQskQRrES/6xq8lVYZK8FSRTqxZTyzSIs2JAowG
MB3+9NuoP41UaKE2sTRLSjRLijG0eG7DA9t+TduQZXZnlDBMwjjwCGtygQsy5CM7
3BnKAscpAgMBAAECggEAPjqsP+G3rMlhHJ2M4u0u6BVRy465DQdh6XhQ8v1ixl6L
g2bpRBcPTzpSp9OOkkOSb5Gyott4MUilz5uUoMYbK2cDiWSOhL2ztK8YSu6X25UQ
O1U7+F6f1cUEYiJSxTRtSA4326vnqreNi8BYqHPdCr1+8Nc152lkMr5DR0f8L7lQ
8v7nLryHxGyKZb6Pu75m8Fm8hV4OGG6n1e4jo83+arS3LAppRZVukQkjShHD9+ol
lPKcYsc9hbqojE8gXyOk4xyvlqxdxXuq/tDpfxMxfH5jbsIqnYZ4NDBGOWtT4Hzh
q+pMcRj3iPwbvTybPUTNJHDB8MyqG/hRRvC58NeLpQKBgQC8OV8fG7Za+6FiBQel
2IVYyBEAwpqchyhvKPNUnGz+0h5dJ2q2ANWcLwU56/1U6dpPLNJj42Sjq97fUdX9
156JmFUMT2YKY3ffsR31WFvA91FXRSAkR/g8uXLAEKIr0mYsRB7yopY31f/QWH25
RvD+UTUf1r0g7m+3T7ezyXrrLwKBgQC2PW1MWFhnjPiArJVYXkiC6+3O4nkAPByl
lm7VNw+AKquJu3TgSCHNsuHQXqG2WOisJndfvWyOScOke9W+KvCFNFfo/OV71SW9
Rqn61Cl87p3SOwGF15eR62EPVicaAwBvlnhOX5zA1p5MPs7M/8cqi5ld6gOx8XhW
xF4OOv19JwKBgQCX7idd0NytLBfkKvM1Z0SbmUJAPtTWLDLzJzbiwTEprylbQAne
x2WlID8ztc1S0UCqUB+zCUWe54iK8l+s+nK51gAwY5aWJBwKr8ji1WOaqwc5Tk7X
elBhk7+QUNzWSoq2iHYCnEJs54wJ/KPe/ehhH+Olw4v+HPiIGwzJToSteQKBgFiJ
v3A3+7tTYegh8Ozd4Zy5wu+gV+klS0WnsHEmLwG1uWFREZdldAbbwZnaX/aXe3Mn
vRdmkDcQ31wqTc32TqRoqc0oENX42Dz899hE+2MXCtX4lOTRuXHLSXyJ/rVEgBG2
qPxqt114569jVFWEbt7cs8ZMyz7Icg61mHyRbFZBAoGBAKiV5tDUJewK9oZluSsV
jiIVN0rJ1/EWIoJClBZEQ+uZHiAbwEevcPjJD6Pp9xFjfujebQDLep3RKIMuyi7o
s1BW++ZOOL/nM71C5A1D2kYi9etevjp2qg/P2FOhhKSBAM+oyy6KR2HR3OnRpBfF
VODOlcdwgEkE3j5MxS0brpI9
-----END PRIVATE KEY-----
";

    #[tokio::test]
    async fn connect_authenticated_observed_reports_fallback_detected() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(FALLBACK_CERT_PEM.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(FALLBACK_KEY_PEM.as_bytes()).unwrap();
        let mut srv_cfg =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0_u8; 512];
            let _ = time::timeout(Duration::from_millis(500), tls.read(&mut buf)).await;
            let _ = tls.shutdown().await;
        });

        let ca_path = std::env::temp_dir().join(format!(
            "uk-client-fallback-detected-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, FALLBACK_CERT_PEM.as_bytes()).unwrap();

        let priv_key = uk_stealth::StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
        let pub_hex = priv_key.public_key_hex().unwrap();
        let cfg = ClientConfig {
            server_addr: addr.to_string(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: ca_path.to_string_lossy().into_owned(),
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: Some(5),
            server_connect_retry_delay_millis: Some(0),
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
            stealth: Some(crate::config::ClientStealthConfig {
                mode: "reality".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: pub_hex,
                short_id: "0123456789abcdef".to_owned(),
                pinned_cert_sha256: None,
                spider_path: Some("/".to_owned()),
            }),
            socks_auth: None,
            keep_health_session: None,
            max_session_lifetime_seconds: None,
        };

        let outcomes = Arc::new(StdMutex::new(Vec::new()));
        let outcomes_ref = Arc::clone(&outcomes);
        let res = connect_authenticated_observed(&cfg, |outcome| {
            outcomes_ref.lock().unwrap().push(outcome);
        })
        .await;
        std::fs::remove_file(&ca_path).ok();
        let _ = server_task.await;

        assert!(res.is_err());
        assert_eq!(
            outcomes.lock().unwrap().as_slice(),
            &[EndpointAttemptOutcome::Failed(
                EndpointFailurePhase::FallbackDetected
            )]
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock, clippy::too_many_lines)]
    async fn c8_03_stale_dial_across_async_ca_load_and_reload_cannot_degrade_new_epoch() {
        struct TempFileGuard(std::path::PathBuf);
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let _degraded_state = lock_degraded_state();
        let initial_epoch = clear_degraded_endpoints();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ca_file = TempFileGuard(std::env::temp_dir().join(format!(
            "uk-client-c8-03-ca-{}-{stamp}.pem",
            std::process::id()
        )));
        std::fs::write(
            &ca_file.0,
            include_str!("../tests/fixtures/audit-ca-one.pem"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ca_file.0, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        let quic_ep = "quic://127.0.0.1:1";
        let cfg = ClientConfig {
            server_addr: quic_ep.to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: ca_file.0.to_string_lossy().into_owned(),
            key_id: "client-a".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: Some(1),
            server_connect_retry_delay_millis: Some(0),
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
        };

        // Part A: Standalone connect captures `degraded_epoch()` BEFORE
        // suspending inside async CA loading. A SIGHUP `clear_degraded_endpoints()`
        // arriving mid-CA-load advances the epoch so the stale dial's subsequent
        // QUIC failure cannot poison the reloaded epoch.
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let pre_load_epoch = degraded_epoch();
        assert_eq!(pre_load_epoch, initial_epoch);
        let cfg_part_a = cfg.clone();
        let dial_task = tokio::spawn(async move {
            connect_authenticated_inner_with_tls_loader(
                &cfg_part_a,
                handshake_timeout(cfg_part_a.handshake_timeout_seconds()),
                None,
                pre_load_epoch,
                async {
                    let _ = entered_tx.send(());
                    let _ = release_rx.await;
                    load_carrier_tls_material(&cfg_part_a).await
                },
                |_| {},
            )
            .await
        });

        time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("dial must enter async CA load")
            .unwrap();
        let epoch_after_reload = clear_degraded_endpoints();
        assert_ne!(epoch_after_reload, pre_load_epoch);
        let _ = release_tx.send(());

        let dial_res = time::timeout(Duration::from_secs(5), dial_task)
            .await
            .expect("stale dial must complete promptly")
            .unwrap();
        assert!(dial_res.is_err());
        assert!(
            !is_endpoint_degraded(quic_ep, epoch_after_reload),
            "stale dial that suspended in async CA loading across SIGHUP must not degrade new epoch"
        );

        // Part B: `ClientConfigState` binds `degraded_epoch` atomically to each
        // generation so snapshots taken before `replace_with_degraded_epoch`
        // (even after `clear_degraded_endpoints()`) cannot pollute the new epoch,
        // while genuine new-generation failures still record degradation.
        let state = crate::config_state::ClientConfigState::new(cfg.clone());
        let snap1 = state.snapshot();
        assert_eq!(snap1.degraded_epoch, epoch_after_reload);

        let epoch_gen2 = clear_degraded_endpoints();
        let snap_between_clear_and_replace = state.snapshot();
        assert_eq!(snap_between_clear_and_replace.generation, 1);
        assert_eq!(
            snap_between_clear_and_replace.degraded_epoch,
            epoch_after_reload
        );

        let gen2 = state.replace_with_degraded_epoch(cfg.clone(), epoch_gen2);
        assert_eq!(gen2, 2);
        let snap2 = state.snapshot();
        assert_eq!(snap2.degraded_epoch, epoch_gen2);

        for stale in [&snap1, &snap_between_clear_and_replace] {
            assert!(
                connect_authenticated_observed_with_epoch(
                    &stale.config,
                    stale.degraded_epoch,
                    |_| {},
                )
                .await
                .is_err()
            );
            assert!(
                !is_endpoint_degraded(quic_ep, epoch_gen2),
                "stale generation-1 snapshot must not poison generation-2 degraded endpoints"
            );
        }

        assert!(
            connect_authenticated_observed_with_epoch(&snap2.config, snap2.degraded_epoch, |_| {})
                .await
                .is_err()
        );
        assert!(
            is_endpoint_degraded(quic_ep, epoch_gen2),
            "genuine generation-2 QUIC failure must still mark endpoint degraded"
        );
        clear_degraded_endpoints();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c11_05_authenticate_over_carrier_advertises_datagram_support_from_max_datagram_size() {
        use bytes::Bytes;
        use uk_proto::{DatagramChannel, DatagramSendOutcome};

        struct FixedMaxSizeDatagramChannel(Option<usize>);

        impl DatagramChannel for FixedMaxSizeDatagramChannel {
            fn send(&self, _datagram: Bytes) -> DatagramSendOutcome {
                DatagramSendOutcome::Sent
            }

            fn recv(&self) -> Pin<Box<dyn Future<Output = io::Result<Bytes>> + Send + '_>> {
                Box::pin(std::future::pending())
            }

            fn max_datagram_size(&self) -> Option<usize> {
                self.0
            }
        }

        let cfg = ClientConfig {
            server_addr: "127.0.0.1:443".to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: "ca.pem".to_owned(),
            key_id: "client-a".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: Some(5),
            server_connect_retry_delay_millis: Some(0),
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
        };

        let cases: [(Option<BoxedDatagramChannel>, u64); 3] = [
            (None, 0),
            (
                Some(Arc::new(FixedMaxSizeDatagramChannel(None)) as BoxedDatagramChannel),
                0,
            ),
            (
                Some(Arc::new(FixedMaxSizeDatagramChannel(Some(1200))) as BoxedDatagramChannel),
                1,
            ),
        ];

        for (datagrams, expected_flag) in cases {
            let (client_stream, mut server_stream) = tokio::io::duplex(65_536);
            let (client_reader, client_writer) = tokio::io::split(client_stream);
            let server_task = tokio::spawn(async move {
                let challenge = AuthChallenge::generate(unix_now());
                let mut challenge_payload = BytesMut::new();
                challenge.encode(&mut challenge_payload).unwrap();
                let challenge_frame =
                    Frame::new(FrameType::AuthChallenge, 0, 0, challenge_payload.freeze()).unwrap();
                write_frame(&mut server_stream, &challenge_frame)
                    .await
                    .unwrap();

                let response = read_frame(&mut server_stream, FrameLimits::default())
                    .await
                    .unwrap();
                assert_eq!(response.header.frame_type, FrameType::AuthResponse);

                let mut server_settings = Settings::default();
                server_settings.set(SettingKey::ProtocolRevision, PROTOCOL_REVISION_V1_0);
                write_frame(&mut server_stream, &settings_frame(&server_settings))
                    .await
                    .unwrap();

                let client_settings_frame = read_frame(&mut server_stream, FrameLimits::default())
                    .await
                    .unwrap();
                assert_eq!(client_settings_frame.header.frame_type, FrameType::Settings);
                let mut payload = client_settings_frame.payload;
                Settings::decode(&mut payload).unwrap()
            });

            let (_carrier, _server_settings) = authenticate_over_carrier(
                &cfg,
                Box::new(client_reader),
                Box::new(client_writer),
                Zeroizing::new([0x5a_u8; 32]),
                datagrams,
            )
            .await
            .unwrap();

            let advertised = time::timeout(Duration::from_secs(2), server_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                advertised.get(SettingKey::SupportsUdpDatagram),
                Some(expected_flag)
            );
        }
    }

    #[tokio::test]
    async fn c15_01_ip_literal_fast_path_skips_semaphore_and_blocking_pool() {
        use std::sync::atomic::AtomicUsize;

        let resolver = CarrierDnsResolver::new(1);
        // Exhaust the sole semaphore permit before resolving IP literals so any
        // attempt to touch the semaphore or blocking pool would deadlock/panic.
        let held_permit = Arc::clone(&resolver.permits).acquire_owned().await.unwrap();
        assert_eq!(resolver.permits.available_permits(), 0);

        let calls = Arc::new(AtomicUsize::new(0));
        for (literal, timeout) in [
            ("127.0.0.1:443", Some(Duration::ZERO)),
            ("[::1]:8443", None),
        ] {
            let calls_ref = Arc::clone(&calls);
            let addrs = resolver
                .resolve_with_lookup(literal, timeout, move |_| {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    unreachable!("IP literal must bypass blocking lookup");
                })
                .await
                .expect("IP literal must resolve synchronously");
            assert_eq!(addrs, vec![literal.parse::<SocketAddr>().unwrap()]);
        }

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(resolver.in_flight_len(), 0);
        drop(held_permit);

        // Also cover the shared process-wide entrypoint on IPv4/IPv6 literals.
        assert_eq!(
            resolve_carrier_endpoint("127.0.0.1:443", Some(Duration::from_secs(1)))
                .await
                .unwrap(),
            vec!["127.0.0.1:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve_carrier_endpoint("[::1]:8443", None).await.unwrap(),
            vec!["[::1]:8443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn c15_01_single_flight_coalesces_concurrent_lookups_preserves_order_and_does_not_cache()
    {
        use std::sync::atomic::AtomicUsize;
        use tokio::task::JoinSet;

        let resolver = Arc::new(CarrierDnsResolver::new(2));
        let addr_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let addr_v4: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let rotated_v4: SocketAddr = "203.0.113.20:443".parse().unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, mut entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(StdMutex::new(Some(release_rx)));
        let entered_tx = Arc::new(entered_tx);

        let variants = [
            "Dual-Stack.Example:443",
            "dual-stack.example:443",
            " DUAL-STACK.EXAMPLE:443 ",
            "dual-stack.example:443",
            "Dual-Stack.Example:443",
            "dual-stack.example:443",
            "DUAL-STACK.EXAMPLE:443",
            "dual-stack.example:443",
        ];

        let mut join_set = JoinSet::new();
        for endpoint in variants {
            let resolver = Arc::clone(&resolver);
            let calls = Arc::clone(&calls);
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            join_set.spawn(async move {
                resolver
                    .resolve_with_lookup(endpoint, Some(Duration::from_secs(5)), move |_| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let _ = entered_tx.send(true);
                        if let Some(rx) = release_rx.lock().unwrap().take() {
                            let _ = rx.recv();
                        }
                        Ok(vec![addr_v6, addr_v4])
                    })
                    .await
            });
        }

        // Wait deterministically for the blocking lookup to enter AND all 8
        // callers to subscribe onto the same single-flight channel.
        time::timeout(
            Duration::from_secs(5),
            entered_rx.wait_for(|entered| *entered),
        )
        .await
        .expect("lookup worker must enter blocking closure")
        .unwrap();
        time::timeout(Duration::from_secs(5), async {
            while resolver.in_flight_waiter_count("dual-stack.example:443") < variants.len() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all peer callers must coalesce onto one in-flight lookup");

        let _ = release_tx.send(());

        let mut results = Vec::new();
        while let Some(res) = join_set.join_next().await {
            results.push(res.unwrap().unwrap());
        }
        assert_eq!(results.len(), variants.len());
        for addrs in results {
            assert_eq!(
                addrs,
                vec![addr_v6, addr_v4],
                "multi-address resolution order must be preserved"
            );
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "concurrent lookups for the same normalized endpoint must coalesce into one blocking call"
        );
        assert_eq!(resolver.in_flight_len(), 0);

        // Completed results are never cached: a subsequent lookup sees rotated DNS immediately.
        let calls_after = Arc::clone(&calls);
        let refreshed = resolver
            .resolve_with_lookup(
                "dual-stack.example:443",
                Some(Duration::from_secs(5)),
                move |_| {
                    calls_after.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![rotated_v4])
                },
            )
            .await
            .unwrap();
        assert_eq!(refreshed, vec![rotated_v4]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(resolver.in_flight_len(), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c15_01_rapid_cancellation_retains_permits_in_blocking_pool_and_caps_concurrency() {
        use std::sync::atomic::AtomicUsize;

        let max_concurrent = 2_usize;
        let resolver = Arc::new(CarrierDnsResolver::new(max_concurrent));
        let active_blocking = Arc::new(AtomicUsize::new(0));
        let peak_blocking = Arc::new(AtomicUsize::new(0));
        let expected_addr: SocketAddr = "203.0.113.30:443".parse().unwrap();

        let (enter_a_tx, mut enter_a_rx) = watch::channel(false);
        let (release_a_tx, release_a_rx) = std::sync::mpsc::channel::<()>();
        let (enter_b_tx, mut enter_b_rx) = watch::channel(false);
        let (release_b_tx, release_b_rx) = std::sync::mpsc::channel::<()>();

        let spawn_stalled =
            |host: &'static str,
             enter_tx: watch::Sender<bool>,
             release_rx: std::sync::mpsc::Receiver<()>| {
                let resolver = Arc::clone(&resolver);
                let active = Arc::clone(&active_blocking);
                let peak = Arc::clone(&peak_blocking);
                tokio::spawn(async move {
                    resolver
                        .resolve_with_lookup(host, None, move |_| {
                            let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(now_active, Ordering::SeqCst);
                            let _ = enter_tx.send(true);
                            let _ = release_rx.recv();
                            active.fetch_sub(1, Ordering::SeqCst);
                            Ok(vec![expected_addr])
                        })
                        .await
                })
            };

        let task_a = spawn_stalled("slow-a.example:443", enter_a_tx, release_a_rx);
        let task_b = spawn_stalled("slow-b.example:443", enter_b_tx, release_b_rx);

        time::timeout(Duration::from_secs(5), enter_a_rx.wait_for(|v| *v))
            .await
            .expect("slow-a must enter blocking lookup")
            .unwrap();
        time::timeout(Duration::from_secs(5), enter_b_rx.wait_for(|v| *v))
            .await
            .expect("slow-b must enter blocking lookup")
            .unwrap();
        assert_eq!(active_blocking.load(Ordering::SeqCst), max_concurrent);
        assert_eq!(resolver.permits.available_permits(), 0);

        // Rapidly cancel both async callers (modeling UDP ASSOCIATE disconnect):
        // permits must remain anchored inside `spawn_blocking` until OS calls exit.
        task_a.abort();
        task_b.abort();
        assert!(task_a.await.unwrap_err().is_cancelled());
        assert!(task_b.await.unwrap_err().is_cancelled());
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            resolver.permits.available_permits(),
            0,
            "cancelling callers must not release semaphore permits held by stalled blocking lookups"
        );

        // Storm of 16 additional distinct-domain lookups cancelled while saturated:
        // concurrency must remain strictly <= max_concurrent and abandoned queued
        // workers must exit cleanly without launching zombie lookups after release.
        let storm_calls = Arc::new(AtomicUsize::new(0));
        for idx in 0..16_usize {
            let resolver_ref = Arc::clone(&resolver);
            let storm_calls_ref = Arc::clone(&storm_calls);
            let active = Arc::clone(&active_blocking);
            let peak = Arc::clone(&peak_blocking);
            let host = format!("storm-{idx}.example:443");
            let host_check = host.clone();
            let handle = tokio::spawn(async move {
                resolver_ref
                    .resolve_with_lookup(&host, None, move |_| {
                        let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now_active, Ordering::SeqCst);
                        storm_calls_ref.fetch_add(1, Ordering::SeqCst);
                        active.fetch_sub(1, Ordering::SeqCst);
                        Ok(vec![expected_addr])
                    })
                    .await
            });
            time::timeout(Duration::from_secs(2), async {
                while !resolver.has_in_flight(&host_check) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("storm caller must register in-flight entry");
            handle.abort();
            assert!(handle.await.unwrap_err().is_cancelled());
            time::timeout(Duration::from_secs(2), async {
                while resolver.has_in_flight(&host_check) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("abandoned queued storm worker must evict its in-flight entry promptly");
        }

        assert_eq!(storm_calls.load(Ordering::SeqCst), 0);
        assert!(peak_blocking.load(Ordering::SeqCst) <= max_concurrent);
        assert_eq!(resolver.permits.available_permits(), 0);
        assert_eq!(
            resolver.in_flight_len(),
            max_concurrent,
            "all abandoned queued storm entries must be evicted while permits remain saturated"
        );

        // Unblock the two stalled blocking calls and wait deterministically for both permits.
        let _ = release_a_tx.send(());
        let _ = release_b_tx.send(());
        let recovered_permits = time::timeout(
            Duration::from_secs(5),
            resolver
                .permits
                .acquire_many(u32::try_from(max_concurrent).unwrap()),
        )
        .await
        .expect("both permits must return once blocking calls exit")
        .unwrap();
        drop(recovered_permits);
        time::timeout(Duration::from_secs(2), async {
            while resolver.in_flight_len() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("in-flight map must drain cleanly after stalled workers exit");

        assert_eq!(
            storm_calls.load(Ordering::SeqCst),
            0,
            "cancelled queued lookups must never run as zombies after permits free up"
        );
        assert_eq!(peak_blocking.load(Ordering::SeqCst), max_concurrent);

        // Fresh lookup succeeds cleanly afterwards.
        let post = resolver
            .resolve_with_lookup(
                "post-storm.example:443",
                Some(Duration::from_secs(5)),
                move |_| Ok(vec![expected_addr]),
            )
            .await
            .unwrap();
        assert_eq!(post, vec![expected_addr]);
        assert_eq!(resolver.in_flight_len(), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c15_01_timeout_returns_promptly_without_blocking_new_domains_and_recovers() {
        use std::sync::atomic::AtomicUsize;

        let expected_addr: SocketAddr = "203.0.113.40:443".parse().unwrap();

        // 1. Zero-budget timeout fails immediately without touching the blocking pool.
        let zero_resolver = CarrierDnsResolver::new(1);
        let zero_calls = Arc::new(AtomicUsize::new(0));
        let zero_calls_inner = Arc::clone(&zero_calls);
        let zero_err = zero_resolver
            .resolve_with_lookup("zero-budget.example:443", Some(Duration::ZERO), move |_| {
                zero_calls_inner.fetch_add(1, Ordering::SeqCst);
                Ok(vec![expected_addr])
            })
            .await
            .unwrap_err();
        assert_eq!(zero_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(zero_calls.load(Ordering::SeqCst), 0);
        assert_eq!(zero_resolver.in_flight_len(), 0);

        // 2. With capacity 2, a stalled domain times out a caller promptly without
        //    blocking resolution of a different domain on the spare permit.
        let resolver = Arc::new(CarrierDnsResolver::new(2));
        let (stalled_enter_tx, mut stalled_enter_rx) = watch::channel(false);
        let (stalled_release_tx, stalled_release_rx) = std::sync::mpsc::channel::<()>();
        let resolver_stalled = Arc::clone(&resolver);
        let anchor_task = tokio::spawn(async move {
            resolver_stalled
                .resolve_with_lookup("stalled.example:443", None, move |_| {
                    let _ = stalled_enter_tx.send(true);
                    let _ = stalled_release_rx.recv();
                    Ok(vec![expected_addr])
                })
                .await
        });
        time::timeout(Duration::from_secs(5), stalled_enter_rx.wait_for(|v| *v))
            .await
            .expect("stalled lookup must enter blocking thread")
            .unwrap();

        let timeout_err = resolver
            .resolve_with_lookup(
                "stalled.example:443",
                Some(Duration::from_millis(30)),
                |_| unreachable!("coalesced caller must not launch duplicate lookup"),
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);

        // A distinct domain resolves immediately using the second permit.
        let other_addr: SocketAddr = "203.0.113.41:443".parse().unwrap();
        let other_resolved = resolver
            .resolve_with_lookup(
                "healthy.example:443",
                Some(Duration::from_secs(5)),
                move |_| Ok(vec![other_addr]),
            )
            .await
            .unwrap();
        assert_eq!(other_resolved, vec![other_addr]);

        let _ = stalled_release_tx.send(());
        assert_eq!(anchor_task.await.unwrap().unwrap(), vec![expected_addr]);
        time::timeout(Duration::from_secs(2), async {
            while resolver.in_flight_len() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // 3. Saturated capacity=1: stalled domain retains the permit across caller
        //    cancellation, a second distinct domain times out without invoking its
        //    blocking lookup, and releasing the stalled call restores service.
        let bounded = Arc::new(CarrierDnsResolver::new(1));
        let (b_enter_tx, mut b_enter_rx) = watch::channel(false);
        let (b_release_tx, b_release_rx) = std::sync::mpsc::channel::<()>();
        let bounded_ref = Arc::clone(&bounded);
        let sat_task = tokio::spawn(async move {
            bounded_ref
                .resolve_with_lookup("sat-1.example:443", None, move |_| {
                    let _ = b_enter_tx.send(true);
                    let _ = b_release_rx.recv();
                    Ok(vec![expected_addr])
                })
                .await
        });
        time::timeout(Duration::from_secs(5), b_enter_rx.wait_for(|v| *v))
            .await
            .expect("sat-1 must hold the sole permit")
            .unwrap();
        sat_task.abort();
        assert!(sat_task.await.unwrap_err().is_cancelled());

        let sat2_calls = Arc::new(AtomicUsize::new(0));
        let sat2_calls_inner = Arc::clone(&sat2_calls);
        let sat2_err = bounded
            .resolve_with_lookup(
                "sat-2.example:443",
                Some(Duration::from_millis(30)),
                move |_| {
                    sat2_calls_inner.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![expected_addr])
                },
            )
            .await
            .unwrap_err();
        assert_eq!(sat2_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(sat2_calls.load(Ordering::SeqCst), 0);
        time::timeout(Duration::from_secs(2), async {
            while bounded.has_in_flight("sat-2.example:443") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed-out sat-2 worker must evict its in-flight entry while saturated");
        assert_eq!(bounded.in_flight_len(), 1);

        let _ = b_release_tx.send(());
        let recovered = bounded
            .resolve_with_lookup(
                "recovered.example:443",
                Some(Duration::from_secs(5)),
                move |_| Ok(vec![expected_addr]),
            )
            .await
            .unwrap();
        assert_eq!(recovered, vec![expected_addr]);
        assert_eq!(sat2_calls.load(Ordering::SeqCst), 0);
        time::timeout(Duration::from_secs(2), async {
            while bounded.in_flight_len() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("sat-1 outer worker must finish cleaning up its in-flight entry");

        // 4. Panic inside blocking lookup must release the permit and clear `in_flight`.
        let panic_err = bounded
            .resolve_with_lookup(
                "panic-host.example:443",
                Some(Duration::from_secs(5)),
                |_| {
                    panic!("simulated resolver panic");
                },
            )
            .await
            .unwrap_err();
        assert_eq!(panic_err.kind(), io::ErrorKind::Other);
        assert_eq!(bounded.in_flight_len(), 0);
        assert_eq!(bounded.permits.available_permits(), 1);
        let retry_after_panic = bounded
            .resolve_with_lookup(
                "panic-host.example:443",
                Some(Duration::from_secs(5)),
                move |_| Ok(vec![expected_addr]),
            )
            .await
            .unwrap();
        assert_eq!(retry_after_panic, vec![expected_addr]);

        // 5. Budget deduction shrinks per-address split after DNS latency and
        //    saturates to zero when DNS consumes the entire budget.
        assert_eq!(
            remaining_budget_after_resolve(Some(Duration::from_secs(10)), Duration::from_secs(4)),
            Some(Duration::from_secs(6))
        );
        assert_eq!(
            per_address_tcp_timeout(
                remaining_budget_after_resolve(
                    Some(Duration::from_secs(10)),
                    Duration::from_secs(4)
                ),
                2
            ),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            remaining_budget_after_resolve(Some(Duration::from_secs(2)), Duration::from_secs(5)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            remaining_budget_after_resolve(None, Duration::from_secs(5)),
            None
        );
    }

    fn c16_test_client_config(server_addr: &str) -> ClientConfig {
        ClientConfig {
            server_addr: server_addr.to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: "unused.pem".to_owned(),
            key_id: "client-a".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            handshake_timeout_seconds: Some(5),
            server_connect_retry_delay_millis: Some(0),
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

    fn c16_test_tls_client_config(ca_pem: &str) -> Arc<TlsClientConfig> {
        use rustls::pki_types::{CertificateDer, pem::PemObject as _};

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut config =
            TlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
        config.enable_early_data = false;
        Arc::new(config)
    }

    fn spawn_stalling_quic_server() -> (
        SocketAddr,
        quinn::Endpoint,
        watch::Receiver<bool>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};

        let certs = vec![CertificateDer::from_pem_slice(FALLBACK_CERT_PEM.as_bytes()).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(FALLBACK_KEY_PEM.as_bytes()).unwrap();
        let mut server_crypto =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        server_crypto.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
        ));
        let endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let local_addr = endpoint.local_addr().unwrap();

        let (accepted_tx, accepted_rx) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_endpoint = endpoint.clone();
        let task = tokio::spawn(async move {
            let mut conn_tasks = tokio::task::JoinSet::new();
            while let Some(incoming) = server_endpoint.accept().await {
                let accepted_tx = accepted_tx.clone();
                let mut conn_shutdown = shutdown_rx.clone();
                conn_tasks.spawn(async move {
                    let conn = tokio::select! {
                        res = async { incoming.await } => res.ok(),
                        () = async {
                            let _ = conn_shutdown.wait_for(|done| *done).await;
                        } => None,
                    };
                    if let Some(conn) = conn {
                        let _ = accepted_tx.send(true);
                        let _ = conn_shutdown.wait_for(|done| *done).await;
                        conn.close(0u32.into(), b"done");
                    }
                });
            }
            while conn_tasks.join_next().await.is_some() {}
        });

        (local_addr, endpoint, accepted_rx, shutdown_tx, task)
    }

    #[tokio::test]
    async fn c16_02_quic_dns_and_budget_exhausted_timeouts_map_to_timeout_phase() {
        let cfg = c16_test_client_config("quic://example.invalid:443");
        let tls_config = c16_test_tls_client_config(FALLBACK_CERT_PEM);
        let tls_material = CarrierTlsMaterial::Standard {
            tls_config: Arc::clone(&tls_config),
            server_name: tls::server_name("localhost".to_owned()).unwrap(),
        };

        // 1. QUIC DNS timeout (`endpoint_timeout = Some(Duration::ZERO)` on domain)
        //    maps to `EndpointFailurePhase::Timeout` through both `establish_quic_carrier`
        //    and `connect_authenticated_endpoint_with_timeout` (polled synchronously
        //    inside the inner future before the outer timeout fires).
        let err = establish_quic_carrier(
            &cfg,
            &tls_config,
            "example.invalid:443",
            None,
            Some(Duration::ZERO),
        )
        .await
        .err()
        .expect("zero-budget QUIC DNS lookup must fail");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            err.to_string().contains(
                "quic connect failed: failed to resolve QUIC endpoint example.invalid:443"
            ),
            "unexpected QUIC DNS timeout error: {err}"
        );

        let err = connect_authenticated_endpoint_with_timeout(
            &cfg,
            &tls_material,
            "quic://example.invalid:443",
            Some(Duration::ZERO),
            None,
        )
        .await
        .err()
        .expect("zero-budget QUIC endpoint connect must fail");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            err.to_string().contains(
                "quic connect failed: failed to resolve QUIC endpoint example.invalid:443"
            ),
            "outer wrapper must preserve inner QUIC DNS timeout error: {err}"
        );

        // 2. QUIC DNS budget exhausted (`remaining_budget == Some(Duration::ZERO)` after
        //    fast-path IP literal resolution with zero budget) maps to `Timeout`.
        let err = establish_quic_carrier(
            &cfg,
            &tls_config,
            "127.0.0.1:443",
            None,
            Some(Duration::ZERO),
        )
        .await
        .err()
        .expect("exhausted post-resolve QUIC budget must fail");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            err.to_string()
                .contains("quic connect failed: DNS resolution for QUIC endpoint 127.0.0.1:443 exhausted budget"),
            "unexpected QUIC exhausted budget error: {err}"
        );

        let err = connect_authenticated_endpoint_with_timeout(
            &cfg,
            &tls_material,
            "quic://127.0.0.1:443",
            Some(Duration::ZERO),
            None,
        )
        .await
        .err()
        .expect("exhausted post-resolve QUIC endpoint connect must fail");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            err.to_string()
                .contains("quic connect failed: DNS resolution for QUIC endpoint 127.0.0.1:443 exhausted budget"),
            "outer wrapper must preserve inner QUIC exhausted-budget error: {err}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_02_quic_blackhole_and_accept_bi_timeouts_map_to_timeout_while_tls_errors_stay_tls()
    {
        let trusted_tls = c16_test_tls_client_config(FALLBACK_CERT_PEM);
        let untrusted_tls =
            c16_test_tls_client_config(include_str!("../tests/fixtures/audit-ca-two.pem"));
        let trusted_material = CarrierTlsMaterial::Standard {
            tls_config: Arc::clone(&trusted_tls),
            server_name: tls::server_name("localhost".to_owned()).unwrap(),
        };
        let untrusted_material = CarrierTlsMaterial::Standard {
            tls_config: Arc::clone(&untrusted_tls),
            server_name: tls::server_name("localhost".to_owned()).unwrap(),
        };

        // 1. Silent local UDP socket (blackhole) triggers per-address `connecting`
        //    timeout -> `EndpointFailurePhase::Timeout`.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let blackhole_ep = format!("quic://{blackhole_addr}");
        let cfg = c16_test_client_config(&blackhole_ep);

        let err = establish_quic_carrier(
            &cfg,
            &trusted_tls,
            &blackhole_addr.to_string(),
            None,
            Some(Duration::from_millis(80)),
        )
        .await
        .err()
        .expect("blackholed QUIC handshake must time out");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            err.to_string().contains("quic connect failed:")
                && err.to_string().contains("exceeded per-address budget"),
            "unexpected QUIC blackhole timeout error: {err}"
        );

        let err = connect_authenticated_endpoint_with_timeout(
            &cfg,
            &trusted_material,
            &blackhole_ep,
            Some(Duration::from_millis(80)),
            None,
        )
        .await
        .err()
        .expect("blackholed QUIC endpoint connect must time out");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        drop(blackhole);

        // 2. Local QUIC server accepts handshake but never calls `open_bi()`,
        //    triggering `accept_bi` timeout -> `EndpointFailurePhase::Timeout`.
        let (stalled_addr, server_endpoint, accepted_rx, shutdown_tx, server_task) =
            spawn_stalling_quic_server();
        let stalled_ep = format!("quic://{stalled_addr}");
        let stalled_cfg = c16_test_client_config(&stalled_ep);

        let err = establish_quic_carrier(
            &stalled_cfg,
            &trusted_tls,
            &stalled_addr.to_string(),
            None,
            Some(Duration::from_millis(250)),
        )
        .await
        .err()
        .expect("stalled QUIC control stream must time out");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);
        assert!(
            *accepted_rx.borrow(),
            "QUIC handshake must complete before accept_bi times out"
        );
        assert!(
            err.to_string().contains("quic connect failed:")
                && err.to_string().contains("accepting QUIC control stream")
                && err.to_string().contains("exceeded budget"),
            "unexpected QUIC accept_bi timeout error: {err}"
        );

        let err = connect_authenticated_endpoint_with_timeout(
            &stalled_cfg,
            &trusted_material,
            &stalled_ep,
            Some(Duration::from_millis(120)),
            None,
        )
        .await
        .err()
        .expect("stalled QUIC endpoint connect must time out");
        assert_eq!(endpoint_failure_phase(&err), EndpointFailurePhase::Timeout);

        // 3. Non-timeout QUIC error (mismatched CA certificate) MUST still map to
        //    `EndpointFailurePhase::Tls`, both with and without an endpoint timeout.
        for timeout in [Some(Duration::from_secs(5)), None] {
            let err = establish_quic_carrier(
                &stalled_cfg,
                &untrusted_tls,
                &stalled_addr.to_string(),
                None,
                timeout,
            )
            .await
            .err()
            .expect("untrusted QUIC server cert must fail TLS verification");
            assert_eq!(
                endpoint_failure_phase(&err),
                EndpointFailurePhase::Tls,
                "non-timeout QUIC cert failure must remain EndpointFailurePhase::Tls: {err}"
            );
        }

        let err = connect_authenticated_endpoint_with_timeout(
            &stalled_cfg,
            &untrusted_material,
            &stalled_ep,
            Some(Duration::from_secs(5)),
            None,
        )
        .await
        .err()
        .expect("untrusted QUIC endpoint connect must fail TLS verification");
        assert_eq!(
            endpoint_failure_phase(&err),
            EndpointFailurePhase::Tls,
            "non-timeout QUIC endpoint failure must remain EndpointFailurePhase::Tls: {err}"
        );

        let _ = shutdown_tx.send(true);
        server_endpoint.close(0u32.into(), b"shutdown");
        time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("stalling QUIC test server must shut down cleanly")
            .unwrap();
    }
}
