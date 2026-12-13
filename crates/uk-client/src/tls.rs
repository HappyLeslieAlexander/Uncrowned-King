//! TLS helpers for the client carrier.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{
        CertificateDer, ServerName,
        pem::{Error as PemError, PemObject},
    },
};
use tokio::{sync::Semaphore, task, time};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tracing::warn;
use uk_auth::EXPORTER_LABEL;
use uk_proto::ALPN_PROTOCOL;
use zeroize::{Zeroize, Zeroizing};

type TlsError = Box<dyn std::error::Error + Send + Sync>;

struct VersionedCache<V> {
    /// Monotonic generation bumped on every authoritative install or
    /// invalidation (e.g. SIGHUP reload) so a late cold-start blocking read
    /// can never overwrite or resurrect an older root.
    generation: u64,
    entries: HashMap<String, Arc<V>>,
}

impl<V> Default for VersionedCache<V> {
    fn default() -> Self {
        Self {
            generation: 0,
            entries: HashMap::new(),
        }
    }
}

impl<V> VersionedCache<V> {
    fn get(&self, path: &str) -> Option<Arc<V>> {
        self.entries.get(path).map(Arc::clone)
    }

    #[cfg(test)]
    fn install(&mut self, path: &str, value: Arc<V>) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.insert(path.to_owned(), value);
    }

    #[cfg(test)]
    fn invalidate(&mut self, path: &str) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.remove(path);
    }
}

/// Client configs already built from a CA bundle, keyed by the configured
/// `ca_cert_path`.
///
/// Building one reads and parses the CA file, which must not happen on a
/// runtime worker: the client would do it on every pooled reconnect and once
/// per QUIC endpoint attempt, so a stalled CA path (an automount or an NFS
/// mount) would block the worker rather than merely fail the dial.
///
/// The key is the path because `ca_cert_path` can change across SIGHUP
/// reloads. Reloadable listeners bind validated trust directly to their
/// configuration snapshot and do not publish it into this path cache.
static CLIENT_CONFIGS: LazyLock<Mutex<VersionedCache<ClientConfig>>> =
    LazyLock::new(|| Mutex::new(VersionedCache::default()));

/// Parsed custom CA certificate bundles cached by path for stealth mode
/// (`own_cert` / `reality` optional custom roots).
static CA_CERT_BUNDLES: LazyLock<Mutex<VersionedCache<Vec<CertificateDer<'static>>>>> =
    LazyLock::new(|| Mutex::new(VersionedCache::default()));

/// Upper bound for reading and parsing a CA bundle off the runtime.
///
/// A stalled CA path (automount, NFS) must fail the dial or reload within a
/// bounded time instead of parking the caller forever. The bound is
/// deliberately generous: it only needs to catch a wedged filesystem, not
/// slow-but-progressing reads.
pub const CA_LOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum attempts when a cold-start blocking read races with an unrelated
/// cache generation bump (e.g. a concurrent reload installing another path).
const MAX_CACHE_LOAD_ATTEMPTS: usize = 4;

/// Hard cap on concurrent blocking CA bundle loads across cold-start and
/// post-invalidation dials so a stalled CA filesystem (NFS/FUSE/CSI) or rapid
/// caller cancellations (e.g. SOCKS5 `UDP ASSOCIATE` teardown) cannot leak
/// unbounded OS threads into Tokio's blocking pool.
const MAX_IN_FLIGHT_CA_LOADS: usize = 2;

/// Brief grace window when waiting for a healthy concurrent local-disk CA load
/// to finish before failing fast on saturation. Keeps healthy multi-caller
/// bursts reliable while still rejecting hung mounts far below `CA_LOAD_TIMEOUT`
/// and cancelling immediately on caller abort/shutdown.
const CA_LOAD_PERMIT_WAIT: Duration = Duration::from_millis(250);

static CA_LOAD_PERMITS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_IN_FLIGHT_CA_LOADS)));

async fn acquire_ca_load_permit(
    ca_cert_path: &str,
    load_permits: &Arc<Semaphore>,
    remaining: Duration,
) -> Result<tokio::sync::OwnedSemaphorePermit, TlsError> {
    if let Ok(permit) = Arc::clone(load_permits).try_acquire_owned() {
        return Ok(permit);
    }
    let wait = CA_LOAD_PERMIT_WAIT.min(remaining);
    if let Ok(Ok(permit)) = time::timeout(wait, Arc::clone(load_permits).acquire_owned()).await {
        Ok(permit)
    } else {
        warn!(
            event = "client.tls.ca_load_saturated",
            ca_cert_path,
            max_in_flight = MAX_IN_FLIGHT_CA_LOADS,
            "rejecting blocking CA certificate load: previous blocking CA loads are still hung"
        );
        Err(format!(
            "too many blocking CA certificate loads already in flight while loading {ca_cert_path}"
        )
        .into())
    }
}

/// Returns the shared client config for `ca_cert_path`, reading and parsing
/// the CA bundle on a blocking thread only when it is not cached yet.
///
/// The blocking read is bounded by [`CA_LOAD_TIMEOUT`] and a process-wide
/// concurrency cap (`MAX_IN_FLIGHT_CA_LOADS`), and is strictly side-effect-free:
/// the blocking closure only reads and parses the CA file and never mutates
/// `CLIENT_CONFIGS`. On timeout or caller cancellation, an orphaned blocking
/// read holds its permit until returning and drops its parsed candidate without
/// touching global state. Before committing a completed cold-start read, the
/// caller re-acquires the cache mutex and only inserts when the cache
/// generation is unchanged and the slot is still empty; if a concurrent reload
/// installed a newer root, the stale candidate is discarded and the newer root
/// is returned.
pub async fn shared_client_config(ca_cert_path: &str) -> Result<Arc<ClientConfig>, TlsError> {
    shared_client_config_with_loader_and_permits(
        ca_cert_path,
        CA_LOAD_TIMEOUT,
        &CA_LOAD_PERMITS,
        build_client_config,
    )
    .await
}

#[cfg(test)]
async fn shared_client_config_with_loader<F>(
    ca_cert_path: &str,
    timeout: Duration,
    loader: F,
) -> Result<Arc<ClientConfig>, TlsError>
where
    F: Fn(&str) -> Result<ClientConfig, TlsError> + Send + Sync + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CA_LOADS));
    shared_client_config_with_loader_and_permits(ca_cert_path, timeout, &permits, loader).await
}

async fn shared_client_config_with_loader_and_permits<F>(
    ca_cert_path: &str,
    timeout: Duration,
    load_permits: &Arc<Semaphore>,
    loader: F,
) -> Result<Arc<ClientConfig>, TlsError>
where
    F: Fn(&str) -> Result<ClientConfig, TlsError> + Send + Sync + 'static,
{
    let loader = Arc::new(loader);
    let deadline = time::Instant::now() + timeout;
    for _ in 0..MAX_CACHE_LOAD_ATTEMPTS {
        {
            let cache = client_configs();
            if let Some(config) = cache.get(ca_cert_path) {
                return Ok(config);
            }
        }
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
            )
            .into());
        }
        let load_permit = acquire_ca_load_permit(ca_cert_path, load_permits, remaining).await?;
        let start_gen = {
            let cache = client_configs();
            if let Some(config) = cache.get(ca_cert_path) {
                return Ok(config);
            }
            cache.generation
        };
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
            )
            .into());
        }
        let path = ca_cert_path.to_owned();
        let loader_task = Arc::clone(&loader);
        let candidate = match time::timeout(
            remaining,
            task::spawn_blocking(move || {
                let _permit = load_permit;
                loader_task(&path)
            }),
        )
        .await
        {
            Ok(Ok(Ok(config))) => Arc::new(config),
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(err)) => {
                return Err(format!("failed to load CA certificate {ca_cert_path}: {err}").into());
            }
            Err(_) => {
                return Err(format!(
                    "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
                )
                .into());
            }
        };
        let mut cache = client_configs();
        if let Some(existing) = cache.get(ca_cert_path) {
            return Ok(existing);
        }
        if cache.generation == start_gen {
            cache
                .entries
                .insert(ca_cert_path.to_owned(), Arc::clone(&candidate));
            return Ok(candidate);
        }
    }
    Err(format!("CA certificate cache rotated repeatedly while loading {ca_cert_path}").into())
}

/// Validates the CA bundle and builds an isolated TLS 1.3 client config without mutating the global cache.
pub fn validate_ca_bundle(ca_cert_path: &str) -> Result<Arc<ClientConfig>, TlsError> {
    Ok(Arc::new(build_client_config(ca_cert_path)?))
}

/// Builds a TLS 1.3-only client connector without mutating the global cache.
///
/// Blocking on purpose: this is the config-validation entry point, which must
/// observe the CA file as it is on disk without polluting the active CA cache.
pub fn connector(ca_cert_path: &str) -> Result<TlsConnector, TlsError> {
    Ok(connector_from(validate_ca_bundle(ca_cert_path)?))
}

/// Wraps an already-loaded client config in a connector.
pub fn connector_from(config: Arc<ClientConfig>) -> TlsConnector {
    TlsConnector::from(config)
}

/// Atomically installs a pre-validated client config into the cache for `ca_cert_path`
/// and advances the cache generation to fence any in-flight cold-start loads.
#[cfg(test)]
pub fn install_client_config(ca_cert_path: &str, config: Arc<ClientConfig>) {
    client_configs().install(ca_cert_path, config);
}

/// Validates and parses a PEM CA certificate bundle without mutating caches.
pub fn load_ca_certs(ca_cert_path: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    load_certs(ca_cert_path)
}

/// Atomically installs a pre-validated custom CA certificate bundle into the cache
/// for `ca_cert_path` and advances the cache generation to fence in-flight loads.
#[cfg(test)]
pub fn install_ca_certs(ca_cert_path: &str, certs: Arc<Vec<CertificateDer<'static>>>) {
    ca_cert_bundles().install(ca_cert_path, certs);
}

/// Removes a cached custom CA certificate bundle and advances the cache generation
/// so an in-flight read of the removed path cannot repopulate it.
#[cfg(test)]
pub fn invalidate_ca_certs(ca_cert_path: &str) {
    ca_cert_bundles().invalidate(ca_cert_path);
}

/// Returns cached custom CA certificates for `ca_cert_path`, reading off-runtime if uncached.
///
/// Follows the same generation-guarded, side-effect-free blocking load discipline
/// as [`shared_client_config`]: an orphaned or stale blocking read can never
/// mutate `CA_CERT_BUNDLES` or overwrite a reloaded root bundle.
pub async fn shared_ca_certs(
    ca_cert_path: &str,
) -> Result<Arc<Vec<CertificateDer<'static>>>, TlsError> {
    shared_ca_certs_with_loader_and_permits(
        ca_cert_path,
        CA_LOAD_TIMEOUT,
        &CA_LOAD_PERMITS,
        load_certs,
    )
    .await
}

#[cfg(test)]
async fn shared_ca_certs_with_loader<F>(
    ca_cert_path: &str,
    timeout: Duration,
    loader: F,
) -> Result<Arc<Vec<CertificateDer<'static>>>, TlsError>
where
    F: Fn(&str) -> Result<Vec<CertificateDer<'static>>, TlsError> + Send + Sync + 'static,
{
    let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CA_LOADS));
    shared_ca_certs_with_loader_and_permits(ca_cert_path, timeout, &permits, loader).await
}

async fn shared_ca_certs_with_loader_and_permits<F>(
    ca_cert_path: &str,
    timeout: Duration,
    load_permits: &Arc<Semaphore>,
    loader: F,
) -> Result<Arc<Vec<CertificateDer<'static>>>, TlsError>
where
    F: Fn(&str) -> Result<Vec<CertificateDer<'static>>, TlsError> + Send + Sync + 'static,
{
    let loader = Arc::new(loader);
    let deadline = time::Instant::now() + timeout;
    for _ in 0..MAX_CACHE_LOAD_ATTEMPTS {
        {
            let cache = ca_cert_bundles();
            if let Some(certs) = cache.get(ca_cert_path) {
                return Ok(certs);
            }
        }
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
            )
            .into());
        }
        let load_permit = acquire_ca_load_permit(ca_cert_path, load_permits, remaining).await?;
        let start_gen = {
            let cache = ca_cert_bundles();
            if let Some(certs) = cache.get(ca_cert_path) {
                return Ok(certs);
            }
            cache.generation
        };
        let remaining = deadline.saturating_duration_since(time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
            )
            .into());
        }
        let path = ca_cert_path.to_owned();
        let loader_task = Arc::clone(&loader);
        let candidate = match time::timeout(
            remaining,
            task::spawn_blocking(move || {
                let _permit = load_permit;
                loader_task(&path)
            }),
        )
        .await
        {
            Ok(Ok(Ok(certs))) => Arc::new(certs),
            Ok(Ok(Err(err))) => return Err(err),
            Ok(Err(err)) => {
                return Err(format!("failed to load CA certificate {ca_cert_path}: {err}").into());
            }
            Err(_) => {
                return Err(format!(
                    "timed out after {timeout:?} loading CA certificate {ca_cert_path}"
                )
                .into());
            }
        };
        let mut cache = ca_cert_bundles();
        if let Some(existing) = cache.get(ca_cert_path) {
            return Ok(existing);
        }
        if cache.generation == start_gen {
            cache
                .entries
                .insert(ca_cert_path.to_owned(), Arc::clone(&candidate));
            return Ok(candidate);
        }
    }
    Err(format!("CA certificate cache rotated repeatedly while loading {ca_cert_path}").into())
}

/// Builds a TLS 1.3-only rustls client config with the UK ALPN and 0-RTT
/// disabled, trusting only the configured CA. Shared by the TLS/TCP and QUIC
/// client carriers.
fn build_client_config(ca_cert_path: &str) -> Result<ClientConfig, TlsError> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(ca_cert_path)? {
        roots.add(cert)?;
    }
    let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.enable_early_data = false;
    Ok(config)
}

#[cfg(test)]
fn cached_client_config(ca_cert_path: &str) -> Option<Arc<ClientConfig>> {
    client_configs().get(ca_cert_path)
}

#[cfg(test)]
fn cached_ca_certs(ca_cert_path: &str) -> Option<Arc<Vec<CertificateDer<'static>>>> {
    ca_cert_bundles().get(ca_cert_path)
}

/// Locks the config cache, recovering from a poisoned lock: the cached configs
/// are immutable once built, so a panicking holder cannot leave torn state.
fn client_configs() -> MutexGuard<'static, VersionedCache<ClientConfig>> {
    CLIENT_CONFIGS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn ca_cert_bundles() -> MutexGuard<'static, VersionedCache<Vec<CertificateDer<'static>>>> {
    CA_CERT_BUNDLES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Converts a configured server name into a rustls server name.
pub fn server_name(value: String) -> Result<ServerName<'static>, TlsError> {
    Ok(ServerName::try_from(value)?)
}

/// Verifies that the TLS handshake negotiated the UK ALPN protocol.
pub fn verify_alpn<IO>(stream: &TlsStream<IO>) -> Result<(), TlsError> {
    ensure_alpn(stream.get_ref().1.alpn_protocol())
}

/// Exports the UK auth channel binding.
pub fn exporter<IO>(stream: &TlsStream<IO>) -> Result<Zeroizing<[u8; 32]>, TlsError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    stream
        .get_ref()
        .1
        .export_keying_material(out.as_mut(), EXPORTER_LABEL, None)?;
    Ok(out)
}

fn ensure_alpn(protocol: Option<&[u8]>) -> Result<(), TlsError> {
    if protocol == Some(ALPN_PROTOCOL) {
        Ok(())
    } else {
        Err("UK ALPN protocol was not negotiated".into())
    }
}

/// Maximum CA certificate bundle file size (4 MiB) accepted by [`load_certs`].
const MAX_CA_CERT_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn redact_pem_error(err: PemError) -> &'static str {
    match err {
        PemError::MissingSectionEnd { mut end_marker } => {
            end_marker.zeroize();
            "missing PEM section end marker (details redacted)"
        }
        PemError::IllegalSectionStart { mut line } => {
            line.zeroize();
            "malformed PEM section header (details redacted)"
        }
        PemError::Base64Decode(mut detail) => {
            detail.zeroize();
            "invalid PEM base64 encoding (details redacted)"
        }
        PemError::NoItemsFound => "no PEM certificate block found",
        PemError::Io(_) => "I/O error while reading PEM certificate",
        PemError::SectionTooLarge => "PEM section exceeds maximum allowed size",
        _ => "invalid PEM encoding (details redacted)",
    }
}

/// Reads and validates CA certificates from a single opened file descriptor
/// after validating that the target is a regular file not writable by group or
/// other users (`mode & 0o022 == 0` on Unix) and bounded by
/// [`MAX_CA_CERT_FILE_BYTES`]. Follows symlinks so Kubernetes projected
/// Secret/ConfigMap volume mounts remain supported while checking `fs::metadata`
/// before `open(2)` so a FIFO cannot block indefinitely. Each parsed PEM
/// certificate is validated as an X.509 trust anchor via [`RootCertStore::add`].
fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pre_meta = fs::metadata(path)
        .map_err(|err| format!("failed to inspect CA certificate {path}: {err}"))?;
    if !pre_meta.is_file() {
        return Err(format!("CA certificate {path} must be a regular file").into());
    }
    let file = uk_proto::local_file::open_read(path)
        .map_err(|err| format!("failed to open CA certificate {path}: {err}"))?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("failed to read CA certificate metadata {path}: {err}"))?;
    if !fmeta.is_file() {
        return Err(format!("CA certificate {path} must be a regular file").into());
    }
    #[cfg(unix)]
    {
        let mode = fmeta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "CA certificate {path} must not be writable by group or other users"
            )
            .into());
        }
    }
    if fmeta.len() > MAX_CA_CERT_FILE_BYTES {
        return Err(format!(
            "CA certificate {path} exceeds maximum size of {MAX_CA_CERT_FILE_BYTES} bytes"
        )
        .into());
    }
    let mut pem = Zeroizing::new(Vec::new());
    file.take(MAX_CA_CERT_FILE_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|err| format!("failed to read CA certificate {path}: {err}"))?;
    if pem.len() as u64 > MAX_CA_CERT_FILE_BYTES {
        return Err(format!(
            "CA certificate {path} exceeds maximum size of {MAX_CA_CERT_FILE_BYTES} bytes"
        )
        .into());
    }
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            let reason = redact_pem_error(err);
            format!("invalid CA certificate {path}: {reason}")
        })?;
    if certs.is_empty() {
        return Err(format!("missing CA certificate in {path}").into());
    }
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots
            .add(cert.clone())
            .map_err(|err| format!("invalid CA certificate {path}: {err}"))?;
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    /// Self-signed `localhost` test certificate, used here only as CA trust
    /// material to exercise config loading.
    const CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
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

    /// A second, unrelated test certificate, used to prove that a changed CA
    /// path or a CA rotated in place is not served a stale config.
    const OTHER_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUbKiGvhPFpGKNHR7j/6IXUhFdHiswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcxMzA5MTEzMloXDTM2MDcx
MDA5MTEzMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAkFhamPCkNJ11kWw3cFy+/8mokhXfr21B6uD5uCXYru+2
RxnV0ALFBzfA42ZcRuesSmlwauQKBnwYD6VfYNJWL0n+UibPI57cNW5yDQg04PY9
hMoexD9Ls9e2DSpP7Xa2ROx5kbI+1epR1Couu7vFcIVHahz7y8O/QH97xqrMBzmP
4EEEQKYi61YvUbHRYdFLOJZA2qe2T9CMJVQkwGI2vGHlUpNdP7BYFqj787Y/d+DI
2nnS/UFm7Hr1S3oBdwkcoqdPC4wqSq4akyYppKuWS9/fpyC+Oo2XCAFQ47YsPguV
2UjmoBG4hIycdi9ffAKUH9O3lzp7FYT5uIhwG4PwywIDAQABo4GSMIGPMB0GA1Ud
DgQWBBQgGGr6Btii4e151B3kGUK0enNy9DAfBgNVHSMEGDAWgBQgGGr6Btii4e15
1B3kGUK0enNy9DAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI
hvcNAQELBQADggEBABhyQN2prI40OBsUAMkNtwIGP1ApVuTMKHd7KyA/NB+WIW1Q
W5tBG2g375X5BX8H9+FlVV57Y5lLf0ypUI7Dp6Kwx3Opd77r1IUGT4/SltUxAa04
0epEQiIKXl/m7dV+XqKMzftn/q92ZXib3/Cy+3SdYoUoD/p4sXcvJ27Dt6pZFHru
Eyk0ziHhZXvMWYm8k5HUx4/KJrJ14v50Y3ySU7B9FnqwMztL4voIQpA7GeSfsQZY
a2QH+2MZeMVBaZQ8jAjq24WcpAM1Hx26UOmIy85/NvPFZBbT8ggH2r8CKYjiDqcL
C2n4SLoR1xpiEaImSSin581IyIJ4vFLJYsUfPJ8=
-----END CERTIFICATE-----
";

    #[test]
    fn accepts_uk_alpn() {
        assert!(ensure_alpn(Some(ALPN_PROTOCOL)).is_ok());
    }

    #[test]
    fn rejects_missing_alpn() {
        assert!(ensure_alpn(None).is_err());
    }

    #[test]
    fn rejects_wrong_alpn() {
        assert!(ensure_alpn(Some(b"h2")).is_err());
    }

    #[test]
    fn rejects_empty_ca_bundle() {
        let path = temp_file("empty-ca", b"");

        assert!(load_certs(&path).is_err());

        let _ = fs::remove_file(path);
    }

    #[test]
    fn missing_ca_error_includes_path() {
        let path = temp_missing_file("missing-ca");

        let error = load_certs(&path).unwrap_err().to_string();

        assert!(error.contains(&path));
    }

    #[tokio::test]
    async fn shares_one_client_config_per_ca_path() {
        let path = temp_file("shared-ca", CA_PEM.as_bytes());

        let first = shared_client_config(&path).await.unwrap();
        let second = shared_client_config(&path).await.unwrap();

        // The second call must be served from the cache, not re-read.
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(first.alpn_protocols, vec![ALPN_PROTOCOL.to_vec()]);
        assert!(!first.enable_early_data);

        let _ = fs::remove_file(path);
    }

    #[tokio::test]
    async fn does_not_serve_a_cached_config_for_another_ca_path() {
        let path = temp_file("first-ca", CA_PEM.as_bytes());
        let other_path = temp_file("second-ca", OTHER_CA_PEM.as_bytes());

        let first = shared_client_config(&path).await.unwrap();
        let other = shared_client_config(&other_path).await.unwrap();

        assert!(!Arc::ptr_eq(&first, &other));

        let _ = fs::remove_file(path);
        let _ = fs::remove_file(other_path);
    }

    #[tokio::test]
    async fn reload_validation_refreshes_a_ca_rotated_in_place() {
        let path = temp_file("rotated-ca", CA_PEM.as_bytes());

        let before = shared_client_config(&path).await.unwrap();
        fs::write(&path, OTHER_CA_PEM.as_bytes()).unwrap();
        let validated = validate_ca_bundle(&path).unwrap();
        install_client_config(&path, Arc::clone(&validated));
        let after = shared_client_config(&path).await.unwrap();

        assert!(!Arc::ptr_eq(&before, &after));
        assert!(Arc::ptr_eq(&validated, &after));

        let _ = fs::remove_file(path);
    }

    #[tokio::test]
    async fn config_validation_does_not_pollute_active_ca_cache() {
        let path = temp_file("unpolluted-ca", CA_PEM.as_bytes());

        let before = shared_client_config(&path).await.unwrap();
        fs::write(&path, OTHER_CA_PEM.as_bytes()).unwrap();
        // Validation must read the new CA without mutating the shared cache.
        let _connector = connector(&path).unwrap();
        let active = shared_client_config(&path).await.unwrap();

        assert!(Arc::ptr_eq(&before, &active));

        let _ = fs::remove_file(path);
    }

    #[tokio::test]
    async fn shared_missing_ca_error_includes_path() {
        let path = temp_missing_file("shared-missing-ca");

        let error = shared_client_config(&path).await.unwrap_err().to_string();

        assert!(error.contains(&path));
        assert!(cached_client_config(&path).is_none());
    }

    #[tokio::test]
    async fn shared_invalid_ca_is_not_cached() {
        let path = temp_file("shared-invalid-ca", b"not a certificate");

        let error = shared_client_config(&path).await.unwrap_err().to_string();

        assert!(error.contains(&path));
        assert!(cached_client_config(&path).is_none());

        let _ = fs::remove_file(path);
    }

    #[test]
    fn builds_a_tls13_only_config_with_the_uk_alpn() {
        let path = temp_file("build-ca", CA_PEM.as_bytes());

        let config = build_client_config(&path).unwrap();

        assert_eq!(config.alpn_protocols, vec![ALPN_PROTOCOL.to_vec()]);
        assert!(!config.enable_early_data);

        let _ = fs::remove_file(path);
    }

    fn temp_file(name: &str, contents: &[u8]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("uk-client-tls-{name}-{now}.pem"));
        fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        path.to_string_lossy().into_owned()
    }

    fn temp_missing_file(name: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("uk-client-tls-{name}-{now}.pem"))
            .to_string_lossy()
            .into_owned()
    }

    #[tokio::test]
    async fn shared_ca_certs_caches_bundle_and_refresh_updates_in_place_rotation() {
        let path = temp_file("shared-ca-bundles", CA_PEM.as_bytes());

        let first = shared_ca_certs(&path).await.unwrap();
        let second = shared_ca_certs(&path).await.unwrap();
        assert!(Arc::ptr_eq(&first, &second));

        // In-place overwrite on disk must not mutate CA_CERT_BUNDLES via load_ca_certs.
        fs::write(&path, OTHER_CA_PEM.as_bytes()).unwrap();
        let validation_read = load_ca_certs(&path).unwrap();
        assert_ne!(validation_read.as_slice(), first.as_slice());
        let still_cached = shared_ca_certs(&path).await.unwrap();
        assert!(Arc::ptr_eq(&first, &still_cached));

        // Explicit install_ca_certs atomically replaces the cached bundle.
        let refreshed = Arc::new(validation_read.clone());
        install_ca_certs(&path, Arc::clone(&refreshed));
        assert!(!Arc::ptr_eq(&first, &refreshed));
        assert_eq!(refreshed.as_slice(), validation_read.as_slice());
        let now_cached = shared_ca_certs(&path).await.unwrap();
        assert!(Arc::ptr_eq(&refreshed, &now_cached));

        let _ = fs::remove_file(path);
    }

    async fn tls_handshake_succeeds(
        client_config: Arc<ClientConfig>,
        server_cert_pem: &str,
        server_key_pem: &str,
    ) -> bool {
        use rustls::{ServerConfig as RustlsServerConfig, pki_types::PrivateKeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        let key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes()).unwrap();
        let mut srv_cfg =
            RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        srv_cfg.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let connector = connector_from(client_config);

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server = tokio::spawn(async move {
            if let Ok(mut tls) = acceptor.accept(server_io).await {
                let mut buf = [0_u8; 4];
                let _ = tls.read_exact(&mut buf).await;
                let _ = tls.write_all(&buf).await;
                let _ = tls.shutdown().await;
            }
        });
        let ok = match connector
            .connect(server_name("localhost".to_owned()).unwrap(), client_io)
            .await
        {
            Ok(mut tls) => {
                let mut echo = [0_u8; 4];
                let exchanged = tls.write_all(b"ping").await.is_ok()
                    && tls.read_exact(&mut echo).await.is_ok()
                    && &echo == b"ping";
                let _ = tls.shutdown().await;
                exchanged
            }
            Err(_) => false,
        };
        let _ = server.await;
        ok
    }

    struct GatedLoaderBarriers {
        entered: tokio::sync::oneshot::Receiver<()>,
        release: tokio::sync::oneshot::Sender<()>,
        finished: tokio::sync::oneshot::Receiver<()>,
    }

    /// Dual-barrier helper: runs `f(path)` inside `spawn_blocking`, signals
    /// `entered` once the old root has been parsed, blocks on `release`, and
    /// signals `finished` right before returning the parsed value.
    fn gated_loader<T, F>(
        f: F,
    ) -> (
        impl Fn(&str) -> Result<T, TlsError> + Send + Sync + 'static,
        GatedLoaderBarriers,
    )
    where
        F: Fn(&str) -> Result<T, TlsError> + Send + Sync + 'static,
    {
        let (entered_tx, entered) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        let (finished_tx, finished) = tokio::sync::oneshot::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let release_rx = Mutex::new(Some(release_rx));
        let finished_tx = Mutex::new(Some(finished_tx));
        let loader = move |path: &str| {
            let parsed = f(path);
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.blocking_recv();
            }
            if let Some(tx) = finished_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            parsed
        };
        (
            loader,
            GatedLoaderBarriers {
                entered,
                release,
                finished,
            },
        )
    }

    /// Matching private key for `CA_PEM` (test fixture only).
    const CA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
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

    /// Matching private key for `OTHER_CA_PEM` (test fixture only).
    const OTHER_CA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCQWFqY8KQ0nXWR
bDdwXL7/yaiSFd+vbUHq4Pm4Jdiu77ZHGdXQAsUHN8DjZlxG56xKaXBq5AoGfBgP
pV9g0lYvSf5SJs8jntw1bnINCDTg9j2Eyh7EP0uz17YNKk/tdrZE7HmRsj7V6lHU
Ki67u8VwhUdqHPvLw79Af3vGqswHOY/gQQRApiLrVi9RsdFh0Us4lkDap7ZP0Iwl
VCTAYja8YeVSk10/sFgWqPvztj934MjaedL9QWbsevVLegF3CRyip08LjCpKrhqT
Jimkq5ZL39+nIL46jZcIAVDjtiw+C5XZSOagEbiEjJx2L198ApQf07eXOnsVhPm4
iHAbg/DLAgMBAAECggEARtPz8KP0DxVMgUUWlv4LgrvTCYvOLOhxte0a2+9GOeDK
Em1s6xrQz0/eSDcMBIbdlc3TKcAn4zK1I8hD2uCbBa1LK8h7T8E90MIXGKn0OIbb
fPMo0ac1YFPystcWTTE5EuzuYj2Sc6j86hygveHPaf0cI8eBDmVIzT9A3yUj5E7v
zKesn/CDhLvbaWwbGAEAX20MLJmZ4LYzIDsBj/hTFBGYPgH56Ri3MnQjFHod4Wel
8H0+W8OkVwhFe8NS65W4reWCCFF+yyEWk1x5C7gXCAwlGr/3+r2cEXkDo9AAS1CC
MDBkU3aQcG1XR9+l/jFhhIGkeViqB/cuq5qk7ozbYQKBgQDC/18ZShjY5r+hnfrf
WU/NayJFY0ZjNE2uFMKztgVu/d4QRPOBqJSIHDIGLr7Si8Lkmz6pKHvqlluRhfds
I2zD7HLGsyDLQvrVMedOb3DOoMtgZ2PtQJNIEH3Ln9ePm+trK2TvOV3fIu8V76Jy
McKFtQscTw2e1vEmvNa2LWhCaQKBgQC9gGtC7ozhJlSbISVrew84ejh8vCFpke8S
C2yqMMQFqMr3bj/mdL7MHbhOHL9dCV48MhYnxO39Jqf1lE57q4YFy9MwloxmNKW1
VeKe1R57TubbcU7nuPVFV3qw9nZv9p0zirtAVpU/v3lCRt+blS5m3IA4Wr8WWj05
AE0NE/iLEwKBgQCmGQDYedVQbL0u3XKkbV8civVWRYnfVt4UOnreuV1Hfdd55EHH
X+GlTt8NhSPmFEaek958GI/08r5s5sAqzMII4Y+i0VJN0W/3ydpNZX+hgjW6mFb1
8NuDtwhwOmdTXGzbjMsdOrBLMWaWONkWjGw1mFEue+gONOiVJqV96I+2gQKBgG7Y
smVJYrDEmhLP9bKEHigcHfSgmy7EhUJZ2mtG8TKaRHctT0V/nqeI7ukKGcnTFANE
DP+gStGcjfyxjqL6dv/m9RbjySZzv0ZuAYyE/zqDsbhE9DHJV/cCr6rZz/e4GsYu
bU+6Fb1fRA/Hoz6/qY/ThVDxi/sIN+2ixm9S8jxvAoGAEJsnJ2UltVmxABZ7SI5l
1DAVywgdd2a0KD2tAJ/2xtWwLUDSXcEdjV6OmVFP+a1NmdJy8c8464LhVi1zuklQ
ynyYvuWbr7hzVILrpTzcxdlFzLwlD9SUIu7xUP9k3Xg8CjTZfakgwNWRUo5L/BcT
w/AVoMNYXILLNFPO133rNMo=
-----END PRIVATE KEY-----
";

    #[tokio::test]
    async fn r6_01_late_cold_load_cannot_overwrite_reloaded_client_config_root() {
        let path = temp_file("r6-01-late-client-config", CA_PEM.as_bytes());
        assert!(cached_client_config(&path).is_none());

        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(build_client_config);
        let load_path = path.clone();
        let load_task = tokio::spawn(async move {
            shared_client_config_with_loader(&load_path, CA_LOAD_TIMEOUT, loader).await
        });

        // Barrier 1: old root A has been read and parsed on the blocking thread.
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("blocking loader must enter")
            .unwrap();

        // Atomically rotate disk to root B and install root B (advancing cache generation).
        fs::write(&path, OTHER_CA_PEM.as_bytes()).unwrap();
        let config_b = validate_ca_bundle(&path).unwrap();
        install_client_config(&path, Arc::clone(&config_b));

        // Barrier 2: release the late blocking read of old root A.
        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .expect("blocking loader must complete")
            .unwrap();

        let returned = time::timeout(Duration::from_secs(5), load_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            Arc::ptr_eq(&returned, &config_b),
            "late cold-start load must discard stale root A and return authoritative root B"
        );
        let active = shared_client_config(&path).await.unwrap();
        assert!(Arc::ptr_eq(&active, &config_b));

        // Real TLS 1.3 handshakes prove only new root B is trusted; old root A is rejected.
        assert!(
            !tls_handshake_succeeds(Arc::clone(&active), CA_PEM, CA_KEY_PEM).await,
            "rotated client must reject server authenticated only by superseded root A"
        );
        assert!(
            tls_handshake_succeeds(Arc::clone(&active), OTHER_CA_PEM, OTHER_CA_KEY_PEM).await,
            "rotated client must trust server authenticated by newly installed root B"
        );

        let _ = fs::remove_file(path);
    }

    #[tokio::test]
    async fn r6_01_timed_out_loads_never_mutate_client_config_cache() {
        // 1. Timeout + reload installed B -> orphaned A finishes -> cache remains B.
        let path_reloaded = temp_file("r6-01-timeout-reloaded", CA_PEM.as_bytes());
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(build_client_config);
        let load_path = path_reloaded.clone();
        let err = tokio::spawn(async move {
            shared_client_config_with_loader(&load_path, Duration::from_millis(50), loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        let timeout_err = time::timeout(Duration::from_secs(5), err)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(
            timeout_err.contains("timed out"),
            "unexpected: {timeout_err}"
        );
        assert!(cached_client_config(&path_reloaded).is_none());

        fs::write(&path_reloaded, OTHER_CA_PEM.as_bytes()).unwrap();
        let config_b = validate_ca_bundle(&path_reloaded).unwrap();
        install_client_config(&path_reloaded, Arc::clone(&config_b));

        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        let cached = cached_client_config(&path_reloaded).unwrap();
        assert!(Arc::ptr_eq(&cached, &config_b));
        assert!(!tls_handshake_succeeds(Arc::clone(&cached), CA_PEM, CA_KEY_PEM).await);
        assert!(tls_handshake_succeeds(Arc::clone(&cached), OTHER_CA_PEM, OTHER_CA_KEY_PEM).await);
        let _ = fs::remove_file(path_reloaded);

        // 2. Timeout with NO reload -> orphaned A finishes -> empty cache stays empty.
        let path_empty = temp_file("r6-01-timeout-empty", CA_PEM.as_bytes());
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(build_client_config);
        let load_path = path_empty.clone();
        let err = tokio::spawn(async move {
            shared_client_config_with_loader(&load_path, Duration::from_millis(50), loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            time::timeout(Duration::from_secs(5), err)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            cached_client_config(&path_empty).is_none(),
            "orphaned blocking load must never publish into cache after timeout"
        );
        let _ = fs::remove_file(path_empty);
    }

    #[tokio::test]
    async fn r6_01_cancelled_and_failed_loads_never_mutate_client_config_cache() {
        // 1. Cancelled caller + reload installed B -> orphaned A finishes -> cache remains B.
        let path_cancel = temp_file("r6-01-cancel-reloaded", CA_PEM.as_bytes());
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(build_client_config);
        let load_path = path_cancel.clone();
        let handle = tokio::spawn(async move {
            shared_client_config_with_loader(&load_path, CA_LOAD_TIMEOUT, loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        handle.abort();
        let _ = handle.await;

        fs::write(&path_cancel, OTHER_CA_PEM.as_bytes()).unwrap();
        let config_b = validate_ca_bundle(&path_cancel).unwrap();
        install_client_config(&path_cancel, Arc::clone(&config_b));

        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(
            &cached_client_config(&path_cancel).unwrap(),
            &config_b
        ));
        let _ = fs::remove_file(path_cancel);

        // 2. Failed blocking read racing with a reload installing B leaves B intact.
        let path_fail = temp_file("r6-01-fail-reloaded", b"corrupt-pem");
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(build_client_config);
        let load_path = path_fail.clone();
        let fail_task = tokio::spawn(async move {
            shared_client_config_with_loader(&load_path, CA_LOAD_TIMEOUT, loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();

        fs::write(&path_fail, OTHER_CA_PEM.as_bytes()).unwrap();
        let config_b = validate_ca_bundle(&path_fail).unwrap();
        install_client_config(&path_fail, Arc::clone(&config_b));

        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            time::timeout(Duration::from_secs(5), fail_task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        assert!(Arc::ptr_eq(
            &cached_client_config(&path_fail).unwrap(),
            &config_b
        ));
        let _ = fs::remove_file(path_fail);
    }

    #[tokio::test]
    async fn r6_01_late_and_orphaned_stealth_ca_loads_never_overwrite_reloaded_bundle() {
        let path = temp_file("r6-01-stealth-ca-late", CA_PEM.as_bytes());
        assert!(cached_ca_certs(&path).is_none());

        // 1. Late cold load of root A while reload installs root B.
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(load_certs);
        let load_path = path.clone();
        let load_task = tokio::spawn(async move {
            shared_ca_certs_with_loader(&load_path, CA_LOAD_TIMEOUT, loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();

        fs::write(&path, OTHER_CA_PEM.as_bytes()).unwrap();
        let certs_b = Arc::new(load_ca_certs(&path).unwrap());
        install_ca_certs(&path, Arc::clone(&certs_b));

        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        let returned = time::timeout(Duration::from_secs(5), load_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&returned, &certs_b));
        assert!(Arc::ptr_eq(
            &shared_ca_certs(&path).await.unwrap(),
            &certs_b
        ));
        let _ = fs::remove_file(path);

        // 2. Timed-out stealth CA load never mutates cache after orphaned thread returns.
        let path_timeout = temp_file("r6-01-stealth-ca-timeout", CA_PEM.as_bytes());
        let (
            loader,
            GatedLoaderBarriers {
                entered: entered_rx,
                release: release_tx,
                finished: finished_rx,
            },
        ) = gated_loader(load_certs);
        let load_path = path_timeout.clone();
        let task = tokio::spawn(async move {
            shared_ca_certs_with_loader(&load_path, Duration::from_millis(50), loader).await
        });
        time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
        release_tx.send(()).unwrap();
        time::timeout(Duration::from_secs(5), finished_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(
            cached_ca_certs(&path_timeout).is_none(),
            "orphaned stealth CA load must never mutate CA_CERT_BUNDLES"
        );
        let _ = fs::remove_file(path_timeout);

        // 3. Explicit invalidation removes entry and fences concurrent reads.
        let path_inv = temp_file("r6-01-stealth-ca-invalidate", CA_PEM.as_bytes());
        let _ = shared_ca_certs(&path_inv).await.unwrap();
        assert!(cached_ca_certs(&path_inv).is_some());
        invalidate_ca_certs(&path_inv);
        assert!(cached_ca_certs(&path_inv).is_none());
        let _ = fs::remove_file(path_inv);
    }

    #[cfg(unix)]
    #[test]
    fn rpp_04_ca_cert_single_fd_regular_file_and_mode_0o022_checks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("uk-client-rpp-04-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        // 1. Regular file with 0644 and 0600 succeeds.
        let ca_644 = dir.join("ca-644.pem");
        fs::write(&ca_644, CA_PEM).unwrap();
        fs::set_permissions(&ca_644, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_ca_certs(ca_644.to_str().unwrap()).is_ok());
        assert!(validate_ca_bundle(ca_644.to_str().unwrap()).is_ok());

        let ca_600 = dir.join("ca-600.pem");
        fs::write(&ca_600, CA_PEM).unwrap();
        fs::set_permissions(&ca_600, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_ca_certs(ca_600.to_str().unwrap()).is_ok());

        // 2. Group-writable (0664) and world-writable (0646) regular files are rejected.
        let ca_664 = dir.join("ca-664.pem");
        fs::write(&ca_664, CA_PEM).unwrap();
        fs::set_permissions(&ca_664, fs::Permissions::from_mode(0o664)).unwrap();
        let err = load_ca_certs(ca_664.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("must not be writable by group or other users"),
            "unexpected error for 0664: {err}"
        );

        let ca_646 = dir.join("ca-646.pem");
        fs::write(&ca_646, CA_PEM).unwrap();
        fs::set_permissions(&ca_646, fs::Permissions::from_mode(0o646)).unwrap();
        let err = validate_ca_bundle(ca_646.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("must not be writable by group or other users"),
            "unexpected error for 0646: {err}"
        );

        // 3. Non-regular file (directory) is rejected.
        let err = load_ca_certs(dir.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("must be a regular file"),
            "unexpected error for directory: {err}"
        );

        // 4. Symlink to 0644 regular file succeeds (Kubernetes projected Secret mounts).
        let link_ok = dir.join("k8s-projected-ca.pem");
        symlink(&ca_644, &link_ok).unwrap();
        assert!(load_ca_certs(link_ok.to_str().unwrap()).is_ok());

        // 5. Symlink to 0664 regular file fails closed on the opened target FD's mode.
        let link_bad = dir.join("k8s-writable-ca.pem");
        symlink(&ca_664, &link_bad).unwrap();
        let err = load_ca_certs(link_bad.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("must not be writable by group or other users"),
            "unexpected error for symlink to 0664: {err}"
        );

        // 6. Unix FIFO is rejected before `open(2)` without blocking indefinitely.
        let fifo_path = dir.join("ca.fifo");
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo must be available on Unix");
        assert!(mkfifo_status.success(), "mkfifo failed");
        let err = load_ca_certs(fifo_path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("must be a regular file"),
            "unexpected error for FIFO: {err}"
        );

        // 7. Oversized regular file (> MAX_CA_CERT_FILE_BYTES) is rejected before OOM.
        let oversized = dir.join("ca-oversized.pem");
        let file = fs::File::create(&oversized).unwrap();
        file.set_len(MAX_CA_CERT_FILE_BYTES + 1).unwrap();
        drop(file);
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_ca_certs(oversized.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("exceeds maximum size"),
            "unexpected error for oversized CA file: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c2_rust_03_shared_client_config_caps_hung_and_cancelled_loads() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc as std_mpsc,
        };

        let cached_path = temp_file("c2-rust-03-client-cached", CA_PEM.as_bytes());
        let preinstalled = validate_ca_bundle(&cached_path).unwrap();
        install_client_config(&cached_path, Arc::clone(&preinstalled));

        let cold_path = temp_file("c2-rust-03-client-cold", CA_PEM.as_bytes());
        assert!(cached_client_config(&cold_path).is_none());

        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CA_LOADS));
        let invocations = Arc::new(AtomicUsize::new(0));
        let (tx1, rx1) = std_mpsc::channel::<()>();
        let (tx2, rx2) = std_mpsc::channel::<()>();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

        // 1. Timed-out blocking load leaves its permit held by the hung OS thread.
        let inv1 = Arc::clone(&invocations);
        let started1 = started_tx.clone();
        let rx1_mutex = Mutex::new(Some(rx1));
        let timeout_err = shared_client_config_with_loader_and_permits(
            &cold_path,
            Duration::from_millis(50),
            &permits,
            move |path| {
                inv1.fetch_add(1, Ordering::SeqCst);
                let _ = started1.send(());
                if let Some(rx) = rx1_mutex.lock().unwrap().take() {
                    let _ = rx.recv();
                }
                build_client_config(path)
            },
        )
        .await
        .expect_err("hung CA load must time out");
        assert!(
            timeout_err.to_string().contains("timed out"),
            "unexpected timeout error: {timeout_err}"
        );

        // 2. Cancelled/aborted caller (e.g. UDP_ASSOCIATE teardown) also leaves its permit held.
        let inv2 = Arc::clone(&invocations);
        let started2 = started_tx.clone();
        let rx2_mutex = Mutex::new(Some(rx2));
        let cold_path_2 = cold_path.clone();
        let permits_2 = Arc::clone(&permits);
        let cancelled_task = tokio::spawn(async move {
            shared_client_config_with_loader_and_permits(
                &cold_path_2,
                CA_LOAD_TIMEOUT,
                &permits_2,
                move |path| {
                    inv2.fetch_add(1, Ordering::SeqCst);
                    let _ = started2.send(());
                    if let Some(rx) = rx2_mutex.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                    build_client_config(path)
                },
            )
            .await
        });

        for _ in 0..2 {
            time::timeout(Duration::from_secs(5), started_rx.recv())
                .await
                .expect("blocking CA loader thread must enter closure")
                .expect("started channel must remain open");
        }
        cancelled_task.abort();
        let _ = cancelled_task.await;
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(permits.available_permits(), 0);

        // 3. Saturated cold load fails fast without spawning another blocking thread.
        let inv3 = Arc::clone(&invocations);
        let saturated_err = time::timeout(
            Duration::from_secs(2),
            shared_client_config_with_loader_and_permits(
                &cold_path,
                CA_LOAD_TIMEOUT,
                &permits,
                move |path| {
                    inv3.fetch_add(1, Ordering::SeqCst);
                    build_client_config(path)
                },
            ),
        )
        .await
        .expect("saturated cold CA load must fail fast")
        .expect_err("saturated cold CA load must reject");
        assert!(
            saturated_err.to_string().contains("already in flight"),
            "unexpected saturated error: {saturated_err}"
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            2,
            "saturated CA load must not spawn a third blocking thread"
        );

        // 4. Cached paths continue to hit immediately without needing a blocking permit.
        let hit = shared_client_config_with_loader_and_permits(
            &cached_path,
            CA_LOAD_TIMEOUT,
            &permits,
            |_| panic!("cached path must not invoke loader"),
        )
        .await
        .expect("cached path must succeed while blocking permits are saturated");
        assert!(Arc::ptr_eq(&hit, &preinstalled));

        // 5. Once both hung threads unblock, permits return and cold load recovers cleanly.
        let _ = tx1.send(());
        let _ = tx2.send(());
        let recovered = time::timeout(Duration::from_secs(5), permits.acquire_many(2))
            .await
            .expect("permits must return once hung CA loads exit")
            .unwrap();
        drop(recovered);
        assert!(
            cached_client_config(&cold_path).is_none(),
            "orphaned loads must never mutate cache after timeout/cancellation"
        );

        let inv4 = Arc::clone(&invocations);
        let loaded = shared_client_config_with_loader_and_permits(
            &cold_path,
            CA_LOAD_TIMEOUT,
            &permits,
            move |path| {
                inv4.fetch_add(1, Ordering::SeqCst);
                build_client_config(path)
            },
        )
        .await
        .expect("cold CA load must recover after permits are released");
        assert_eq!(invocations.load(Ordering::SeqCst), 3);
        assert!(Arc::ptr_eq(
            &cached_client_config(&cold_path).unwrap(),
            &loaded
        ));

        let _ = fs::remove_file(cached_path);
        let _ = fs::remove_file(cold_path);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c2_rust_03_shared_ca_certs_caps_hung_and_cancelled_loads() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc as std_mpsc,
        };

        let cached_path = temp_file("c2-rust-03-stealth-cached", CA_PEM.as_bytes());
        let preinstalled = Arc::new(load_ca_certs(&cached_path).unwrap());
        install_ca_certs(&cached_path, Arc::clone(&preinstalled));

        let cold_path = temp_file("c2-rust-03-stealth-cold", CA_PEM.as_bytes());
        assert!(cached_ca_certs(&cold_path).is_none());

        let permits = Arc::new(Semaphore::new(MAX_IN_FLIGHT_CA_LOADS));
        let invocations = Arc::new(AtomicUsize::new(0));
        let (tx1, rx1) = std_mpsc::channel::<()>();
        let (tx2, rx2) = std_mpsc::channel::<()>();
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

        // 1. Timed-out blocking load leaves its permit held by the hung OS thread.
        let inv1 = Arc::clone(&invocations);
        let started1 = started_tx.clone();
        let rx1_mutex = Mutex::new(Some(rx1));
        let timeout_err = shared_ca_certs_with_loader_and_permits(
            &cold_path,
            Duration::from_millis(50),
            &permits,
            move |path| {
                inv1.fetch_add(1, Ordering::SeqCst);
                let _ = started1.send(());
                if let Some(rx) = rx1_mutex.lock().unwrap().take() {
                    let _ = rx.recv();
                }
                load_certs(path)
            },
        )
        .await
        .expect_err("hung stealth CA load must time out");
        assert!(
            timeout_err.to_string().contains("timed out"),
            "unexpected timeout error: {timeout_err}"
        );

        // 2. Cancelled/aborted caller also leaves its permit held until the OS thread exits.
        let inv2 = Arc::clone(&invocations);
        let started2 = started_tx.clone();
        let rx2_mutex = Mutex::new(Some(rx2));
        let cold_path_2 = cold_path.clone();
        let permits_2 = Arc::clone(&permits);
        let cancelled_task = tokio::spawn(async move {
            shared_ca_certs_with_loader_and_permits(
                &cold_path_2,
                CA_LOAD_TIMEOUT,
                &permits_2,
                move |path| {
                    inv2.fetch_add(1, Ordering::SeqCst);
                    let _ = started2.send(());
                    if let Some(rx) = rx2_mutex.lock().unwrap().take() {
                        let _ = rx.recv();
                    }
                    load_certs(path)
                },
            )
            .await
        });

        for _ in 0..2 {
            time::timeout(Duration::from_secs(5), started_rx.recv())
                .await
                .expect("blocking stealth CA loader thread must enter closure")
                .expect("started channel must remain open");
        }
        cancelled_task.abort();
        let _ = cancelled_task.await;
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(permits.available_permits(), 0);

        // 3. Saturated cold load fails fast without spawning another blocking thread.
        let inv3 = Arc::clone(&invocations);
        let saturated_err = time::timeout(
            Duration::from_secs(2),
            shared_ca_certs_with_loader_and_permits(
                &cold_path,
                CA_LOAD_TIMEOUT,
                &permits,
                move |path| {
                    inv3.fetch_add(1, Ordering::SeqCst);
                    load_certs(path)
                },
            ),
        )
        .await
        .expect("saturated cold stealth CA load must fail fast")
        .expect_err("saturated cold stealth CA load must reject");
        assert!(
            saturated_err.to_string().contains("already in flight"),
            "unexpected saturated error: {saturated_err}"
        );
        assert_eq!(invocations.load(Ordering::SeqCst), 2);

        // 4. Cached paths continue to hit immediately while blocking permits are exhausted.
        let hit = shared_ca_certs_with_loader_and_permits(
            &cached_path,
            CA_LOAD_TIMEOUT,
            &permits,
            |_| panic!("cached stealth CA path must not invoke loader"),
        )
        .await
        .expect("cached stealth CA path must succeed while permits are saturated");
        assert!(Arc::ptr_eq(&hit, &preinstalled));

        // 5. Release hung threads, verify permits return, and confirm cold load recovers.
        let _ = tx1.send(());
        let _ = tx2.send(());
        let recovered = time::timeout(Duration::from_secs(5), permits.acquire_many(2))
            .await
            .expect("permits must return once hung stealth CA loads exit")
            .unwrap();
        drop(recovered);
        assert!(
            cached_ca_certs(&cold_path).is_none(),
            "orphaned stealth CA loads must never mutate cache"
        );

        let inv4 = Arc::clone(&invocations);
        let loaded = shared_ca_certs_with_loader_and_permits(
            &cold_path,
            CA_LOAD_TIMEOUT,
            &permits,
            move |path| {
                inv4.fetch_add(1, Ordering::SeqCst);
                load_certs(path)
            },
        )
        .await
        .expect("cold stealth CA load must recover after permits are released");
        assert_eq!(invocations.load(Ordering::SeqCst), 3);
        assert!(Arc::ptr_eq(&cached_ca_certs(&cold_path).unwrap(), &loaded));

        let _ = fs::remove_file(cached_path);
        let _ = fs::remove_file(cold_path);
    }

    #[test]
    fn c9_04_load_certs_redacts_malformed_private_key_pem_errors() {
        let canary = "CANARY_SECRET_PRIVATE_KEY_MATERIAL";
        // Decimal byte representation of `"CANARY"` that `rustls-pki-types`
        // echoes via `Debug` on raw `Vec<u8>` fields if unredacted.
        let canary_bytes_repr = "67, 65, 78, 65, 82, 89";
        let cases = [
            (
                "missing-section-end",
                format!("{CA_PEM}-----BEGIN PRIVATE KEY {canary}-----\nAAAA\n"),
                "missing PEM section end marker (details redacted)",
            ),
            (
                "illegal-section-start",
                format!("{CA_PEM}-----BEGIN PRIVATE KEY-----{canary}\n"),
                "malformed PEM section header (details redacted)",
            ),
            (
                "bad-base64",
                format!(
                    "{CA_PEM}-----BEGIN PRIVATE KEY-----\n!!!{canary}!!!\n-----END PRIVATE KEY-----\n"
                ),
                "invalid PEM base64 encoding (details redacted)",
            ),
        ];

        for (label, contents, expected_reason) in cases {
            let path = temp_file(&format!("c9-04-{label}"), contents.as_bytes());
            for err in [
                load_ca_certs(&path).expect_err("malformed PEM must fail load_ca_certs"),
                validate_ca_bundle(&path).expect_err("malformed PEM must fail validate_ca_bundle"),
            ] {
                let display = err.to_string();
                let debug = format!("{err:?}");
                assert!(
                    display.contains(&path) && display.contains(expected_reason),
                    "expected redacted reason for {label}, got: {display}"
                );
                assert!(
                    !display.contains(canary)
                        && !debug.contains(canary)
                        && !display.contains(canary_bytes_repr)
                        && !debug.contains(canary_bytes_repr),
                    "CA PEM parse error leaked key canary for {label}: display={display} debug={debug}"
                );
            }
            let _ = fs::remove_file(&path);
        }
    }

    #[tokio::test]
    async fn c13_03_load_and_shared_ca_certs_and_stealth_check_config_reject_corrupt_der() {
        const CORRUPT_DER_PEM: &str =
            "-----BEGIN CERTIFICATE-----\nMAYBAgM=\n-----END CERTIFICATE-----\n";

        let corrupt_path = temp_file("c13-03-corrupt-der", CORRUPT_DER_PEM.as_bytes());
        let mixed_bundle = format!("{CA_PEM}{CORRUPT_DER_PEM}");
        let mixed_path = temp_file("c13-03-mixed-corrupt-der", mixed_bundle.as_bytes());

        for (label, path) in [("corrupt-only", &corrupt_path), ("mixed", &mixed_path)] {
            let load_err = load_ca_certs(path)
                .expect_err("valid PEM framing with corrupt X.509 DER must fail load_ca_certs");
            assert!(
                load_err.to_string().contains("invalid CA certificate")
                    && load_err.to_string().contains(path.as_str()),
                "unexpected load_ca_certs error for {label}: {load_err}"
            );

            let shared_err = shared_ca_certs(path)
                .await
                .expect_err("valid PEM framing with corrupt X.509 DER must fail shared_ca_certs");
            assert!(
                shared_err.to_string().contains("invalid CA certificate")
                    && shared_err.to_string().contains(path.as_str()),
                "unexpected shared_ca_certs error for {label}: {shared_err}"
            );
            assert!(
                cached_ca_certs(path).is_none(),
                "rejected corrupt DER bundle must not populate CA_CERT_BUNDLES ({label})"
            );

            for (mode, pinned_cert_sha256) in [
                (
                    "own_cert",
                    Some(vec![uk_stealth::CertSha256([0xAB; 32]).to_colon_hex()]),
                ),
                ("reality", None),
            ] {
                let config = crate::config::ClientConfig {
                    server_addr: "127.0.0.1:443".to_owned(),
                    server_addrs: None,
                    server_name: "example.com".to_owned(),
                    observability_listen: None,
                    ca_cert_path: path.clone(),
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
                    stealth: Some(crate::config::ClientStealthConfig {
                        mode: mode.to_owned(),
                        fingerprint: Some("chrome".to_owned()),
                        server_public_key: "11".repeat(32),
                        short_id: "0102030405060708".to_owned(),
                        pinned_cert_sha256,
                        spider_path: None,
                    }),
                    socks_auth: None,
                    keep_health_session: None,
                    max_session_lifetime_seconds: None,
                };
                let check_err = crate::check_config(&config).expect_err(
                    "stealth check_config must reject valid PEM with corrupt X.509 DER",
                );
                assert!(
                    check_err.to_string().contains("invalid CA certificate")
                        && check_err.to_string().contains(path.as_str()),
                    "unexpected check_config error for {label}/{mode}: {check_err}"
                );
            }
        }

        let _ = fs::remove_file(&corrupt_path);
        let _ = fs::remove_file(&mixed_path);
    }
}
