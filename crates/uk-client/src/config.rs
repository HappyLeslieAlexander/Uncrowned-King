//! Client configuration.

use std::{collections::HashSet, error::Error, fmt, fs, io::Read, path::Path};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use serde::Deserialize;
use tokio::sync::Semaphore;
use tracing::warn;
use uk_auth::{AuthError, validate_key_id, validate_shared_secret, warn_on_low_secret_diversity};
use uk_proto::{
    BindExposure, MAX_FRAME_PAYLOAD_SIZE, validate_host_port_endpoint, validate_observability_bind,
};
use zeroize::{Zeroize, Zeroizing};

/// Default number of concurrent carrier sessions in the client connection pool.
const DEFAULT_MAX_CARRIER_SESSIONS: u64 = 4;

/// Default maximum lifetime for a single carrier session before smooth rotation
/// (seconds). Each session samples a random duration in `[max/3, max]` (20–60m
/// by default) so long-lived flows rotate naturally instead of holding one
/// persistent TCP connection indefinitely. `0` disables rotation.
pub const DEFAULT_MAX_SESSION_LIFETIME_SECONDS: u64 = 3600;

/// Optional RFC 1929 username/password credentials for the local SOCKS5 listener.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocksAuthConfig {
    /// SOCKS5 username (1..=255 bytes).
    pub username: String,
    /// SOCKS5 password (1..=255 bytes).
    pub password: String,
}

impl Drop for SocksAuthConfig {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(counter) = TEST_SOCKS_AUTH_DROP_WATCHERS
            .lock()
            .ok()
            .and_then(|watchers| watchers.get(&self.password).cloned())
        {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.password.zeroize();
    }
}

#[cfg(test)]
static TEST_SOCKS_AUTH_DROP_WATCHERS: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    >,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
pub(crate) struct SocksAuthDropWatcher {
    password: String,
    drops: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl SocksAuthDropWatcher {
    pub(crate) fn count(&self) -> usize {
        self.drops.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
impl Drop for SocksAuthDropWatcher {
    fn drop(&mut self) {
        if let Ok(mut watchers) = TEST_SOCKS_AUTH_DROP_WATCHERS.lock() {
            if watchers
                .get(&self.password)
                .is_some_and(|current| std::sync::Arc::ptr_eq(current, &self.drops))
            {
                watchers.remove(&self.password);
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn watch_socks_auth_drops(password: &str) -> SocksAuthDropWatcher {
    let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut watchers = TEST_SOCKS_AUTH_DROP_WATCHERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    watchers.insert(password.to_owned(), std::sync::Arc::clone(&drops));
    SocksAuthDropWatcher {
        password: password.to_owned(),
        drops,
    }
}

impl fmt::Debug for SocksAuthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksAuthConfig")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Client TOML configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// UK server socket address.
    pub server_addr: String,
    /// Optional fallback UK server socket addresses.
    pub server_addrs: Option<Vec<String>>,
    /// TLS server name.
    pub server_name: String,
    /// Optional local health, readiness, and Prometheus listener.
    ///
    /// Must bind to a loopback address or a specific internal interface
    /// (e.g. Kubernetes `status.podIP` via Downward API). Wildcard binds are rejected.
    pub observability_listen: Option<String>,
    /// CA certificate PEM path. Required when `[stealth]` is not set; optional
    /// custom root CA override in `[stealth]` (`own_cert` / `reality`) modes.
    #[serde(default)]
    pub ca_cert_path: String,
    /// Opaque key id.
    pub key_id: String,
    /// Shared secret. v0.1 treats this as UTF-8 bytes.
    pub secret: String,
    /// Optional server connection and authentication timeout in seconds.
    pub handshake_timeout_seconds: Option<u64>,
    /// Optional cooldown after a failed server connection attempt in milliseconds.
    pub server_connect_retry_delay_millis: Option<u64>,
    /// Optional SOCKS5 greeting/request timeout in seconds.
    pub socks_handshake_timeout_seconds: Option<u64>,
    /// Optional timeout for waiting on TCP open acknowledgement in seconds.
    pub tcp_open_timeout_seconds: Option<u64>,
    /// Optional idle timeout for per-target UDP relay flows in seconds.
    pub udp_flow_idle_timeout_seconds: Option<u64>,
    /// Optional graceful listener shutdown timeout in seconds.
    pub shutdown_timeout_seconds: Option<u64>,
    /// Optional maximum local bytes buffered while waiting for TCP open ack.
    pub max_pending_open_bytes: Option<u64>,
    /// Optional maximum concurrent local SOCKS5 connections.
    pub max_socks_connections: Option<u64>,
    /// Optional maximum queued server-to-local bytes across one UK session.
    pub max_buffered_bytes_per_session: Option<u64>,
    /// Optional maximum queued server-to-local bytes per TCP flow.
    pub max_buffered_bytes_per_flow: Option<u64>,
    /// Optional maximum number of concurrent authenticated carrier sessions the
    /// client keeps in its connection pool. New flows are spread least-loaded
    /// across the pool so a bulk flow's shedding/backpressure on one carrier
    /// does not stall latency-sensitive flows on the others (whitepaper §13).
    pub max_carrier_sessions: Option<u64>,
    /// Optional TCP relay chunk buffer size in bytes. Default: 16364 (`MAX_PLAINTEXT_LEN - FrameHeader::MAX_ENCODED_LEN`).
    /// Applies to TCP stream reads/chunking; UDP `UDP_DATA` stream fallback uses the negotiated `max_frame_size`.
    pub relay_buffer_size: Option<usize>,
    /// Optional stealth TLS 1.3 transport configuration (`own_cert`,
    /// `pinned_self_signed`, or `reality`). Disabled by default.
    pub stealth: Option<ClientStealthConfig>,
    /// Optional RFC 1929 username/password authentication for the local SOCKS5 listener.
    pub socks_auth: Option<SocksAuthConfig>,
    /// Whether to keep a dedicated idle carrier session alive without application
    /// traffic (e.g. for Kubernetes `/readyz` probes). Defaults to `false` so
    /// desktop clients connect lazily and disconnect naturally when idle.
    pub keep_health_session: Option<bool>,
    /// Maximum carrier session lifetime in seconds before smooth rotation.
    /// Defaults to 3600 (each session samples randomly in `[1200, 3600]`s); `0`
    /// disables lifetime rotation.
    pub max_session_lifetime_seconds: Option<u64>,
}

/// Client stealth TLS 1.3 transport configuration (`[stealth]`).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientStealthConfig {
    /// Certificate authentication mode: `"own_cert"`, `"pinned_self_signed"`, or `"reality"`.
    pub mode: String,
    /// Browser `ClientHello` fingerprint profile: `"chrome"` (default) or `"firefox"`.
    pub fingerprint: Option<String>,
    /// Server long-term X25519 public key (64 hex characters).
    pub server_public_key: String,
    /// Per-user 8-byte `short_id` (16 hex characters).
    pub short_id: String,
    /// Leaf certificate DER SHA-256 fingerprints (`openssl x509 -noout -fingerprint -sha256`
    /// format, colon-separated hex, `sha256:...`, or 64-char hex).
    /// Mandatory (non-empty) in both `own_cert` and `pinned_self_signed` modes,
    /// and forbidden in `reality` mode.
    ///
    /// **Trust boundary (`own_cert`)**: Operators must pin ONLY Uncrowned King's
    /// dedicated leaf certificate(s) (multiple pins are supported for zero-downtime
    /// rotation) and MUST NEVER add `fallback_dest`'s leaf certificate to
    /// `pinned_cert_sha256`.
    pub pinned_cert_sha256: Option<Vec<String>>,
    /// Benign HTTP path fetched on valid-CA fallback in `reality` and `own_cert`
    /// modes (default `"/"`).
    pub spider_path: Option<String>,
}

impl Drop for ClientStealthConfig {
    fn drop(&mut self) {
        self.short_id.zeroize();
    }
}

impl fmt::Debug for ClientStealthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientStealthConfig")
            .field("mode", &self.mode)
            .field("fingerprint", &self.fingerprint)
            .field("server_public_key", &self.server_public_key)
            .field("short_id", &"<redacted>")
            .field("pinned_cert_sha256", &self.pinned_cert_sha256)
            .field("spider_path", &self.spider_path)
            .finish()
    }
}

impl Drop for ClientConfig {
    fn drop(&mut self) {
        zeroize_client_secret(&mut self.secret);
    }
}

fn zeroize_client_secret(secret: &mut String) {
    secret.zeroize();
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("server_addr", &self.server_addr)
            .field("server_addrs", &self.server_addrs)
            .field("server_name", &self.server_name)
            .field("observability_listen", &self.observability_listen)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .field("handshake_timeout_seconds", &self.handshake_timeout_seconds)
            .field(
                "server_connect_retry_delay_millis",
                &self.server_connect_retry_delay_millis,
            )
            .field(
                "socks_handshake_timeout_seconds",
                &self.socks_handshake_timeout_seconds,
            )
            .field("tcp_open_timeout_seconds", &self.tcp_open_timeout_seconds)
            .field(
                "udp_flow_idle_timeout_seconds",
                &self.udp_flow_idle_timeout_seconds,
            )
            .field("shutdown_timeout_seconds", &self.shutdown_timeout_seconds)
            .field("max_pending_open_bytes", &self.max_pending_open_bytes)
            .field("max_socks_connections", &self.max_socks_connections)
            .field(
                "max_buffered_bytes_per_session",
                &self.max_buffered_bytes_per_session,
            )
            .field(
                "max_buffered_bytes_per_flow",
                &self.max_buffered_bytes_per_flow,
            )
            .field("max_carrier_sessions", &self.max_carrier_sessions)
            .field("relay_buffer_size", &self.relay_buffer_size)
            .field("stealth", &self.stealth)
            .field("socks_auth", &self.socks_auth)
            .field("keep_health_session", &self.keep_health_session)
            .field(
                "max_session_lifetime_seconds",
                &self.max_session_lifetime_seconds,
            )
            .finish()
    }
}

impl ClientConfig {
    /// Loads a client config from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let path = path.as_ref();
        // Validate file type, identity (dev/ino), and owner-only permissions
        // (mode & 0o077 == 0) on a single opened file descriptor to prevent
        // path-lookup TOCTOU races, and keep the cleartext TOML buffer inside
        // `Zeroizing<String>` so secrets are scrubbed on drop.
        let text = read_sensitive_string(path, "client config")?;
        let mut config: Self = toml::from_str(&text).map_err(|err| {
            uk_proto::format_redacted_toml_error(
                &format!("invalid client config {}", path.display()),
                &text,
                err.span(),
                err.message(),
            )
        })?;
        config.resolve_paths(config_base_dir(path));
        // Advisory only, and emitted once per load rather than once per session.
        warn_on_low_secret_diversity(config.secret.as_bytes());
        Ok(config)
    }

    /// Server connection and authentication timeout in seconds. Zero disables it.
    pub fn handshake_timeout_seconds(&self) -> u64 {
        self.handshake_timeout_seconds.unwrap_or(10)
    }

    /// Cooldown after a failed server connection attempt in milliseconds. Zero disables it.
    pub fn server_connect_retry_delay_millis(&self) -> u64 {
        self.server_connect_retry_delay_millis.unwrap_or(250)
    }

    /// SOCKS5 greeting/request timeout in seconds. Zero disables it.
    pub fn socks_handshake_timeout_seconds(&self) -> u64 {
        self.socks_handshake_timeout_seconds.unwrap_or(10)
    }

    /// TCP open acknowledgement timeout in seconds. Zero disables it.
    pub fn tcp_open_timeout_seconds(&self) -> u64 {
        self.tcp_open_timeout_seconds.unwrap_or(10)
    }

    /// Per-target UDP relay flow idle timeout in seconds. Zero disables it.
    pub fn udp_flow_idle_timeout_seconds(&self) -> u64 {
        self.udp_flow_idle_timeout_seconds.unwrap_or(120)
    }

    /// Graceful listener shutdown timeout in seconds. Zero disables it.
    pub fn shutdown_timeout_seconds(&self) -> u64 {
        self.shutdown_timeout_seconds.unwrap_or(30)
    }

    /// Maximum local bytes buffered while waiting for TCP open ack.
    pub fn max_pending_open_bytes(&self) -> u64 {
        self.max_pending_open_bytes.unwrap_or(65_536)
    }

    /// Maximum concurrent local SOCKS5 connections.
    pub fn max_socks_connections(&self) -> u64 {
        self.max_socks_connections.unwrap_or(1024)
    }

    /// Maximum queued server-to-local bytes across one UK session.
    pub fn max_buffered_bytes_per_session(&self) -> u64 {
        self.max_buffered_bytes_per_session
            .unwrap_or(MAX_FRAME_PAYLOAD_SIZE)
    }

    /// Maximum queued server-to-local bytes per TCP flow.
    pub fn max_buffered_bytes_per_flow(&self) -> u64 {
        self.max_buffered_bytes_per_flow.unwrap_or(2_097_152)
    }

    /// Maximum number of concurrent carrier sessions kept in the client pool.
    pub fn max_carrier_sessions(&self) -> u64 {
        self.max_carrier_sessions
            .unwrap_or(DEFAULT_MAX_CARRIER_SESSIONS)
    }

    /// Whether stealth TLS 1.3 transport is enabled (`[stealth]`).
    pub fn stealth_enabled(&self) -> bool {
        self.stealth.is_some()
    }

    /// Whether to maintain a background health carrier session when idle.
    /// Defaults to `false`.
    pub fn keep_health_session(&self) -> bool {
        self.keep_health_session.unwrap_or(false)
    }

    /// Maximum carrier session lifetime in seconds before smooth rotation (`0` disables).
    pub fn max_session_lifetime_seconds(&self) -> u64 {
        self.max_session_lifetime_seconds
            .unwrap_or(DEFAULT_MAX_SESSION_LIFETIME_SECONDS)
    }

    /// Validates `[stealth]` settings without loading any disk files.
    pub fn validate_stealth_config(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let parsed = self.build_stealth_client_config(None)?;
        if parsed.is_some() && self.relay_buffer_size() > crate::relay::context::RELAY_BUFFER_SIZE {
            warn!(
                event = "client.stealth.oversized_relay_buffer",
                relay_buffer_size = self.relay_buffer_size(),
                recommended_max = crate::relay::context::RELAY_BUFFER_SIZE,
                "relay_buffer_size exceeds single TLS 1.3 record plaintext budget ({}); \
                 full reads in [stealth] mode may emit short trailing TLS records",
                crate::relay::context::RELAY_BUFFER_SIZE
            );
        }
        Ok(())
    }

    /// Builds the `uk-stealth` client configuration when `[stealth]` is configured.
    pub fn build_stealth_client_config(
        &self,
        custom_roots: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
    ) -> Result<Option<uk_stealth::StealthClientConfig>, Box<dyn Error + Send + Sync>> {
        let Some(stealth) = &self.stealth else {
            return Ok(None);
        };
        let profile = match stealth.fingerprint.as_deref() {
            None | Some("chrome") => uk_stealth::FingerprintProfile::Chrome,
            Some("firefox") => uk_stealth::FingerprintProfile::Firefox,
            Some(other) => {
                return Err(format!(
                    "stealth.fingerprint must be one of chrome, firefox (got {other:?})"
                )
                .into());
            }
        };
        let server_public_key = uk_stealth::StealthPublicKey::from_hex(&stealth.server_public_key)
            .map_err(|err| format!("invalid stealth.server_public_key: {err}"))?;
        let short_id = uk_stealth::ShortId::from_hex(&stealth.short_id)
            .map_err(|err| format!("invalid stealth.short_id: {err}"))?;

        let spider_path = stealth.spider_path.as_deref().unwrap_or("/");
        if !spider_path.starts_with('/')
            || spider_path.len() > 256
            || spider_path
                .chars()
                .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        {
            return Err(
                "stealth.spider_path must start with '/', be at most 256 bytes, and contain no whitespace or control characters"
                    .into(),
            );
        }

        let parse_pins =
            |raw: &[String]| -> Result<Vec<uk_stealth::CertSha256>, Box<dyn Error + Send + Sync>> {
                raw.iter()
                    .enumerate()
                    .map(|(i, s)| {
                        uk_stealth::CertSha256::parse(s).map_err(|err| {
                            format!("invalid stealth.pinned_cert_sha256[{i}]: {err}").into()
                        })
                    })
                    .collect()
            };

        let verify_mode = match stealth.mode.as_str() {
            "own_cert" => {
                let raw = stealth.pinned_cert_sha256.as_deref().unwrap_or(&[]);
                if raw.is_empty() {
                    return Err(
                        "stealth.pinned_cert_sha256 must contain at least one certificate SHA-256 fingerprint in own_cert mode"
                            .into(),
                    );
                }
                let pinned_cert_sha256 = parse_pins(raw)?;
                uk_stealth::CertVerifyMode::OwnCert {
                    pinned_cert_sha256,
                    spider_path: spider_path.to_owned(),
                    custom_roots,
                }
            }
            "pinned_self_signed" => {
                let raw = stealth.pinned_cert_sha256.as_deref().unwrap_or(&[]);
                if raw.is_empty() {
                    return Err(
                        "stealth.pinned_cert_sha256 must contain at least one certificate SHA-256 fingerprint in pinned_self_signed mode"
                            .into(),
                    );
                }
                let pinned_cert_sha256 = parse_pins(raw)?;
                uk_stealth::CertVerifyMode::PinnedSelfSigned { pinned_cert_sha256 }
            }
            "reality" => {
                if stealth.pinned_cert_sha256.is_some() {
                    return Err(
                        "stealth.pinned_cert_sha256 cannot be configured in reality mode".into(),
                    );
                }
                uk_stealth::CertVerifyMode::Reality {
                    spider_path: spider_path.to_owned(),
                    custom_roots,
                }
            }
            other => {
                return Err(format!(
                    "stealth.mode must be one of own_cert, pinned_self_signed, reality (got {other:?})"
                )
                .into());
            }
        };

        Ok(Some(uk_stealth::StealthClientConfig {
            profile,
            sni: self.server_name.clone(),
            server_public_key,
            short_id,
            verify_mode,
            unix_now: None,
        }))
    }

    /// Validates local authentication material before opening a network session.
    pub fn validate_auth_material(&self) -> Result<(), AuthError> {
        validate_key_id(self.key_id.as_bytes())?;
        validate_shared_secret(self.secret.as_bytes())
    }

    /// Validates configured network endpoints without resolving DNS.
    pub fn validate_network_endpoints(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        validate_endpoint("server_addr", &self.server_addr)
            .map_err(|err| format!("server_addr: {err}"))?;
        if let Some(listen) = &self.observability_listen {
            // The probe endpoint is unauthenticated: wildcard binds are
            // rejected outright. Any specific non-loopback bind (such as a
            // container pod IP injected via Kubernetes Downward API `status.podIP`)
            // is accepted but logs an advisory warning so operators ensure the
            // listener remains on an internal network (protected by NetworkPolicy
            // and not exposed via public Services/LoadBalancers).
            match validate_observability_bind("observability_listen", listen)
                .map_err(|err| format!("observability_listen: {err}"))?
            {
                BindExposure::Loopback => {}
                BindExposure::NonLoopback => warn!(
                    event = "client.config.observability_non_loopback",
                    listen = listen.as_str(),
                    "observability_listen is bound to a non-loopback address; the /metrics \
                     and probe endpoints are unauthenticated. Binding to an internal pod IP \
                     (e.g. via Kubernetes Downward API status.podIP) is expected and safe on \
                     cluster-internal networks, but ensure this listener is not exposed to \
                     public ingress or LoadBalancer services"
                ),
            }
        }
        let mut seen = HashSet::from([self.server_addr.as_str()]);
        for (index, endpoint) in self.server_addrs().iter().enumerate() {
            validate_endpoint("server_addrs", endpoint)
                .map_err(|err| format!("server_addrs[{index}]: {err}"))?;
            if !seen.insert(endpoint.as_str()) {
                return Err(format!("server_addrs[{index}]: duplicate server endpoint").into());
            }
        }
        self.validate_stealth_endpoints()?;
        Ok(())
    }

    /// Rejects `quic://` endpoints when `[stealth]` is configured (stealth mode
    /// runs strictly over TCP/TLS 1.3 so no unmasked `uk/1` QUIC handshake can
    /// leak the server IP) and requires `ca_cert_path` when `[stealth]` is off.
    fn validate_stealth_endpoints(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if self.stealth.is_some() {
            for endpoint in self.server_endpoints() {
                let (kind, _) = parse_endpoint(endpoint)?;
                if kind == CarrierKind::Quic {
                    return Err(format!(
                        "cannot configure quic:// endpoint {endpoint:?} when [stealth] is enabled: \
                         stealth mode supports TCP/TLS 1.3 endpoints only"
                    )
                    .into());
                }
            }
            if !self.ca_cert_path.is_empty() && self.ca_cert_path.trim().is_empty() {
                return Err("ca_cert_path must not be whitespace-only".into());
            }
        } else if self.ca_cert_path.trim().is_empty() {
            return Err("ca_cert_path is required when [stealth] is not enabled".into());
        }
        Ok(())
    }

    /// Additional fallback UK server endpoints.
    pub fn server_addrs(&self) -> &[String] {
        self.server_addrs.as_deref().unwrap_or(&[])
    }

    /// Returns primary then fallback UK server endpoints in dial order.
    pub fn server_endpoints(&self) -> Vec<&str> {
        std::iter::once(self.server_addr.as_str())
            .chain(self.server_addrs().iter().map(String::as_str))
            .collect()
    }

    /// Validates local client resource limits.
    pub fn validate_resource_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.validate_stealth_config()?;
        let max_socks_connections = self.max_socks_connections();
        if max_socks_connections == 0 {
            return Err("max_socks_connections must be greater than zero".into());
        }
        usize::try_from(max_socks_connections)
            .map_err(|_| "max_socks_connections is too large for this platform")?;
        if max_socks_connections > Semaphore::MAX_PERMITS as u64 {
            return Err(format!(
                "max_socks_connections must be at most {}",
                Semaphore::MAX_PERMITS
            )
            .into());
        }
        let max_pending_open_bytes = self.max_pending_open_bytes();
        if max_pending_open_bytes == 0 {
            return Err("max_pending_open_bytes must be greater than zero".into());
        }
        if max_pending_open_bytes > MAX_FRAME_PAYLOAD_SIZE {
            return Err(
                format!("max_pending_open_bytes must be at most {MAX_FRAME_PAYLOAD_SIZE}").into(),
            );
        }
        let min_buffered_bytes = crate::relay::context::MIN_BUFFERED_FLOW_FRAME_CHARGE as u64;
        let max_buffered_bytes_per_session = self.max_buffered_bytes_per_session();
        if max_buffered_bytes_per_session < min_buffered_bytes {
            return Err(format!(
                "max_buffered_bytes_per_session must be at least {min_buffered_bytes}"
            )
            .into());
        }
        if max_buffered_bytes_per_session > MAX_FRAME_PAYLOAD_SIZE {
            return Err(format!(
                "max_buffered_bytes_per_session must be at most {MAX_FRAME_PAYLOAD_SIZE}"
            )
            .into());
        }
        let max_buffered_bytes_per_flow = self.max_buffered_bytes_per_flow();
        if max_buffered_bytes_per_flow < min_buffered_bytes {
            return Err(format!(
                "max_buffered_bytes_per_flow must be at least {min_buffered_bytes}"
            )
            .into());
        }
        if max_buffered_bytes_per_flow > MAX_FRAME_PAYLOAD_SIZE {
            return Err(format!(
                "max_buffered_bytes_per_flow must be at most {MAX_FRAME_PAYLOAD_SIZE}"
            )
            .into());
        }
        let max_carrier_sessions = self.max_carrier_sessions();
        if max_carrier_sessions == 0 {
            return Err("max_carrier_sessions must be greater than zero".into());
        }
        usize::try_from(max_carrier_sessions)
            .map_err(|_| "max_carrier_sessions is too large for this platform")?;
        if let Some(buf_size) = self.relay_buffer_size {
            if buf_size < 1024 {
                return Err("relay_buffer_size must be at least 1024".into());
            }
            if buf_size > 1024 * 1024 {
                return Err("relay_buffer_size must be at most 1048576".into());
            }
        }
        if let Some(timeout) = self.socks_handshake_timeout_seconds {
            if timeout == 0 {
                return Err("socks_handshake_timeout_seconds must be greater than zero".into());
            }
        }
        if let Some(auth) = &self.socks_auth {
            if auth.username.is_empty() || auth.username.len() > 255 {
                return Err("socks_auth.username must be between 1 and 255 bytes".into());
            }
            if auth.password.is_empty() || auth.password.len() > 255 {
                return Err("socks_auth.password must be between 1 and 255 bytes".into());
            }
        }
        if let Some(lifetime) = self.max_session_lifetime_seconds {
            if lifetime > 30 * 24 * 60 * 60 {
                return Err(
                    "max_session_lifetime_seconds must be at most 2592000 (30 days)".into(),
                );
            }
        }
        Ok(())
    }

    /// TCP relay chunk buffer size in bytes. Default: 16364 (`MAX_PLAINTEXT_LEN - FrameHeader::MAX_ENCODED_LEN`).
    /// Applies to TCP stream reads/chunking; UDP `UDP_DATA` stream fallback uses the negotiated `max_frame_size`.
    pub fn relay_buffer_size(&self) -> usize {
        self.relay_buffer_size
            .unwrap_or(crate::relay::context::RELAY_BUFFER_SIZE)
    }

    fn resolve_paths(&mut self, base_dir: &Path) {
        if !self.ca_cert_path.trim().is_empty() {
            self.ca_cert_path = resolve_config_relative_path(base_dir, &self.ca_cert_path);
        }
    }
}

/// Validates one `host:port` endpoint without resolving DNS.
/// Carrier transport selected for a UK server endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierKind {
    /// TLS over TCP (the default when an endpoint carries no scheme).
    Tls,
    /// QUIC.
    Quic,
}

/// Splits an optional `tls://` or `quic://` scheme from a server endpoint.
///
/// Endpoints without a scheme use the TLS/TCP carrier. Listing a `quic://`
/// endpoint ahead of a `tls://` one in `server_addr`/`server_addrs` yields
/// QUIC-preferred connection with automatic TLS fallback, reusing the existing
/// ordered endpoint retry.
pub fn parse_endpoint(raw: &str) -> Result<(CarrierKind, &str), Box<dyn Error + Send + Sync>> {
    if let Some(rest) = raw.strip_prefix("quic://") {
        Ok((CarrierKind::Quic, rest))
    } else if let Some(rest) = raw.strip_prefix("tls://") {
        Ok((CarrierKind::Tls, rest))
    } else if let Some((scheme, _)) = raw.split_once("://") {
        Err(format!("unsupported carrier scheme '{scheme}://' in endpoint {raw}").into())
    } else {
        Ok((CarrierKind::Tls, raw))
    }
}

/// Validates a server endpoint, accepting an optional carrier scheme prefix.
pub fn validate_endpoint(
    name: &'static str,
    value: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (_, addr) = parse_endpoint(value)?;
    validate_host_port_endpoint(name, addr)?;
    Ok(())
}

#[cfg(unix)]
fn open_sensitive_file(path: &Path, label: &str) -> Result<fs::File, Box<dyn Error + Send + Sync>> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to read {label} metadata {}: {err}", path.display()))?;
    if !lmeta.is_file() {
        return Err(format!(
            "{label} {} must be a regular file, not a symlink or directory",
            path.display()
        )
        .into());
    }
    let file = uk_proto::local_file::open_read(path)
        .map_err(|err| format!("failed to open {label} {}: {err}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("failed to read {label} metadata {}: {err}", path.display()))?;
    if !fmeta.is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(format!(
            "{label} {} changed during open (must be a regular file, not a symlink or directory)",
            path.display()
        )
        .into());
    }
    let mode = fmeta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{label} {} must not be accessible by group or other users",
            path.display()
        )
        .into());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_sensitive_file(path: &Path, label: &str) -> Result<fs::File, Box<dyn Error + Send + Sync>> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|err| format!("failed to read {label} metadata {}: {err}", path.display()))?;
    if !lmeta.is_file() {
        return Err(format!(
            "{label} {} must be a regular file, not a symlink or directory",
            path.display()
        )
        .into());
    }
    fs::File::open(path)
        .map_err(|err| format!("failed to open {label} {}: {err}", path.display()).into())
}

/// Opens, validates (`0o077 == 0`, regular file, single-FD dev/ino identity),
/// and reads sensitive file bytes into a zeroizing buffer.
fn read_sensitive_bytes(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error + Send + Sync>> {
    let file = open_sensitive_file(path, label)?;
    let max = uk_proto::local_file::MAX_INPUT_BYTES;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {label} {}: {err}", path.display()))?;
    if buf.len() as u64 > max {
        return Err(format!("{label} exceeds {max} bytes").into());
    }
    Ok(buf)
}

fn read_sensitive_string(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    let mut raw = read_sensitive_bytes(path, label)?;
    let bytes = std::mem::take(&mut *raw);
    String::from_utf8(bytes).map(Zeroizing::new).map_err(|err| {
        let mut invalid = err.into_bytes();
        invalid.zeroize();
        format!(
            "failed to read {label} {}: stream did not contain valid UTF-8",
            path.display()
        )
        .into()
    })
}

fn config_base_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn resolve_config_relative_path(base_dir: &Path, value: &str) -> String {
    let path = Path::new(value);
    if path.is_absolute() {
        value.to_owned()
    } else {
        base_dir.join(path).to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_config() -> ClientConfig {
        ClientConfig {
            server_addr: "127.0.0.1:443".to_owned(),
            server_addrs: None,
            server_name: "localhost".to_owned(),
            observability_listen: None,
            ca_cert_path: "ca.pem".to_owned(),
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

    #[cfg(unix)]
    static NEXT_TEMP_PATH_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[cfg(unix)]
    fn temp_path(label: &str, extension: &str) -> std::path::PathBuf {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path_id = NEXT_TEMP_PATH_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "uk-client-{label}-test-{}-{now}-{path_id}.{extension}",
            std::process::id(),
        ))
    }

    #[cfg(unix)]
    fn write_temp_client_config(mode: u32) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path("config", "toml");
        fs::write(
            &path,
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn load_accepts_owner_only_config_file() {
        let path = write_temp_client_config(0o600);

        let result = ClientConfig::load(&path);
        let _ = fs::remove_file(&path);

        assert!(result.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn load_resolves_ca_path_relative_to_config_file() {
        let path = write_temp_client_config(0o600);
        let expected_ca_path = path
            .parent()
            .unwrap()
            .join("ca.pem")
            .to_string_lossy()
            .into_owned();

        let config = ClientConfig::load(&path).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(config.ca_cert_path, expected_ca_path);
    }

    #[cfg(unix)]
    #[test]
    fn missing_config_file_error_includes_path() {
        let path = temp_path("missing-config", "toml");
        let path_text = path.to_string_lossy().into_owned();

        let error = ClientConfig::load(&path).unwrap_err().to_string();

        assert!(error.contains(&path_text));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_config_toml_error_includes_path() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path("invalid-config", "toml");
        fs::write(&path, "not = [valid").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let path_text = path.to_string_lossy().into_owned();

        let error = ClientConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains(&path_text));
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_group_readable_config_file() {
        let path = write_temp_client_config(0o644);
        let path_text = path.to_string_lossy().into_owned();

        let error = ClientConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains("client config"));
        assert!(error.contains(&path_text));
        assert!(error.contains("group or other"));
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_symlinked_config_file() {
        let target = write_temp_client_config(0o600);
        let link = temp_path("config-link", "toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_text = link.to_string_lossy().into_owned();

        let error = ClientConfig::load(&link).unwrap_err().to_string();
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);

        assert!(error.contains("client config"));
        assert!(error.contains(&link_text));
        assert!(error.contains("regular file, not a symlink"));
    }

    #[test]
    fn defaults_handshake_timeout() {
        assert_eq!(minimal_config().handshake_timeout_seconds(), 10);
    }

    #[test]
    fn debug_redacts_secret() {
        let debug = format!("{:?}", minimal_config());

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("0123456789abcdef"));
    }

    #[test]
    fn client_secret_supports_explicit_zeroization() {
        let mut secret = "0123456789abcdef0123456789abcdef".to_owned();

        zeroize_client_secret(&mut secret);

        assert!(secret.is_empty(), "zeroize must clear the secret");
    }

    #[test]
    fn parses_handshake_timeout() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
handshake_timeout_seconds = 4
"#,
        )
        .unwrap();

        assert_eq!(config.handshake_timeout_seconds(), 4);
    }

    #[test]
    fn defaults_server_connect_retry_delay() {
        assert_eq!(minimal_config().server_connect_retry_delay_millis(), 250);
    }

    #[test]
    fn parses_server_connect_retry_delay() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
server_connect_retry_delay_millis = 75
"#,
        )
        .unwrap();

        assert_eq!(config.server_connect_retry_delay_millis(), 75);
    }

    #[test]
    fn defaults_socks_handshake_timeout() {
        assert_eq!(minimal_config().socks_handshake_timeout_seconds(), 10);
    }

    #[test]
    fn parses_socks_handshake_timeout() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
socks_handshake_timeout_seconds = 5
"#,
        )
        .unwrap();

        assert_eq!(config.socks_handshake_timeout_seconds(), 5);
    }

    #[test]
    fn defaults_tcp_open_timeout() {
        assert_eq!(minimal_config().tcp_open_timeout_seconds(), 10);
    }

    #[test]
    fn defaults_udp_flow_idle_timeout() {
        assert_eq!(minimal_config().udp_flow_idle_timeout_seconds(), 120);
    }

    #[test]
    fn defaults_shutdown_timeout() {
        assert_eq!(minimal_config().shutdown_timeout_seconds(), 30);
    }

    #[test]
    fn parses_tcp_open_timeout() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
tcp_open_timeout_seconds = 6
"#,
        )
        .unwrap();

        assert_eq!(config.tcp_open_timeout_seconds(), 6);
    }

    #[test]
    fn parses_udp_flow_idle_timeout() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
udp_flow_idle_timeout_seconds = 7
"#,
        )
        .unwrap();

        assert_eq!(config.udp_flow_idle_timeout_seconds(), 7);
    }

    #[test]
    fn parses_shutdown_timeout() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
shutdown_timeout_seconds = 8
"#,
        )
        .unwrap();

        assert_eq!(config.shutdown_timeout_seconds(), 8);
    }

    #[test]
    fn defaults_max_socks_connections() {
        assert_eq!(minimal_config().max_socks_connections(), 1024);
    }

    #[test]
    fn defaults_pending_open_buffer_limit() {
        assert_eq!(minimal_config().max_pending_open_bytes(), 65_536);
    }

    #[test]
    fn parses_pending_open_buffer_limit() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
max_pending_open_bytes = 2048
"#,
        )
        .unwrap();

        assert_eq!(config.max_pending_open_bytes(), 2048);
    }

    #[test]
    fn rejects_zero_pending_open_buffer_limit() {
        let mut config = minimal_config();
        config.max_pending_open_bytes = Some(0);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn rejects_too_large_pending_open_buffer_limit() {
        let mut config = minimal_config();
        config.max_pending_open_bytes = Some(MAX_FRAME_PAYLOAD_SIZE + 1);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn parses_max_socks_connections() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
max_socks_connections = 7
"#,
        )
        .unwrap();

        assert_eq!(config.max_socks_connections(), 7);
    }

    #[test]
    fn rejects_zero_max_socks_connections() {
        let mut config = minimal_config();
        config.max_socks_connections = Some(0);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn rejects_max_socks_connections_above_semaphore_capacity() {
        let mut config = minimal_config();
        config.max_socks_connections = Some(Semaphore::MAX_PERMITS as u64 + 1);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn defaults_buffered_bytes_per_session_limit() {
        assert_eq!(
            minimal_config().max_buffered_bytes_per_session(),
            MAX_FRAME_PAYLOAD_SIZE
        );
    }

    #[test]
    fn defaults_buffered_bytes_per_flow_limit() {
        assert_eq!(minimal_config().max_buffered_bytes_per_flow(), 2_097_152);
    }

    #[test]
    fn parses_buffered_bytes_per_session_limit() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
max_buffered_bytes_per_session = 8192
"#,
        )
        .unwrap();

        assert_eq!(config.max_buffered_bytes_per_session(), 8192);
    }

    #[test]
    fn rejects_zero_buffered_bytes_per_session_limit() {
        let mut config = minimal_config();
        config.max_buffered_bytes_per_session = Some(0);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn rejects_too_large_buffered_bytes_per_session_limit() {
        let mut config = minimal_config();
        config.max_buffered_bytes_per_session = Some(MAX_FRAME_PAYLOAD_SIZE + 1);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn parses_buffered_bytes_per_flow_limit() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
max_buffered_bytes_per_flow = 4096
"#,
        )
        .unwrap();

        assert_eq!(config.max_buffered_bytes_per_flow(), 4096);
    }

    #[test]
    fn rejects_zero_buffered_bytes_per_flow_limit() {
        let mut config = minimal_config();
        config.max_buffered_bytes_per_flow = Some(0);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn rejects_too_large_buffered_bytes_per_flow_limit() {
        let mut config = minimal_config();
        config.max_buffered_bytes_per_flow = Some(MAX_FRAME_PAYLOAD_SIZE + 1);

        assert!(config.validate_resource_limits().is_err());
    }

    #[test]
    fn rejects_zero_socks_handshake_timeout() {
        let mut config = minimal_config();
        config.socks_handshake_timeout_seconds = Some(0);
        let error = config.validate_resource_limits().unwrap_err().to_string();
        assert!(error.contains("socks_handshake_timeout_seconds"));
    }

    #[test]
    fn parses_zero_timeout_values() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
handshake_timeout_seconds = 0
server_connect_retry_delay_millis = 0
socks_handshake_timeout_seconds = 0
tcp_open_timeout_seconds = 0
udp_flow_idle_timeout_seconds = 0
shutdown_timeout_seconds = 0
max_pending_open_bytes = 1024
max_socks_connections = 1
max_buffered_bytes_per_session = 1024
max_buffered_bytes_per_flow = 1024
"#,
        )
        .unwrap();

        assert_eq!(config.handshake_timeout_seconds(), 0);
        assert_eq!(config.server_connect_retry_delay_millis(), 0);
        assert_eq!(config.socks_handshake_timeout_seconds(), 0);
        assert_eq!(config.tcp_open_timeout_seconds(), 0);
        assert_eq!(config.udp_flow_idle_timeout_seconds(), 0);
        assert_eq!(config.shutdown_timeout_seconds(), 0);
        assert_eq!(config.max_pending_open_bytes(), 1024);
        assert_eq!(config.max_socks_connections(), 1);
        assert_eq!(config.max_buffered_bytes_per_session(), 1024);
        assert_eq!(config.max_buffered_bytes_per_flow(), 1024);
    }

    #[test]
    fn rejects_unknown_client_config_fields() {
        let result = toml::from_str::<ClientConfig>(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
handshake_timeout_secondz = 4
"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn parses_example_client_config() {
        let config: ClientConfig = toml::from_str(include_str!("../../../examples/client.toml"))
            .expect("example client config should parse");

        assert_eq!(config.server_addr, "127.0.0.1:443");
        assert_eq!(config.server_endpoints(), vec!["127.0.0.1:443"]);
        assert_eq!(
            parse_endpoint(&config.server_addr).unwrap(),
            (CarrierKind::Tls, "127.0.0.1:443")
        );
        assert!(config.observability_listen.is_none());
        assert!(!config.keep_health_session());
        assert_eq!(
            config.max_session_lifetime_seconds(),
            DEFAULT_MAX_SESSION_LIFETIME_SECONDS
        );
        assert!(config.validate_network_endpoints().is_ok());
        assert!(config.validate_resource_limits().is_ok());
        assert!(config.validate_auth_material().is_ok());
    }

    #[test]
    fn parses_carrier_scheme_prefixes() {
        assert_eq!(
            parse_endpoint("127.0.0.1:9443").unwrap(),
            (CarrierKind::Tls, "127.0.0.1:9443")
        );
        assert_eq!(
            parse_endpoint("tls://127.0.0.1:9443").unwrap(),
            (CarrierKind::Tls, "127.0.0.1:9443")
        );
        assert_eq!(
            parse_endpoint("quic://uk.example.com:443").unwrap(),
            (CarrierKind::Quic, "uk.example.com:443")
        );
    }

    #[test]
    fn rejects_unknown_carrier_scheme() {
        let error = parse_endpoint("h3://127.0.0.1:9443")
            .unwrap_err()
            .to_string();

        assert!(error.contains("h3://"));
    }

    #[test]
    fn validates_endpoint_with_carrier_scheme() {
        assert!(validate_endpoint("server_addr", "quic://127.0.0.1:9443").is_ok());
        assert!(validate_endpoint("server_addr", "quic://127.0.0.1").is_err());
    }

    #[test]
    fn accepts_valid_auth_material() {
        assert!(minimal_config().validate_auth_material().is_ok());
    }

    #[test]
    fn accepts_domain_server_addr() {
        let mut config = minimal_config();
        config.server_addr = "uk.example.com:443".to_owned();

        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn accepts_bracketed_ipv6_server_addr() {
        let mut config = minimal_config();
        config.server_addr = "[::1]:9443".to_owned();

        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn parses_fallback_server_addrs() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_addrs = ["uk-a.example.com:443", "[::1]:9443"]
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
"#,
        )
        .unwrap();

        assert_eq!(
            config.server_endpoints(),
            vec!["127.0.0.1:443", "uk-a.example.com:443", "[::1]:9443"]
        );
        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn parses_observability_listener() {
        let config: ClientConfig = toml::from_str(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
observability_listen = "127.0.0.1:9091"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "secret"
"#,
        )
        .unwrap();

        assert_eq!(
            config.observability_listen.as_deref(),
            Some("127.0.0.1:9091")
        );
        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn rejects_invalid_observability_listener() {
        let mut config = minimal_config();
        config.observability_listen = Some("127.0.0.1".to_owned());

        let error = config.validate_network_endpoints().unwrap_err().to_string();

        assert!(error.contains("observability_listen"));
    }

    #[test]
    fn rejects_wildcard_observability_listener() {
        for wildcard in ["0.0.0.0:9091", "[::]:9091"] {
            let mut config = minimal_config();
            config.observability_listen = Some(wildcard.to_owned());

            let error = config.validate_network_endpoints().unwrap_err().to_string();

            assert!(
                error.contains("observability_listen") && error.contains("wildcard"),
                "unexpected error for {wildcard}: {error}"
            );
        }
    }

    #[test]
    fn rejects_server_addr_without_port() {
        let mut config = minimal_config();
        config.server_addr = "uk.example.com".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_invalid_fallback_server_addr() {
        let mut config = minimal_config();
        config.server_addrs = Some(vec!["uk.example.com".to_owned()]);

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_fallback_server_addr_duplicate_of_primary() {
        let mut config = minimal_config();
        config.server_addrs = Some(vec![config.server_addr.clone()]);

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_duplicate_fallback_server_addrs() {
        let mut config = minimal_config();
        config.server_addrs = Some(vec![
            "backup.example.com:443".to_owned(),
            "backup.example.com:443".to_owned(),
        ]);

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_zero_server_addr_port() {
        let mut config = minimal_config();
        config.server_addr = "uk.example.com:0".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_unbracketed_ipv6_server_addr() {
        let mut config = minimal_config();
        config.server_addr = "::1:9443".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_empty_key_id_auth_material() {
        let mut config = minimal_config();
        config.key_id.clear();

        assert_eq!(
            config.validate_auth_material(),
            Err(AuthError::InvalidKeyIdLength)
        );
    }

    #[test]
    fn rejects_long_key_id_auth_material() {
        let mut config = minimal_config();
        config.key_id = "k".repeat(65);

        assert_eq!(
            config.validate_auth_material(),
            Err(AuthError::InvalidKeyIdLength)
        );
    }

    #[test]
    fn rejects_short_secret_auth_material() {
        let mut config = minimal_config();
        config.secret = "too-short".to_owned();

        assert_eq!(
            config.validate_auth_material(),
            Err(AuthError::SecretTooShort)
        );
    }

    #[test]
    fn rejects_secret_of_one_repeated_byte() {
        let mut config = minimal_config();
        config.secret = "a".repeat(32);

        assert_eq!(
            config.validate_auth_material(),
            Err(AuthError::SecretNotRandom)
        );
    }

    #[test]
    fn accepts_but_warns_about_a_low_diversity_secret() {
        let mut config = minimal_config();
        config.secret = "ab".repeat(16);

        // Low diversity is a warning, never an error: rejecting it would be a
        // breaking config change.
        assert!(config.validate_auth_material().is_ok());
        warn_on_low_secret_diversity(config.secret.as_bytes());
    }

    #[test]
    fn config_file_buffer_is_scrubbed_after_parsing() {
        // `load` reads the file into this wrapper: the parse borrows it and the
        // wrapper scrubs the cleartext on drop. Freed heap cannot be inspected
        // from safe Rust, so this pins the mechanism rather than the aftermath.
        let mut text = Zeroizing::new(
            r#"
server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#
            .to_owned(),
        );

        let config: ClientConfig = toml::from_str(&text).unwrap();
        assert!(config.validate_auth_material().is_ok());

        text.zeroize();

        assert!(text.is_empty());
    }

    #[test]
    fn defaults_max_carrier_sessions_to_pool_default() {
        let config = minimal_config();

        assert_eq!(config.max_carrier_sessions(), DEFAULT_MAX_CARRIER_SESSIONS);
    }

    #[test]
    fn honors_configured_max_carrier_sessions() {
        let mut config = minimal_config();
        config.max_carrier_sessions = Some(9);

        assert_eq!(config.max_carrier_sessions(), 9);
    }

    #[test]
    fn rejects_zero_max_carrier_sessions() {
        let mut config = minimal_config();
        config.max_carrier_sessions = Some(0);

        let error = config.validate_resource_limits().unwrap_err().to_string();

        assert!(error.contains("max_carrier_sessions"));
    }

    #[test]
    fn accepts_default_resource_limits() {
        assert!(minimal_config().validate_resource_limits().is_ok());
    }

    #[test]
    fn rejects_quic_endpoint_when_stealth_is_enabled() {
        let mut config = minimal_config();
        config.server_addr = "quic://198.51.100.10:443".to_owned();
        config.ca_cert_path.clear();
        config.stealth = Some(ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: "01".repeat(32),
            short_id: "0123456789abcdef".to_owned(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        });

        let err = config.validate_network_endpoints().unwrap_err().to_string();
        assert!(err.contains("cannot configure quic://"));
    }

    #[test]
    fn validates_all_three_stealth_modes_and_enforces_pin_rules() {
        let valid_pub = "11".repeat(32);
        let valid_short_id = "0123456789abcdef".to_owned();
        let valid_pin = format!(
            "SHA256 Fingerprint={}",
            uk_stealth::CertSha256([0xAB; 32]).to_colon_hex()
        );

        // Mode C: reality without ca_cert_path succeeds; setting pinned_cert_sha256 fails.
        let mut reality_cfg = minimal_config();
        reality_cfg.ca_cert_path.clear();
        reality_cfg.stealth = Some(ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("firefox".to_owned()),
            server_public_key: valid_pub.clone(),
            short_id: valid_short_id.clone(),
            pinned_cert_sha256: None,
            spider_path: Some("/robots.txt".to_owned()),
        });
        assert!(reality_cfg.validate_network_endpoints().is_ok());
        assert!(reality_cfg.validate_resource_limits().is_ok());

        let mut bad_reality = reality_cfg.clone();
        bad_reality.stealth.as_mut().unwrap().pinned_cert_sha256 = Some(vec![valid_pin.clone()]);
        assert!(bad_reality.validate_resource_limits().is_err());

        // Mode B: pinned_self_signed requires non-empty pins.
        let mut pinned_cfg = minimal_config();
        pinned_cfg.ca_cert_path.clear();
        pinned_cfg.stealth = Some(ClientStealthConfig {
            mode: "pinned_self_signed".to_owned(),
            fingerprint: None,
            server_public_key: valid_pub.clone(),
            short_id: valid_short_id.clone(),
            pinned_cert_sha256: Some(Vec::new()),
            spider_path: None,
        });
        assert!(pinned_cfg.validate_resource_limits().is_err());
        pinned_cfg.stealth.as_mut().unwrap().pinned_cert_sha256 = Some(vec![valid_pin.clone()]);
        assert!(pinned_cfg.validate_resource_limits().is_ok());

        // Mode A: own_cert requires non-empty pins and forwards spider_path.
        let mut own_cfg = minimal_config();
        own_cfg.ca_cert_path.clear();
        own_cfg.stealth = Some(ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: valid_pub.clone(),
            short_id: valid_short_id.clone(),
            pinned_cert_sha256: None,
            spider_path: None,
        });
        let missing_pin_err = own_cfg.validate_resource_limits().unwrap_err().to_string();
        assert_eq!(
            missing_pin_err,
            "stealth.pinned_cert_sha256 must contain at least one certificate SHA-256 fingerprint in own_cert mode"
        );
        own_cfg.stealth.as_mut().unwrap().pinned_cert_sha256 = Some(Vec::new());
        let empty_pin_err = own_cfg.validate_resource_limits().unwrap_err().to_string();
        assert_eq!(empty_pin_err, missing_pin_err);

        own_cfg.stealth.as_mut().unwrap().pinned_cert_sha256 = Some(vec![valid_pin]);
        own_cfg.stealth.as_mut().unwrap().spider_path = Some("/decoy".to_owned());
        assert!(own_cfg.validate_resource_limits().is_ok());
        let built = own_cfg.build_stealth_client_config(None).unwrap().unwrap();
        assert!(matches!(
            built.verify_mode,
            uk_stealth::CertVerifyMode::OwnCert {
                ref pinned_cert_sha256,
                ref spider_path,
                custom_roots: None,
            } if pinned_cert_sha256.len() == 1 && spider_path == "/decoy"
        ));
    }

    #[test]
    fn own_cert_rejects_missing_or_empty_pinned_cert_sha256() {
        let expected_err = "stealth.pinned_cert_sha256 must contain at least one certificate SHA-256 fingerprint in own_cert mode";
        let valid_pub = "11".repeat(32);
        let valid_short_id = "0123456789abcdef".to_owned();
        let valid_pin = uk_stealth::CertSha256([0xCD; 32]).to_colon_hex();

        for bad_pins in [None, Some(Vec::new())] {
            let mut cfg = minimal_config();
            cfg.ca_cert_path.clear();
            cfg.stealth = Some(ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: valid_pub.clone(),
                short_id: valid_short_id.clone(),
                pinned_cert_sha256: bad_pins,
                spider_path: Some("/".to_owned()),
            });
            assert_eq!(
                cfg.build_stealth_client_config(None)
                    .unwrap_err()
                    .to_string(),
                expected_err
            );
            assert_eq!(
                cfg.validate_stealth_config().unwrap_err().to_string(),
                expected_err
            );
            assert_eq!(
                crate::check_config(&cfg).unwrap_err().to_string(),
                expected_err
            );
        }

        // Invalid spider_path is also rejected in own_cert mode even with a valid pin.
        let mut bad_spider_cfg = minimal_config();
        bad_spider_cfg.ca_cert_path.clear();
        bad_spider_cfg.stealth = Some(ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("firefox".to_owned()),
            server_public_key: valid_pub.clone(),
            short_id: valid_short_id.clone(),
            pinned_cert_sha256: Some(vec![valid_pin.clone()]),
            spider_path: Some("no-leading-slash".to_owned()),
        });
        assert!(
            crate::check_config(&bad_spider_cfg)
                .unwrap_err()
                .to_string()
                .contains("stealth.spider_path")
        );

        // Valid pin + spider_path passes all config validation layers.
        let mut ok_cfg = minimal_config();
        ok_cfg.ca_cert_path.clear();
        ok_cfg.stealth = Some(ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: valid_pub,
            short_id: valid_short_id,
            pinned_cert_sha256: Some(vec![valid_pin]),
            spider_path: Some("/own-cert-decoy".to_owned()),
        });
        assert!(ok_cfg.validate_stealth_config().is_ok());
        assert!(crate::check_config(&ok_cfg).is_ok());
        let built = ok_cfg.build_stealth_client_config(None).unwrap().unwrap();
        assert!(matches!(
            built.verify_mode,
            uk_stealth::CertVerifyMode::OwnCert {
                ref pinned_cert_sha256,
                ref spider_path,
                ..
            } if pinned_cert_sha256.len() == 1 && spider_path == "/own-cert-decoy"
        ));
    }

    #[test]
    fn rejects_missing_ca_cert_path_when_stealth_is_disabled() {
        let mut config = minimal_config();
        config.ca_cert_path.clear();
        let err = config.validate_network_endpoints().unwrap_err().to_string();
        assert!(err.contains("ca_cert_path"));
    }

    #[test]
    fn validates_socks_auth_bounds_and_redacts_debug() {
        let mut config = minimal_config();
        config.socks_auth = Some(SocksAuthConfig {
            username: String::new(),
            password: "secret".to_owned(),
        });
        assert!(config.validate_resource_limits().is_err());

        config.socks_auth = Some(SocksAuthConfig {
            username: "alice".to_owned(),
            password: "super-secret-password".to_owned(),
        });
        assert!(config.validate_resource_limits().is_ok());
        let debug = format!("{config:?}");
        assert!(debug.contains("alice"));
        assert!(!debug.contains("super-secret-password"));
    }

    #[test]
    fn relay_buffer_size_defaults_to_16364_and_warns_when_oversized_with_stealth() {
        let mut config = minimal_config();
        assert_eq!(config.relay_buffer_size(), 16_364);
        assert_eq!(
            config.relay_buffer_size(),
            crate::relay::context::RELAY_BUFFER_SIZE
        );

        config.ca_cert_path.clear();
        config.relay_buffer_size = Some(32_768);
        config.stealth = Some(ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: "11".repeat(32),
            short_id: "0123456789abcdef".to_owned(),
            pinned_cert_sha256: None,
            spider_path: None,
        });
        // Non-fatal advisory warning: validate_resource_limits / validate_stealth_config still pass.
        assert!(config.validate_resource_limits().is_ok());
    }

    #[test]
    fn stealth_config_debug_redacts_short_id_and_drop_zeroizes() {
        let mut config = minimal_config();
        config.ca_cert_path.clear();
        config.stealth = Some(ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: "11".repeat(32),
            short_id: "deadbeefcafebabe".to_owned(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        });

        let debug = format!("{config:?}");
        assert!(debug.contains("short_id: \"<redacted>\""));
        assert!(!debug.contains("deadbeefcafebabe"));

        let mut short_id = "deadbeefcafebabe".to_owned();
        short_id.zeroize();
        assert!(short_id.is_empty());
    }

    #[cfg(unix)]
    fn assert_toml_load_error_redacts(label: &str, content: &str, needles: &[&str]) -> String {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path(&format!("redacted-{label}"), "toml");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let path_text = path.to_string_lossy().into_owned();

        let err = ClientConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(err.contains(&path_text), "missing path for {label}: {err}");
        assert!(
            err.contains("line ") && err.contains("column "),
            "missing line/column location for {label}: {err}"
        );
        for needle in needles {
            assert!(
                !err.contains(needle),
                "TOML parse error leaked {label} credential ({needle}): {err}"
            );
        }
        err
    }

    #[cfg(unix)]
    #[test]
    fn load_toml_error_redacts_raw_credential_lines() {
        let cases: [(&str, &str, &[&str]); 3] = [
            (
                "secret-syntax",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "SUPER_SENSITIVE_SHARED_SECRET_VALUE
"#,
                &["SUPER_SENSITIVE_SHARED_SECRET_VALUE"],
            ),
            (
                "password-syntax",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"

[socks_auth]
username = "alice"
password = "SUPER_SENSITIVE_SOCKS_PASSWORD
"#,
                &["SUPER_SENSITIVE_SOCKS_PASSWORD"],
            ),
            (
                "short-id-syntax",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"

[stealth]
mode = "reality"
server_public_key = "1111111111111111111111111111111111111111111111111111111111111111"
short_id = "deadbeefcafebabe
"#,
                &["deadbeefcafebabe"],
            ),
        ];

        for (label, content, needles) in cases {
            assert_toml_load_error_redacts(label, content, needles);
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_toml_error_redacts_serde_type_and_unknown_field_literals() {
        use std::os::unix::fs::PermissionsExt;

        let cases: [(&str, &str, &[&str]); 6] = [
            (
                "socks-auth-type-mismatch",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
socks_auth = "SUPER_SECRET_PASS"
"#,
                &["SUPER_SECRET_PASS"],
            ),
            (
                "socks-auth-crafted-expected-escape",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
socks_auth = "SUPER_SECRET\", expected CRAFTED_LEAK_TOKEN"
"#,
                &["SUPER_SECRET", "CRAFTED_LEAK_TOKEN"],
            ),
            (
                "short-id-unquoted-hex",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"

[stealth]
mode = "reality"
server_public_key = "1111111111111111111111111111111111111111111111111111111111111111"
short_id = 0x1122334455667788
"#,
                &["1122334455667788", "1234605616436508552"],
            ),
            (
                "secret-unquoted-integer",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = 1234567890123456
"#,
                &["1234567890123456"],
            ),
            (
                "unknown-field-pasted-secret",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
SUPER_SECRET_KEY = 1
"#,
                &["SUPER_SECRET_KEY"],
            ),
            (
                "unknown-field-backtick-injection",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"SUPER_SECRET`, expected INJECTED_LEAK" = 1
"#,
                &["SUPER_SECRET", "INJECTED_LEAK"],
            ),
        ];

        for (label, content, needles) in cases {
            assert_toml_load_error_redacts(label, content, needles);
        }

        // Schema-only missing field diagnostics remain actionable without leaking values.
        let missing_path = temp_path("redacted-missing-field", "toml");
        fs::write(
            &missing_path,
            "server_name = \"localhost\"\nca_cert_path = \"ca.pem\"\nkey_id = \"client\"\nsecret = \"0123456789abcdef0123456789abcdef\"\n",
        )
        .unwrap();
        fs::set_permissions(&missing_path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = ClientConfig::load(&missing_path).unwrap_err().to_string();
        let _ = fs::remove_file(&missing_path);
        assert!(
            err.contains("missing field `server_addr`"),
            "expected safe schema diagnostic, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_toml_error_redacts_duplicate_dotted_and_non_ascii_escaped_credentials() {
        let cases: [(&str, &str, &[&str]); 3] = [
            (
                "duplicate-secret-key",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "SUPER_SECRET_FIRST_VALUE"
secret = "SUPER_SECRET_SECOND_VALUE"
"#,
                &["SUPER_SECRET_FIRST_VALUE", "SUPER_SECRET_SECOND_VALUE"],
            ),
            (
                "dotted-key-extends-non-table",
                r#"server_addr = "127.0.0.1:443"
server_name = "localhost"
ca_cert_path = "ca.pem"
key_id = "client"
secret = "SUPER_SECRET_BASE_VALUE"
secret.SUPER_SECRET_DOTTED = "SUPER_SECRET_LEAF"
"#,
                &[
                    "SUPER_SECRET_BASE_VALUE",
                    "SUPER_SECRET_DOTTED",
                    "SUPER_SECRET_LEAF",
                ],
            ),
            (
                "non-ascii-escaped-type-mismatch",
                "server_addr = \"127.0.0.1:443\"\nserver_name = \"localhost\"\nca_cert_path = \"ca.pem\"\nkey_id = \"client\"\nsecret = \"0123456789abcdef0123456789abcdef\"\nsocks_auth = \"SUPER_SECRET_\\\\é\"\n",
                &["SUPER_SECRET_"],
            ),
        ];

        for (label, content, needles) in cases {
            assert_toml_load_error_redacts(label, content, needles);
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_single_fd_rejects_0660_non_regular_files_and_invalid_utf8_while_accepting_0600() {
        // 0o660 (group-readable/writable, world 0) must be rejected.
        let path_0660 = write_temp_client_config(0o660);
        let err_0660 = ClientConfig::load(&path_0660).unwrap_err().to_string();
        let _ = fs::remove_file(&path_0660);
        assert!(
            err_0660.contains("group or other"),
            "0o660 must be rejected: {err_0660}"
        );

        // Directory (non-regular file) must be rejected before opening.
        let dir_path = temp_path("config-dir", "d");
        fs::create_dir(&dir_path).unwrap();
        let err_dir = ClientConfig::load(&dir_path).unwrap_err().to_string();
        let _ = fs::remove_dir(&dir_path);
        assert!(
            err_dir.contains("regular file, not a symlink or directory"),
            "directory must be rejected: {err_dir}"
        );

        // Unix domain socket (non-regular file) must be rejected before opening.
        // Use `/tmp` directly so the socket path stays well below macOS's 104-byte `SUN_LEN`.
        let sock_stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = std::path::PathBuf::from(format!(
            "/tmp/uk-cfg-{}-{sock_stamp}.sock",
            std::process::id()
        ));
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let err_sock = ClientConfig::load(&sock_path).unwrap_err().to_string();
        drop(listener);
        let _ = fs::remove_file(&sock_path);
        assert!(
            err_sock.contains("regular file, not a symlink or directory"),
            "socket must be rejected: {err_sock}"
        );

        // Invalid UTF-8 bytes inside a 0o600 config file must fail cleanly (and zeroize).
        let bad_utf8 = temp_path("config-bad-utf8", "toml");
        fs::write(&bad_utf8, b"secret = \"\xff\xfeSUPER_SECRET\"\n").unwrap();
        fs::set_permissions(&bad_utf8, fs::Permissions::from_mode(0o600)).unwrap();
        let err_utf8 = ClientConfig::load(&bad_utf8).unwrap_err().to_string();
        let _ = fs::remove_file(&bad_utf8);
        assert!(
            err_utf8.contains("valid UTF-8") && !err_utf8.contains("SUPER_SECRET"),
            "unexpected UTF-8 error: {err_utf8}"
        );

        // 0o600 regular file with a symlinked `ca_cert_path` (Helm projected volume) loads cleanly.
        let ca_target = temp_path("projected-ca-target", "pem");
        let ca_link = temp_path("projected-ca-link", "pem");
        fs::write(&ca_target, b"dummy").unwrap();
        std::os::unix::fs::symlink(&ca_target, &ca_link).unwrap();
        let ok_cfg = temp_path("config-ok-0600", "toml");
        fs::write(
            &ok_cfg,
            format!(
                "server_addr = \"127.0.0.1:443\"\nserver_name = \"localhost\"\nca_cert_path = \"{}\"\nkey_id = \"client\"\nsecret = \"0123456789abcdef0123456789abcdef\"\n",
                ca_link.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&ok_cfg, fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = ClientConfig::load(&ok_cfg).unwrap();
        assert_eq!(loaded.ca_cert_path, ca_link.to_string_lossy());
        let _ = fs::remove_file(&ok_cfg);
        let _ = fs::remove_file(&ca_link);
        let _ = fs::remove_file(&ca_target);
    }

    #[test]
    fn rpp_08_rejects_whitespace_only_ca_cert_path_in_stealth_and_non_stealth() {
        let mut non_stealth = minimal_config();
        non_stealth.ca_cert_path = "   \t  ".to_owned();
        non_stealth.resolve_paths(Path::new("/etc/uncrowned-king"));
        assert_eq!(
            non_stealth.ca_cert_path, "   \t  ",
            "resolve_paths must not rewrite whitespace-only ca_cert_path into a relative path"
        );
        let err = non_stealth
            .validate_network_endpoints()
            .expect_err("whitespace-only ca_cert_path must fail in non-stealth mode");
        assert!(err.to_string().contains("ca_cert_path"), "{err}");

        let mut stealth = minimal_config();
        stealth.ca_cert_path = "   ".to_owned();
        stealth.stealth = Some(ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: "11".repeat(32),
            short_id: "0102030405060708".to_owned(),
            pinned_cert_sha256: None,
            spider_path: None,
        });
        stealth.resolve_paths(Path::new("/etc/uncrowned-king"));
        assert_eq!(
            stealth.ca_cert_path, "   ",
            "resolve_paths must preserve whitespace-only ca_cert_path so validation rejects it"
        );
        let err = stealth
            .validate_network_endpoints()
            .expect_err("whitespace-only ca_cert_path must be rejected in stealth mode");
        assert!(err.to_string().contains("whitespace-only"), "{err}");
    }

    #[test]
    fn rejects_buffered_bytes_below_min_frame_charge_and_accepts_boundary() {
        let min_charge = crate::relay::context::MIN_BUFFERED_FLOW_FRAME_CHARGE as u64;
        for bad in [0, 1, min_charge - 1] {
            let mut flow_cfg = minimal_config();
            flow_cfg.max_buffered_bytes_per_flow = Some(bad);
            let err = flow_cfg
                .validate_resource_limits()
                .expect_err("per-flow buffer below MIN_BUFFERED_FLOW_FRAME_CHARGE must fail");
            assert!(
                err.to_string().contains(&min_charge.to_string()),
                "unexpected error for per-flow={bad}: {err}"
            );

            let mut session_cfg = minimal_config();
            session_cfg.max_buffered_bytes_per_session = Some(bad);
            let err = session_cfg
                .validate_resource_limits()
                .expect_err("per-session buffer below MIN_BUFFERED_FLOW_FRAME_CHARGE must fail");
            assert!(
                err.to_string().contains(&min_charge.to_string()),
                "unexpected error for per-session={bad}: {err}"
            );
        }

        let mut ok_cfg = minimal_config();
        ok_cfg.max_buffered_bytes_per_flow = Some(min_charge);
        ok_cfg.max_buffered_bytes_per_session = Some(min_charge);
        ok_cfg
            .validate_resource_limits()
            .expect("exact MIN_BUFFERED_FLOW_FRAME_CHARGE boundary must be accepted");
    }
}
