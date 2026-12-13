//! Server configuration.

use std::{collections::HashSet, error::Error, fmt, fs, io::Read as _, path::Path};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use crate::rate_limit::AuthRateLimitConfig;
use crate::relay::MIN_BUFFERED_TARGET_FRAME_CHARGE;
use crate::stealth::StealthServerMode;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tracing::warn;
use uk_auth::{
    AuthError, Credential, CredentialStatus, DEFAULT_REPLAY_CACHE_MAX_ENTRIES,
    DEFAULT_REPLAY_CACHE_WINDOW_SECONDS, MIN_AUTH_RESPONSE_PAYLOAD_SIZE,
    warn_on_low_secret_diversity,
};
use uk_policy::PolicySet;
use uk_proto::{
    BindExposure, MAX_FRAME_PAYLOAD_SIZE, MAX_NEGOTIATED_FLOWS,
    MAX_NEGOTIATED_IDLE_TIMEOUT_SECONDS, MIN_TCP_RELAY_FRAME_SIZE, validate_host_port_endpoint,
    validate_observability_bind,
};
use zeroize::{Zeroize, Zeroizing};

/// Default accepted authentication timestamp skew in seconds.
pub const DEFAULT_AUTH_SKEW_SECONDS: u64 = 30;

/// Default global concurrent stream budget across all authenticated sessions.
pub const DEFAULT_MAX_TOTAL_STREAMS: u64 = 65_536;

/// Default global client-to-target buffered-byte budget across all sessions.
pub const DEFAULT_MAX_TOTAL_BUFFERED_BYTES: u64 = 512 * 1024 * 1024;

/// Largest accepted global limit. One TiB is far above any realistic host and
/// only prevents absurd values from overflowing platform conversions.
const MAX_TOTAL_LIMIT: u64 = 1024 * 1024 * 1024 * 1024;

/// Largest accepted authentication timestamp skew in seconds.
///
/// The skew is the freshness guarantee for challenges and responses, so a large
/// value effectively disables timestamp checking. Five minutes is generous for
/// NTP-synchronised hosts while keeping the replay window small.
pub const MAX_AUTH_SKEW_SECONDS: u64 = 300;

/// Maximum number of hostnames accepted in `stealth.server_names`.
///
/// Caps the per-cycle Stage-1/Stage-2 `fallback_dest` verification fan-out
/// (`endpoints × server_names`) across startup, `config-check`, and `SIGHUP`.
pub const MAX_STEALTH_SERVER_NAMES: usize = 64;

/// Default maximum concurrent transparent stealth fallback connections across
/// all sources (`stealth.max_fallback_connections`).
pub(crate) const DEFAULT_MAX_FALLBACK_CONNECTIONS: u64 = 1024;

/// Default lifetime in seconds of verified `own_cert` fallback identity
/// evidence (`stealth.fallback_verification_ttl_seconds`).
pub const DEFAULT_FALLBACK_VERIFICATION_TTL_SECONDS: u64 = 900;

/// Minimum allowed lifetime in seconds of verified `own_cert` fallback
/// identity evidence (`stealth.fallback_verification_ttl_seconds`).
pub const MIN_FALLBACK_VERIFICATION_TTL_SECONDS: u64 = 5;

/// Maximum allowed lifetime in seconds of verified `own_cert` fallback
/// identity evidence (`stealth.fallback_verification_ttl_seconds`).
pub const MAX_FALLBACK_VERIFICATION_TTL_SECONDS: u64 = 3600;

/// Server TOML configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// TCP listen address for the TLS/TCP carrier.
    pub listen: String,
    /// Optional UDP listen address for the QUIC carrier. When set, the server
    /// accepts QUIC connections here in addition to the TLS/TCP listener.
    pub quic_listen: Option<String>,
    /// Optional unauthenticated HTTP health and metrics listen address.
    ///
    /// Must bind to a loopback address or a specific internal interface
    /// (e.g. Kubernetes `status.podIP` via Downward API). Wildcard binds are rejected.
    pub observability_listen: Option<String>,
    /// Certificate chain PEM path. Required unless `[stealth] mode = "reality"`.
    #[serde(default)]
    pub cert_path: String,
    /// Private key PEM path. Required unless `[stealth] mode = "reality"`.
    #[serde(default)]
    pub key_path: String,
    /// Allowed timestamp skew in seconds.
    pub auth_skew_seconds: Option<u64>,
    /// Optional limits.
    pub limits: Option<LimitConfig>,
    /// Optional TOML policy file. If omitted, the server denies all targets.
    pub policy_path: Option<String>,
    /// Static credential list.
    pub credentials: Vec<CredentialConfig>,
    /// Optional stealth TLS 1.3 carrier (`uk-stealth`). Disabled by default.
    pub stealth: Option<StealthConfig>,
    /// Redact peer IP addresses (replaced with a per-process salted hash tag)
    /// and omit relayed target destinations from server logs. Defaults to `true`.
    pub privacy_log: Option<bool>,
}

impl ServerConfig {
    /// Loads a server config from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let path = path.as_ref();
        // Open, verify regular file + permissions on the open FD, and read from
        // that same handle (no lstat/open/read TOCTOU window). The file holds
        // every credential secret in cleartext, so the buffer is scrubbed when
        // it drops rather than being left in freed heap. Only this buffer is
        // reachable: serde's own intermediate allocations are not.
        let text = read_sensitive_string(path, "server config")?;
        let mut config: Self = toml::from_str(&text).map_err(|err| {
            uk_proto::format_redacted_toml_error(
                &format!("invalid server config {}", path.display()),
                &text,
                err.span(),
                err.message(),
            )
        })?;
        config.resolve_paths(config_base_dir(path));
        Ok(config)
    }

    /// Converts static credential config into auth records.
    pub fn credentials(&self) -> Result<Vec<Credential>, AuthError> {
        if self.credentials.is_empty() {
            return Err(AuthError::NoCredentials);
        }
        let mut seen_key_ids = HashSet::new();
        let mut credentials = Vec::with_capacity(self.credentials.len());
        for credential_config in &self.credentials {
            let credential = credential_config.to_credential()?;
            if !seen_key_ids.insert(credential.key_id.clone()) {
                return Err(AuthError::DuplicateCredentialKeyId);
            }
            credentials.push(credential);
        }
        Ok(credentials)
    }

    /// Loads the configured policy set. Missing policy config means deny-all.
    pub fn policy_set(&self) -> Result<PolicySet, Box<dyn Error + Send + Sync>> {
        let Some(path) = &self.policy_path else {
            return Ok(PolicySet::default());
        };
        let text = read_owner_only_writable_string(Path::new(path), "policy file")?;
        let policy_set = PolicySet::from_toml(&text)
            .map_err(|err| format!("invalid policy file {path}: {err}"))?;
        if policy_set.has_unrestricted_private_allow() {
            warn!(
                event = "policy.unrestricted_private",
                path = %path,
                "policy file contains allow rules with explicit 'private = true' \
                 that are not preceded by a blanket 'deny private = true' rule; \
                 these rules permit private/loopback targets (SSRF surface), \
                 ensure this is intended"
            );
        }
        Ok(policy_set)
    }

    /// Validates configured resource limits.
    pub fn validate_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.validate_stealth()?;
        reject_zero_limit("max_pre_auth_bytes", self.max_pre_auth_bytes())?;
        reject_small_limit(
            "max_pre_auth_bytes",
            self.max_pre_auth_bytes(),
            MIN_AUTH_RESPONSE_PAYLOAD_SIZE,
        )?;
        reject_large_limit(
            "max_pre_auth_bytes",
            self.max_pre_auth_bytes(),
            MAX_FRAME_PAYLOAD_SIZE,
        )?;
        reject_zero_limit("max_frame_size", self.max_frame_size())?;
        reject_small_limit(
            "max_frame_size",
            self.max_frame_size(),
            MIN_TCP_RELAY_FRAME_SIZE,
        )?;
        reject_large_limit(
            "max_frame_size",
            self.max_frame_size(),
            MAX_FRAME_PAYLOAD_SIZE,
        )?;
        reject_zero_limit("max_sessions", self.max_sessions())?;
        reject_semaphore_permit_limit("max_sessions", self.max_sessions())?;
        reject_zero_limit("max_handshakes", self.max_handshakes())?;
        reject_semaphore_permit_limit("max_handshakes", self.max_handshakes())?;
        self.validate_pre_auth_limits()?;
        reject_zero_limit("max_streams", self.max_streams())?;
        reject_large_limit("max_streams", self.max_streams(), MAX_NEGOTIATED_FLOWS)?;
        reject_large_limit("max_udp_flows", self.max_udp_flows(), self.max_streams())?;
        reject_large_limit("max_udp_flows", self.max_udp_flows(), MAX_NEGOTIATED_FLOWS)?;
        reject_zero_limit("max_total_streams", self.max_total_streams())?;
        reject_large_limit(
            "max_total_streams",
            self.max_total_streams(),
            MAX_TOTAL_LIMIT,
        )?;
        reject_usize_limit("max_total_streams", self.max_total_streams())?;
        reject_zero_limit(
            "max_outbound_dials_per_session",
            self.max_outbound_dials_per_session(),
        )?;
        reject_semaphore_permit_limit(
            "max_outbound_dials_per_session",
            self.max_outbound_dials_per_session(),
        )?;
        self.validate_buffer_limits()?;
        reject_zero_limit(
            "replay_cache_window_seconds",
            self.replay_cache_window_seconds(),
        )?;
        reject_zero_limit("replay_cache_max_entries", self.replay_cache_max_entries())?;
        reject_usize_limit("replay_cache_max_entries", self.replay_cache_max_entries())?;
        reject_zero_limit("auth_skew_seconds", self.auth_skew_seconds())?;
        reject_large_limit(
            "auth_skew_seconds",
            self.auth_skew_seconds(),
            MAX_AUTH_SKEW_SECONDS,
        )?;
        reject_large_limit(
            "idle_timeout_seconds",
            self.idle_timeout_seconds(),
            MAX_NEGOTIATED_IDLE_TIMEOUT_SECONDS,
        )?;
        self.validate_replay_cache_covers_auth_skew()?;
        if let Some(buf_size) = self.limits.as_ref().and_then(|l| l.relay_buffer_size) {
            reject_small_limit("relay_buffer_size", buf_size as u64, 1024)?;
            reject_large_limit("relay_buffer_size", buf_size as u64, 1024 * 1024)?;
        }
        self.validate_quic_window_limits()?;
        self.validate_auth_rate_limits()?;
        Ok(())
    }

    fn validate_buffer_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let min_buffered_bytes = u64::try_from(MIN_BUFFERED_TARGET_FRAME_CHARGE).unwrap_or(128);
        reject_zero_limit("max_total_buffered_bytes", self.max_total_buffered_bytes())?;
        reject_small_limit(
            "max_total_buffered_bytes",
            self.max_total_buffered_bytes(),
            min_buffered_bytes,
        )?;
        reject_large_limit(
            "max_total_buffered_bytes",
            self.max_total_buffered_bytes(),
            MAX_TOTAL_LIMIT,
        )?;
        reject_usize_limit("max_total_buffered_bytes", self.max_total_buffered_bytes())?;
        reject_zero_limit(
            "max_buffered_bytes_per_session",
            self.max_buffered_bytes_per_session(),
        )?;
        reject_small_limit(
            "max_buffered_bytes_per_session",
            self.max_buffered_bytes_per_session(),
            min_buffered_bytes,
        )?;
        reject_large_limit(
            "max_buffered_bytes_per_session",
            self.max_buffered_bytes_per_session(),
            MAX_FRAME_PAYLOAD_SIZE,
        )?;
        reject_zero_limit(
            "max_buffered_bytes_per_flow",
            self.max_buffered_bytes_per_flow(),
        )?;
        reject_small_limit(
            "max_buffered_bytes_per_flow",
            self.max_buffered_bytes_per_flow(),
            min_buffered_bytes,
        )?;
        reject_large_limit(
            "max_buffered_bytes_per_flow",
            self.max_buffered_bytes_per_flow(),
            MAX_FRAME_PAYLOAD_SIZE,
        )?;
        Ok(())
    }

    fn validate_pre_auth_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        reject_zero_limit("max_pre_auth_connections", self.max_pre_auth_connections())?;
        reject_semaphore_permit_limit("max_pre_auth_connections", self.max_pre_auth_connections())?;
        reject_usize_limit("max_pre_auth_connections", self.max_pre_auth_connections())?;
        reject_zero_limit("max_pre_auth_per_source", self.max_pre_auth_per_source())?;
        reject_large_limit(
            "max_pre_auth_per_source",
            self.max_pre_auth_per_source(),
            self.max_pre_auth_connections(),
        )?;
        reject_usize_limit("max_pre_auth_per_source", self.max_pre_auth_per_source())?;
        Ok(())
    }

    fn validate_quic_window_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        if let Some(stream_window) = self
            .limits
            .as_ref()
            .and_then(|l| l.quic_stream_receive_window)
        {
            reject_small_limit(
                "quic_stream_receive_window",
                stream_window,
                u64::from(crate::quic::MIN_QUIC_RECEIVE_WINDOW),
            )?;
            reject_large_limit(
                "quic_stream_receive_window",
                stream_window,
                u64::from(crate::quic::MAX_QUIC_RECEIVE_WINDOW),
            )?;
        }
        if let Some(conn_window) = self
            .limits
            .as_ref()
            .and_then(|l| l.quic_connection_receive_window)
        {
            reject_small_limit(
                "quic_connection_receive_window",
                conn_window,
                u64::from(crate::quic::MIN_QUIC_RECEIVE_WINDOW),
            )?;
            reject_large_limit(
                "quic_connection_receive_window",
                conn_window,
                u64::from(crate::quic::MAX_QUIC_RECEIVE_WINDOW),
            )?;
        }
        if self.quic_connection_receive_window() < self.quic_stream_receive_window() {
            return Err(
                "quic_connection_receive_window must be greater than or equal to quic_stream_receive_window"
                    .into(),
            );
        }
        Ok(())
    }

    fn validate_auth_rate_limits(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let rate_limit = self.auth_rate_limit_config();
        reject_large_limit(
            "auth_rate_limit_failures",
            u64::from(rate_limit.max_failures),
            100_000,
        )?;
        if rate_limit.max_failures > 0 {
            reject_zero_limit("auth_rate_limit_window_seconds", rate_limit.window_secs)?;
            reject_zero_limit("auth_rate_limit_ban_seconds", rate_limit.ban_secs)?;
        }
        reject_large_limit(
            "auth_rate_limit_window_seconds",
            rate_limit.window_secs,
            2_592_000,
        )?;
        reject_large_limit(
            "auth_rate_limit_ban_seconds",
            rate_limit.ban_secs,
            2_592_000,
        )?;
        reject_large_limit(
            "auth_rate_limit_global_failures",
            u64::from(rate_limit.global_failure_threshold),
            1_000_000,
        )?;
        // Each allowlist entry must parse as a CIDR (or bare IP) now, so a
        // typo cannot silently limit nothing.
        for entry in self.auth_rate_limit_allowlist() {
            if parse_allowlist_entry(&entry).is_none() {
                return Err(format!(
                    "auth_rate_limit_allowlist entry {entry:?} is not a valid CIDR or IP"
                )
                .into());
            }
        }
        Ok(())
    }

    /// Validates the `[stealth]` section, credential `short_id`s, and TLS
    /// certificate requirements.
    pub fn validate_stealth(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let Some(stealth) = &self.stealth else {
            if self.cert_path.trim().is_empty() || self.key_path.trim().is_empty() {
                return Err(
                    "cert_path and key_path are required when [stealth] is not configured".into(),
                );
            }
            return Ok(());
        };

        let mode = StealthServerMode::parse(&stealth.mode).ok_or_else(|| {
            format!(
                "invalid stealth.mode {:?}: expected \"own_cert\", \"pinned_self_signed\", or \"reality\"",
                stealth.mode
            )
        })?;
        if self.quic_listen.is_some() {
            return Err(
                "quic_listen cannot be combined with [stealth] on the same server; disable quic_listen when stealth is enabled"
                    .into(),
            );
        }
        if stealth.private_key_path.trim().is_empty() {
            return Err("stealth.private_key_path must not be empty".into());
        }
        if stealth.proxy_protocol_version().is_none() {
            return Err(
                format!("invalid stealth.xver {}: expected 0, 1, or 2", stealth.xver).into(),
            );
        }
        validate_stealth_fallback_dest(&stealth.fallback_dest)?;
        let max_fallback_connections = stealth.max_fallback_connections();
        reject_zero_limit("stealth.max_fallback_connections", max_fallback_connections)?;
        reject_semaphore_permit_limit(
            "stealth.max_fallback_connections",
            max_fallback_connections,
        )?;
        reject_usize_limit("stealth.max_fallback_connections", max_fallback_connections)?;
        if let Some(timeout_secs) = stealth.fallback_connect_timeout_seconds {
            reject_zero_limit("stealth.fallback_connect_timeout_seconds", timeout_secs)?;
            reject_large_limit("stealth.fallback_connect_timeout_seconds", timeout_secs, 60)?;
        }
        if let Some(idle_secs) = stealth.fallback_idle_timeout_seconds {
            reject_large_limit("stealth.fallback_idle_timeout_seconds", idle_secs, 86_400)?;
        }
        if let Some(names) = &stealth.server_names {
            validate_stealth_server_names(names)?;
        }
        validate_stealth_mode_specific_fields(mode, stealth)?;
        if let Some(cap) = stealth.replay_capacity {
            reject_small_limit("stealth.replay_capacity", cap as u64, 1)?;
            reject_large_limit(
                "stealth.replay_capacity",
                cap as u64,
                uk_stealth::MAX_REPLAY_CAPACITY as u64,
            )?;
        }
        if mode.requires_tls_cert()
            && (self.cert_path.trim().is_empty() || self.key_path.trim().is_empty())
        {
            return Err(format!(
                "cert_path and key_path are required when stealth.mode = {:?}",
                mode.as_str()
            )
            .into());
        }
        if self.credentials.is_empty() {
            return Err("[stealth] requires at least one configured credential".into());
        }
        let mut seen_short_ids = HashSet::new();
        for credential in &self.credentials {
            let Some(short_id_hex) = credential.short_id.as_deref() else {
                return Err(format!(
                    "credential {:?} must specify a 16-hex-character short_id when [stealth] is enabled",
                    credential.key_id
                )
                .into());
            };
            let short_id = uk_stealth::ShortId::from_hex(short_id_hex).map_err(|err| {
                format!(
                    "credential {:?} has invalid short_id: {err}",
                    credential.key_id
                )
            })?;
            if !seen_short_ids.insert(short_id) {
                return Err(format!(
                    "duplicate stealth short_id configured on credential {:?}",
                    credential.key_id
                )
                .into());
            }
        }

        self.warn_stealth_advisories(stealth);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn warn_stealth_advisories(&self, stealth: &StealthConfig) {
        // Advisory non-fatal hardening warnings (matching upstream REALITY guidance).
        if let Some(port) = extract_endpoint_port(&self.listen) {
            if port != 443 && port != 0 {
                warn!(
                    event = "server.stealth.non_443_port",
                    listen = %self.listen,
                    port = port,
                    "stealth mode listening on non-443 port increases DPI suspicion; prefer TCP port 443"
                );
            }
        }
        let is_uds_fallback =
            uk_stealth::parse_unix_fallback_path(&stealth.fallback_dest).is_some();
        let fallback_host = extract_endpoint_host(&stealth.fallback_dest);
        if !is_uds_fallback && is_high_risk_stealth_host(fallback_host) {
            warn!(
                event = "server.stealth.high_risk_target",
                field = "stealth.fallback_dest",
                host = fallback_host,
                "chosen stealth fallback target is high-risk under active censorship; \
                 prefer a neutral TLS 1.3 + HTTP/2 destination"
            );
        }
        if let Some(sni) = stealth.fallback_sni.as_deref() {
            if is_high_risk_stealth_host(sni) {
                warn!(
                    event = "server.stealth.high_risk_target",
                    field = "stealth.fallback_sni",
                    host = sni,
                    "chosen stealth fallback_sni is high-risk under active censorship; \
                     prefer a neutral TLS 1.3 + HTTP/2 destination"
                );
            }
        }
        let normalized_names = stealth.normalized_server_names();
        if normalized_names.is_empty() {
            warn!(
                event = "server.stealth.unrestricted_server_names",
                "stealth.server_names is omitted or empty; any ClientHello SNI with valid \
                 credentials will be admitted, weakening active-probing resistance; \
                 configure an explicit server_names allowlist matching your decoy/certificate"
            );
        }
        for name in normalized_names {
            if is_high_risk_stealth_host(&name) {
                warn!(
                    event = "server.stealth.high_risk_target",
                    field = "stealth.server_names",
                    host = %name,
                    "chosen stealth server_names entry is high-risk under active censorship; \
                     prefer a neutral TLS 1.3 + HTTP/2 destination"
                );
            }
        }
        let relay_limits = stealth.fallback_relay_limits();
        if let Some(upload) = relay_limits.upload {
            warn!(
                event = "server.stealth.fallback_rate_limit_enabled",
                direction = "upload",
                after_bytes = upload.after_bytes,
                bytes_per_sec = upload.bytes_per_sec,
                "stealth.limit_fallback_upload is enabled; throttling fallback traffic past \
                 after_bytes may create measurable throughput differences against direct decoy probes"
            );
        }
        if let Some(download) = relay_limits.download {
            warn!(
                event = "server.stealth.fallback_rate_limit_enabled",
                direction = "download",
                after_bytes = download.after_bytes,
                bytes_per_sec = download.bytes_per_sec,
                "stealth.limit_fallback_download is enabled; throttling fallback traffic past \
                 after_bytes may create measurable throughput differences against direct decoy probes"
            );
        }
        if !is_uds_fallback && is_ip_literal(fallback_host) {
            let has_domain_sni = stealth
                .fallback_sni
                .as_deref()
                .map(str::trim)
                .is_some_and(|sni| !sni.is_empty() && !is_ip_literal(sni));
            if !has_domain_sni {
                warn!(
                    event = "server.stealth.bare_ip_fallback_without_sni",
                    fallback_dest = %stealth.fallback_dest,
                    "stealth.fallback_dest uses a bare IP address without stealth.fallback_sni; \
                     probing will omit TLS SNI, which may fail or capture the wrong Server Flight \
                     on SNI-routed upstreams"
                );
            }
        }
        if self.relay_buffer_size() > crate::relay::context::RELAY_BUFFER_SIZE {
            warn!(
                event = "server.stealth.oversized_relay_buffer",
                relay_buffer_size = self.relay_buffer_size(),
                recommended_max = crate::relay::context::RELAY_BUFFER_SIZE,
                "limits.relay_buffer_size exceeds single TLS 1.3 record plaintext budget ({}); \
                 full reads in [stealth] mode may emit short trailing TLS records",
                crate::relay::context::RELAY_BUFFER_SIZE
            );
        }
        if stealth.xver > 0 && !is_uds_fallback && !is_loopback_fallback_host(fallback_host) {
            warn!(
                event = "server.stealth.proxy_protocol_non_local_fallback",
                xver = stealth.xver,
                fallback_dest = %stealth.fallback_dest,
                "stealth.xver > 0 forwards client source IPs via PROXY protocol to a non-local \
                 fallback_dest; privacy_log redacts server logs only and does not prevent remote \
                 fallback destinations from observing client IPs"
            );
        }
    }

    /// Configured authentication-failure rate-limit allowlist entries.
    pub fn auth_rate_limit_allowlist(&self) -> Vec<String> {
        self.limits
            .as_ref()
            .and_then(|limits| limits.auth_rate_limit_allowlist.clone())
            .unwrap_or_default()
    }

    /// The allowlist parsed into CIDRs; only valid after `validate_limits`.
    pub fn auth_rate_limit_allowlist_cidrs(&self) -> Vec<uk_policy::Cidr> {
        self.auth_rate_limit_allowlist()
            .iter()
            .filter_map(|entry| parse_allowlist_entry(entry))
            .collect()
    }

    /// Ensures the replay cache outlives the whole accepted timestamp window.
    ///
    /// Timestamps are checked at integer-second granularity over
    /// `now ± auth_skew_seconds`, so a monotonic cache that forgets an entry
    /// sooner than `2 * auth_skew_seconds + 1`
    /// ([`uk_stealth::min_replay_retention_seconds`]) can evict it up to 999ms
    /// before the freshness window actually closes.
    fn validate_replay_cache_covers_auth_skew(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let skew = self.auth_skew_seconds();
        let required_window = uk_stealth::min_replay_retention_seconds(skew);
        if self.replay_cache_window_seconds() < required_window {
            return Err(format!(
                "replay_cache_window_seconds ({}) must be at least 2 * auth_skew_seconds + 1 (auth_skew_seconds = {skew}, minimum = {required_window})",
                self.replay_cache_window_seconds()
            )
            .into());
        }
        Ok(())
    }

    /// Validates configured network endpoints without resolving DNS.
    pub fn validate_network_endpoints(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        validate_host_port_endpoint("listen", &self.listen)?;
        if let Some(listen) = &self.quic_listen {
            validate_host_port_endpoint("quic_listen", listen)?;
            listen
                .parse::<std::net::SocketAddr>()
                .map_err(|err| format!("invalid quic_listen address {listen}: {err}"))?;
        }
        if let Some(listen) = &self.observability_listen {
            // The probe endpoint is unauthenticated: wildcard binds are
            // rejected outright. Any specific non-loopback bind (such as a
            // container pod IP injected via Kubernetes Downward API `status.podIP`)
            // is accepted but logs an advisory warning so operators ensure the
            // listener remains on an internal network (protected by NetworkPolicy
            // and not exposed via public Services/LoadBalancers).
            match validate_observability_bind("observability_listen", listen)? {
                BindExposure::Loopback => {}
                BindExposure::NonLoopback => warn!(
                    event = "server.config.observability_non_loopback",
                    listen = listen.as_str(),
                    "observability_listen is bound to a non-loopback address; the /metrics \
                     and probe endpoints are unauthenticated. Binding to an internal pod IP \
                     (e.g. via Kubernetes Downward API status.podIP) is expected and safe on \
                     cluster-internal networks, but ensure this listener is not exposed to \
                     public ingress or LoadBalancer services"
                ),
            }
        }
        Ok(())
    }

    /// Validates local files that contain private material.
    pub fn validate_sensitive_paths(&self) -> Result<(), Box<dyn Error + Send + Sync>> {
        // Only private keys are checked: certificates are public handshake
        // material by design. In `stealth.mode = "reality"`, static TLS
        // `key_path` is optional and skipped when omitted.
        if !self.key_path.trim().is_empty() {
            validate_sensitive_file_permissions(Path::new(&self.key_path), "private key")?;
        }
        if let Some(stealth) = &self.stealth {
            validate_sensitive_file_permissions(
                Path::new(&stealth.private_key_path),
                "stealth private key",
            )?;
        }
        Ok(())
    }

    /// Allowed authentication timestamp skew in seconds.
    pub fn auth_skew_seconds(&self) -> u64 {
        self.auth_skew_seconds.unwrap_or(DEFAULT_AUTH_SKEW_SECONDS)
    }

    /// Configured pre-auth frame limit.
    pub fn max_pre_auth_bytes(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_pre_auth_bytes)
            .unwrap_or(4096)
    }

    /// Configured post-auth frame limit.
    pub fn max_frame_size(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_frame_size)
            .unwrap_or(65_536)
    }

    /// Configured maximum concurrent carrier sessions accepted by the server.
    pub fn max_sessions(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_sessions)
            .unwrap_or(1024)
    }

    /// Configured maximum concurrent unauthenticated TLS/auth handshakes.
    pub fn max_handshakes(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_handshakes)
            .unwrap_or_else(|| self.max_sessions())
    }

    /// Configured maximum concurrent unauthenticated connections across all sources.
    pub fn max_pre_auth_connections(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_pre_auth_connections)
            .unwrap_or(crate::admission::DEFAULT_MAX_PRE_AUTH_CONNECTIONS)
    }

    /// Configured maximum concurrent unauthenticated connections per source
    /// (IPv4 address or IPv6 `/64` prefix).
    pub fn max_pre_auth_per_source(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_pre_auth_per_source)
            .unwrap_or_else(|| {
                crate::admission::DEFAULT_MAX_PRE_AUTH_PER_SOURCE
                    .min(self.max_pre_auth_connections())
            })
    }

    /// Configured maximum concurrent TCP streams per authenticated session.
    pub fn max_streams(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_streams)
            .unwrap_or(64)
    }

    /// Maximum concurrent streams across all authenticated sessions.
    pub fn max_total_streams(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_total_streams)
            .unwrap_or(DEFAULT_MAX_TOTAL_STREAMS)
    }

    /// Maximum client-to-target bytes buffered across all authenticated sessions.
    pub fn max_total_buffered_bytes(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_total_buffered_bytes)
            .unwrap_or(DEFAULT_MAX_TOTAL_BUFFERED_BYTES)
    }

    /// Configured maximum concurrent UDP flows per authenticated session.
    /// Zero disables UDP relay.
    pub fn max_udp_flows(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_udp_flows)
            .unwrap_or_else(|| self.max_streams())
    }

    /// Configured maximum in-flight target socket dials per authenticated session.
    pub fn max_outbound_dials_per_session(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_outbound_dials_per_session)
            .unwrap_or(16)
    }

    /// Maximum queued client-to-target bytes across one authenticated session.
    pub fn max_buffered_bytes_per_session(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_buffered_bytes_per_session)
            .unwrap_or(MAX_FRAME_PAYLOAD_SIZE)
    }

    /// Configured idle timeout in seconds. Zero disables idle timeout.
    pub fn idle_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.idle_timeout_seconds)
            .unwrap_or(300)
    }

    /// Maximum queued client-to-target bytes per TCP flow.
    pub fn max_buffered_bytes_per_flow(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.max_buffered_bytes_per_flow)
            .unwrap_or(2_097_152)
    }

    /// TLS and authentication handshake timeout in seconds. Zero disables it.
    pub fn handshake_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.handshake_timeout_seconds)
            .unwrap_or(10)
    }

    /// DNS resolution and TCP dial timeout for target opens. Zero disables it.
    pub fn target_connect_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.target_connect_timeout_seconds)
            .unwrap_or(10)
    }

    /// TCP half-close drain timeout in seconds. Zero disables it.
    pub fn tcp_half_close_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.tcp_half_close_timeout_seconds)
            .unwrap_or(30)
    }

    /// Deadline for a single frame write to the client carrier. Zero disables it.
    ///
    /// Carrier writes are serialised behind one lock, so a client that stops
    /// reading would otherwise park the writer — and everything queued behind
    /// it — for the lifetime of the process, pinning the session slot.
    pub fn carrier_write_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.carrier_write_timeout_seconds)
            .unwrap_or(30)
    }

    /// TCP keepalive idle time in seconds for accepted carriers. Zero disables it.
    ///
    /// Detects a peer that disappeared without closing (power loss, a NAT that
    /// dropped the mapping). Such a session is otherwise only reclaimed at
    /// `idle_timeout_seconds`, which is far longer. QUIC carriers do not need
    /// this: quinn enforces its own transport idle timeout.
    pub fn tcp_keepalive_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.tcp_keepalive_seconds)
            .unwrap_or(60)
    }

    /// UDP flow idle timeout in seconds. Zero disables it.
    pub fn udp_flow_idle_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.udp_flow_idle_timeout_seconds)
            .unwrap_or(120)
    }

    /// Graceful listener shutdown timeout in seconds. Zero disables it.
    pub fn shutdown_timeout_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.shutdown_timeout_seconds)
            .unwrap_or(30)
    }

    /// Replay cache retention window in seconds.
    pub fn replay_cache_window_seconds(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.replay_cache_window_seconds)
            .unwrap_or(DEFAULT_REPLAY_CACHE_WINDOW_SECONDS)
    }

    /// Maximum accepted nonce pairs retained by the replay cache.
    pub fn replay_cache_max_entries(&self) -> u64 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.replay_cache_max_entries)
            .unwrap_or(DEFAULT_REPLAY_CACHE_MAX_ENTRIES as u64)
    }

    /// TCP relay chunk read buffer size in bytes (`TCP_DATA`).
    ///
    /// Default: 16364 (`MAX_PLAINTEXT_LEN - FrameHeader::MAX_ENCODED_LEN`).
    /// Outbound `UDP_DATA` stream-fallback datagrams are governed by the
    /// negotiated `max_frame_size`, not `relay_buffer_size`.
    pub fn relay_buffer_size(&self) -> usize {
        self.limits
            .as_ref()
            .and_then(|limits| limits.relay_buffer_size)
            .unwrap_or(crate::relay::context::RELAY_BUFFER_SIZE)
    }

    /// Rate limiting configuration for failed authentication attempts.
    pub fn auth_rate_limit_config(&self) -> AuthRateLimitConfig {
        let limits = self.limits.as_ref();
        let max_failures = limits.and_then(|l| l.auth_rate_limit_failures).unwrap_or(5);
        AuthRateLimitConfig {
            max_failures,
            window_secs: limits
                .and_then(|l| l.auth_rate_limit_window_seconds)
                .unwrap_or(60),
            ban_secs: limits
                .and_then(|l| l.auth_rate_limit_ban_seconds)
                .unwrap_or(300),
            // Distributed brute force has no single visible source, so the
            // governor's default threshold scales with the per-source one:
            // one attacker should never trip it, a botnet (≫10× one source)
            // must.
            global_failure_threshold: limits
                .and_then(|l| l.auth_rate_limit_global_failures)
                .unwrap_or(max_failures.saturating_mul(10)),
        }
    }

    /// Whether the stealth TLS 1.3 carrier (`[stealth]`) is enabled.
    pub const fn stealth_enabled(&self) -> bool {
        self.stealth.is_some()
    }

    /// Parsed stealth server mode when `[stealth]` is configured.
    pub fn stealth_mode(&self) -> Option<StealthServerMode> {
        self.stealth
            .as_ref()
            .and_then(|s| StealthServerMode::parse(&s.mode))
    }

    /// Returns `(ShortId, key_id_bytes)` pairs for all configured credentials
    /// when `[stealth]` is enabled. Live validity/status checks run per
    /// connection against the generation's `Credential` table.
    #[allow(clippy::type_complexity)]
    pub fn stealth_short_ids(
        &self,
    ) -> Result<Vec<(uk_stealth::ShortId, Vec<u8>)>, Box<dyn Error + Send + Sync>> {
        if self.stealth.is_none() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(self.credentials.len());
        for cred_cfg in &self.credentials {
            if let Some(hex) = cred_cfg.short_id.as_deref() {
                let short_id = uk_stealth::ShortId::from_hex(hex)?;
                out.push((short_id, cred_cfg.key_id.as_bytes().to_vec()));
            }
        }
        Ok(out)
    }

    /// Loads the configured stealth X25519 private key from disk (scrubbed on drop).
    pub fn load_stealth_private_key(
        &self,
    ) -> Result<Option<uk_stealth::StealthPrivateKey>, Box<dyn Error + Send + Sync>> {
        let Some(stealth) = &self.stealth else {
            return Ok(None);
        };
        let text =
            read_sensitive_string(Path::new(&stealth.private_key_path), "stealth private key")?;
        let key = uk_stealth::StealthPrivateKey::from_hex(&text).map_err(|err| {
            format!(
                "invalid stealth private key {}: {err}",
                stealth.private_key_path
            )
        })?;
        Ok(Some(key))
    }

    /// Whether server logs redact peer IPs (per-process salted hash tag) and
    /// omit relayed target destinations. Defaults to `true`.
    pub fn privacy_log(&self) -> bool {
        self.privacy_log.unwrap_or(true)
    }

    /// QUIC stream receive window in bytes.
    pub fn quic_stream_receive_window(&self) -> u32 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.quic_stream_receive_window)
            .map_or(crate::quic::DEFAULT_QUIC_STREAM_RECEIVE_WINDOW, |w| {
                w as u32
            })
    }

    /// QUIC connection receive window in bytes.
    pub fn quic_connection_receive_window(&self) -> u32 {
        self.limits
            .as_ref()
            .and_then(|limits| limits.quic_connection_receive_window)
            .map_or(crate::quic::DEFAULT_QUIC_CONNECTION_RECEIVE_WINDOW, |w| {
                w as u32
            })
    }

    fn resolve_paths(&mut self, base_dir: &Path) {
        if !self.cert_path.trim().is_empty() {
            self.cert_path = resolve_config_relative_path(base_dir, &self.cert_path);
        }
        if !self.key_path.trim().is_empty() {
            self.key_path = resolve_config_relative_path(base_dir, &self.key_path);
        }
        self.policy_path = self
            .policy_path
            .as_deref()
            .map(|path| resolve_config_relative_path(base_dir, path));
        if let Some(stealth) = &mut self.stealth {
            if !stealth.private_key_path.trim().is_empty() {
                stealth.private_key_path =
                    resolve_config_relative_path(base_dir, &stealth.private_key_path);
            }
            if let Some(ca_path) = &mut stealth.fallback_ca_cert_path {
                if !ca_path.trim().is_empty() {
                    *ca_path = resolve_config_relative_path(base_dir, ca_path);
                }
            }
        }
    }
}

fn parse_allowlist_entry(entry: &str) -> Option<uk_policy::Cidr> {
    if let Ok(cidr) = entry.parse::<uk_policy::Cidr>() {
        return Some(cidr);
    }
    match entry.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => uk_policy::Cidr::new_v4(ip, 32).ok(),
        Ok(std::net::IpAddr::V6(ip)) => uk_policy::Cidr::new_v6(ip, 128).ok(),
        Err(_) => None,
    }
}

fn reject_zero_limit(name: &str, value: u64) -> Result<(), Box<dyn Error + Send + Sync>> {
    if value == 0 {
        Err(format!("{name} must be greater than zero").into())
    } else {
        Ok(())
    }
}

fn reject_small_limit(
    name: &str,
    value: u64,
    minimum: u64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if value < minimum {
        Err(format!("{name} must be at least {minimum}").into())
    } else {
        Ok(())
    }
}

fn reject_large_limit(
    name: &str,
    value: u64,
    maximum: u64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if value > maximum {
        Err(format!("{name} must be at most {maximum}").into())
    } else {
        Ok(())
    }
}

fn reject_semaphore_permit_limit(
    name: &str,
    value: u64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    reject_large_limit(name, value, Semaphore::MAX_PERMITS as u64)
}

fn reject_usize_limit(name: &str, value: u64) -> Result<(), Box<dyn Error + Send + Sync>> {
    usize::try_from(value)
        .map(|_| ())
        .map_err(|_| format!("{name} is too large for this platform").into())
}

fn extract_endpoint_host(endpoint: &str) -> &str {
    if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split(']').next().unwrap_or(endpoint)
    } else if let Some((host, _)) = endpoint.rsplit_once(':') {
        host
    } else {
        endpoint
    }
}

fn extract_endpoint_port(endpoint: &str) -> Option<u16> {
    let (_, port_str) = endpoint.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

fn validate_stealth_mode_specific_fields(
    mode: StealthServerMode,
    stealth: &StealthConfig,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if mode == StealthServerMode::OwnCert {
        if stealth.normalized_server_names().is_empty() {
            return Err("stealth.server_names must be non-empty in own_cert mode".into());
        }
        if let Some(ca_path) = &stealth.fallback_ca_cert_path {
            if ca_path.trim().is_empty() {
                return Err("stealth.fallback_ca_cert_path must not be empty when set".into());
            }
        }
        if let Some(pins) = &stealth.fallback_pinned_cert_sha256 {
            if pins.is_empty() {
                return Err(
                    "stealth.fallback_pinned_cert_sha256 must not be empty when set".into(),
                );
            }
            let _ = stealth.parsed_fallback_pinned_cert_sha256()?;
        }
        if let Some(ttl_secs) = stealth.fallback_verification_ttl_seconds {
            reject_small_limit(
                "stealth.fallback_verification_ttl_seconds",
                ttl_secs,
                MIN_FALLBACK_VERIFICATION_TTL_SECONDS,
            )?;
            reject_large_limit(
                "stealth.fallback_verification_ttl_seconds",
                ttl_secs,
                MAX_FALLBACK_VERIFICATION_TTL_SECONDS,
            )?;
        }
    } else {
        if stealth.fallback_ca_cert_path.is_some() {
            return Err(format!(
                "stealth.fallback_ca_cert_path is only supported when stealth.mode = \"own_cert\" (got {:?})",
                mode.as_str()
            )
            .into());
        }
        if stealth.fallback_pinned_cert_sha256.is_some() {
            return Err(format!(
                "stealth.fallback_pinned_cert_sha256 is only supported when stealth.mode = \"own_cert\" (got {:?})",
                mode.as_str()
            )
            .into());
        }
        if stealth.fallback_verification_ttl_seconds.is_some() {
            return Err(format!(
                "stealth.fallback_verification_ttl_seconds is only supported when stealth.mode = \"own_cert\" (got {:?})",
                mode.as_str()
            )
            .into());
        }
    }
    Ok(())
}

fn validate_stealth_server_names(names: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
    if names.len() > MAX_STEALTH_SERVER_NAMES {
        return Err(format!(
            "stealth.server_names has {} entries, which exceeds the maximum of {MAX_STEALTH_SERVER_NAMES}",
            names.len()
        )
        .into());
    }
    for name in names {
        let trimmed = name.trim();
        let valid_labels = !trimmed.is_empty()
            && trimmed.len() <= 253
            && !trimmed.starts_with('.')
            && !trimmed.ends_with('.')
            && !is_ip_literal(trimmed)
            && trimmed.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            && matches!(
                rustls_pki_types::ServerName::try_from(trimmed),
                Ok(rustls_pki_types::ServerName::DnsName(_))
            );
        if !valid_labels {
            return Err(format!(
                "invalid stealth.server_names entry {name:?}: expected valid DNS hostname (IP literals are rejected)"
            )
            .into());
        }
    }
    Ok(())
}

fn validate_stealth_fallback_dest(dest: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
    if let Some(uds_path) = uk_stealth::parse_unix_fallback_path(dest) {
        #[cfg(not(unix))]
        {
            let _ = uds_path;
            return Err(
                "Unix domain socket stealth.fallback_dest is only supported on Unix platforms"
                    .into(),
            );
        }
        #[cfg(unix)]
        {
            if uds_path.trim().is_empty()
                || uds_path.bytes().any(|b| b == 0 || b.is_ascii_control())
            {
                return Err("stealth.fallback_dest has an invalid Unix domain socket path".into());
            }
            return Ok(());
        }
    }
    validate_host_port_endpoint("stealth.fallback_dest", dest)?;
    Ok(())
}

fn is_ip_literal(host: &str) -> bool {
    let trimmed = host.trim();
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unwrapped
        .split_once('%')
        .map_or(unwrapped, |(addr, _)| addr);
    without_zone.parse::<std::net::IpAddr>().is_ok()
}

fn is_loopback_fallback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unwrapped
        .split_once('%')
        .map_or(unwrapped, |(addr, _)| addr);
    if without_zone
        .trim_end_matches('.')
        .eq_ignore_ascii_case("localhost")
    {
        return true;
    }
    match without_zone.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// Returns `true` when `host` matches domains known to be high-risk decoy
/// targets under active DPI / censorship (`.cn`, `.ru`, `.ir`, Apple, iCloud,
/// Microsoft).
pub(crate) fn is_high_risk_stealth_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let tld = normalized.rsplit('.').next().unwrap_or("");
    matches!(tld, "cn" | "ru" | "ir")
        || normalized.contains("apple")
        || normalized.contains("icloud")
        || normalized.contains("microsoft")
}

/// Optional post-allowance bandwidth limit for one direction of transparent
/// stealth fallback traffic (`[stealth.limit_fallback_upload]` or
/// `[stealth.limit_fallback_download]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FallbackLimitConfig {
    /// Unthrottled allowance in bytes before rate limiting engages (default 0).
    pub after_bytes: Option<u64>,
    /// Sustained throughput ceiling in bytes/sec after `after_bytes` (`0` = unlimited).
    pub bytes_per_sec: Option<u64>,
    /// Maximum token-bucket burst size in bytes (`0` defaults to `max(bytes_per_sec, 16384)`).
    pub burst_bytes: Option<u64>,
}

impl FallbackLimitConfig {
    /// Converts this config into a `uk_stealth` per-direction limit (`None`
    /// when `bytes_per_sec` is omitted or `0`).
    pub fn to_stealth_limit(&self) -> Option<uk_stealth::FallbackDirectionLimit> {
        let bytes_per_sec = self.bytes_per_sec.unwrap_or(0);
        if bytes_per_sec == 0 {
            return None;
        }
        Some(uk_stealth::FallbackDirectionLimit {
            after_bytes: self.after_bytes.unwrap_or(0),
            bytes_per_sec,
            burst_bytes: self.burst_bytes.unwrap_or(0),
        })
    }
}

/// Server stealth TLS 1.3 configuration (`[stealth]`).
///
/// `server_names`, `fallback_ca_cert_path`, `fallback_pinned_cert_sha256`,
/// `limit_fallback_upload`, and `limit_fallback_download` hot-reload atomically
/// on `SIGHUP` alongside per-credential `short_id`s and TLS certificates; all
/// other `[stealth]` fields require a restart.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StealthConfig {
    /// Stealth certificate mode: `"own_cert"`, `"pinned_self_signed"`, or `"reality"`.
    pub mode: String,
    /// Path to server long-term X25519 private key file (64 hex chars, `0600`).
    pub private_key_path: String,
    /// Transparent TCP or Unix domain socket fallback destination
    /// (`"host:port"`, `"unix:///path"`, `"unix:/path"`, or `"/path"`).
    pub fallback_dest: String,
    /// Optional SNI used when probing `fallback_dest` to align RFC 8446 §5.4
    /// Server Flight padding (defaults to host portion of `fallback_dest`).
    pub fallback_sni: Option<String>,
    /// Connect timeout when forwarding probes to `fallback_dest` in seconds (default 5).
    pub fallback_connect_timeout_seconds: Option<u64>,
    /// Maximum active `ClientHello` replay tags retained in memory (default 65536).
    pub replay_capacity: Option<usize>,
    /// SNI allowlist (`ClientHello` `server_name` values admitted for stealth
    /// handshakes, matched case-insensitively). Required and non-empty (DNS
    /// hostnames only) in `own_cert` mode.
    #[serde(default)]
    pub server_names: Option<Vec<String>>,
    /// Per-direction idle timeout in seconds for transparent fallback
    /// connections (default 60; `0` disables).
    #[serde(default)]
    pub fallback_idle_timeout_seconds: Option<u64>,
    /// Optional upload (client -> `fallback_dest`) post-allowance rate limit.
    #[serde(default)]
    pub limit_fallback_upload: Option<FallbackLimitConfig>,
    /// Optional download (`fallback_dest` -> client) post-allowance rate limit.
    #[serde(default)]
    pub limit_fallback_download: Option<FallbackLimitConfig>,
    /// Outbound HAProxy PROXY protocol version (`0` = disabled, `1` = v1, `2` = v2)
    /// prepended when probing or relaying transparent fallback connections.
    #[serde(default)]
    pub xver: u8,
    /// Maximum concurrent transparent fallback connections across all sources
    /// (default 1024).
    #[serde(default)]
    pub max_fallback_connections: Option<u64>,
    /// Optional PEM CA certificate bundle path used to authenticate
    /// `fallback_dest` in `own_cert` mode (defaults to bundled `webpki-roots`).
    /// Hot-reloads atomically on `SIGHUP`.
    #[serde(default)]
    pub fallback_ca_cert_path: Option<String>,
    /// Optional leaf certificate DER SHA-256 pins (OR-matched in constant time)
    /// required when authenticating `fallback_dest` in `own_cert` mode.
    /// Hot-reloads atomically on `SIGHUP`.
    #[serde(default)]
    pub fallback_pinned_cert_sha256: Option<Vec<String>>,
    /// Maximum lifetime in seconds of verified `own_cert` fallback identity
    /// evidence before re-verification is required (default 900, range `5..=3600`).
    #[serde(default)]
    pub fallback_verification_ttl_seconds: Option<u64>,
}

impl StealthConfig {
    /// Fallback connect timeout duration (defaults to 5 seconds).
    pub fn fallback_connect_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.fallback_connect_timeout_seconds.unwrap_or(5))
    }

    /// Maximum active replay entries retained (defaults to 65536).
    pub fn replay_capacity(&self) -> usize {
        self.replay_capacity
            .unwrap_or(uk_stealth::DEFAULT_REPLAY_CAPACITY)
    }

    /// Configured outbound PROXY protocol version (`None` if invalid).
    pub fn proxy_protocol_version(&self) -> Option<uk_stealth::ProxyProtocolVersion> {
        uk_stealth::ProxyProtocolVersion::from_xver(self.xver)
    }

    /// Maximum concurrent transparent fallback connections (default 1024).
    pub fn max_fallback_connections(&self) -> u64 {
        self.max_fallback_connections
            .unwrap_or(DEFAULT_MAX_FALLBACK_CONNECTIONS)
    }

    /// Effective per-direction fallback idle timeout (`None` if disabled via `0`).
    pub fn fallback_idle_timeout(&self) -> Option<std::time::Duration> {
        match self.fallback_idle_timeout_seconds {
            None => Some(uk_stealth::DEFAULT_FALLBACK_IDLE_TIMEOUT),
            Some(0) => None,
            Some(secs) => Some(std::time::Duration::from_secs(secs)),
        }
    }

    /// Lowercased `server_names` allowlist entries (empty if unrestricted).
    pub fn normalized_server_names(&self) -> Vec<String> {
        self.server_names
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Builds `uk_stealth::FallbackRelayLimits` from idle timeout and
    /// optional upload/download bandwidth limits.
    pub fn fallback_relay_limits(&self) -> uk_stealth::FallbackRelayLimits {
        uk_stealth::FallbackRelayLimits {
            idle_timeout: self.fallback_idle_timeout(),
            upload: self
                .limit_fallback_upload
                .as_ref()
                .and_then(FallbackLimitConfig::to_stealth_limit),
            download: self
                .limit_fallback_download
                .as_ref()
                .and_then(FallbackLimitConfig::to_stealth_limit),
        }
    }

    /// Configured `own_cert` fallback identity verification TTL (defaults to 900 seconds).
    pub fn fallback_verification_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.fallback_verification_ttl_seconds
                .unwrap_or(DEFAULT_FALLBACK_VERIFICATION_TTL_SECONDS),
        )
    }

    /// Parses any configured `stealth.fallback_pinned_cert_sha256` digests.
    pub fn parsed_fallback_pinned_cert_sha256(
        &self,
    ) -> Result<Vec<uk_stealth::CertSha256>, Box<dyn Error + Send + Sync>> {
        let Some(pins) = &self.fallback_pinned_cert_sha256 else {
            return Ok(Vec::new());
        };
        let mut parsed = Vec::with_capacity(pins.len());
        for raw in pins {
            let pin = uk_stealth::CertSha256::parse(raw).map_err(|err| {
                format!("invalid stealth.fallback_pinned_cert_sha256 entry {raw:?}: {err}")
            })?;
            parsed.push(pin);
        }
        Ok(parsed)
    }
}

/// Server resource limits.
#[derive(Debug, Clone, Default, Deserialize)]
#[allow(clippy::struct_field_names)]
#[serde(deny_unknown_fields)]
pub struct LimitConfig {
    /// Maximum pre-authentication frame payload.
    pub max_pre_auth_bytes: Option<u64>,
    /// Maximum post-authentication frame payload.
    pub max_frame_size: Option<u64>,
    /// Maximum concurrent carrier sessions accepted by the server.
    pub max_sessions: Option<u64>,
    /// Maximum concurrent unauthenticated TLS/auth handshakes.
    pub max_handshakes: Option<u64>,
    /// Maximum concurrent unauthenticated connections across all sources before handshake admission. Default: 256.
    pub max_pre_auth_connections: Option<u64>,
    /// Maximum concurrent unauthenticated connections per source (IPv4 address or IPv6 /64 prefix). Default: 32 (clamped to max_pre_auth_connections).
    pub max_pre_auth_per_source: Option<u64>,
    /// Maximum concurrent TCP streams per authenticated session.
    pub max_streams: Option<u64>,
    /// Maximum concurrent UDP flows per authenticated session. Zero disables UDP relay.
    pub max_udp_flows: Option<u64>,
    /// Maximum in-flight target socket dials per authenticated session.
    pub max_outbound_dials_per_session: Option<u64>,
    /// Maximum queued client-to-target bytes across one authenticated session.
    pub max_buffered_bytes_per_session: Option<u64>,
    /// Idle timeout for authenticated relay sessions in seconds.
    pub idle_timeout_seconds: Option<u64>,
    /// Maximum queued client-to-target bytes per TCP flow.
    pub max_buffered_bytes_per_flow: Option<u64>,
    /// Maximum concurrent streams across all authenticated sessions.
    pub max_total_streams: Option<u64>,
    /// Maximum queued client-to-target bytes across all authenticated sessions.
    pub max_total_buffered_bytes: Option<u64>,
    /// TLS and authentication handshake timeout in seconds.
    pub handshake_timeout_seconds: Option<u64>,
    /// DNS resolution and TCP dial timeout for target opens.
    pub target_connect_timeout_seconds: Option<u64>,
    /// TCP half-close drain timeout in seconds.
    pub tcp_half_close_timeout_seconds: Option<u64>,
    /// Deadline for a single frame write to the client carrier.
    pub carrier_write_timeout_seconds: Option<u64>,
    /// TCP keepalive idle time in seconds for accepted carriers.
    pub tcp_keepalive_seconds: Option<u64>,
    /// UDP flow idle timeout in seconds.
    pub udp_flow_idle_timeout_seconds: Option<u64>,
    /// Graceful listener shutdown timeout in seconds.
    pub shutdown_timeout_seconds: Option<u64>,
    /// Replay cache retention window in seconds.
    pub replay_cache_window_seconds: Option<u64>,
    /// Maximum accepted nonce pairs retained by the replay cache.
    pub replay_cache_max_entries: Option<u64>,
    /// TCP relay chunk read buffer size in bytes (`TCP_DATA`). Default: 16364
    /// (`MAX_PLAINTEXT_LEN - FrameHeader::MAX_ENCODED_LEN`). Outbound `UDP_DATA`
    /// stream-fallback datagrams use the negotiated `max_frame_size`.
    pub relay_buffer_size: Option<usize>,
    /// Maximum authentication failures from an IP within the window before temporary ban.
    pub auth_rate_limit_failures: Option<u32>,
    /// Time window for accumulating authentication failures in seconds.
    pub auth_rate_limit_window_seconds: Option<u64>,
    /// Ban duration in seconds when auth_rate_limit_failures is exceeded.
    pub auth_rate_limit_ban_seconds: Option<u64>,
    /// Cross-source failure count within the window that engages the global
    /// governor's enhanced mode (distributed brute-force defense). `0`
    /// disables the governor. Default: 10 × auth_rate_limit_failures.
    pub auth_rate_limit_global_failures: Option<u32>,
    /// Networks (CIDR or bare IP strings) exempt from authentication failure
    /// rate limiting, e.g. a shared NAT egress. Empty by default; changing it
    /// requires a restart.
    pub auth_rate_limit_allowlist: Option<Vec<String>>,
    /// QUIC stream receive window in bytes. Default: 1 MiB (1048576). Range: 64 KiB .. 16 MiB.
    pub quic_stream_receive_window: Option<u64>,
    /// QUIC connection receive window in bytes. Default: 1 MiB (1048576). Range: 64 KiB .. 16 MiB.
    pub quic_connection_receive_window: Option<u64>,
}

/// One configured credential.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// Opaque key id.
    pub key_id: String,
    /// Shared secret. v0.1 treats this as UTF-8 bytes.
    pub secret: String,
    /// 16-hex-character (8-byte) stealth admission `short_id`. Required and
    /// unique per credential when `[stealth]` is enabled.
    pub short_id: Option<String>,
    /// Credential status.
    pub status: Option<String>,
    /// Optional not-before unix time.
    pub not_before: Option<u64>,
    /// Optional not-after unix time.
    pub not_after: Option<u64>,
    /// Optional policy group.
    pub policy_group: Option<String>,
}

impl fmt::Debug for CredentialConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialConfig")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .field("short_id", &self.short_id.as_ref().map(|_| "<redacted>"))
            .field("status", &self.status)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .field("policy_group", &self.policy_group)
            .finish()
    }
}

impl CredentialConfig {
    pub(crate) fn zeroize_secret(&mut self) {
        self.secret.zeroize();
        if let Some(short_id) = self.short_id.as_mut() {
            short_id.zeroize();
        }
    }

    fn to_credential(&self) -> Result<Credential, AuthError> {
        let status_text = self.status.as_deref().unwrap_or("active");
        let status = match status_text {
            "active" => CredentialStatus::Active,
            "disabled" => CredentialStatus::Disabled,
            "retired" => CredentialStatus::Retired,
            _ => return Err(AuthError::InvalidCredentialStatus),
        };
        if self
            .policy_group
            .as_deref()
            .is_some_and(invalid_policy_group)
        {
            return Err(AuthError::InvalidCredentialPolicyGroup);
        }
        if self
            .not_before
            .zip(self.not_after)
            .is_some_and(|(not_before, not_after)| not_before > not_after)
        {
            return Err(AuthError::InvalidCredentialValidityWindow);
        }
        warn_on_low_secret_diversity(self.secret.as_bytes());
        let mut credential = Credential::active(self.key_id.as_bytes(), self.secret.as_bytes())?;
        credential.status = status;
        credential.not_before = self.not_before;
        credential.not_after = self.not_after;
        credential.policy_group.clone_from(&self.policy_group);
        Ok(credential)
    }
}

impl Drop for CredentialConfig {
    fn drop(&mut self) {
        self.zeroize_secret();
    }
}

fn invalid_policy_group(group: &str) -> bool {
    group.is_empty() || group.bytes().any(|byte| byte.is_ascii_control())
}

#[cfg(unix)]
fn open_validated_file(
    path: &Path,
    label: &str,
    forbidden_mode_bits: u32,
    mode_violation_detail: &str,
) -> Result<fs::File, Box<dyn Error + Send + Sync>> {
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
    if mode & forbidden_mode_bits != 0 {
        return Err(format!("{label} {} {mode_violation_detail}", path.display()).into());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_validated_file(
    path: &Path,
    label: &str,
    _forbidden_mode_bits: u32,
    _mode_violation_detail: &str,
) -> Result<fs::File, Box<dyn Error + Send + Sync>> {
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

/// Opens, validates (`0o077 == 0`, regular file, FD identity match), and reads
/// sensitive file bytes from a single file descriptor into a zeroizing buffer.
pub(crate) fn read_sensitive_bytes(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error + Send + Sync>> {
    let file = open_validated_file(
        path,
        label,
        0o077,
        "must not be accessible by group or other users",
    )?;
    let mut buf = Zeroizing::new(Vec::new());
    let max = uk_proto::local_file::MAX_INPUT_BYTES;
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

/// Opens, validates (`0o022 == 0`, regular file, FD identity match), and reads
/// owner-only-writable file bytes from a single file descriptor into a
/// zeroizing buffer, rejecting files exceeding `max_bytes`.
///
/// Unlike [`read_sensitive_bytes`] this does not require the file to be secret;
/// policy files and CA trust roots hold no private key material and are
/// commonly world-readable but root-owned. What matters is integrity, so group
/// and other *write* bits and symlinks are refused on the opened file handle.
pub(crate) fn read_owner_only_writable_bytes(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error + Send + Sync>> {
    let file = open_validated_file(
        path,
        label,
        0o022,
        "must not be writable by group or other users",
    )?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("failed to read {label} metadata {}: {err}", path.display()))?;
    if fmeta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )
        .into());
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed to read {label} {}: {err}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )
        .into());
    }
    Ok(buf)
}

fn read_owner_only_writable_string(
    path: &Path,
    label: &str,
) -> Result<String, Box<dyn Error + Send + Sync>> {
    let mut bytes =
        read_owner_only_writable_bytes(path, label, uk_proto::local_file::MAX_INPUT_BYTES)?;
    String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|_| format!("invalid UTF-8 in {label}").into())
}

fn validate_sensitive_file_permissions(
    path: &Path,
    label: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let _file = open_validated_file(
        path,
        label,
        0o077,
        "must not be accessible by group or other users",
    )?;
    Ok(())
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

    fn minimal_config() -> ServerConfig {
        ServerConfig {
            listen: "127.0.0.1:0".to_owned(),
            quic_listen: None,
            observability_listen: None,
            cert_path: "cert.pem".to_owned(),
            key_path: "key.pem".to_owned(),
            auth_skew_seconds: None,
            limits: None,
            policy_path: None,
            credentials: Vec::new(),
            stealth: None,
            privacy_log: None,
        }
    }

    #[cfg(unix)]
    const VALID_POLICY_TOML: &str = r#"
[[rules]]
action = "allow"
domain = "example.com"
port_start = 443
port_end = 443
"#;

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
            "uk-server-{label}-test-{}-{now}-{path_id}.{extension}",
            std::process::id(),
        ))
    }

    #[cfg(unix)]
    fn write_temp_file(
        label: &str,
        extension: &str,
        contents: &str,
        mode: u32,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_path(label, extension);
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[cfg(unix)]
    fn write_temp_server_config(mode: u32) -> std::path::PathBuf {
        write_temp_file(
            "config",
            "toml",
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
            mode,
        )
    }

    #[cfg(unix)]
    #[test]
    fn load_accepts_owner_only_config_file() {
        let path = write_temp_server_config(0o600);

        let result = ServerConfig::load(&path);
        let _ = fs::remove_file(&path);

        assert!(result.is_ok());
    }

    #[test]
    fn config_file_buffer_is_scrubbed_after_parsing() {
        // `load` reads the file into this wrapper: the parse borrows it and the
        // wrapper scrubs the cleartext on drop. Freed heap cannot be inspected
        // from safe Rust, so this pins the mechanism rather than the aftermath.
        let mut text = Zeroizing::new(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#
            .to_owned(),
        );

        let config: ServerConfig = toml::from_str(&text).unwrap();
        assert_eq!(config.credentials().unwrap().len(), 1);

        text.zeroize();

        assert!(text.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn load_resolves_file_paths_relative_to_config_file() {
        let path = write_temp_file(
            "config-with-policy",
            "toml",
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
policy_path = "policy.toml"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
            0o600,
        );
        let base_dir = path.parent().unwrap();
        let expected_cert_path = base_dir.join("cert.pem").to_string_lossy().into_owned();
        let expected_key_path = base_dir.join("key.pem").to_string_lossy().into_owned();
        let expected_policy_path = base_dir.join("policy.toml").to_string_lossy().into_owned();

        let config = ServerConfig::load(&path).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(config.cert_path, expected_cert_path);
        assert_eq!(config.key_path, expected_key_path);
        assert_eq!(
            config.policy_path.as_deref(),
            Some(expected_policy_path.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn missing_config_file_error_includes_path() {
        let path = temp_path("missing-config", "toml");
        let path_text = path.to_string_lossy().into_owned();

        let error = ServerConfig::load(&path).unwrap_err().to_string();

        assert!(error.contains(&path_text));
    }

    #[cfg(unix)]
    #[test]
    fn invalid_config_toml_error_includes_path() {
        let path = write_temp_file("invalid-config", "toml", "not = [valid", 0o600);
        let path_text = path.to_string_lossy().into_owned();

        let error = ServerConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains(&path_text));
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_group_readable_config_file() {
        let path = write_temp_server_config(0o644);
        let path_text = path.to_string_lossy().into_owned();

        let error = ServerConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains("server config"));
        assert!(error.contains(&path_text));
        assert!(error.contains("group or other"));
    }

    #[cfg(unix)]
    #[test]
    fn validates_owner_only_private_key_file() {
        let path = write_temp_file("key", "pem", "private key", 0o600);
        let mut config = minimal_config();
        config.key_path = path.to_string_lossy().into_owned();

        let result = config.validate_sensitive_paths();
        let _ = fs::remove_file(&path);

        assert!(result.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_private_key_file() {
        let path = write_temp_file("key", "pem", "private key", 0o644);
        let path_text = path.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.key_path = path.to_string_lossy().into_owned();

        let error = config.validate_sensitive_paths().unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains("private key"));
        assert!(error.contains(&path_text));
        assert!(error.contains("group or other"));
    }

    #[test]
    fn defaults_auth_skew() {
        assert_eq!(
            minimal_config().auth_skew_seconds(),
            DEFAULT_AUTH_SKEW_SECONDS
        );
    }

    #[test]
    fn parses_auth_skew() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
auth_skew_seconds = 45
credentials = []
"#,
        )
        .unwrap();

        assert_eq!(config.auth_skew_seconds(), 45);
    }

    #[test]
    fn parses_observability_listener() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:9443"
observability_listen = "127.0.0.1:9090"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []
"#,
        )
        .unwrap();

        assert_eq!(
            config.observability_listen.as_deref(),
            Some("127.0.0.1:9090")
        );
        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn rejects_invalid_observability_listener() {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:9443".to_owned();
        config.observability_listen = Some("127.0.0.1".to_owned());

        let error = config.validate_network_endpoints().unwrap_err().to_string();

        assert!(error.contains("observability_listen"));
    }

    #[test]
    fn rejects_wildcard_observability_listener() {
        for wildcard in ["0.0.0.0:9090", "[::]:9090"] {
            let mut config = minimal_config();
            config.listen = "127.0.0.1:9443".to_owned();
            config.observability_listen = Some(wildcard.to_owned());

            let error = config.validate_network_endpoints().unwrap_err().to_string();

            assert!(
                error.contains("observability_listen") && error.contains("wildcard"),
                "unexpected error for {wildcard}: {error}"
            );
        }
    }

    #[test]
    fn warns_but_accepts_non_loopback_observability_listener() {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:9443".to_owned();
        config.observability_listen = Some("10.0.0.5:9090".to_owned());

        // Accepted (internal cluster networks are legitimate), but the
        // operator gets a warning via tracing.
        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn defaults_idle_timeout() {
        assert_eq!(minimal_config().idle_timeout_seconds(), 300);
    }

    #[test]
    fn parses_idle_timeout_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
idle_timeout_seconds = 42
"#,
        )
        .unwrap();

        assert_eq!(config.idle_timeout_seconds(), 42);
    }

    #[test]
    fn defaults_buffered_bytes_per_flow_limit() {
        assert_eq!(minimal_config().max_buffered_bytes_per_flow(), 2_097_152);
    }

    #[test]
    fn defaults_udp_flow_limit_to_stream_limit() {
        assert_eq!(
            minimal_config().max_udp_flows(),
            minimal_config().max_streams()
        );
    }

    #[test]
    fn parses_udp_flow_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_streams = 8
max_udp_flows = 3
"#,
        )
        .unwrap();

        assert_eq!(config.max_udp_flows(), 3);
    }

    #[test]
    fn accepts_zero_udp_flow_limit_to_disable_udp() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_udp_flows = 0
"#,
        )
        .unwrap();

        assert_eq!(config.max_udp_flows(), 0);
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn rejects_udp_flow_limit_above_stream_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_streams = 2
max_udp_flows = 3
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn defaults_buffered_bytes_per_session_limit() {
        assert_eq!(
            minimal_config().max_buffered_bytes_per_session(),
            MAX_FRAME_PAYLOAD_SIZE
        );
    }

    #[test]
    fn accepts_default_limits() {
        assert!(minimal_config().validate_limits().is_ok());
    }

    #[test]
    fn rejects_invalid_auth_rate_limit_allowlist_entries() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            auth_rate_limit_allowlist: Some(vec![
                "198.51.100.0/24".to_owned(),
                "not-a-cidr".to_owned(),
            ]),
            ..LimitConfig::default()
        });
        let err = config.validate_limits().unwrap_err();
        assert!(err.to_string().contains("not-a-cidr"), "got: {err}");
    }

    #[test]
    fn accepts_valid_auth_rate_limit_allowlist() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            auth_rate_limit_allowlist: Some(vec![
                "198.51.100.0/24".to_owned(),
                "2001:db8::/32".to_owned(),
                "203.0.113.7".to_owned(),
            ]),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_ok());
        assert_eq!(config.auth_rate_limit_allowlist_cidrs().len(), 3);
    }

    #[test]
    fn rejects_protocol_limit_above_wire_cap() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_streams: Some(MAX_NEGOTIATED_FLOWS + 1),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_streams: Some(MAX_NEGOTIATED_FLOWS),
            max_udp_flows: Some(MAX_NEGOTIATED_FLOWS + 1),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_idle_timeout_above_wire_cap() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            idle_timeout_seconds: Some(MAX_NEGOTIATED_IDLE_TIMEOUT_SECONDS + 1),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_global_limits() {
        for limits in [
            LimitConfig {
                max_total_streams: Some(0),
                ..LimitConfig::default()
            },
            LimitConfig {
                max_total_buffered_bytes: Some(0),
                ..LimitConfig::default()
            },
        ] {
            let mut config = minimal_config();
            config.limits = Some(limits);
            assert!(config.validate_limits().is_err());
        }
    }

    #[test]
    fn defaults_global_limits() {
        let config = minimal_config();
        assert_eq!(config.max_total_streams(), DEFAULT_MAX_TOTAL_STREAMS);
        assert_eq!(
            config.max_total_buffered_bytes(),
            DEFAULT_MAX_TOTAL_BUFFERED_BYTES
        );
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn accepts_protocol_limits_at_wire_cap() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_streams: Some(MAX_NEGOTIATED_FLOWS),
            max_udp_flows: Some(MAX_NEGOTIATED_FLOWS),
            idle_timeout_seconds: Some(MAX_NEGOTIATED_IDLE_TIMEOUT_SECONDS),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn parses_example_server_config() {
        let config: ServerConfig = toml::from_str(include_str!("../../../examples/server.toml"))
            .expect("example server config should parse");

        assert_eq!(config.listen, "127.0.0.1:443");
        assert!(config.quic_listen.is_none());
        assert!(config.privacy_log());
        assert_eq!(config.policy_path.as_deref(), Some("policy.toml"));
        assert!(config.validate_network_endpoints().is_ok());
        assert!(config.validate_limits().is_ok());
        assert_eq!(config.credentials().unwrap().len(), 1);
    }

    #[test]
    fn parses_hardened_example_server_config() {
        let config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server-hardened.toml"))
                .expect("hardened example server config should parse");

        assert!(config.validate_network_endpoints().is_ok());
        assert!(config.validate_limits().is_ok());
        assert!(config.validate_stealth().is_ok());
        assert!(config.stealth_enabled(), "hardened profile enables stealth");
        assert_eq!(config.stealth_mode(), Some(StealthServerMode::Reality));
        assert_eq!(
            config.auth_rate_limit_config().global_failure_threshold,
            50,
            "hardened profile pins the global governor threshold"
        );
        // The replay cache must cover 2 × auth_skew_seconds.
        assert!(config.validate_replay_cache_covers_auth_skew().is_ok());
    }

    #[test]
    fn missing_policy_file_error_includes_path() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "uk-server-missing-policy-test-{}-{now}.toml",
            std::process::id()
        ));
        let path = path.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.policy_path = Some(path.clone());

        let error = config.policy_set().unwrap_err().to_string();

        assert!(error.contains(&path));
    }

    #[test]
    fn invalid_policy_file_error_includes_path() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "uk-server-invalid-policy-test-{}-{now}.toml",
            std::process::id()
        ));
        fs::write(&path, "not = [valid").unwrap();
        let path = path.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.policy_path = Some(path.clone());

        let error = config.policy_set().unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains(&path));
    }

    #[test]
    fn accepts_domain_listen_addr() {
        let mut config = minimal_config();
        config.listen = "localhost:9443".to_owned();

        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn accepts_bracketed_ipv6_listen_addr() {
        let mut config = minimal_config();
        config.listen = "[::1]:9443".to_owned();

        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn rejects_listen_addr_without_port() {
        let mut config = minimal_config();
        config.listen = "localhost".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_zero_listen_addr_port() {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:0".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn rejects_unbracketed_ipv6_listen_addr() {
        let mut config = minimal_config();
        config.listen = "::1:9443".to_owned();

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn accepts_socket_addr_quic_listen() {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:9443".to_owned();
        config.quic_listen = Some("127.0.0.1:9443".to_owned());

        assert!(config.validate_network_endpoints().is_ok());
    }

    #[test]
    fn rejects_domain_quic_listen() {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:9443".to_owned();
        config.quic_listen = Some("localhost:9443".to_owned());

        assert!(config.validate_network_endpoints().is_err());
    }

    #[test]
    fn parses_buffered_bytes_per_flow_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_flow = 4096
"#,
        )
        .unwrap();

        assert_eq!(config.max_buffered_bytes_per_flow(), 4096);
    }

    #[test]
    fn parses_buffered_bytes_per_session_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_session = 8192
"#,
        )
        .unwrap();

        assert_eq!(config.max_buffered_bytes_per_session(), 8192);
    }

    #[test]
    fn defaults_max_sessions_limit() {
        assert_eq!(minimal_config().max_sessions(), 1024);
    }

    #[test]
    fn parses_max_sessions_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_sessions = 128
"#,
        )
        .unwrap();

        assert_eq!(config.max_sessions(), 128);
    }

    #[test]
    fn defaults_max_handshakes_limit_to_session_limit() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_sessions: Some(17),
            ..LimitConfig::default()
        });

        assert_eq!(config.max_handshakes(), 17);
    }

    #[test]
    fn parses_max_handshakes_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_sessions = 128
max_handshakes = 12
"#,
        )
        .unwrap();

        assert_eq!(config.max_handshakes(), 12);
    }

    #[test]
    fn defaults_outbound_dials_limit() {
        assert_eq!(minimal_config().max_outbound_dials_per_session(), 16);
    }

    #[test]
    fn parses_outbound_dials_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_outbound_dials_per_session = 4
"#,
        )
        .unwrap();

        assert_eq!(config.max_outbound_dials_per_session(), 4);
    }

    #[test]
    fn defaults_handshake_timeout() {
        assert_eq!(minimal_config().handshake_timeout_seconds(), 10);
    }

    #[test]
    fn parses_handshake_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
handshake_timeout_seconds = 3
"#,
        )
        .unwrap();

        assert_eq!(config.handshake_timeout_seconds(), 3);
    }

    #[test]
    fn defaults_target_connect_timeout() {
        assert_eq!(minimal_config().target_connect_timeout_seconds(), 10);
    }

    #[test]
    fn parses_target_connect_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
target_connect_timeout_seconds = 7
"#,
        )
        .unwrap();

        assert_eq!(config.target_connect_timeout_seconds(), 7);
    }

    #[test]
    fn defaults_tcp_half_close_timeout() {
        assert_eq!(minimal_config().tcp_half_close_timeout_seconds(), 30);
    }

    #[test]
    fn defaults_carrier_write_timeout() {
        assert_eq!(minimal_config().carrier_write_timeout_seconds(), 30);
    }

    #[test]
    fn parses_carrier_write_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
carrier_write_timeout_seconds = 9
"#,
        )
        .unwrap();

        assert_eq!(config.carrier_write_timeout_seconds(), 9);
        config.validate_limits().unwrap();
    }

    #[test]
    fn accepts_disabled_carrier_write_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
carrier_write_timeout_seconds = 0
"#,
        )
        .unwrap();

        assert_eq!(config.carrier_write_timeout_seconds(), 0);
        config.validate_limits().unwrap();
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
    fn parses_tcp_half_close_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
tcp_half_close_timeout_seconds = 11
"#,
        )
        .unwrap();

        assert_eq!(config.tcp_half_close_timeout_seconds(), 11);
    }

    #[test]
    fn parses_udp_flow_idle_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
udp_flow_idle_timeout_seconds = 17
"#,
        )
        .unwrap();

        assert_eq!(config.udp_flow_idle_timeout_seconds(), 17);
    }

    #[test]
    fn parses_shutdown_timeout() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
shutdown_timeout_seconds = 9
"#,
        )
        .unwrap();

        assert_eq!(config.shutdown_timeout_seconds(), 9);
    }

    #[test]
    fn accepts_zero_timeout_limits() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
idle_timeout_seconds = 0
handshake_timeout_seconds = 0
target_connect_timeout_seconds = 0
tcp_half_close_timeout_seconds = 0
udp_flow_idle_timeout_seconds = 0
shutdown_timeout_seconds = 0
"#,
        )
        .unwrap();

        assert_eq!(config.idle_timeout_seconds(), 0);
        assert_eq!(config.handshake_timeout_seconds(), 0);
        assert_eq!(config.target_connect_timeout_seconds(), 0);
        assert_eq!(config.tcp_half_close_timeout_seconds(), 0);
        assert_eq!(config.udp_flow_idle_timeout_seconds(), 0);
        assert_eq!(config.shutdown_timeout_seconds(), 0);
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn rejects_invalid_auth_rate_limit_config() {
        let base = minimal_config();

        // Zero max_failures disables rate limiting and is valid.
        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_failures: Some(0),
            auth_rate_limit_window_seconds: Some(0),
            auth_rate_limit_ban_seconds: Some(0),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_ok());

        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_failures: Some(1_000_000),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_window_seconds: Some(0),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_ban_seconds: Some(0),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_window_seconds: Some(2_592_001),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = base.clone();
        config.limits = Some(LimitConfig {
            auth_rate_limit_ban_seconds: Some(2_592_001),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = base;
        config.limits = Some(LimitConfig {
            auth_rate_limit_failures: Some(10),
            auth_rate_limit_window_seconds: Some(60),
            auth_rate_limit_ban_seconds: Some(300),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn defaults_replay_cache_limits() {
        assert_eq!(minimal_config().replay_cache_window_seconds(), 300);
        assert_eq!(
            minimal_config().replay_cache_max_entries(),
            DEFAULT_REPLAY_CACHE_MAX_ENTRIES as u64
        );
    }

    #[test]
    fn parses_replay_cache_limits() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
replay_cache_window_seconds = 120
replay_cache_max_entries = 8192
"#,
        )
        .unwrap();

        assert_eq!(config.replay_cache_window_seconds(), 120);
        assert_eq!(config.replay_cache_max_entries(), 8192);
    }

    #[test]
    fn rejects_unknown_server_config_fields() {
        let result = toml::from_str::<ServerConfig>(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
unknown = true
credentials = []
"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_unknown_limit_fields() {
        let result = toml::from_str::<ServerConfig>(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_streamz = 64
"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_zero_pre_auth_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_pre_auth_bytes = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_small_pre_auth_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_pre_auth_bytes = 74
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_large_pre_auth_limit() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_pre_auth_bytes = {}
"#,
            MAX_FRAME_PAYLOAD_SIZE + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_frame_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_frame_size = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_small_frame_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_frame_size = 261
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_large_frame_limit() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_frame_size = {}
"#,
            MAX_FRAME_PAYLOAD_SIZE + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_stream_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_streams = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_session_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_sessions = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_session_limit_above_semaphore_capacity() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_sessions = {}
"#,
            Semaphore::MAX_PERMITS as u64 + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_handshake_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_handshakes = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_handshake_limit_above_semaphore_capacity() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_handshakes = {}
"#,
            Semaphore::MAX_PERMITS as u64 + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_outbound_dials_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_outbound_dials_per_session = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_outbound_dials_limit_above_semaphore_capacity() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_outbound_dials_per_session = {}
"#,
            Semaphore::MAX_PERMITS as u64 + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_buffered_bytes_per_flow_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_flow = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_buffered_bytes_per_session_limit() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_session = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_large_buffered_bytes_per_flow_limit() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_flow = {}
"#,
            MAX_FRAME_PAYLOAD_SIZE + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_too_large_buffered_bytes_per_session_limit() {
        let config: ServerConfig = toml::from_str(&format!(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_buffered_bytes_per_session = {}
"#,
            MAX_FRAME_PAYLOAD_SIZE + 1
        ))
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_replay_cache_window() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
replay_cache_window_seconds = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_replay_cache_entries() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
replay_cache_max_entries = 0
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn rejects_zero_auth_skew() {
        let mut config = minimal_config();
        config.auth_skew_seconds = Some(0);

        let error = config.validate_limits().unwrap_err().to_string();

        assert!(error.contains("auth_skew_seconds"));
        assert!(error.contains("greater than zero"));
    }

    #[test]
    fn rejects_too_large_auth_skew() {
        let mut config = minimal_config();
        config.auth_skew_seconds = Some(MAX_AUTH_SKEW_SECONDS + 1);
        config.limits = Some(LimitConfig {
            replay_cache_window_seconds: Some(u64::MAX),
            ..LimitConfig::default()
        });

        let error = config.validate_limits().unwrap_err().to_string();

        assert!(error.contains("auth_skew_seconds"));
        assert!(error.contains(&MAX_AUTH_SKEW_SECONDS.to_string()));
    }

    #[test]
    fn rejects_unbounded_auth_skew() {
        let mut config = minimal_config();
        config.auth_skew_seconds = Some(u64::MAX);

        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn accepts_auth_skew_at_the_documented_ceiling() {
        let mut config = minimal_config();
        config.auth_skew_seconds = Some(MAX_AUTH_SKEW_SECONDS);
        config.limits = Some(LimitConfig {
            replay_cache_window_seconds: Some(uk_stealth::min_replay_retention_seconds(
                MAX_AUTH_SKEW_SECONDS,
            )),
            ..LimitConfig::default()
        });

        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn rejects_replay_cache_window_shorter_than_twice_auth_skew_plus_one() {
        for window in [119_u64, 120_u64] {
            let config: ServerConfig = toml::from_str(&format!(
                r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
auth_skew_seconds = 60
credentials = []

[limits]
replay_cache_window_seconds = {window}
"#
            ))
            .unwrap();

            let error = config.validate_limits().unwrap_err().to_string();

            assert!(
                error.contains("replay_cache_window_seconds"),
                "window={window}: {error}"
            );
            assert!(
                error.contains("auth_skew_seconds"),
                "window={window}: {error}"
            );
            assert!(error.contains("121"), "window={window}: {error}");
        }
    }

    #[test]
    fn accepts_replay_cache_window_of_exactly_twice_auth_skew_plus_one() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
auth_skew_seconds = 60
credentials = []

[limits]
replay_cache_window_seconds = 121
"#,
        )
        .unwrap();

        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn validates_quic_receive_windows() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_stream_receive_window: Some(u64::from(crate::quic::MIN_QUIC_RECEIVE_WINDOW) - 1),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_stream_receive_window: Some(u64::from(crate::quic::MAX_QUIC_RECEIVE_WINDOW) + 1),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_connection_receive_window: Some(
                u64::from(crate::quic::MIN_QUIC_RECEIVE_WINDOW) - 1,
            ),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_connection_receive_window: Some(
                u64::from(crate::quic::MAX_QUIC_RECEIVE_WINDOW) + 1,
            ),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_err());

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_stream_receive_window: Some(2 * 1024 * 1024),
            quic_connection_receive_window: Some(1024 * 1024),
            ..LimitConfig::default()
        });
        let err = config.validate_limits().unwrap_err().to_string();
        assert!(err.contains("quic_connection_receive_window must be greater than or equal to quic_stream_receive_window"));

        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            quic_stream_receive_window: Some(2 * 1024 * 1024),
            quic_connection_receive_window: Some(4 * 1024 * 1024),
            ..LimitConfig::default()
        });
        assert!(config.validate_limits().is_ok());
        assert_eq!(config.quic_stream_receive_window(), 2 * 1024 * 1024);
        assert_eq!(config.quic_connection_receive_window(), 4 * 1024 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn policy_set_accepts_world_readable_owner_only_writable_policy_file() {
        let path = write_temp_file("policy", "toml", VALID_POLICY_TOML, 0o644);
        let mut config = minimal_config();
        config.policy_path = Some(path.to_string_lossy().into_owned());

        let result = config.policy_set();
        let _ = fs::remove_file(&path);

        assert!(result.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn policy_set_rejects_group_writable_policy_file() {
        let path = write_temp_file("policy", "toml", VALID_POLICY_TOML, 0o664);
        let path_text = path.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.policy_path = Some(path_text.clone());

        let error = config.policy_set().unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains("policy file"));
        assert!(error.contains(&path_text));
        assert!(error.contains("writable by group or other"));
    }

    #[cfg(unix)]
    #[test]
    fn policy_set_rejects_world_writable_policy_file() {
        let path = write_temp_file("policy", "toml", VALID_POLICY_TOML, 0o646);
        let mut config = minimal_config();
        config.policy_path = Some(path.to_string_lossy().into_owned());

        let error = config.policy_set().unwrap_err().to_string();
        let _ = fs::remove_file(&path);

        assert!(error.contains("writable by group or other"));
    }

    #[cfg(unix)]
    #[test]
    fn policy_set_rejects_symlinked_policy_path() {
        let target = write_temp_file("policy-target", "toml", VALID_POLICY_TOML, 0o644);
        let link = temp_path("policy-link", "toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_text = link.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.policy_path = Some(link_text.clone());

        let error = config.policy_set().unwrap_err().to_string();
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);

        assert!(error.contains("policy file"));
        assert!(error.contains(&link_text));
        assert!(error.contains("regular file"));
    }

    #[cfg(unix)]
    #[test]
    fn validate_sensitive_paths_rejects_symlinked_key_path() {
        let target = write_temp_file("key-target", "pem", "private-key-content", 0o600);
        let link = temp_path("key-link", "pem");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_text = link.to_string_lossy().into_owned();
        let mut config = minimal_config();
        config.key_path = link_text.clone();

        let error = config.validate_sensitive_paths().unwrap_err().to_string();
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);

        assert!(error.contains("private key"));
        assert!(error.contains(&link_text));
        assert!(error.contains("regular file, not a symlink"));
    }

    #[test]
    fn rejects_unknown_credential_fields() {
        let result = toml::from_str::<ServerConfig>(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "secret"
policy_grop = "default"
"#,
        );

        assert!(result.is_err());
    }

    #[test]
    fn rejects_empty_credential_list() {
        let config = minimal_config();

        assert_eq!(config.credentials(), Err(AuthError::NoCredentials));
    }

    #[test]
    fn rejects_empty_credential_key_id() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = ""
secret = "0123456789abcdef0123456789abcdef"
"#,
        )
        .unwrap();

        assert_eq!(config.credentials(), Err(AuthError::InvalidKeyIdLength));
    }

    #[test]
    fn credential_config_debug_redacts_secret() {
        let credential = CredentialConfig {
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: None,
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: Some("default".to_owned()),
        };

        let debug = format!("{credential:?}");

        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("0123456789abcdef"));
    }

    #[test]
    fn credential_config_supports_explicit_secret_zeroization() {
        let mut credential = CredentialConfig {
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: None,
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: Some("default".to_owned()),
        };

        credential.zeroize_secret();

        assert!(
            credential.secret.is_empty(),
            "zeroize must clear the secret"
        );
    }

    #[test]
    fn rejects_long_credential_key_id() {
        let mut config = minimal_config();
        config.credentials.push(CredentialConfig {
            key_id: "k".repeat(65),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: None,
            status: None,
            not_before: None,
            not_after: None,
            policy_group: None,
        });

        assert_eq!(config.credentials(), Err(AuthError::InvalidKeyIdLength));
    }

    #[test]
    fn rejects_short_credential_secret() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "too-short"
"#,
        )
        .unwrap();

        assert_eq!(config.credentials(), Err(AuthError::SecretTooShort));
    }

    #[test]
    fn rejects_credential_secret_of_one_repeated_byte() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"#,
        )
        .unwrap();

        assert_eq!(config.credentials(), Err(AuthError::SecretNotRandom));
    }

    #[test]
    fn accepts_but_warns_about_a_low_diversity_credential_secret() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "abababababababababababababababab"
"#,
        )
        .unwrap();

        // Low diversity is a warning, never an error: rejecting it would be a
        // breaking config change.
        assert_eq!(config.credentials().unwrap().len(), 1);
    }

    #[test]
    fn rejects_reversed_credential_validity_window() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
not_before = 20
not_after = 10
"#,
        )
        .unwrap();

        assert_eq!(
            config.credentials(),
            Err(AuthError::InvalidCredentialValidityWindow)
        );
    }

    #[test]
    fn accepts_disabled_credential_status() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
status = "disabled"
"#,
        )
        .unwrap();

        let credentials = config.credentials().unwrap();
        assert_eq!(credentials[0].status, CredentialStatus::Disabled);
    }

    #[test]
    fn rejects_unknown_credential_status() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
status = "disabledd"
"#,
        )
        .unwrap();

        assert_eq!(
            config.credentials(),
            Err(AuthError::InvalidCredentialStatus)
        );
    }

    #[test]
    fn rejects_duplicate_credential_key_id() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client-a"
secret = "0123456789abcdef0123456789abcdef"

[[credentials]]
key_id = "client-a"
secret = "abcdef0123456789abcdef0123456789"
"#,
        )
        .unwrap();

        assert_eq!(
            config.credentials(),
            Err(AuthError::DuplicateCredentialKeyId)
        );
    }

    #[test]
    fn rejects_empty_credential_policy_group() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
policy_group = ""
"#,
        )
        .unwrap();

        assert_eq!(
            config.credentials(),
            Err(AuthError::InvalidCredentialPolicyGroup)
        );
    }

    #[test]
    fn rejects_control_character_credential_policy_group() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
policy_group = "bad\ngroup"
"#,
        )
        .unwrap();

        assert_eq!(
            config.credentials(),
            Err(AuthError::InvalidCredentialPolicyGroup)
        );
    }

    #[test]
    fn defaults_max_pre_auth_limits() {
        let config = minimal_config();
        assert_eq!(config.max_pre_auth_connections(), 256);
        assert_eq!(config.max_pre_auth_per_source(), 32);
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn clamps_default_max_pre_auth_per_source_to_max_pre_auth_connections() {
        let mut config = minimal_config();
        config.limits = Some(LimitConfig {
            max_pre_auth_connections: Some(8),
            ..LimitConfig::default()
        });
        assert_eq!(config.max_pre_auth_connections(), 8);
        assert_eq!(config.max_pre_auth_per_source(), 8);
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn parses_max_pre_auth_limits() {
        let config: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:0"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = []

[limits]
max_pre_auth_connections = 128
max_pre_auth_per_source = 16
"#,
        )
        .unwrap();
        assert_eq!(config.max_pre_auth_connections(), 128);
        assert_eq!(config.max_pre_auth_per_source(), 16);
        assert!(config.validate_limits().is_ok());
    }

    #[test]
    fn rejects_invalid_max_pre_auth_limits() {
        let mut zero_global = minimal_config();
        zero_global.limits = Some(LimitConfig {
            max_pre_auth_connections: Some(0),
            ..LimitConfig::default()
        });
        assert!(zero_global.validate_limits().is_err());

        let mut zero_source = minimal_config();
        zero_source.limits = Some(LimitConfig {
            max_pre_auth_per_source: Some(0),
            ..LimitConfig::default()
        });
        assert!(zero_source.validate_limits().is_err());

        let mut source_exceeds_global = minimal_config();
        source_exceeds_global.limits = Some(LimitConfig {
            max_pre_auth_connections: Some(16),
            max_pre_auth_per_source: Some(17),
            ..LimitConfig::default()
        });
        assert!(source_exceeds_global.validate_limits().is_err());

        let mut exceeds_permits = minimal_config();
        exceeds_permits.limits = Some(LimitConfig {
            max_pre_auth_connections: Some((Semaphore::MAX_PERMITS as u64) + 1),
            ..LimitConfig::default()
        });
        assert!(exceeds_permits.validate_limits().is_err());

        let mut equal_source_and_global = minimal_config();
        equal_source_and_global.limits = Some(LimitConfig {
            max_pre_auth_connections: Some(16),
            max_pre_auth_per_source: Some(16),
            ..LimitConfig::default()
        });
        assert!(equal_source_and_global.validate_limits().is_ok());
    }

    #[test]
    fn parses_example_server_config_has_stealth_disabled() {
        let config: ServerConfig =
            toml::from_str(include_str!("../../../examples/server.toml")).unwrap();
        assert!(!config.stealth_enabled());
    }

    #[test]
    fn stealth_config_validates_modes_and_short_ids() {
        let mut config = minimal_config();
        config.cert_path.clear();
        config.key_path.clear();
        config.credentials.push(CredentialConfig {
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: Some("0123456789abcdef".to_owned()),
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: None,
        });
        config.stealth = Some(StealthConfig {
            mode: "reality".to_owned(),
            private_key_path: "stealth.key".to_owned(),
            fallback_dest: "cdn.example.com:443".to_owned(),
            fallback_sni: None,
            fallback_connect_timeout_seconds: Some(5),
            replay_capacity: None,
            server_names: Some(vec!["cdn.example.com".to_owned()]),
            fallback_idle_timeout_seconds: Some(45),
            limit_fallback_upload: None,
            limit_fallback_download: Some(FallbackLimitConfig {
                after_bytes: Some(1_048_576),
                bytes_per_sec: Some(262_144),
                burst_bytes: Some(65_536),
            }),
            xver: 0,
            max_fallback_connections: None,
            fallback_ca_cert_path: None,
            fallback_pinned_cert_sha256: None,
            fallback_verification_ttl_seconds: None,
        });
        assert!(config.validate_limits().is_ok());

        let limits = config.stealth.as_ref().unwrap().fallback_relay_limits();
        assert_eq!(
            limits.idle_timeout,
            Some(std::time::Duration::from_secs(45))
        );
        assert_eq!(
            limits.download,
            Some(uk_stealth::FallbackDirectionLimit {
                after_bytes: 1_048_576,
                bytes_per_sec: 262_144,
                burst_bytes: 65_536,
            })
        );

        // Invalid server_names entry (whitespace) must fail
        config.stealth.as_mut().unwrap().server_names = Some(vec!["bad host".to_owned()]);
        assert!(config.validate_limits().is_err());
        config.stealth.as_mut().unwrap().server_names = Some(vec!["cdn.example.com".to_owned()]);

        // pinned_self_signed without cert_path/key_path must fail
        config.stealth.as_mut().unwrap().mode = "pinned_self_signed".to_owned();
        assert!(config.validate_limits().is_err());

        // Mixing quic_listen with [stealth] must fail
        config.stealth.as_mut().unwrap().mode = "reality".to_owned();
        config.quic_listen = Some("127.0.0.1:443".to_owned());
        assert!(config.validate_limits().is_err());
    }

    #[test]
    fn high_risk_stealth_host_classifier_flags_expected_domains() {
        assert!(is_high_risk_stealth_host("www.microsoft.com"));
        assert!(is_high_risk_stealth_host("icloud.com"));
        assert!(is_high_risk_stealth_host("swdist.apple.com"));
        assert!(is_high_risk_stealth_host("example.cn"));
        assert!(is_high_risk_stealth_host("portal.ru."));
        assert!(is_high_risk_stealth_host("service.ir"));
        assert!(!is_high_risk_stealth_host("cdn.example.com"));
        assert!(!is_high_risk_stealth_host("127.0.0.1"));
    }

    fn base_stealth_config_for_tests() -> ServerConfig {
        let mut config = minimal_config();
        config.listen = "127.0.0.1:443".to_owned();
        config.cert_path.clear();
        config.key_path.clear();
        config.credentials.push(CredentialConfig {
            key_id: "client".to_owned(),
            secret: "0123456789abcdef0123456789abcdef".to_owned(),
            short_id: Some("0123456789abcdef".to_owned()),
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: None,
        });
        config.stealth = Some(StealthConfig {
            mode: "reality".to_owned(),
            private_key_path: "stealth.key".to_owned(),
            fallback_dest: "cdn.example.com:443".to_owned(),
            fallback_sni: Some("cdn.example.com".to_owned()),
            fallback_connect_timeout_seconds: Some(5),
            replay_capacity: None,
            server_names: Some(vec!["cdn.example.com".to_owned()]),
            fallback_idle_timeout_seconds: None,
            limit_fallback_upload: None,
            limit_fallback_download: None,
            xver: 0,
            max_fallback_connections: None,
            fallback_ca_cert_path: None,
            fallback_pinned_cert_sha256: None,
            fallback_verification_ttl_seconds: None,
        });
        config
    }

    #[test]
    fn stealth_config_validates_xver_uds_and_max_fallback_connections() {
        let mut config = base_stealth_config_for_tests();
        assert_eq!(
            config.stealth.as_ref().unwrap().max_fallback_connections(),
            1024
        );

        for xver in [0_u8, 1, 2] {
            config.stealth.as_mut().unwrap().xver = xver;
            assert!(
                config.validate_limits().is_ok(),
                "xver={xver} should be valid"
            );
        }
        config.stealth.as_mut().unwrap().xver = 3;
        assert!(config.validate_limits().is_err(), "xver=3 must be rejected");
        config.stealth.as_mut().unwrap().xver = 0;

        // max_fallback_connections bounds
        config.stealth.as_mut().unwrap().max_fallback_connections = Some(0);
        assert!(config.validate_limits().is_err());
        config.stealth.as_mut().unwrap().max_fallback_connections =
            Some((Semaphore::MAX_PERMITS as u64) + 1);
        assert!(config.validate_limits().is_err());
        config.stealth.as_mut().unwrap().max_fallback_connections = Some(2);
        assert!(config.validate_limits().is_ok());

        // UDS fallback_dest validation
        for uds in [
            "unix:///var/run/nginx.sock",
            "unix:/var/run/nginx.sock",
            "/tmp/nginx.sock",
        ] {
            config.stealth.as_mut().unwrap().fallback_dest = uds.to_owned();
            #[cfg(unix)]
            assert!(
                config.validate_limits().is_ok(),
                "uds={uds} should be valid on Unix"
            );
            #[cfg(not(unix))]
            assert!(
                config.validate_limits().is_err(),
                "uds={uds} must fail on non-Unix"
            );
        }

        // Control characters / empty path after prefix must be rejected
        for bad_uds in [
            "unix://",
            "unix:",
            "unix:///tmp/\0bad.sock",
            "/tmp/bad\nsock",
        ] {
            config.stealth.as_mut().unwrap().fallback_dest = bad_uds.to_owned();
            assert!(
                config.validate_limits().is_err(),
                "bad_uds={bad_uds:?} must fail"
            );
        }
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn capture_stealth_warnings(config: &ServerConfig) -> String {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_buf = std::sync::Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || CaptureWriter(std::sync::Arc::clone(&writer_buf)))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            config.validate_limits().unwrap();
        });
        let bytes = buf.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn warn_stealth_advisories_emits_and_suppresses_f11d_warnings_accurately() {
        // Hardened config with domain fallback, domain SNI, non-empty server_names, no rate limit -> 0 F11d warnings
        let clean = base_stealth_config_for_tests();
        let clean_logs = capture_stealth_warnings(&clean);
        assert!(
            !clean_logs.contains("server.stealth.unrestricted_server_names"),
            "{clean_logs}"
        );
        assert!(
            !clean_logs.contains("server.stealth.fallback_rate_limit_enabled"),
            "{clean_logs}"
        );
        assert!(
            !clean_logs.contains("server.stealth.bare_ip_fallback_without_sni"),
            "{clean_logs}"
        );

        // Empty/omitted server_names -> emits unrestricted_server_names
        let mut empty_names = base_stealth_config_for_tests();
        empty_names.stealth.as_mut().unwrap().server_names = None;
        assert!(
            capture_stealth_warnings(&empty_names)
                .contains("server.stealth.unrestricted_server_names")
        );
        empty_names.stealth.as_mut().unwrap().server_names = Some(Vec::new());
        assert!(
            capture_stealth_warnings(&empty_names)
                .contains("server.stealth.unrestricted_server_names")
        );

        // Enabled upload/download limits -> emits fallback_rate_limit_enabled; bytes_per_sec = 0 -> suppressed
        let mut throttled = base_stealth_config_for_tests();
        throttled.stealth.as_mut().unwrap().limit_fallback_upload = Some(FallbackLimitConfig {
            after_bytes: Some(1024),
            bytes_per_sec: Some(0),
            burst_bytes: None,
        });
        assert!(
            !capture_stealth_warnings(&throttled)
                .contains("server.stealth.fallback_rate_limit_enabled")
        );

        throttled.stealth.as_mut().unwrap().limit_fallback_upload = Some(FallbackLimitConfig {
            after_bytes: Some(1024),
            bytes_per_sec: Some(50_000),
            burst_bytes: None,
        });
        throttled.stealth.as_mut().unwrap().limit_fallback_download = Some(FallbackLimitConfig {
            after_bytes: Some(2048),
            bytes_per_sec: Some(100_000),
            burst_bytes: None,
        });
        let throttled_logs = capture_stealth_warnings(&throttled);
        assert!(throttled_logs.contains("server.stealth.fallback_rate_limit_enabled"));
        assert!(
            throttled_logs.contains("direction=\"upload\"") || throttled_logs.contains("upload")
        );
        assert!(
            throttled_logs.contains("direction=\"download\"")
                || throttled_logs.contains("download")
        );

        // Bare IP fallback_dest without domain fallback_sni -> emits bare_ip_fallback_without_sni
        for bare_ip in ["127.0.0.1:443", "[::1]:443"] {
            let mut ip_cfg = base_stealth_config_for_tests();
            ip_cfg.stealth.as_mut().unwrap().fallback_dest = bare_ip.to_owned();
            ip_cfg.stealth.as_mut().unwrap().fallback_sni = None;
            assert!(
                capture_stealth_warnings(&ip_cfg)
                    .contains("server.stealth.bare_ip_fallback_without_sni"),
                "bare IP {bare_ip} without SNI must warn"
            );

            // IP literal as fallback_sni does NOT count as domain SNI -> still warns
            ip_cfg.stealth.as_mut().unwrap().fallback_sni = Some("127.0.0.1".to_owned());
            assert!(
                capture_stealth_warnings(&ip_cfg)
                    .contains("server.stealth.bare_ip_fallback_without_sni"),
                "bare IP {bare_ip} with IP fallback_sni must still warn"
            );

            // Domain fallback_sni suppresses warning
            ip_cfg.stealth.as_mut().unwrap().fallback_sni = Some("cdn.example.com".to_owned());
            assert!(
                !capture_stealth_warnings(&ip_cfg)
                    .contains("server.stealth.bare_ip_fallback_without_sni"),
                "bare IP {bare_ip} with domain fallback_sni must suppress warning"
            );
        }

        // UDS fallback_dest (even containing .cn or apple) must NOT emit bare_ip or high_risk warnings
        #[cfg(unix)]
        {
            let mut uds_cfg = base_stealth_config_for_tests();
            uds_cfg.stealth.as_mut().unwrap().fallback_dest =
                "unix:///tmp/apple.cn.sock".to_owned();
            uds_cfg.stealth.as_mut().unwrap().fallback_sni = None;
            let uds_logs = capture_stealth_warnings(&uds_cfg);
            assert!(
                !uds_logs.contains("server.stealth.bare_ip_fallback_without_sni"),
                "{uds_logs}"
            );
            assert!(
                !uds_logs.contains("server.stealth.high_risk_target"),
                "{uds_logs}"
            );
        }
    }

    #[test]
    fn warn_stealth_advisories_flags_oversized_relay_buffer_only() {
        let clean = base_stealth_config_for_tests();
        assert_eq!(clean.relay_buffer_size(), 16_364);
        assert!(
            !capture_stealth_warnings(&clean).contains("server.stealth.oversized_relay_buffer")
        );

        let mut oversized_buf = base_stealth_config_for_tests();
        oversized_buf.limits = Some(LimitConfig {
            relay_buffer_size: Some(32_768),
            ..LimitConfig::default()
        });
        let oversized_logs = capture_stealth_warnings(&oversized_buf);
        assert!(
            oversized_logs.contains("server.stealth.oversized_relay_buffer"),
            "{oversized_logs}"
        );
    }

    #[test]
    fn is_loopback_fallback_host_handles_names_ipv4_ipv6_mapped_and_zones() {
        for host in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "127.0.0.0",
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "[::1]",
            "::1%lo0",
            "[::1%lo0]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.1]",
            "::ffff:127.255.0.1",
            "::ffff:7f00:1",
        ] {
            assert!(
                is_loopback_fallback_host(host),
                "expected loopback for {host:?}"
            );
        }

        for host in [
            "cdn.example.com",
            "evil-localhost.com",
            "10.0.0.1",
            "0.0.0.0",
            "::",
            "::ffff:10.0.0.1",
            "",
        ] {
            assert!(
                !is_loopback_fallback_host(host),
                "expected non-loopback for {host:?}"
            );
        }
    }

    #[test]
    fn warn_stealth_advisories_flags_proxy_protocol_non_local_fallback_only() {
        // xver = 0 with remote fallback -> suppressed
        for remote in ["cdn.example.com:443", "198.51.100.1:443"] {
            let mut cfg = base_stealth_config_for_tests();
            cfg.stealth.as_mut().unwrap().xver = 0;
            cfg.stealth.as_mut().unwrap().fallback_dest = remote.to_owned();
            let logs = capture_stealth_warnings(&cfg);
            assert!(
                !logs.contains("server.stealth.proxy_protocol_non_local_fallback"),
                "xver=0 must suppress non-local PROXY warning for {remote}: {logs}"
            );
        }

        // xver = 1 or 2 with remote fallback -> emits warning
        for xver in [1_u8, 2_u8] {
            for remote in [
                "cdn.example.com:443",
                "198.51.100.1:443",
                "[2001:db8::1]:443",
                "[::ffff:10.0.0.1]:443",
            ] {
                let mut cfg = base_stealth_config_for_tests();
                cfg.stealth.as_mut().unwrap().xver = xver;
                cfg.stealth.as_mut().unwrap().fallback_dest = remote.to_owned();
                let logs = capture_stealth_warnings(&cfg);
                assert!(
                    logs.contains("server.stealth.proxy_protocol_non_local_fallback"),
                    "xver={xver} remote={remote} must emit warning: {logs}"
                );
            }

            // Localhost / loopback IPv4 & IPv6 / IPv4-mapped loopback -> suppressed
            for local in [
                "localhost:443",
                "localhost.:443",
                "127.0.0.1:443",
                "127.1.2.3:443",
                "[::1]:443",
                "[::ffff:127.0.0.1]:443",
            ] {
                let mut cfg = base_stealth_config_for_tests();
                cfg.stealth.as_mut().unwrap().xver = xver;
                cfg.stealth.as_mut().unwrap().fallback_dest = local.to_owned();
                let logs = capture_stealth_warnings(&cfg);
                assert!(
                    !logs.contains("server.stealth.proxy_protocol_non_local_fallback"),
                    "xver={xver} local={local} must not emit warning: {logs}"
                );
            }

            #[cfg(unix)]
            {
                let mut cfg = base_stealth_config_for_tests();
                cfg.stealth.as_mut().unwrap().xver = xver;
                cfg.stealth.as_mut().unwrap().fallback_dest = "unix:///tmp/nginx.sock".to_owned();
                let logs = capture_stealth_warnings(&cfg);
                assert!(
                    !logs.contains("server.stealth.proxy_protocol_non_local_fallback"),
                    "xver={xver} UDS must not emit warning: {logs}"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn own_cert_config_validates_dns_server_names_and_own_cert_only_fields() {
        let mut own_cfg = base_stealth_config_for_tests();
        own_cfg.cert_path = "server.crt".to_owned();
        own_cfg.key_path = "server.key".to_owned();
        own_cfg.stealth.as_mut().unwrap().mode = "own_cert".to_owned();
        own_cfg.stealth.as_mut().unwrap().server_names = Some(vec!["cdn.example.com".to_owned()]);
        assert!(own_cfg.validate_limits().is_ok());
        assert_eq!(
            own_cfg
                .stealth
                .as_ref()
                .unwrap()
                .fallback_verification_ttl(),
            std::time::Duration::from_secs(900)
        );

        // Missing or empty server_names in own_cert mode must be rejected.
        own_cfg.stealth.as_mut().unwrap().server_names = None;
        let err = own_cfg.validate_limits().unwrap_err().to_string();
        assert!(err.contains("server_names"), "{err}");

        own_cfg.stealth.as_mut().unwrap().server_names = Some(Vec::new());
        assert!(own_cfg.validate_limits().is_err());

        // IPv4, IPv6, and malformed DNS labels in server_names must be rejected.
        for bad_name in [
            "127.0.0.1",
            "::1",
            "[::1]",
            "bad..host",
            ".leading.example",
            "trailing.example.",
            "-bad.example",
            "bad-.example",
        ] {
            own_cfg.stealth.as_mut().unwrap().server_names = Some(vec![bad_name.to_owned()]);
            let err = own_cfg.validate_limits().unwrap_err().to_string();
            assert!(
                err.contains("server_names"),
                "expected {bad_name:?} rejection, got: {err}"
            );
        }
        own_cfg.stealth.as_mut().unwrap().server_names = Some(vec!["cdn.example.com".to_owned()]);

        // fallback_verification_ttl_seconds bounds: 5..=3600
        for bad_ttl in [0_u64, 4, 3601] {
            own_cfg
                .stealth
                .as_mut()
                .unwrap()
                .fallback_verification_ttl_seconds = Some(bad_ttl);
            assert!(
                own_cfg.validate_limits().is_err(),
                "ttl={bad_ttl} must fail"
            );
        }
        for good_ttl in [5_u64, 900, 3600] {
            own_cfg
                .stealth
                .as_mut()
                .unwrap()
                .fallback_verification_ttl_seconds = Some(good_ttl);
            assert!(
                own_cfg.validate_limits().is_ok(),
                "ttl={good_ttl} must pass"
            );
            assert_eq!(
                own_cfg
                    .stealth
                    .as_ref()
                    .unwrap()
                    .fallback_verification_ttl(),
                std::time::Duration::from_secs(good_ttl)
            );
        }
        own_cfg
            .stealth
            .as_mut()
            .unwrap()
            .fallback_verification_ttl_seconds = None;

        // fallback_ca_cert_path must not be empty when set.
        own_cfg.stealth.as_mut().unwrap().fallback_ca_cert_path = Some("   ".to_owned());
        assert!(own_cfg.validate_limits().is_err());
        own_cfg.stealth.as_mut().unwrap().fallback_ca_cert_path = Some("ca.pem".to_owned());
        assert!(own_cfg.validate_limits().is_ok());

        // fallback_pinned_cert_sha256: reject empty and invalid hex, accept valid formats.
        own_cfg
            .stealth
            .as_mut()
            .unwrap()
            .fallback_pinned_cert_sha256 = Some(Vec::new());
        assert!(own_cfg.validate_limits().is_err());
        own_cfg
            .stealth
            .as_mut()
            .unwrap()
            .fallback_pinned_cert_sha256 = Some(vec!["not-a-pin".to_owned()]);
        assert!(own_cfg.validate_limits().is_err());
        let valid_hex = "ab".repeat(32);
        let valid_colon = vec!["CD"; 32].join(":");
        own_cfg
            .stealth
            .as_mut()
            .unwrap()
            .fallback_pinned_cert_sha256 =
            Some(vec![valid_hex, format!("SHA256 Fingerprint={valid_colon}")]);
        assert!(own_cfg.validate_limits().is_ok());
        assert_eq!(
            own_cfg
                .stealth
                .as_ref()
                .unwrap()
                .parsed_fallback_pinned_cert_sha256()
                .unwrap()
                .len(),
            2
        );

        // Non-own_cert modes (reality, pinned_self_signed) must reject all 3 own_cert-only fields.
        for other_mode in ["reality", "pinned_self_signed"] {
            let mut base = base_stealth_config_for_tests();
            base.cert_path = "server.crt".to_owned();
            base.key_path = "server.key".to_owned();
            base.stealth.as_mut().unwrap().mode = other_mode.to_owned();

            let mut with_ca = base.clone();
            with_ca.stealth.as_mut().unwrap().fallback_ca_cert_path = Some("ca.pem".to_owned());
            assert!(
                with_ca.validate_limits().is_err(),
                "{other_mode} must reject fallback_ca_cert_path"
            );

            let mut with_pin = base.clone();
            with_pin
                .stealth
                .as_mut()
                .unwrap()
                .fallback_pinned_cert_sha256 = Some(vec!["00".repeat(32)]);
            assert!(
                with_pin.validate_limits().is_err(),
                "{other_mode} must reject fallback_pinned_cert_sha256"
            );

            let mut with_ttl = base;
            with_ttl
                .stealth
                .as_mut()
                .unwrap()
                .fallback_verification_ttl_seconds = Some(60);
            assert!(
                with_ttl.validate_limits().is_err(),
                "{other_mode} must reject fallback_verification_ttl_seconds"
            );
        }
    }

    #[test]
    fn server_config_load_resolves_relative_fallback_ca_cert_path() {
        let dir =
            std::env::temp_dir().join(format!("uk-cfg-resolve-fallback-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("server.toml");
        let content = r#"
listen = "127.0.0.1:443"
cert_path = "certs/server.crt"
key_path = "certs/server.key"

[stealth]
mode = "own_cert"
private_key_path = "keys/stealth.key"
fallback_dest = "cdn.example.com:443"
server_names = ["cdn.example.com"]
fallback_ca_cert_path = "certs/fallback-ca.crt"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
short_id = "0123456789abcdef"
"#;
        std::fs::write(&cfg_path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let loaded = ServerConfig::load(&cfg_path).unwrap();
        assert_eq!(
            loaded
                .stealth
                .as_ref()
                .and_then(|s| s.fallback_ca_cert_path.as_deref()),
            Some(dir.join("certs/fallback-ca.crt").to_string_lossy().as_ref())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_redacts_toml_syntax_type_and_unknown_field_credentials() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "syntax-error",
                r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "alice"
secret = "SECRET_SYNTAX_SENTINEL_99887766" = broken
short_id = "deadbeefcafebabe"
"#,
                &["SECRET_SYNTAX_SENTINEL_99887766", "deadbeefcafebabe"],
            ),
            (
                "credentials-string-type-mismatch",
                r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = "SUPER_SECRET"
"#,
                &["SUPER_SECRET"],
            ),
            (
                "secret-integer-type-mismatch",
                r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "alice"
secret = 1234567890123456
"#,
                &["1234567890123456"],
            ),
            (
                "short-id-hex-integer-type-mismatch",
                r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "alice"
secret = "0123456789abcdef0123456789abcdef"
short_id = 0x1122334455667788
"#,
                &[
                    "0x1122334455667788",
                    "1122334455667788",
                    "1234605616436508552",
                    "0123456789abcdef0123456789abcdef",
                ],
            ),
            (
                "unknown-field-sentinel",
                r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"
SUPER_SECRET_KEY = 1
credentials = []
"#,
                &["SUPER_SECRET_KEY"],
            ),
        ];

        for (label, content, sentinels) in cases {
            let path = write_temp_file(&format!("redact-{label}"), "toml", content, 0o600);
            let path_str = path.to_string_lossy().into_owned();
            let err = ServerConfig::load(&path)
                .expect_err(&format!("{label} must fail to parse"))
                .to_string();
            let _ = fs::remove_file(&path);

            assert!(
                err.contains("invalid server config") && err.contains(&path_str),
                "{label}: expected path context, got: {err}"
            );
            for sentinel in *sentinels {
                assert!(
                    !err.contains(sentinel),
                    "{label}: error leaked sentinel {sentinel:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn validate_stealth_server_names_enforces_max_limit() {
        let mut at_limit = base_stealth_config_for_tests();
        at_limit.stealth.as_mut().unwrap().server_names = Some(
            (0..MAX_STEALTH_SERVER_NAMES)
                .map(|i| format!("host-{i}.example.com"))
                .collect(),
        );
        assert!(at_limit.validate_limits().is_ok());

        let mut over_limit = base_stealth_config_for_tests();
        over_limit.stealth.as_mut().unwrap().server_names = Some(
            (0..=MAX_STEALTH_SERVER_NAMES)
                .map(|i| format!("host-{i}.example.com"))
                .collect(),
        );
        let err = over_limit.validate_limits().unwrap_err().to_string();
        assert!(
            err.contains("stealth.server_names")
                && err.contains(&MAX_STEALTH_SERVER_NAMES.to_string()),
            "{err}"
        );

        let mut duplicate_flood = base_stealth_config_for_tests();
        duplicate_flood.stealth.as_mut().unwrap().server_names =
            Some(vec![
                "dup.example.com".to_owned();
                MAX_STEALTH_SERVER_NAMES + 1
            ]);
        assert!(
            duplicate_flood.validate_limits().is_err(),
            "duplicate entries must still be bounded by MAX_STEALTH_SERVER_NAMES"
        );
    }

    #[test]
    fn credential_config_debug_redacts_and_zeroize_scrubs_short_id() {
        let mut cred = CredentialConfig {
            key_id: "alice".to_owned(),
            secret: "super-secret-value-1234567890".to_owned(),
            short_id: Some("0123456789abcdef".to_owned()),
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: None,
        };
        let rendered = format!("{cred:?}");
        assert!(
            !rendered.contains("super-secret-value-1234567890"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("0123456789abcdef"),
            "CredentialConfig Debug must redact short_id: {rendered}"
        );
        assert!(rendered.contains("<redacted>"), "{rendered}");

        cred.zeroize_secret();
        assert!(cred.secret.is_empty());
        assert_eq!(cred.short_id.as_deref(), Some(""));

        let cred_none = CredentialConfig {
            key_id: "bob".to_owned(),
            secret: "another-secret-value".to_owned(),
            short_id: None,
            status: None,
            not_before: None,
            not_after: None,
            policy_group: None,
        };
        let rendered_none = format!("{cred_none:?}");
        assert!(
            !rendered_none.contains("another-secret-value"),
            "{rendered_none}"
        );
        assert!(rendered_none.contains("short_id: None"), "{rendered_none}");
    }

    #[test]
    fn c1_sv_08_validate_limits_rejects_buffered_bytes_below_min_frame_charge() {
        let min_charge = u64::try_from(MIN_BUFFERED_TARGET_FRAME_CHARGE).unwrap();
        assert_eq!(min_charge, 128);

        for (field, set_fn) in [
            (
                "max_buffered_bytes_per_flow",
                (|limits: &mut LimitConfig, val: u64| {
                    limits.max_buffered_bytes_per_flow = Some(val);
                }) as fn(&mut LimitConfig, u64),
            ),
            (
                "max_buffered_bytes_per_session",
                (|limits: &mut LimitConfig, val: u64| {
                    limits.max_buffered_bytes_per_session = Some(val);
                }) as fn(&mut LimitConfig, u64),
            ),
            (
                "max_total_buffered_bytes",
                (|limits: &mut LimitConfig, val: u64| {
                    limits.max_total_buffered_bytes = Some(val);
                }) as fn(&mut LimitConfig, u64),
            ),
        ] {
            let mut too_small = minimal_config();
            let mut limits = LimitConfig::default();
            set_fn(&mut limits, min_charge - 1);
            too_small.limits = Some(limits);
            let err = too_small.validate_limits().unwrap_err().to_string();
            assert!(
                err.contains(field) && err.contains(&min_charge.to_string()),
                "{field} = {} must be rejected with minimum {min_charge}, got: {err}",
                min_charge - 1
            );

            let mut exact_min = minimal_config();
            let mut limits_ok = LimitConfig::default();
            set_fn(&mut limits_ok, min_charge);
            exact_min.limits = Some(limits_ok);
            exact_min
                .validate_limits()
                .unwrap_or_else(|e| panic!("{field} = {min_charge} must be accepted, got: {e}"));
        }
    }
}
