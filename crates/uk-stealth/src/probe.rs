//! Automatic probing of `fallback_dest` to capture its TLS 1.3 handshake
//! fingerprint (`CipherSuite`, `key_share` group, `ServerHello` extension order,
//! middlebox `ChangeCipherSpec` emission, multi-record encrypted Server Flight
//! length distribution, initial-flight vs post-`Client Finished`
//! `NewSessionTicket` record lengths, and `ClientHello -> ServerHello` RTT
//! statistics) so `pinned_self_signed` and `reality` servers mirror the decoy
//! site on the wire.

use std::{net::SocketAddr, time::Duration};

use rustls_pki_types::{CertificateDer, ServerName};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    time::{Instant, timeout_at},
};

use crate::{
    client_hello::is_ip_literal,
    fallback::{ProxyProtocolVersion, encode_proxy_protocol_header, parse_unix_fallback_path},
    handshake_client::{
        VerifiedHandshakeTail, collect_verified_handshake_profile_tail,
        probe_server_handshake_profile, probe_server_handshake_rtt,
        verify_server_handshake_identity_with_connect_rtt,
    },
    key_schedule::CipherSuite,
    reality_cert::CertPublicKeyFingerprint,
    record::DeadlineWriter,
    verifier::CertSha256,
};

/// Fallback target Server Flight ciphertext size (bytes) used when probing
/// `fallback_dest` fails or times out.
pub const DEFAULT_TARGET_FLIGHT_BYTES: usize = 3200;

/// Lower clamp for probed Server Flight total wire bytes.
const MIN_PROBED_FLIGHT_BYTES: usize = 512;

/// Upper clamp for probed Server Flight total wire bytes.
const MAX_PROBED_FLIGHT_BYTES: usize = 16_000;

/// Maximum number of post-handshake `NewSessionTicket` records mirrored.
pub const MAX_MIRRORED_POST_HS_RECORDS: usize = 4;

/// Maximum ciphertext payload length of a single mirrored post-handshake record.
pub const MAX_MIRRORED_POST_HS_RECORD_LEN: usize = 2048;

/// Duration to listen for post-handshake `NewSessionTicket` records after
/// `Client Finished` when probing `fallback_dest` (early-exits on EOF,
/// `close_notify`, non-NST data, or inter-record silence gap).
const POST_HANDSHAKE_PROBE_WINDOW: Duration = Duration::from_secs(4);

/// Maximum number of `ClientHello -> ServerHello` RTT samples retained in a
/// single `FallbackProfile`.
const MAX_PROBE_RTT_SAMPLES: usize = 8;

/// Minimum probed `ClientHello -> ServerHello` RTT required before applying
/// 2nd-RTT post-`ClientFinished` timing compensation (prevents unnecessary
/// delays on local/loopback decoys).
pub const MIN_SECOND_RTT_COMPENSATION_THRESHOLD: Duration = Duration::from_millis(2);

/// Maximum symmetric MAD jitter applied to 2nd-RTT timing compensation.
pub const MAX_SECOND_RTT_JITTER: Duration = Duration::from_millis(20);

/// Maximum total 2nd-RTT compensation delay applied after `ClientFinished`.
pub const MAX_SECOND_RTT_DELAY: Duration = Duration::from_millis(350);

/// Split handshake RTT observation separating TCP/UDS connect latency from
/// `ClientHello -> ServerHello` wire latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SplitRttSample {
    pub(crate) connect: Duration,
    pub(crate) ch_sh: Duration,
    pub(crate) total: Duration,
}

/// Options controlling `fallback_dest` TLS fingerprinting probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackProbeOptions {
    /// Outbound HAProxy PROXY protocol header version sent before `ClientHello`.
    pub proxy_protocol: ProxyProtocolVersion,
    /// Number of `ClientHello -> ServerHello` RTT samples to collect (`1` uses
    /// only the primary handshake probe; `> 1` performs additional lightweight
    /// `ClientHello -> ServerHello` probes within the remaining `probe_timeout`).
    pub rtt_sample_count: usize,
}

impl Default for FallbackProbeOptions {
    fn default() -> Self {
        Self {
            proxy_protocol: ProxyProtocolVersion::Disabled,
            rtt_sample_count: 1,
        }
    }
}

/// Observed TLS 1.3 Server Flight and post-handshake fingerprint of
/// `fallback_dest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackProfile {
    /// TLS 1.3 cipher suite chosen by `fallback_dest`.
    pub cipher_suite: Option<CipherSuite>,
    /// Named key exchange group chosen by `fallback_dest` (e.g. `0x11ec` or `0x001d`).
    pub key_share_group: Option<u16>,
    /// Exact `ServerHello` extension IDs in the wire order observed from
    /// `fallback_dest` (e.g. `[0x002b, 0x0033]` or `[0x0033, 0x002b]`).
    pub sh_ext_order: Vec<u16>,
    /// Whether `fallback_dest` emitted a middlebox `ChangeCipherSpec` record
    /// between `ServerHello` and its encrypted Server Flight.
    pub sent_ccs: bool,
    /// Ordered ciphertext payload lengths (excluding 5-byte TLS record header)
    /// of the encrypted Server Flight records (`EncryptedExtensions` through
    /// `Server Finished`).
    pub flight_record_lens: Vec<usize>,
    /// Total encrypted Server Flight wire length in bytes (including 5B headers).
    pub total_flight_bytes: usize,
    /// Ordered ciphertext payload lengths (excluding 5-byte TLS record header)
    /// of initial-flight `NewSessionTicket` records received before
    /// `Client Finished` (e.g. Go `crypto/tls` servers).
    pub initial_flight_nst_lens: Vec<usize>,
    /// Ordered ciphertext payload lengths (excluding 5-byte TLS record header)
    /// of post-handshake `NewSessionTicket` records received after
    /// `Client Finished`.
    pub post_handshake_nst_lens: Vec<usize>,
    /// Ordered ciphertext payload lengths (excluding 5-byte TLS record header)
    /// of post-handshake `NewSessionTicket` records sent immediately after
    /// `Client Finished` (backwards-compatible mirror of `post_handshake_nst_lens`).
    pub post_handshake_record_lens: Vec<usize>,
    /// Measured total (`connect + ClientHello -> ServerHello`) handshake RTT samples.
    pub rtt_samples: Vec<Duration>,
    /// Median total handshake RTT across `rtt_samples`, if measured.
    pub rtt_median: Option<Duration>,
    /// Median Absolute Deviation (MAD) jitter across `rtt_samples`, if measured.
    pub rtt_jitter: Option<Duration>,
    /// Measured TCP/UDS connect RTT samples to `fallback_dest`.
    pub connect_rtt_samples: Vec<Duration>,
    /// Median TCP/UDS connect RTT across `connect_rtt_samples`, if measured.
    pub connect_rtt_median: Option<Duration>,
    /// Measured `ClientHello -> ServerHello` wire RTT samples (excluding connect).
    pub ch_sh_rtt_samples: Vec<Duration>,
    /// Median `ClientHello -> ServerHello` wire RTT across `ch_sh_rtt_samples`,
    /// if measured.
    pub ch_sh_rtt_median: Option<Duration>,
    /// Median Absolute Deviation (MAD) jitter across `ch_sh_rtt_samples`,
    /// if measured.
    pub ch_sh_rtt_jitter: Option<Duration>,
}

impl Default for FallbackProfile {
    fn default() -> Self {
        Self {
            cipher_suite: None,
            key_share_group: None,
            sh_ext_order: Vec::new(),
            sent_ccs: true,
            flight_record_lens: Vec::new(),
            total_flight_bytes: DEFAULT_TARGET_FLIGHT_BYTES,
            initial_flight_nst_lens: Vec::new(),
            post_handshake_nst_lens: Vec::new(),
            post_handshake_record_lens: Vec::new(),
            rtt_samples: Vec::new(),
            rtt_median: None,
            rtt_jitter: None,
            connect_rtt_samples: Vec::new(),
            connect_rtt_median: None,
            ch_sh_rtt_samples: Vec::new(),
            ch_sh_rtt_median: None,
            ch_sh_rtt_jitter: None,
        }
    }
}

impl FallbackProfile {
    /// Creates a profile targeting a specific total Server Flight length with
    /// default suite/group selection and no post-handshake tickets.
    pub const fn with_total_flight_bytes(total_flight_bytes: usize) -> Self {
        Self {
            cipher_suite: None,
            key_share_group: None,
            sh_ext_order: Vec::new(),
            sent_ccs: true,
            flight_record_lens: Vec::new(),
            total_flight_bytes,
            initial_flight_nst_lens: Vec::new(),
            post_handshake_nst_lens: Vec::new(),
            post_handshake_record_lens: Vec::new(),
            rtt_samples: Vec::new(),
            rtt_median: None,
            rtt_jitter: None,
            connect_rtt_samples: Vec::new(),
            connect_rtt_median: None,
            ch_sh_rtt_samples: Vec::new(),
            ch_sh_rtt_median: None,
            ch_sh_rtt_jitter: None,
        }
    }

    /// Appends an observed total (`connect + ClientHello -> ServerHello`) RTT
    /// sample (up to `MAX_PROBE_RTT_SAMPLES`) and recomputes RTT statistics.
    pub fn record_rtt_sample(&mut self, sample: Duration) {
        if self.rtt_samples.len() < MAX_PROBE_RTT_SAMPLES {
            self.rtt_samples.push(sample);
        }
        self.recompute_rtt_stats();
    }

    /// Appends a split RTT observation (`connect_rtt`, `ch_sh_rtt`, and total
    /// `connect + ClientHello -> ServerHello` RTT, each capped at
    /// `MAX_PROBE_RTT_SAMPLES`) and recomputes all median/MAD statistics.
    pub fn record_split_rtt_sample(
        &mut self,
        connect_rtt: Duration,
        ch_sh_rtt: Duration,
        total_rtt: Duration,
    ) {
        if self.connect_rtt_samples.len() < MAX_PROBE_RTT_SAMPLES {
            self.connect_rtt_samples.push(connect_rtt);
        }
        if self.ch_sh_rtt_samples.len() < MAX_PROBE_RTT_SAMPLES {
            self.ch_sh_rtt_samples.push(ch_sh_rtt);
        }
        if self.rtt_samples.len() < MAX_PROBE_RTT_SAMPLES {
            self.rtt_samples.push(total_rtt);
        }
        self.recompute_rtt_stats();
    }

    /// Recomputes median and Median Absolute Deviation (MAD) jitter across
    /// `rtt_samples`, `connect_rtt_samples`, and `ch_sh_rtt_samples`.
    pub fn recompute_rtt_stats(&mut self) {
        if let Some((median, mad)) = median_and_mad(&self.rtt_samples) {
            self.rtt_median = Some(median);
            self.rtt_jitter = Some(mad);
        } else {
            self.rtt_median = None;
            self.rtt_jitter = None;
        }
        self.connect_rtt_median = median_and_mad(&self.connect_rtt_samples).map(|(m, _)| m);
        if let Some((median, mad)) = median_and_mad(&self.ch_sh_rtt_samples) {
            self.ch_sh_rtt_median = Some(median);
            // Leave `ch_sh_rtt_jitter` as `None` when fewer than 2 samples were
            // collected or observed MAD is zero so `compute_second_rtt_delay`
            // falls back to `(base / 10).min(MAX_SECOND_RTT_JITTER)` instead of
            // sleeping a zero-variance constant duration.
            self.ch_sh_rtt_jitter =
                (self.ch_sh_rtt_samples.len() >= 2 && !mad.is_zero()).then_some(mad);
        } else {
            self.ch_sh_rtt_median = None;
            self.ch_sh_rtt_jitter = None;
        }
    }

    /// Computes a single bounded 2nd-RTT (`ClientFinished -> post-handshake
    /// NST / first server application reply`) timing compensation delay from
    /// `ch_sh_rtt_median` ± MAD jitter (falling back to `base / 10` clamped to
    /// [`MAX_SECOND_RTT_JITTER`] when `ch_sh_rtt_jitter` is `None`, while an
    /// explicit `Some(Duration::ZERO)` disables jitter).
    ///
    /// Returns `None` (0 ms) when `ch_sh_rtt_median` is unmeasured or below
    /// [`MIN_SECOND_RTT_COMPENSATION_THRESHOLD`] (2 ms, avoiding overhead on
    /// local/loopback decoys), and clamps the result to
    /// [`MAX_SECOND_RTT_DELAY`].
    pub fn compute_second_rtt_delay<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> Option<Duration> {
        let base = self.ch_sh_rtt_median?;
        if base < MIN_SECOND_RTT_COMPENSATION_THRESHOLD {
            return None;
        }
        let max_jitter = self
            .ch_sh_rtt_jitter
            .unwrap_or_else(|| base / 10)
            .min(MAX_SECOND_RTT_JITTER);
        let base_us = u64::try_from(base.as_micros()).unwrap_or(u64::MAX);
        let jitter_us = u64::try_from(max_jitter.as_micros()).unwrap_or(u64::MAX);
        let delay_us = if jitter_us > 0 {
            let low = base_us.saturating_sub(jitter_us);
            let high = base_us.saturating_add(jitter_us);
            rng.gen_range(low..=high)
        } else {
            base_us
        };
        let capped = Duration::from_micros(delay_us).min(MAX_SECOND_RTT_DELAY);
        if capped.is_zero() { None } else { Some(capped) }
    }

    /// Sleeps for [`Self::compute_second_rtt_delay`] if non-zero and returns
    /// `true` iff a compensation delay was applied.
    pub async fn apply_second_rtt_delay(&self) -> bool {
        if let Some(delay) = self.compute_second_rtt_delay(&mut rand::rngs::OsRng) {
            tokio::time::sleep(delay).await;
            true
        } else {
            false
        }
    }
}

fn median_and_mad(samples: &[Duration]) -> Option<(Duration, Duration)> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let median = duration_median(&sorted);
    let mut devs: Vec<Duration> = sorted
        .iter()
        .map(|&d| {
            if d >= median {
                d.saturating_sub(median)
            } else {
                median.saturating_sub(d)
            }
        })
        .collect();
    devs.sort_unstable();
    Some((median, duration_median(&devs)))
}

fn duration_median(sorted: &[Duration]) -> Duration {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        lo.saturating_add(hi.saturating_sub(lo) / 2)
    }
}

/// Authentication policy used when verifying a `fallback_dest` server's
/// TLS 1.3 identity in `own_cert` mode.
#[derive(Debug, Clone, Default)]
pub struct FallbackAuthPolicy {
    /// Optional custom trust roots (when `None`, bundled `webpki-roots` are used).
    pub custom_roots: Option<Vec<CertificateDer<'static>>>,
    /// Optional non-empty leaf certificate DER SHA-256 pins (OR-matched in constant time).
    pub pinned_cert_sha256: Vec<CertSha256>,
    /// Optional Unix timestamp override for deterministic certificate expiry tests.
    pub unix_now: Option<u64>,
}

/// Cryptographically authenticated TLS 1.3 identity of a probed `fallback_dest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFallbackIdentity {
    /// Normalized lowercase DNS SNI authenticated during the probe.
    pub sni: String,
    /// Leaf certificate DER SHA-256 digest.
    pub leaf_cert_sha256: CertSha256,
    /// Canonical and raw SPKI public key fingerprints of the leaf certificate.
    pub pubkey: CertPublicKeyFingerprint,
    /// Monotonic timestamp recorded immediately when `Server Finished` and
    /// identity verification succeeded (before any shaping tail or RTT wait).
    pub verified_at: Instant,
}

/// Result of authenticating a probed `fallback_dest` TLS 1.3 server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackIdentityOutcome {
    /// Strict RFC 8446 handshake (`CertificateVerify` + `Server Finished`),
    /// canonical public key extraction, WebPKI chain/expiry/SNI verification,
    /// and any configured leaf pin all succeeded.
    Authenticated(VerifiedFallbackIdentity),
    /// `CertificateVerify` signature and `Server Finished` succeeded
    /// (cryptographic key possession proven), even though WebPKI/name/pin
    /// authentication failed — usable to detect and latch key conflicts.
    KeyPossessionProven {
        /// Canonical and raw SPKI public key fingerprints proven by `CertificateVerify`.
        pubkey: CertPublicKeyFingerprint,
        /// Reason WebPKI or pin authentication failed.
        auth_failure: String,
    },
    /// Transport, handshake, signature, Finished, or public key extraction
    /// failed; private key possession was not proven.
    Unverified {
        /// Human-readable failure reason.
        reason: String,
        /// `true` iff every TCP/UDS connect attempt failed immediately with
        /// `ConnectionRefused` or `AddrNotAvailable`.
        connect_refused: bool,
    },
}

/// Combined outcome of an authenticated `fallback_dest` TLS 1.3 probe,
/// separating security identity from optional handshake shaping data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedFallbackProbeResult {
    /// Optional traffic-shaping profile captured on the same connection
    /// (never used for security authorization).
    pub profile: Option<FallbackProfile>,
    /// Authentication outcome for the probed `fallback_dest`.
    pub identity: FallbackIdentityOutcome,
}

fn is_connect_refused_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::AddrNotAvailable
    )
}

fn unverified_outcome(reason: impl Into<String>, connect_refused: bool) -> FallbackIdentityOutcome {
    FallbackIdentityOutcome::Unverified {
        reason: reason.into(),
        connect_refused,
    }
}

/// Connects to the first reachable address in `tcp_addrs` strictly before
/// `probe_deadline`, guarding each iteration against Tokio `Timeout::poll`'s
/// initial inner poll so no `TcpStream::connect` SYN is emitted at or after
/// `probe_deadline`.
pub(crate) async fn connect_first_tcp_before_deadline(
    tcp_addrs: &[SocketAddr],
    probe_deadline: Instant,
) -> Result<(TcpStream, SocketAddr, Instant), (String, bool)> {
    let mut all_refused = !tcp_addrs.is_empty();
    let mut last_reason = String::from("TCP connect failed");
    for &addr in tcp_addrs {
        if Instant::now() >= probe_deadline {
            all_refused = false;
            last_reason = format!("TCP connect to {addr} timed out");
            break;
        }
        let attempt_started_at = Instant::now();
        match timeout_at(probe_deadline, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr, attempt_started_at)),
            Ok(Err(err)) => {
                if !is_connect_refused_error(&err) {
                    all_refused = false;
                }
                last_reason = format!("TCP connect to {addr} failed: {err}");
            }
            Err(_) => {
                all_refused = false;
                last_reason = format!("TCP connect to {addr} timed out");
                break;
            }
        }
    }
    Err((last_reason, all_refused))
}

enum FallbackShapingStream {
    Tcp(VerifiedHandshakeTail<DeadlineWriter<TcpStream>>),
    #[cfg(unix)]
    Unix(VerifiedHandshakeTail<DeadlineWriter<tokio::net::UnixStream>>),
}

/// Optional Stage 2 shaping-telemetry collector returned by
/// [`verify_fallback_identity_fast`] after Stage 1 TLS 1.3 identity
/// authentication has already completed.
///
/// Dropping this handle closes the connection immediately without waiting for
/// post-handshake `NewSessionTicket` records or extra RTT probes.
pub struct FallbackShapingSession {
    stream: FallbackShapingStream,
    fallback_dest: String,
    connected_addr: Option<SocketAddr>,
    normalized_sni: String,
    probe_timeout: Duration,
    probe_deadline: Instant,
    options: FallbackProbeOptions,
}

impl std::fmt::Debug for FallbackShapingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackShapingSession")
            .field("fallback_dest", &self.fallback_dest)
            .field("connected_addr", &self.connected_addr)
            .field("normalized_sni", &self.normalized_sni)
            .finish_non_exhaustive()
    }
}

impl FallbackShapingSession {
    /// Completes `Client Finished`, observes initial & post-handshake NSTs,
    /// and collects extra RTT samples within the original probe deadline to
    /// produce a shaping-only [`FallbackProfile`].
    pub async fn collect_profile(self) -> Option<FallbackProfile> {
        let deadline = self.probe_deadline;
        self.collect_profile_inner(POST_HANDSHAKE_PROBE_WINDOW, deadline)
            .await
    }

    /// Completes Stage 2 shaping collection with explicit upper bounds on the
    /// post-handshake NST wait window (`post_hs_window`) and total remaining
    /// shaping budget (`max_budget`), ensuring short verification TTLs are
    /// never exhausted by shaping telemetry.
    pub async fn collect_profile_with_budget(
        self,
        post_hs_window: Duration,
        max_budget: Duration,
    ) -> Option<FallbackProfile> {
        self.collect_profile_until(post_hs_window, Instant::now() + max_budget)
            .await
    }

    /// Completes Stage 2 shaping collection bounded by a caller-supplied
    /// batch-wide absolute deadline (`shared_deadline`, decoupled from Stage
    /// 1's `probe_deadline`) and `post_hs_window`.
    pub async fn collect_profile_until(
        self,
        post_hs_window: Duration,
        shared_deadline: Instant,
    ) -> Option<FallbackProfile> {
        if Instant::now() >= shared_deadline {
            return None;
        }
        let clamped_post_hs = post_hs_window.min(POST_HANDSHAKE_PROBE_WINDOW);
        self.collect_profile_inner(clamped_post_hs, shared_deadline)
            .await
    }

    async fn collect_profile_inner(
        self,
        post_hs_window: Duration,
        shaping_deadline: Instant,
    ) -> Option<FallbackProfile> {
        if Instant::now() >= shaping_deadline {
            return None;
        }
        let mut profile = match self.stream {
            FallbackShapingStream::Tcp(tail) => timeout_at(
                shaping_deadline,
                collect_verified_handshake_profile_tail(tail, post_hs_window, shaping_deadline),
            )
            .await
            .ok()
            .flatten()?,
            #[cfg(unix)]
            FallbackShapingStream::Unix(tail) => timeout_at(
                shaping_deadline,
                collect_verified_handshake_profile_tail(tail, post_hs_window, shaping_deadline),
            )
            .await
            .ok()
            .flatten()?,
        };

        let target_samples = self
            .options
            .rtt_sample_count
            .clamp(1, MAX_PROBE_RTT_SAMPLES);
        if target_samples > 1 {
            let rtt_deadline = (Instant::now() + self.probe_timeout).min(shaping_deadline);
            for _ in 1..target_samples {
                if rtt_deadline.saturating_duration_since(Instant::now())
                    <= Duration::from_millis(50)
                {
                    break;
                }
                match probe_rtt_once_with_deadline(
                    &self.fallback_dest,
                    self.connected_addr,
                    &self.normalized_sni,
                    self.options.proxy_protocol,
                    rtt_deadline,
                )
                .await
                {
                    Some(sample) => {
                        profile.record_split_rtt_sample(sample.connect, sample.ch_sh, sample.total);
                    }
                    None => break,
                }
            }
        }

        profile.total_flight_bytes = profile
            .total_flight_bytes
            .clamp(MIN_PROBED_FLIGHT_BYTES, MAX_PROBED_FLIGHT_BYTES);
        profile
            .flight_record_lens
            .retain(|&len| (18..=crate::record::MAX_AEAD_CIPHERTEXT_LEN).contains(&len));
        sanitize_nst_lens(&mut profile.initial_flight_nst_lens);
        sanitize_nst_lens(&mut profile.post_handshake_nst_lens);
        profile
            .post_handshake_record_lens
            .clone_from(&profile.post_handshake_nst_lens);
        profile.recompute_rtt_stats();
        Some(profile)
    }
}

/// Connects to `fallback_dest` (or pre-resolved `resolved_addr`) and performs
/// **Stage 1 only**: strict RFC 8446 TLS 1.3 handshake verifying
/// `CertificateVerify`, `Server Finished`, canonical public key extraction,
/// WebPKI chain/expiry/SNI, and optional leaf certificate pins.
///
/// Returns `(FallbackIdentityOutcome, Option<FallbackShapingSession>)`
/// immediately upon `Server Finished` + identity verification without waiting
/// for post-handshake `NewSessionTicket` windows or additional RTT probes.
/// Callers can evaluate conflicts immediately and optionally run
/// [`FallbackShapingSession::collect_profile_with_budget`] only when shaping
/// telemetry is needed.
pub async fn verify_fallback_identity_fast(
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
    auth_policy: &FallbackAuthPolicy,
) -> (FallbackIdentityOutcome, Option<FallbackShapingSession>) {
    verify_fallback_identity_with_deadline(
        fallback_dest,
        resolved_addr,
        sni,
        probe_timeout,
        options,
        auth_policy,
        None,
    )
    .await
}

/// Authenticates a fallback subject to an optional absolute deadline shared with subsequent shaping.
#[allow(clippy::too_many_lines)]
pub async fn verify_fallback_identity_with_deadline(
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
    auth_policy: &FallbackAuthPolicy,
    shared_deadline: Option<Instant>,
) -> (FallbackIdentityOutcome, Option<FallbackShapingSession>) {
    let normalized_sni = sni.trim().to_ascii_lowercase();
    if normalized_sni.is_empty()
        || is_ip_literal(&normalized_sni)
        || normalized_sni.ends_with('.')
        || !matches!(
            ServerName::try_from(normalized_sni.as_str()),
            Ok(ServerName::DnsName(_))
        )
    {
        return (
            unverified_outcome(
                format!("invalid DNS SNI '{sni}' for authenticated fallback probe"),
                false,
            ),
            None,
        );
    }

    let probe_deadline = Instant::now() + probe_timeout;
    let probe_deadline = shared_deadline.map_or(probe_deadline, |d| d.min(probe_deadline));
    if Instant::now() >= probe_deadline {
        return (unverified_outcome("probe deadline expired", false), None);
    }

    if let Some(uds_path) = parse_unix_fallback_path(fallback_dest) {
        #[cfg(unix)]
        {
            let probe_started_at = Instant::now();
            let stream =
                match timeout_at(probe_deadline, tokio::net::UnixStream::connect(uds_path)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => {
                        return (
                            unverified_outcome(
                                format!("Unix socket connect failed: {err}"),
                                is_connect_refused_error(&err),
                            ),
                            None,
                        );
                    }
                    Err(_) => {
                        return (
                            unverified_outcome("Unix socket connect timed out", false),
                            None,
                        );
                    }
                };
            let connect_rtt = probe_started_at.elapsed();
            let mut stream = DeadlineWriter::with_optional_deadline(stream, shared_deadline);
            if options.proxy_protocol != ProxyProtocolVersion::Disabled {
                if Instant::now() >= probe_deadline {
                    return (
                        unverified_outcome("PROXY protocol header write timed out", false),
                        None,
                    );
                }
                let hdr = encode_proxy_protocol_header(options.proxy_protocol, None, None);
                match timeout_at(probe_deadline, async {
                    stream.write_all(&hdr).await?;
                    stream.flush().await
                })
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        return (
                            unverified_outcome(
                                format!("PROXY protocol header write failed: {err}"),
                                false,
                            ),
                            None,
                        );
                    }
                    Err(_) => {
                        return (
                            unverified_outcome("PROXY protocol header write timed out", false),
                            None,
                        );
                    }
                }
            }
            if Instant::now() >= probe_deadline {
                return (
                    unverified_outcome("TLS 1.3 fallback identity probe timed out", false),
                    None,
                );
            }
            let Ok((identity, tail)) = timeout_at(
                probe_deadline,
                verify_server_handshake_identity_with_connect_rtt(
                    stream,
                    &normalized_sni,
                    probe_started_at,
                    connect_rtt,
                    auth_policy,
                ),
            )
            .await
            else {
                return (
                    unverified_outcome("TLS 1.3 fallback identity probe timed out", false),
                    None,
                );
            };
            let shaping = tail.map(|t| FallbackShapingSession {
                stream: FallbackShapingStream::Unix(t),
                fallback_dest: fallback_dest.to_owned(),
                connected_addr: None,
                normalized_sni,
                probe_timeout,
                probe_deadline,
                options,
            });
            return (identity, shaping);
        }
        #[cfg(not(unix))]
        {
            let _ = (
                uds_path,
                resolved_addr,
                &options,
                auth_policy,
                probe_deadline,
            );
            return (
                unverified_outcome(
                    "Unix domain socket fallback is unsupported on this platform",
                    false,
                ),
                None,
            );
        }
    }

    let tcp_addrs: Vec<SocketAddr> = if let Some(addr) = resolved_addr {
        vec![addr]
    } else if let Ok(addr) = fallback_dest.parse::<SocketAddr>() {
        vec![addr]
    } else {
        match timeout_at(probe_deadline, tokio::net::lookup_host(fallback_dest)).await {
            Ok(Ok(iter)) => {
                let addrs: Vec<SocketAddr> = iter.collect();
                if addrs.is_empty() {
                    return (
                        unverified_outcome(
                            format!("DNS lookup for '{fallback_dest}' returned no addresses"),
                            false,
                        ),
                        None,
                    );
                }
                addrs
            }
            Ok(Err(err)) => {
                return (
                    unverified_outcome(
                        format!("DNS lookup for '{fallback_dest}' failed: {err}"),
                        false,
                    ),
                    None,
                );
            }
            Err(_) => {
                return (
                    unverified_outcome(
                        format!("DNS lookup for '{fallback_dest}' timed out"),
                        false,
                    ),
                    None,
                );
            }
        }
    };

    let (stream, addr, probe_started_at) =
        match connect_first_tcp_before_deadline(&tcp_addrs, probe_deadline).await {
            Ok(conn) => conn,
            Err((last_reason, all_refused)) => {
                return (unverified_outcome(last_reason, all_refused), None);
            }
        };
    let connect_rtt = probe_started_at.elapsed();
    let _ = stream.set_nodelay(true);
    let local_addr = stream.local_addr().ok();
    let peer_addr = stream.peer_addr().ok();
    let mut stream = DeadlineWriter::with_optional_deadline(stream, shared_deadline);
    if options.proxy_protocol != ProxyProtocolVersion::Disabled {
        if Instant::now() >= probe_deadline {
            return (
                unverified_outcome("PROXY protocol header write timed out", false),
                None,
            );
        }
        let hdr = encode_proxy_protocol_header(options.proxy_protocol, local_addr, peer_addr);
        match timeout_at(probe_deadline, async {
            stream.write_all(&hdr).await?;
            stream.flush().await
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return (
                    unverified_outcome(format!("PROXY protocol header write failed: {err}"), false),
                    None,
                );
            }
            Err(_) => {
                return (
                    unverified_outcome("PROXY protocol header write timed out", false),
                    None,
                );
            }
        }
    }
    if Instant::now() >= probe_deadline {
        return (
            unverified_outcome("TLS 1.3 fallback identity probe timed out", false),
            None,
        );
    }
    let Ok((identity, tail)) = timeout_at(
        probe_deadline,
        verify_server_handshake_identity_with_connect_rtt(
            stream,
            &normalized_sni,
            probe_started_at,
            connect_rtt,
            auth_policy,
        ),
    )
    .await
    else {
        return (
            unverified_outcome("TLS 1.3 fallback identity probe timed out", false),
            None,
        );
    };
    let shaping = tail.map(|t| FallbackShapingSession {
        stream: FallbackShapingStream::Tcp(t),
        fallback_dest: fallback_dest.to_owned(),
        connected_addr: Some(addr),
        normalized_sni,
        probe_timeout,
        probe_deadline,
        options,
    });
    (identity, shaping)
}

/// Connects to `fallback_dest` (or pre-resolved `resolved_addr`), performs a
/// strict RFC 8446 TLS 1.3 handshake verifying `CertificateVerify`,
/// `Server Finished`, canonical public key extraction, WebPKI chain/expiry/SNI,
/// and optional leaf certificate pins, and captures shaping telemetry on the
/// same connection when authentication succeeds.
pub async fn probe_and_verify_fallback_identity(
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
    auth_policy: &FallbackAuthPolicy,
) -> AuthenticatedFallbackProbeResult {
    let (identity, shaping) = verify_fallback_identity_fast(
        fallback_dest,
        resolved_addr,
        sni,
        probe_timeout,
        options,
        auth_policy,
    )
    .await;
    let profile = match shaping {
        Some(session) => session.collect_profile().await,
        None => None,
    };
    AuthenticatedFallbackProbeResult { profile, identity }
}

/// Connects to `fallback_dest`, completes a standard Chrome TLS 1.3 handshake,
/// observes its `ServerHello` choices, encrypted Server Flight record length
/// sequence, and immediate post-handshake `NewSessionTicket` record lengths.
///
/// Returns `None` if `fallback_dest` is unreachable, times out, or does not
/// speak TLS 1.3.
pub async fn probe_fallback_profile(
    fallback_dest: &str,
    sni: &str,
    probe_timeout: Duration,
) -> Option<FallbackProfile> {
    probe_fallback_profile_with_options(
        fallback_dest,
        sni,
        probe_timeout,
        FallbackProbeOptions::default(),
    )
    .await
}

/// Connects to `fallback_dest` (TCP or Unix domain socket, optionally sending
/// an outbound HAProxy PROXY protocol v1/v2 header), completes a standard Chrome
/// TLS 1.3 handshake, and captures a full [`FallbackProfile`] including
/// `sh_ext_order`, `sent_ccs`, initial-flight vs post-`Finished`
/// `NewSessionTicket` lengths, and handshake RTT distribution.
pub async fn probe_fallback_profile_with_options(
    fallback_dest: &str,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
) -> Option<FallbackProfile> {
    probe_fallback_profile_with_resolved_addr(fallback_dest, None, sni, probe_timeout, options)
        .await
}

/// Explicitly pre-resolved transport target for fallback probing.
///
/// Separating TCP (`SocketAddr`) from Unix domain sockets at the type level
/// ensures callers that manage their own bounded single-flight DNS resolver
/// never accidentally fall back to raw `tokio::net::lookup_host` fan-outs when
/// DNS resolution fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedFallbackTarget {
    /// Pre-resolved TCP socket address (never triggers DNS resolution).
    Tcp(SocketAddr),
    /// Unix domain socket path specified by `fallback_dest` (`unix:/path` or `/path`).
    Unix,
}

/// Connects to an explicitly pre-resolved [`ResolvedFallbackTarget`] without
/// ever invoking `tokio::net::lookup_host`, completes a standard Chrome TLS 1.3
/// handshake, and captures a full [`FallbackProfile`].
///
/// Fails closed (returns `None` with zero DNS/network I/O) if `target` does not
/// match `fallback_dest` (e.g., [`ResolvedFallbackTarget::Unix`] for a TCP/DNS
/// `fallback_dest` or [`ResolvedFallbackTarget::Tcp`] for a UDS `fallback_dest`).
pub async fn probe_fallback_profile_resolved(
    fallback_dest: &str,
    target: ResolvedFallbackTarget,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
) -> Option<FallbackProfile> {
    let is_uds = parse_unix_fallback_path(fallback_dest).is_some();
    let tcp_addrs = match (target, is_uds) {
        (ResolvedFallbackTarget::Unix, true) => Vec::new(),
        (ResolvedFallbackTarget::Tcp(addr), false) => vec![addr],
        _ => return None,
    };
    let effective_sni = resolve_probe_sni(fallback_dest, sni);
    let probe_deadline = Instant::now() + probe_timeout;
    probe_fallback_profile_inner(
        fallback_dest,
        &tcp_addrs,
        effective_sni,
        probe_timeout,
        probe_deadline,
        options,
    )
    .await
}

/// Connects to `fallback_dest` (using pre-resolved `resolved_addr` for TCP
/// when provided, or resolving `fallback_dest` once before RTT measurement),
/// completes a standard Chrome TLS 1.3 handshake, and captures a full
/// [`FallbackProfile`] with `connect + ClientHello -> ServerHello` RTT samples.
///
/// Prefer [`probe_fallback_profile_resolved`] when the caller already manages
/// bounded DNS resolution and must guarantee zero implicit DNS fallback.
pub async fn probe_fallback_profile_with_resolved_addr(
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    sni: &str,
    probe_timeout: Duration,
    options: FallbackProbeOptions,
) -> Option<FallbackProfile> {
    let effective_sni = resolve_probe_sni(fallback_dest, sni);
    let probe_deadline = Instant::now() + probe_timeout;

    let tcp_addrs: Vec<SocketAddr> = if parse_unix_fallback_path(fallback_dest).is_some() {
        Vec::new()
    } else if let Some(addr) = resolved_addr {
        vec![addr]
    } else if let Ok(addr) = fallback_dest.parse::<SocketAddr>() {
        vec![addr]
    } else {
        let addrs: Vec<SocketAddr> =
            timeout_at(probe_deadline, tokio::net::lookup_host(fallback_dest))
                .await
                .ok()?
                .ok()?
                .collect();
        if addrs.is_empty() {
            return None;
        }
        addrs
    };

    probe_fallback_profile_inner(
        fallback_dest,
        &tcp_addrs,
        effective_sni,
        probe_timeout,
        probe_deadline,
        options,
    )
    .await
}

async fn probe_fallback_profile_inner(
    fallback_dest: &str,
    tcp_addrs: &[SocketAddr],
    effective_sni: &str,
    probe_timeout: Duration,
    probe_deadline: Instant,
    options: FallbackProbeOptions,
) -> Option<FallbackProfile> {
    let (mut profile, connected_addr) = probe_once_with_deadline(
        fallback_dest,
        tcp_addrs,
        effective_sni,
        options.proxy_protocol,
        probe_deadline,
    )
    .await?;

    let target_samples = options.rtt_sample_count.clamp(1, MAX_PROBE_RTT_SAMPLES);
    if target_samples > 1 {
        let rtt_deadline = Instant::now() + probe_timeout;
        for _ in 1..target_samples {
            if rtt_deadline.saturating_duration_since(Instant::now()) <= Duration::from_millis(50) {
                break;
            }
            match probe_rtt_once_with_deadline(
                fallback_dest,
                connected_addr,
                effective_sni,
                options.proxy_protocol,
                rtt_deadline,
            )
            .await
            {
                Some(sample) => {
                    profile.record_split_rtt_sample(sample.connect, sample.ch_sh, sample.total);
                }
                None => break,
            }
        }
    }

    profile.total_flight_bytes = profile
        .total_flight_bytes
        .clamp(MIN_PROBED_FLIGHT_BYTES, MAX_PROBED_FLIGHT_BYTES);
    profile
        .flight_record_lens
        .retain(|&len| (18..=crate::record::MAX_AEAD_CIPHERTEXT_LEN).contains(&len));
    sanitize_nst_lens(&mut profile.initial_flight_nst_lens);
    sanitize_nst_lens(&mut profile.post_handshake_nst_lens);
    profile
        .post_handshake_record_lens
        .clone_from(&profile.post_handshake_nst_lens);
    profile.recompute_rtt_stats();
    Some(profile)
}

fn sanitize_nst_lens(lens: &mut Vec<usize>) {
    lens.retain(|&len| (36..=MAX_MIRRORED_POST_HS_RECORD_LEN).contains(&len));
    lens.truncate(MAX_MIRRORED_POST_HS_RECORDS);
}

async fn probe_once_with_deadline(
    fallback_dest: &str,
    tcp_addrs: &[SocketAddr],
    effective_sni: &str,
    proxy_protocol: ProxyProtocolVersion,
    deadline: Instant,
) -> Option<(FallbackProfile, Option<SocketAddr>)> {
    if Instant::now() >= deadline {
        return None;
    }
    if let Some(uds_path) = parse_unix_fallback_path(fallback_dest) {
        #[cfg(unix)]
        {
            let probe_started_at = Instant::now();
            let stream = timeout_at(deadline, tokio::net::UnixStream::connect(uds_path))
                .await
                .ok()?
                .ok()?;
            let connect_rtt = probe_started_at.elapsed();
            let mut stream = DeadlineWriter::new(stream, deadline);
            if proxy_protocol != ProxyProtocolVersion::Disabled {
                let hdr = encode_proxy_protocol_header(proxy_protocol, None, None);
                timeout_at(deadline, async {
                    stream.write_all(&hdr).await?;
                    stream.flush().await
                })
                .await
                .ok()?
                .ok()?;
            }
            let profile = timeout_at(
                deadline,
                probe_server_handshake_profile(
                    stream,
                    effective_sni,
                    probe_started_at,
                    connect_rtt,
                    POST_HANDSHAKE_PROBE_WINDOW,
                    deadline,
                ),
            )
            .await
            .ok()?
            .ok()?;
            return Some((profile, None));
        }
        #[cfg(not(unix))]
        {
            let _ = (uds_path, effective_sni, proxy_protocol, deadline);
            return None;
        }
    }

    let mut connected: Option<(TcpStream, SocketAddr, Instant)> = None;
    for &addr in tcp_addrs {
        if Instant::now() >= deadline {
            return None;
        }
        let attempt_started_at = Instant::now();
        if let Ok(Ok(stream)) = timeout_at(deadline, TcpStream::connect(addr)).await {
            connected = Some((stream, addr, attempt_started_at));
            break;
        }
    }
    let (stream, connected_addr, probe_started_at) = connected?;
    let connect_rtt = probe_started_at.elapsed();
    let _ = stream.set_nodelay(true);
    let local_addr = stream.local_addr().ok();
    let peer_addr = stream.peer_addr().ok();
    let mut stream = DeadlineWriter::new(stream, deadline);
    if proxy_protocol != ProxyProtocolVersion::Disabled {
        let hdr = encode_proxy_protocol_header(proxy_protocol, local_addr, peer_addr);
        timeout_at(deadline, async {
            stream.write_all(&hdr).await?;
            stream.flush().await
        })
        .await
        .ok()?
        .ok()?;
    }
    let profile = timeout_at(
        deadline,
        probe_server_handshake_profile(
            stream,
            effective_sni,
            probe_started_at,
            connect_rtt,
            POST_HANDSHAKE_PROBE_WINDOW,
            deadline,
        ),
    )
    .await
    .ok()?
    .ok()?;
    Some((profile, Some(connected_addr)))
}

async fn probe_rtt_once_with_deadline(
    fallback_dest: &str,
    resolved_addr: Option<SocketAddr>,
    effective_sni: &str,
    proxy_protocol: ProxyProtocolVersion,
    deadline: Instant,
) -> Option<SplitRttSample> {
    if Instant::now() >= deadline {
        return None;
    }
    if let Some(uds_path) = parse_unix_fallback_path(fallback_dest) {
        #[cfg(unix)]
        {
            let probe_started_at = Instant::now();
            let stream = timeout_at(deadline, tokio::net::UnixStream::connect(uds_path))
                .await
                .ok()?
                .ok()?;
            let connect_rtt = probe_started_at.elapsed();
            let mut stream = DeadlineWriter::new(stream, deadline);
            if proxy_protocol != ProxyProtocolVersion::Disabled {
                let hdr = encode_proxy_protocol_header(proxy_protocol, None, None);
                timeout_at(deadline, async {
                    stream.write_all(&hdr).await?;
                    stream.flush().await
                })
                .await
                .ok()?
                .ok()?;
            }
            return timeout_at(
                deadline,
                probe_server_handshake_rtt(stream, effective_sni, probe_started_at, connect_rtt),
            )
            .await
            .ok()?
            .ok();
        }
        #[cfg(not(unix))]
        {
            let _ = (uds_path, effective_sni, proxy_protocol, deadline);
            return None;
        }
    }

    let addr = resolved_addr?;
    let probe_started_at = Instant::now();
    let stream = timeout_at(deadline, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let connect_rtt = probe_started_at.elapsed();
    let _ = stream.set_nodelay(true);
    let local_addr = stream.local_addr().ok();
    let peer_addr = stream.peer_addr().ok();
    let mut stream = DeadlineWriter::new(stream, deadline);
    if proxy_protocol != ProxyProtocolVersion::Disabled {
        let hdr = encode_proxy_protocol_header(proxy_protocol, local_addr, peer_addr);
        timeout_at(deadline, async {
            stream.write_all(&hdr).await?;
            stream.flush().await
        })
        .await
        .ok()?
        .ok()?;
    }
    timeout_at(
        deadline,
        probe_server_handshake_rtt(stream, effective_sni, probe_started_at, connect_rtt),
    )
    .await
    .ok()?
    .ok()
}

/// Convenience helper returning only the probed Server Flight total wire byte
/// count clamped to `[512, 16000]`.
pub async fn probe_fallback_flight_len(
    fallback_dest: &str,
    sni: &str,
    probe_timeout: Duration,
) -> Option<usize> {
    probe_fallback_profile(fallback_dest, sni, probe_timeout)
        .await
        .map(|p| p.total_flight_bytes)
}

/// Resolves the SNI sent during `fallback_dest` probing, omitting SNI (`""`)
/// when `sni` is empty and `fallback_dest` is a bare IP literal or Unix socket.
pub(crate) fn resolve_probe_sni<'a>(fallback_dest: &'a str, sni: &'a str) -> &'a str {
    let trimmed_sni = sni.trim();
    if !trimmed_sni.is_empty() {
        return if is_ip_literal(trimmed_sni) {
            ""
        } else {
            trimmed_sni
        };
    }
    if parse_unix_fallback_path(fallback_dest).is_some() {
        return "";
    }
    let host = extract_host_from_dest(fallback_dest);
    if is_ip_literal(host) { "" } else { host }
}

fn extract_host_from_dest(dest: &str) -> &str {
    let dest = dest.trim();
    if let Some(bracketed) = dest.strip_prefix('[') {
        if let Some((host, _)) = bracketed.split_once(']') {
            return host;
        }
    }
    if is_ip_literal(dest) {
        return dest;
    }
    dest.rsplit_once(':').map_or(dest, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_nst_lens_filters_bounds_and_truncates() {
        let mut lens = vec![0, 35, 36, 128, 2048, 2049, 256, 512, 1024];
        sanitize_nst_lens(&mut lens);
        assert_eq!(lens, vec![36, 128, 2048, 256]);
    }

    #[test]
    fn rtt_samples_even_median_and_max_sample_cap() {
        let mut prof = FallbackProfile::default();
        assert_eq!(prof.rtt_median, None);
        assert_eq!(prof.rtt_jitter, None);

        // Even sample count (4): sorted [10, 20, 30, 100] -> median (20+30)/2 = 25ms,
        // devs = [15, 5, 5, 75] -> sorted [5, 5, 15, 75] -> jitter = (5+15)/2 = 10ms.
        prof.record_rtt_sample(Duration::from_millis(100));
        prof.record_rtt_sample(Duration::from_millis(10));
        prof.record_rtt_sample(Duration::from_millis(30));
        prof.record_rtt_sample(Duration::from_millis(20));
        assert_eq!(prof.rtt_median, Some(Duration::from_millis(25)));
        assert_eq!(prof.rtt_jitter, Some(Duration::from_millis(10)));

        // Exceeding MAX_PROBE_RTT_SAMPLES = 8 must ignore additional samples.
        for ms in [40, 50, 60, 70, 999, 999] {
            prof.record_rtt_sample(Duration::from_millis(ms));
        }
        assert_eq!(prof.rtt_samples.len(), MAX_PROBE_RTT_SAMPLES);
        assert!(!prof.rtt_samples.contains(&Duration::from_millis(999)));
    }
}
