//! Server-side stealth TLS 1.3 admission, transparent `fallback_dest` relay,
//! and periodic Server Flight length probing.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{SocketAddr, ToSocketAddrs as _},
    path::PathBuf,
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicBool, Ordering as AtomicOrdering},
    },
    time::Duration,
};
#[cfg(test)]
use std::{future::Future, pin::Pin, sync::atomic::AtomicUsize};

use bytes::BytesMut;
use rand::Rng;
use rustls::sign::SigningKey;
use rustls_pki_types::CertificateDer;
use tokio::{
    net::TcpStream,
    sync::{Notify, Semaphore, watch},
    task::JoinSet,
    time,
};
use tracing::{debug, error, info, warn};
use uk_auth::try_unix_now;
use uk_stealth::{
    CertPublicKeyFingerprint, FallbackAuthPolicy, FallbackIdentityOutcome, FallbackProbeOptions,
    FallbackProfile, FallbackRelayLimits, FallbackRelayOptions, FallbackShapingSession,
    ParsedClientHello, ProxyProtocolVersion, ResolvedFallbackTarget, ServerCertProvider, ShortId,
    StealthError, StealthPrivateKey, StealthReplayCache, check_timestamp_skew, derive_auth_key,
    encode_proxy_protocol_header, extract_tls_client_hello_sni, find_short_id_ct,
    min_replay_retention, open_session_id, parse_unix_fallback_path,
    probe_fallback_profile_resolved, read_client_hello_into_buffer, relay_stream_to_fallback,
    relay_stream_to_fallback_after_prefix, relay_to_fallback_with_resolved_addr,
    verify_fallback_identity_fast,
};
use zeroize::Zeroizing;

use crate::AnyError;
use crate::observability::{HandshakeFailureReason, ServerMetrics};
use crate::security::{
    AuthenticationSnapshot, LeaseWriteAttempt, OwnCertAuthorization, OwnCertExpiryOutcome,
    OwnCertKeyStatus, OwnCertLeaseSpec, OwnCertLeaseStatus, OwnCertStatusHandle, SecurityState,
    SelectedFallbackEndpoint, VerifiedFallbackEndpoints,
};

/// Interval between background re-probes of `fallback_dest` Server Flight size.
const FLIGHT_PROBE_REFRESH_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Initial retry interval when a `fallback_dest` Server Flight probe fails.
const FLIGHT_PROBE_RETRY_BASE: Duration = Duration::from_secs(5);

/// Number of `ClientHello -> ServerHello` RTT samples collected per probe cycle.
const FLIGHT_PROBE_RTT_SAMPLES: usize = 3;

/// Timeout for a single `fallback_dest` Server Flight length probe.
const FLIGHT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum Stage 2 post-handshake NST observation window during `own_cert`
/// shaping collection (capped further by `fallback_verification_ttl / 4`).
const MAX_STAGE2_POST_HS_WINDOW: Duration = Duration::from_secs(4);

/// Maximum concurrent per-SNI `fallback_dest` probes in a single probe cycle.
const FLIGHT_PROBE_CONCURRENCY: usize = 4;

/// Maximum authenticated Stage-1 `FallbackShapingSession` sockets retained in
/// memory for Stage-2 flight/NST shaping (at most one per distinct SNI).
/// Identity verification still runs across 100% of `endpoint × SNI` targets;
/// any verified socket beyond this cap is closed immediately after Stage-1
/// records its `FallbackIdentityOutcome`.
const MAX_RETAINED_SHAPING_SESSIONS: usize = 8;

/// Maximum resolved TCP `SocketAddr`s probed and authorized for `own_cert`.
const MAX_OWN_CERT_ENDPOINTS: usize = 16;

/// Maximum distinct `own_cert` UK public keys quarantined in-process across
/// rotations (startup + committed `SIGHUP` generations).
const MAX_QUARANTINED_UK_PUBKEYS: usize = 64;

/// Maximum distinct per-SNI live conflict barrier entries retained for the
/// current `own_cert` generation before failing closed onto
/// `global_reload_fence_seq`.
const MAX_SNI_CONFLICT_BARRIERS: usize = 1024;

/// TTL for cached `fallback_dest` TCP `SocketAddr` DNS resolutions.
const FALLBACK_DNS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum concurrent blocking OS DNS lookups for stealth fallback destinations
/// across the process. Each `OwnedSemaphorePermit` is moved inside
/// `spawn_blocking` so caller timeouts or cancellations never release a permit
/// while `getaddrinfo` is still running on a blocking worker thread.
const FALLBACK_DNS_MAX_CONCURRENT_LOOKUPS: usize = 16;

/// Minimum jittered `ClientHello` pre-read window when `handshake_timeout >= 5s`.
const PREREAD_JITTER_MIN_MS: u64 = 2_500;
/// Maximum jittered `ClientHello` pre-read window when `handshake_timeout >= 5s`.
const PREREAD_JITTER_MAX_MS: u64 = 4_500;
/// Threshold above which absolute `2.5s..=4.5s` pre-read jitter applies; below
/// this, proportional `[55%..=95%]` jitter preserves short handshake budgets.
const PREREAD_JITTER_LARGE_THRESHOLD: Duration = Duration::from_secs(5);
/// Lower floor for proportional pre-read jitter (always clamped by `remaining`).
const PREREAD_JITTER_SHORT_FLOOR: Duration = Duration::from_millis(50);

type FallbackDnsResult = Result<Vec<SocketAddr>, String>;
type FallbackDnsInFlightMap = HashMap<String, watch::Receiver<Option<FallbackDnsResult>>>;

/// Process-wide single-flight DNS resolver for stealth fallback destinations.
///
/// Coalesces concurrent lookups for the same `(host, port)` key and bounds
/// in-flight blocking `getaddrinfo` calls behind a dedicated semaphore whose
/// `OwnedSemaphorePermit` lives inside `spawn_blocking` until resolution exits.
struct FallbackDnsResolver {
    permits: Arc<Semaphore>,
    in_flight: Arc<Mutex<FallbackDnsInFlightMap>>,
}

static FALLBACK_DNS_RESOLVER: LazyLock<FallbackDnsResolver> =
    LazyLock::new(|| FallbackDnsResolver::new(FALLBACK_DNS_MAX_CONCURRENT_LOOKUPS));

impl FallbackDnsResolver {
    fn new(max_concurrent: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
            in_flight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn resolve(&self, dest: &str, timeout: Duration) -> FallbackDnsResult {
        self.resolve_with_lookup(dest, timeout, |target| {
            target
                .to_socket_addrs()
                .map(Iterator::collect)
                .map_err(|err| err.to_string())
        })
        .await
    }

    async fn resolve_with_lookup<F>(
        &self,
        dest: &str,
        timeout: Duration,
        lookup_fn: F,
    ) -> FallbackDnsResult
    where
        F: FnOnce(String) -> FallbackDnsResult + Send + 'static,
    {
        struct InFlightCleanupGuard {
            in_flight: Arc<Mutex<FallbackDnsInFlightMap>>,
            key: String,
            tx: watch::Sender<Option<FallbackDnsResult>>,
            published: bool,
        }

        impl Drop for InFlightCleanupGuard {
            fn drop(&mut self) {
                if !self.published {
                    {
                        let mut guard = self
                            .in_flight
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        guard.remove(&self.key);
                    }
                    let _ = self
                        .tx
                        .send(Some(Err("fallback DNS lookup task aborted".to_owned())));
                }
            }
        }

        let key = dest.trim().to_ascii_lowercase();
        let mut rx = {
            let mut guard = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(&key) {
                existing.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(key.clone(), rx.clone());
                let permits = Arc::clone(&self.permits);
                let in_flight = Arc::clone(&self.in_flight);
                let dest_owned = dest.to_owned();
                let key_owned = key.clone();
                tokio::spawn(async move {
                    let mut cleanup = InFlightCleanupGuard {
                        in_flight,
                        key: key_owned,
                        tx,
                        published: false,
                    };
                    let result = match permits.acquire_owned().await {
                        Ok(permit) => tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            lookup_fn(dest_owned)
                        })
                        .await
                        .unwrap_or_else(|err| {
                            Err(format!("fallback DNS lookup worker failed: {err}"))
                        }),
                        Err(_) => Err("fallback DNS semaphore closed".to_owned()),
                    };
                    {
                        let mut map = cleanup
                            .in_flight
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        map.remove(&cleanup.key);
                    }
                    cleanup.published = true;
                    let _ = cleanup.tx.send(Some(result));
                });
                rx
            }
        };

        match time::timeout(timeout, rx.wait_for(Option::is_some)).await {
            Ok(Ok(value)) => value
                .as_ref()
                .cloned()
                .unwrap_or_else(|| Err("fallback DNS lookup produced no result".to_owned())),
            Ok(Err(_)) => Err(format!(
                "DNS lookup for fallback_dest '{dest}' channel closed"
            )),
            Err(_) => Err(format!("DNS lookup for fallback_dest '{dest}' timed out")),
        }
    }
}

/// Minimum decoy median RTT required before mirroring RTT delay (skips loopback).
const MIN_MIRRORED_RTT_THRESHOLD: Duration = Duration::from_millis(2);

/// Maximum synthetic decoy RTT delay applied before sending `ServerHello`.
const MAX_MIRRORED_RTT_DELAY: Duration = Duration::from_secs(2);

/// Maximum jitter half-width around `rtt_median` when mirroring decoy RTT.
const MAX_MIRRORED_RTT_JITTER: Duration = Duration::from_millis(250);

/// Configured server stealth certificate mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StealthServerMode {
    /// Mode A: real CA-issued certificate + local fallback server.
    OwnCert,
    /// Mode B: static self-signed certificate + RFC 8446 §5.4 padding + decoy fallback.
    PinnedSelfSigned,
    /// Mode C: REALITY ephemeral HMAC-SHA512 certificate + RFC 8446 §5.4 padding + decoy fallback.
    Reality,
}

impl StealthServerMode {
    /// Parses `"own_cert"`, `"pinned_self_signed"`, or `"reality"`.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "own_cert" => Some(Self::OwnCert),
            "pinned_self_signed" => Some(Self::PinnedSelfSigned),
            "reality" => Some(Self::Reality),
            _ => None,
        }
    }

    /// Canonical lowercase configuration string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnCert => "own_cert",
            Self::PinnedSelfSigned => "pinned_self_signed",
            Self::Reality => "reality",
        }
    }

    /// Whether this mode uses RFC 8446 §5.4 padding aligned to `fallback_dest`.
    pub const fn uses_flight_padding(self) -> bool {
        matches!(self, Self::OwnCert | Self::PinnedSelfSigned | Self::Reality)
    }

    /// Whether this mode requires positive proof that `fallback_dest` uses a
    /// distinct public key (SPKI) from the server's leaf certificate before
    /// advertising readiness or admitting stealth connections.
    pub const fn requires_distinct_fallback_spki(self) -> bool {
        matches!(self, Self::OwnCert)
    }

    /// Whether this mode requires a static TLS certificate & private key on disk.
    pub const fn requires_tls_cert(self) -> bool {
        matches!(self, Self::OwnCert | Self::PinnedSelfSigned)
    }
}

/// Per-generation hot-reloadable stealth identity state stored in
/// [`crate::security::SecurityState`].
#[derive(Clone)]
pub(crate) struct StealthIdentitySnapshot {
    /// Active credential `short_id`s paired with their corresponding `key_id`
    /// bytes (constant-time scanned on admission; rotated atomically on `SIGHUP`).
    pub(crate) short_ids: Arc<Vec<(ShortId, Vec<u8>)>>,
    /// Certificate chain for `OwnCert` / `PinnedSelfSigned` (`None` in `Reality`).
    pub(crate) certs: Option<Arc<Vec<CertificateDer<'static>>>>,
    /// Canonical and raw SPKI public key fingerprints of `certs[0]` for
    /// `OwnCert` / `PinnedSelfSigned` (`None` in `Reality`).
    pub(crate) leaf_pubkey: Option<CertPublicKeyFingerprint>,
    /// Private signing key for `OwnCert` / `PinnedSelfSigned` (`None` in `Reality`).
    pub(crate) signing_key: Option<Arc<dyn SigningKey>>,
    /// Lowercased `ClientHello` SNI allowlist (empty = unrestricted for non-`own_cert`).
    pub(crate) server_names: Arc<Vec<String>>,
    /// Transparent fallback idle timeout and per-direction bandwidth limits.
    pub(crate) fallback_limits: FallbackRelayLimits,
    /// Authentication policy used when verifying `own_cert` fallback servers.
    pub(crate) fallback_auth_policy: FallbackAuthPolicy,
}

/// Verdict produced by `probe_startup_own_cert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnCertProbeVerdict {
    /// All endpoints/SNIs passed TLS 1.3 authentication with distinct public keys.
    VerifiedDistinct,
    /// Verification was inconclusive or failed without proving a UK key conflict.
    Unknown { reason: String },
    /// At least one probed fallback target proved possession of a public key
    /// equivalent to this generation's UK leaf certificate.
    Conflicted { sni: String, pubkey_hex: String },
}

/// Freshly verified `own_cert` state produced during two-phase `SIGHUP`
/// validation before conditional atomic commit.
pub(crate) struct OwnCertCandidateReload {
    pub(crate) expected_generation: u64,
    pub(crate) expected_epoch_if_same_key: Option<u64>,
    pub(crate) probe_seq: u64,
    pub(crate) authorization: OwnCertAuthorization,
    pub(crate) default_profile: FallbackProfile,
    pub(crate) profiles_by_sni: HashMap<String, FallbackProfile>,
}

#[derive(Debug, Clone)]
enum ResolvedOwnCertEndpoints {
    Unix(PathBuf),
    Tcp(Vec<SocketAddr>),
}

struct OwnCertVerifiedOutcome {
    authorization: OwnCertAuthorization,
    default_profile: FallbackProfile,
    profiles_by_sni: HashMap<String, FallbackProfile>,
}

enum OwnCertBackendOutcome {
    Verified(Box<OwnCertVerifiedOutcome>),
    Unknown {
        reason: String,
    },
    LiveConflicted {
        sni: String,
        pubkey_hex: String,
        conflicted_snis: Vec<String>,
    },
    CandidateConflicted {
        sni: String,
        pubkey_hex: String,
        quarantined_prior_key: bool,
    },
}

#[derive(Debug, Default)]
struct ProbeApplyCoordinator {
    next_probe_seq: u64,
    last_applied_probe_seq: u64,
    /// Global monotonic fence applied to all `own_cert` `SIGHUP` commits for
    /// non-per-SNI observations (startup, committed reloads, cancel-guard
    /// isolation, non-conflict background applications, and fail-closed
    /// overflow/empty-SNI fallbacks from `sni_conflict_barriers`).
    global_reload_fence_seq: u64,
    /// Bounded per-SNI live conflict barriers (`normalized_sni -> barrier_seq`)
    /// for the currently active `own_cert` generation. Cleared atomically when
    /// a new generation commits.
    sni_conflict_barriers: HashMap<String, u64>,
    /// Fail-closed quarantined process-wide history of every `own_cert` UK leaf
    /// public key active in this `uk-server` process (startup + every committed
    /// `SIGHUP` generation). Never evicts older entries; once full
    /// (`MAX_QUARANTINED_UK_PUBKEYS`), introducing a new distinct UK key is
    /// refused before publishing a new generation until process restart.
    known_uk_pubkeys: Vec<CertPublicKeyFingerprint>,
    /// Set when an outer `SIGHUP` cancellation/timeout aborts live-generation
    /// checks after a candidate conflict was already observed. Forces the
    /// background probe loop to immediately run a fresh independent live
    /// verification cycle (zero backoff sleep) before readiness can recover.
    pending_live_reverify_generation: Option<u64>,
    /// Latched whenever a control-plane caller requests an explicit immediate
    /// probe refresh (e.g. `SIGHUP` timeout or non-`own_cert` `server_names`
    /// update). Guarded by `probe_apply_lock` so `commit_own_cert_reload()`
    /// atomically clears stale pre-commit requests upon succeeding without
    /// racing against concurrent post-publish `notify_probe_refresh()` calls.
    probe_refresh_requested: bool,
}

impl ProbeApplyCoordinator {
    fn allocate_probe_seq(&mut self) -> u64 {
        self.next_probe_seq = self.next_probe_seq.saturating_add(1);
        self.next_probe_seq
    }

    fn advance_global_fence(&mut self, seq: u64) {
        self.last_applied_probe_seq = self.last_applied_probe_seq.max(seq);
        self.global_reload_fence_seq = self.global_reload_fence_seq.max(seq);
    }

    /// Allocates and records a live-generation conflict barrier for `sni`.
    ///
    /// Always advances `last_applied_probe_seq` monotonically. Records the
    /// barrier under the trimmed, ASCII-lowercased SNI key so an in-flight
    /// `SIGHUP` removing a collided `active_only` SNI while rotating to a new
    /// UK key is not self-fenced, whereas any reload retaining `sni` is
    /// deterministically fenced. Fails closed onto `global_reload_fence_seq`
    /// if `sni` is empty or inserting a new distinct key would exceed
    /// [`MAX_SNI_CONFLICT_BARRIERS`].
    fn record_live_conflict_barrier(&mut self, sni: &str) -> u64 {
        let barrier_seq = self.allocate_probe_seq();
        self.last_applied_probe_seq = self.last_applied_probe_seq.max(barrier_seq);
        let normalized = sni.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            self.global_reload_fence_seq = self.global_reload_fence_seq.max(barrier_seq);
            return barrier_seq;
        }
        if let Some(existing) = self.sni_conflict_barriers.get_mut(&normalized) {
            *existing = (*existing).max(barrier_seq);
        } else if self.sni_conflict_barriers.len() < MAX_SNI_CONFLICT_BARRIERS {
            self.sni_conflict_barriers.insert(normalized, barrier_seq);
        } else {
            self.global_reload_fence_seq = self.global_reload_fence_seq.max(barrier_seq);
        }
        barrier_seq
    }

    fn contains_uk_pubkey(&self, pubkey: &CertPublicKeyFingerprint) -> bool {
        self.known_uk_pubkeys
            .iter()
            .any(|existing| existing.is_equivalent_ct(pubkey))
    }

    fn can_record_uk_pubkey(&self, pubkey: &CertPublicKeyFingerprint) -> bool {
        self.contains_uk_pubkey(pubkey) || self.known_uk_pubkeys.len() < MAX_QUARANTINED_UK_PUBKEYS
    }

    /// Records `pubkey` in the fail-closed quarantine history without ever
    /// evicting earlier keys. Returns `Ok(true)` if inserted, `Ok(false)` if
    /// already present (zero slots consumed), or `Err(())` if capacity is full
    /// and `pubkey` is distinct from all previously active keys.
    fn try_record_uk_pubkey(&mut self, pubkey: CertPublicKeyFingerprint) -> Result<bool, ()> {
        if self.contains_uk_pubkey(&pubkey) {
            return Ok(false);
        }
        if self.known_uk_pubkeys.len() >= MAX_QUARANTINED_UK_PUBKEYS {
            return Err(());
        }
        self.known_uk_pubkeys.push(pubkey);
        Ok(true)
    }

    fn snapshot_known_uk_pubkeys(&self) -> Vec<CertPublicKeyFingerprint> {
        self.known_uk_pubkeys.clone()
    }
}

#[cfg(test)]
type Stage1ConsumedHook = Arc<dyn Fn(&str, Option<time::Instant>) + Send + Sync>;

#[cfg(test)]
type Stage1WorkerHook =
    Arc<dyn Fn(&str, bool) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Deterministic test-only rendezvous barrier paused immediately after TCP/UDS
/// upstream connect and immediately before the final pre-first-write lease check.
#[cfg(test)]
pub(crate) struct PreFirstWriteHook {
    arrived: Notify,
    release: Notify,
    arrived_flag: std::sync::atomic::AtomicBool,
    released_flag: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl PreFirstWriteHook {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            arrived: Notify::new(),
            release: Notify::new(),
            arrived_flag: std::sync::atomic::AtomicBool::new(false),
            released_flag: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) async fn wait_arrived(&self) {
        while !self.arrived_flag.load(std::sync::atomic::Ordering::Acquire) {
            let notified = self.arrived.notified();
            if self.arrived_flag.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    pub(crate) fn release(&self) {
        self.released_flag
            .store(true, std::sync::atomic::Ordering::Release);
        self.release.notify_waiters();
    }

    async fn arrive_and_wait(&self) {
        self.arrived_flag
            .store(true, std::sync::atomic::Ordering::Release);
        self.arrived.notify_waiters();
        while !self
            .released_flag
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let notified = self.release.notified();
            if self
                .released_flag
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return;
            }
            notified.await;
        }
    }
}

fn format_sha256_hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Clone)]
struct CachedFallbackAddr {
    addrs: Vec<SocketAddr>,
    active_idx: usize,
    resolved_at: time::Instant,
    #[cfg(test)]
    force_expired: bool,
}

impl CachedFallbackAddr {
    fn current(&self) -> Option<SocketAddr> {
        self.addrs.get(self.active_idx).copied()
    }

    fn is_expired(&self) -> bool {
        let ttl_expired = self.resolved_at.elapsed() >= FALLBACK_DNS_CACHE_TTL;
        #[cfg(test)]
        {
            ttl_expired || self.force_expired
        }
        #[cfg(not(test))]
        {
            ttl_expired
        }
    }
}

/// Static server stealth state initialized at startup.
pub(crate) struct StealthState {
    mode: StealthServerMode,
    private_key: StealthPrivateKey,
    replay_cache: Mutex<StealthReplayCache>,
    fallback_dest: String,
    fallback_sni: String,
    fallback_connect_timeout: Duration,
    fallback_verification_ttl: Duration,
    proxy_protocol: ProxyProtocolVersion,
    fallback_permits: Arc<Semaphore>,
    /// Pure-synchronous outermost serialization lock guarding updates to
    /// `active_server_names`, `profiles_by_sni`, `default_profile`,
    /// monotonic probe sequence tracking, per-generation
    /// `SecurityGeneration::own_cert_status`, and coordinated
    /// `SecurityState::replace_with_own_cert_status_if` commits.
    /// Never held across `.await`.
    probe_apply_lock: Mutex<ProbeApplyCoordinator>,
    default_profile: Arc<RwLock<FallbackProfile>>,
    profiles_by_sni: Arc<RwLock<HashMap<String, FallbackProfile>>>,
    active_server_names: Arc<RwLock<Vec<String>>>,
    probe_notify: Arc<Notify>,
    /// Cooldown-governed wakeup channel for unauthenticated `own_cert` fallback
    /// dial/relay failures. Kept separate from `probe_notify` so unauthenticated
    /// traffic can never bypass `retry_backoff` or delay control-plane wakeups.
    fallback_hint_notify: Arc<Notify>,
    probe_completed: Arc<Notify>,
    /// Monotonic watch channel incremented whenever an interrupted `SIGHUP`
    /// probe conservatively isolates the live generation and requires an
    /// immediate independent background verification cycle.
    live_reverify_tx: Arc<watch::Sender<u64>>,
    resolved_fallback_addr: Mutex<Option<CachedFallbackAddr>>,
    #[cfg(test)]
    before_first_upstream_write_hook: Mutex<Option<Arc<PreFirstWriteHook>>>,
    #[cfg(test)]
    stage1_consumed_hook: Mutex<Option<Stage1ConsumedHook>>,
    #[cfg(test)]
    stage1_worker_hook: Mutex<Option<Stage1WorkerHook>>,
    #[cfg(test)]
    stage1_retained_shaping_peak: AtomicUsize,
    #[cfg(test)]
    own_cert_endpoints_override: Mutex<Option<Vec<SocketAddr>>>,
}

/// A TCP connection whose `ClientHello` passed hidden X25519 authentication,
/// timestamp freshness, active `short_id` allowlist, and replay checks.
pub(crate) struct AdmittedStealth {
    pub(crate) tcp: TcpStream,
    pub(crate) client_hello: ParsedClientHello,
    pub(crate) trailing_wire: BytesMut,
    pub(crate) auth_key: Zeroizing<[u8; 32]>,
    pub(crate) matched_key_id: Vec<u8>,
}

/// Revocable `own_cert` fallback authorization lease bound to a specific
/// security generation, non-resurrectable `lease_version`, verified endpoint
/// set, UK public key, SNI, and immutable evidence deadline. Carried from
/// admission through upstream TCP/UDS dialing into the synchronous
/// first-write atomic gate.
#[derive(Clone)]
pub(crate) struct OwnCertFallbackLease {
    pub(crate) generation: u64,
    pub(crate) issued_lease_version: u64,
    pub(crate) endpoints: VerifiedFallbackEndpoints,
    pub(crate) own_cert_status: OwnCertStatusHandle,
    pub(crate) expected_uk_pubkey: CertPublicKeyFingerprint,
    pub(crate) sni: String,
    pub(crate) evidence_ttl: Duration,
    pub(crate) evidence_deadline: time::Instant,
}

impl OwnCertFallbackLease {
    pub(crate) fn spec<'a>(
        &'a self,
        selected_endpoint: Option<&'a SelectedFallbackEndpoint>,
    ) -> OwnCertLeaseSpec<'a> {
        OwnCertLeaseSpec {
            issued_lease_version: self.issued_lease_version,
            expected_uk_pubkey: &self.expected_uk_pubkey,
            sni: &self.sni,
            selected_endpoint,
            max_age: self.evidence_ttl,
            evidence_deadline: self.evidence_deadline,
        }
    }
}

struct OwnCertAuthorizedSnapshot {
    auth: Arc<OwnCertAuthorization>,
    lease_version: u64,
    retired: bool,
}

#[derive(Debug)]
pub(crate) enum FirstWriteOutcome {
    /// At least 1 byte of `initial_prefix` was written synchronously under a
    /// verified `own_cert` lease read lock.
    Written(usize),
    /// Lease was revoked, retired, endpoint-contracted, or expired before any
    /// byte was written. `expired_epoch` is `Some(epoch)` iff this attempt
    /// itself just transitioned the active generation from `VerifiedDistinct`
    /// to `Unknown` at `epoch`.
    Blocked { expired_epoch: Option<u64> },
    /// Upstream returned an I/O error or `WriteZero` before any byte was written.
    IoError,
    /// Upstream remained unwritable past `fallback_idle_timeout` before any byte was written.
    TimedOut,
    /// Server shutdown occurred before any byte was written.
    Shutdown,
}

/// An unauthenticated or unrecognized TCP connection together with all initial
/// bytes read before fallback classification, ready to be relayed verbatim to
/// `fallback_dest`.
pub(crate) struct FallbackStealth {
    pub(crate) tcp: TcpStream,
    pub(crate) raw_wire: BytesMut,
    pub(crate) own_cert_lease: Option<Box<OwnCertFallbackLease>>,
    /// Elapsed time spent awaiting initial `ClientHello` bytes before fallback
    /// classification, deducted from positive `fallback_idle_timeout`.
    pub(crate) preread_elapsed: Duration,
}

/// Outcome of stealth `ClientHello` pre-read and admission check.
pub(crate) enum StealthAdmission {
    /// Connection passed stealth authentication and replay checks.
    Admitted(Box<AdmittedStealth>),
    /// Connection must be transparently forwarded to `fallback_dest`.
    Fallback(FallbackStealth),
    /// `own_cert` connection failed safety/SNI authorization and must be closed
    /// with zero bytes forwarded to `fallback_dest`.
    BlockedUnsafeFallback,
    /// Peer disconnected cleanly (or timed out) with zero bytes received.
    Closed,
}

impl StealthState {
    /// Creates server stealth admission state from validated configuration.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        mode: StealthServerMode,
        private_key: StealthPrivateKey,
        fallback_dest: String,
        fallback_sni: String,
        server_names: &[String],
        fallback_connect_timeout: Duration,
        fallback_verification_ttl: Duration,
        proxy_protocol: ProxyProtocolVersion,
        max_fallback_connections: usize,
        replay_retention: Duration,
        replay_capacity: usize,
    ) -> Self {
        Self {
            mode,
            private_key,
            replay_cache: Mutex::new(StealthReplayCache::new(replay_retention, replay_capacity)),
            fallback_dest,
            fallback_sni,
            fallback_connect_timeout,
            fallback_verification_ttl,
            proxy_protocol,
            fallback_permits: Arc::new(Semaphore::new(max_fallback_connections)),
            probe_apply_lock: Mutex::new(ProbeApplyCoordinator::default()),
            default_profile: Arc::new(RwLock::new(FallbackProfile::default())),
            profiles_by_sni: Arc::new(RwLock::new(HashMap::new())),
            active_server_names: Arc::new(RwLock::new(normalize_unique_server_names(server_names))),
            probe_notify: Arc::new(Notify::new()),
            fallback_hint_notify: Arc::new(Notify::new()),
            probe_completed: Arc::new(Notify::new()),
            live_reverify_tx: Arc::new(watch::channel(0_u64).0),
            resolved_fallback_addr: Mutex::new(None),
            #[cfg(test)]
            before_first_upstream_write_hook: Mutex::new(None),
            #[cfg(test)]
            stage1_consumed_hook: Mutex::new(None),
            #[cfg(test)]
            stage1_worker_hook: Mutex::new(None),
            #[cfg(test)]
            stage1_retained_shaping_peak: AtomicUsize::new(0),
            #[cfg(test)]
            own_cert_endpoints_override: Mutex::new(None),
        }
    }

    /// Records an active `own_cert` UK leaf public key in the fail-closed
    /// process-wide quarantine set so future reloads and background probes
    /// reject any `fallback_dest` still proving possession of this prior UK key.
    ///
    /// Returns `Ok(true)` if inserted, `Ok(false)` if already present (zero new
    /// slot consumed), or `Err(())` if capacity (`MAX_QUARANTINED_UK_PUBKEYS`)
    /// is full and `pubkey` is distinct from all previously active keys.
    pub(crate) fn record_active_own_cert_pubkey(
        &self,
        pubkey: CertPublicKeyFingerprint,
    ) -> Result<bool, ()> {
        if !self.mode.requires_distinct_fallback_spki() {
            return Ok(false);
        }
        self.probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_record_uk_pubkey(pubkey)
    }

    #[cfg(test)]
    pub(crate) fn quarantined_uk_pubkeys_len_for_test(&self) -> usize {
        self.probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .known_uk_pubkeys
            .len()
    }

    #[cfg(test)]
    pub(crate) fn contains_quarantined_uk_pubkey_for_test(
        &self,
        pubkey: &CertPublicKeyFingerprint,
    ) -> bool {
        self.probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_uk_pubkey(pubkey)
    }

    /// Wakes the background fallback probe task immediately (for example,
    /// after an outer `SIGHUP` timeout so live conflict checks run promptly).
    pub(crate) fn notify_probe_refresh(&self) {
        if self.mode.uses_flight_padding() {
            {
                let mut coordinator = self
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                coordinator.probe_refresh_requested = true;
            }
            self.probe_notify.notify_one();
        }
    }

    /// Atomically consumes any pending explicit `probe_refresh_requested` flag,
    /// snapshots the active generation's `VerifiedDistinct` state, and checks
    /// whether that generation has a pending live re-verification request under
    /// a single `probe_apply_lock` acquisition (strictly honoring lock order
    /// `probe_apply_lock -> own_cert_status.inner`).
    fn take_probe_refresh_and_snapshot_state(
        &self,
        security: &SecurityState,
    ) -> (u64, bool, bool, bool) {
        let mut coordinator = self
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let snapshot = security.authentication_snapshot();
        let current_gen = snapshot.generation;
        let explicit_refresh = std::mem::replace(&mut coordinator.probe_refresh_requested, false);
        let pending_reverify = match coordinator.pending_live_reverify_generation {
            Some(gen_id) if gen_id == current_gen => true,
            Some(_) => {
                coordinator.pending_live_reverify_generation = None;
                false
            }
            None => false,
        };
        let is_verified = matches!(
            snapshot.own_cert_status.status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        );
        (current_gen, explicit_refresh, is_verified, pending_reverify)
    }

    fn has_pending_live_reverify(&self, current_generation: u64) -> bool {
        let mut coordinator = self
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match coordinator.pending_live_reverify_generation {
            Some(gen_id) if gen_id == current_generation => true,
            Some(_) => {
                coordinator.pending_live_reverify_generation = None;
                false
            }
            None => false,
        }
    }

    fn signal_live_reverify(&self) {
        let next = self.live_reverify_tx.borrow().saturating_add(1);
        let _ = self.live_reverify_tx.send(next);
        self.probe_notify.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn set_before_first_upstream_write_hook_for_test(
        &self,
        hook: Option<Arc<PreFirstWriteHook>>,
    ) {
        *self
            .before_first_upstream_write_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn before_first_upstream_write_hook(&self) -> Option<Arc<PreFirstWriteHook>> {
        self.before_first_upstream_write_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn set_stage1_consumed_hook_for_test(&self, hook: Option<Stage1ConsumedHook>) {
        *self
            .stage1_consumed_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn stage1_consumed_hook(&self) -> Option<Stage1ConsumedHook> {
        self.stage1_consumed_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn set_stage1_worker_hook_for_test(&self, hook: Option<Stage1WorkerHook>) {
        *self
            .stage1_worker_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn stage1_worker_hook(&self) -> Option<Stage1WorkerHook> {
        self.stage1_worker_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn peak_retained_shaping_sessions_for_test(&self) -> usize {
        self.stage1_retained_shaping_peak
            .load(AtomicOrdering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_own_cert_endpoints_override_for_test(&self, addrs: Option<Vec<SocketAddr>>) {
        *self
            .own_cert_endpoints_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = addrs;
    }

    fn on_own_cert_lease_expired(
        &self,
        generation: u64,
        expired_epoch: u64,
        own_cert_status: &OwnCertStatusHandle,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
    ) {
        let expired_active_generation = if let Some(sec) = security {
            sec.clear_ready_if_generation_epoch_unknown(generation, expired_epoch, metrics)
        } else {
            let state = own_cert_status.state();
            if !state.retired
                && state.epoch == expired_epoch
                && matches!(state.status, OwnCertKeyStatus::Unknown)
            {
                metrics.set_ready(false);
                true
            } else {
                false
            }
        };
        if expired_active_generation {
            self.probe_notify.notify_one();
        }
    }

    /// Validates `own_cert` authorization (TTL freshness, `VerifiedDistinct`,
    /// and constant-time key equivalence with `snapshot.leaf_pubkey`), lazily
    /// expiring stale active-generation evidence to `Unknown`, revoking
    /// readiness only for the matching `(generation, epoch, Unknown)` state,
    /// and waking the background prober.
    fn authorize_own_cert_snapshot(
        &self,
        generation: u64,
        snapshot: &StealthIdentitySnapshot,
        own_cert_status: &OwnCertStatusHandle,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
    ) -> Option<OwnCertAuthorizedSnapshot> {
        if !self.mode.requires_distinct_fallback_spki() {
            return None;
        }
        let uk_pubkey = snapshot.leaf_pubkey?;
        let now = time::Instant::now();
        let state = own_cert_status.state();
        if state.retired {
            let OwnCertKeyStatus::VerifiedDistinct(auth) = state.status else {
                return None;
            };
            if now.saturating_duration_since(auth.verified_at) >= self.fallback_verification_ttl
                || !auth.uk_pubkey.is_equivalent_ct(&uk_pubkey)
            {
                return None;
            }
            return Some(OwnCertAuthorizedSnapshot {
                auth,
                lease_version: state.lease_version,
                retired: true,
            });
        }
        match own_cert_status.expire_if_stale(now, self.fallback_verification_ttl) {
            OwnCertExpiryOutcome::Fresh => {}
            OwnCertExpiryOutcome::ExpiredNow(expired_epoch) => {
                self.on_own_cert_lease_expired(
                    generation,
                    expired_epoch,
                    own_cert_status,
                    security,
                    metrics,
                );
                return None;
            }
            OwnCertExpiryOutcome::NotVerified => return None,
        }
        let fresh_state = own_cert_status.state();
        let OwnCertKeyStatus::VerifiedDistinct(auth) = fresh_state.status else {
            return None;
        };
        if now.saturating_duration_since(auth.verified_at) >= self.fallback_verification_ttl
            || !auth.uk_pubkey.is_equivalent_ct(&uk_pubkey)
        {
            return None;
        }
        Some(OwnCertAuthorizedSnapshot {
            auth,
            lease_version: fresh_state.lease_version,
            retired: fresh_state.retired,
        })
    }

    /// Configured server stealth certificate mode.
    pub(crate) const fn mode(&self) -> StealthServerMode {
        self.mode
    }

    /// Computes the minimum stealth `ClientHello` replay cache retention window
    /// from `auth_skew_seconds` (`2 * auth_skew + 1` seconds via
    /// [`uk_stealth::min_replay_retention`]).
    pub(crate) fn replay_retention_for_auth_skew(auth_skew_seconds: u64) -> Duration {
        min_replay_retention(auth_skew_seconds)
    }

    /// Monotonically widens the stealth `ClientHello` replay cache retention
    /// window when `SIGHUP` increases `auth_skew_seconds`.
    pub(crate) fn update_replay_retention(&self, retention: Duration) {
        self.replay_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_retention(retention);
    }

    #[cfg(test)]
    pub(crate) fn replay_retention(&self) -> Duration {
        self.replay_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retention()
    }

    /// Updates the active `server_names` list after `SIGHUP` and triggers an
    /// asynchronous background probe refresh if any SNI was added or changed.
    pub(crate) fn update_server_names(&self, server_names: &[String]) {
        let normalized = normalize_unique_server_names(server_names);
        let default_key = effective_probe_sni_key(&self.fallback_dest, &self.fallback_sni);

        // Enforce strict lock order: probe_apply_lock -> active_server_names -> profiles_by_sni.
        let needs_probe = {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut active = self
                .active_server_names
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let changed = *active != normalized;
            if changed {
                (*active).clone_from(&normalized);
            }
            let mut by_sni = self
                .profiles_by_sni
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            by_sni.retain(|k, _| is_active_probe_key(k, &default_key, &active));
            let needs_probe = changed || active.iter().any(|name| !by_sni.contains_key(name));
            if needs_probe && self.mode.uses_flight_padding() {
                coordinator.probe_refresh_requested = true;
            }
            needs_probe
        };

        if needs_probe && self.mode.uses_flight_padding() {
            self.probe_notify.notify_one();
        }
    }

    #[cfg(test)]
    pub(crate) fn has_cached_profile_for_sni(&self, sni: &str) -> bool {
        let key = sni.trim().to_ascii_lowercase();
        self.profiles_by_sni
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&key)
    }

    #[cfg(test)]
    pub(crate) fn probe_completed_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.probe_completed)
    }

    #[cfg(test)]
    pub(crate) fn notify_probe_for_test(&self) {
        {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            coordinator.probe_refresh_requested = true;
        }
        self.probe_notify.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn notify_fallback_hint_for_test(&self) {
        self.fallback_hint_notify.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn set_default_profile_for_test(&self, profile: FallbackProfile) {
        *self
            .default_profile
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = profile;
    }

    /// Current default probed `fallback_dest` TLS fingerprint (`CipherSuite`,
    /// `key_share`, Server Flight record lengths, and post-handshake
    /// `NewSessionTicket` record lengths).
    pub(crate) fn fallback_profile(&self) -> FallbackProfile {
        self.default_profile
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the probed `FallbackProfile` for `sni` (case-insensitive) when
    /// available, falling back to the default `fallback_dest` profile.
    pub(crate) fn fallback_profile_for_sni(&self, sni: Option<&str>) -> FallbackProfile {
        if let Some(key) = sni
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        {
            if let Some(profile) = self
                .profiles_by_sni
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&key)
                .cloned()
            {
                return profile;
            }
        }
        self.fallback_profile()
    }

    /// Resolves `fallback_dest` into a strongly-typed [`ResolvedFallbackTarget`]
    /// using the 60s-TTL `SocketAddr` cache for DNS hostnames, bypassing UDS
    /// paths and bare IP literals.
    ///
    /// Returns `None` iff `fallback_dest` is a DNS hostname and bounded
    /// `FALLBACK_DNS_RESOLVER` lookup failed or returned zero addresses, so
    /// callers fail fast without ever triggering implicit `tokio::net::lookup_host`
    /// fan-outs.
    async fn resolve_fallback_addr(&self) -> Option<(ResolvedFallbackTarget, bool)> {
        if parse_unix_fallback_path(&self.fallback_dest).is_some() {
            return Some((ResolvedFallbackTarget::Unix, false));
        }
        if let Ok(addr) = self.fallback_dest.parse::<SocketAddr>() {
            return Some((ResolvedFallbackTarget::Tcp(addr), false));
        }
        {
            let mut guard = self
                .resolved_fallback_addr
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = guard.as_ref() {
                if !cached.is_expired() {
                    if let Some(addr) = cached.current() {
                        return Some((ResolvedFallbackTarget::Tcp(addr), true));
                    }
                }
                *guard = None;
            }
        }
        let resolved: Vec<SocketAddr> = FALLBACK_DNS_RESOLVER
            .resolve(&self.fallback_dest, self.fallback_connect_timeout)
            .await
            .unwrap_or_default();
        let first = resolved.first().copied()?;
        let mut guard = self
            .resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(CachedFallbackAddr {
            addrs: resolved,
            active_idx: 0,
            resolved_at: time::Instant::now(),
            #[cfg(test)]
            force_expired: false,
        });
        Some((ResolvedFallbackTarget::Tcp(first), false))
    }

    /// Advances to the next cached `SocketAddr` (if any) or clears the entry
    /// when all resolved addresses have failed; returns the next candidate if
    /// another address remains in the current DNS record set.
    fn invalidate_or_advance_fallback_addr(
        &self,
        expected: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        let expected_addr = expected?;
        let mut guard = self
            .resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = guard.as_mut()?;
        if cached.current() != Some(expected_addr) {
            return cached.current();
        }
        if cached.active_idx + 1 < cached.addrs.len() {
            cached.active_idx += 1;
            cached.current()
        } else {
            *guard = None;
            None
        }
    }

    fn cached_fallback_slice(&self) -> Option<Vec<SocketAddr>> {
        let mut guard = self
            .resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cached = guard.as_ref()?;
        if cached.is_expired() {
            *guard = None;
            return None;
        }
        cached
            .addrs
            .get(cached.active_idx..)
            .filter(|slice| !slice.is_empty())
            .map(<[SocketAddr]>::to_vec)
    }

    async fn connect_fallback_tcp(&self) -> Option<(TcpStream, SocketAddr)> {
        let connect_deadline = time::Instant::now() + self.fallback_connect_timeout;
        let mut tried: Vec<SocketAddr> = Vec::new();

        if let Some(candidates) = self.cached_fallback_slice() {
            for (idx, &addr) in candidates.iter().enumerate() {
                let remaining = connect_deadline
                    .checked_duration_since(time::Instant::now())
                    .filter(|d| !d.is_zero())?;
                if tried.contains(&addr) {
                    let _ = self.invalidate_or_advance_fallback_addr(Some(addr));
                    continue;
                }
                tried.push(addr);
                let attempt_timeout =
                    split_attempt_timeout(remaining, candidates.len().saturating_sub(idx));
                match time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(upstream)) => {
                        let _ = upstream.set_nodelay(true);
                        return Some((upstream, addr));
                    }
                    Ok(Err(_)) | Err(_) => {
                        let _ = self.invalidate_or_advance_fallback_addr(Some(addr));
                    }
                }
            }
        }

        let remaining_for_dns = connect_deadline
            .checked_duration_since(time::Instant::now())
            .filter(|d| !d.is_zero())?;
        let fresh_addrs: Vec<SocketAddr> = FALLBACK_DNS_RESOLVER
            .resolve(&self.fallback_dest, remaining_for_dns)
            .await
            .unwrap_or_default();
        if fresh_addrs.is_empty() {
            return None;
        }

        let mut untried_left = fresh_addrs
            .iter()
            .filter(|addr| !tried.contains(addr))
            .count();
        if untried_left == 0 {
            return None;
        }

        for (idx, &addr) in fresh_addrs.iter().enumerate() {
            if tried.contains(&addr) {
                continue;
            }
            let remaining = connect_deadline
                .checked_duration_since(time::Instant::now())
                .filter(|d| !d.is_zero())?;
            tried.push(addr);
            let attempt_timeout = split_attempt_timeout(remaining, untried_left);
            untried_left = untried_left.saturating_sub(1);
            if let Ok(Ok(upstream)) = time::timeout(attempt_timeout, TcpStream::connect(addr)).await
            {
                let _ = upstream.set_nodelay(true);
                let mut guard = self
                    .resolved_fallback_addr
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(CachedFallbackAddr {
                    addrs: fresh_addrs,
                    active_idx: idx,
                    resolved_at: time::Instant::now(),
                    #[cfg(test)]
                    force_expired: false,
                });
                return Some((upstream, addr));
            }
        }

        None
    }

    #[cfg(test)]
    pub(crate) fn cached_fallback_addr(&self) -> Option<SocketAddr> {
        self.resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|cached| !cached.is_expired())
            .and_then(CachedFallbackAddr::current)
    }

    #[cfg(test)]
    pub(crate) fn set_cached_fallback_addrs_for_test(
        &self,
        addrs: Vec<SocketAddr>,
        active_idx: usize,
    ) {
        let mut guard = self
            .resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(CachedFallbackAddr {
            addrs,
            active_idx,
            resolved_at: time::Instant::now(),
            force_expired: false,
        });
    }

    #[cfg(test)]
    pub(crate) fn expire_cached_fallback_addr_for_test(&self) -> bool {
        let mut guard = self
            .resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = guard.as_mut() {
            cached.force_expired = true;
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_fallback_state_for_test(&self) -> Option<(Vec<SocketAddr>, usize)> {
        self.resolved_fallback_addr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|cached| !cached.is_expired())
            .map(|cached| (cached.addrs.clone(), cached.active_idx))
    }

    /// Probes `fallback_dest` across `fallback_sni` and active `server_names`
    /// with bounded concurrency, updating cached profiles on success and
    /// retaining prior entries while incrementing `stealth_probe_failures_total`
    /// on failure.
    pub(crate) async fn probe_once_and_update(&self, metrics: &ServerMetrics) -> bool {
        let targets = self.build_probe_targets();
        let outcomes = self.probe_targets_with_failover(&targets).await;
        let all_ok = {
            let guard = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.apply_probe_outcomes_with_guard(&guard, outcomes, metrics)
        };
        self.probe_completed.notify_waiters();
        all_ok
    }

    async fn resolve_own_cert_endpoints(&self) -> Result<ResolvedOwnCertEndpoints, String> {
        #[cfg(test)]
        if let Some(addrs) = self
            .own_cert_endpoints_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Ok(ResolvedOwnCertEndpoints::Tcp(addrs));
        }
        if let Some(uds_path) = parse_unix_fallback_path(&self.fallback_dest) {
            return Ok(ResolvedOwnCertEndpoints::Unix(PathBuf::from(uds_path)));
        }
        if let Ok(addr) = self.fallback_dest.parse::<SocketAddr>() {
            return Ok(ResolvedOwnCertEndpoints::Tcp(vec![addr]));
        }
        let resolved = FALLBACK_DNS_RESOLVER
            .resolve(&self.fallback_dest, self.fallback_connect_timeout)
            .await
            .map_err(|err| {
                format!(
                    "DNS lookup for own_cert fallback_dest '{}' failed: {err}",
                    self.fallback_dest
                )
            })?;
        let mut deduped = Vec::new();
        for addr in resolved {
            if !deduped.contains(&addr) {
                deduped.push(addr);
                if deduped.len() >= MAX_OWN_CERT_ENDPOINTS {
                    break;
                }
            }
        }
        if deduped.is_empty() {
            return Err(format!(
                "DNS lookup for own_cert fallback_dest '{}' returned no addresses",
                self.fallback_dest
            ));
        }
        Ok(ResolvedOwnCertEndpoints::Tcp(deduped))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn verify_own_cert_backends(
        &self,
        security: &SecurityState,
        live_generation: u64,
        live_uk_pubkey: Option<CertPublicKeyFingerprint>,
        live_auth_policy: Option<&FallbackAuthPolicy>,
        candidate_uk_pubkey: Option<CertPublicKeyFingerprint>,
        candidate_auth_policy: &FallbackAuthPolicy,
        candidate_names: &[String],
        live_server_names: &[String],
        active_only_names: &[String],
        known_uk_pubkeys: &[CertPublicKeyFingerprint],
        fail_fast_on_live_conflict: bool,
        metrics: &ServerMetrics,
    ) -> OwnCertBackendOutcome {
        struct Stage1ProbeTask {
            e_idx: usize,
            maybe_s_idx: Option<usize>,
            is_live_target: bool,
            sni: String,
            resolved_addr: Option<SocketAddr>,
            policy: FallbackAuthPolicy,
        }

        struct LiveVerificationCancelGuard<'a> {
            stealth: &'a StealthState,
            security: &'a SecurityState,
            metrics: &'a ServerMetrics,
            live_generation: u64,
            armed: bool,
        }

        impl Drop for LiveVerificationCancelGuard<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                // Strict lock order: probe_apply_lock -> replace_lock -> own_cert_status.inner.
                let isolated = {
                    let mut coordinator = self
                        .stealth
                        .probe_apply_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    // Advance both last_applied_probe_seq and global_reload_fence_seq
                    // past a fresh barrier so any already-in-flight background probe
                    // or SIGHUP started before this cancellation is fenced out and
                    // cannot overwrite conservative isolation with stale evidence.
                    let barrier_seq = coordinator.allocate_probe_seq();
                    coordinator.advance_global_fence(barrier_seq);
                    let downgraded = self.security.downgrade_own_cert_to_unknown_if_generation(
                        self.live_generation,
                        Some(self.metrics),
                    );
                    if downgraded {
                        coordinator.pending_live_reverify_generation = Some(self.live_generation);
                    }
                    downgraded
                };
                if isolated {
                    warn!(
                        event = "server.stealth.own_cert_live_reverify_required",
                        generation = self.live_generation,
                        "SIGHUP own_cert probe ended or was cancelled after candidate conflict while live target checks remained unfinished; \
                         conservatively isolated live generation to Unknown and scheduled immediate independent re-verification"
                    );
                    self.stealth.signal_live_reverify();
                }
            }
        }

        let Some(target_uk_pubkey) = candidate_uk_pubkey.or(live_uk_pubkey) else {
            return OwnCertBackendOutcome::Unknown {
                reason: "own_cert leaf public key fingerprint missing".to_owned(),
            };
        };
        if candidate_names.is_empty() {
            return OwnCertBackendOutcome::Unknown {
                reason: "own_cert server_names must be non-empty".to_owned(),
            };
        }

        let resolved = match self.resolve_own_cert_endpoints().await {
            Ok(endpoints) => endpoints,
            Err(reason) => return OwnCertBackendOutcome::Unknown { reason },
        };

        let endpoint_addrs: Vec<Option<SocketAddr>> = match &resolved {
            ResolvedOwnCertEndpoints::Unix(_) => vec![None],
            ResolvedOwnCertEndpoints::Tcp(addrs) => addrs.iter().copied().map(Some).collect(),
        };

        let probe_options = FallbackProbeOptions {
            proxy_protocol: self.proxy_protocol,
            rtt_sample_count: FLIGHT_PROBE_RTT_SAMPLES,
        };
        let active_policy = live_auth_policy.unwrap_or(candidate_auth_policy);
        let mut pending_tasks: VecDeque<Stage1ProbeTask> = VecDeque::with_capacity(
            endpoint_addrs.len().saturating_mul(
                candidate_names
                    .len()
                    .saturating_add(active_only_names.len()),
            ),
        );
        let mut remaining_live_checks: usize = 0;

        // Stage 1: Fast identity + key-possession verification across ALL
        // resolved endpoints × union SNIs, pumped through a strictly bounded
        // in-flight JoinSet (`<= FLIGHT_PROBE_CONCURRENCY` tasks spawned at any
        // time). Returns immediately upon Server Finished + WebPKI/pin check
        // with per-target `verified_at` and zero post-handshake NST or
        // extra-RTT shaping delay.
        for (e_idx, &resolved_addr) in endpoint_addrs.iter().enumerate() {
            for (s_idx, sni) in candidate_names.iter().enumerate() {
                let is_live_target = candidate_uk_pubkey.is_none()
                    || live_server_names.iter().any(|live| live == sni);
                if is_live_target {
                    remaining_live_checks += 1;
                }
                pending_tasks.push_back(Stage1ProbeTask {
                    e_idx,
                    maybe_s_idx: Some(s_idx),
                    is_live_target,
                    sni: sni.clone(),
                    resolved_addr,
                    policy: candidate_auth_policy.clone(),
                });
            }
            for sni in active_only_names {
                remaining_live_checks += 1;
                pending_tasks.push_back(Stage1ProbeTask {
                    e_idx,
                    maybe_s_idx: None,
                    is_live_target: true,
                    sni: sni.clone(),
                    resolved_addr,
                    policy: active_policy.clone(),
                });
            }
        }

        #[cfg(test)]
        let worker_hook = self.stage1_worker_hook();
        #[cfg(test)]
        self.stage1_retained_shaping_peak
            .store(0, AtomicOrdering::Release);

        let mut join_set = JoinSet::new();
        let spawn_stage1 = |join_set: &mut JoinSet<_>, task: Stage1ProbeTask| {
            let dest = self.fallback_dest.clone();
            #[cfg(test)]
            let worker_hook = worker_hook.clone();
            join_set.spawn(async move {
                #[cfg(test)]
                if let Some(hook) = worker_hook {
                    hook(&task.sni, task.is_live_target).await;
                }
                let res = verify_fallback_identity_fast(
                    &dest,
                    task.resolved_addr,
                    &task.sni,
                    FLIGHT_PROBE_TIMEOUT,
                    probe_options,
                    &task.policy,
                )
                .await;
                (
                    task.e_idx,
                    task.maybe_s_idx,
                    task.is_live_target,
                    task.sni,
                    res,
                )
            });
        };
        while join_set.len() < FLIGHT_PROBE_CONCURRENCY {
            let Some(task) = pending_tasks.pop_front() else {
                break;
            };
            spawn_stage1(&mut join_set, task);
        }

        let default_key = effective_probe_sni_key(&self.fallback_dest, &self.fallback_sni);
        let default_s_idx = candidate_names.iter().position(|s| s == &default_key);
        let is_priority_sni = |s_idx: usize| -> bool { s_idx == 0 || default_s_idx == Some(s_idx) };

        let mut candidate_identities: Vec<Vec<Option<FallbackIdentityOutcome>>> =
            vec![vec![None; candidate_names.len()]; endpoint_addrs.len()];
        let mut retained_shaping_by_sni: HashMap<usize, FallbackShapingSession> =
            HashMap::with_capacity(MAX_RETAINED_SHAPING_SESSIONS);
        let live_checks_relevant = live_uk_pubkey.is_some() || !known_uk_pubkeys.is_empty();
        let same_uk_pubkey = live_uk_pubkey
            .zip(candidate_uk_pubkey)
            .is_some_and(|(live, cand)| live.is_equivalent_ct(&cand));
        let mut live_conflicted: Option<(String, String)> = None;
        let mut live_conflicted_snis: Vec<String> = Vec::new();
        let mut retired_live_conflict = false;
        let mut first_candidate_conflict: Option<(String, String, bool)> = None;
        let mut worker_panicked = false;
        let mut cancel_guard = LiveVerificationCancelGuard {
            stealth: self,
            security,
            metrics,
            live_generation,
            armed: false,
        };

        while let Some(joined) = join_set.join_next().await {
            let Ok((e_idx, maybe_s_idx, is_live_target, sni, (identity, shaping))) = joined else {
                // Keep `remaining_live_checks` un-decremented if a worker
                // panicked/aborted abnormally so post-loop guard inspection
                // conservatively isolates the live generation whenever any live
                // check remained unfinished.
                worker_panicked = true;
                warn!(
                    event = "server.stealth.own_cert_probe_worker_failed",
                    "own_cert Stage 1 probe worker exited abnormally"
                );
                cancel_guard.armed = candidate_uk_pubkey.is_some()
                    && (first_candidate_conflict.is_some() || worker_panicked)
                    && live_checks_relevant
                    && live_conflicted.is_none()
                    && remaining_live_checks > 0;
                while join_set.len() < FLIGHT_PROBE_CONCURRENCY {
                    let Some(task) = pending_tasks.pop_front() else {
                        break;
                    };
                    spawn_stage1(&mut join_set, task);
                }
                continue;
            };
            if is_live_target {
                remaining_live_checks = remaining_live_checks.saturating_sub(1);
            }

            #[cfg(test)]
            let verified_ts_for_hook = match &identity {
                FallbackIdentityOutcome::Authenticated(id) => Some(id.verified_at),
                _ => None,
            };

            let proven_pubkey = match &identity {
                FallbackIdentityOutcome::Authenticated(id) => Some(id.pubkey),
                FallbackIdentityOutcome::KeyPossessionProven { pubkey, .. } => Some(*pubkey),
                FallbackIdentityOutcome::Unverified { .. } => None,
            };

            if let Some(proven) = proven_pubkey {
                let matches_live = live_uk_pubkey.is_some_and(|pk| pk.is_equivalent_ct(&proven));
                let matches_quarantined = known_uk_pubkeys
                    .iter()
                    .any(|pk| pk.is_equivalent_ct(&proven));
                let matches_candidate =
                    candidate_uk_pubkey.is_some_and(|pk| pk.is_equivalent_ct(&proven));

                // 1) Live conflict detection: latch immediately when any target
                // proves possession of the active UK key OR when a live target
                // (or any target in startup/background mode) proves possession
                // of any quarantined prior UK key from this process.
                if matches_live
                    || (matches_quarantined && (is_live_target || candidate_uk_pubkey.is_none()))
                {
                    push_unique_sni(&mut live_conflicted_snis, &sni);
                    let (first_transition, retired_active_names) = {
                        let mut coordinator = self
                            .probe_apply_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let transition = security.latch_own_cert_conflicted_if_generation(
                            live_generation,
                            Some(metrics),
                        );
                        if transition.is_some() {
                            // Record a per-SNI conflict barrier while live_generation is
                            // still active: advances last_applied_probe_seq monotonically
                            // and fences any in-flight SIGHUP retaining `sni` without
                            // self-fencing a key-rotation SIGHUP that removes `sni`.
                            let _ = coordinator.record_live_conflict_barrier(&sni);
                        }
                        let retired_active_names = if transition.is_none()
                            && candidate_uk_pubkey.is_none()
                            && !fail_fast_on_live_conflict
                        {
                            Some(
                                self.active_server_names
                                    .read()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .clone(),
                            )
                        } else {
                            None
                        };
                        (transition, retired_active_names)
                    };
                    let conflict_hex = format_sha256_hex(&proven.spki_sha256);
                    if first_transition == Some(true) {
                        metrics.record_stealth_own_cert_spki_conflict();
                        error!(
                            event = "server.stealth.own_cert_spki_conflict",
                            sni = %sni,
                            spki_sha256 = %conflict_hex,
                            quarantined_prior_key = !matches_live,
                            "own_cert leaf or quarantined prior UK public key collides with fallback_dest; \
                             revoking readiness and latching generation Conflicted"
                        );
                    }
                    if live_conflicted.is_none() {
                        live_conflicted = Some((sni.clone(), conflict_hex));
                    }
                    if candidate_uk_pubkey.is_none() || same_uk_pubkey {
                        retained_shaping_by_sni.clear();
                    }
                    let should_early_return_live_conflict = if candidate_uk_pubkey.is_none() {
                        if fail_fast_on_live_conflict {
                            true
                        } else if let Some(active_names) = retired_active_names.as_deref() {
                            retired_live_conflict = true;
                            let conflict_hits_active = live_conflicted_snis
                                .iter()
                                .any(|conflicted| sni_in_normalized_list(conflicted, active_names));
                            if conflict_hits_active {
                                true
                            } else {
                                pending_tasks
                                    .retain(|t| sni_in_normalized_list(&t.sni, active_names));
                                let has_unfinished_active_sni = candidate_names
                                    .iter()
                                    .enumerate()
                                    .filter(|(_, name)| sni_in_normalized_list(name, active_names))
                                    .any(|(s2, _)| {
                                        (0..endpoint_addrs.len()).any(|e2| {
                                            (e2 != e_idx || maybe_s_idx != Some(s2))
                                                && candidate_identities[e2][s2].is_none()
                                        })
                                    });
                                !has_unfinished_active_sni
                            }
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if should_early_return_live_conflict {
                        cancel_guard.armed = false;
                        #[cfg(test)]
                        if let Some(hook) = self.stage1_consumed_hook() {
                            hook(&sni, verified_ts_for_hook);
                        }
                        pending_tasks.clear();
                        join_set.abort_all();
                        drop(retained_shaping_by_sni);
                        let (conflict_sni, pubkey_hex) = live_conflicted.unwrap();
                        return OwnCertBackendOutcome::LiveConflicted {
                            sni: conflict_sni,
                            pubkey_hex,
                            conflicted_snis: live_conflicted_snis,
                        };
                    }
                }

                // 2) Candidate conflict detection (SIGHUP): reject if backend
                // proves possession of EITHER the candidate UK key OR any
                // quarantined prior UK key. NEVER abort unfinished live checks:
                // keep pumping and draining live targets until either a live
                // conflict is latched or all live targets finish
                // (`remaining_live_checks == 0`).
                if candidate_uk_pubkey.is_some()
                    && maybe_s_idx.is_some()
                    && (matches_candidate || matches_quarantined)
                {
                    let conflict_hex = format_sha256_hex(&proven.spki_sha256);
                    first_candidate_conflict.get_or_insert((
                        sni.clone(),
                        conflict_hex,
                        !matches_candidate,
                    ));
                    retained_shaping_by_sni.clear();
                    pending_tasks.retain(|t| t.is_live_target);
                }
            }

            if let Some(s_idx) = maybe_s_idx {
                let retain_shaping = first_candidate_conflict.is_none()
                    && (live_conflicted.is_none()
                        || (candidate_uk_pubkey.is_some() && !same_uk_pubkey));
                if retain_shaping {
                    if let Some(session) = shaping {
                        if retained_shaping_by_sni.contains_key(&s_idx) {
                            drop(session);
                        } else if retained_shaping_by_sni.len() < MAX_RETAINED_SHAPING_SESSIONS {
                            retained_shaping_by_sni.insert(s_idx, session);
                            #[cfg(test)]
                            self.stage1_retained_shaping_peak
                                .fetch_max(retained_shaping_by_sni.len(), AtomicOrdering::AcqRel);
                        } else if is_priority_sni(s_idx) {
                            // Always retain default_key / candidate_names[0] within the
                            // 8-slot cap by evicting the highest-index non-priority
                            // retained session (closing its FD immediately).
                            if let Some(evict_idx) = retained_shaping_by_sni
                                .keys()
                                .copied()
                                .filter(|&k| !is_priority_sni(k))
                                .max()
                            {
                                let evicted = retained_shaping_by_sni.remove(&evict_idx);
                                drop(evicted);
                                retained_shaping_by_sni.insert(s_idx, session);
                                #[cfg(test)]
                                self.stage1_retained_shaping_peak.fetch_max(
                                    retained_shaping_by_sni.len(),
                                    AtomicOrdering::AcqRel,
                                );
                            } else {
                                drop(session);
                            }
                        } else {
                            // Cap retained Stage-2 shaping sockets and keep at
                            // most one sample per SNI; close excess FDs now.
                            drop(session);
                        }
                    }
                } else {
                    drop(shaping);
                }
                candidate_identities[e_idx][s_idx] = Some(identity);
            } else {
                drop(shaping);
            }

            // Arm cancel guard BEFORE firing test hook or awaiting next join so
            // any outer timeout/drop while live checks remain unfinished
            // deterministically triggers conservative live-generation isolation.
            cancel_guard.armed = candidate_uk_pubkey.is_some()
                && (first_candidate_conflict.is_some() || worker_panicked)
                && live_checks_relevant
                && live_conflicted.is_none()
                && remaining_live_checks > 0;

            #[cfg(test)]
            if let Some(hook) = self.stage1_consumed_hook() {
                hook(&sni, verified_ts_for_hook);
            }

            if retired_live_conflict {
                let active_names = self
                    .active_server_names
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let conflict_hits_active = live_conflicted_snis
                    .iter()
                    .any(|conflicted| sni_in_normalized_list(conflicted, &active_names));
                pending_tasks.retain(|t| sni_in_normalized_list(&t.sni, &active_names));
                let has_unfinished_active_sni = candidate_names
                    .iter()
                    .enumerate()
                    .filter(|(_, name)| sni_in_normalized_list(name, &active_names))
                    .any(|(s2, _)| {
                        (0..endpoint_addrs.len()).any(|e2| candidate_identities[e2][s2].is_none())
                    });
                if conflict_hits_active || !has_unfinished_active_sni {
                    pending_tasks.clear();
                    join_set.abort_all();
                    break;
                }
            }

            if first_candidate_conflict.is_some()
                && (!live_checks_relevant
                    || live_conflicted.is_some()
                    || remaining_live_checks == 0)
            {
                pending_tasks.clear();
                join_set.abort_all();
                break;
            }

            while join_set.len() < FLIGHT_PROBE_CONCURRENCY {
                let Some(task) = pending_tasks.pop_front() else {
                    break;
                };
                spawn_stage1(&mut join_set, task);
            }
        }
        cancel_guard.armed = candidate_uk_pubkey.is_some()
            && (first_candidate_conflict.is_some() || worker_panicked)
            && live_checks_relevant
            && live_conflicted.is_none()
            && remaining_live_checks > 0;

        if let Some((sni, pubkey_hex, quarantined_prior_key)) = first_candidate_conflict {
            drop(retained_shaping_by_sni);
            return OwnCertBackendOutcome::CandidateConflicted {
                sni,
                pubkey_hex,
                quarantined_prior_key,
            };
        }
        if let Some((sni, pubkey_hex)) =
            live_conflicted.filter(|_| candidate_uk_pubkey.is_none() || same_uk_pubkey)
        {
            if candidate_uk_pubkey.is_none() && !fail_fast_on_live_conflict {
                let mut unverified_sni_flags = vec![false; candidate_names.len()];
                let mut any_reachable_endpoint = false;
                for per_sni in &candidate_identities {
                    let all_connect_refused = per_sni.iter().all(|maybe_id| {
                        matches!(
                            maybe_id,
                            Some(FallbackIdentityOutcome::Unverified {
                                connect_refused: true,
                                ..
                            })
                        )
                    });
                    if all_connect_refused {
                        continue;
                    }
                    any_reachable_endpoint = true;
                    for (s_idx, maybe_id) in per_sni.iter().enumerate() {
                        if !matches!(maybe_id, Some(FallbackIdentityOutcome::Authenticated(_))) {
                            unverified_sni_flags[s_idx] = true;
                        }
                    }
                }
                if !any_reachable_endpoint {
                    unverified_sni_flags.fill(true);
                }
                let has_unverified_snis = unverified_sni_flags.iter().any(|&flag| flag);
                if worker_panicked || has_unverified_snis {
                    let mut coordinator = self
                        .probe_apply_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if security
                        .latch_own_cert_conflicted_if_generation(live_generation, Some(metrics))
                        .is_some()
                    {
                        if worker_panicked {
                            let barrier_seq = coordinator.allocate_probe_seq();
                            coordinator.advance_global_fence(barrier_seq);
                        } else {
                            for (s_idx, is_unverified) in
                                unverified_sni_flags.into_iter().enumerate()
                            {
                                if is_unverified {
                                    let _ = coordinator
                                        .record_live_conflict_barrier(&candidate_names[s_idx]);
                                }
                            }
                        }
                    }
                }
            }
            drop(retained_shaping_by_sni);
            return OwnCertBackendOutcome::LiveConflicted {
                sni,
                pubkey_hex,
                conflicted_snis: live_conflicted_snis,
            };
        }

        let mut verified_indices = Vec::new();
        let mut batch_earliest_verified_at: Option<time::Instant> = None;
        for (e_idx, per_sni) in candidate_identities.iter().enumerate() {
            let mut all_authenticated = true;
            let mut all_connect_refused = true;
            let mut first_failure_reason: Option<String> = None;
            let mut endpoint_earliest: Option<time::Instant> = None;

            for maybe_identity in per_sni {
                let Some(identity) = maybe_identity else {
                    all_authenticated = false;
                    all_connect_refused = false;
                    first_failure_reason.get_or_insert_with(|| {
                        "fallback TLS 1.3 verification task cancelled".to_owned()
                    });
                    continue;
                };
                match identity {
                    FallbackIdentityOutcome::Authenticated(id) => {
                        all_connect_refused = false;
                        endpoint_earliest = Some(
                            endpoint_earliest
                                .map_or(id.verified_at, |prev| prev.min(id.verified_at)),
                        );
                    }
                    FallbackIdentityOutcome::KeyPossessionProven { auth_failure, .. } => {
                        all_authenticated = false;
                        all_connect_refused = false;
                        first_failure_reason.get_or_insert_with(|| auth_failure.clone());
                    }
                    FallbackIdentityOutcome::Unverified {
                        reason,
                        connect_refused,
                    } => {
                        all_authenticated = false;
                        if !*connect_refused {
                            all_connect_refused = false;
                        }
                        first_failure_reason.get_or_insert_with(|| reason.clone());
                    }
                }
            }

            if all_authenticated {
                verified_indices.push(e_idx);
                if let Some(ts) = endpoint_earliest {
                    batch_earliest_verified_at =
                        Some(batch_earliest_verified_at.map_or(ts, |prev| prev.min(ts)));
                }
            } else if !all_connect_refused {
                drop(retained_shaping_by_sni);
                return OwnCertBackendOutcome::Unknown {
                    reason: first_failure_reason.unwrap_or_else(|| {
                        "fallback TLS 1.3 identity verification failed".to_owned()
                    }),
                };
            }
        }

        if verified_indices.is_empty() {
            drop(retained_shaping_by_sni);
            return OwnCertBackendOutcome::Unknown {
                reason: "all resolved fallback endpoints refused connection".to_owned(),
            };
        }
        let Some(min_verified_at) = batch_earliest_verified_at else {
            drop(retained_shaping_by_sni);
            return OwnCertBackendOutcome::Unknown {
                reason: "missing per-target fallback verification timestamp".to_owned(),
            };
        };

        if min_verified_at.elapsed() >= self.fallback_verification_ttl {
            drop(retained_shaping_by_sni);
            return OwnCertBackendOutcome::Unknown {
                reason: format!(
                    "own_cert fallback verification evidence aged out before commit (elapsed {:?} >= ttl {:?})",
                    min_verified_at.elapsed(),
                    self.fallback_verification_ttl
                ),
            };
        }

        // Stage 2: Bounded shaping collection (Client Finished + NSTs + extra
        // RTT samples) over the capped retained shaping sessions (<= 8, at most
        // one per distinct SNI), constrained by a single batch-wide absolute
        // `stage2_deadline` and bounded in-flight concurrency.
        let remaining_ttl = self
            .fallback_verification_ttl
            .saturating_sub(min_verified_at.elapsed());
        let max_stage2_cap = (self.fallback_verification_ttl / 4)
            .clamp(Duration::from_millis(250), FLIGHT_PROBE_TIMEOUT);
        let stage2_budget = max_stage2_cap.min(remaining_ttl / 2);

        let mut profiles_by_sni = HashMap::new();
        if stage2_budget >= Duration::from_millis(50) {
            let stage2_deadline = time::Instant::now() + stage2_budget;
            let retained_count = retained_shaping_by_sni.len();
            let retained_waves = retained_count.div_ceil(FLIGHT_PROBE_CONCURRENCY);
            let overflow_expected_count = candidate_names.len().saturating_sub(retained_count);
            let overflow_waves = overflow_expected_count.div_ceil(FLIGHT_PROBE_CONCURRENCY);
            let total_waves = retained_waves.saturating_add(overflow_waves);
            let base_post_hs = if stage2_budget > Duration::from_millis(400) {
                stage2_budget
                    .saturating_sub(Duration::from_millis(250))
                    .min(MAX_STAGE2_POST_HS_WINDOW)
            } else {
                stage2_budget / 2
            };
            // When Stage 2 spans multiple waves (e.g. >4 retained SNIs or >8
            // total SNIs requiring Stage 2B overflow sampling), divide the
            // per-wave post-handshake NST window across total waves so a
            // long-lived 0-post-CF-NST decoy never starves subsequent waves or
            // Stage 2B within `stage2_deadline`.
            let post_hs_window = if total_waves <= 1 {
                base_post_hs
            } else {
                let per_wave = stage2_budget / u32::try_from(total_waves).unwrap_or(u32::MAX);
                (per_wave.saturating_mul(75) / 100)
                    .clamp(Duration::from_millis(120), Duration::from_millis(600))
                    .min(base_post_hs)
            };
            let mut retained_entries: Vec<(usize, FallbackShapingSession)> =
                retained_shaping_by_sni.into_iter().collect();
            retained_entries.sort_by_key(|(s_idx, _)| {
                let tier = if default_s_idx == Some(*s_idx) {
                    0_u8
                } else if *s_idx == 0 {
                    1_u8
                } else {
                    2_u8
                };
                (tier, *s_idx)
            });
            let mut stage2_queue: VecDeque<(String, FallbackShapingSession)> = retained_entries
                .into_iter()
                .filter_map(|(s_idx, session)| {
                    candidate_names
                        .get(s_idx)
                        .cloned()
                        .map(|sni| (sni, session))
                })
                .collect();
            let mut stage2_tasks = JoinSet::new();
            let spawn_stage2 =
                |stage2_tasks: &mut JoinSet<_>, sni: String, session: FallbackShapingSession| {
                    stage2_tasks.spawn(async move {
                        if time::Instant::now() >= stage2_deadline {
                            return (sni, None);
                        }
                        let profile = session
                            .collect_profile_until(post_hs_window, stage2_deadline)
                            .await;
                        (sni, profile)
                    });
                };
            while stage2_tasks.len() < FLIGHT_PROBE_CONCURRENCY {
                let Some((sni, session)) = stage2_queue.pop_front() else {
                    break;
                };
                spawn_stage2(&mut stage2_tasks, sni, session);
            }
            while let Some(joined) = stage2_tasks.join_next().await {
                if let Ok((sni, Some(profile))) = joined {
                    profiles_by_sni.insert(sni, profile);
                }
                while stage2_tasks.len() < FLIGHT_PROBE_CONCURRENCY {
                    let Some((sni, session)) = stage2_queue.pop_front() else {
                        break;
                    };
                    if time::Instant::now() >= stage2_deadline {
                        drop(session);
                        stage2_queue.clear();
                        break;
                    }
                    spawn_stage2(&mut stage2_tasks, sni, session);
                }
            }

            // Stage 2B: When more than `MAX_RETAINED_SHAPING_SESSIONS` SNIs were
            // configured, incrementally sample remaining unmeasured SNIs in
            // bounded batches against an already-verified endpoint until either
            // all SNIs have measured profiles or `stage2_deadline` is reached.
            // Cryptographic key-possession evidence from Stage 2B is also checked
            // fail-closed against live, candidate, and quarantined UK keys.
            let mut missing_snis: VecDeque<String> = VecDeque::new();
            if !default_key.is_empty()
                && candidate_names.iter().any(|s| s == &default_key)
                && !profiles_by_sni.contains_key(&default_key)
            {
                missing_snis.push_back(default_key.clone());
            }
            for sni in candidate_names {
                if !profiles_by_sni.contains_key(sni) && !missing_snis.contains(sni) {
                    missing_snis.push_back(sni.clone());
                }
            }
            let remaining_for_stage2b =
                stage2_deadline.saturating_duration_since(time::Instant::now());
            if !missing_snis.is_empty() && remaining_for_stage2b >= Duration::from_millis(50) {
                let verified_addr = verified_indices
                    .first()
                    .and_then(|&idx| endpoint_addrs[idx]);
                let stage2b_opts = FallbackProbeOptions {
                    proxy_protocol: self.proxy_protocol,
                    rtt_sample_count: 1,
                };
                let actual_stage2b_waves =
                    missing_snis.len().div_ceil(FLIGHT_PROBE_CONCURRENCY).max(1);
                let stage2b_per_wave =
                    remaining_for_stage2b / u32::try_from(actual_stage2b_waves).unwrap_or(u32::MAX);
                let stage2b_post_hs = (stage2b_per_wave / 2)
                    .clamp(Duration::from_millis(100), Duration::from_millis(400))
                    .min(post_hs_window);
                let known_uk_arc = Arc::new(known_uk_pubkeys.to_vec());
                let stage2b_conflict_flag = Arc::new(AtomicBool::new(false));
                let mut stage2b_unchecked_snis: HashSet<String> =
                    missing_snis.iter().cloned().collect();
                let mut stage2b_remaining_snis: HashSet<String> =
                    missing_snis.iter().cloned().collect();
                let mut stage2b_live_conflicted: Option<(String, String)> = None;
                let mut stage2b_live_conflicted_snis: Vec<String> = Vec::new();
                let mut stage2b_retired_live_conflict = false;
                let mut overflow_tasks = JoinSet::new();
                let spawn_overflow = |tasks: &mut JoinSet<_>, sni: String| {
                    let dest = self.fallback_dest.clone();
                    let policy = candidate_auth_policy.clone();
                    let known_uk = Arc::clone(&known_uk_arc);
                    let conflict_flag = Arc::clone(&stage2b_conflict_flag);
                    tasks.spawn(async move {
                        let remaining =
                            stage2_deadline.saturating_duration_since(time::Instant::now());
                        if remaining < Duration::from_millis(25) {
                            return (sni, None, None);
                        }
                        let (id_outcome, maybe_session) =
                            uk_stealth::verify_fallback_identity_with_deadline(
                                &dest,
                                verified_addr,
                                &sni,
                                remaining.min(FLIGHT_PROBE_TIMEOUT),
                                stage2b_opts,
                                &policy,
                                Some(stage2_deadline),
                            )
                            .await;
                        let proven_pubkey = match &id_outcome {
                            FallbackIdentityOutcome::Authenticated(id) => Some(id.pubkey),
                            FallbackIdentityOutcome::KeyPossessionProven { pubkey, .. } => {
                                Some(*pubkey)
                            }
                            FallbackIdentityOutcome::Unverified { .. } => None,
                        };
                        let has_key_conflict = proven_pubkey.is_some_and(|proven| {
                            live_uk_pubkey.is_some_and(|pk| pk.is_equivalent_ct(&proven))
                                || candidate_uk_pubkey
                                    .is_some_and(|pk| pk.is_equivalent_ct(&proven))
                                || known_uk.iter().any(|pk| pk.is_equivalent_ct(&proven))
                        });
                        if has_key_conflict || conflict_flag.load(AtomicOrdering::Acquire) {
                            drop(maybe_session);
                            return (sni, Some(id_outcome), None);
                        }
                        let profile =
                            if let (FallbackIdentityOutcome::Authenticated(_), Some(session)) =
                                (&id_outcome, maybe_session)
                            {
                                if time::Instant::now() < stage2_deadline {
                                    session
                                        .collect_profile_until(stage2b_post_hs, stage2_deadline)
                                        .await
                                } else {
                                    drop(session);
                                    None
                                }
                            } else {
                                None
                            };
                        (sni, Some(id_outcome), profile)
                    });
                };
                while overflow_tasks.len() < FLIGHT_PROBE_CONCURRENCY {
                    let Some(sni) = missing_snis.pop_front() else {
                        break;
                    };
                    if time::Instant::now() >= stage2_deadline {
                        missing_snis.clear();
                        break;
                    }
                    spawn_overflow(&mut overflow_tasks, sni);
                }
                while let Some(joined) = overflow_tasks.join_next().await {
                    if let Ok((sni, maybe_id_outcome, maybe_profile)) = joined {
                        stage2b_remaining_snis.remove(&sni);
                        let proven_pubkey =
                            maybe_id_outcome
                                .as_ref()
                                .and_then(|id_outcome| match id_outcome {
                                    FallbackIdentityOutcome::Authenticated(id) => Some(id.pubkey),
                                    FallbackIdentityOutcome::KeyPossessionProven {
                                        pubkey, ..
                                    } => Some(*pubkey),
                                    FallbackIdentityOutcome::Unverified { .. } => None,
                                });
                        if let Some(proven) = proven_pubkey {
                            let is_live_sni = candidate_uk_pubkey.is_none()
                                || live_server_names.iter().any(|live| live == &sni);
                            let matches_live =
                                live_uk_pubkey.is_some_and(|pk| pk.is_equivalent_ct(&proven));
                            let matches_quarantined = known_uk_pubkeys
                                .iter()
                                .any(|pk| pk.is_equivalent_ct(&proven));
                            let matches_candidate =
                                candidate_uk_pubkey.is_some_and(|pk| pk.is_equivalent_ct(&proven));

                            if matches_live
                                || (matches_quarantined
                                    && (is_live_sni || candidate_uk_pubkey.is_none()))
                            {
                                push_unique_sni(&mut stage2b_live_conflicted_snis, &sni);
                                let (first_transition, retired_active_names) = {
                                    let mut coordinator = self
                                        .probe_apply_lock
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let transition = security
                                        .latch_own_cert_conflicted_if_generation(
                                            live_generation,
                                            Some(metrics),
                                        );
                                    if transition.is_some() {
                                        let barrier_seq =
                                            coordinator.record_live_conflict_barrier(&sni);
                                        // Stage 2B is reachable only after 100% of SNIs passed
                                        // Stage 1 cleanly; a live conflict here proves a
                                        // post-Stage-1 backend rotation, while Stage 2A SNIs
                                        // (`<= MAX_RETAINED_SHAPING_SESSIONS`) and secondary TCP
                                        // endpoints are not re-probed in Stage 2B. Advance the
                                        // global reload fence (strictly gated on active
                                        // `live_generation` to preserve `c5_03` Part 6) so stale
                                        // pre-flip SIGHUPs targeting disjoint Stage 2A SNIs cannot
                                        // overwrite `Conflicted` with pre-flip evidence.
                                        coordinator.advance_global_fence(barrier_seq);
                                    }
                                    let retired_active_names = if transition.is_none()
                                        && candidate_uk_pubkey.is_none()
                                        && !fail_fast_on_live_conflict
                                    {
                                        Some(
                                            self.active_server_names
                                                .read()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                .clone(),
                                        )
                                    } else {
                                        None
                                    };
                                    (transition, retired_active_names)
                                };
                                let conflict_hex = format_sha256_hex(&proven.spki_sha256);
                                if first_transition == Some(true) {
                                    metrics.record_stealth_own_cert_spki_conflict();
                                    error!(
                                        event = "server.stealth.own_cert_spki_conflict",
                                        sni = %sni,
                                        spki_sha256 = %conflict_hex,
                                        quarantined_prior_key = !matches_live,
                                        "own_cert leaf or quarantined prior UK public key collides with fallback_dest during Stage 2B; \
                                         revoking readiness and latching generation Conflicted"
                                    );
                                }
                                stage2b_unchecked_snis.remove(&sni);
                                stage2b_conflict_flag.store(true, AtomicOrdering::Release);
                                if stage2b_live_conflicted.is_none() {
                                    stage2b_live_conflicted =
                                        Some((sni.clone(), conflict_hex.clone()));
                                }
                                if candidate_uk_pubkey.is_some() {
                                    overflow_tasks.abort_all();
                                    while overflow_tasks.join_next().await.is_some() {}
                                    return OwnCertBackendOutcome::CandidateConflicted {
                                        sni,
                                        pubkey_hex: conflict_hex,
                                        quarantined_prior_key: !matches_candidate,
                                    };
                                }
                                let should_early_return_stage2b = if fail_fast_on_live_conflict {
                                    true
                                } else if let Some(active_names) = retired_active_names.as_deref() {
                                    stage2b_retired_live_conflict = true;
                                    let conflict_hits_active =
                                        stage2b_live_conflicted_snis.iter().any(|conflicted| {
                                            sni_in_normalized_list(conflicted, active_names)
                                        });
                                    if conflict_hits_active {
                                        true
                                    } else {
                                        missing_snis.retain(|name| {
                                            sni_in_normalized_list(name, active_names)
                                        });
                                        let has_remaining_active = stage2b_remaining_snis
                                            .iter()
                                            .any(|rem| sni_in_normalized_list(rem, active_names));
                                        !has_remaining_active
                                    }
                                } else {
                                    false
                                };
                                if should_early_return_stage2b {
                                    missing_snis.clear();
                                    overflow_tasks.abort_all();
                                    while overflow_tasks.join_next().await.is_some() {}
                                    let (conflict_sni, pubkey_hex) =
                                        stage2b_live_conflicted.unwrap();
                                    return OwnCertBackendOutcome::LiveConflicted {
                                        sni: conflict_sni,
                                        pubkey_hex,
                                        conflicted_snis: stage2b_live_conflicted_snis,
                                    };
                                }
                            } else if matches_candidate || matches_quarantined {
                                let conflict_hex = format_sha256_hex(&proven.spki_sha256);
                                overflow_tasks.abort_all();
                                while overflow_tasks.join_next().await.is_some() {}
                                return OwnCertBackendOutcome::CandidateConflicted {
                                    sni,
                                    pubkey_hex: conflict_hex,
                                    quarantined_prior_key: !matches_candidate,
                                };
                            } else if matches!(
                                maybe_id_outcome,
                                Some(FallbackIdentityOutcome::Authenticated(_))
                            ) {
                                stage2b_unchecked_snis.remove(&sni);
                            }
                        }
                        if let Some(profile) =
                            maybe_profile.filter(|_| stage2b_live_conflicted.is_none())
                        {
                            profiles_by_sni.insert(sni, profile);
                        }
                        if stage2b_retired_live_conflict {
                            let active_names = self
                                .active_server_names
                                .read()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone();
                            let conflict_hits_active =
                                stage2b_live_conflicted_snis.iter().any(|conflicted| {
                                    sni_in_normalized_list(conflicted, &active_names)
                                });
                            missing_snis.retain(|name| sni_in_normalized_list(name, &active_names));
                            let has_remaining_active = stage2b_remaining_snis
                                .iter()
                                .any(|rem| sni_in_normalized_list(rem, &active_names));
                            if conflict_hits_active || !has_remaining_active {
                                missing_snis.clear();
                                overflow_tasks.abort_all();
                                while overflow_tasks.join_next().await.is_some() {}
                                break;
                            }
                        }
                    }
                    while overflow_tasks.len() < FLIGHT_PROBE_CONCURRENCY {
                        let Some(sni) = missing_snis.pop_front() else {
                            break;
                        };
                        if time::Instant::now() >= stage2_deadline {
                            missing_snis.clear();
                            break;
                        }
                        spawn_overflow(&mut overflow_tasks, sni);
                    }
                }
                if let Some((conflict_sni, pubkey_hex)) = stage2b_live_conflicted {
                    if !stage2b_unchecked_snis.is_empty() {
                        let mut coordinator = self
                            .probe_apply_lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if security
                            .latch_own_cert_conflicted_if_generation(live_generation, Some(metrics))
                            .is_some()
                        {
                            for unchecked_sni in &stage2b_unchecked_snis {
                                let _ = coordinator.record_live_conflict_barrier(unchecked_sni);
                            }
                        }
                    }
                    return OwnCertBackendOutcome::LiveConflicted {
                        sni: conflict_sni,
                        pubkey_hex,
                        conflicted_snis: stage2b_live_conflicted_snis,
                    };
                }
            }
        } else {
            drop(retained_shaping_by_sni);
        }

        // Re-check earliest per-target verification timestamp against TTL after Stage 2.
        if min_verified_at.elapsed() >= self.fallback_verification_ttl {
            return OwnCertBackendOutcome::Unknown {
                reason: format!(
                    "own_cert fallback verification evidence expired before commit (elapsed {:?} >= ttl {:?})",
                    min_verified_at.elapsed(),
                    self.fallback_verification_ttl
                ),
            };
        }

        let verified_endpoints = match resolved {
            ResolvedOwnCertEndpoints::Unix(path) => VerifiedFallbackEndpoints::Unix(path),
            ResolvedOwnCertEndpoints::Tcp(_) => VerifiedFallbackEndpoints::Tcp(
                verified_indices
                    .iter()
                    .filter_map(|&idx| endpoint_addrs[idx])
                    .collect(),
            ),
        };

        let default_profile = profiles_by_sni
            .get(&default_key)
            .or_else(|| candidate_names.first().and_then(|s| profiles_by_sni.get(s)))
            .or_else(|| candidate_names.iter().find_map(|s| profiles_by_sni.get(s)))
            .or_else(|| profiles_by_sni.values().next())
            .cloned()
            .unwrap_or_default();

        OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
            authorization: OwnCertAuthorization {
                uk_pubkey: target_uk_pubkey,
                verified_at: min_verified_at,
                verified_snis: Arc::new(candidate_names.to_vec()),
                verified_endpoints,
            },
            default_profile,
            profiles_by_sni,
        }))
    }

    fn apply_verified_own_cert_profiles_with_guard(
        &self,
        _guard: &std::sync::MutexGuard<'_, ProbeApplyCoordinator>,
        default_profile: FallbackProfile,
        profiles_by_sni: HashMap<String, FallbackProfile>,
    ) {
        // Enforce strict lock order:
        // probe_apply_lock -> active_server_names -> profiles_by_sni -> default_profile.
        {
            let active = self
                .active_server_names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let default_key = effective_probe_sni_key(&self.fallback_dest, &self.fallback_sni);
            let mut by_sni = self
                .profiles_by_sni
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *by_sni = profiles_by_sni
                .into_iter()
                .filter(|(k, _)| is_active_probe_key(k, &default_key, &active))
                .collect();
        }
        *self
            .default_profile
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = default_profile;
    }

    /// Runs the startup `own_cert` authenticated fallback verification probe
    /// across all resolved endpoints × all `server_names`, updating cached
    /// `FallbackProfile`s and the startup [`SecurityGeneration`]'s
    /// `own_cert_status`.
    pub(crate) async fn probe_startup_own_cert(
        &self,
        security: &SecurityState,
        expected_generation: u64,
        uk_pubkey: CertPublicKeyFingerprint,
        auth_policy: &FallbackAuthPolicy,
        metrics: &ServerMetrics,
    ) -> OwnCertProbeVerdict {
        let (probe_seq, active_names, known_uk_pubkeys) = {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = coordinator.try_record_uk_pubkey(uk_pubkey);
            let seq = coordinator.allocate_probe_seq();
            let known = coordinator.snapshot_known_uk_pubkeys();
            let names = self
                .active_server_names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (seq, names, known)
        };

        let outcome = self
            .verify_own_cert_backends(
                security,
                expected_generation,
                Some(uk_pubkey),
                Some(auth_policy),
                None,
                auth_policy,
                &active_names,
                &active_names,
                &[],
                &known_uk_pubkeys,
                true,
                metrics,
            )
            .await;

        let verdict = {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            coordinator.advance_global_fence(probe_seq);

            match outcome {
                OwnCertBackendOutcome::LiveConflicted {
                    sni, pubkey_hex, ..
                }
                | OwnCertBackendOutcome::CandidateConflicted {
                    sni, pubkey_hex, ..
                } => OwnCertProbeVerdict::Conflicted { sni, pubkey_hex },
                OwnCertBackendOutcome::Verified(verified) => {
                    if verified.authorization.verified_at.elapsed()
                        >= self.fallback_verification_ttl
                    {
                        metrics.record_stealth_probe_failure();
                        let _ = security.clear_ready_if_generation_epoch_unknown(
                            expected_generation,
                            0,
                            metrics,
                        );
                        OwnCertProbeVerdict::Unknown {
                            reason: "own_cert startup verification evidence expired before commit"
                                .to_owned(),
                        }
                    } else {
                        self.apply_verified_own_cert_profiles_with_guard(
                            &coordinator,
                            verified.default_profile,
                            verified.profiles_by_sni,
                        );
                        let _ = security.update_own_cert_status_if_generation_and_epoch(
                            expected_generation,
                            0,
                            OwnCertKeyStatus::VerifiedDistinct(Arc::new(verified.authorization)),
                        );
                        OwnCertProbeVerdict::VerifiedDistinct
                    }
                }
                OwnCertBackendOutcome::Unknown { reason } => {
                    metrics.record_stealth_probe_failure();
                    let _ = security.clear_ready_if_generation_epoch_unknown(
                        expected_generation,
                        0,
                        metrics,
                    );
                    OwnCertProbeVerdict::Unknown { reason }
                }
            }
        };

        self.probe_completed.notify_waiters();
        verdict
    }

    /// Two-phase `SIGHUP` `own_cert` probe over all resolved endpoints × the
    /// union of `candidate_server_names` and live `active_server_names`.
    ///
    /// Streams fast Stage 1 identity results via `JoinSet::join_next()` so any
    /// collision with the live UK key immediately latches `Conflicted` on
    /// `current_generation` and revokes `/readyz` without waiting for slow/
    /// hanging targets or Stage 2 shaping, and never aborts unfinished live
    /// checks when a candidate-only target conflicts first.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn probe_candidate_own_cert(
        &self,
        security: &SecurityState,
        candidate_server_names: &[String],
        current_uk_pubkey: Option<CertPublicKeyFingerprint>,
        current_auth_policy: Option<&FallbackAuthPolicy>,
        candidate_uk_pubkey: CertPublicKeyFingerprint,
        candidate_auth_policy: &FallbackAuthPolicy,
        metrics: &ServerMetrics,
    ) -> Result<OwnCertCandidateReload, String> {
        let (probe_seq, current_server_names, known_uk_pubkeys) = {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cur) = current_uk_pubkey {
                let _ = coordinator.try_record_uk_pubkey(cur);
            }
            if !coordinator.can_record_uk_pubkey(&candidate_uk_pubkey) {
                return Err(format!(
                    "refusing SIGHUP reload: own_cert process-wide UK public key quarantine reached capacity ({MAX_QUARANTINED_UK_PUBKEYS} distinct keys); restart uk-server after purging retired pins from clients before introducing a new UK key"
                ));
            }
            let seq = coordinator.allocate_probe_seq();
            let known = coordinator.snapshot_known_uk_pubkeys();
            let names = self
                .active_server_names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (seq, names, known)
        };

        let snapshot = security.authentication_snapshot();
        let expected_generation = snapshot.generation;
        let status_state = snapshot.own_cert_status.state();
        let same_uk_pubkey =
            current_uk_pubkey.is_some_and(|cur| cur.is_equivalent_ct(&candidate_uk_pubkey));
        if same_uk_pubkey && matches!(status_state.status, OwnCertKeyStatus::Conflicted) {
            return Err(format!(
                "refusing SIGHUP reload: generation {expected_generation} has already latched own_cert key conflict"
            ));
        }

        let candidate_names = normalize_unique_server_names(candidate_server_names);
        let active_only_names: Vec<String> = current_server_names
            .iter()
            .filter(|name| !candidate_names.iter().any(|cand| cand == *name))
            .cloned()
            .collect();

        let outcome = self
            .verify_own_cert_backends(
                security,
                expected_generation,
                current_uk_pubkey,
                current_auth_policy,
                Some(candidate_uk_pubkey),
                candidate_auth_policy,
                &candidate_names,
                &current_server_names,
                &active_only_names,
                &known_uk_pubkeys,
                false,
                metrics,
            )
            .await;

        match outcome {
            OwnCertBackendOutcome::CandidateConflicted {
                sni,
                pubkey_hex,
                quarantined_prior_key: true,
            } => Err(format!(
                "refusing SIGHUP reload: fallback_dest for SNI {sni} still proves possession of quarantined prior UK public key (SPKI {pubkey_hex}); replace fallback_dest certificate with an independent keypair and remove the collided pin from clients before retrying"
            )),
            OwnCertBackendOutcome::LiveConflicted {
                sni, pubkey_hex, ..
            }
            | OwnCertBackendOutcome::CandidateConflicted {
                sni,
                pubkey_hex,
                quarantined_prior_key: false,
            } => Err(format!(
                "refusing SIGHUP reload: candidate own_cert leaf certificate shares public key (SPKI {pubkey_hex}) with fallback_dest for SNI {sni}"
            )),
            OwnCertBackendOutcome::Unknown { reason } => {
                metrics.record_stealth_probe_failure();
                Err(format!(
                    "refusing SIGHUP reload: unable to verify distinct own_cert fallback identity ({reason})"
                ))
            }
            OwnCertBackendOutcome::Verified(verified) => Ok(OwnCertCandidateReload {
                expected_generation,
                expected_epoch_if_same_key: same_uk_pubkey.then_some(status_state.epoch),
                probe_seq,
                authorization: verified.authorization,
                default_profile: verified.default_profile,
                profiles_by_sni: verified.profiles_by_sni,
            }),
        }
    }

    fn commit_own_cert_reload_profiles_with_guard(
        &self,
        _guard: &std::sync::MutexGuard<'_, ProbeApplyCoordinator>,
        verified_snis: Vec<String>,
        default_profile: FallbackProfile,
        profiles_by_sni: HashMap<String, FallbackProfile>,
    ) {
        // Enforce strict lock order:
        // probe_apply_lock -> active_server_names -> profiles_by_sni -> default_profile.
        {
            let mut active = self
                .active_server_names
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *active = verified_snis;
            let mut by_sni = self
                .profiles_by_sni
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *by_sni = profiles_by_sni;
        }
        *self
            .default_profile
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = default_profile;
    }

    /// Conditionally and atomically commits freshly probed `own_cert`
    /// authorization, profile tables, and security generation replacement
    /// under `probe_apply_lock`, failing closed before generation replacement
    /// if the process-wide UK public key quarantine set has reached capacity.
    pub(crate) fn commit_own_cert_reload<F>(
        &self,
        reload: OwnCertCandidateReload,
        replace_security: F,
    ) -> Result<u64, String>
    where
        F: FnOnce(u64, Option<u64>, OwnCertKeyStatus) -> Result<u64, String>,
    {
        let mut coordinator = self
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fenced_by_global = reload.probe_seq <= coordinator.global_reload_fence_seq;
        let fenced_by_sni_conflict = reload.authorization.verified_snis.iter().any(|sni| {
            coordinator
                .sni_conflict_barriers
                .get(&sni.trim().to_ascii_lowercase())
                .is_some_and(|&barrier_seq| reload.probe_seq <= barrier_seq)
        });
        if fenced_by_global || fenced_by_sni_conflict {
            return Err(
                "refusing stale SIGHUP reload: newer own_cert probe observation already applied"
                    .to_owned(),
            );
        }
        if reload.authorization.verified_at.elapsed() >= self.fallback_verification_ttl {
            return Err(
                "refusing stale SIGHUP reload: own_cert fallback verification evidence expired before commit"
                    .to_owned(),
            );
        }
        let committed_uk_pubkey = reload.authorization.uk_pubkey;
        if !coordinator.can_record_uk_pubkey(&committed_uk_pubkey) {
            return Err(format!(
                "refusing SIGHUP reload: own_cert process-wide UK public key quarantine reached capacity ({MAX_QUARANTINED_UK_PUBKEYS} distinct keys); restart uk-server after purging retired pins from clients before introducing a new UK key"
            ));
        }
        let verified_snis = (*reload.authorization.verified_snis).clone();
        let initial_status = OwnCertKeyStatus::VerifiedDistinct(Arc::new(reload.authorization));
        let generation = replace_security(
            reload.expected_generation,
            reload.expected_epoch_if_same_key,
            initial_status,
        )?;
        let _ = coordinator.try_record_uk_pubkey(committed_uk_pubkey);
        let commit_seq = coordinator.last_applied_probe_seq.max(reload.probe_seq);
        coordinator.last_applied_probe_seq = commit_seq;
        coordinator.global_reload_fence_seq = coordinator.global_reload_fence_seq.max(commit_seq);
        coordinator.sni_conflict_barriers.clear();
        coordinator.pending_live_reverify_generation = None;
        coordinator.probe_refresh_requested = false;
        self.commit_own_cert_reload_profiles_with_guard(
            &coordinator,
            verified_snis,
            reload.default_profile,
            reload.profiles_by_sni,
        );
        drop(coordinator);
        self.probe_notify.notify_one();
        Ok(generation)
    }

    async fn probe_targets_with_failover(
        &self,
        targets: &[(Option<String>, bool, String)],
    ) -> Vec<(Option<String>, bool, Option<FallbackProfile>)> {
        let Some((mut resolved_target, mut can_re_resolve)) = self.resolve_fallback_addr().await
        else {
            return targets
                .iter()
                .map(|(map_key, is_default, _)| (map_key.clone(), *is_default, None))
                .collect();
        };
        let mut tried: Vec<SocketAddr> = match resolved_target {
            ResolvedFallbackTarget::Tcp(addr) => vec![addr],
            ResolvedFallbackTarget::Unix => Vec::new(),
        };
        let mut outcomes = self.run_probe_batch(targets, resolved_target).await;

        while outcomes.iter().all(|(_, _, prof)| prof.is_none()) {
            let ResolvedFallbackTarget::Tcp(current_addr) = resolved_target else {
                break;
            };
            let mut next_addr = self.invalidate_or_advance_fallback_addr(Some(current_addr));
            while let Some(addr) = next_addr {
                if !tried.contains(&addr) {
                    break;
                }
                next_addr = self.invalidate_or_advance_fallback_addr(Some(addr));
            }
            if next_addr.is_none() && can_re_resolve {
                can_re_resolve = false;
                let mut fresh_addr = match self.resolve_fallback_addr().await {
                    Some((ResolvedFallbackTarget::Tcp(addr), _)) => Some(addr),
                    _ => None,
                };
                while let Some(addr) = fresh_addr {
                    if !tried.contains(&addr) {
                        break;
                    }
                    fresh_addr = self.invalidate_or_advance_fallback_addr(Some(addr));
                }
                next_addr = fresh_addr;
            }
            let Some(addr) = next_addr else {
                break;
            };
            tried.push(addr);
            resolved_target = ResolvedFallbackTarget::Tcp(addr);
            outcomes = self.run_probe_batch(targets, resolved_target).await;
        }

        outcomes
    }

    fn apply_probe_outcomes_with_guard(
        &self,
        _guard: &std::sync::MutexGuard<'_, ProbeApplyCoordinator>,
        outcomes: Vec<(Option<String>, bool, Option<FallbackProfile>)>,
        metrics: &ServerMetrics,
    ) -> bool {
        let default_flight_bytes = self.fallback_profile().total_flight_bytes;
        let default_key = effective_probe_sni_key(&self.fallback_dest, &self.fallback_sni);
        let mut all_ok = true;
        let mut default_update: Option<FallbackProfile> = None;

        // Enforce strict lock order:
        // probe_apply_lock -> active_server_names -> profiles_by_sni -> default_profile.
        {
            let active_names = self
                .active_server_names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut by_sni = self
                .profiles_by_sni
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            by_sni.retain(|k, _| is_active_probe_key(k, &default_key, &active_names));

            for (map_key, is_default, maybe_profile) in outcomes {
                let key_is_active = map_key
                    .as_deref()
                    .is_some_and(|k| is_active_probe_key(k, &default_key, &active_names));
                if !is_default && !key_is_active {
                    continue;
                }
                if let Some(profile) = maybe_profile {
                    info!(
                        event = "server.stealth.flight_probe_updated",
                        sni = map_key.as_deref().unwrap_or(""),
                        target_flight_bytes = profile.total_flight_bytes,
                        flight_records = profile.flight_record_lens.len(),
                        post_hs_records = profile.post_handshake_record_lens.len(),
                        cipher_suite = ?profile.cipher_suite,
                        key_share_group = ?profile.key_share_group,
                        rtt_median_ms = profile.rtt_median.map(|d| d.as_millis())
                    );
                    if key_is_active {
                        if let Some(key) = map_key {
                            by_sni.insert(key, profile.clone());
                        }
                    }
                    if is_default {
                        default_update = Some(profile);
                    }
                } else {
                    all_ok = false;
                    metrics.record_stealth_probe_failure();
                    let retained_bytes = map_key
                        .as_deref()
                        .and_then(|k| by_sni.get(k).map(|p| p.total_flight_bytes))
                        .unwrap_or(default_flight_bytes);
                    debug!(
                        event = "server.stealth.flight_probe_fallback_default",
                        sni = map_key.as_deref().unwrap_or(""),
                        target_flight_bytes = retained_bytes
                    );
                }
            }
        }

        if let Some(profile) = default_update {
            *self
                .default_profile
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = profile;
        }

        all_ok
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn apply_own_cert_background_probe_outcome(
        &self,
        security: &SecurityState,
        gen_before: u64,
        epoch_before: u64,
        probe_seq: u64,
        uk_pubkey: Option<CertPublicKeyFingerprint>,
        outcome: OwnCertBackendOutcome,
        metrics: &ServerMetrics,
        shutdown_rx: &watch::Receiver<bool>,
        retry_backoff: Option<Duration>,
    ) -> Option<Duration> {
        let mut coordinator = self
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current_snapshot = security.authentication_snapshot();
        let current_status_state = current_snapshot.own_cert_status.state();
        let epoch_mismatch = current_status_state.epoch != epoch_before;
        // SE-M1: Allow an unfenced same-generation `Verified` refresh probe
        // (`probe_seq >= last_applied_probe_seq` and no pending live re-verify)
        // to immediately restore a TTL-expired `Unknown` state instead of
        // discarding fresh evidence on benign traffic-path `expire_if_stale`
        // epoch advancement. Cancellation barriers (`LiveVerificationCancelGuard`)
        // advance `last_applied_probe_seq` past any in-flight `probe_seq` and
        // set `pending_live_reverify_generation`, so stale probes remain fenced.
        let can_recover_ttl_expired_unknown = epoch_mismatch
            && probe_seq >= coordinator.last_applied_probe_seq
            && current_snapshot.generation == gen_before
            && !current_status_state.retired
            && matches!(current_status_state.status, OwnCertKeyStatus::Unknown)
            && coordinator.pending_live_reverify_generation != Some(gen_before)
            && matches!(&outcome, OwnCertBackendOutcome::Verified(_));

        if probe_seq < coordinator.last_applied_probe_seq
            || current_snapshot.generation != gen_before
            || current_status_state.retired
            || matches!(current_status_state.status, OwnCertKeyStatus::Conflicted)
            || (epoch_mismatch && !can_recover_ttl_expired_unknown)
        {
            // SE-03: If a retired-generation background probe proved a key
            // collision on an SNI still active in the newly committed
            // non-Conflicted generation, schedule an immediate unfenced
            // independent re-probe of the active generation (never latching
            // Conflicted or advancing barriers on the new generation).
            let should_reprobe_active_gen = current_snapshot.generation != gen_before
                && !current_status_state.retired
                && !matches!(current_status_state.status, OwnCertKeyStatus::Conflicted)
                && match &outcome {
                    OwnCertBackendOutcome::LiveConflicted {
                        sni,
                        conflicted_snis,
                        ..
                    } => {
                        let active = self
                            .active_server_names
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sni_in_normalized_list(sni, &active)
                            || conflicted_snis
                                .iter()
                                .any(|candidate_sni| sni_in_normalized_list(candidate_sni, &active))
                    }
                    OwnCertBackendOutcome::CandidateConflicted { sni, .. } => {
                        let active = self
                            .active_server_names
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sni_in_normalized_list(sni, &active)
                    }
                    OwnCertBackendOutcome::Verified(_) | OwnCertBackendOutcome::Unknown { .. } => {
                        false
                    }
                };
            if should_reprobe_active_gen {
                coordinator.probe_refresh_requested = true;
            }
            drop(coordinator);
            if should_reprobe_active_gen {
                self.probe_notify.notify_one();
            }
            return match current_status_state.status {
                OwnCertKeyStatus::VerifiedDistinct(_) => None,
                OwnCertKeyStatus::Unknown => Some(FLIGHT_PROBE_RETRY_BASE),
                OwnCertKeyStatus::Conflicted => Some(next_probe_backoff(retry_backoff)),
            };
        }
        let target_epoch = if can_recover_ttl_expired_unknown {
            current_status_state.epoch
        } else {
            epoch_before
        };
        let Some(uk_pubkey) = uk_pubkey else {
            coordinator.advance_global_fence(probe_seq);
            if security
                .update_own_cert_status_if_generation_and_epoch_with_ready(
                    gen_before,
                    target_epoch,
                    OwnCertKeyStatus::Unknown,
                    Some((metrics, false)),
                )
                .is_err()
            {
                let cur = current_snapshot.own_cert_status.state();
                if matches!(cur.status, OwnCertKeyStatus::Unknown) {
                    let _ = security
                        .clear_ready_if_generation_epoch_unknown(gen_before, cur.epoch, metrics);
                }
            }
            return Some(next_probe_backoff(retry_backoff));
        };

        match outcome {
            OwnCertBackendOutcome::LiveConflicted {
                sni,
                pubkey_hex,
                conflicted_snis,
            } => {
                coordinator.last_applied_probe_seq =
                    coordinator.last_applied_probe_seq.max(probe_seq);
                let transition =
                    security.latch_own_cert_conflicted_if_generation(gen_before, Some(metrics));
                if transition.is_some() {
                    let _ = coordinator.record_live_conflict_barrier(&sni);
                    for extra_sni in &conflicted_snis {
                        if !extra_sni.eq_ignore_ascii_case(&sni) {
                            let _ = coordinator.record_live_conflict_barrier(extra_sni);
                        }
                    }
                }
                if transition == Some(true) {
                    metrics.record_stealth_own_cert_spki_conflict();
                    error!(
                        event = "server.stealth.own_cert_spki_conflict",
                        sni = %sni,
                        spki_sha256 = %pubkey_hex,
                        "own_cert leaf public key collides with fallback_dest; \
                         revoking readiness and latching generation Conflicted"
                    );
                }
                Some(next_probe_backoff(retry_backoff))
            }
            OwnCertBackendOutcome::CandidateConflicted {
                sni, pubkey_hex, ..
            } => {
                coordinator.last_applied_probe_seq =
                    coordinator.last_applied_probe_seq.max(probe_seq);
                let transition =
                    security.latch_own_cert_conflicted_if_generation(gen_before, Some(metrics));
                if transition.is_some() {
                    let _ = coordinator.record_live_conflict_barrier(&sni);
                }
                if transition == Some(true) {
                    metrics.record_stealth_own_cert_spki_conflict();
                    error!(
                        event = "server.stealth.own_cert_spki_conflict",
                        sni = %sni,
                        spki_sha256 = %pubkey_hex,
                        "own_cert leaf public key collides with fallback_dest; \
                         revoking readiness and latching generation Conflicted"
                    );
                }
                Some(next_probe_backoff(retry_backoff))
            }
            OwnCertBackendOutcome::Verified(verified) => {
                coordinator.advance_global_fence(probe_seq);
                if verified.authorization.verified_at.elapsed() >= self.fallback_verification_ttl {
                    metrics.record_stealth_probe_failure();
                    if security
                        .update_own_cert_status_if_generation_and_epoch_with_ready(
                            gen_before,
                            target_epoch,
                            OwnCertKeyStatus::Unknown,
                            Some((metrics, false)),
                        )
                        .is_err()
                    {
                        let cur = current_snapshot.own_cert_status.state();
                        if matches!(cur.status, OwnCertKeyStatus::Unknown) {
                            let _ = security.clear_ready_if_generation_epoch_unknown(
                                gen_before, cur.epoch, metrics,
                            );
                        }
                    }
                    return Some(next_probe_backoff(retry_backoff));
                }
                self.apply_verified_own_cert_profiles_with_guard(
                    &coordinator,
                    verified.default_profile,
                    verified.profiles_by_sni,
                );
                let ready_update = (!*shutdown_rx.borrow()).then_some((metrics, true));
                if security
                    .update_own_cert_status_if_generation_and_epoch_with_ready(
                        gen_before,
                        target_epoch,
                        OwnCertKeyStatus::VerifiedDistinct(Arc::new(verified.authorization)),
                        ready_update,
                    )
                    .is_err()
                {
                    return match security
                        .authentication_snapshot()
                        .own_cert_status
                        .state()
                        .status
                    {
                        OwnCertKeyStatus::VerifiedDistinct(_) => None,
                        OwnCertKeyStatus::Unknown => Some(FLIGHT_PROBE_RETRY_BASE),
                        OwnCertKeyStatus::Conflicted => Some(next_probe_backoff(retry_backoff)),
                    };
                }
                None
            }
            OwnCertBackendOutcome::Unknown { reason } => {
                coordinator.advance_global_fence(probe_seq);
                metrics.record_stealth_probe_failure();
                let now = time::Instant::now();
                let already_verified_fresh = matches!(
                    &current_status_state.status,
                    OwnCertKeyStatus::VerifiedDistinct(auth)
                        if auth.uk_pubkey.is_equivalent_ct(&uk_pubkey)
                            && now.saturating_duration_since(auth.verified_at)
                                < self.fallback_verification_ttl
                );
                if !already_verified_fresh {
                    match current_snapshot
                        .own_cert_status
                        .expire_if_stale(now, self.fallback_verification_ttl)
                    {
                        OwnCertExpiryOutcome::Fresh => {
                            let _ = security
                                .update_own_cert_status_if_generation_and_epoch_with_ready(
                                    gen_before,
                                    epoch_before,
                                    OwnCertKeyStatus::Unknown,
                                    Some((metrics, false)),
                                );
                        }
                        OwnCertExpiryOutcome::ExpiredNow(expired_epoch) => {
                            let _ = security.clear_ready_if_generation_epoch_unknown(
                                gen_before,
                                expired_epoch,
                                metrics,
                            );
                        }
                        OwnCertExpiryOutcome::NotVerified => {
                            if security
                                .update_own_cert_status_if_generation_and_epoch_with_ready(
                                    gen_before,
                                    epoch_before,
                                    OwnCertKeyStatus::Unknown,
                                    Some((metrics, false)),
                                )
                                .is_err()
                            {
                                let cur = current_snapshot.own_cert_status.state();
                                if matches!(cur.status, OwnCertKeyStatus::Unknown) {
                                    let _ = security.clear_ready_if_generation_epoch_unknown(
                                        gen_before, cur.epoch, metrics,
                                    );
                                }
                            }
                        }
                    }
                }
                warn!(
                    event = "server.stealth.own_cert_spki_probe_unknown",
                    reason = %reason,
                    already_verified = already_verified_fresh,
                    "own_cert fallback identity verification inconclusive"
                );
                Some(next_probe_backoff(retry_backoff))
            }
        }
    }

    fn build_probe_targets(&self) -> Vec<(Option<String>, bool, String)> {
        let default_key = effective_probe_sni_key(&self.fallback_dest, &self.fallback_sni);
        let default_map_key = (!default_key.is_empty()).then(|| default_key.clone());
        let mut targets = Vec::new();
        targets.push((
            default_map_key.clone(),
            true,
            self.fallback_sni.trim().to_owned(),
        ));

        let active_names = self
            .active_server_names
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for name in active_names {
            if default_map_key.as_deref() == Some(name.as_str()) {
                continue;
            }
            targets.push((Some(name.clone()), false, name));
        }
        targets
    }

    async fn run_probe_batch(
        &self,
        targets: &[(Option<String>, bool, String)],
        resolved_target: ResolvedFallbackTarget,
    ) -> Vec<(Option<String>, bool, Option<FallbackProfile>)> {
        let options = FallbackProbeOptions {
            proxy_protocol: self.proxy_protocol,
            rtt_sample_count: FLIGHT_PROBE_RTT_SAMPLES,
        };
        let mut results = Vec::with_capacity(targets.len());
        let Some(((first_key, first_is_default, first_sni), rest)) = targets.split_first() else {
            return results;
        };
        let first_profile = probe_fallback_profile_resolved(
            &self.fallback_dest,
            resolved_target,
            first_sni,
            FLIGHT_PROBE_TIMEOUT,
            options,
        )
        .await;
        results.push((first_key.clone(), *first_is_default, first_profile));

        if rest.is_empty() {
            return results;
        }

        let mut pending: VecDeque<(usize, Option<String>, bool, String)> = rest
            .iter()
            .enumerate()
            .map(|(idx, (map_key, is_default, probe_sni))| {
                (idx, map_key.clone(), *is_default, probe_sni.clone())
            })
            .collect();
        let mut join_set = JoinSet::new();
        let spawn_probe = |join_set: &mut JoinSet<_>,
                           (idx, map_key, is_default, probe_sni): (
            usize,
            Option<String>,
            bool,
            String,
        )| {
            let dest = self.fallback_dest.clone();
            join_set.spawn(async move {
                let profile = probe_fallback_profile_resolved(
                    &dest,
                    resolved_target,
                    &probe_sni,
                    FLIGHT_PROBE_TIMEOUT,
                    options,
                )
                .await;
                (idx, map_key, is_default, profile)
            });
        };
        while join_set.len() < FLIGHT_PROBE_CONCURRENCY {
            let Some(item) = pending.pop_front() else {
                break;
            };
            spawn_probe(&mut join_set, item);
        }

        let mut indexed = Vec::with_capacity(rest.len());
        while let Some(joined) = join_set.join_next().await {
            if let Ok(item) = joined {
                indexed.push(item);
            }
            while join_set.len() < FLIGHT_PROBE_CONCURRENCY {
                let Some(next_item) = pending.pop_front() else {
                    break;
                };
                spawn_probe(&mut join_set, next_item);
            }
        }
        indexed.sort_unstable_by_key(|(idx, _, _, _)| *idx);
        results.extend(
            indexed
                .into_iter()
                .map(|(_, map_key, is_default, prof)| (map_key, is_default, prof)),
        );
        results
    }

    fn compute_own_cert_probe_delay(
        &self,
        security: &SecurityState,
        metrics: &ServerMetrics,
        retry_backoff: Option<Duration>,
    ) -> Duration {
        let now = time::Instant::now();
        let snapshot = security.authentication_snapshot();
        if let OwnCertExpiryOutcome::ExpiredNow(expired_epoch) = snapshot
            .own_cert_status
            .expire_if_stale(now, self.fallback_verification_ttl)
        {
            let _ = security.clear_ready_if_generation_epoch_unknown(
                snapshot.generation,
                expired_epoch,
                metrics,
            );
        }
        let refresh_interval = (self.fallback_verification_ttl / 3).max(Duration::from_secs(1));
        match snapshot.own_cert_status.status() {
            OwnCertKeyStatus::VerifiedDistinct(auth) => {
                let remaining_ttl = auth
                    .verified_at
                    .checked_add(self.fallback_verification_ttl)
                    .map_or(Duration::ZERO, |exp| exp.saturating_duration_since(now));
                retry_backoff.unwrap_or(refresh_interval).min(remaining_ttl)
            }
            OwnCertKeyStatus::Unknown => retry_backoff.unwrap_or(Duration::ZERO),
            OwnCertKeyStatus::Conflicted => retry_backoff.unwrap_or(refresh_interval),
        }
    }

    #[cfg(test)]
    pub(crate) async fn run_own_cert_background_probe_cycle_for_test(
        &self,
        security: &SecurityState,
        metrics: &ServerMetrics,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Option<Duration> {
        self.run_own_cert_background_probe_cycle(security, metrics, shutdown_rx, None)
            .await
    }

    async fn run_own_cert_background_probe_cycle(
        &self,
        security: &SecurityState,
        metrics: &ServerMetrics,
        shutdown_rx: &watch::Receiver<bool>,
        retry_backoff: Option<Duration>,
    ) -> Option<Duration> {
        let pre_snap = security.authentication_snapshot();
        if let OwnCertExpiryOutcome::ExpiredNow(expired_epoch) = pre_snap
            .own_cert_status
            .expire_if_stale(time::Instant::now(), self.fallback_verification_ttl)
        {
            let _ = security.clear_ready_if_generation_epoch_unknown(
                pre_snap.generation,
                expired_epoch,
                metrics,
            );
        }

        let (snapshot, epoch_before, probe_seq, active_names, known_uk_pubkeys) = {
            let mut coordinator = self
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let snapshot = security.authentication_snapshot();
            if let Some(pk) = snapshot.stealth.as_ref().and_then(|s| s.leaf_pubkey) {
                let _ = coordinator.try_record_uk_pubkey(pk);
            }
            // This fresh cycle is taking responsibility for verifying the
            // active generation (with a fresh probe_seq > any prior barrier).
            if coordinator.pending_live_reverify_generation.is_some() {
                coordinator.pending_live_reverify_generation = None;
            }
            coordinator.probe_refresh_requested = false;
            let epoch_before = snapshot.own_cert_status.state().epoch;
            let seq = coordinator.allocate_probe_seq();
            let known = coordinator.snapshot_known_uk_pubkeys();
            let names = self
                .active_server_names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (snapshot, epoch_before, seq, names, known)
        };
        let gen_before = snapshot.generation;
        let uk_pubkey = snapshot.stealth.as_ref().and_then(|s| s.leaf_pubkey);
        let auth_policy = snapshot
            .stealth
            .as_ref()
            .map(|s| s.fallback_auth_policy.clone())
            .unwrap_or_default();
        let outcome = self
            .verify_own_cert_backends(
                security,
                gen_before,
                uk_pubkey,
                Some(&auth_policy),
                None,
                &auth_policy,
                &active_names,
                &active_names,
                &[],
                &known_uk_pubkeys,
                false,
                metrics,
            )
            .await;
        let next = self.apply_own_cert_background_probe_outcome(
            security,
            gen_before,
            epoch_before,
            probe_seq,
            uk_pubkey,
            outcome,
            metrics,
            shutdown_rx,
            retry_backoff,
        );
        self.probe_completed.notify_waiters();
        next
    }

    /// Spawns the background `fallback_dest` TLS fingerprint prober for modes
    /// that mirror the decoy destination's Server Flight and tickets.
    pub(crate) fn spawn_flight_probe_task(
        self: &Arc<Self>,
        security: SecurityState,
        shutdown_rx: watch::Receiver<bool>,
        metrics: Arc<ServerMetrics>,
        initial_probe_ok: bool,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let initial_backoff = (!initial_probe_ok).then_some(FLIGHT_PROBE_RETRY_BASE);
        self.spawn_flight_probe_task_inner(
            security,
            shutdown_rx,
            metrics,
            initial_backoff,
            FLIGHT_PROBE_RETRY_BASE,
        )
    }

    #[cfg(test)]
    pub(crate) fn spawn_flight_probe_task_with_backoff_for_test(
        self: &Arc<Self>,
        security: SecurityState,
        shutdown_rx: watch::Receiver<bool>,
        metrics: Arc<ServerMetrics>,
        initial_backoff: Option<Duration>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.spawn_flight_probe_task_inner(
            security,
            shutdown_rx,
            metrics,
            initial_backoff,
            FLIGHT_PROBE_RETRY_BASE,
        )
    }

    #[cfg(test)]
    pub(crate) fn spawn_flight_probe_task_with_options_for_test(
        self: &Arc<Self>,
        security: SecurityState,
        shutdown_rx: watch::Receiver<bool>,
        metrics: Arc<ServerMetrics>,
        initial_backoff: Option<Duration>,
        fallback_hint_cooldown: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        self.spawn_flight_probe_task_inner(
            security,
            shutdown_rx,
            metrics,
            initial_backoff,
            fallback_hint_cooldown,
        )
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_flight_probe_task_inner(
        self: &Arc<Self>,
        security: SecurityState,
        mut shutdown_rx: watch::Receiver<bool>,
        metrics: Arc<ServerMetrics>,
        initial_backoff: Option<Duration>,
        fallback_hint_cooldown: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if !self.mode.uses_flight_padding() {
            return None;
        }
        let state = Arc::clone(self);
        let mut live_reverify_rx = state.live_reverify_tx.subscribe();
        Some(tokio::spawn(async move {
            let mut retry_backoff = initial_backoff;
            let mut last_seen_generation = security.generation();
            let mut last_probe_finished_at = time::Instant::now();
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let immediate_reverify = if state.mode.requires_distinct_fallback_spki() {
                    let current_gen = security.generation();
                    if current_gen != last_seen_generation {
                        last_seen_generation = current_gen;
                        retry_backoff = None;
                        last_probe_finished_at = time::Instant::now();
                        drain_notify_permit(&state.fallback_hint_notify).await;
                    }
                    state.has_pending_live_reverify(current_gen)
                } else {
                    false
                };

                let woke_by_control_plane = if immediate_reverify {
                    let _ = live_reverify_rx.borrow_and_update();
                    retry_backoff = None;
                    false
                } else {
                    let delay = if state.mode.requires_distinct_fallback_spki() {
                        state.compute_own_cert_probe_delay(&security, &metrics, retry_backoff)
                    } else {
                        retry_backoff.unwrap_or(FLIGHT_PROBE_REFRESH_INTERVAL)
                    };
                    let allow_fallback_hint =
                        state.mode.requires_distinct_fallback_spki() && retry_backoff.is_none();

                    match wait_for_next_probe_cycle(
                        &state,
                        delay,
                        allow_fallback_hint,
                        last_probe_finished_at,
                        fallback_hint_cooldown,
                        &mut live_reverify_rx,
                        &mut shutdown_rx,
                    )
                    .await
                    {
                        ProbeWaitWakeup::Shutdown => break,
                        ProbeWaitWakeup::LiveReverify => {
                            retry_backoff = None;
                            false
                        }
                        ProbeWaitWakeup::ControlPlaneNotify => true,
                        ProbeWaitWakeup::Timer | ProbeWaitWakeup::FallbackHint => false,
                    }
                };
                if *shutdown_rx.borrow() {
                    break;
                }
                if state.mode.requires_distinct_fallback_spki() {
                    let (current_gen, explicit_refresh, is_verified, pending_reverify) =
                        state.take_probe_refresh_and_snapshot_state(&security);
                    if current_gen != last_seen_generation {
                        last_seen_generation = current_gen;
                        retry_backoff = None;
                        last_probe_finished_at = time::Instant::now();
                        drain_notify_permit(&state.fallback_hint_notify).await;
                    }
                    if woke_by_control_plane
                        && !explicit_refresh
                        && is_verified
                        && !pending_reverify
                    {
                        continue;
                    }
                    retry_backoff = state
                        .run_own_cert_background_probe_cycle(
                            &security,
                            &metrics,
                            &shutdown_rx,
                            retry_backoff,
                        )
                        .await;
                    last_probe_finished_at = time::Instant::now();
                    drain_notify_permit(&state.fallback_hint_notify).await;
                } else if state.probe_once_and_update(&metrics).await {
                    retry_backoff = None;
                    last_probe_finished_at = time::Instant::now();
                    drain_notify_permit(&state.fallback_hint_notify).await;
                } else {
                    retry_backoff = Some(next_probe_backoff(retry_backoff));
                    last_probe_finished_at = time::Instant::now();
                    drain_notify_permit(&state.fallback_hint_notify).await;
                }
            }
        }))
    }

    /// Builds a [`ServerCertProvider`] for an admitted stealth handshake from
    /// the current security generation snapshot, selecting the per-SNI
    /// `FallbackProfile` when available.
    pub(crate) fn cert_provider_for_sni(
        &self,
        snapshot: &StealthIdentitySnapshot,
        sni: Option<&str>,
    ) -> Result<ServerCertProvider, AnyError> {
        match self.mode {
            StealthServerMode::OwnCert => {
                let certs = snapshot
                    .certs
                    .as_ref()
                    .ok_or("own_cert mode requires loaded certificate chain")?
                    .as_ref()
                    .clone();
                let signing_key = snapshot
                    .signing_key
                    .as_ref()
                    .ok_or("own_cert mode requires loaded private signing key")?
                    .clone();
                Ok(ServerCertProvider::OwnCert {
                    certs,
                    signing_key,
                    profile: Some(self.fallback_profile_for_sni(sni)),
                })
            }
            StealthServerMode::PinnedSelfSigned => {
                let certs = snapshot
                    .certs
                    .as_ref()
                    .ok_or("pinned_self_signed mode requires loaded certificate chain")?
                    .as_ref()
                    .clone();
                let signing_key = snapshot
                    .signing_key
                    .as_ref()
                    .ok_or("pinned_self_signed mode requires loaded private signing key")?
                    .clone();
                Ok(ServerCertProvider::PinnedSelfSigned {
                    certs,
                    signing_key,
                    profile: self.fallback_profile_for_sni(sni),
                })
            }
            StealthServerMode::Reality => Ok(ServerCertProvider::Reality {
                profile: self.fallback_profile_for_sni(sni),
            }),
        }
    }

    /// Inspects the incoming TCP connection's initial bytes (`ClientHello`).
    ///
    /// - In `own_cert` mode, enforces verified distinct fallback status,
    ///   evidence TTL, and strict SNI membership (`auth.verified_snis`) both
    ///   before and after reading `ClientHello`; any unverified/conflicted/
    ///   expired state or missing/unlisted/truncated/non-TLS probe returns
    ///   `Ok(StealthAdmission::BlockedUnsafeFallback)` (0 bytes forwarded).
    /// - Otherwise, valid stealth `ClientHello` authentication returns
    ///   `Ok(StealthAdmission::Admitted(...))`, recognized fallback connections
    ///   return `Ok(StealthAdmission::Fallback(...))`, and clean 0-byte EOF
    ///   returns `Ok(StealthAdmission::Closed)`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn admit_or_fallback(
        &self,
        mut tcp: TcpStream,
        authentication: &AuthenticationSnapshot,
        deadline: Option<time::Instant>,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
    ) -> Result<StealthAdmission, AnyError> {
        let snapshot = authentication
            .stealth
            .as_ref()
            .ok_or("stealth identity snapshot missing")?;
        let is_own_cert = self.mode.requires_distinct_fallback_spki();
        if is_own_cert
            && self
                .authorize_own_cert_snapshot(
                    authentication.generation,
                    snapshot,
                    &authentication.own_cert_status,
                    security,
                    metrics,
                )
                .is_none()
        {
            return Ok(StealthAdmission::BlockedUnsafeFallback);
        }

        let preread_started = time::Instant::now();
        let preread_deadline = deadline.map(|dl| {
            let remaining = dl.saturating_duration_since(preread_started);
            let mut rng = rand::rngs::OsRng;
            preread_started + compute_client_hello_preread_timeout(remaining, &mut rng)
        });
        let mut raw_wire = BytesMut::with_capacity(2048);
        let read_result = {
            let read_fut = read_client_hello_into_buffer(&mut tcp, &mut raw_wire);
            match preread_deadline {
                Some(dl) => time::timeout_at(dl, read_fut)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten(),
                None => read_fut.await.ok().flatten(),
            }
        };
        let preread_elapsed = preread_started.elapsed();

        if raw_wire.is_empty() && read_result.is_none() {
            // Zero-byte EOF and zero-byte pre-read timeout close cleanly with
            // zero connections/bytes to `fallback_dest` across all stealth modes
            // (preserving per-source `pre_auth` isolation against 0B slowloris
            // and `t2_f02_02`), while the CSPRNG-jittered `preread_deadline`
            // removes the fixed `handshake_timeout` timing signature.
            return Ok(StealthAdmission::Closed);
        }

        if is_own_cert {
            let Some(authorized) = self.authorize_own_cert_snapshot(
                authentication.generation,
                snapshot,
                &authentication.own_cert_status,
                security,
                metrics,
            ) else {
                return Ok(StealthAdmission::BlockedUnsafeFallback);
            };
            let auth = authorized.auth;
            let sni_is_authorized = |sni: &str| {
                auth.verified_snis
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(sni))
            };
            let make_lease = |sni: String| -> Option<Box<OwnCertFallbackLease>> {
                if authorized.retired {
                    return None;
                }
                let evidence_deadline = auth
                    .verified_at
                    .checked_add(self.fallback_verification_ttl)?;
                Some(Box::new(OwnCertFallbackLease {
                    generation: authentication.generation,
                    issued_lease_version: authorized.lease_version,
                    endpoints: auth.verified_endpoints.clone(),
                    own_cert_status: authentication.own_cert_status.clone(),
                    expected_uk_pubkey: auth.uk_pubkey,
                    sni,
                    evidence_ttl: self.fallback_verification_ttl,
                    evidence_deadline,
                }))
            };

            if let Some((parsed, trailing_wire)) = read_result {
                let strict_sni = extract_tls_client_hello_sni(&raw_wire);
                let authorized_sni = match (strict_sni, parsed.sni.as_deref()) {
                    (Some(strict), Some(parsed_sni))
                        if strict.eq_ignore_ascii_case(parsed_sni)
                            && sni_is_authorized(&strict) =>
                    {
                        strict
                    }
                    _ => return Ok(StealthAdmission::BlockedUnsafeFallback),
                };
                match self.verify_client_hello(
                    &parsed,
                    snapshot,
                    &authentication.credentials,
                    authentication.auth_skew,
                ) {
                    VerifyOutcome::Admitted(auth_key, matched_key_id) => {
                        return Ok(StealthAdmission::Admitted(Box::new(AdmittedStealth {
                            tcp,
                            client_hello: parsed,
                            trailing_wire,
                            auth_key,
                            matched_key_id,
                        })));
                    }
                    VerifyOutcome::Replayed => {
                        metrics.record_stealth_replay_reject();
                        metrics.record_failed_handshake(HandshakeFailureReason::Replay);
                    }
                    VerifyOutcome::ReplayCacheSaturated => {
                        metrics.record_failed_handshake(HandshakeFailureReason::ResourceLimit);
                    }
                    VerifyOutcome::Unauthenticated => {}
                }
                let Some(lease) = make_lease(authorized_sni) else {
                    return Ok(StealthAdmission::BlockedUnsafeFallback);
                };
                return Ok(StealthAdmission::Fallback(FallbackStealth {
                    tcp,
                    raw_wire,
                    own_cert_lease: Some(lease),
                    preread_elapsed,
                }));
            }

            if let Some(authorized_sni) =
                extract_tls_client_hello_sni(&raw_wire).filter(|sni| sni_is_authorized(sni))
            {
                let Some(lease) = make_lease(authorized_sni) else {
                    return Ok(StealthAdmission::BlockedUnsafeFallback);
                };
                return Ok(StealthAdmission::Fallback(FallbackStealth {
                    tcp,
                    raw_wire,
                    own_cert_lease: Some(lease),
                    preread_elapsed,
                }));
            }
            return Ok(StealthAdmission::BlockedUnsafeFallback);
        }

        if let Some((parsed, trailing_wire)) = read_result {
            match self.verify_client_hello(
                &parsed,
                snapshot,
                &authentication.credentials,
                authentication.auth_skew,
            ) {
                VerifyOutcome::Admitted(auth_key, matched_key_id) => {
                    return Ok(StealthAdmission::Admitted(Box::new(AdmittedStealth {
                        tcp,
                        client_hello: parsed,
                        trailing_wire,
                        auth_key,
                        matched_key_id,
                    })));
                }
                VerifyOutcome::Replayed => {
                    metrics.record_stealth_replay_reject();
                    metrics.record_failed_handshake(HandshakeFailureReason::Replay);
                }
                VerifyOutcome::ReplayCacheSaturated => {
                    metrics.record_failed_handshake(HandshakeFailureReason::ResourceLimit);
                }
                VerifyOutcome::Unauthenticated => {}
            }
        }

        Ok(StealthAdmission::Fallback(FallbackStealth {
            tcp,
            raw_wire,
            own_cert_lease: None,
            preread_elapsed,
        }))
    }

    fn check_own_cert_lease(
        &self,
        lease: &OwnCertFallbackLease,
        selected_endpoint: Option<&SelectedFallbackEndpoint>,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
    ) -> bool {
        let spec = lease.spec(selected_endpoint);
        match lease.own_cert_status.verify_lease_now(&spec) {
            OwnCertLeaseStatus::Valid => true,
            OwnCertLeaseStatus::ExpiredNow(expired_epoch) => {
                self.on_own_cert_lease_expired(
                    lease.generation,
                    expired_epoch,
                    &lease.own_cert_status,
                    security,
                    metrics,
                );
                false
            }
            OwnCertLeaseStatus::Revoked => false,
        }
    }

    async fn wait_own_cert_lease_revoked(
        &self,
        lease: &OwnCertFallbackLease,
        selected_endpoint: Option<&SelectedFallbackEndpoint>,
        rev_rx: &mut watch::Receiver<u64>,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
    ) {
        loop {
            if !self.check_own_cert_lease(lease, selected_endpoint, security, metrics) {
                return;
            }
            let Some(current_deadline) = lease
                .own_cert_status
                .current_expiry_deadline(lease.evidence_ttl)
            else {
                return;
            };
            let deadline = current_deadline.min(lease.evidence_deadline);
            tokio::select! {
                changed = rev_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = time::sleep_until(deadline) => {}
            }
        }
    }

    /// Linearizable first-write atomic gate for `own_cert` fallback relays.
    ///
    /// Executes the non-blocking `poll_write` of `initial_prefix` (PROXY
    /// protocol header + initial `raw_wire`) **inside** the synchronous
    /// `OwnCertStatusHandle` read guard (sampling `Instant::now()` inside the
    /// final read guard right before `poll_write`, and never holding any lock
    /// across `.await`):
    /// - If `poll_write` writes `n >= 1` bytes, the first byte is linearized
    ///   strictly before any revocation; the lock is released and the caller
    ///   commits the stream to normal bidirectional relay.
    /// - If `poll_write` returns `Poll::Pending` (`WouldBlock`, 0 bytes
    ///   written), the read guard is released immediately and `select!` races
    ///   upstream writability against shutdown, revocation watch, and the
    ///   lease's immutable `evidence_deadline`, re-verifying the lease under
    ///   the read guard before every subsequent `poll_write` attempt.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_first_prefix_chunk_with_lease<U>(
        &self,
        upstream: &mut U,
        initial_prefix: &[u8],
        lease: &OwnCertFallbackLease,
        selected_endpoint: &SelectedFallbackEndpoint,
        rev_rx: &mut watch::Receiver<u64>,
        security: Option<&SecurityState>,
        metrics: &ServerMetrics,
        idle_timeout: Option<Duration>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> FirstWriteOutcome
    where
        U: tokio::io::AsyncWrite + Unpin,
    {
        if initial_prefix.is_empty() {
            return FirstWriteOutcome::Blocked {
                expired_epoch: None,
            };
        }
        if *shutdown_rx.borrow() {
            return FirstWriteOutcome::Shutdown;
        }
        let spec = lease.spec(Some(selected_endpoint));
        let write_fut = std::future::poll_fn(|cx| {
            match lease.own_cert_status.with_valid_lease(&spec, || {
                std::pin::Pin::new(&mut *upstream).poll_write(cx, initial_prefix)
            }) {
                LeaseWriteAttempt::Executed(std::task::Poll::Ready(Ok(0) | Err(_))) => {
                    std::task::Poll::Ready(FirstWriteOutcome::IoError)
                }
                LeaseWriteAttempt::Executed(std::task::Poll::Ready(Ok(n))) => {
                    std::task::Poll::Ready(FirstWriteOutcome::Written(n))
                }
                LeaseWriteAttempt::Executed(std::task::Poll::Pending) => std::task::Poll::Pending,
                LeaseWriteAttempt::ExpiredNow(expired_epoch) => {
                    std::task::Poll::Ready(FirstWriteOutcome::Blocked {
                        expired_epoch: Some(expired_epoch),
                    })
                }
                LeaseWriteAttempt::Revoked => std::task::Poll::Ready(FirstWriteOutcome::Blocked {
                    expired_epoch: None,
                }),
            }
        });
        let idle_deadline = idle_timeout
            .filter(|dur| !dur.is_zero())
            .map(|dur| time::Instant::now() + dur);
        let wait_idle_timeout = async move {
            match idle_deadline {
                Some(deadline) => time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        let outcome = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(shutdown_rx) => FirstWriteOutcome::Shutdown,
            () = self.wait_own_cert_lease_revoked(
                lease,
                Some(selected_endpoint),
                rev_rx,
                security,
                metrics,
            ) => FirstWriteOutcome::Blocked { expired_epoch: None },
            () = wait_idle_timeout => FirstWriteOutcome::TimedOut,
            res = write_fut => res,
        };
        if let FirstWriteOutcome::Blocked {
            expired_epoch: Some(expired_epoch),
        } = outcome
        {
            self.on_own_cert_lease_expired(
                lease.generation,
                expired_epoch,
                &lease.own_cert_status,
                security,
                metrics,
            );
        }
        outcome
    }

    async fn connect_authorized_tcp(
        &self,
        addrs: &[SocketAddr],
    ) -> Option<(TcpStream, SocketAddr)> {
        let connect_deadline = time::Instant::now() + self.fallback_connect_timeout;
        for (idx, &addr) in addrs.iter().enumerate() {
            let remaining = connect_deadline
                .checked_duration_since(time::Instant::now())
                .filter(|d| !d.is_zero())?;
            let attempt_timeout = split_attempt_timeout(remaining, addrs.len().saturating_sub(idx));
            if let Ok(Ok(upstream)) = time::timeout(attempt_timeout, TcpStream::connect(addr)).await
            {
                let _ = upstream.set_nodelay(true);
                return Some((upstream, addr));
            }
        }
        None
    }

    #[cfg(unix)]
    async fn connect_authorized_unix(
        &self,
        uds_path: &std::path::Path,
    ) -> Option<tokio::net::UnixStream> {
        time::timeout(
            self.fallback_connect_timeout,
            tokio::net::UnixStream::connect(uds_path),
        )
        .await
        .ok()
        .and_then(Result::ok)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_authorized_fallback_relay<C, U>(
        &self,
        client: C,
        mut upstream: U,
        raw_wire: BytesMut,
        lease: &OwnCertFallbackLease,
        selected_endpoint: &SelectedFallbackEndpoint,
        rev_rx: &mut watch::Receiver<u64>,
        options: FallbackRelayOptions,
        peer: SocketAddr,
        security: Option<&SecurityState>,
        metrics: &Arc<ServerMetrics>,
        privacy_log: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        #[cfg(test)]
        if let Some(hook) = self.before_first_upstream_write_hook() {
            hook.arrive_and_wait().await;
        }
        let mut initial_prefix = Vec::with_capacity(raw_wire.len().saturating_add(64));
        if options.proxy_protocol != ProxyProtocolVersion::Disabled {
            let hdr = encode_proxy_protocol_header(
                options.proxy_protocol,
                options.client_peer_addr,
                options.server_local_addr,
            );
            initial_prefix.extend_from_slice(&hdr);
        }
        initial_prefix.extend_from_slice(&raw_wire);

        let first_n = match self
            .write_first_prefix_chunk_with_lease(
                &mut upstream,
                &initial_prefix,
                lease,
                selected_endpoint,
                rev_rx,
                security,
                metrics,
                options.limits.idle_timeout,
                &mut shutdown_rx,
            )
            .await
        {
            FirstWriteOutcome::Written(n) => n,
            FirstWriteOutcome::Shutdown => return,
            FirstWriteOutcome::IoError | FirstWriteOutcome::TimedOut => {
                self.fallback_hint_notify.notify_one();
                return;
            }
            FirstWriteOutcome::Blocked { .. } => {
                metrics.record_stealth_own_cert_blocked_connection();
                warn!(
                    event = "server.stealth.own_cert_blocked_connection",
                    peer = %crate::format_peer_for_log(peer, privacy_log),
                    reason = "lease_revoked_before_first_write",
                    "blocking own_cert fallback before first upstream byte write: lease revoked, retired, or expired"
                );
                return;
            }
        };

        let _active_guard = metrics.begin_stealth_fallback();
        metrics.record_stealth_fallback();
        let remaining_prefix = &initial_prefix[first_n..];
        let initial_payload_bytes = u64::try_from(raw_wire.len()).unwrap_or(u64::MAX);
        tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut shutdown_rx) => {}
            res = relay_stream_to_fallback_after_prefix(
                client,
                upstream,
                remaining_prefix,
                true,
                initial_payload_bytes,
                options,
            ) => {
                match res {
                    Ok(stats) => metrics.record_stealth_fallback_stats(stats),
                    Err(_) => self.fallback_hint_notify.notify_one(),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn relay_authorized_fallback(
        &self,
        tcp: TcpStream,
        raw_wire: BytesMut,
        lease: OwnCertFallbackLease,
        options: FallbackRelayOptions,
        peer: SocketAddr,
        security: Option<&SecurityState>,
        metrics: &Arc<ServerMetrics>,
        privacy_log: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut rev_rx = lease.own_cert_status.subscribe_revocation();
        if !self.check_own_cert_lease(&lease, None, security, metrics) {
            metrics.record_stealth_own_cert_blocked_connection();
            warn!(
                event = "server.stealth.own_cert_blocked_connection",
                peer = %crate::format_peer_for_log(peer, privacy_log),
                reason = "lease_revoked_pre_dial",
                "blocking own_cert fallback before upstream dial: lease revoked, retired, or expired"
            );
            return;
        }

        match lease.endpoints.clone() {
            VerifiedFallbackEndpoints::Unix(uds_path) => {
                #[cfg(unix)]
                {
                    let connected = tokio::select! {
                        biased;
                        () = crate::wait_for_shutdown(&mut shutdown_rx) => return,
                        () = self.wait_own_cert_lease_revoked(
                            &lease,
                            None,
                            &mut rev_rx,
                            security,
                            metrics,
                        ) => {
                            metrics.record_stealth_own_cert_blocked_connection();
                            warn!(
                                event = "server.stealth.own_cert_blocked_connection",
                                peer = %crate::format_peer_for_log(peer, privacy_log),
                                reason = "lease_revoked_during_dial",
                                "blocking own_cert UDS fallback during upstream dial: lease revoked, retired, or expired"
                            );
                            return;
                        }
                        connected = self.connect_authorized_unix(&uds_path) => connected,
                    };
                    let Some(upstream) = connected else {
                        self.fallback_hint_notify.notify_one();
                        return;
                    };
                    let selected_endpoint = SelectedFallbackEndpoint::Unix(uds_path);
                    self.finish_authorized_fallback_relay(
                        tcp,
                        upstream,
                        raw_wire,
                        &lease,
                        &selected_endpoint,
                        &mut rev_rx,
                        options,
                        peer,
                        security,
                        metrics,
                        privacy_log,
                        shutdown_rx,
                    )
                    .await;
                }
                #[cfg(not(unix))]
                {
                    let _ = (tcp, raw_wire, uds_path, options, peer, privacy_log);
                }
            }
            VerifiedFallbackEndpoints::Tcp(addrs) => {
                let connected = tokio::select! {
                    biased;
                    () = crate::wait_for_shutdown(&mut shutdown_rx) => return,
                    () = self.wait_own_cert_lease_revoked(
                        &lease,
                        None,
                        &mut rev_rx,
                        security,
                        metrics,
                    ) => {
                        metrics.record_stealth_own_cert_blocked_connection();
                        warn!(
                            event = "server.stealth.own_cert_blocked_connection",
                            peer = %crate::format_peer_for_log(peer, privacy_log),
                            reason = "lease_revoked_during_dial",
                            "blocking own_cert TCP fallback during upstream dial: lease revoked, retired, or expired"
                        );
                        return;
                    }
                    connected = self.connect_authorized_tcp(&addrs) => connected,
                };
                let Some((upstream, connected_addr)) = connected else {
                    self.fallback_hint_notify.notify_one();
                    return;
                };
                let selected_endpoint = SelectedFallbackEndpoint::Tcp(connected_addr);
                self.finish_authorized_fallback_relay(
                    tcp,
                    upstream,
                    raw_wire,
                    &lease,
                    &selected_endpoint,
                    &mut rev_rx,
                    options,
                    peer,
                    security,
                    metrics,
                    privacy_log,
                    shutdown_rx,
                )
                .await;
            }
        }
    }

    /// Transparently relays an unauthenticated/fallback connection to
    /// `fallback_dest` under the independent `fallback_permits` cap and
    /// records fallback metrics. Must be called only after dropping
    /// `PreAdmissionGuard`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(crate) async fn relay_fallback(
        &self,
        fallback: FallbackStealth,
        fallback_limits: FallbackRelayLimits,
        peer: std::net::SocketAddr,
        security: Option<&SecurityState>,
        metrics: &Arc<ServerMetrics>,
        privacy_log: bool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        if *shutdown_rx.borrow() {
            return;
        }
        let Ok(_permit) = Arc::clone(&self.fallback_permits).try_acquire_owned() else {
            warn!(
                event = "server.stealth.fallback_limit",
                peer = %crate::format_peer_for_log(peer, privacy_log),
                "stealth fallback concurrency limit reached; closing connection cleanly"
            );
            return;
        };
        let server_local_addr = fallback.tcp.local_addr().ok();
        let mut effective_limits = fallback_limits;
        effective_limits.idle_timeout =
            adjust_fallback_idle_timeout(fallback_limits.idle_timeout, fallback.preread_elapsed);
        let options = FallbackRelayOptions {
            limits: effective_limits,
            proxy_protocol: self.proxy_protocol,
            client_peer_addr: Some(peer),
            server_local_addr,
        };

        if let Some(lease) = fallback.own_cert_lease {
            self.relay_authorized_fallback(
                fallback.tcp,
                fallback.raw_wire,
                *lease,
                options,
                peer,
                security,
                metrics,
                privacy_log,
                shutdown_rx,
            )
            .await;
            return;
        }
        if self.mode.requires_distinct_fallback_spki() {
            metrics.record_stealth_own_cert_blocked_connection();
            warn!(
                event = "server.stealth.own_cert_blocked_connection",
                peer = %crate::format_peer_for_log(peer, privacy_log),
                reason = "missing_own_cert_lease",
                "blocking own_cert fallback without revocable authorization lease"
            );
            return;
        }

        let _active_guard = metrics.begin_stealth_fallback();
        metrics.record_stealth_fallback();

        if parse_unix_fallback_path(&self.fallback_dest).is_some() {
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown_rx) => {}
                res = relay_to_fallback_with_resolved_addr(
                    fallback.tcp,
                    &fallback.raw_wire,
                    &self.fallback_dest,
                    None,
                    self.fallback_connect_timeout,
                    options,
                ) => {
                    if let Ok(stats) = res {
                        metrics.record_stealth_fallback_stats(stats);
                    }
                }
            }
            return;
        }
        if let Ok(literal_addr) = self.fallback_dest.parse::<SocketAddr>() {
            tokio::select! {
                biased;
                () = crate::wait_for_shutdown(&mut shutdown_rx) => {}
                res = relay_to_fallback_with_resolved_addr(
                    fallback.tcp,
                    &fallback.raw_wire,
                    &self.fallback_dest,
                    Some(literal_addr),
                    self.fallback_connect_timeout,
                    options,
                ) => {
                    if let Ok(stats) = res {
                        metrics.record_stealth_fallback_stats(stats);
                    }
                }
            }
            return;
        }

        let connected = tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut shutdown_rx) => return,
            connected = self.connect_fallback_tcp() => connected,
        };
        let Some((upstream, connected_addr)) = connected else {
            return;
        };

        tokio::select! {
            biased;
            () = crate::wait_for_shutdown(&mut shutdown_rx) => {}
            res = relay_stream_to_fallback(
                fallback.tcp,
                upstream,
                &fallback.raw_wire,
                options,
            ) => {
                match res {
                    Ok(stats) => metrics.record_stealth_fallback_stats(stats),
                    Err(_) => {
                        let _ = self.invalidate_or_advance_fallback_addr(Some(connected_addr));
                    }
                }
            }
        }
    }

    fn verify_client_hello(
        &self,
        parsed: &ParsedClientHello,
        snapshot: &StealthIdentitySnapshot,
        credentials: &[uk_auth::Credential],
        auth_skew: Duration,
    ) -> VerifyOutcome {
        if !parsed.supports_tls13 || !parsed.alpn.iter().any(|p| p.as_slice() == b"h2") {
            return VerifyOutcome::Unauthenticated;
        }
        if !snapshot.server_names.is_empty() {
            let sni_allowed = parsed.sni.as_deref().is_some_and(|sni| {
                snapshot
                    .server_names
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(sni))
            });
            if !sni_allowed {
                return VerifyOutcome::Unauthenticated;
            }
        }
        let Some(client_pub) = parsed.auth_x25519_pub else {
            return VerifyOutcome::Unauthenticated;
        };
        let Ok(ecdhe) = self.private_key.agree(&client_pub) else {
            return VerifyOutcome::Unauthenticated;
        };
        let Ok(salt): Result<[u8; 20], _> = parsed.random[..20].try_into() else {
            return VerifyOutcome::Unauthenticated;
        };
        let Ok(nonce): Result<[u8; 12], _> = parsed.random[20..32].try_into() else {
            return VerifyOutcome::Unauthenticated;
        };
        let Ok(auth_key) = derive_auth_key(&ecdhe, &salt) else {
            return VerifyOutcome::Unauthenticated;
        };

        let Ok(payload) = open_session_id(
            &auth_key,
            &nonce,
            &parsed.session_id,
            &parsed.aad_zeroed_sid,
        ) else {
            return VerifyOutcome::Unauthenticated;
        };

        let Some(now) = try_unix_now() else {
            return VerifyOutcome::Unauthenticated;
        };
        if check_timestamp_skew(payload.timestamp, now, auth_skew.as_secs()).is_err() {
            return VerifyOutcome::Unauthenticated;
        }

        let short_ids: Vec<ShortId> = snapshot
            .short_ids
            .iter()
            .map(|(id, _)| id.clone())
            .collect();
        let Some(matched_idx) = find_short_id_ct(&short_ids, &payload.short_id) else {
            return VerifyOutcome::Unauthenticated;
        };
        let matched_key_id = snapshot.short_ids[matched_idx].1.clone();
        // Verify credential is active at current wall-clock time (status + validity window).
        let is_active = credentials
            .iter()
            .any(|cred| cred.key_id == matched_key_id && cred.is_active_at(now));
        if !is_active {
            return VerifyOutcome::Unauthenticated;
        }

        let Ok(tag_16): Result<[u8; 16], _> = parsed.session_id[16..32].try_into() else {
            return VerifyOutcome::Unauthenticated;
        };
        let mut replay = self
            .replay_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match replay.check_and_insert(tag_16) {
            Ok(()) => {}
            Err(StealthError::ReplayCacheFull) => return VerifyOutcome::ReplayCacheSaturated,
            Err(_) => return VerifyOutcome::Replayed,
        }

        VerifyOutcome::Admitted(auth_key, matched_key_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeWaitWakeup {
    Timer,
    ControlPlaneNotify,
    FallbackHint,
    LiveReverify,
    Shutdown,
}

async fn drain_notify_permit(notify: &Notify) {
    tokio::select! {
        biased;
        () = notify.notified() => {}
        () = std::future::ready(()) => {}
    }
}

async fn wait_for_next_probe_cycle(
    state: &StealthState,
    delay: Duration,
    allow_fallback_hint: bool,
    last_probe_finished_at: time::Instant,
    fallback_hint_cooldown: Duration,
    live_reverify_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ProbeWaitWakeup {
    let scheduled_deadline = time::Instant::now() + delay;
    let cooldown_deadline = last_probe_finished_at + fallback_hint_cooldown;
    let mut fallback_hint_pending = false;

    loop {
        if *shutdown_rx.borrow() {
            return ProbeWaitWakeup::Shutdown;
        }
        let effective_deadline = if fallback_hint_pending {
            scheduled_deadline.min(cooldown_deadline)
        } else {
            scheduled_deadline
        };
        if time::Instant::now() >= effective_deadline {
            return if fallback_hint_pending && cooldown_deadline <= scheduled_deadline {
                ProbeWaitWakeup::FallbackHint
            } else {
                ProbeWaitWakeup::Timer
            };
        }
        let listen_hint = allow_fallback_hint && !fallback_hint_pending;

        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return ProbeWaitWakeup::Shutdown;
                }
            }
            changed = live_reverify_rx.changed() => {
                if changed.is_ok() {
                    let _ = live_reverify_rx.borrow_and_update();
                }
                return ProbeWaitWakeup::LiveReverify;
            }
            () = state.probe_notify.notified() => {
                return ProbeWaitWakeup::ControlPlaneNotify;
            }
            () = state.fallback_hint_notify.notified(), if listen_hint => {
                if time::Instant::now() < cooldown_deadline {
                    fallback_hint_pending = true;
                } else {
                    return ProbeWaitWakeup::FallbackHint;
                }
            }
            () = time::sleep_until(effective_deadline) => {
                return if fallback_hint_pending && cooldown_deadline <= scheduled_deadline {
                    ProbeWaitWakeup::FallbackHint
                } else {
                    ProbeWaitWakeup::Timer
                };
            }
        }
    }
}

enum VerifyOutcome {
    Admitted(Zeroizing<[u8; 32]>, Vec<u8>),
    Replayed,
    ReplayCacheSaturated,
    Unauthenticated,
}

fn is_active_probe_key(key: &str, default_key: &str, active_names: &[String]) -> bool {
    (!default_key.is_empty() && key == default_key) || active_names.iter().any(|name| name == key)
}

fn split_attempt_timeout(remaining: Duration, remaining_candidates: usize) -> Duration {
    if remaining_candidates <= 1 {
        return remaining;
    }
    let divisor = u32::try_from(remaining_candidates).unwrap_or(u32::MAX);
    let split = remaining / divisor;
    split.max(Duration::from_millis(250).min(remaining))
}

fn normalize_unique_server_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for raw in names {
        let lower = raw.trim().to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

fn sni_in_normalized_list(sni: &str, normalized_names: &[String]) -> bool {
    let normalized = sni.trim().to_ascii_lowercase();
    normalized_names.iter().any(|name| name == &normalized)
}

fn push_unique_sni(snis: &mut Vec<String>, sni: &str) {
    if !snis
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(sni))
    {
        snis.push(sni.to_owned());
    }
}

fn effective_probe_sni_key(fallback_dest: &str, fallback_sni: &str) -> String {
    let trimmed_sni = fallback_sni.trim();
    if !trimmed_sni.is_empty() {
        return if is_ip_literal(trimmed_sni) {
            String::new()
        } else {
            trimmed_sni.to_ascii_lowercase()
        };
    }
    if parse_unix_fallback_path(fallback_dest).is_some() {
        return String::new();
    }
    let host = extract_host_from_dest(fallback_dest);
    if is_ip_literal(host) {
        String::new()
    } else {
        host.to_ascii_lowercase()
    }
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

pub(crate) fn compute_client_hello_preread_timeout(
    remaining: Duration,
    rng: &mut impl Rng,
) -> Duration {
    if remaining.is_zero() {
        return Duration::ZERO;
    }
    if remaining >= PREREAD_JITTER_LARGE_THRESHOLD {
        let sampled_ms = rng.gen_range(PREREAD_JITTER_MIN_MS..=PREREAD_JITTER_MAX_MS);
        return Duration::from_millis(sampled_ms).min(remaining);
    }
    let rem_us = u64::try_from(remaining.as_micros()).unwrap_or(u64::MAX);
    let floor_us =
        u64::try_from(PREREAD_JITTER_SHORT_FLOOR.min(remaining).as_micros()).unwrap_or(u64::MAX);
    let min_us = ((rem_us.saturating_mul(55)) / 100)
        .max(floor_us)
        .min(rem_us);
    let max_us = ((rem_us.saturating_mul(95)) / 100).max(min_us).min(rem_us);
    let sampled_us = if min_us < max_us {
        rng.gen_range(min_us..=max_us)
    } else {
        min_us
    };
    Duration::from_micros(sampled_us)
}

/// Deducts elapsed `ClientHello` pre-read duration from a positive fallback
/// idle timeout while preserving disabled (`None` / `Some(Duration::ZERO)`)
/// semantics and clamping positive timeouts to at least 1ms so they never
/// inadvertently become `Duration::ZERO` (disabled).
pub(crate) fn adjust_fallback_idle_timeout(
    configured: Option<Duration>,
    preread_elapsed: Duration,
) -> Option<Duration> {
    match configured {
        None => None,
        Some(d) if d.is_zero() => Some(Duration::ZERO),
        Some(d) => Some(
            d.saturating_sub(preread_elapsed)
                .max(Duration::from_millis(1)),
        ),
    }
}

pub(crate) fn next_probe_backoff(current: Option<Duration>) -> Duration {
    match current {
        None => FLIGHT_PROBE_RETRY_BASE,
        Some(prev) => prev.saturating_mul(2).min(FLIGHT_PROBE_REFRESH_INTERVAL),
    }
}

pub(crate) fn compute_decoy_rtt_delay(
    profile: &FallbackProfile,
    rng: &mut impl Rng,
) -> Option<Duration> {
    let median = profile.rtt_median?;
    if median < MIN_MIRRORED_RTT_THRESHOLD {
        return None;
    }
    let mad = profile.rtt_jitter.unwrap_or(Duration::ZERO);
    let span = if mad.is_zero() {
        (median / 10).min(Duration::from_millis(5))
    } else {
        mad.min(median / 2).min(MAX_MIRRORED_RTT_JITTER)
    };
    let span_us = i64::try_from(span.as_micros()).unwrap_or(i64::MAX);
    let offset_us = if span_us > 0 {
        rng.gen_range(-span_us..=span_us)
    } else {
        0
    };
    let median_us = i64::try_from(median.as_micros()).unwrap_or(i64::MAX);
    let target_us = u64::try_from(median_us.saturating_add(offset_us).max(0)).unwrap_or(u64::MAX);
    Some(Duration::from_micros(target_us).min(MAX_MIRRORED_RTT_DELAY))
}

/// Applies synthetic decoy RTT convergence delay right before sending
/// `ServerHello` in `own_cert`, `pinned_self_signed`, and `reality` modes when
/// the probed decoy exhibits a non-loopback median RTT (`>= 2ms`).
pub(crate) async fn apply_decoy_rtt_delay(provider: &ServerCertProvider) {
    let profile = match provider {
        ServerCertProvider::OwnCert {
            profile: Some(profile),
            ..
        }
        | ServerCertProvider::PinnedSelfSigned { profile, .. }
        | ServerCertProvider::Reality { profile } => profile,
        ServerCertProvider::OwnCert { profile: None, .. } => return,
    };
    let delay = {
        let mut rng = rand::rngs::OsRng;
        compute_decoy_rtt_delay(profile, &mut rng)
    };
    if let Some(delay) = delay {
        time::sleep(delay).await;
    }
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn next_probe_backoff_doubles_and_caps_at_refresh_interval() {
        let mut backoff = None;
        let expected_secs = [
            5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120, 10240, 20480, 21600, 21600,
        ];
        for secs in expected_secs {
            let next = next_probe_backoff(backoff);
            assert_eq!(next, Duration::from_secs(secs));
            backoff = Some(next);
        }
    }

    #[test]
    fn compute_decoy_rtt_delay_handles_none_loopback_jitter_and_cap() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut profile = FallbackProfile::default();
        assert_eq!(compute_decoy_rtt_delay(&profile, &mut rng), None);

        // Local loopback (< 2ms) skipped
        profile.rtt_median = Some(Duration::from_micros(1500));
        profile.rtt_jitter = Some(Duration::from_micros(200));
        assert_eq!(compute_decoy_rtt_delay(&profile, &mut rng), None);

        // Realistic remote decoy (40ms ± 5ms MAD)
        profile.rtt_median = Some(Duration::from_millis(40));
        profile.rtt_jitter = Some(Duration::from_millis(5));
        for _ in 0..32 {
            let delay = compute_decoy_rtt_delay(&profile, &mut rng).unwrap();
            assert!(
                delay >= Duration::from_millis(35) && delay <= Duration::from_millis(45),
                "unexpected jittered delay: {delay:?}"
            );
        }

        // Huge RTT clamped at MAX_MIRRORED_RTT_DELAY (2s)
        profile.rtt_median = Some(Duration::from_secs(10));
        profile.rtt_jitter = Some(Duration::from_secs(1));
        assert_eq!(
            compute_decoy_rtt_delay(&profile, &mut rng),
            Some(MAX_MIRRORED_RTT_DELAY)
        );
    }

    #[test]
    fn stealth_server_mode_padding_and_spki_requirements() {
        assert!(StealthServerMode::OwnCert.uses_flight_padding());
        assert!(StealthServerMode::PinnedSelfSigned.uses_flight_padding());
        assert!(StealthServerMode::Reality.uses_flight_padding());

        assert!(StealthServerMode::OwnCert.requires_distinct_fallback_spki());
        assert!(!StealthServerMode::PinnedSelfSigned.requires_distinct_fallback_spki());
        assert!(!StealthServerMode::Reality.requires_distinct_fallback_spki());
    }

    fn test_fp(byte: u8) -> CertPublicKeyFingerprint {
        CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [byte; 32],
            spki_sha256: [byte; 32],
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn verify_own_cert_backends_streaming_fast_fail_conflict_ignores_hanging_target() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const TEST_RSA_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";
        const TEST_RSA_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";
        const TEST_RSA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";

        let ca_der = CertificateDer::from_pem_slice(TEST_RSA_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(TEST_RSA_CERT_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_RSA_KEY_PEM.as_bytes()).unwrap();
        let k1_fp = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2_fp = test_fp(0x22);

        // Fallback server: SNI "collide.example" completes TLS 1.3 with cert_k1 (collides with K1);
        // SNI "hang.example" holds socket open forever so it would exceed any probe timeout.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k1], key_k1)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(tls_cfg);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_cfg = Arc::clone(&tls_cfg);
                        let mut conn_stop = stop_rx.clone();
                        conns.spawn(async move {
                            let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            if accepted.client_hello().server_name() == Some("hang.example") {
                                let _ = conn_stop.changed().await;
                                return;
                            }
                            if let Ok(mut tls) = accepted.into_stream(tls_cfg).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(Duration::from_millis(200), tls.read(&mut buf)).await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            fb_addr.to_string(),
            "collide.example".to_owned(),
            &["collide.example".to_owned(), "hang.example".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        // Case 1: Startup/background probe aborts hanging target immediately on streaming conflict.
        let t0 = time::Instant::now();
        let verdict = state
            .probe_startup_own_cert(&security, security.generation(), k1_fp, &policy, &metrics)
            .await;
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "streaming conflict must not wait for 5s timeout on hang.example (elapsed={:?})",
            t0.elapsed()
        );
        assert!(matches!(verdict, OwnCertProbeVerdict::Conflicted { .. }));
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);

        // Case 2: SIGHUP union probe where target 1 collides with live K1 and target 2 hangs
        // past outer timeout still latches Conflicted + sets /readyz=0 immediately!
        let security2 = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics2 = ServerMetrics::default();
        metrics2.set_ready(true);
        let _ = time::timeout(
            Duration::from_millis(600),
            state.probe_candidate_own_cert(
                &security2,
                &["hang.example".to_owned()],
                Some(k1_fp),
                Some(&policy),
                k2_fp,
                &policy,
                &metrics2,
            ),
        )
        .await;
        assert_eq!(
            security2.own_cert_key_status(),
            OwnCertKeyStatus::Conflicted
        );
        let rendered = metrics2.render();
        assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[tokio::test]
    async fn apply_decoy_rtt_delay_mirrors_own_cert_when_profile_present_and_skips_none() {
        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&generated.key_der).unwrap();

        let provider_none = ServerCertProvider::OwnCert {
            certs: vec![generated.cert_der.clone()],
            signing_key: Arc::clone(&signing_key),
            profile: None,
        };
        let t0 = time::Instant::now();
        apply_decoy_rtt_delay(&provider_none).await;
        assert!(t0.elapsed() < Duration::from_millis(15));

        let profile = FallbackProfile {
            rtt_median: Some(Duration::from_millis(30)),
            rtt_jitter: Some(Duration::ZERO),
            ..Default::default()
        };
        let provider_some = ServerCertProvider::OwnCert {
            certs: vec![generated.cert_der],
            signing_key,
            profile: Some(profile),
        };
        let t1 = time::Instant::now();
        apply_decoy_rtt_delay(&provider_some).await;
        assert!(
            t1.elapsed() >= Duration::from_millis(20),
            "expected mirrored RTT delay >= 20ms, got {:?}",
            t1.elapsed()
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn admit_or_fallback_gates_own_cert_on_verified_distinct_ttl_and_sni() {
        use tokio::io::AsyncWriteExt as _;
        use uk_stealth::client_hello::{StealthAuthInput, build_client_hello};

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let pub_key = priv_key.public_key().unwrap();
        let short_id = ShortId([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        let key_id = b"own-cert-gate".to_vec();
        let cred = uk_auth::Credential::active(
            key_id.clone(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();

        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let uk_pubkey =
            uk_stealth::extract_cert_pubkey_fingerprint(generated.cert_der.as_ref()).unwrap();
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&generated.key_der).unwrap();

        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(5),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let snapshot = StealthIdentitySnapshot {
            short_ids: Arc::new(vec![(short_id.clone(), key_id)]),
            certs: Some(Arc::new(vec![generated.cert_der])),
            leaf_pubkey: Some(uk_pubkey),
            signing_key: Some(signing_key),
            server_names: Arc::new(vec!["localhost".to_owned()]),
            fallback_limits: FallbackRelayLimits::default(),
            fallback_auth_policy: FallbackAuthPolicy::default(),
        };
        let auth_handle = OwnCertStatusHandle::new(OwnCertKeyStatus::Unknown);
        let auth_snapshot = AuthenticationSnapshot {
            generation: 1,
            tls_acceptor: None,
            credentials: Arc::new(vec![cred]),
            stealth: Some(snapshot),
            own_cert_status: auth_handle.clone(),
            auth_skew: Duration::from_secs(30),
        };
        let metrics = ServerMetrics::default();

        let mut make_auth_ch = |sni: &str| {
            build_client_hello(
                &mut rng,
                uk_stealth::FingerprintProfile::Chrome,
                sni,
                Some(StealthAuthInput {
                    server_public_key: pub_key,
                    short_id: short_id.clone(),
                    unix_now: uk_auth::unix_now(),
                }),
                true,
            )
            .unwrap()
        };
        let built_localhost = make_auth_ch("localhost");
        let built_unlisted = make_auth_ch("evil.example");
        let built_unauth_localhost = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            "localhost",
            None,
            true,
        )
        .unwrap();

        let send_wire = |wire: Vec<u8>| async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                if !wire.is_empty() {
                    client.write_all(&wire).await.unwrap();
                }
                client
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            let client_tcp = writer.await.unwrap();
            (server_tcp, client_tcp)
        };

        // 1. Unknown -> BlockedUnsafeFallback (no replay cache write)
        assert_eq!(auth_handle.status(), OwnCertKeyStatus::Unknown);
        let (srv, cli) = send_wire(built_localhost.wire_record.clone()).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);

        // 2. Expired VerifiedDistinct -> BlockedUnsafeFallback + downgraded to Unknown
        let expired_auth = Arc::new(OwnCertAuthorization {
            uk_pubkey,
            verified_at: time::Instant::now() - Duration::from_secs(10),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                "127.0.0.1:443".parse().unwrap(),
            ]),
        });
        let ep1 = auth_handle
            .update_if_epoch(0, OwnCertKeyStatus::VerifiedDistinct(expired_auth))
            .unwrap();
        let (srv, cli) = send_wire(built_localhost.wire_record.clone()).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        assert_eq!(auth_handle.status(), OwnCertKeyStatus::Unknown);
        drop(cli);

        // 3. VerifiedDistinct with mismatched uk_pubkey -> BlockedUnsafeFallback
        let wrong_auth = Arc::new(OwnCertAuthorization {
            uk_pubkey: test_fp(0x99),
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                "127.0.0.1:443".parse().unwrap(),
            ]),
        });
        let ep2 = auth_handle
            .update_if_epoch(ep1 + 1, OwnCertKeyStatus::VerifiedDistinct(wrong_auth))
            .unwrap();
        let (srv, cli) = send_wire(built_localhost.wire_record.clone()).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);

        // 4. Fresh VerifiedDistinct matching uk_pubkey:
        let valid_endpoints =
            VerifiedFallbackEndpoints::Tcp(vec!["127.0.0.1:8443".parse().unwrap()]);
        let valid_auth = Arc::new(OwnCertAuthorization {
            uk_pubkey,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: valid_endpoints.clone(),
        });
        let _ = auth_handle
            .update_if_epoch(ep2, OwnCertKeyStatus::VerifiedDistinct(valid_auth))
            .unwrap();

        // 4a. Unlisted SNI -> BlockedUnsafeFallback
        let (srv, cli) = send_wire(built_unlisted.wire_record).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);

        // 4b. Non-TLS HTTP -> BlockedUnsafeFallback
        let (srv, cli) = send_wire(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);

        // 4c. Truncated TLS record -> BlockedUnsafeFallback
        let (srv, cli) = send_wire(built_localhost.wire_record[..20].to_vec()).await;
        let res = state
            .admit_or_fallback(
                srv,
                &auth_snapshot,
                Some(time::Instant::now() + Duration::from_millis(50)),
                None,
                &metrics,
            )
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);

        // 4d. Clean 0-byte EOF when VerifiedDistinct -> Closed
        let (srv, cli) = send_wire(Vec::new()).await;
        drop(cli);
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::Closed));

        // 4e. Unauthenticated TLS ClientHello with authorized SNI -> Fallback carrying revocable own_cert_lease
        let (srv, cli) = send_wire(built_unauth_localhost.wire_record).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        match res {
            StealthAdmission::Fallback(fb) => {
                let lease = fb
                    .own_cert_lease
                    .expect("expected Fallback with revocable own_cert_lease");
                assert_eq!(lease.endpoints, valid_endpoints);
                assert_eq!(lease.sni, "localhost");
                assert_eq!(lease.expected_uk_pubkey, uk_pubkey);
            }
            _ => panic!("expected Fallback with own_cert_lease"),
        }
        drop(cli);

        // 4f. Valid stealth ClientHello with authorized SNI -> Admitted (prior BlockedUnsafeFallback did NOT touch replay cache)
        let (srv, cli) = send_wire(built_localhost.wire_record.clone()).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::Admitted(_)));
        drop(cli);

        // 5. Conflicted -> BlockedUnsafeFallback (even before reading bytes)
        assert!(auth_handle.latch_conflicted());
        let (srv, cli) = send_wire(built_localhost.wire_record).await;
        let res = state
            .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
            .await
            .unwrap();
        assert!(matches!(res, StealthAdmission::BlockedUnsafeFallback));
        drop(cli);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn stale_background_probe_outcomes_cannot_overwrite_sighup_conflict_or_rotated_key() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        const TEST_RSA_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";
        const TEST_RSA_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";
        const TEST_RSA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";

        let ca_der = CertificateDer::from_pem_slice(TEST_RSA_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(TEST_RSA_CERT_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_RSA_KEY_PEM.as_bytes()).unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        // Minimal ephemeral TLS 1.3 fallback server presenting cert_k1 (collides with k1).
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k1], key_k1)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        let acc = acceptor.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(300),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
        });

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // Seed baseline K1 profiles (total_flight_bytes = 2222) and VerifiedDistinct { k1 }.
        let profile_2222 = FallbackProfile {
            total_flight_bytes: 2222,
            ..FallbackProfile::default()
        };
        let baseline_auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        {
            let coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut by_sni = HashMap::new();
            by_sni.insert("localhost".to_owned(), profile_2222.clone());
            state.apply_verified_own_cert_profiles_with_guard(
                &coordinator,
                profile_2222.clone(),
                by_sni,
            );
            security
                .update_own_cert_status_if_generation_and_epoch(
                    security.generation(),
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(baseline_auth.clone())),
                )
                .unwrap();
            metrics.set_ready(true);
        }

        // Snapshot (gen_before, epoch_before, probe_seq) before `.await`.
        let snap_before_conflict = security.authentication_snapshot();
        let gen_before_conflict = snap_before_conflict.generation;
        let epoch_before_conflict = snap_before_conflict.own_cert_status.state().epoch;
        let bg_probe_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();

        // SIGHUP probe detects live K1 collision on unchanged generation -> marks Conflicted, bumps epoch.
        let reload_err = state
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(k1),
                Some(&policy),
                k1,
                &policy,
                &metrics,
            )
            .await
            .err()
            .expect("colliding candidate reload must fail");
        assert!(reload_err.contains("shares public key"), "{reload_err}");
        assert_eq!(security.generation(), gen_before_conflict);
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(
            security
                .authentication_snapshot()
                .own_cert_status
                .state()
                .epoch
                > epoch_before_conflict
        );

        // Stale VerifiedDistinct background probe from before SIGHUP must be discarded.
        let stale_profile_9999 = FallbackProfile {
            total_flight_bytes: 9999,
            ..FallbackProfile::default()
        };
        let mut stale_map = HashMap::new();
        stale_map.insert("localhost".to_owned(), stale_profile_9999.clone());
        let next_backoff = state.apply_own_cert_background_probe_outcome(
            &security,
            gen_before_conflict,
            epoch_before_conflict,
            bg_probe_seq,
            Some(k1),
            OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
                authorization: baseline_auth.clone(),
                default_profile: stale_profile_9999,
                profiles_by_sni: stale_map,
            })),
            &metrics,
            &shutdown_rx,
            None,
        );
        assert_eq!(next_backoff, Some(FLIGHT_PROBE_RETRY_BASE));
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert_eq!(state.fallback_profile().total_flight_bytes, 2222);
        assert_eq!(
            state
                .fallback_profile_for_sni(Some("localhost"))
                .total_flight_bytes,
            2222
        );
        let rendered_a = metrics.render();
        assert!(rendered_a.contains("uncrowned_king_server_ready 0\n"));
        assert!(
            rendered_a.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );
        assert!(rendered_a.contains("uncrowned_king_server_stealth_probe_failures_total 0\n"));

        // Part B: snapshot before key rotation, then commit K1 -> K2 via commit_own_cert_reload.
        let snap_before_rot = security.authentication_snapshot();
        let gen_before_rot = snap_before_rot.generation;
        let epoch_before_rot = snap_before_rot.own_cert_status.state().epoch;
        let rot_probe_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let profile_4444 = FallbackProfile {
            total_flight_bytes: 4444,
            ..FallbackProfile::default()
        };
        let mut profiles_by_sni_k2 = HashMap::new();
        profiles_by_sni_k2.insert("beta.example".to_owned(), profile_4444.clone());
        let auth_k2 = OwnCertAuthorization {
            uk_pubkey: k2,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["beta.example".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        let new_gen = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen_before_rot,
                    expected_epoch_if_same_key: None,
                    probe_seq: rot_probe_seq,
                    authorization: auth_k2.clone(),
                    default_profile: profile_4444,
                    profiles_by_sni: profiles_by_sni_k2,
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap();
        assert!(new_gen > gen_before_rot);
        let expected_status_k2 = OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth_k2));
        assert_eq!(security.own_cert_key_status(), expected_status_k2);

        // Stale VerifiedDistinct, Conflicted, and Unknown outcomes for K1 must all be discarded.
        let stale_7777 = FallbackProfile {
            total_flight_bytes: 7777,
            ..FallbackProfile::default()
        };
        let mut stale_7777_map = HashMap::new();
        stale_7777_map.insert("localhost".to_owned(), stale_7777.clone());
        for stale_outcome in [
            OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
                authorization: baseline_auth,
                default_profile: stale_7777,
                profiles_by_sni: stale_7777_map,
            })),
            OwnCertBackendOutcome::LiveConflicted {
                sni: "localhost".to_owned(),
                pubkey_hex: "aa".repeat(32),
                conflicted_snis: vec!["localhost".to_owned()],
            },
            OwnCertBackendOutcome::Unknown {
                reason: "stale failure".to_owned(),
            },
        ] {
            let res = state.apply_own_cert_background_probe_outcome(
                &security,
                gen_before_rot,
                epoch_before_rot,
                bg_probe_seq,
                Some(k1),
                stale_outcome,
                &metrics,
                &shutdown_rx,
                None,
            );
            assert_eq!(res, None);
            assert_eq!(security.own_cert_key_status(), expected_status_k2);
            assert_eq!(state.fallback_profile().total_flight_bytes, 4444);
            assert_eq!(
                state
                    .fallback_profile_for_sni(Some("beta.example"))
                    .total_flight_bytes,
                4444
            );
            assert!(!state.has_cached_profile_for_sni("localhost"));
        }
        let rendered_b = metrics.render();
        assert!(rendered_b.contains("uncrowned_king_server_ready 1\n"));
        assert!(
            rendered_b.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );
        assert!(rendered_b.contains("uncrowned_king_server_stealth_probe_failures_total 0\n"));

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[tokio::test]
    async fn own_cert_relay_fallback_dials_only_authorized_endpoints_never_unverified_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt as _;

        let unverified_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unverified_addr = unverified_listener.local_addr().unwrap();
        let unverified_conns = Arc::new(AtomicUsize::new(0));
        let unverified_conns_srv = Arc::clone(&unverified_conns);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let unverified_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = unverified_listener.accept() => {
                        if accepted.is_ok() {
                            unverified_conns_srv.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                }
            }
        });

        let dead_verified_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_verified_addr = dead_verified_listener.local_addr().unwrap();
        drop(dead_verified_listener);

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            format!("localhost:{}", unverified_addr.port()),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(1),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        // Even if DNS cache holds `unverified_addr`, `own_cert` relay_fallback with
        // `authorized_endpoints = Some(Tcp([dead_verified_addr]))` must dial ONLY
        // `dead_verified_addr` and never touch `unverified_addr`.
        state.set_cached_fallback_addrs_for_test(vec![dead_verified_addr, unverified_addr], 0);

        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();

        let metrics = Arc::new(ServerMetrics::default());
        let (_shut_tx, shut_rx) = watch::channel(false);
        let uk_fp = test_fp(0x55);
        let status_handle = OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(Arc::new(
            OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![dead_verified_addr]),
            },
        )));
        let fallback = FallbackStealth {
            tcp: server_sock,
            raw_wire: BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
            own_cert_lease: Some(Box::new(OwnCertFallbackLease {
                generation: 1,
                issued_lease_version: status_handle.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![dead_verified_addr]),
                own_cert_status: status_handle,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(900),
                evidence_deadline: time::Instant::now() + Duration::from_secs(900),
            })),
            preread_elapsed: Duration::ZERO,
        };
        state
            .relay_fallback(
                fallback,
                FallbackRelayLimits::default(),
                peer,
                None,
                &metrics,
                true,
                shut_rx,
            )
            .await;

        let mut buf = Vec::new();
        assert_eq!(client_sock.read_to_end(&mut buf).await.unwrap(), 0);
        assert_eq!(unverified_conns.load(Ordering::Acquire), 0);

        let _ = stop_tx.send(true);
        let _ = unverified_task.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_sighup_reload_wakes_escalated_backoff_and_expires_readiness_on_ttl() {
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            dead_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(1),
            Duration::from_secs(5),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let (shut_tx, shut_rx) = watch::channel(false);

        // Simulate an Unknown generation whose retry_backoff has escalated to 60s (> ttl = 5s).
        let probe_completed = state.probe_completed_notifier();
        let probe_task = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx,
                Arc::clone(&metrics),
                Some(Duration::from_secs(60)),
            )
            .expect("own_cert spawns background flight probe task");
        // Ensure the background task has entered its 60s select! sleep.
        tokio::task::yield_now().await;

        // SIGHUP commits VerifiedDistinct (gen 2, ttl = 5s) and marks /readyz = 1.
        let gen_before = security.generation();
        let probe_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let t_reload = time::Instant::now();
        let auth = OwnCertAuthorization {
            uk_pubkey: test_fp(0x42),
            verified_at: t_reload,
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![dead_addr]),
        };
        let mut by_sni = HashMap::new();
        by_sni.insert("localhost".to_owned(), FallbackProfile::default());
        state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen_before,
                    expected_epoch_if_same_key: None,
                    probe_seq,
                    authorization: auth,
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: by_sni,
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap();
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // Backend stays down with zero client traffic. Within 9s (<< 60s old backoff),
        // background task must wake on TTL expiry and flip /readyz to 0 + Unknown.
        let deadline = time::Instant::now() + Duration::from_secs(9);
        loop {
            if metrics.render().contains("uncrowned_king_server_ready 0\n")
                && security.own_cert_key_status() == OwnCertKeyStatus::Unknown
            {
                break;
            }
            let remaining = deadline.saturating_duration_since(time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "readiness must flip to 0 promptly after 5s TTL expiry without waiting 60s backoff; status={:?}, metrics={}",
                security.own_cert_key_status(),
                metrics.render()
            );
            let _ = time::timeout(
                remaining.min(Duration::from_millis(250)),
                probe_completed.notified(),
            )
            .await;
        }

        let _ = shut_tx.send(true);
        let _ = probe_task.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_relative_unix_fallback_preserves_uds_routing() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        assert_eq!(parse_unix_fallback_path("unix:rel.sock"), Some("rel.sock"));
        assert_eq!(
            parse_unix_fallback_path("/var/run/decoy.sock"),
            Some("/var/run/decoy.sock")
        );

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "unix:rel.sock".to_owned(),
            String::new(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let resolved = state.resolve_own_cert_endpoints().await.unwrap();
        assert!(matches!(
            resolved,
            ResolvedOwnCertEndpoints::Unix(ref p) if p == std::path::Path::new("rel.sock")
        ));

        let rel_base = if std::path::Path::new("../../target").is_dir() {
            Some("../../target")
        } else if std::path::Path::new("target").is_dir() {
            Some("target")
        } else {
            None
        };
        if let Some(base) = rel_base {
            struct SocketCleanup(PathBuf);
            impl Drop for SocketCleanup {
                fn drop(&mut self) {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
            let rel_path = PathBuf::from(format!("{base}/uk-rel-uds-{}.sock", std::process::id()));
            let _ = std::fs::remove_file(&rel_path);
            let _cleanup = SocketCleanup(rel_path.clone());
            let uds_listener = tokio::net::UnixListener::bind(&rel_path).unwrap();
            let uds_task = tokio::spawn(async move {
                let (mut sock, _) = uds_listener.accept().await.unwrap();
                let mut buf = [0_u8; 16];
                let n = sock.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"\x16\x03\x01\x00\x05hello");
                sock.write_all(b"ok-uds").await.unwrap();
                let _ = sock.shutdown().await;
            });

            let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_listener.local_addr().unwrap();
            let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
            client_sock.shutdown().await.unwrap();
            let (server_sock, peer) = srv_listener.accept().await.unwrap();

            let metrics = Arc::new(ServerMetrics::default());
            let (_shut_tx, shut_rx) = watch::channel(false);
            let uk_fp = test_fp(0x66);
            let status_handle = OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(
                Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Unix(rel_path.clone()),
                }),
            ));
            let fallback = FallbackStealth {
                tcp: server_sock,
                raw_wire: BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
                own_cert_lease: Some(Box::new(OwnCertFallbackLease {
                    generation: 1,
                    issued_lease_version: status_handle.state().lease_version,
                    endpoints: VerifiedFallbackEndpoints::Unix(rel_path),
                    own_cert_status: status_handle,
                    expected_uk_pubkey: uk_fp,
                    sni: "localhost".to_owned(),
                    evidence_ttl: Duration::from_secs(900),
                    evidence_deadline: time::Instant::now() + Duration::from_secs(900),
                })),
                preread_elapsed: Duration::ZERO,
            };
            state
                .relay_fallback(
                    fallback,
                    FallbackRelayLimits {
                        idle_timeout: Some(Duration::from_secs(2)),
                        ..FallbackRelayLimits::default()
                    },
                    peer,
                    None,
                    &metrics,
                    true,
                    shut_rx,
                )
                .await;

            let mut resp = Vec::new();
            client_sock.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"ok-uds");
            uds_task.await.unwrap();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn admit_or_fallback_rejects_duplicate_sni_extension_in_own_cert() {
        use tokio::io::AsyncWriteExt as _;
        use uk_stealth::client_hello::{StealthAuthInput, build_client_hello};

        fn inject_leading_sni_extension(wire_record: &[u8], extra_sni: &str) -> Vec<u8> {
            assert_eq!(wire_record[0], 0x16);
            assert_eq!(wire_record[5], 0x01);
            let mut out = wire_record.to_vec();
            let sid_len = usize::from(out[43]);
            let mut pos = 44 + sid_len;
            let cs_len = usize::from(u16::from_be_bytes([out[pos], out[pos + 1]]));
            pos += 2 + cs_len;
            let comp_len = usize::from(out[pos]);
            pos += 1 + comp_len;

            let mut ext = Vec::new();
            let host = extra_sni.as_bytes();
            let list_len = 3 + host.len();
            let ext_data_len = 2 + list_len;
            ext.extend_from_slice(&0x0000_u16.to_be_bytes());
            ext.extend_from_slice(&u16::try_from(ext_data_len).unwrap().to_be_bytes());
            ext.extend_from_slice(&u16::try_from(list_len).unwrap().to_be_bytes());
            ext.push(0x00);
            ext.extend_from_slice(&u16::try_from(host.len()).unwrap().to_be_bytes());
            ext.extend_from_slice(host);

            let old_ext_total = usize::from(u16::from_be_bytes([out[pos], out[pos + 1]]));
            let new_ext_total = u16::try_from(old_ext_total + ext.len()).unwrap();
            out[pos..pos + 2].copy_from_slice(&new_ext_total.to_be_bytes());
            out.splice(pos + 2..pos + 2, ext);

            let hs_body_len = out.len() - 9;
            let hs_be = u32::try_from(hs_body_len).unwrap().to_be_bytes();
            out[6..9].copy_from_slice(&hs_be[1..4]);
            let rec_len = u16::try_from(out.len() - 5).unwrap();
            out[3..5].copy_from_slice(&rec_len.to_be_bytes());
            out
        }

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let pub_key = priv_key.public_key().unwrap();
        let short_id = ShortId([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);
        let key_id = b"dup-sni-key".to_vec();
        let cred = uk_auth::Credential::active(
            key_id.clone(),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
        .unwrap();
        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let uk_pubkey =
            uk_stealth::extract_cert_pubkey_fingerprint(generated.cert_der.as_ref()).unwrap();
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&generated.key_der).unwrap();

        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let auth = Arc::new(OwnCertAuthorization {
            uk_pubkey,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                "127.0.0.1:8443".parse().unwrap(),
            ]),
        });
        let auth_snapshot = AuthenticationSnapshot {
            generation: 1,
            tls_acceptor: None,
            credentials: Arc::new(vec![cred]),
            stealth: Some(StealthIdentitySnapshot {
                short_ids: Arc::new(vec![(short_id.clone(), key_id)]),
                certs: Some(Arc::new(vec![generated.cert_der])),
                leaf_pubkey: Some(uk_pubkey),
                signing_key: Some(signing_key),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: FallbackAuthPolicy::default(),
            }),
            own_cert_status: OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(auth)),
            auth_skew: Duration::from_secs(30),
        };
        let metrics = ServerMetrics::default();

        let unauth = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            "localhost",
            None,
            true,
        )
        .unwrap();
        let stealth_ch = build_client_hello(
            &mut rng,
            uk_stealth::FingerprintProfile::Chrome,
            "localhost",
            Some(StealthAuthInput {
                server_public_key: pub_key,
                short_id: short_id.clone(),
                unix_now: uk_auth::unix_now(),
            }),
            true,
        )
        .unwrap();

        for base_wire in [unauth.wire_record, stealth_ch.wire_record] {
            for extra_sni in ["evil.example", "localhost"] {
                let dup_wire = inject_leading_sni_extension(&base_wire, extra_sni);
                assert_eq!(extract_tls_client_hello_sni(&dup_wire), None);

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let writer = tokio::spawn(async move {
                    let mut cli = TcpStream::connect(addr).await.unwrap();
                    cli.write_all(&dup_wire).await.unwrap();
                    cli
                });
                let (srv, _) = listener.accept().await.unwrap();
                let cli = writer.await.unwrap();
                let res = state
                    .admit_or_fallback(srv, &auth_snapshot, None, None, &metrics)
                    .await
                    .unwrap();
                assert!(
                    matches!(res, StealthAdmission::BlockedUnsafeFallback),
                    "duplicate EXT_SERVER_NAME ({extra_sni}) must return BlockedUnsafeFallback"
                );
                drop(cli);
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_revocable_lease_blocks_in_flight_tcp_and_uds_fallback_before_first_write() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt as _;

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(60),
            ProxyProtocolVersion::V2,
            8,
            Duration::from_secs(300),
            1024,
        ));

        // --- Part 1: TCP post-dial / pre-first-write conflict revocation (with PROXY v2 enabled) ---
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let tcp_bytes_received = Arc::new(AtomicUsize::new(0));
        let tcp_bytes_srv = Arc::clone(&tcp_bytes_received);
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let n = sock.read_to_end(&mut buf).await.unwrap();
            tcp_bytes_srv.fetch_add(n, Ordering::SeqCst);
        });

        let hook_tcp = PreFirstWriteHook::new();
        state.set_before_first_upstream_write_hook_for_test(Some(Arc::clone(&hook_tcp)));

        let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let mut client_sock = TcpStream::connect(srv_addr).await.unwrap();
        let (server_sock, peer) = srv_listener.accept().await.unwrap();

        let uk_fp = test_fp(0x71);
        let status_tcp = OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(Arc::new(
            OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![upstream_addr]),
            },
        )));
        let metrics = Arc::new(ServerMetrics::default());
        metrics.set_ready(true);
        let (_shut_tx, shut_rx) = watch::channel(false);

        let lease_tcp = OwnCertFallbackLease {
            generation: 1,
            issued_lease_version: status_tcp.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![upstream_addr]),
            own_cert_status: status_tcp.clone(),
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: Duration::from_secs(60),
            evidence_deadline: time::Instant::now() + Duration::from_secs(60),
        };
        let state_bg = Arc::clone(&state);
        let metrics_bg = Arc::clone(&metrics);
        let relay_task = tokio::spawn(async move {
            state_bg
                .relay_fallback(
                    FallbackStealth {
                        tcp: server_sock,
                        raw_wire: BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
                        own_cert_lease: Some(Box::new(lease_tcp)),
                        preread_elapsed: Duration::ZERO,
                    },
                    FallbackRelayLimits::default(),
                    peer,
                    None,
                    &metrics_bg,
                    true,
                    shut_rx,
                )
                .await;
        });

        // Deterministically wait until TCP connect succeeded and paused right before first upstream byte write.
        time::timeout(Duration::from_secs(3), hook_tcp.wait_arrived())
            .await
            .expect("relay must reach pre-first-write barrier after TCP connect");
        assert!(status_tcp.latch_conflicted());
        hook_tcp.release();

        relay_task.await.unwrap();
        upstream_task.await.unwrap();
        let mut client_buf = Vec::new();
        assert_eq!(client_sock.read_to_end(&mut client_buf).await.unwrap(), 0);
        assert_eq!(
            tcp_bytes_received.load(Ordering::SeqCst),
            0,
            "zero bytes (not even PROXY v2 header) may reach TCP upstream after conflict revocation"
        );
        let rendered = metrics.render();
        assert!(
            rendered
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("uncrowned_king_server_stealth_fallback_total 0\n"),
            "{rendered}"
        );

        // --- Part 2: TCP post-dial / pre-first-write TTL expiry revocation ---
        let upstream_listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr2 = upstream_listener2.local_addr().unwrap();
        let tcp_bytes_ttl = Arc::new(AtomicUsize::new(0));
        let tcp_bytes_ttl_srv = Arc::clone(&tcp_bytes_ttl);
        let upstream_task2 = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener2.accept().await.unwrap();
            let mut buf = Vec::new();
            let n = sock.read_to_end(&mut buf).await.unwrap();
            tcp_bytes_ttl_srv.fetch_add(n, Ordering::SeqCst);
        });

        let hook_ttl = PreFirstWriteHook::new();
        state.set_before_first_upstream_write_hook_for_test(Some(Arc::clone(&hook_ttl)));

        let srv_listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr2 = srv_listener2.local_addr().unwrap();
        let mut client_sock2 = TcpStream::connect(srv_addr2).await.unwrap();
        let (server_sock2, peer2) = srv_listener2.accept().await.unwrap();

        let verified_at_ttl = time::Instant::now();
        let short_ttl = Duration::from_millis(120);
        let status_ttl = OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(Arc::new(
            OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: verified_at_ttl,
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![upstream_addr2]),
            },
        )));
        let (_shut_tx2, shut_rx2) = watch::channel(false);
        let lease_ttl = OwnCertFallbackLease {
            generation: 1,
            issued_lease_version: status_ttl.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![upstream_addr2]),
            own_cert_status: status_ttl.clone(),
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: short_ttl,
            evidence_deadline: verified_at_ttl + short_ttl,
        };
        let state_bg2 = Arc::clone(&state);
        let metrics_bg2 = Arc::clone(&metrics);
        let relay_task2 = tokio::spawn(async move {
            state_bg2
                .relay_fallback(
                    FallbackStealth {
                        tcp: server_sock2,
                        raw_wire: BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
                        own_cert_lease: Some(Box::new(lease_ttl)),
                        preread_elapsed: Duration::ZERO,
                    },
                    FallbackRelayLimits::default(),
                    peer2,
                    None,
                    &metrics_bg2,
                    true,
                    shut_rx2,
                )
                .await;
        });

        time::timeout(Duration::from_secs(3), hook_ttl.wait_arrived())
            .await
            .expect("relay must reach pre-first-write barrier");
        time::sleep_until(verified_at_ttl + short_ttl + Duration::from_millis(10)).await;
        hook_ttl.release();

        relay_task2.await.unwrap();
        upstream_task2.await.unwrap();
        let mut client_buf2 = Vec::new();
        assert_eq!(client_sock2.read_to_end(&mut client_buf2).await.unwrap(), 0);
        assert_eq!(tcp_bytes_ttl.load(Ordering::SeqCst), 0);
        assert_eq!(status_ttl.status(), OwnCertKeyStatus::Unknown);
        let rendered2 = metrics.render();
        assert!(
            rendered2.contains("uncrowned_king_server_ready 0\n"),
            "{rendered2}"
        );
        assert!(
            rendered2
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 2\n"),
            "{rendered2}"
        );
        assert!(
            rendered2.contains("uncrowned_king_server_stealth_fallback_total 0\n"),
            "{rendered2}"
        );

        // --- Part 3: UDS post-dial / pre-first-write conflict revocation ---
        #[cfg(unix)]
        {
            struct UdsCleanup(PathBuf);
            impl Drop for UdsCleanup {
                fn drop(&mut self) {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
            let uds_path = std::env::temp_dir().join(format!(
                "uk-own-cert-lease-revoke-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&uds_path);
            let _cleanup = UdsCleanup(uds_path.clone());
            let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
            let uds_bytes = Arc::new(AtomicUsize::new(0));
            let uds_bytes_srv = Arc::clone(&uds_bytes);
            let uds_task = tokio::spawn(async move {
                let (mut sock, _) = uds_listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let n = sock.read_to_end(&mut buf).await.unwrap();
                uds_bytes_srv.fetch_add(n, Ordering::SeqCst);
            });

            let hook_uds = PreFirstWriteHook::new();
            state.set_before_first_upstream_write_hook_for_test(Some(Arc::clone(&hook_uds)));

            let srv_listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr3 = srv_listener3.local_addr().unwrap();
            let mut client_sock3 = TcpStream::connect(srv_addr3).await.unwrap();
            let (server_sock3, peer3) = srv_listener3.accept().await.unwrap();

            let status_uds = OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(
                Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Unix(uds_path.clone()),
                }),
            ));
            let (_shut_tx3, shut_rx3) = watch::channel(false);
            let lease_uds = OwnCertFallbackLease {
                generation: 1,
                issued_lease_version: status_uds.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Unix(uds_path),
                own_cert_status: status_uds.clone(),
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: time::Instant::now() + Duration::from_secs(60),
            };
            let state_bg3 = Arc::clone(&state);
            let metrics_bg3 = Arc::clone(&metrics);
            let relay_task3 = tokio::spawn(async move {
                state_bg3
                    .relay_fallback(
                        FallbackStealth {
                            tcp: server_sock3,
                            raw_wire: BytesMut::from(&b"\x16\x03\x01\x00\x05hello"[..]),
                            own_cert_lease: Some(Box::new(lease_uds)),
                            preread_elapsed: Duration::ZERO,
                        },
                        FallbackRelayLimits::default(),
                        peer3,
                        None,
                        &metrics_bg3,
                        true,
                        shut_rx3,
                    )
                    .await;
            });

            time::timeout(Duration::from_secs(3), hook_uds.wait_arrived())
                .await
                .expect("UDS relay must reach pre-first-write barrier");
            assert!(status_uds.latch_conflicted());
            hook_uds.release();

            relay_task3.await.unwrap();
            uds_task.await.unwrap();
            let mut client_buf3 = Vec::new();
            assert_eq!(client_sock3.read_to_end(&mut client_buf3).await.unwrap(), 0);
            assert_eq!(
                uds_bytes.load(Ordering::SeqCst),
                0,
                "zero bytes (not even PROXY v2 header) may reach UDS upstream after conflict revocation"
            );
            let rendered3 = metrics.render();
            assert!(
                rendered3.contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 3\n"
                ),
                "{rendered3}"
            );
            assert!(
                rendered3.contains("uncrowned_king_server_stealth_fallback_total 0\n"),
                "{rendered3}"
            );
        }

        state.set_before_first_upstream_write_hook_for_test(None);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_earliest_target_verified_at_constrains_batch_ttl_and_rejects_aged_batch() {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        const TEST_CA: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";
        const TEST_LEAF: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";
        const TEST_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";

        let ca_der = CertificateDer::from_pem_slice(TEST_CA.as_bytes()).unwrap();
        let leaf_der = CertificateDer::from_pem_slice(TEST_LEAF.as_bytes()).unwrap();
        let key_der =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], key_der)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        let spawn_staggered_decoy = || {
            let acceptor = acceptor.clone();
            async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let conn_idx = Arc::new(AtomicUsize::new(0));
                let (release_second_tx, release_second_rx) = watch::channel(false);
                let (stop_tx, mut stop_rx) = watch::channel(false);

                let conn_idx_srv = Arc::clone(&conn_idx);
                let task = tokio::spawn(async move {
                    let mut conns = JoinSet::new();
                    loop {
                        tokio::select! {
                            changed = stop_rx.changed() => {
                                if changed.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                let Ok((tcp, _)) = accepted else { break };
                                let idx = conn_idx_srv.fetch_add(1, Ordering::SeqCst);
                                let acc = acceptor.clone();
                                let mut release_second = release_second_rx.clone();
                                conns.spawn(async move {
                                    if idx == 1 {
                                        // Delay target #2 deterministically until coordinator has
                                        // recorded Target #1's actual verified_at + delay.
                                        while !*release_second.borrow() {
                                            if release_second.changed().await.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                    if let Ok(mut tls) = acc.accept(tcp).await {
                                        let _ = tls.flush().await;
                                        let mut buf = [0_u8; 64];
                                        let _ = time::timeout(
                                            Duration::from_millis(200),
                                            tls.read(&mut buf),
                                        )
                                        .await;
                                        let _ = tls.shutdown().await;
                                    }
                                });
                            }
                        }
                    }
                    conns.abort_all();
                    while conns.join_next().await.is_some() {}
                });
                (addr, release_second_tx, stop_tx, task)
            }
        };

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let distinct_uk = test_fp(0xaa);
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();

        // Case 1: With TTL = 5s, Target #1 verifies at t1 (recorded directly inside
        // verify_own_cert_backends when Stage 1 finishes) and Target #2 verifies >= 250ms later;
        // batch authorization.verified_at MUST equal exact min(t1, t2) directly!
        let (addr1, release_second1, stop1, task1) = spawn_staggered_decoy().await;
        let state1 = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            addr1.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(5),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        let recorded_ts1 = Arc::new(Mutex::new(Vec::<time::Instant>::new()));
        let (first_verified1_tx, mut first_verified1_rx) = watch::channel(false);
        {
            let recorded = Arc::clone(&recorded_ts1);
            state1.set_stage1_consumed_hook_for_test(Some(Arc::new(move |_sni, ts| {
                if let Some(verified_at) = ts {
                    let mut guard = recorded
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.push(verified_at);
                    if guard.len() == 1 {
                        let _ = first_verified1_tx.send(true);
                    }
                }
            })));
        }
        let releaser1 = tokio::spawn(async move {
            while !*first_verified1_rx.borrow() {
                if first_verified1_rx.changed().await.is_err() {
                    return;
                }
            }
            time::sleep(Duration::from_millis(260)).await;
            let _ = release_second1.send(true);
        });
        let outcome1 = state1
            .verify_own_cert_backends(
                &security,
                security.generation(),
                Some(distinct_uk),
                Some(&policy),
                None,
                &policy,
                &["localhost".to_owned(), "localhost".to_owned()],
                &["localhost".to_owned()],
                &[],
                &[distinct_uk],
                false,
                &metrics,
            )
            .await;
        releaser1.await.unwrap();
        let _ = stop1.send(true);
        let _ = task1.await;

        let OwnCertBackendOutcome::Verified(verified) = outcome1 else {
            panic!("expected Verified for staggered 2-target probe within 5s TTL");
        };
        let ts_list1 = recorded_ts1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(ts_list1.len(), 2, "expected 2 Stage 1 verified timestamps");
        assert!(
            ts_list1[1] > ts_list1[0]
                && ts_list1[1].saturating_duration_since(ts_list1[0]) >= Duration::from_millis(220),
            "expected t2 - t1 >= 220ms, got {:?}",
            ts_list1[1].saturating_duration_since(ts_list1[0])
        );
        assert_eq!(
            verified.authorization.verified_at,
            ts_list1[0].min(ts_list1[1]),
            "authorization.verified_at must equal exact min(t1, t2) captured in Stage 1"
        );

        // Case 2: With TTL = 200ms, Target #1 ages past TTL while Target #2 completes freshly ->
        // batch MUST be rejected as Unknown (aged out before commit)!
        let (addr2, release_second2, stop2, task2) = spawn_staggered_decoy().await;
        let state2 = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            addr2.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_millis(200),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        let (first_verified2_tx, mut first_verified2_rx) = watch::channel(false);
        state2.set_stage1_consumed_hook_for_test(Some(Arc::new(move |_sni, ts| {
            if ts.is_some() {
                let _ = first_verified2_tx.send(true);
            }
        })));
        let releaser2 = tokio::spawn(async move {
            while !*first_verified2_rx.borrow() {
                if first_verified2_rx.changed().await.is_err() {
                    return;
                }
            }
            time::sleep(Duration::from_millis(260)).await;
            let _ = release_second2.send(true);
        });
        let outcome2 = state2
            .verify_own_cert_backends(
                &security,
                security.generation(),
                Some(distinct_uk),
                Some(&policy),
                None,
                &policy,
                &["localhost".to_owned(), "localhost".to_owned()],
                &["localhost".to_owned()],
                &[],
                &[distinct_uk],
                false,
                &metrics,
            )
            .await;
        releaser2.await.unwrap();
        let _ = stop2.send(true);
        let _ = task2.await;

        match outcome2 {
            OwnCertBackendOutcome::Unknown { reason } => {
                assert!(
                    reason.contains("aged out") || reason.contains("expired"),
                    "expected TTL age-out reason, got: {reason}"
                );
            }
            _ => panic!("expected Unknown when earliest target aged past 200ms TTL"),
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_sighup_candidate_conflict_does_not_abort_unfinished_live_conflict_check() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Live UK key A (serves on "live.example") vs Candidate UK key C (serves on "cand.example").
        const CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";
        const CERT_A_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";
        const KEY_A_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";
        const CERT_C_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICRAQwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAu3ipC5/F3Io5U9rfQQVL2ZAvzEZFKx8d5zjvLzSxIJ7VOMwXy264s7z/psbd
CUWLyzXO5HuuZL/QjTrlO/4fNqo2Ohpy88cO9XKLuh+ktz/jXpAH5oUfSSqTAKrz
hMH53TWEqRL2SSDybN55j2+Kvhq/E1OgFOGW8a1lGuCVDvWPB/EJl9ebgFLQz401
AvCiSU4Fr3Zx0Ec9dcoewyLazNFoFFOPW4Z/psXhkh79JQT354tRUxIfPIpjfMBC
323jyFP86RjjO54XRDaIgECqcKauP2dHEH7R/26xKfWty3K7LcFei930jUC88tzD
v1zNVgRyEmML57LQ+L9NS+UnLwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAIVsmto0WxZO7zieH7KTK7M5b4uD8xJpCQta
cVjw6B3S6ypT/cBl7Vp87SA6+Ybp4FWN23xQ5H9ncOIou7B+qWfzRbo5nof50miB
oHALMe1Ld6CNySU5gTfzb8hK046Ic9kZB9xa90dcaFKDXVYib9N3+3bcvTFX5v8V
16PpsO/ZeRwtaQZQ/HbzY/nrO4h1Pv7HwHNkIBEFKc2JsHg0dD6if/Rwyy0/CZ/6
xa4K/1Hu+sgg+hxZNw2U7oXSjrUGPinbxqRYIiG2rcQZ4hFByxwF9s1Cqe3ZFD+v
vgpqm99mK5k6IhcciaAnzimkZ9Q48ZhRGntdkaX+34CfVgV0flE=
-----END CERTIFICATE-----
";
        const KEY_C_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7eKkLn8XcijlT
2t9BBUvZkC/MRkUrHx3nOO8vNLEgntU4zBfLbrizvP+mxt0JRYvLNc7ke65kv9CN
OuU7/h82qjY6GnLzxw71cou6H6S3P+NekAfmhR9JKpMAqvOEwfndNYSpEvZJIPJs
3nmPb4q+Gr8TU6AU4ZbxrWUa4JUO9Y8H8QmX15uAUtDPjTUC8KJJTgWvdnHQRz11
yh7DItrM0WgUU49bhn+mxeGSHv0lBPfni1FTEh88imN8wELfbePIU/zpGOM7nhdE
NoiAQKpwpq4/Z0cQftH/brEp9a3LcrstwV6L3fSNQLzy3MO/XM1WBHISYwvnstD4
v01L5ScvAgMBAAECggEAB81YP7cZDXolM6O2yeZ2Byp0isxb4ZUMcgyRC8ZmHsTt
e80mql1Dy5swipjZJyMhU8Y8A49QLTo8bDxIwQvs8aH42scyBIpCyZ1ISmk5ujSq
+ksFQSdGK43di1gSBXLrOrUY/c5fuKBp5nUF2x3ZyNqlHCFNVsEivpEoVYuGOJaW
ai/vVSvmVzFeIzIW8Y0SjOymkGP1+WeyJqsVo0c5qJvKMOBgAQpf9IjYlPlF2+Vr
fi/7nNmwF/bFQ+vyjxMSJfBvLaZWeX+aW+p4WWHpbkS1VYJZJTn0mWQesNGr0ba/
zbbGPKP+QBs2IZvLYquWOOCPGT29KIcDIOYLXemJNQKBgQDk5yCd4OxW60CCs/J2
FeAhU6k675aZWwVdIEpiunfmtFmlwsu/XR1GiUgmeHRPYPd/f2PPPyuUTIcXy1od
MGdLIXlaLYuaNaIUr76+VFV1MWY8ZALzpHB10Zpzgmhs6X6oSW6T6SbPVaN8dUlt
+fCLodkWmcREW0evVNUyV2Q5PQKBgQDRqfS+BMzPQAQN8wlAZB929sBLMQTWr/M3
oqz+H5ULG0nVfzvMS1b3zEZj4BkSjeq0v34EjqPEdXIrGxxsQ3OLpsCgMMezYX1Q
Yx087YZrzx/RtqEJvGPJugibPMzgdBXQfX5kwoMQXwnfCPZ/Wp020c1oKS8YziaN
ihZJs2vw2wKBgQDQe/8GLTW1mQGhyhodGaGRWSy65DtrpC6HeoCl2aaZd0xroLeI
rVubwi/38iAlqHDkLHgQ7D1aDjXBI1MJYOvDz1JDI1aSdyUP6F435oILgpnWiVTy
6qQPe4BMkstf32+gAXn4uBPEJgEIu57MzygbVadvYVAU3nq1I/QmrNg5FQKBgQCY
cY2c99p+uln4VoSch/AEzIamZT7SZl5eTm6f2xDAYZf+nqM4+HKEe8eWaONyBTPp
Ne6Hm7rhZk+bnfu9kBGcMaOPFcit2a2G3HnuyflZu+Cz16khbhPUIeqODNgePul5
jTVwR6mKJsADpf2sPZNfv44tNPykeYe4k/V+ovFRzwKBgD4/DQEiRAwKi8zrAJk3
lZiPavn80Q3P2tX4SwUM5d7HkQ4H/OZuAV2axTGK/dF9/F9AaE+IlsDX6kRMWh9R
7T8fJTV8BqLRyv9e+FSVhQKu5Yl1M3yt8ToXyJNMxIUpEr+/dhW86LQ5ZKDJR7yV
6X4lp621nFoLqzNEB9kNaZYB
-----END PRIVATE KEY-----
";

        let ca_der = CertificateDer::from_pem_slice(CA_PEM.as_bytes()).unwrap();
        let cert_a = CertificateDer::from_pem_slice(CERT_A_PEM.as_bytes()).unwrap();
        let key_a = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY_A_PEM.as_bytes()).unwrap();
        let cert_c = CertificateDer::from_pem_slice(CERT_C_PEM.as_bytes()).unwrap();
        let key_c = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY_C_PEM.as_bytes()).unwrap();
        let fp_a = uk_stealth::extract_cert_pubkey_fingerprint(cert_a.as_ref()).unwrap();
        let fp_c = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();
        assert!(!fp_a.is_equivalent_ct(&fp_c));

        let make_tls_cfg =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(cfg)
            };
        let tls_a = make_tls_cfg(cert_a, key_a);
        let tls_c = make_tls_cfg(cert_c, key_c);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        // Test BOTH deterministic coordinator consumption orders:
        //   candidate_first = true : coordinator consumes "cand.example" first, THEN releases "live.example"
        //   candidate_first = false: coordinator consumes "live.example" first, THEN releases "cand.example"
        for candidate_first in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fb_addr = listener.local_addr().unwrap();
            let (release_second_tx, release_second_rx) = watch::channel(false);
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let live_tls_srv = Arc::clone(&tls_a);
            let cand_tls_srv = Arc::clone(&tls_c);
            let fb_task = tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let live_tls = Arc::clone(&live_tls_srv);
                            let cand_tls = Arc::clone(&cand_tls_srv);
                            let mut release_second = release_second_rx.clone();
                            conns.spawn(async move {
                                let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = accepted
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_owned();
                                let is_first = (candidate_first && sni == "cand.example")
                                    || (!candidate_first && sni == "live.example");
                                if !is_first {
                                    while !*release_second.borrow() {
                                        if release_second.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                let cfg = if sni == "cand.example" { cand_tls } else { live_tls };
                                if let Ok(mut tls) = accepted.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 64];
                                    let _ = time::timeout(
                                        Duration::from_millis(200),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });

            let state = StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
                fb_addr.to_string(),
                "live.example".to_owned(),
                &["live.example".to_owned()],
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            );
            assert_eq!(state.record_active_own_cert_pubkey(fp_a), Ok(true));

            // Synchronize strictly at the coordinator result-consumption point!
            let consumed_order = Arc::new(Mutex::new(Vec::<String>::new()));
            let expected_first = if candidate_first {
                "cand.example"
            } else {
                "live.example"
            };
            {
                let consumed = Arc::clone(&consumed_order);
                let rel_tx = release_second_tx.clone();
                state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
                    let mut guard = consumed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.push(sni.to_owned());
                    if sni == expected_first {
                        let _ = rel_tx.send(true);
                    }
                })));
            }

            let security = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let live_auth = Arc::new(OwnCertAuthorization {
                uk_pubkey: fp_a,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(vec!["live.example".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            });
            security
                .update_own_cert_status_if_generation_and_epoch(
                    security.generation(),
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(live_auth),
                )
                .unwrap();
            let metrics = ServerMetrics::default();
            metrics.set_ready(true);

            let err = state
                .probe_candidate_own_cert(
                    &security,
                    &["cand.example".to_owned()],
                    Some(fp_a),
                    Some(&policy),
                    fp_c,
                    &policy,
                    &metrics,
                )
                .await
                .err()
                .expect("SIGHUP candidate C collision must fail");
            assert!(
                err.contains("shares public key"),
                "order={candidate_first}: {err}"
            );
            let order_seen = consumed_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let expected_order = if candidate_first {
                vec!["cand.example".to_owned(), "live.example".to_owned()]
            } else {
                vec!["live.example".to_owned(), "cand.example".to_owned()]
            };
            assert_eq!(
                order_seen, expected_order,
                "coordinator consumption order mismatch for candidate_first={candidate_first}"
            );
            assert_eq!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::Conflicted,
                "order={candidate_first}: live generation MUST still latch Conflicted even when candidate conflict finished first"
            );
            let rendered = metrics.render();
            assert!(
                rendered.contains("uncrowned_king_server_ready 0\n"),
                "order={candidate_first}: {rendered}"
            );
            assert!(
                rendered
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
                "order={candidate_first}: {rendered}"
            );

            let _ = stop_tx.send(true);
            let _ = fb_task.await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_quarantine_capacity_fail_closed_preserves_state_and_allows_existing_or_rollback()
     {
        let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let make_key = |idx: u8| CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [idx; 32],
            spki_sha256: [idx.wrapping_add(100); 32],
        };
        let make_reload = |expected_gen: u64,
                           probe_seq: u64,
                           uk_pubkey: CertPublicKeyFingerprint,
                           verified_at: time::Instant| {
            let mut by_sni = HashMap::new();
            by_sni.insert("localhost".to_owned(), FallbackProfile::default());
            OwnCertCandidateReload {
                expected_generation: expected_gen,
                expected_epoch_if_same_key: None,
                probe_seq,
                authorization: OwnCertAuthorization {
                    uk_pubkey,
                    verified_at,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
                },
                default_profile: FallbackProfile::default(),
                profiles_by_sni: by_sni,
            }
        };

        // 1. Startup records key_0 (slot 1 of 64) and marks Gen 1 ready.
        let key_0 = make_key(0);
        assert_eq!(state.record_active_own_cert_pubkey(key_0), Ok(true));
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: key_0,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 1);

        // 2. Commit keys 1..=62 -> reaches 63 distinct keys.
        for idx in 1..63_u8 {
            let cur_gen = security.generation();
            let seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let reload = make_reload(cur_gen, seq, make_key(idx), time::Instant::now());
            let new_gen = state
                .commit_own_cert_reload(reload, |eg, ee, st| {
                    security.replace_with_own_cert_status_if(
                        eg,
                        ee,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        st,
                        Some((&metrics, true)),
                    )
                })
                .unwrap();
            assert_eq!(new_gen, cur_gen + 1);
        }
        assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 63);

        // 3. Rejected candidate (e.g., expired verification or stale generation) at 63/64
        //    MUST consume 0 quarantine slots.
        let rejected_key = make_key(200);
        let cur_gen_63 = security.generation();
        let stale_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let bad_reload = make_reload(
            cur_gen_63 + 99,
            stale_seq,
            rejected_key,
            time::Instant::now(),
        );
        assert!(
            state
                .commit_own_cert_reload(bad_reload, |eg, ee, st| {
                    security.replace_with_own_cert_status_if(
                        eg,
                        ee,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        st,
                        Some((&metrics, true)),
                    )
                })
                .is_err()
        );
        assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 63);
        assert!(!state.contains_quarantined_uk_pubkey_for_test(&rejected_key));

        // 4. Commit 64th distinct key (key_63) -> fills capacity cleanly (64/64).
        let key_63 = make_key(63);
        let seq_64 = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let gen_64 = state
            .commit_own_cert_reload(
                make_reload(cur_gen_63, seq_64, key_63, time::Instant::now()),
                |eg, ee, st| {
                    security.replace_with_own_cert_status_if(
                        eg,
                        ee,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        st,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap();
        assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 64);
        assert!(state.contains_quarantined_uk_pubkey_for_test(&key_0));
        assert!(state.contains_quarantined_uk_pubkey_for_test(&key_63));

        // 5. At full capacity (64/64), duplicate same-key reload (key_63) and valid
        //    rollback to previously recorded key_0 BOTH succeed with 0 slots consumed!
        for reuse_key in [key_63, key_0] {
            let cg = security.generation();
            let seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let ng = state
                .commit_own_cert_reload(
                    make_reload(cg, seq, reuse_key, time::Instant::now()),
                    |eg, ee, st| {
                        security.replace_with_own_cert_status_if(
                            eg,
                            ee,
                            None,
                            Vec::new(),
                            None,
                            uk_policy::PolicySet::default(),
                            Duration::from_secs(30),
                            st,
                            Some((&metrics, true)),
                        )
                    },
                )
                .unwrap();
            assert_eq!(ng, cg + 1);
            assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 64);
        }

        // 6. Attempting to introduce a 65th distinct UK key MUST fail closed BEFORE
        //    replacing the active generation (both in probe_candidate_own_cert AND
        //    commit_own_cert_reload), leaving active gen, history, and readiness intact!
        let key_64 = make_key(64);
        let gen_before_overflow = security.generation();
        assert!(gen_before_overflow > gen_64);
        let status_before_overflow = security.own_cert_key_status();

        let probe_err = state
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(key_0),
                None,
                key_64,
                &FallbackAuthPolicy::default(),
                &metrics,
            )
            .await
            .err()
            .expect("65th distinct UK key must be refused by probe_candidate_own_cert");
        assert!(
            probe_err.contains("quarantine reached capacity"),
            "{probe_err}"
        );

        let seq_65 = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let mut replace_called = false;
        let commit_err = state
            .commit_own_cert_reload(
                make_reload(gen_before_overflow, seq_65, key_64, time::Instant::now()),
                |eg, ee, st| {
                    replace_called = true;
                    security.replace_with_own_cert_status_if(
                        eg,
                        ee,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        st,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap_err();
        assert!(
            commit_err.contains("quarantine reached capacity"),
            "{commit_err}"
        );
        assert!(
            !replace_called,
            "replace_security MUST NOT be invoked when 65th distinct key is rejected"
        );
        assert_eq!(security.generation(), gen_before_overflow);
        assert_eq!(security.own_cert_key_status(), status_before_overflow);
        assert_eq!(state.quarantined_uk_pubkeys_len_for_test(), 64);
        assert!(state.contains_quarantined_uk_pubkey_for_test(&key_0));
        assert!(state.contains_quarantined_uk_pubkey_for_test(&key_63));
        assert!(!state.contains_quarantined_uk_pubkey_for_test(&key_64));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_first_write_atomic_gate_blocks_pending_revocations_and_permits_started_stream()
     {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll, Waker};

        struct MockWriteCtrl {
            writable: AtomicBool,
            max_first_write: usize,
            first_write_done: AtomicBool,
            waker: Mutex<Option<Waker>>,
            written: Mutex<Vec<u8>>,
            first_pending_tx: Mutex<Option<watch::Sender<bool>>>,
            first_written_tx: Mutex<Option<watch::Sender<bool>>>,
        }

        impl MockWriteCtrl {
            fn new(
                initially_writable: bool,
                max_first_write: usize,
            ) -> (Arc<Self>, watch::Receiver<bool>, watch::Receiver<bool>) {
                let (ptx, prx) = watch::channel(false);
                let (wtx, wrx) = watch::channel(false);
                (
                    Arc::new(Self {
                        writable: AtomicBool::new(initially_writable),
                        max_first_write,
                        first_write_done: AtomicBool::new(false),
                        waker: Mutex::new(None),
                        written: Mutex::new(Vec::new()),
                        first_pending_tx: Mutex::new(Some(ptx)),
                        first_written_tx: Mutex::new(Some(wtx)),
                    }),
                    prx,
                    wrx,
                )
            }

            fn set_writable(&self, ready: bool) {
                self.writable.store(ready, Ordering::Release);
                if ready {
                    if let Some(w) = self
                        .waker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    {
                        w.wake();
                    }
                }
            }

            fn written_bytes(&self) -> Vec<u8> {
                self.written
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            }
        }

        struct PendingFirstWriteMock {
            ctrl: Arc<MockWriteCtrl>,
        }

        impl tokio::io::AsyncRead for PendingFirstWriteMock {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                // Clean immediate EOF on read side once relay starts.
                Poll::Ready(Ok(()))
            }
        }

        impl tokio::io::AsyncWrite for PendingFirstWriteMock {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if !self.ctrl.writable.load(Ordering::Acquire) {
                    *self
                        .ctrl
                        .waker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some(cx.waker().clone());
                    if let Some(tx) = self
                        .ctrl
                        .first_pending_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_ref()
                    {
                        let _ = tx.send(true);
                    }
                    return Poll::Pending;
                }
                let is_first = !self.ctrl.first_write_done.swap(true, Ordering::AcqRel);
                let n = if is_first {
                    buf.len().min(self.ctrl.max_first_write)
                } else {
                    buf.len()
                };
                self.ctrl
                    .written
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(&buf[..n]);
                if is_first {
                    // Pause subsequent writes if max_first_write < buf.len() so test can
                    // inject a post-first-byte revocation before the rest of the prefix flushes.
                    if n < buf.len() {
                        self.ctrl.writable.store(false, Ordering::Release);
                    }
                    if let Some(tx) = self
                        .ctrl
                        .first_written_tx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_ref()
                    {
                        let _ = tx.send(true);
                    }
                }
                Poll::Ready(Ok(n))
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(60),
            ProxyProtocolVersion::V2,
            8,
            Duration::from_secs(300),
            1024,
        ));
        let uk_fp = test_fp(0x88);
        let addr1: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:10443".parse().unwrap();
        let raw_prefix = b"\x16\x03\x01\x00\x05hello";
        let relay_opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::from_secs(2)),
                ..FallbackRelayLimits::default()
            },
            proxy_protocol: ProxyProtocolVersion::V2,
            client_peer_addr: Some(peer),
            server_local_addr: Some(local),
        };

        // Helper to run finish_authorized_fallback_relay with a PendingFirstWriteMock.
        let spawn_case = |sec: SecurityState,
                          lease: OwnCertFallbackLease,
                          ep: SelectedFallbackEndpoint,
                          metrics: Arc<ServerMetrics>,
                          ctrl: Arc<MockWriteCtrl>| {
            let st = Arc::clone(&state);
            let opts = relay_opts;
            tokio::spawn(async move {
                let (client_io, peer_io) = tokio::io::duplex(256);
                drop(peer_io);
                let mut rev_rx = lease.own_cert_status.subscribe_revocation();
                let (_shut_tx, shut_rx) = watch::channel(false);
                st.finish_authorized_fallback_relay(
                    client_io,
                    PendingFirstWriteMock { ctrl },
                    BytesMut::from(&raw_prefix[..]),
                    &lease,
                    &ep,
                    &mut rev_rx,
                    opts,
                    peer,
                    Some(&sec),
                    &metrics,
                    true,
                    shut_rx,
                )
                .await;
            })
        };

        // Scenario 1: Conflict revocation while first write returns Poll::Pending -> 0 bytes (even PROXY v2)!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t0,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                own_cert_status: snap.own_cert_status,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: t0 + Duration::from_secs(60),
            };
            let (ctrl, mut pending_rx, _) = MockWriteCtrl::new(false, 4096);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*pending_rx.borrow() {
                pending_rx.changed().await.unwrap();
            }
            assert_eq!(
                sec.latch_own_cert_conflicted_if_generation(1, Some(&metrics)),
                Some(true)
            );
            ctrl.set_writable(true);
            task.await.unwrap();
            assert_eq!(ctrl.written_bytes(), [] as [u8; 0]);
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"
                )
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 0\n")
            );
        }

        // Scenario 2: TTL expiry while first write returns Poll::Pending -> 0 bytes + ready=0!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            let short_ttl = Duration::from_millis(80);
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t0,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                own_cert_status: snap.own_cert_status,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: short_ttl,
                evidence_deadline: t0 + short_ttl,
            };
            let (ctrl, mut pending_rx, _) = MockWriteCtrl::new(false, 4096);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*pending_rx.borrow() {
                pending_rx.changed().await.unwrap();
            }
            time::sleep_until(t0 + short_ttl + Duration::from_millis(15)).await;
            ctrl.set_writable(true);
            task.await.unwrap();
            assert_eq!(ctrl.written_bytes(), [] as [u8; 0]);
            assert_eq!(sec.own_cert_key_status(), OwnCertKeyStatus::Unknown);
            assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"
                )
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 0\n")
            );
        }

        // Scenario 3: Endpoint removal ([addr1, addr2] -> [addr2]) during Poll::Pending -> 0 bytes!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            let ep1 = sec
                .update_own_cert_status_if_generation_and_epoch_with_ready(
                    1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                        uk_pubkey: uk_fp,
                        verified_at: t0,
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1, addr2]),
                    })),
                    Some((&metrics, true)),
                )
                .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1, addr2]),
                own_cert_status: snap.own_cert_status,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: t0 + Duration::from_secs(60),
            };
            let (ctrl, mut pending_rx, _) = MockWriteCtrl::new(false, 4096);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*pending_rx.borrow() {
                pending_rx.changed().await.unwrap();
            }
            sec.update_own_cert_status_if_generation_and_epoch(
                1,
                ep1,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr2]),
                })),
            )
            .unwrap();
            ctrl.set_writable(true);
            task.await.unwrap();
            assert_eq!(ctrl.written_bytes(), [] as [u8; 0]);
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"
                )
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 0\n")
            );
        }

        // Scenario 4: Generation replacement (SIGHUP Gen 1 -> Gen 2) during Poll::Pending ->
        //             0 bytes AND retired Gen 1 never clobbers healthy Gen 2 readiness!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t0,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                own_cert_status: snap.own_cert_status,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: t0 + Duration::from_secs(60),
            };
            let (ctrl, mut pending_rx, _) = MockWriteCtrl::new(false, 4096);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*pending_rx.borrow() {
                pending_rx.changed().await.unwrap();
            }
            let gen2 = sec
                .replace_with_own_cert_status_if(
                    1,
                    None,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                        uk_pubkey: test_fp(0x99),
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                    })),
                    Some((&metrics, true)),
                )
                .unwrap();
            assert_eq!(gen2, 2);
            ctrl.set_writable(true);
            task.await.unwrap();
            assert_eq!(ctrl.written_bytes(), [] as [u8; 0]);
            assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"
                )
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 0\n")
            );
        }

        // Scenario 5: VerifiedDistinct -> Unknown -> VerifiedDistinct during Poll::Pending
        //             MUST NOT resurrect the earlier lease (0 bytes)!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            let auth_arc = Arc::new(OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: t0,
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
            });
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::clone(&auth_arc)),
                Some((&metrics, true)),
            )
            .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                own_cert_status: snap.own_cert_status.clone(),
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: t0 + Duration::from_secs(60),
            };
            let (ctrl, mut pending_rx, _) = MockWriteCtrl::new(false, 4096);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*pending_rx.borrow() {
                pending_rx.changed().await.unwrap();
            }
            // Downgrade to Unknown and IMMEDIATELY re-verify to VerifiedDistinct BEFORE making writer ready.
            assert!(sec.downgrade_own_cert_to_unknown_if_generation(1, Some(&metrics)));
            let ep_unknown = snap.own_cert_status.state().epoch;
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                ep_unknown,
                OwnCertKeyStatus::VerifiedDistinct(auth_arc),
                Some((&metrics, true)),
            )
            .unwrap();
            ctrl.set_writable(true);
            task.await.unwrap();
            assert!(
                ctrl.written_bytes().is_empty(),
                "revoked lease MUST NEVER resurrect after Unknown -> VerifiedDistinct"
            );
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1\n"
                )
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 0\n")
            );
        }

        // Scenario 6 (Positive Control): Non-empty first write (1 byte) succeeds synchronously
        // under valid lease; subsequent conflict revocation does NOT abort the already-started
        // stream, which delivers the complete PROXY v2 header || raw_wire!
        {
            let sec = SecurityState::new(
                None,
                Vec::new(),
                None,
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let t0 = time::Instant::now();
            sec.update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t0,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
            let snap = sec.authentication_snapshot();
            let lease = OwnCertFallbackLease {
                generation: snap.generation,
                issued_lease_version: snap.own_cert_status.state().lease_version,
                endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr1]),
                own_cert_status: snap.own_cert_status,
                expected_uk_pubkey: uk_fp,
                sni: "localhost".to_owned(),
                evidence_ttl: Duration::from_secs(60),
                evidence_deadline: t0 + Duration::from_secs(60),
            };
            let (ctrl, _, mut first_written_rx) = MockWriteCtrl::new(true, 1);
            let task = spawn_case(
                sec.clone(),
                lease,
                SelectedFallbackEndpoint::Tcp(addr1),
                Arc::clone(&metrics),
                Arc::clone(&ctrl),
            );
            while !*first_written_rx.borrow() {
                first_written_rx.changed().await.unwrap();
            }
            assert_eq!(ctrl.written_bytes().len(), 1);
            assert_eq!(
                sec.latch_own_cert_conflicted_if_generation(1, Some(&metrics)),
                Some(true)
            );
            ctrl.set_writable(true);
            task.await.unwrap();

            let mut expected =
                encode_proxy_protocol_header(ProxyProtocolVersion::V2, Some(peer), Some(local));
            expected.extend_from_slice(raw_prefix);
            assert_eq!(
                ctrl.written_bytes(),
                expected,
                "started stream (first byte written before revocation) must deliver full PROXY v2 + prefix"
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_fallback_total 1\n")
            );
            assert!(
                metrics.render().contains(
                    "uncrowned_king_server_stealth_own_cert_blocked_connections_total 0\n"
                )
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_sighup_outer_cancel_with_candidate_conflict_isolates_live_and_blocks_stale_bg_probe()
     {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::atomic::{AtomicU8, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";
        const CERT_A_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";
        const CERT_B_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICMwMwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAuKBNs9+IoCoWOzEtIxchltvGQ8oCFNCIhXtlQG/v9OvS68QKicm4M+mbrA5H
qHsK6IvD3CAu74+x86jY9b7y0ZdZNElXaBWTkzQuaXlUL8lBJULXJF9zWlnJqN1m
aLtX8dMiBC2hYrqwtMB+yBqDhCP8RpRnJrk1fTRajGVGgDpujGtEWlK+bfkiNZ0a
DrBhFKXvCx0Rn3W+9LJsiryzlSMNQQuJrQCaDvnrUTee87taEpvz9qoMtNxveMdg
RivSFJwY96mn9JfSwt8v87ACaAbAvEyIbSD0sb91UHQHv3/gkn1lh1ZokAZhM0gC
KGxSGPK4BJ4fn02HCURg49h1wwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAJIkPFZzDu4KoIFR1rj8KunOu52JYtSvwr81
uk8PRkTDIfyAyTdbtzwBSsjVclhh9l5jZJhHcZcAZMbyivPXBJ9RPjx7SfLqenUH
8n8OsAXpuwbwBGKSdq6YmwmZigOWEWyC/56cSVg2ue5xOZVHchnPa6l0YH7EF84G
61Xz2/8hSknQ+9XCw2ILt6kO97BZkPtAb+gycGAYEnKBzOrDFUJzMizIB0Hy/wUU
m2r9pq+0lgqXLwiHtrmVhmbbKLENsKnNo19AMe/9xuNSNJ9jpProyTw6oNJ4rPw8
rFZ3E7YizlDU+EfhVrh2tQNGXvz+wai/IeRmDKpWYDxQjdi02TQ=
-----END CERTIFICATE-----
";
        const KEY_B_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC4oE2z34igKhY7
MS0jFyGW28ZDygIU0IiFe2VAb+/069LrxAqJybgz6ZusDkeoewroi8PcIC7vj7Hz
qNj1vvLRl1k0SVdoFZOTNC5peVQvyUElQtckX3NaWcmo3WZou1fx0yIELaFiurC0
wH7IGoOEI/xGlGcmuTV9NFqMZUaAOm6Ma0RaUr5t+SI1nRoOsGEUpe8LHRGfdb70
smyKvLOVIw1BC4mtAJoO+etRN57zu1oSm/P2qgy03G94x2BGK9IUnBj3qaf0l9LC
3y/zsAJoBsC8TIhtIPSxv3VQdAe/f+CSfWWHVmiQBmEzSAIobFIY8rgEnh+fTYcJ
RGDj2HXDAgMBAAECggEAFjS9s81GhxEY1GzBQ4+0LAtqCNxCrNM6IGfrkTkFcP1u
RIozREhdXe0Smrqq9sI52Sd6Wr8KNikf27Eqyz/4v6nHAmlx2GSD9/gWPvxnWkoI
Cl3EN609WBglj6h1eVJTLRRaaos8dn4C4/KlLRc3S0zyumB+GaO8Ib+Kxokl1iU8
uv2Jlul1LjWf5zkik/OYmV6RmCXO7PBFoHyH54lTMV0dYeZ5rgdEJ0JC3tCkrSfG
+rrXesOVdGn4kiE1wywvdpVtjBKhcLcS6+QfuV4qiT/CBF78BI4LXpCX/6bIgCjS
Rz8lH0wInUGT+wcPvppHcBXiJOtuUS5qUkfqqfZ/9QKBgQDbVIsdw1Nctxq2I7v7
QNYeZ3K2JYJVeitr/HtmZhE9XWXbIEd/rFYn1FHafkNtg8MrX5o3SUe69kdW8MYI
aKxZ9Pg8+787X8Bwv9tgHCYZQwtqcCQZlYYhwPfHYdsj6c5FkpOkzAyEXpoaPIMD
uIIx8sv3N8ovuilcK8bGOb9EHQKBgQDXfmgtlxwWnz+GVRsEXXGqpx8WcrANwJru
Dh2U8UR4QfWViiRc/1osYvJvEeCsugS/I/e2CETW3icIIIpmUkEkNePupF5Awjo9
Ca/8KDcUy9r3EhrxQJnV/WYE3XCx2r/uCokbBQGiByoENDsamwsSewks49Xcncgg
pRICdwG7XwKBgQCA2mxYcfY5lAEHXHsFoxOoDRJhXCvz17BG4rAEepZKPOKoF5Cp
uy9qetwTxvYKEszIYIQTUuPnPOSweQd+zS/kMXzdJvE0Co7eLnjNP/xJ/w9n2rX6
qdOBZQKsihraQHPEf9ZpjM8VvRY/r6kwuGcUvRWDCa2o2G+QDM/ciPSLKQKBgGPl
gIvp6iZ+imdOmqiqXOAceyff4MdvSyMiPgpm0jPhd+Rr1rGZ2oaLFBHzOrE3xq2J
EfM74BWvhG6bDy2h4frUVKazYdIpd/AFxqRhTC+C1S4GIaFHLklqH9oPgYehfanv
DmINLxWatpqeT+vkhfx6NuWtdN3B8x1XCINGAfKHAoGAA/MXd33AqPfyRB9K/9Jn
Rf4+Ypn6Auxh5a7e927SKBZGVdtuMd3yzxgaU3HFBGKZdWAYbu6KMPPLk38SLSLd
5xRbr7QDtgEOBkulXlf++Mvv9FFZuTazhGMCMVBaFRR7bn3zomNqd7csctZ0CtAv
WSId85PMfyMOUHAhveYiR80=
-----END PRIVATE KEY-----
";
        const CERT_C_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICRAQwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAu3ipC5/F3Io5U9rfQQVL2ZAvzEZFKx8d5zjvLzSxIJ7VOMwXy264s7z/psbd
CUWLyzXO5HuuZL/QjTrlO/4fNqo2Ohpy88cO9XKLuh+ktz/jXpAH5oUfSSqTAKrz
hMH53TWEqRL2SSDybN55j2+Kvhq/E1OgFOGW8a1lGuCVDvWPB/EJl9ebgFLQz401
AvCiSU4Fr3Zx0Ec9dcoewyLazNFoFFOPW4Z/psXhkh79JQT354tRUxIfPIpjfMBC
323jyFP86RjjO54XRDaIgECqcKauP2dHEH7R/26xKfWty3K7LcFei930jUC88tzD
v1zNVgRyEmML57LQ+L9NS+UnLwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAIVsmto0WxZO7zieH7KTK7M5b4uD8xJpCQta
cVjw6B3S6ypT/cBl7Vp87SA6+Ybp4FWN23xQ5H9ncOIou7B+qWfzRbo5nof50miB
oHALMe1Ld6CNySU5gTfzb8hK046Ic9kZB9xa90dcaFKDXVYib9N3+3bcvTFX5v8V
16PpsO/ZeRwtaQZQ/HbzY/nrO4h1Pv7HwHNkIBEFKc2JsHg0dD6if/Rwyy0/CZ/6
xa4K/1Hu+sgg+hxZNw2U7oXSjrUGPinbxqRYIiG2rcQZ4hFByxwF9s1Cqe3ZFD+v
vgpqm99mK5k6IhcciaAnzimkZ9Q48ZhRGntdkaX+34CfVgV0flE=
-----END CERTIFICATE-----
";
        const KEY_C_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7eKkLn8XcijlT
2t9BBUvZkC/MRkUrHx3nOO8vNLEgntU4zBfLbrizvP+mxt0JRYvLNc7ke65kv9CN
OuU7/h82qjY6GnLzxw71cou6H6S3P+NekAfmhR9JKpMAqvOEwfndNYSpEvZJIPJs
3nmPb4q+Gr8TU6AU4ZbxrWUa4JUO9Y8H8QmX15uAUtDPjTUC8KJJTgWvdnHQRz11
yh7DItrM0WgUU49bhn+mxeGSHv0lBPfni1FTEh88imN8wELfbePIU/zpGOM7nhdE
NoiAQKpwpq4/Z0cQftH/brEp9a3LcrstwV6L3fSNQLzy3MO/XM1WBHISYwvnstD4
v01L5ScvAgMBAAECggEAB81YP7cZDXolM6O2yeZ2Byp0isxb4ZUMcgyRC8ZmHsTt
e80mql1Dy5swipjZJyMhU8Y8A49QLTo8bDxIwQvs8aH42scyBIpCyZ1ISmk5ujSq
+ksFQSdGK43di1gSBXLrOrUY/c5fuKBp5nUF2x3ZyNqlHCFNVsEivpEoVYuGOJaW
ai/vVSvmVzFeIzIW8Y0SjOymkGP1+WeyJqsVo0c5qJvKMOBgAQpf9IjYlPlF2+Vr
fi/7nNmwF/bFQ+vyjxMSJfBvLaZWeX+aW+p4WWHpbkS1VYJZJTn0mWQesNGr0ba/
zbbGPKP+QBs2IZvLYquWOOCPGT29KIcDIOYLXemJNQKBgQDk5yCd4OxW60CCs/J2
FeAhU6k675aZWwVdIEpiunfmtFmlwsu/XR1GiUgmeHRPYPd/f2PPPyuUTIcXy1od
MGdLIXlaLYuaNaIUr76+VFV1MWY8ZALzpHB10Zpzgmhs6X6oSW6T6SbPVaN8dUlt
+fCLodkWmcREW0evVNUyV2Q5PQKBgQDRqfS+BMzPQAQN8wlAZB929sBLMQTWr/M3
oqz+H5ULG0nVfzvMS1b3zEZj4BkSjeq0v34EjqPEdXIrGxxsQ3OLpsCgMMezYX1Q
Yx087YZrzx/RtqEJvGPJugibPMzgdBXQfX5kwoMQXwnfCPZ/Wp020c1oKS8YziaN
ihZJs2vw2wKBgQDQe/8GLTW1mQGhyhodGaGRWSy65DtrpC6HeoCl2aaZd0xroLeI
rVubwi/38iAlqHDkLHgQ7D1aDjXBI1MJYOvDz1JDI1aSdyUP6F435oILgpnWiVTy
6qQPe4BMkstf32+gAXn4uBPEJgEIu57MzygbVadvYVAU3nq1I/QmrNg5FQKBgQCY
cY2c99p+uln4VoSch/AEzIamZT7SZl5eTm6f2xDAYZf+nqM4+HKEe8eWaONyBTPp
Ne6Hm7rhZk+bnfu9kBGcMaOPFcit2a2G3HnuyflZu+Cz16khbhPUIeqODNgePul5
jTVwR6mKJsADpf2sPZNfv44tNPykeYe4k/V+ovFRzwKBgD4/DQEiRAwKi8zrAJk3
lZiPavn80Q3P2tX4SwUM5d7HkQ4H/OZuAV2axTGK/dF9/F9AaE+IlsDX6kRMWh9R
7T8fJTV8BqLRyv9e+FSVhQKu5Yl1M3yt8ToXyJNMxIUpEr+/dhW86LQ5ZKDJR7yV
6X4lp621nFoLqzNEB9kNaZYB
-----END PRIVATE KEY-----
";

        // Mock server phases for "localhost" live connections:
        //   0 = OLD_BG_PAUSE: first "localhost" parks until old_bg_release, then serves clean B
        //   1 = HANG_LIVE   : "localhost" hangs until stop_rx (while "cand.example" serves C)
        //   2 = SERVE_CLEAN : "localhost" immediately serves clean independent B
        const PHASE_OLD_BG_PAUSE: u8 = 0;
        const PHASE_HANG_LIVE: u8 = 1;
        const PHASE_SERVE_CLEAN: u8 = 2;

        let ca_der = CertificateDer::from_pem_slice(CA_PEM.as_bytes()).unwrap();
        let cert_a = CertificateDer::from_pem_slice(CERT_A_PEM.as_bytes()).unwrap();
        let cert_b = CertificateDer::from_pem_slice(CERT_B_PEM.as_bytes()).unwrap();
        let key_b = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY_B_PEM.as_bytes()).unwrap();
        let cert_c = CertificateDer::from_pem_slice(CERT_C_PEM.as_bytes()).unwrap();
        let key_c = rustls::pki_types::PrivateKeyDer::from_pem_slice(KEY_C_PEM.as_bytes()).unwrap();
        let fp_a = uk_stealth::extract_cert_pubkey_fingerprint(cert_a.as_ref()).unwrap();
        let fp_b = uk_stealth::extract_cert_pubkey_fingerprint(cert_b.as_ref()).unwrap();
        let fp_c = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();
        assert!(!fp_a.is_equivalent_ct(&fp_b) && !fp_a.is_equivalent_ct(&fp_c));

        let make_tls_cfg =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(cfg)
            };
        let tls_b = make_tls_cfg(cert_b, key_b);
        let tls_c = make_tls_cfg(cert_c, key_c);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let phase = Arc::new(AtomicU8::new(PHASE_OLD_BG_PAUSE));
        let (phase_tx, phase_rx) = watch::channel(PHASE_OLD_BG_PAUSE);
        let (old_bg_arrived_tx, mut old_bg_arrived_rx) = watch::channel(false);
        let (old_bg_release_tx, old_bg_release_rx) = watch::channel(false);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let fb_task = tokio::spawn({
            let phase = Arc::clone(&phase);
            let tls_b = Arc::clone(&tls_b);
            let tls_c = Arc::clone(&tls_c);
            let stop_rx_conn = stop_rx.clone();
            async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let phase = Arc::clone(&phase);
                            let mut phase_rx = phase_rx.clone();
                            let tls_b = Arc::clone(&tls_b);
                            let tls_c = Arc::clone(&tls_c);
                            let old_bg_arrived_tx = old_bg_arrived_tx.clone();
                            let mut old_bg_release_rx = old_bg_release_rx.clone();
                            let mut conn_stop = stop_rx_conn.clone();
                            conns.spawn(async move {
                                let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = accepted
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_owned();
                                if sni == "cand.example" {
                                    if let Ok(mut tls) = accepted.into_stream(tls_c).await {
                                        let _ = tls.flush().await;
                                        let mut buf = [0_u8; 32];
                                        let _ = time::timeout(
                                            Duration::from_millis(150),
                                            tls.read(&mut buf),
                                        )
                                        .await;
                                        let _ = tls.shutdown().await;
                                    }
                                    return;
                                }
                                // "localhost" handling driven by atomic phase.
                                if phase
                                    .compare_exchange(
                                        PHASE_OLD_BG_PAUSE,
                                        PHASE_HANG_LIVE,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    let _ = old_bg_arrived_tx.send(true);
                                    while !*old_bg_release_rx.borrow() {
                                        if old_bg_release_rx.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                    if let Ok(mut tls) = accepted.into_stream(tls_b).await {
                                        let _ = tls.flush().await;
                                        let _ = tls.shutdown().await;
                                    }
                                    return;
                                }
                                while phase.load(Ordering::Acquire) == PHASE_HANG_LIVE {
                                    tokio::select! {
                                        changed = conn_stop.changed() => {
                                            if changed.is_err() || *conn_stop.borrow() {
                                                return;
                                            }
                                        }
                                        changed = phase_rx.changed() => {
                                            if changed.is_err() {
                                                return;
                                            }
                                        }
                                    }
                                }
                                if let Ok(mut tls) = accepted.into_stream(tls_b).await {
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                let _ = stop_rx_conn.borrow();
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            }
        });

        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        assert_eq!(state.record_active_own_cert_pubkey(fp_a), Ok(true));

        let stealth_id = StealthIdentitySnapshot {
            short_ids: Arc::new(Vec::new()),
            certs: None,
            leaf_pubkey: Some(fp_a),
            signing_key: None,
            server_names: Arc::new(vec!["localhost".to_owned()]),
            fallback_limits: FallbackRelayLimits::default(),
            fallback_auth_policy: policy.clone(),
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(stealth_id),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let t_init = time::Instant::now();
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: fp_a,
                    verified_at: t_init,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        let pre_cancel_snap = security.authentication_snapshot();
        let pre_cancel_lease = OwnCertFallbackLease {
            generation: pre_cancel_snap.generation,
            issued_lease_version: pre_cancel_snap.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            own_cert_status: pre_cancel_snap.own_cert_status.clone(),
            expected_uk_pubkey: fp_a,
            sni: "localhost".to_owned(),
            evidence_ttl: Duration::from_secs(900),
            evidence_deadline: t_init + Duration::from_secs(900),
        };
        let ep_fb = SelectedFallbackEndpoint::Tcp(fb_addr);
        let (shut_tx, shut_rx) = watch::channel(false);

        // 1. Start an OLD background probe cycle BEFORE SIGHUP cancellation and pause it
        //    in-flight on the mock server (it already holds old_probe_seq & epoch_before=1).
        let old_bg_task = tokio::spawn({
            let st = Arc::clone(&state);
            let sec = security.clone();
            let met = Arc::clone(&metrics);
            let srx = shut_rx.clone();
            async move {
                st.run_own_cert_background_probe_cycle_for_test(&sec, &met, &srx)
                    .await
            }
        });
        time::timeout(Duration::from_secs(3), async {
            while !*old_bg_arrived_rx.borrow() {
                old_bg_arrived_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("old background probe must reach mock server");

        // 2. Run SIGHUP candidate probe: "cand.example" collides with fp_c immediately
        //    while live target "localhost" hangs in PHASE_HANG_LIVE. Cancel the probe
        //    immediately once the coordinator has consumed the candidate conflict!
        let (cand_consumed_tx, mut cand_consumed_rx) = watch::channel(false);
        state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
            if sni == "cand.example" {
                let _ = cand_consumed_tx.send(true);
            }
        })));
        let cand_names = ["cand.example".to_owned()];
        let mut sighup_fut = Box::pin(state.probe_candidate_own_cert(
            &security,
            &cand_names,
            Some(fp_a),
            Some(&policy),
            fp_c,
            &policy,
            &metrics,
        ));
        tokio::select! {
            _ = &mut sighup_fut => panic!("SIGHUP probe should still be awaiting hanging live target"),
            () = async {
                while !*cand_consumed_rx.borrow() {
                    cand_consumed_rx.changed().await.unwrap();
                }
            } => {}
        }
        // Drop the in-flight SIGHUP future (exact same drop semantics as outer RELOAD_TIMEOUT).
        drop(sighup_fut);
        state.set_stage1_consumed_hook_for_test(None);

        // 3. Assert synchronous conservative live isolation: Unknown (NOT fabricated Conflicted!),
        //    /readyz = 0, pre-cancel fallback lease revoked, and pending_live_reverify armed.
        assert_eq!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::Unknown,
            "outer cancel must isolate live generation conservatively to Unknown (never fabricating Conflicted)"
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 0\n")
        );
        assert_eq!(
            pre_cancel_lease
                .own_cert_status
                .verify_lease_at(time::Instant::now(), &pre_cancel_lease.spec(Some(&ep_fb))),
            OwnCertLeaseStatus::Revoked
        );
        assert!(state.has_pending_live_reverify(1));

        // 4. Switch mock to PHASE_SERVE_CLEAN so old_bg_task's Stage 2 RTT dials do not hang,
        //    then release the stale pre-cancellation background probe (which verifies clean B!).
        //    It MUST be fenced out by barrier_seq / epoch and MUST NOT restore readiness!
        phase.store(PHASE_SERVE_CLEAN, Ordering::Release);
        let _ = phase_tx.send(PHASE_SERVE_CLEAN);
        let _ = old_bg_release_tx.send(true);
        time::timeout(Duration::from_secs(3), old_bg_task)
            .await
            .expect("old background probe must complete cleanly")
            .unwrap();
        assert_eq!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::Unknown,
            "stale pre-cancellation background probe MUST be discarded and cannot overwrite Unknown isolation"
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
        assert!(state.has_pending_live_reverify(1));

        // 5. Spawn the REAL background probe loop even with an escalated 60s backoff ->
        //    it MUST immediately run a fresh independent verification cycle (zero backoff
        //    sleep) and restore VerifiedDistinct + ready=1!
        let probe_completed = state.probe_completed_notifier();
        let bg_loop = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(60)),
            )
            .expect("own_cert spawns background probe task");

        let recover_deadline = time::Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ) && metrics.render().contains("uncrowned_king_server_ready 1\n")
            {
                break;
            }
            let rem = recover_deadline.saturating_duration_since(time::Instant::now());
            assert!(
                !rem.is_zero(),
                "fresh independent background re-verification must restore readiness immediately without 60s backoff; status={:?}, metrics={}",
                security.own_cert_key_status(),
                metrics.render()
            );
            let _ = time::timeout(
                rem.min(Duration::from_millis(100)),
                probe_completed.notified(),
            )
            .await;
        }
        assert!(!state.has_pending_live_reverify(1));

        // 6. Also verify real outer `tokio::time::timeout` while the background loop is
        //    already running and sleeping: timeout isolates live gen -> live_reverify_rx
        //    wakes background loop immediately once backend responds cleanly -> recovers!
        phase.store(PHASE_HANG_LIVE, Ordering::Release);
        let _ = phase_tx.send(PHASE_HANG_LIVE);
        let timeout_res = time::timeout(
            Duration::from_millis(250),
            state.probe_candidate_own_cert(
                &security,
                &["cand.example".to_owned()],
                Some(fp_a),
                Some(&policy),
                fp_c,
                &policy,
                &metrics,
            ),
        )
        .await;
        assert!(
            timeout_res.is_err(),
            "outer timeout must fire while live target hangs"
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        phase.store(PHASE_SERVE_CLEAN, Ordering::Release);
        let _ = phase_tx.send(PHASE_SERVE_CLEAN);
        let recover_deadline2 = time::Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ) && metrics.render().contains("uncrowned_king_server_ready 1\n")
            {
                break;
            }
            let rem = recover_deadline2.saturating_duration_since(time::Instant::now());
            assert!(
                !rem.is_zero(),
                "running background probe task must wake via live_reverify_rx and recover after outer timeout; status={:?}",
                security.own_cert_key_status()
            );
            let _ = time::timeout(
                rem.min(Duration::from_millis(100)),
                probe_completed.notified(),
            )
            .await;
        }

        let _ = shut_tx.send(true);
        let _ = bg_loop.await;
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[tokio::test]
    async fn own_cert_conflicted_background_probe_escalates_backoff_up_to_six_hours() {
        let mut rng = rand::rngs::OsRng;
        let priv_key = uk_stealth::StealthPrivateKey::generate(&mut rng).unwrap();
        // Bind and drop an ephemeral loopback listener so probes receive an
        // immediate deterministic `ECONNREFUSED` without waiting for connect timeout.
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            closed_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_millis(200),
            Duration::from_secs(600),
            ProxyProtocolVersion::Disabled,
            16,
            Duration::from_secs(60),
            64,
        );
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shut_tx, shut_rx) = watch::channel(false);

        let snap = security.authentication_snapshot();
        let generation = snap.generation;
        let epoch_before = snap.own_cert_status.state().epoch;
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(generation, Some(&metrics)),
            Some(true)
        );
        metrics.record_stealth_own_cert_spki_conflict();
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);

        // 1. Direct `apply_own_cert_background_probe_outcome` calls while
        //    already Conflicted must escalate `retry_backoff` monotonically
        //    from 5s up to 6h (FLIGHT_PROBE_REFRESH_INTERVAL), never resetting
        //    back to 5s.
        let mut backoff: Option<Duration> = None;
        let expected_prefix = [
            Duration::from_secs(5),
            Duration::from_secs(10),
            Duration::from_secs(20),
            Duration::from_secs(40),
            Duration::from_secs(80),
        ];
        for expected in expected_prefix {
            let next = state.apply_own_cert_background_probe_outcome(
                &security,
                generation,
                epoch_before,
                1,
                None,
                OwnCertBackendOutcome::Unknown {
                    reason: "ignored while conflicted".to_owned(),
                },
                &metrics,
                &shut_rx,
                backoff,
            );
            assert_eq!(next, Some(expected));
            backoff = next;
        }

        // 2. Subsequent full `run_own_cert_background_probe_cycle` invocations
        //    must run through `apply_own_cert_background_probe_outcome`, keep
        //    escalating backoff monotonically up to 6h, preserve the `Conflicted`
        //    latch, and neither inflate `stealth_probe_failures_total` nor
        //    repeat-increment `own_cert_spki_conflicts_total`.
        while backoff != Some(FLIGHT_PROBE_REFRESH_INTERVAL) {
            let prev = backoff.unwrap();
            backoff = state
                .run_own_cert_background_probe_cycle(&security, &metrics, &shut_rx, backoff)
                .await;
            let cur = backoff.expect("conflicted generation retains backoff");
            assert!(
                cur > prev && cur <= FLIGHT_PROBE_REFRESH_INTERVAL,
                "expected monotonic backoff escalation: prev={prev:?}, cur={cur:?}"
            );
        }
        assert_eq!(
            state
                .run_own_cert_background_probe_cycle(&security, &metrics, &shut_rx, backoff)
                .await,
            Some(FLIGHT_PROBE_REFRESH_INTERVAL),
            "backoff must remain capped at 6h once saturated"
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        let rendered = metrics.render();
        assert!(
            rendered.contains("uncrowned_king_server_stealth_probe_failures_total 0\n"),
            "already-conflicted generation must not inflate probe failures: {rendered}"
        );
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
            "already-conflicted generation must not repeat-increment conflict counter: {rendered}"
        );
    }

    #[test]
    fn replay_retention_for_auth_skew_uses_twice_skew_plus_one() {
        assert_eq!(
            StealthState::replay_retention_for_auth_skew(0),
            Duration::from_secs(1)
        );
        assert_eq!(
            StealthState::replay_retention_for_auth_skew(20),
            Duration::from_secs(41)
        );
        assert_eq!(
            StealthState::replay_retention_for_auth_skew(30),
            Duration::from_secs(61)
        );
        assert_eq!(
            StealthState::replay_retention_for_auth_skew(300),
            Duration::from_secs(601)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_first_write_pending_upstream_respects_idle_timeout_before_long_ttl() {
        use std::task::{Context, Poll};

        struct AlwaysPendingWriter {
            pending_tx: Option<watch::Sender<bool>>,
            poll_writes: Arc<AtomicUsize>,
        }

        impl tokio::io::AsyncWrite for AlwaysPendingWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let _ = buf;
                self.poll_writes.fetch_add(1, AtomicOrdering::AcqRel);
                if let Some(tx) = self.pending_tx.take() {
                    let _ = tx.send(true);
                }
                Poll::Pending
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(300),
            ProxyProtocolVersion::Disabled,
            1,
            Duration::from_secs(300),
            1024,
        ));
        let uk_fp = test_fp(0x42);
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ep = SelectedFallbackEndpoint::Tcp(addr);
        let sec = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let t0 = time::Instant::now();
        sec.update_own_cert_status_if_generation_and_epoch_with_ready(
            1,
            0,
            OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: t0,
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            })),
            Some((&metrics, true)),
        )
        .unwrap();
        let snap = sec.authentication_snapshot();
        let lease = OwnCertFallbackLease {
            generation: snap.generation,
            issued_lease_version: snap.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            own_cert_status: snap.own_cert_status,
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: Duration::from_secs(300),
            evidence_deadline: t0 + Duration::from_secs(300),
        };

        // Part 1: Stalled upstream with short idle_timeout (80ms) and long TTL
        // (300s) must abort on `idle_timeout`, write 0 bytes, and release
        // `fallback_permits` far earlier than the 300s TTL.
        let permit = Arc::clone(&state.fallback_permits)
            .try_acquire_owned()
            .expect("single fallback permit available");
        assert_eq!(state.fallback_permits.available_permits(), 0);
        let (pending_tx, mut pending_rx) = watch::channel(false);
        let poll_writes = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let st = Arc::clone(&state);
            let lease = lease.clone();
            let ep = ep.clone();
            let sec = sec.clone();
            let metrics = Arc::clone(&metrics);
            let poll_writes = Arc::clone(&poll_writes);
            async move {
                let _permit = permit;
                let mut writer = AlwaysPendingWriter {
                    pending_tx: Some(pending_tx),
                    poll_writes,
                };
                let mut rev_rx = lease.own_cert_status.subscribe_revocation();
                let (_shut_tx, mut shut_rx) = watch::channel(false);
                st.write_first_prefix_chunk_with_lease(
                    &mut writer,
                    b"\x16\x03\x01\x00\x05hello",
                    &lease,
                    &ep,
                    &mut rev_rx,
                    Some(&sec),
                    &metrics,
                    Some(Duration::from_millis(80)),
                    &mut shut_rx,
                )
                .await
            }
        });

        while !*pending_rx.borrow() {
            pending_rx.changed().await.unwrap();
        }
        assert_eq!(state.fallback_permits.available_permits(), 0);

        let outcome = time::timeout(Duration::from_secs(5), task)
            .await
            .expect("idle_timeout must abort pending first write far before 300s TTL")
            .unwrap();
        assert!(
            matches!(outcome, FirstWriteOutcome::TimedOut),
            "expected TimedOut, got {outcome:?}"
        );
        assert!(poll_writes.load(AtomicOrdering::Acquire) >= 1);
        assert_eq!(state.fallback_permits.available_permits(), 1);
        assert!(matches!(
            sec.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_stealth_own_cert_blocked_connections_total 0\n")
        );

        // Part 2: When idle_timeout is None, the lease still enforces its
        // immutable `evidence_deadline` and blocks cleanly on expiry.
        let short_ttl = Duration::from_millis(80);
        let sec2 = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let t2 = time::Instant::now();
        sec2.update_own_cert_status_if_generation_and_epoch_with_ready(
            1,
            0,
            OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: t2,
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            })),
            Some((&metrics, true)),
        )
        .unwrap();
        let snap2 = sec2.authentication_snapshot();
        let short_lease = OwnCertFallbackLease {
            generation: snap2.generation,
            issued_lease_version: snap2.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            own_cert_status: snap2.own_cert_status,
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: short_ttl,
            evidence_deadline: t2 + short_ttl,
        };
        let (short_pending_tx, mut short_pending_rx) = watch::channel(false);
        let task2 = tokio::spawn({
            let st = Arc::clone(&state);
            let ep = ep.clone();
            let sec2 = sec2.clone();
            let metrics = Arc::clone(&metrics);
            async move {
                let mut writer = AlwaysPendingWriter {
                    pending_tx: Some(short_pending_tx),
                    poll_writes: Arc::new(AtomicUsize::new(0)),
                };
                let mut rev_rx = short_lease.own_cert_status.subscribe_revocation();
                let (_shut_tx, mut shut_rx) = watch::channel(false);
                st.write_first_prefix_chunk_with_lease(
                    &mut writer,
                    b"\x16\x03\x01\x00\x05hello",
                    &short_lease,
                    &ep,
                    &mut rev_rx,
                    Some(&sec2),
                    &metrics,
                    None,
                    &mut shut_rx,
                )
                .await
            }
        });
        while !*short_pending_rx.borrow() {
            short_pending_rx.changed().await.unwrap();
        }
        let outcome2 = time::timeout(Duration::from_secs(5), task2)
            .await
            .expect("evidence_deadline must still fire when idle_timeout is None")
            .unwrap();
        assert!(
            matches!(outcome2, FirstWriteOutcome::Blocked { .. }),
            "expected Blocked at evidence_deadline, got {outcome2:?}"
        );
    }

    const WILDCARD_TEST_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIBgDCCASagAwIBAgIUGgj5WYk9vnrVb6eGhwOJu+UbQz4wCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTVUsgV2lsZGNhcmQgVGVzdCBDQTAeFw0yNjExMjYwNTQxMDda
Fw00NjExMjEwNTQxMDdaMB4xHDAaBgNVBAMME1VLIFdpbGRjYXJkIFRlc3QgQ0Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQCjC6Op3jIfdeXwgF7EDj5QL3Xbf3l
+HvnxHoNQuZoyA/iZhRuehrjJ3HjWrn5zvtXpvgo20Vuip6EmrpIXhsWo0IwQDAd
BgNVHQ4EFgQUCHdQXLRz6+d1zCklrbIaa5F2vpwwDwYDVR0TAQH/BAUwAwEB/zAO
BgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIhAPDqYPb+1jR1/R7SkFrv
iYtrZzC/zKdmDYwGHnlPWBrzAiAeSOO5uVNlpq6whEiGoOJMYK48UyfQ3RwtZiys
AHxIAQ==
-----END CERTIFICATE-----
";

    const WILDCARD_TEST_CERT_B_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIBjTCCATKgAwIBAgIUJi4uv+XmzLhZV3SGMZDMUshwvIYwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTVUsgV2lsZGNhcmQgVGVzdCBDQTAeFw0yNjExMjYwNTQxMDda
Fw00NjExMjEwNTQxMDdaMBgxFjAUBgNVBAMMDSouZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATf3Wq1+lSpQqx+vxUcpapTY+fhhxeCZ41CzgyT
d+njLN0TRUKWgpXFDqd7xBai1qRJzPeU0n+cJEyGziczUgSUo1QwUjAJBgNVHRME
AjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAjBgNVHREEHDAa
gg0qLmV4YW1wbGUuY29tgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSQAwRgIhAL6A
ioykoNCgUWChNB/DyR7nPzM2fj3Ya20jGeoXGcC8AiEA3SKwL9txXpKqDqG++6DX
1wKFhk8yud5Q3pNEBn0s6KU=
-----END CERTIFICATE-----
";

    const WILDCARD_TEST_KEY_B_PEM: &str = r"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDgryz32Y0BP7RduIvM6I+B/Gbo6NY4B5w4moGxOkStioAoGCCqGSM49
AwEHoUQDQgAE391qtfpUqUKsfr8VHKWqU2Pn4YcXgmeNQs4Mk3fp4yzdE0VCloKV
xQ6ne8QWotakScz3lNJ/nCRMhs4nM1IElA==
-----END EC PRIVATE KEY-----
";

    const WILDCARD_TEST_CERT_C_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIBjDCCATKgAwIBAgIUJi4uv+XmzLhZV3SGMZDMUshwvIcwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTVUsgV2lsZGNhcmQgVGVzdCBDQTAeFw0yNjExMjYwNTQxMDda
Fw00NjExMjEwNTQxMDdaMBgxFjAUBgNVBAMMDSouZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATTXtEHdg8u8qBJbbOgzBHE2xZZKqnvkkCvTl3W
m2lhEvZgNeadn9DLgkN+vXl9NA6idgGFox2x9mNgP9H3HbQ2o1QwUjAJBgNVHRME
AjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAjBgNVHREEHDAa
gg0qLmV4YW1wbGUuY29tgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSAAwRQIgGWJp
NZUnCWKwAzsKyeOcSQ80T39HKLpJZ+o2GzJwVDgCIQC4ITUw+ha9UmISxg3IOpHh
fJcC/cZ/I8zNUtwe4TzfiA==
-----END CERTIFICATE-----
";

    const WILDCARD_TEST_KEY_C_PEM: &str = r"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIOMSEi/s9w5mL+Y18uXRoh2ibEo4fwtQ/8nK5b/OAcbYoAoGCCqGSM49
AwEHoUQDQgAE017RB3YPLvKgSW2zoMwRxNsWWSqp75JAr05d1ptpYRL2YDXmnZ/Q
y4JDfr15fTQOonYBhaMdsfZjYD/R9x20Ng==
-----END EC PRIVATE KEY-----
";

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_stage1_probe_pump_caps_in_flight_tasks_and_retained_shaping_sockets() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_b = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_b =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let fp_b = uk_stealth::extract_cert_pubkey_fingerprint(cert_b.as_ref()).unwrap();
        let fp_uk = test_fp(0x7a);
        assert!(!fp_uk.is_equivalent_ct(&fp_b));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_b], key_b)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));

        // Spawn two independent loopback TLS fallback endpoints (`2 × 12 = 24` Stage-1 probes).
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut endpoint_addrs = Vec::new();
        let mut server_tasks = Vec::new();
        for _ in 0..2 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            endpoint_addrs.push(listener.local_addr().unwrap());
            let acceptor = tls_acceptor.clone();
            let mut stop = stop_rx.clone();
            server_tasks.push(tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let acc = acceptor.clone();
                            conns.spawn(async move {
                                if let Ok(mut tls) = acc.accept(tcp).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 32];
                                    let _ = time::timeout(
                                        Duration::from_millis(50),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            }));
        }

        let server_names: Vec<String> = (0..12).map(|i| format!("sni-{i}.example.com")).collect();
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            endpoint_addrs[0].to_string(),
            "sni-0.example.com".to_owned(),
            &server_names,
            Duration::from_secs(2),
            Duration::from_secs(600),
            ProxyProtocolVersion::Disabled,
            16,
            Duration::from_secs(300),
            1024,
        ));
        state.set_own_cert_endpoints_override_for_test(Some(endpoint_addrs.clone()));

        // Track active & peak in-flight Stage-1 worker tasks via deterministic
        // barrier: release first batch only once FLIGHT_PROBE_CONCURRENCY tasks
        // are simultaneously running, then let all remaining pumped tasks flow.
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let total_executed = Arc::new(AtomicUsize::new(0));
        let (batch_full_tx, batch_full_rx) = watch::channel(false);
        let batch_full_tx = Arc::new(batch_full_tx);
        state.set_stage1_worker_hook_for_test(Some(Arc::new({
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let total_executed = Arc::clone(&total_executed);
            let batch_full_tx = Arc::clone(&batch_full_tx);
            let batch_full_rx = batch_full_rx.clone();
            move |_sni, _is_live| {
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                let total_executed = Arc::clone(&total_executed);
                let batch_full_tx = Arc::clone(&batch_full_tx);
                let mut rx = batch_full_rx.clone();
                Box::pin(async move {
                    let cur = in_flight.fetch_add(1, AtomicOrdering::AcqRel) + 1;
                    max_in_flight.fetch_max(cur, AtomicOrdering::AcqRel);
                    total_executed.fetch_add(1, AtomicOrdering::AcqRel);
                    if cur >= FLIGHT_PROBE_CONCURRENCY {
                        let _ = batch_full_tx.send(true);
                    }
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    // Yield once while all slots are occupied so any excess
                    // spawned tasks would immediately inflate `max_in_flight`.
                    tokio::task::yield_now().await;
                    in_flight.fetch_sub(1, AtomicOrdering::AcqRel);
                })
            }
        })));

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();

        let verdict = state
            .probe_startup_own_cert(&security, 1, fp_uk, &policy, &metrics)
            .await;
        assert_eq!(verdict, OwnCertProbeVerdict::VerifiedDistinct);
        assert_eq!(
            total_executed.load(AtomicOrdering::Acquire),
            24,
            "all 2 endpoints × 12 SNIs must complete Stage-1 identity verification"
        );
        assert_eq!(
            max_in_flight.load(AtomicOrdering::Acquire),
            FLIGHT_PROBE_CONCURRENCY,
            "in-flight Stage-1 worker tasks must be strictly bounded by FLIGHT_PROBE_CONCURRENCY"
        );
        assert_eq!(
            state.peak_retained_shaping_sessions_for_test(),
            MAX_RETAINED_SHAPING_SESSIONS,
            "retained Stage-2 shaping sockets must be capped at MAX_RETAINED_SHAPING_SESSIONS"
        );

        let _ = stop_tx.send(true);
        for task in server_tasks {
            let _ = task.await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_sighup_stage1_live_worker_panic_isolates_live_and_fences_stale_bg_probe() {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        const PHASE_OLD_BG_PAUSE: u8 = 0;
        const PHASE_SERVE_CLEAN: u8 = 1;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_b = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_b =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_c = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_c =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let fp_a = test_fp(0xaa);
        let fp_b = uk_stealth::extract_cert_pubkey_fingerprint(cert_b.as_ref()).unwrap();
        let fp_c = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();
        assert!(!fp_a.is_equivalent_ct(&fp_b) && !fp_a.is_equivalent_ct(&fp_c));
        assert!(!fp_b.is_equivalent_ct(&fp_c));

        let make_tls_cfg =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(cfg)
            };
        let tls_b = make_tls_cfg(cert_b, key_b);
        let tls_c = make_tls_cfg(cert_c, key_c);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let phase = Arc::new(AtomicU8::new(PHASE_OLD_BG_PAUSE));
        let (old_bg_arrived_tx, mut old_bg_arrived_rx) = watch::channel(false);
        let (old_bg_release_tx, old_bg_release_rx) = watch::channel(false);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let fb_task = tokio::spawn({
            let phase = Arc::clone(&phase);
            let tls_b = Arc::clone(&tls_b);
            let tls_c = Arc::clone(&tls_c);
            let stop_rx_conn = stop_rx.clone();
            async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let phase = Arc::clone(&phase);
                            let tls_b = Arc::clone(&tls_b);
                            let tls_c = Arc::clone(&tls_c);
                            let old_bg_arrived_tx = old_bg_arrived_tx.clone();
                            let mut old_bg_release_rx = old_bg_release_rx.clone();
                            let _conn_stop = stop_rx_conn.clone();
                            conns.spawn(async move {
                                let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = accepted
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_owned();
                                if sni == "cand.example.com" {
                                    if let Ok(mut tls) = accepted.into_stream(tls_c).await {
                                        let _ = tls.flush().await;
                                        let mut buf = [0_u8; 32];
                                        let _ = time::timeout(
                                            Duration::from_millis(50),
                                            tls.read(&mut buf),
                                        )
                                        .await;
                                        let _ = tls.shutdown().await;
                                    }
                                    return;
                                }
                                if phase
                                    .compare_exchange(
                                        PHASE_OLD_BG_PAUSE,
                                        PHASE_SERVE_CLEAN,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    let _ = old_bg_arrived_tx.send(true);
                                    while !*old_bg_release_rx.borrow() {
                                        if old_bg_release_rx.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                if let Ok(mut tls) = accepted.into_stream(tls_b).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 32];
                                    let _ = time::timeout(
                                        Duration::from_millis(50),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            }
        });

        let live_names = vec![
            "live1.example.com".to_owned(),
            "live2.example.com".to_owned(),
        ];
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            fb_addr.to_string(),
            "live1.example.com".to_owned(),
            &live_names,
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        ));
        assert_eq!(state.record_active_own_cert_pubkey(fp_a), Ok(true));

        let stealth_id = StealthIdentitySnapshot {
            short_ids: Arc::new(Vec::new()),
            certs: None,
            leaf_pubkey: Some(fp_a),
            signing_key: None,
            server_names: Arc::new(live_names.clone()),
            fallback_limits: FallbackRelayLimits::default(),
            fallback_auth_policy: policy.clone(),
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(stealth_id),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let t_init = time::Instant::now();
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: fp_a,
                    verified_at: t_init,
                    verified_snis: Arc::new(live_names),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        let pre_panic_snap = security.authentication_snapshot();
        let pre_panic_lease = OwnCertFallbackLease {
            generation: pre_panic_snap.generation,
            issued_lease_version: pre_panic_snap.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            own_cert_status: pre_panic_snap.own_cert_status.clone(),
            expected_uk_pubkey: fp_a,
            sni: "live1.example.com".to_owned(),
            evidence_ttl: Duration::from_secs(900),
            evidence_deadline: t_init + Duration::from_secs(900),
        };
        let ep_fb = SelectedFallbackEndpoint::Tcp(fb_addr);
        let (shut_tx, shut_rx) = watch::channel(false);

        // 1. Start an OLD background probe cycle BEFORE the SIGHUP worker panic
        //    and hold it on the mock server with its pre-panic probe_seq/epoch.
        let old_bg_task = tokio::spawn({
            let st = Arc::clone(&state);
            let sec = security.clone();
            let met = Arc::clone(&metrics);
            let srx = shut_rx.clone();
            async move {
                st.run_own_cert_background_probe_cycle_for_test(&sec, &met, &srx)
                    .await
            }
        });
        time::timeout(Duration::from_secs(3), async {
            while !*old_bg_arrived_rx.borrow() {
                old_bg_arrived_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("old background probe must reach mock server");

        // 2. Inject a REAL `panic!` inside the spawned Stage-1 live worker task
        //    for "live1.example.com" while "live2.example.com" has not finished
        //    yet, after "cand.example.com" candidate conflict is consumed.
        let (cand_consumed_tx, cand_consumed_rx) = watch::channel(false);
        let (panic_armed_tx, panic_armed_rx) = watch::channel(false);
        let panicked_once = Arc::new(AtomicBool::new(false));
        state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
            if sni == "cand.example.com" {
                let _ = cand_consumed_tx.send(true);
            }
        })));
        state.set_stage1_worker_hook_for_test(Some(Arc::new({
            let panicked_once = Arc::clone(&panicked_once);
            let panic_armed_tx = Arc::new(panic_armed_tx);
            move |sni, is_live| {
                let sni = sni.to_owned();
                let mut cand_rx = cand_consumed_rx.clone();
                let mut live2_rx = panic_armed_rx.clone();
                let panicked_once = Arc::clone(&panicked_once);
                let panic_armed_tx = Arc::clone(&panic_armed_tx);
                Box::pin(async move {
                    if is_live && sni == "live1.example.com" {
                        while !*cand_rx.borrow() {
                            if cand_rx.changed().await.is_err() {
                                break;
                            }
                        }
                        if !panicked_once.swap(true, Ordering::AcqRel) {
                            let _ = panic_armed_tx.send(true);
                            panic!("injected real Stage-1 live worker panic");
                        }
                    } else if is_live && sni == "live2.example.com" {
                        // Hold live2 until after live1 triggers its panic so the
                        // panic happens while another live worker is still unfinished.
                        while !*live2_rx.borrow() {
                            if live2_rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                })
            }
        })));

        let cand_names = ["cand.example.com".to_owned()];
        let err = state
            .probe_candidate_own_cert(
                &security,
                &cand_names,
                Some(fp_a),
                Some(&policy),
                fp_c,
                &policy,
                &metrics,
            )
            .await
            .err()
            .expect("candidate conflict must reject SIGHUP");
        assert!(err.contains("shares public key"), "{err}");
        assert!(
            panicked_once.load(Ordering::Acquire),
            "injected live worker panic must have executed"
        );
        state.set_stage1_worker_hook_for_test(None);
        state.set_stage1_consumed_hook_for_test(None);

        // 3. Verify `LiveVerificationCancelGuard` stayed armed across the real
        //    `JoinError` panic exit, synchronously downgraded live Gen 1 to
        //    `Unknown` (never fabricating `Conflicted`), cleared `/readyz`,
        //    revoked the pre-panic lease, and armed zero-backoff re-verification.
        assert_eq!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::Unknown,
            "live worker panic must isolate live generation to Unknown, never Conflicted"
        );
        let rendered = metrics.render();
        assert!(
            rendered.contains("uncrowned_king_server_ready 0\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 0\n"),
            "{rendered}"
        );
        assert_eq!(
            pre_panic_lease
                .own_cert_status
                .verify_lease_at(time::Instant::now(), &pre_panic_lease.spec(Some(&ep_fb))),
            OwnCertLeaseStatus::Revoked
        );
        assert!(state.has_pending_live_reverify(1));

        // 4. Release the stale pre-panic background probe returning clean B:
        //    `barrier_seq` advancement must fence it out so it cannot restore readiness.
        let _ = old_bg_release_tx.send(true);
        time::timeout(Duration::from_secs(3), old_bg_task)
            .await
            .expect("stale background probe must finish")
            .unwrap();
        assert_eq!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::Unknown,
            "stale pre-panic background probe must be fenced out by barrier_seq"
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
        assert!(state.has_pending_live_reverify(1));

        // 5. Spawn the background probe loop with an escalated 60s backoff: it
        //    must wake immediately with zero backoff sleep and restore readiness.
        let probe_completed = state.probe_completed_notifier();
        let bg_loop = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(60)),
            )
            .expect("own_cert spawns background probe task");

        let recover_deadline = time::Instant::now() + Duration::from_secs(3);
        loop {
            if matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ) && metrics.render().contains("uncrowned_king_server_ready 1\n")
            {
                break;
            }
            let rem = recover_deadline.saturating_duration_since(time::Instant::now());
            assert!(
                !rem.is_zero(),
                "zero-backoff independent re-verification must restore readiness after live worker panic; status={:?}",
                security.own_cert_key_status()
            );
            let _ = time::timeout(
                rem.min(Duration::from_millis(100)),
                probe_completed.notified(),
            )
            .await;
        }
        assert!(!state.has_pending_live_reverify(1));

        let _ = shut_tx.send(true);
        let _ = bg_loop.await;
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_first_write_zero_idle_timeout_disables_timeout_and_preserves_evidence_deadline()
     {
        use std::task::{Context, Poll};
        use tokio::io::AsyncReadExt as _;

        struct AlwaysPendingWriter {
            pending_tx: Option<watch::Sender<bool>>,
            poll_writes: Arc<AtomicUsize>,
        }

        impl tokio::io::AsyncWrite for AlwaysPendingWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let _ = buf;
                self.poll_writes.fetch_add(1, AtomicOrdering::AcqRel);
                if let Some(tx) = self.pending_tx.take() {
                    let _ = tx.send(true);
                }
                Poll::Pending
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(300),
            ProxyProtocolVersion::Disabled,
            2,
            Duration::from_secs(300),
            1024,
        ));
        let uk_fp = test_fp(0x55);
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ep = SelectedFallbackEndpoint::Tcp(addr);
        let metrics = Arc::new(ServerMetrics::default());

        // Case (a): `idle_timeout == Some(Duration::ZERO)` disables idle timeout
        // so an immediately writable upstream returns `Written(n)` instead of
        // spuriously firing `TimedOut` in the biased `select!`.
        let sec_a = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let t_a = time::Instant::now();
        sec_a
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t_a,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        let snap_a = sec_a.authentication_snapshot();
        let lease_a = OwnCertFallbackLease {
            generation: snap_a.generation,
            issued_lease_version: snap_a.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            own_cert_status: snap_a.own_cert_status,
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: Duration::from_secs(300),
            evidence_deadline: t_a + Duration::from_secs(300),
        };
        let (mut upstream_w, mut upstream_r) = tokio::io::duplex(256);
        let mut rev_rx_a = lease_a.own_cert_status.subscribe_revocation();
        let (_shut_tx_a, mut shut_rx_a) = watch::channel(false);
        let payload = b"\x16\x03\x01\x00\x05hello";
        let outcome_a = state
            .write_first_prefix_chunk_with_lease(
                &mut upstream_w,
                payload,
                &lease_a,
                &ep,
                &mut rev_rx_a,
                Some(&sec_a),
                &metrics,
                Some(Duration::ZERO),
                &mut shut_rx_a,
            )
            .await;
        let written_n = match outcome_a {
            FirstWriteOutcome::Written(n) => n,
            other => panic!("idle_timeout=Some(0) must write immediately, got {other:?}"),
        };
        assert!(written_n >= 1 && written_n <= payload.len());
        let mut received = vec![0_u8; written_n];
        upstream_r.read_exact(&mut received).await.unwrap();
        assert_eq!(received.as_slice(), &payload[..written_n]);

        // Case (b): `idle_timeout == Some(Duration::ZERO)` with a permanently
        // pending upstream must NOT return `TimedOut`; it enters `poll_write`
        // and waits until `evidence_deadline` expires with `Blocked`.
        let short_ttl = Duration::from_millis(80);
        let sec_b = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let t_b = time::Instant::now();
        sec_b
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: uk_fp,
                    verified_at: t_b,
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        let snap_b = sec_b.authentication_snapshot();
        let lease_b = OwnCertFallbackLease {
            generation: snap_b.generation,
            issued_lease_version: snap_b.own_cert_status.state().lease_version,
            endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
            own_cert_status: snap_b.own_cert_status,
            expected_uk_pubkey: uk_fp,
            sni: "localhost".to_owned(),
            evidence_ttl: short_ttl,
            evidence_deadline: t_b + short_ttl,
        };
        let (pending_tx, mut pending_rx) = watch::channel(false);
        let poll_writes = Arc::new(AtomicUsize::new(0));
        let task_b = tokio::spawn({
            let st = Arc::clone(&state);
            let ep = ep.clone();
            let sec_b = sec_b.clone();
            let metrics = Arc::clone(&metrics);
            let poll_writes = Arc::clone(&poll_writes);
            async move {
                let mut writer = AlwaysPendingWriter {
                    pending_tx: Some(pending_tx),
                    poll_writes,
                };
                let mut rev_rx = lease_b.own_cert_status.subscribe_revocation();
                let (_shut_tx, mut shut_rx) = watch::channel(false);
                st.write_first_prefix_chunk_with_lease(
                    &mut writer,
                    payload,
                    &lease_b,
                    &ep,
                    &mut rev_rx,
                    Some(&sec_b),
                    &metrics,
                    Some(Duration::ZERO),
                    &mut shut_rx,
                )
                .await
            }
        });
        while !*pending_rx.borrow() {
            pending_rx.changed().await.unwrap();
        }
        assert!(poll_writes.load(AtomicOrdering::Acquire) >= 1);
        let outcome_b = time::timeout(Duration::from_secs(5), task_b)
            .await
            .expect("evidence_deadline must fire when idle_timeout is Some(Duration::ZERO)")
            .unwrap();
        assert!(
            matches!(outcome_b, FirstWriteOutcome::Blocked { .. }),
            "expected Blocked at evidence_deadline, got {outcome_b:?}"
        );
    }

    #[tokio::test]
    async fn fallback_dns_resolver_coalesces_concurrent_lookups_and_retains_permit_across_timeout()
    {
        let resolver = Arc::new(FallbackDnsResolver::new(2));
        let expected_addr: SocketAddr = "203.0.113.10:443".parse().unwrap();

        // 1. Single-flight coalescing: 8 concurrent callers for the same
        //    (host, port) key execute the underlying blocking lookup once.
        let calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, mut entered_rx) = watch::channel(false);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(Some(release_rx)));
        let entered_tx = Arc::new(entered_tx);

        let mut join_set = JoinSet::new();
        for _ in 0..8 {
            let resolver = Arc::clone(&resolver);
            let calls = Arc::clone(&calls);
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            join_set.spawn(async move {
                resolver
                    .resolve_with_lookup(
                        "Decoy.Example:443",
                        Duration::from_secs(3),
                        move |_dest| {
                            calls.fetch_add(1, AtomicOrdering::AcqRel);
                            let _ = entered_tx.send(true);
                            if let Some(rx) = release_rx.lock().unwrap().take() {
                                let _ = rx.recv();
                            }
                            Ok(vec![expected_addr])
                        },
                    )
                    .await
            });
        }
        while !*entered_rx.borrow() {
            entered_rx.changed().await.unwrap();
        }
        // Let all 7 peer tasks register on the in-flight watch channel before releasing.
        tokio::task::yield_now().await;
        let _ = release_tx.send(());

        let mut results = Vec::new();
        while let Some(res) = join_set.join_next().await {
            results.push(res.unwrap().unwrap());
        }
        assert_eq!(results.len(), 8);
        for addrs in results {
            assert_eq!(addrs, vec![expected_addr]);
        }
        assert_eq!(
            calls.load(AtomicOrdering::Acquire),
            1,
            "concurrent lookups for identical fallback_dest must coalesce into one blocking lookup"
        );

        // 2. Permit retention across caller timeout: with capacity 1, when
        //    caller #1 times out while getaddrinfo is blocked, the semaphore
        //    permit stays inside spawn_blocking until the lookup finishes,
        //    preventing a second distinct host from launching concurrently.
        let bounded = Arc::new(FallbackDnsResolver::new(1));
        let (b1_entered_tx, mut b1_entered_rx) = watch::channel(false);
        let (b1_release_tx, b1_release_rx) = std::sync::mpsc::channel::<()>();
        let err1 = bounded
            .resolve_with_lookup(
                "slow-host.example:443",
                Duration::from_millis(60),
                move |_| {
                    let _ = b1_entered_tx.send(true);
                    let _ = b1_release_rx.recv();
                    Ok(vec![expected_addr])
                },
            )
            .await
            .unwrap_err();
        assert!(err1.contains("timed out"), "{err1}");
        while !*b1_entered_rx.borrow() {
            b1_entered_rx.changed().await.unwrap();
        }

        let host2_calls = Arc::new(AtomicUsize::new(0));
        let host2_calls_inner = Arc::clone(&host2_calls);
        let err2 = bounded
            .resolve_with_lookup(
                "other-host.example:443",
                Duration::from_millis(60),
                move |_| {
                    host2_calls_inner.fetch_add(1, AtomicOrdering::AcqRel);
                    Ok(vec![expected_addr])
                },
            )
            .await
            .unwrap_err();
        assert!(err2.contains("timed out"), "{err2}");
        assert_eq!(
            host2_calls.load(AtomicOrdering::Acquire),
            0,
            "permit must stay held inside spawn_blocking until stalled lookup exits"
        );

        // Release blocked lookup #1 -> permit drops -> subsequent lookup runs cleanly.
        let _ = b1_release_tx.send(());
        let ok_addrs = bounded
            .resolve_with_lookup(
                "fresh-host.example:443",
                Duration::from_secs(3),
                move |_| Ok(vec![expected_addr]),
            )
            .await
            .unwrap();
        assert_eq!(ok_addrs, vec![expected_addr]);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_over_8_snis_out_of_order_preserves_default_and_samples_remaining_snis() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_b = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_b =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_c = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let fp_uk = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_b], key_b)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        // Disable TLS 1.3 post-handshake NewSessionTickets AND keep connections
        // open until client EOF, matching a long-lived 0-post-CF-NST decoy
        // (e.g. Go crypto/tls or `ssl_session_tickets off` Nginx) so Stage 2A
        // must divide its post-handshake window and never starve Stage 2B.
        srv_cfg.send_tls13_tickets = 0;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acceptor = acceptor.clone();
                        let mut conn_stop = stop_rx.clone();
                        conns.spawn(async move {
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                loop {
                                    tokio::select! {
                                        read = tls.read(&mut buf) => {
                                            match read {
                                                Ok(0) | Err(_) => break,
                                                Ok(_) => {}
                                            }
                                        }
                                        _ = conn_stop.changed() => {
                                            if *conn_stop.borrow() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let server_names: Vec<String> = (0..10).map(|i| format!("sni-{i}.example.com")).collect();
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            addr.to_string(),
            "sni-0.example.com".to_owned(),
            &server_names,
            Duration::from_secs(2),
            Duration::from_secs(600),
            ProxyProtocolVersion::Disabled,
            16,
            Duration::from_secs(300),
            1024,
        ));

        // Force out-of-order completion: block `sni-0.example.com` (default_key &
        // candidate_names[0]) behind a deterministic watch barrier until all 9
        // other SNIs (`sni-1..=sni-9`) have completed Stage 1, filling all 8
        // retention slots before `sni-0` arrives.
        let non_default_done = Arc::new(AtomicUsize::new(0));
        let (release_default_tx, release_default_rx) = watch::channel(false);
        let release_default_tx = Arc::new(release_default_tx);
        state.set_stage1_worker_hook_for_test(Some(Arc::new({
            let release_default_rx = release_default_rx.clone();
            move |sni, _is_live| {
                let is_default = sni == "sni-0.example.com";
                let mut rx = release_default_rx.clone();
                Box::pin(async move {
                    if is_default {
                        while !*rx.borrow() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                })
            }
        })));
        state.set_stage1_consumed_hook_for_test(Some(Arc::new({
            let non_default_done = Arc::clone(&non_default_done);
            let release_default_tx = Arc::clone(&release_default_tx);
            move |sni, _ts| {
                if sni != "sni-0.example.com"
                    && non_default_done.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 9
                {
                    let _ = release_default_tx.send(true);
                }
            }
        })));

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();

        let verdict = state
            .probe_startup_own_cert(&security, 1, fp_uk, &policy, &metrics)
            .await;
        assert_eq!(verdict, OwnCertProbeVerdict::VerifiedDistinct);
        assert_eq!(
            state.peak_retained_shaping_sessions_for_test(),
            MAX_RETAINED_SHAPING_SESSIONS,
            "priority eviction must preserve the 8-slot retained Stage-1 cap"
        );
        assert!(
            state.has_cached_profile_for_sni("sni-0.example.com"),
            "default SNI finishing out-of-order after 8 slots filled must be retained and measured"
        );
        let default_profile = state.fallback_profile();
        assert!(
            default_profile.cipher_suite.is_some()
                && !default_profile.flight_record_lens.is_empty(),
            "default_profile must contain measured fallback TLS flight data, got {default_profile:?}"
        );
        for sni in &server_names {
            assert!(
                state.has_cached_profile_for_sni(sni),
                "Stage 2B must incrementally sample overflow SNI {sni} beyond 8-slot Stage-1 cap"
            );
        }

        let _ = stop_tx.send(true);
        let _ = server_task.await;
    }

    #[test]
    fn client_hello_preread_jitter_and_idle_timeout_deduction_bounds() {
        let mut rng = StdRng::seed_from_u64(0x5eed_cafe);
        assert_eq!(
            compute_client_hello_preread_timeout(Duration::ZERO, &mut rng),
            Duration::ZERO
        );

        // handshake_timeout >= 5s -> [2.5s ..= 4.5s]
        let mut min_seen = Duration::MAX;
        let mut max_seen = Duration::ZERO;
        for _ in 0..64 {
            let d = compute_client_hello_preread_timeout(Duration::from_secs(10), &mut rng);
            assert!(
                d >= Duration::from_millis(2500) && d <= Duration::from_millis(4500),
                "unexpected >=5s preread timeout: {d:?}"
            );
            min_seen = min_seen.min(d);
            max_seen = max_seen.max(d);
        }
        assert!(
            max_seen > min_seen,
            "preread timeout must vary across CSPRNG samples"
        );

        // handshake_timeout = 5s -> [2.5s ..= 4.5s] (holds pre_auth_guard well past 0.5s)
        for _ in 0..32 {
            let d = compute_client_hello_preread_timeout(Duration::from_secs(5), &mut rng);
            assert!(
                d >= Duration::from_millis(2500) && d <= Duration::from_millis(4500),
                "unexpected 5s preread timeout: {d:?}"
            );
        }

        // handshake_timeout = 1s -> proportional [550ms ..= 950ms]
        for _ in 0..32 {
            let d = compute_client_hello_preread_timeout(Duration::from_secs(1), &mut rng);
            assert!(
                d >= Duration::from_millis(550) && d <= Duration::from_millis(950),
                "unexpected 1s preread timeout: {d:?}"
            );
        }

        // Very short remaining budget (50ms) stays clamped <= remaining
        let d_short = compute_client_hello_preread_timeout(Duration::from_millis(50), &mut rng);
        assert_eq!(d_short, Duration::from_millis(50));

        // Idle timeout deduction:
        assert_eq!(
            adjust_fallback_idle_timeout(None, Duration::from_secs(3)),
            None
        );
        assert_eq!(
            adjust_fallback_idle_timeout(Some(Duration::ZERO), Duration::from_secs(3)),
            Some(Duration::ZERO)
        );
        assert_eq!(
            adjust_fallback_idle_timeout(
                Some(Duration::from_secs(60)),
                Duration::from_millis(3250)
            ),
            Some(Duration::from_millis(56_750))
        );
        // Never turn a positive timeout into Duration::ZERO (which disables watchdog)
        assert_eq!(
            adjust_fallback_idle_timeout(Some(Duration::from_secs(2)), Duration::from_secs(5)),
            Some(Duration::from_millis(1))
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_stage2b_detects_mid_probe_uk_key_rotation_and_latches_conflicted() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        #[derive(Debug)]
        struct SwappableCertResolver(Arc<RwLock<Arc<rustls::sign::CertifiedKey>>>);

        impl rustls::server::ResolvesServerCert for SwappableCertResolver {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(
                    self.0
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone(),
                )
            }
        }

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_b = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_b =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_c = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_c =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let fp_uk = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();

        let ck_b = Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert_b],
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_b).unwrap(),
        ));
        let ck_c = Arc::new(rustls::sign::CertifiedKey::new(
            vec![cert_c],
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_c).unwrap(),
        ));
        let active_cert = Arc::new(RwLock::new(ck_b));

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SwappableCertResolver(Arc::clone(&active_cert))));
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        srv_cfg.send_tls13_tickets = 0;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acceptor = acceptor.clone();
                        conns.spawn(async move {
                            if let Ok(mut tls) = acceptor.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(50),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let server_names: Vec<String> = (0..10).map(|i| format!("sni-{i}.example.com")).collect();
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            addr.to_string(),
            "sni-0.example.com".to_owned(),
            &server_names,
            Duration::from_secs(2),
            Duration::from_secs(600),
            ProxyProtocolVersion::Disabled,
            16,
            Duration::from_secs(300),
            1024,
        ));

        // Flip fallback cert to UK's own cert C immediately after the 10th
        // (final) Stage-1 target completes, so Stage 1 passes cleanly with B
        // and Stage 2B observes UK's key C on overflow SNIs.
        let stage1_done = Arc::new(AtomicUsize::new(0));
        state.set_stage1_consumed_hook_for_test(Some(Arc::new({
            let stage1_done = Arc::clone(&stage1_done);
            let active_cert = Arc::clone(&active_cert);
            move |_sni, _ts| {
                if stage1_done.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 10 {
                    *active_cert
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&ck_c);
                }
            }
        })));

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();

        let verdict = state
            .probe_startup_own_cert(&security, 1, fp_uk, &policy, &metrics)
            .await;
        assert!(
            matches!(verdict, OwnCertProbeVerdict::Conflicted { .. }),
            "Stage 2B observing UK key rotation must fail-closed with Conflicted, got {verdict:?}"
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(
            metrics
                .render()
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
            "{}",
            metrics.render()
        );

        let _ = stop_tx.send(true);
        let _ = server_task.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn zero_byte_preread_timeout_closes_cleanly_in_all_modes_and_partial_ch_deducts_idle_budget()
     {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut rng = rand::rngs::OsRng;
        let auth_snapshot = AuthenticationSnapshot {
            generation: 1,
            tls_acceptor: None,
            credentials: Arc::new(Vec::new()),
            stealth: Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: None,
                leaf_pubkey: None,
                signing_key: None,
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: FallbackAuthPolicy::default(),
            }),
            own_cert_status: OwnCertStatusHandle::default(),
            auth_skew: Duration::from_secs(30),
        };
        let metrics = Arc::new(ServerMetrics::default());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. All three modes (Reality, PinnedSelfSigned, OwnCert) must return
        //    `Closed` on 0-byte pre-read timeout (0 connections/bytes to
        //    fallback_dest) within the jittered pre-read window (< handshake_timeout).
        for mode in [
            StealthServerMode::Reality,
            StealthServerMode::PinnedSelfSigned,
            StealthServerMode::OwnCert,
        ] {
            let state = StealthState::new(
                mode,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                "127.0.0.1:443".to_owned(),
                "localhost".to_owned(),
                &["localhost".to_owned()],
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::Disabled,
                4,
                Duration::from_secs(300),
                1024,
            );
            let own_cert_snap = (mode == StealthServerMode::OwnCert).then(|| {
                let uk_fp = test_fp(0x77);
                AuthenticationSnapshot {
                    generation: 1,
                    tls_acceptor: None,
                    credentials: Arc::new(Vec::new()),
                    stealth: Some(StealthIdentitySnapshot {
                        short_ids: Arc::new(Vec::new()),
                        certs: None,
                        leaf_pubkey: Some(uk_fp),
                        signing_key: None,
                        server_names: Arc::new(vec!["localhost".to_owned()]),
                        fallback_limits: FallbackRelayLimits::default(),
                        fallback_auth_policy: FallbackAuthPolicy::default(),
                    }),
                    own_cert_status: OwnCertStatusHandle::new(OwnCertKeyStatus::VerifiedDistinct(
                        Arc::new(OwnCertAuthorization {
                            uk_pubkey: uk_fp,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(vec!["localhost".to_owned()]),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr]),
                        }),
                    )),
                    auth_skew: Duration::from_secs(30),
                }
            });
            let snap = own_cert_snap.as_ref().unwrap_or(&auth_snapshot);

            let _idle_client = TcpStream::connect(addr).await.unwrap();
            let (srv, _) = listener.accept().await.unwrap();
            let t0 = time::Instant::now();
            let hs_timeout = Duration::from_millis(300);
            let res = state
                .admit_or_fallback(srv, snap, Some(t0 + hs_timeout), None, &metrics)
                .await
                .unwrap();
            let elapsed = t0.elapsed();
            assert!(
                matches!(res, StealthAdmission::Closed),
                "{mode:?} 0-byte timeout must return Closed with 0 fallback dials"
            );
            assert!(
                elapsed >= Duration::from_millis(140)
                    && elapsed < hs_timeout + Duration::from_millis(150),
                "{mode:?} 0-byte timeout should fall within jittered [55%..=95%] window: {elapsed:?}"
            );
        }

        // 2. Clean 0-byte EOF before timeout also returns Closed immediately.
        let reality_state = StealthState::new(
            StealthServerMode::Reality,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        );
        let eof_client = TcpStream::connect(addr).await.unwrap();
        let (srv_eof, _) = listener.accept().await.unwrap();
        drop(eof_client);
        let res_eof = reality_state
            .admit_or_fallback(
                srv_eof,
                &auth_snapshot,
                Some(time::Instant::now() + Duration::from_secs(5)),
                None,
                &metrics,
            )
            .await
            .unwrap();
        assert!(matches!(res_eof, StealthAdmission::Closed));

        // 3. Non-empty truncated TLS ClientHello prefix hitting jittered pre-read
        //    timeout forwards ALL raw_wire bytes to fallback_dest and deducts
        //    `preread_elapsed` from `fallback_idle_timeout`.
        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        let partial_ch = b"\x16\x03\x01\x01\x00\x01\x00\x00\xfc\x03\x03partial-prefix";
        let decoy_task = tokio::spawn(async move {
            let (mut sock, _) = decoy_listener.accept().await.unwrap();
            let mut rx = vec![0_u8; partial_ch.len()];
            sock.read_exact(&mut rx).await.unwrap();
            assert_eq!(rx.as_slice(), partial_ch);
            // Hold open until relay's deducted idle timeout closes it.
            let mut rest = Vec::new();
            let _ = sock.read_to_end(&mut rest).await;
        });

        let fb_state = StealthState::new(
            StealthServerMode::Reality,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            decoy_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        );
        let mut client_partial = TcpStream::connect(addr).await.unwrap();
        let (srv_partial, peer_partial) = listener.accept().await.unwrap();
        client_partial.write_all(partial_ch).await.unwrap();
        let res_partial = fb_state
            .admit_or_fallback(
                srv_partial,
                &auth_snapshot,
                Some(time::Instant::now() + Duration::from_millis(260)),
                None,
                &metrics,
            )
            .await
            .unwrap();
        let StealthAdmission::Fallback(fb) = res_partial else {
            panic!("expected non-empty truncated ClientHello timeout to fall back");
        };
        assert_eq!(fb.raw_wire.as_ref(), partial_ch);
        assert!(
            fb.preread_elapsed >= Duration::from_millis(120),
            "expected non-zero preread_elapsed for truncated CH timeout, got {:?}",
            fb.preread_elapsed
        );
        // Configured idle_timeout = 350ms minus >=120ms preread_elapsed ->
        // must finish well before a fresh un-deducted 350ms + margin.
        let (_shut_tx, shut_rx) = watch::channel(false);
        let relay_t0 = time::Instant::now();
        fb_state
            .relay_fallback(
                fb,
                FallbackRelayLimits {
                    idle_timeout: Some(Duration::from_millis(350)),
                    upload: None,
                    download: None,
                },
                peer_partial,
                None,
                &metrics,
                true,
                shut_rx,
            )
            .await;
        let relay_elapsed = relay_t0.elapsed();
        decoy_task.await.unwrap();
        assert!(
            relay_elapsed < Duration::from_millis(330),
            "relay_fallback must deduct preread_elapsed from fallback_idle_timeout (elapsed={relay_elapsed:?})"
        );
    }

    #[tokio::test]
    async fn blind_rs_01_resolve_and_probe_fail_fast_on_dns_failure_without_implicit_fanout() {
        let mut rng = rand::rngs::OsRng;

        // 1. UDS fallback_dest resolves to ResolvedFallbackTarget::Unix.
        let uds_state = StealthState::new(
            StealthServerMode::Reality,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "unix:/tmp/uk-blind-rs-01-test.sock".to_owned(),
            "decoy.example".to_owned(),
            &["decoy.example".to_owned()],
            Duration::from_millis(250),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        );
        assert_eq!(
            uds_state.resolve_fallback_addr().await,
            Some((ResolvedFallbackTarget::Unix, false))
        );

        // 2. Bare IP fallback_dest resolves to ResolvedFallbackTarget::Tcp(addr).
        let bare_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let ip_state = StealthState::new(
            StealthServerMode::PinnedSelfSigned,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            bare_addr.to_string(),
            "decoy.example".to_owned(),
            &["decoy.example".to_owned()],
            Duration::from_millis(250),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        );
        assert_eq!(
            ip_state.resolve_fallback_addr().await,
            Some((ResolvedFallbackTarget::Tcp(bare_addr), false))
        );

        // 3. Unresolvable DNS fallback_dest returns None and probe_targets_with_failover
        //    fails fast across all targets without falling back to implicit lookup_host.
        let server_names: Vec<String> = (0..12)
            .map(|i| format!("sni-{i}.nonexistent.invalid"))
            .collect();
        let dns_fail_state = StealthState::new(
            StealthServerMode::Reality,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "definitely-nonexistent-host.invalid:443".to_owned(),
            "decoy.example".to_owned(),
            &server_names,
            Duration::from_millis(250),
            Duration::from_secs(900),
            ProxyProtocolVersion::Disabled,
            4,
            Duration::from_secs(300),
            1024,
        );
        assert_eq!(dns_fail_state.resolve_fallback_addr().await, None);

        let targets = dns_fail_state.build_probe_targets();
        assert_eq!(targets.len(), server_names.len() + 1);
        let outcomes = dns_fail_state.probe_targets_with_failover(&targets).await;
        assert_eq!(outcomes.len(), targets.len());
        assert!(
            outcomes.iter().all(|(_, _, prof)| prof.is_none()),
            "DNS resolution failure must fail closed with all-None outcomes"
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c5_03_live_conflicted_barrier_fences_in_flight_key_rotation_sighup() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);
        let k3 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k3.as_ref()).unwrap();
        assert!(!k1.is_equivalent_ct(&k3));
        assert!(!k1.is_equivalent_ct(&k2));
        assert!(!k2.is_equivalent_ct(&k3));

        let make_acceptor =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                TlsAcceptor::from(Arc::new(tls_cfg))
            };

        let acceptor_k3 = make_acceptor(cert_k3, key_k3);
        let acceptor_k1 = make_acceptor(cert_k1.clone(), key_k1.clone_key());
        let active_acceptor = Arc::new(std::sync::Mutex::new(acceptor_k3.clone()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let active_acceptor_srv = Arc::clone(&active_acceptor);
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        let acc = active_acceptor_srv
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(200),
                                    tls.read(&mut buf),
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        let mut rng = rand::rngs::OsRng;
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1])),
                leaf_pubkey: Some(k1),
                signing_key: Some(signing_k1),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            }),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        // Seed G1 (K1) as VerifiedDistinct and ready.
        let gen1 = security.generation();
        {
            let mut coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
            let init_seq = coordinator.allocate_probe_seq();
            coordinator.last_applied_probe_seq = init_seq;
        }
        let baseline_auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        security
            .update_own_cert_status_if_generation_and_epoch(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(baseline_auth)),
            )
            .unwrap();
        metrics.set_ready(true);

        // 1. Concurrent K1 -> K2 SIGHUP probes fallback while it still serves clean K3.
        let in_flight_reload = state
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(k1),
                Some(&policy),
                k2,
                &policy,
                &metrics,
            )
            .await
            .expect("K1 -> K2 probe against distinct K3 fallback must succeed");
        assert!(
            in_flight_reload.expected_epoch_if_same_key.is_none(),
            "key rotation SIGHUP leaves expected_epoch_if_same_key as None"
        );

        // 2. Before SIGHUP commits, fallback_dest flips to quarantined prior UK key K1
        //    and the background probe detects LiveConflicted on G1.
        *active_acceptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acceptor_k1.clone();
        let _ = state
            .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shutdown_rx)
            .await;
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        let rendered_conflict = metrics.render();
        assert!(rendered_conflict.contains("uncrowned_king_server_ready 0\n"));
        assert!(
            rendered_conflict
                .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        // 3. Stale in-flight K1 -> K2 SIGHUP MUST be fenced out by the LiveConflicted barrier
        //    and MUST NOT overwrite Conflicted or restore /readyz.
        let commit_err = state
            .commit_own_cert_reload(in_flight_reload, |exp_gen, exp_epoch, initial_status| {
                security.replace_with_own_cert_status_if(
                    exp_gen,
                    exp_epoch,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    initial_status,
                    Some((&metrics, true)),
                )
            })
            .expect_err("stale pre-conflict K1 -> K2 SIGHUP must be rejected");
        assert!(
            commit_err.contains("newer own_cert probe observation already applied"),
            "unexpected commit error: {commit_err}"
        );
        assert_eq!(security.generation(), gen1);
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // 4. After operator remediates fallback_dest back to distinct K3, a NEW K1 -> K2
        //    SIGHUP allocates probe_seq > barrier_seq and recovers cleanly.
        *active_acceptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acceptor_k3;
        let fresh_reload = state
            .probe_candidate_own_cert(
                &security,
                &["localhost".to_owned()],
                Some(k1),
                Some(&policy),
                k2,
                &policy,
                &metrics,
            )
            .await
            .expect("post-remediation K1 -> K2 probe must succeed");
        let gen2 = state
            .commit_own_cert_reload(fresh_reload, |exp_gen, exp_epoch, initial_status| {
                security.replace_with_own_cert_status_if(
                    exp_gen,
                    exp_epoch,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    initial_status,
                    Some((&metrics, true)),
                )
            })
            .expect("fresh post-remediation K1 -> K2 SIGHUP must commit cleanly");
        assert!(gen2 > gen1);
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(ref auth) if auth.uk_pubkey == k2
        ));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // 5. Defensive direct apply_own_cert_background_probe_outcome(LiveConflicted)
        //    allocates a fresh barrier_seq strictly greater than a reload started AFTER
        //    bg_conflict_seq (so `last_applied_probe_seq = probe_seq` alone would NOT
        //    fence it; only the new barrier_seq advancement blocks it).
        let snap2 = security.authentication_snapshot();
        let epoch2 = snap2.own_cert_status.state().epoch;
        let bg_conflict_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let stale_k3_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        assert!(
            stale_k3_seq > bg_conflict_seq,
            "stale reload seq must exceed bg_conflict_seq to verify barrier_seq advancement"
        );
        let _ = state.apply_own_cert_background_probe_outcome(
            &security,
            gen2,
            epoch2,
            bg_conflict_seq,
            Some(k2),
            OwnCertBackendOutcome::LiveConflicted {
                sni: "localhost".to_owned(),
                pubkey_hex: "bb".repeat(32),
                conflicted_snis: vec!["localhost".to_owned()],
            },
            &metrics,
            &shutdown_rx,
            None,
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        let applied_after_direct_conflict = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_applied_probe_seq;
        assert!(
            applied_after_direct_conflict > stale_k3_seq,
            "direct LiveConflicted barrier_seq must advance past concurrent reload seq"
        );
        let stale_direct_err = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen2,
                    expected_epoch_if_same_key: None,
                    probe_seq: stale_k3_seq,
                    authorization: OwnCertAuthorization {
                        uk_pubkey: k3,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    },
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: HashMap::new(),
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .expect_err("direct LiveConflicted barrier must fence pre-conflict reload");
        assert!(stale_direct_err.contains("newer own_cert probe observation already applied"));
        assert_eq!(security.generation(), gen2);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // 6. A stale conflict observation for a RETIRED generation (gen1 != gen2)
        //    causes `latch_own_cert_conflicted_if_generation` to return `None` and
        //    MUST NOT advance `last_applied_probe_seq` or fence a valid active-generation reload.
        let valid_gen2_recovery_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let seq_before_retired_probe = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_applied_probe_seq;
        *active_acceptor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acceptor_k1.clone();
        let retired_outcome = state
            .verify_own_cert_backends(
                &security,
                gen1,
                Some(k1),
                Some(&policy),
                None,
                &policy,
                &["localhost".to_owned()],
                &["localhost".to_owned()],
                &[],
                &[k1],
                false,
                &metrics,
            )
            .await;
        assert!(
            matches!(
                retired_outcome,
                OwnCertBackendOutcome::LiveConflicted { .. }
            ),
            "expected LiveConflicted from retired gen1 probe"
        );
        let _ = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            0,
            bg_conflict_seq,
            Some(k1),
            retired_outcome,
            &metrics,
            &shutdown_rx,
            None,
        );
        let seq_after_retired_probe = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last_applied_probe_seq;
        assert_eq!(
            seq_after_retired_probe, seq_before_retired_probe,
            "retired-generation LiveConflicted (transition == None) must not advance barrier_seq"
        );
        let gen3 = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen2,
                    expected_epoch_if_same_key: None,
                    probe_seq: valid_gen2_recovery_seq,
                    authorization: OwnCertAuthorization {
                        uk_pubkey: k3,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    },
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: HashMap::new(),
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .expect("retired-generation probe must not fence active generation reload");
        assert!(gen3 > gen2);
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c11_01_wait_for_next_probe_cycle_enforces_backoff_cooldown_coalescing_and_control_plane_priority()
     {
        async fn notify_has_stored_permit(notify: &Notify) -> bool {
            tokio::select! {
                biased;
                () = notify.notified() => true,
                () = std::future::ready(()) => false,
            }
        }

        let mut rng = rand::rngs::OsRng;
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(1),
            Duration::from_secs(300),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));

        // 0. `drain_notify_permit` is non-blocking when empty and consumes any
        //    stored permit so a subsequent poll is not immediately ready.
        drain_notify_permit(&state.fallback_hint_notify).await;
        assert!(
            !notify_has_stored_permit(&state.fallback_hint_notify).await,
            "empty notify must not report ready after drain"
        );
        state.notify_fallback_hint_for_test();
        assert!(
            notify_has_stored_permit(&state.fallback_hint_notify).await,
            "helper must detect a stored permit before drain"
        );
        state.notify_fallback_hint_for_test();
        drain_notify_permit(&state.fallback_hint_notify).await;
        assert!(
            !notify_has_stored_permit(&state.fallback_hint_notify).await,
            "drain_notify_permit must consume a stored permit so notified() is no longer ready"
        );

        let (shut_tx, shut_rx) = watch::channel(false);

        // 1. Backoff suppression (`allow_fallback_hint = false`): even with a zero
        //    cooldown, fallback hints must NEVER bypass backoff, while control-plane
        //    `probe_notify` still wakes immediately.
        {
            let st = Arc::clone(&state);
            let mut live_rx = st.live_reverify_tx.subscribe();
            let mut s_rx = shut_rx.clone();
            let t0 = time::Instant::now();
            let handle = tokio::spawn(async move {
                wait_for_next_probe_cycle(
                    &st,
                    Duration::from_secs(60),
                    false,
                    t0,
                    Duration::ZERO,
                    &mut live_rx,
                    &mut s_rx,
                )
                .await
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            for _ in 0..20 {
                state.notify_fallback_hint_for_test();
            }
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                !handle.is_finished(),
                "fallback hints must not bypass retry_backoff"
            );
            state.notify_probe_for_test();
            let wakeup = time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("control-plane probe_notify must wake immediately during backoff")
                .unwrap();
            assert_eq!(wakeup, ProbeWaitWakeup::ControlPlaneNotify);
            // Clear the ignored permit left by backoff-window hints.
            drain_notify_permit(&state.fallback_hint_notify).await;
        }

        // 2. Healthy cooldown coalescing (`allow_fallback_hint = true`): hints
        //    inside cooldown latch once without busy-spinning and wake only once
        //    `cooldown_deadline` elapses.
        {
            let cooldown = Duration::from_millis(180);
            let st = Arc::clone(&state);
            let mut live_rx = st.live_reverify_tx.subscribe();
            let mut s_rx = shut_rx.clone();
            let t0 = time::Instant::now();
            let handle = tokio::spawn(async move {
                wait_for_next_probe_cycle(
                    &st,
                    Duration::from_secs(60),
                    true,
                    t0,
                    cooldown,
                    &mut live_rx,
                    &mut s_rx,
                )
                .await
            });
            tokio::task::yield_now().await;
            for _ in 0..20 {
                state.notify_fallback_hint_for_test();
            }
            tokio::task::yield_now().await;
            assert!(
                !handle.is_finished(),
                "fallback hints inside cooldown must not wake immediately"
            );
            let wakeup = time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("coalesced fallback hint must wake when cooldown expires")
                .unwrap();
            assert_eq!(wakeup, ProbeWaitWakeup::FallbackHint);
            assert!(
                t0.elapsed() >= Duration::from_millis(160),
                "coalesced fallback hint woke before cooldown elapsed: {:?}",
                t0.elapsed()
            );
            drain_notify_permit(&state.fallback_hint_notify).await;
        }

        // 3. Healthy hint AFTER cooldown (`cooldown = Duration::ZERO`, so
        //    `now >= cooldown_deadline`) wakes immediately without waiting for `delay`.
        {
            let st = Arc::clone(&state);
            let mut live_rx = st.live_reverify_tx.subscribe();
            let mut s_rx = shut_rx.clone();
            let t0 = time::Instant::now();
            let handle = tokio::spawn(async move {
                wait_for_next_probe_cycle(
                    &st,
                    Duration::from_secs(60),
                    true,
                    t0,
                    Duration::ZERO,
                    &mut live_rx,
                    &mut s_rx,
                )
                .await
            });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(!handle.is_finished());
            state.notify_fallback_hint_for_test();
            let wakeup = time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("post-cooldown fallback hint must wake promptly")
                .unwrap();
            assert_eq!(wakeup, ProbeWaitWakeup::FallbackHint);
        }

        // 4. Control-plane notify, live_reverify, and shutdown still wake immediately
        //    even when a fallback hint is already latched inside a long cooldown.
        for kind in [0_u8, 1, 2] {
            let (case_shut_tx, mut case_shut_rx) = watch::channel(false);
            let st = Arc::clone(&state);
            let mut live_rx = st.live_reverify_tx.subscribe();
            let t0 = time::Instant::now();
            let handle = tokio::spawn(async move {
                wait_for_next_probe_cycle(
                    &st,
                    Duration::from_secs(60),
                    true,
                    t0,
                    Duration::from_secs(60),
                    &mut live_rx,
                    &mut case_shut_rx,
                )
                .await
            });
            tokio::task::yield_now().await;
            state.notify_fallback_hint_for_test();
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(!handle.is_finished());

            let expected = match kind {
                0 => {
                    state.notify_probe_for_test();
                    ProbeWaitWakeup::ControlPlaneNotify
                }
                1 => {
                    state.signal_live_reverify();
                    ProbeWaitWakeup::LiveReverify
                }
                _ => {
                    let _ = case_shut_tx.send(true);
                    ProbeWaitWakeup::Shutdown
                }
            };
            let wakeup = time::timeout(Duration::from_secs(2), handle)
                .await
                .expect("control-plane/shutdown wakeup must bypass latched fallback cooldown")
                .unwrap();
            assert_eq!(wakeup, expected);
            drain_notify_permit(&state.probe_notify).await;
            drain_notify_permit(&state.fallback_hint_notify).await;
        }

        // 5. `delay < cooldown_remaining`: latching a fallback hint inside a long
        //    cooldown must NEVER postpone an imminent scheduled TTL refresh
        //    (`scheduled_deadline.min(cooldown_deadline)`).
        {
            let st = Arc::clone(&state);
            let mut live_rx = st.live_reverify_tx.subscribe();
            let mut s_rx = shut_rx.clone();
            let t0 = time::Instant::now();
            let handle = tokio::spawn(async move {
                wait_for_next_probe_cycle(
                    &st,
                    Duration::from_millis(120),
                    true,
                    t0,
                    Duration::from_secs(60),
                    &mut live_rx,
                    &mut s_rx,
                )
                .await
            });
            tokio::task::yield_now().await;
            state.notify_fallback_hint_for_test();
            let wakeup = time::timeout(Duration::from_secs(5), handle)
                .await
                .expect("imminent scheduled delay (120ms) must not be postponed to 60s cooldown")
                .unwrap();
            assert_eq!(wakeup, ProbeWaitWakeup::Timer);
            assert!(
                t0.elapsed() >= Duration::from_millis(100),
                "scheduled timer wakeup arrived prematurely: {:?}",
                t0.elapsed()
            );
            assert!(
                !notify_has_stored_permit(&state.fallback_hint_notify).await,
                "wait_for_next_probe_cycle must have consumed the fallback hint and latched fallback_hint_pending"
            );
        }
        drop(shut_tx);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c11_01_own_cert_fallback_failure_hints_respect_backoff_and_drain_on_recovery() {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k3], key_k3)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor_k3 = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let fail_mode = Arc::new(AtomicBool::new(true));
        let accept_count = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let fail_srv = Arc::clone(&fail_mode);
        let accepts_srv = Arc::clone(&accept_count);
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else {
                            break;
                        };
                        accepts_srv.fetch_add(1, AtomicOrdering::AcqRel);
                        if fail_srv.load(AtomicOrdering::Acquire) {
                            drop(tcp);
                            continue;
                        }
                        let acc = acceptor_k3.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(200),
                                    tls.read(&mut buf),
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let mut rng = rand::rngs::OsRng;
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            Duration::from_secs(600),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1])),
                signing_key: Some(signing_k1),
                leaf_pubkey: Some(k1),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy,
            }),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let (shut_tx, shut_rx) = watch::channel(false);

        let probe_completed = state.probe_completed_notifier();
        let probe_task = state
            .spawn_flight_probe_task_with_options_for_test(
                security.clone(),
                shut_rx.clone(),
                Arc::clone(&metrics),
                Some(Duration::from_secs(60)),
                Duration::from_millis(20),
            )
            .expect("own_cert spawns background flight probe task");
        tokio::task::yield_now().await;

        // 1. Flood unauthenticated fallback failure hints while `retry_backoff = Some(60s)`:
        //    must NEVER wake the probe loop or connect to `fallback_dest`.
        for _ in 0..100 {
            state.notify_fallback_hint_for_test();
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            accept_count.load(AtomicOrdering::Acquire),
            0,
            "fallback failure hints during retry_backoff must not trigger any probe"
        );

        // 2. Trusted control-plane wakeup (`probe_notify`) still wakes immediately
        //    during backoff and recovers `VerifiedDistinct` once backend is healthy.
        fail_mode.store(false, AtomicOrdering::Release);
        let completed_wait = probe_completed.notified();
        state.notify_probe_for_test();
        time::timeout(Duration::from_secs(3), completed_wait)
            .await
            .expect("trusted control-plane probe_notify must wake immediately during backoff");
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        let accepts_after_recovery = accept_count.load(AtomicOrdering::Acquire);
        assert!(
            accepts_after_recovery >= 1,
            "recovery probe must have contacted fallback backend"
        );

        // 3. Stored fallback-hint permits accumulated during backoff must have been
        //    drained after recovery: wait past the 20ms cooldown window (`60ms`) and
        //    verify zero unsolicited probes fired (without `drain_notify_permit`, a
        //    stale permit would latch and fire once the 20ms cooldown elapses).
        time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            accept_count.load(AtomicOrdering::Acquire),
            accepts_after_recovery,
            "drained backoff-window fallback hints must not trigger a post-recovery probe"
        );

        // 4. After recovery and cooldown expiry, a fresh healthy fallback failure hint
        //    must still wake the background prober promptly.
        let hint_completed = probe_completed.notified();
        state.notify_fallback_hint_for_test();
        time::timeout(Duration::from_secs(3), hint_completed)
            .await
            .expect("fresh post-cooldown healthy fallback hint must trigger a probe");
        assert!(
            accept_count.load(AtomicOrdering::Acquire) > accepts_after_recovery,
            "fresh healthy fallback hint must have contacted the fallback backend"
        );

        let _ = shut_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task)
            .await
            .expect("probe task must stop on shutdown");
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c12_01_multi_sni_key_rotation_removing_conflicted_active_only_sni_recovers_on_first_sighup()
     {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn run_recovery_case(start_conflicted: bool, collide_quarantined_k0: bool) {
            let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
            let cert_b =
                CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
            let key_b = rustls::pki_types::PrivateKeyDer::from_pem_slice(
                WILDCARD_TEST_KEY_B_PEM.as_bytes(),
            )
            .unwrap();
            let cert_c =
                CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
            let key_c = rustls::pki_types::PrivateKeyDer::from_pem_slice(
                WILDCARD_TEST_KEY_C_PEM.as_bytes(),
            )
            .unwrap();
            let fp_b = uk_stealth::extract_cert_pubkey_fingerprint(cert_b.as_ref()).unwrap();
            let fp_c = uk_stealth::extract_cert_pubkey_fingerprint(cert_c.as_ref()).unwrap();

            let (k0_opt, k1, k2) = if collide_quarantined_k0 {
                (Some(fp_b), test_fp(0x11), test_fp(0x22))
            } else {
                (None, fp_b, test_fp(0x22))
            };
            assert!(!k1.is_equivalent_ct(&fp_c));
            assert!(!k2.is_equivalent_ct(&fp_c));
            assert!(!k1.is_equivalent_ct(&k2));

            let make_cfg =
                |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(vec![cert], key)
                        .unwrap();
                    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                    Arc::new(cfg)
                };
            let tls_b = make_cfg(cert_b.clone(), key_b.clone_key());
            let tls_c = make_cfg(cert_c.clone(), key_c.clone_key());

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fb_addr = listener.local_addr().unwrap();
            let fb_accepts = Arc::new(AtomicUsize::new(0));
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let fb_accepts_srv = Arc::clone(&fb_accepts);
            let fb_task = tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            fb_accepts_srv.fetch_add(1, AtomicOrdering::AcqRel);
                            let tls_b = Arc::clone(&tls_b);
                            let tls_c = Arc::clone(&tls_c);
                            conns.spawn(async move {
                                let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = acc
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let cfg = if sni == "b.example.com" { tls_b } else { tls_c };
                                if let Ok(mut tls) = acc.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 64];
                                    let _ = time::timeout(
                                        Duration::from_millis(100),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });

            let policy = FallbackAuthPolicy {
                custom_roots: Some(vec![ca_der]),
                pinned_cert_sha256: Vec::new(),
                unix_now: None,
            };
            let initial_snis = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

            let mut rng = rand::rngs::OsRng;
            let state = StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                fb_addr.to_string(),
                "a.example.com".to_owned(),
                &initial_snis,
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            );
            let signing_gen1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_b).unwrap();
            let signing_gen2 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_c).unwrap();
            let security = SecurityState::new(
                None,
                Vec::new(),
                Some(StealthIdentitySnapshot {
                    short_ids: Arc::new(Vec::new()),
                    certs: Some(Arc::new(vec![cert_b])),
                    leaf_pubkey: Some(k1),
                    signing_key: Some(signing_gen1),
                    server_names: Arc::new(initial_snis.clone()),
                    fallback_limits: FallbackRelayLimits::default(),
                    fallback_auth_policy: policy.clone(),
                }),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = ServerMetrics::default();
            let (_shut_tx, shut_rx) = watch::channel(false);

            let gen1 = security.generation();
            {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(k0) = k0_opt {
                    assert_eq!(coordinator.try_record_uk_pubkey(k0), Ok(true));
                }
                assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                let init_seq = coordinator.allocate_probe_seq();
                coordinator.advance_global_fence(init_seq);
            }
            let baseline_auth = OwnCertAuthorization {
                uk_pubkey: k1,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(initial_snis),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            };
            security
                .update_own_cert_status_if_generation_and_epoch(
                    gen1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(baseline_auth)),
                )
                .unwrap();
            metrics.set_ready(true);

            if start_conflicted {
                let _ = state
                    .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                    .await;
                assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
                let rendered = metrics.render();
                assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
                assert!(
                    rendered.contains(
                        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"
                    )
                );
            }

            // Single SIGHUP rotating K1 -> K2 and removing conflicted active_only SNI `b.example.com`.
            let reload = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect(
                    "K1 -> K2 probe removing conflicted active_only b.example.com must succeed",
                );
            let reload_probe_seq = reload.probe_seq;

            // Live generation 1 must now be Conflicted (with exact conflict metric count == 1).
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            let pre_commit_metrics = metrics.render();
            assert!(pre_commit_metrics.contains("uncrowned_king_server_ready 0\n"));
            assert!(
                pre_commit_metrics
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n"),
                "expected exact conflict count 1, got:\n{pre_commit_metrics}"
            );

            // Very first SIGHUP MUST commit Gen 2 without self-fencing.
            let gen2_identity = Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_c])),
                leaf_pubkey: Some(k2),
                signing_key: Some(signing_gen2),
                server_names: Arc::new(vec!["a.example.com".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            });
            let gen2 = state
                .commit_own_cert_reload(reload, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        gen2_identity,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect("first SIGHUP rotating K1 -> K2 and dropping conflicted b.example.com must commit");
            assert!(gen2 > gen1);
            assert!(matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(ref auth)
                    if auth.uk_pubkey.is_equivalent_ct(&k2)
                        && auth.verified_snis.as_slice() == ["a.example.com"]
            ));
            let post_commit_metrics = metrics.render();
            assert!(post_commit_metrics.contains("uncrowned_king_server_ready 1\n"));
            assert!(
                post_commit_metrics
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );

            // Quarantine history retains K0 (if any), K1, and K2; SNI barriers cleared; seq monotonic.
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(k0) = k0_opt {
                    assert!(coordinator.contains_uk_pubkey(&k0));
                }
                assert!(coordinator.contains_uk_pubkey(&k1));
                assert!(coordinator.contains_uk_pubkey(&k2));
                assert!(coordinator.sni_conflict_barriers.is_empty());
                assert!(
                    coordinator.last_applied_probe_seq > reload_probe_seq,
                    "commit must not regress last_applied_probe_seq below Stage 1 barrier_seq"
                );
                assert_eq!(
                    coordinator.global_reload_fence_seq,
                    coordinator.last_applied_probe_seq
                );
            }

            // On Gen 2, removed conflicted SNI `b.example.com` is blocked with 0 bytes to fallback_dest.
            fb_accepts.store(0, AtomicOrdering::Release);
            let probe_b = uk_stealth::client_hello::build_client_hello(
                &mut rng,
                uk_stealth::FingerprintProfile::Chrome,
                "b.example.com",
                None,
                true,
            )
            .unwrap();
            let cli_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cli_addr = cli_listener.local_addr().unwrap();
            let wire = probe_b.wire_record;
            let writer = tokio::spawn(async move {
                let mut cli = TcpStream::connect(cli_addr).await.unwrap();
                cli.write_all(&wire).await.unwrap();
                cli
            });
            let (srv_tcp, _) = cli_listener.accept().await.unwrap();
            let _cli_tcp = writer.await.unwrap();
            let gen2_snap = security.authentication_snapshot();
            let admission = state
                .admit_or_fallback(srv_tcp, &gen2_snap, None, None, &metrics)
                .await
                .unwrap();
            assert!(
                matches!(admission, StealthAdmission::BlockedUnsafeFallback),
                "removed conflicted SNI b.example.com must return BlockedUnsafeFallback on Gen 2"
            );
            assert_eq!(
                fb_accepts.load(AtomicOrdering::Acquire),
                0,
                "BlockedUnsafeFallback for b.example.com must forward 0 bytes to fallback_dest"
            );

            let _ = stop_tx.send(true);
            let _ = fb_task.await;
        }

        for start_conflicted in [false, true] {
            for collide_quarantined_k0 in [false, true] {
                run_recovery_case(start_conflicted, collide_quarantined_k0).await;
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c12_01_concurrent_background_conflict_fences_only_matching_sni() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);

        // `(a_serves_k1, b_serves_k1)` dynamic SNI cert map.
        let sni_mode = Arc::new(Mutex::new((false, true)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let sni_mode_srv = Arc::clone(&sni_mode);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_k1 = Arc::clone(&tls_k1);
                        let tls_k3 = Arc::clone(&tls_k3);
                        let mode = Arc::clone(&sni_mode_srv);
                        conns.spawn(async move {
                            let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            let sni = acc
                                .client_hello()
                                .server_name()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let (a_is_k1, b_is_k1) = *mode
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let serve_k1 = match sni.as_str() {
                                "a.example.com" => a_is_k1,
                                "b.example.com" => b_is_k1,
                                _ => false,
                            };
                            let cfg = if serve_k1 { tls_k1 } else { tls_k3 };
                            if let Ok(mut tls) = acc.into_stream(cfg).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(100),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let initial_snis = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

        let make_harness =
            |cert_k1: &CertificateDer<'static>,
             key_k1: &rustls::pki_types::PrivateKeyDer<'static>| {
                let mut rng = rand::rngs::OsRng;
                let state = StealthState::new(
                    StealthServerMode::OwnCert,
                    StealthPrivateKey::generate(&mut rng).unwrap(),
                    fb_addr.to_string(),
                    "a.example.com".to_owned(),
                    &initial_snis,
                    Duration::from_secs(2),
                    Duration::from_secs(900),
                    ProxyProtocolVersion::default(),
                    4,
                    Duration::from_secs(300),
                    1024,
                );
                let signing_k1 =
                    rustls::crypto::aws_lc_rs::sign::any_supported_type(key_k1).unwrap();
                let security = SecurityState::new(
                    None,
                    Vec::new(),
                    Some(StealthIdentitySnapshot {
                        short_ids: Arc::new(Vec::new()),
                        certs: Some(Arc::new(vec![cert_k1.clone()])),
                        leaf_pubkey: Some(k1),
                        signing_key: Some(signing_k1),
                        server_names: Arc::new(initial_snis.clone()),
                        fallback_limits: FallbackRelayLimits::default(),
                        fallback_auth_policy: policy.clone(),
                    }),
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                );
                let metrics = ServerMetrics::default();
                let gen1 = security.generation();
                {
                    let mut coordinator = state
                        .probe_apply_lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                    let init_seq = coordinator.allocate_probe_seq();
                    coordinator.advance_global_fence(init_seq);
                }
                let auth = OwnCertAuthorization {
                    uk_pubkey: k1,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(initial_snis.clone()),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                };
                security
                    .update_own_cert_status_if_generation_and_epoch(
                        gen1,
                        0,
                        OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
                    )
                    .unwrap();
                metrics.set_ready(true);
                (state, security, metrics, gen1)
            };

        let (_shut_tx, shut_rx) = watch::channel(false);

        // Case A: Already-Conflicted concurrent background probes repeatedly hitting `b -> K1`
        // (`transition == Some(false)`) MUST NOT fence an in-flight `candidate = ["a.example.com"]`
        // `K1 -> K2` SIGHUP.
        {
            *sni_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, true);
            let (state, security, metrics, gen1) = make_harness(&cert_k1, &key_k1);
            let _ = state
                .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                .await;
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);

            let in_flight = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect("in-flight K1 -> K2 probe must succeed while a is clean");
            let reload_seq = in_flight.probe_seq;

            for _ in 0..2 {
                let _ = state
                    .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                    .await;
            }
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator.last_applied_probe_seq > reload_seq,
                    "repeated Conflicted background probes on b must still advance last_applied_probe_seq"
                );
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("b.example.com")
                        .is_some_and(|&b| b > reload_seq)
                );
                assert!(
                    !coordinator
                        .sni_conflict_barriers
                        .contains_key("a.example.com")
                );
            }

            let gen2 = state
                .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect("repeated b -> K1 background probes must not fence candidate=[a] reload");
            assert!(gen2 > gen1);
            assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );
        }

        // Case B & Case C: Concurrent background probe hitting `a -> K1` MUST fence in-flight
        // `candidate = ["a.example.com"]` `K1 -> K2` SIGHUP regardless of whether Gen 1 started
        // `VerifiedDistinct` (`Some(true)`) or was ALREADY `Conflicted` via `b` (`Some(false)`).
        for pre_conflicted_via_b in [false, true] {
            let (state, security, metrics, gen1) = make_harness(&cert_k1, &key_k1);
            if pre_conflicted_via_b {
                *sni_mode
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, true);
                let _ = state
                    .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                    .await;
                assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            } else {
                *sni_mode
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, false);
            }

            let in_flight = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect("in-flight K1 -> K2 probe must succeed before a flips to K1");
            let reload_seq = in_flight.probe_seq;

            // Now `a.example.com` flips to colliding K1 while `b.example.com` is clean K3, so
            // the concurrent background probe deterministically observes `a -> K1`.
            *sni_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (true, false);
            let _ = state
                .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                .await;
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("a.example.com")
                        .is_some_and(|&barrier| barrier > reload_seq),
                    "concurrent a -> K1 conflict must record per-SNI barrier > reload_seq"
                );
            }

            let commit_err = state
                .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect_err(
                    "concurrent a -> K1 conflict must fence in-flight candidate=[a] reload",
                );
            assert!(
                commit_err.contains("newer own_cert probe observation already applied"),
                "unexpected fence error: {commit_err}"
            );
            assert_eq!(security.generation(), gen1);
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            let rendered = metrics.render();
            assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
            assert!(
                rendered
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );
        }

        // Case D: Real `(true, true)` multi-SNI concurrent collision where `b.example.com` stays
        // colliding with K1 AND `a.example.com` also flips to K1. Deterministic Stage-1 hooks
        // force `b.example.com` to be consumed FIRST; the background probe MUST continue draining
        // `a.example.com` (never abort_all on `b`), record `sni_conflict_barriers["a.example.com"]`,
        // and fence the in-flight `candidate = ["a.example.com"]` SIGHUP.
        for pre_conflicted_via_b in [false, true] {
            let (state, security, metrics, gen1) = make_harness(&cert_k1, &key_k1);
            if pre_conflicted_via_b {
                *sni_mode
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, true);
                let _ = state
                    .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                    .await;
                assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            } else {
                *sni_mode
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, false);
            }

            let in_flight = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect("in-flight K1 -> K2 probe must succeed before a flips to K1");
            let reload_seq = in_flight.probe_seq;

            // Both `a.example.com` AND `b.example.com` collide with K1 simultaneously.
            *sni_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (true, true);

            let (b_consumed_tx, b_consumed_rx) = watch::channel(false);
            let consumed_order = Arc::new(Mutex::new(Vec::<String>::new()));
            let consumed_order_hook = Arc::clone(&consumed_order);
            state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
                consumed_order_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(sni.to_owned());
                if sni == "b.example.com" {
                    let _ = b_consumed_tx.send(true);
                }
            })));
            state.set_stage1_worker_hook_for_test(Some(Arc::new(move |sni, _is_live| {
                let mut rx = b_consumed_rx.clone();
                let wait_for_b = sni == "a.example.com";
                Box::pin(async move {
                    if wait_for_b {
                        while !*rx.borrow() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                })
            })));

            let _ = time::timeout(
                Duration::from_secs(5),
                state.run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx),
            )
            .await
            .expect("background probe must drain a.example.com after consuming b.example.com");
            state.set_stage1_worker_hook_for_test(None);
            state.set_stage1_consumed_hook_for_test(None);

            let order = consumed_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            assert_eq!(
                order,
                vec!["b.example.com".to_owned(), "a.example.com".to_owned()],
                "b.example.com must be consumed first and background probe must still drain a.example.com"
            );
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("b.example.com")
                        .is_some_and(|&barrier| barrier > reload_seq),
                    "b.example.com barrier must be recorded"
                );
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("a.example.com")
                        .is_some_and(|&barrier| barrier > reload_seq),
                    "a.example.com barrier must also be recorded after b.example.com collided first"
                );
            }

            let commit_err = state
                .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect_err(
                    "(true, true) concurrent conflict must fence in-flight candidate=[a] reload",
                );
            assert!(
                commit_err.contains("newer own_cert probe observation already applied"),
                "unexpected fence error: {commit_err}"
            );
            assert_eq!(security.generation(), gen1);
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            let rendered = metrics.render();
            assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
            assert!(
                rendered
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );
        }

        // Case E: When Gen 1 is ALREADY `Conflicted`, concurrent background probes finishing with
        // `Verified` (real end-to-end cycle) or `Unknown` (direct apply with newer probe_seq) take
        // the `Conflicted` early-return guard, MUST NOT advance `global_reload_fence_seq`, and
        // MUST NOT fence an in-flight `K1 -> K2` recovery SIGHUP.
        {
            *sni_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, true);
            let (state, security, metrics, gen1) = make_harness(&cert_k1, &key_k1);
            let _ = state
                .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                .await;
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);

            let in_flight = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect("in-flight K1 -> K2 probe must succeed");
            let reload_seq = in_flight.probe_seq;

            let (global_fence_before, last_applied_before) = {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    coordinator.global_reload_fence_seq,
                    coordinator.last_applied_probe_seq,
                )
            };
            assert!(global_fence_before < reload_seq);

            // E1: Background probe runs against clean `(false, false)` -> `Verified` hits
            // Conflicted early-return guard without touching `global_reload_fence_seq`.
            *sni_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (false, false);
            let _ = state
                .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                .await;
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(
                    coordinator.global_reload_fence_seq, global_fence_before,
                    "Conflicted early-return on Verified background probe must not advance global_reload_fence_seq"
                );
                assert_eq!(
                    coordinator.last_applied_probe_seq, last_applied_before,
                    "Conflicted early-return on Verified background probe must not advance last_applied_probe_seq"
                );
            }

            // E2: Newer `Unknown` background probe outcome on Conflicted Gen 1 also takes the
            // early-return guard without advancing `global_reload_fence_seq`.
            let unknown_bg_seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            assert!(unknown_bg_seq > last_applied_before && unknown_bg_seq > reload_seq);
            let conflicted_epoch = security
                .authentication_snapshot()
                .own_cert_status
                .state()
                .epoch;
            let backoff = state.apply_own_cert_background_probe_outcome(
                &security,
                gen1,
                conflicted_epoch,
                unknown_bg_seq,
                Some(k1),
                OwnCertBackendOutcome::Unknown {
                    reason: "transient timeout".to_owned(),
                },
                &metrics,
                &shut_rx,
                None,
            );
            assert_eq!(backoff, Some(FLIGHT_PROBE_RETRY_BASE));
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(
                    coordinator.global_reload_fence_seq, global_fence_before,
                    "Conflicted early-return on Unknown background probe must not advance global_reload_fence_seq"
                );
                assert_eq!(
                    coordinator.last_applied_probe_seq, last_applied_before,
                    "Conflicted early-return on Unknown background probe must not advance last_applied_probe_seq"
                );
            }

            let gen2 = state
                .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect("Conflicted early-return Verified/Unknown probes must not fence recovery SIGHUP");
            assert!(gen2 > gen1);
            assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
        }

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c12_01_same_key_and_unremoved_sni_sighup_still_rejected() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_k1 = Arc::clone(&tls_k1);
                        let tls_k3 = Arc::clone(&tls_k3);
                        conns.spawn(async move {
                            let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            let sni = acc
                                .client_hello()
                                .server_name()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let cfg = if sni == "b.example.com" { tls_k1 } else { tls_k3 };
                            if let Ok(mut tls) = acc.into_stream(cfg).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(100),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let initial_snis = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

        let make_harness = || {
            let mut rng = rand::rngs::OsRng;
            let state = StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                fb_addr.to_string(),
                "a.example.com".to_owned(),
                &initial_snis,
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            );
            let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
            let security = SecurityState::new(
                None,
                Vec::new(),
                Some(StealthIdentitySnapshot {
                    short_ids: Arc::new(Vec::new()),
                    certs: Some(Arc::new(vec![cert_k1.clone()])),
                    leaf_pubkey: Some(k1),
                    signing_key: Some(signing_k1),
                    server_names: Arc::new(initial_snis.clone()),
                    fallback_limits: FallbackRelayLimits::default(),
                    fallback_auth_policy: policy.clone(),
                }),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = ServerMetrics::default();
            let gen1 = security.generation();
            {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                let init_seq = coordinator.allocate_probe_seq();
                coordinator.advance_global_fence(init_seq);
            }
            let auth = OwnCertAuthorization {
                uk_pubkey: k1,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(initial_snis.clone()),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            };
            security
                .update_own_cert_status_if_generation_and_epoch(
                    gen1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
                )
                .unwrap();
            metrics.set_ready(true);
            (state, security, metrics)
        };

        // 1. Same-key K1 -> K1 removing `b.example.com` from VerifiedDistinct MUST fast-fail
        //    in Stage 1 (LiveConflicted) and latch Gen 1 Conflicted; retrying on Conflicted
        //    Gen 1 MUST also be rejected immediately.
        {
            let (state, security, metrics) = make_harness();
            let err1 = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k1,
                    &policy,
                    &metrics,
                )
                .await
                .err()
                .expect("same-key K1 -> K1 removing conflicted b must fail fast");
            assert!(
                err1.contains("shares public key"),
                "expected LiveConflicted rejection, got: {err1}"
            );
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            let rendered = metrics.render();
            assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
            assert!(
                rendered
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );

            let err2 = state
                .probe_candidate_own_cert(
                    &security,
                    &["a.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k1,
                    &policy,
                    &metrics,
                )
                .await
                .err()
                .expect("same-key K1 -> K1 on already-Conflicted Gen 1 must be rejected");
            assert!(
                err2.contains("already latched own_cert key conflict"),
                "expected Conflicted same-key rejection, got: {err2}"
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );
        }

        // 2. Key rotation K1 -> K2 that retains conflicted `b.example.com` MUST be rejected
        //    both when Gen 1 starts VerifiedDistinct and when Gen 1 is already Conflicted.
        {
            let (state, security, metrics) = make_harness();
            let err_unremoved_1 = state
                .probe_candidate_own_cert(
                    &security,
                    &initial_snis,
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .err()
                .expect("K1 -> K2 retaining conflicted b must be rejected (VerifiedDistinct)");
            assert!(
                err_unremoved_1.contains("quarantined prior UK public key"),
                "expected quarantined key conflict error, got: {err_unremoved_1}"
            );
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

            let err_unremoved_2 = state
                .probe_candidate_own_cert(
                    &security,
                    &initial_snis,
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .err()
                .expect("K1 -> K2 retaining conflicted b must be rejected (Conflicted)");
            assert!(
                err_unremoved_2.contains("quarantined prior UK public key"),
                "expected quarantined key conflict error, got: {err_unremoved_2}"
            );
            assert!(
                metrics
                    .render()
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );
        }

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn c12_01_sni_conflict_barriers_fail_closed_on_empty_sni_and_capacity_overflow() {
        let make_state = || {
            let mut rng = rand::rngs::OsRng;
            StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                "127.0.0.1:443".to_owned(),
                "clean.example.com".to_owned(),
                &["clean.example.com".to_owned()],
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            )
        };
        let make_reload = |probe_seq: u64, sni: &str| OwnCertCandidateReload {
            expected_generation: 1,
            expected_epoch_if_same_key: None,
            probe_seq,
            authorization: OwnCertAuthorization {
                uk_pubkey: test_fp(0x55),
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(vec![sni.to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                    "127.0.0.1:443".parse().unwrap(),
                ]),
            },
            default_profile: FallbackProfile::default(),
            profiles_by_sni: HashMap::new(),
        };

        // 1. Empty / whitespace-only SNI fails closed by advancing `global_reload_fence_seq`.
        {
            let state = make_state();
            let reload_seq = {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let seq = coordinator.allocate_probe_seq();
                let barrier = coordinator.record_live_conflict_barrier("   ");
                assert!(barrier > seq);
                assert_eq!(coordinator.last_applied_probe_seq, barrier);
                assert_eq!(coordinator.global_reload_fence_seq, barrier);
                assert!(coordinator.sni_conflict_barriers.is_empty());
                seq
            };
            let err = state
                .commit_own_cert_reload(make_reload(reload_seq, "clean.example.com"), |_, _, _| {
                    Ok(2)
                })
                .expect_err("empty SNI conflict barrier must fail closed globally");
            assert!(err.contains("newer own_cert probe observation already applied"));
        }

        // 2. Updating an existing key at MAX_SNI_CONFLICT_BARRIERS does NOT overflow globally;
        //    inserting a 1025th distinct SNI MUST fail closed onto `global_reload_fence_seq`.
        {
            let state = make_state();
            let (existing_update_unrelated_seq, overflow_victim_seq) = {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for idx in 0..MAX_SNI_CONFLICT_BARRIERS {
                    let sni = format!("sni-{idx}.example.com");
                    let _ = coordinator.record_live_conflict_barrier(&sni);
                }
                assert_eq!(
                    coordinator.sni_conflict_barriers.len(),
                    MAX_SNI_CONFLICT_BARRIERS
                );
                assert_eq!(coordinator.global_reload_fence_seq, 0);

                // Updating an already-tracked key (with uppercase + surrounding whitespace)
                // stays within capacity and leaves `global_reload_fence_seq` untouched.
                let unrelated_seq = coordinator.allocate_probe_seq();
                let refreshed = coordinator.record_live_conflict_barrier("  SNI-0.EXAMPLE.COM  ");
                assert_eq!(
                    coordinator.sni_conflict_barriers.len(),
                    MAX_SNI_CONFLICT_BARRIERS
                );
                assert_eq!(coordinator.global_reload_fence_seq, 0);
                assert_eq!(
                    coordinator.sni_conflict_barriers.get("sni-0.example.com"),
                    Some(&refreshed)
                );
                assert!(refreshed > unrelated_seq);

                // Allocating a seq for an unrelated SNI and then overflowing with a 1025th
                // distinct SNI must fail closed onto `global_reload_fence_seq`.
                let victim_seq = coordinator.allocate_probe_seq();
                (unrelated_seq, victim_seq)
            };

            // Before overflow, the colliding key `sni-0.example.com` is fenced, while an
            // unrelated SNI can still pass.
            let fenced_existing = state
                .commit_own_cert_reload(
                    make_reload(existing_update_unrelated_seq, "SNI-0.EXAMPLE.COM"),
                    |_, _, _| Ok(2),
                )
                .expect_err("updated existing key at capacity must still fence matching SNI");
            assert!(fenced_existing.contains("newer own_cert probe observation already applied"));

            // Trigger 1025th distinct SNI overflow -> must fail closed globally.
            {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let overflow_barrier =
                    coordinator.record_live_conflict_barrier("sni-overflow.example.com");
                assert_eq!(
                    coordinator.sni_conflict_barriers.len(),
                    MAX_SNI_CONFLICT_BARRIERS
                );
                assert!(overflow_barrier > overflow_victim_seq);
                assert_eq!(coordinator.global_reload_fence_seq, overflow_barrier);
                assert_eq!(coordinator.last_applied_probe_seq, overflow_barrier);
            }

            let fenced_overflow = state
                .commit_own_cert_reload(
                    make_reload(overflow_victim_seq, "clean.example.com"),
                    |_, _, _| Ok(2),
                )
                .expect_err("capacity overflow must fail closed and fence unrelated SNIs");
            assert!(fenced_overflow.contains("newer own_cert probe observation already applied"));
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c12_01_stage2b_background_conflict_drains_remaining_and_fences_unchecked_on_deadline()
    {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::AsyncWriteExt as _;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);

        // 10 SNIs (`s0..s9`): 8 retained for Stage 2A, `s8` and `s9` overflow into Stage 2B.
        let snis: Vec<String> = (0..10).map(|i| format!("s{i}.example.com")).collect();
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        for hang_s9_past_deadline in [false, true] {
            let stage2b_active = Arc::new(AtomicBool::new(false));
            let (s8_done_tx, s8_done_rx) = watch::channel(false);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fb_addr = listener.local_addr().unwrap();
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let tls_k1_srv = Arc::clone(&tls_k1);
            let tls_k3_srv = Arc::clone(&tls_k3);
            let stage2b_srv = Arc::clone(&stage2b_active);
            let fb_task = tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let tls_k1 = Arc::clone(&tls_k1_srv);
                            let tls_k3 = Arc::clone(&tls_k3_srv);
                            let in_stage2b = stage2b_srv.load(AtomicOrdering::Acquire);
                            let s8_done_tx = s8_done_tx.clone();
                            let mut s8_done_rx = s8_done_rx.clone();
                            let mut conn_stop = stop_rx.clone();
                            conns.spawn(async move {
                                let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = acc
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                if in_stage2b && sni == "s9.example.com" {
                                    if hang_s9_past_deadline {
                                        let _ = conn_stop.changed().await;
                                        return;
                                    }
                                    while !*s8_done_rx.borrow() {
                                        if s8_done_rx.changed().await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                let serve_k1 = in_stage2b
                                    && (sni == "s8.example.com" || sni == "s9.example.com");
                                let cfg = if serve_k1 { tls_k1 } else { tls_k3 };
                                if let Ok(mut tls) = acc.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                }
                                if in_stage2b && sni == "s8.example.com" {
                                    let _ = s8_done_tx.send(true);
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });

            let ttl = if hang_s9_past_deadline {
                Duration::from_millis(600)
            } else {
                Duration::from_secs(4)
            };
            let mut rng = rand::rngs::OsRng;
            let state = StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                fb_addr.to_string(),
                "s0.example.com".to_owned(),
                &snis,
                Duration::from_secs(2),
                ttl,
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            );
            let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
            let security = SecurityState::new(
                None,
                Vec::new(),
                Some(StealthIdentitySnapshot {
                    short_ids: Arc::new(Vec::new()),
                    certs: Some(Arc::new(vec![cert_k1.clone()])),
                    leaf_pubkey: Some(k1),
                    signing_key: Some(signing_k1),
                    server_names: Arc::new(snis.clone()),
                    fallback_limits: FallbackRelayLimits::default(),
                    fallback_auth_policy: policy.clone(),
                }),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = ServerMetrics::default();
            let (_shut_tx, shut_rx) = watch::channel(false);
            let gen1 = security.generation();
            let pre_reload_seq = {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                let init_seq = coordinator.allocate_probe_seq();
                coordinator.advance_global_fence(init_seq);
                coordinator.allocate_probe_seq()
            };
            let auth = OwnCertAuthorization {
                uk_pubkey: k1,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(snis.clone()),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            };
            security
                .update_own_cert_status_if_generation_and_epoch(
                    gen1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
                )
                .unwrap();
            metrics.set_ready(true);

            // Deterministically ensure `s0..s7` fill all 8 Stage-2A retained shaping slots so
            // `s8.example.com` and `s9.example.com` ALWAYS overflow into Stage 2B, then flip the
            // fallback server to Stage 2B colliding mode right after all 10 Stage 1 targets finish.
            let (first_eight_done_tx, first_eight_done_rx) = watch::channel(false);
            let first_eight_count = Arc::new(AtomicUsize::new(0));
            let stage1_done_count = Arc::new(AtomicUsize::new(0));
            let stage2b_hook = Arc::clone(&stage2b_active);
            state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
                if sni != "s8.example.com"
                    && sni != "s9.example.com"
                    && first_eight_count.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 8
                {
                    let _ = first_eight_done_tx.send(true);
                }
                if stage1_done_count.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 10 {
                    stage2b_hook.store(true, AtomicOrdering::Release);
                }
            })));
            state.set_stage1_worker_hook_for_test(Some(Arc::new(move |sni, _is_live| {
                let mut rx = first_eight_done_rx.clone();
                let is_overflow = sni == "s8.example.com" || sni == "s9.example.com";
                Box::pin(async move {
                    if is_overflow {
                        while !*rx.borrow() {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                    }
                })
            })));

            let _ = time::timeout(
                Duration::from_secs(5),
                state.run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx),
            )
            .await
            .expect("Stage 2B background probe cycle must complete within timeout");
            state.set_stage1_worker_hook_for_test(None);
            state.set_stage1_consumed_hook_for_test(None);

            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("s8.example.com")
                        .is_some_and(|&b| b > pre_reload_seq),
                    "Stage 2B must record barrier for s8.example.com"
                );
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("s9.example.com")
                        .is_some_and(|&b| b > pre_reload_seq),
                    "Stage 2B must record barrier for s9.example.com (hang_s9={hang_s9_past_deadline})"
                );
            }

            // In-flight SIGHUP retaining `s9.example.com` MUST be fenced in both cases.
            let fenced = state
                .commit_own_cert_reload(
                    OwnCertCandidateReload {
                        expected_generation: gen1,
                        expected_epoch_if_same_key: None,
                        probe_seq: pre_reload_seq,
                        authorization: OwnCertAuthorization {
                            uk_pubkey: k2,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(vec!["s9.example.com".to_owned()]),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                        },
                        default_profile: FallbackProfile::default(),
                        profiles_by_sni: HashMap::new(),
                    },
                    |_, _, _| Ok(gen1 + 1),
                )
                .expect_err(
                    "Stage 2B conflict must fence in-flight SIGHUP retaining s9.example.com",
                );
            assert!(fenced.contains("newer own_cert probe observation already applied"));

            let _ = stop_tx.send(true);
            let _ = fb_task.await;
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c13_01_stage1_background_conflict_fences_unverified_and_auth_failed_snis() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        #[derive(Clone, Copy)]
        enum SecondSniBehavior {
            Clean,
            ResetUnverified,
            UntrustedAuthFailure,
        }

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        // Self-signed Ed25519 cert with a distinct key NOT issued by `ca_der` -> proves key
        // possession (`KeyPossessionProven`) while failing WebPKI authentication.
        let untrusted = uk_stealth::generate_self_signed_ed25519_cert("b.example.com").unwrap();
        let cert_untrusted = CertificateDer::from_pem_slice(untrusted.cert_pem.as_bytes()).unwrap();
        let key_untrusted =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(untrusted.key_pem.as_bytes()).unwrap();

        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);
        let k_untrusted =
            uk_stealth::extract_cert_pubkey_fingerprint(cert_untrusted.as_ref()).unwrap();
        assert!(!k_untrusted.is_equivalent_ct(&k1));
        assert!(!k_untrusted.is_equivalent_ct(&k2));

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);
        let tls_untrusted = make_cfg(cert_untrusted, key_untrusted);

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let initial_snis = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

        for fault_mode in [
            SecondSniBehavior::ResetUnverified,
            SecondSniBehavior::UntrustedAuthFailure,
        ] {
            let server_mode = Arc::new(Mutex::new((false, SecondSniBehavior::Clean)));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fb_addr = listener.local_addr().unwrap();
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let tls_k1_srv = Arc::clone(&tls_k1);
            let tls_k3_srv = Arc::clone(&tls_k3);
            let tls_untrusted_srv = Arc::clone(&tls_untrusted);
            let mode_srv = Arc::clone(&server_mode);
            let fb_task = tokio::spawn(async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let tls_k1 = Arc::clone(&tls_k1_srv);
                            let tls_k3 = Arc::clone(&tls_k3_srv);
                            let tls_untrusted = Arc::clone(&tls_untrusted_srv);
                            let mode = Arc::clone(&mode_srv);
                            conns.spawn(async move {
                                let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = acc
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let (a_is_k1, b_behavior) = *mode
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let cfg = match sni.as_str() {
                                    "a.example.com" if a_is_k1 => tls_k1,
                                    "b.example.com" => match b_behavior {
                                        SecondSniBehavior::Clean => tls_k3,
                                        SecondSniBehavior::ResetUnverified => return,
                                        SecondSniBehavior::UntrustedAuthFailure => tls_untrusted,
                                    },
                                    _ => tls_k3,
                                };
                                if let Ok(mut tls) = acc.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 64];
                                    let _ = time::timeout(
                                        Duration::from_millis(100),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });

            let mut rng = rand::rngs::OsRng;
            let state = StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                fb_addr.to_string(),
                "a.example.com".to_owned(),
                &initial_snis,
                Duration::from_secs(2),
                Duration::from_secs(900),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            );
            let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
            let security = SecurityState::new(
                None,
                Vec::new(),
                Some(StealthIdentitySnapshot {
                    short_ids: Arc::new(Vec::new()),
                    certs: Some(Arc::new(vec![cert_k1.clone()])),
                    leaf_pubkey: Some(k1),
                    signing_key: Some(signing_k1),
                    server_names: Arc::new(initial_snis.clone()),
                    fallback_limits: FallbackRelayLimits::default(),
                    fallback_auth_policy: policy.clone(),
                }),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = ServerMetrics::default();
            let (_shut_tx, shut_rx) = watch::channel(false);
            let gen1 = security.generation();
            {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                let init_seq = coordinator.allocate_probe_seq();
                coordinator.advance_global_fence(init_seq);
            }
            let auth = OwnCertAuthorization {
                uk_pubkey: k1,
                verified_at: time::Instant::now(),
                verified_snis: Arc::new(initial_snis.clone()),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
            };
            security
                .update_own_cert_status_if_generation_and_epoch(
                    gen1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
                )
                .unwrap();
            metrics.set_ready(true);

            // In-flight SIGHUP (K1 -> K2) drops `a.example.com` and retains `b.example.com`
            // while both SNIs are still clean.
            let in_flight = state
                .probe_candidate_own_cert(
                    &security,
                    &["b.example.com".to_owned()],
                    Some(k1),
                    Some(&policy),
                    k2,
                    &policy,
                    &metrics,
                )
                .await
                .expect("in-flight K1 -> K2 probe must succeed before fallback faults");
            let reload_seq = in_flight.probe_seq;

            // Flip fallback: `a.example.com` collides with live K1 while `b.example.com` is
            // either dropped (`Unverified`) or fails auth (`KeyPossessionProven`).
            *server_mode
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (true, fault_mode);
            let _ = state
                .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
                .await;
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("a.example.com")
                        .is_some_and(|&barrier| barrier > reload_seq),
                    "collided a.example.com must record conflict barrier"
                );
                assert!(
                    coordinator
                        .sni_conflict_barriers
                        .get("b.example.com")
                        .is_some_and(|&barrier| barrier > reload_seq),
                    "unverified/auth-failed b.example.com must fail closed with a conflict barrier"
                );
            }

            let commit_err = state
                .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        None,
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                })
                .expect_err(
                    "in-flight key-rotation SIGHUP retaining unverified/auth-failed b.example.com must be fenced",
                );
            assert!(
                commit_err.contains("newer own_cert probe observation already applied"),
                "unexpected fence error: {commit_err}"
            );
            assert_eq!(security.generation(), gen1);
            assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

            let _ = stop_tx.send(true);
            let _ = fb_task.await;
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c13_01_stage1_background_conflict_skips_dead_connect_refused_endpoint() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);

        let a_collides = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = listener.local_addr().unwrap();
        // Reserve and immediately drop a closed loopback listener to produce a deterministic
        // `ECONNREFUSED` dead endpoint (simulating dual-stack localhost with one inactive family).
        let dead_addr = {
            let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            dead.local_addr().unwrap()
        };

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let a_collides_srv = Arc::clone(&a_collides);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_k1 = Arc::clone(&tls_k1);
                        let tls_k3 = Arc::clone(&tls_k3);
                        let collide_a = a_collides_srv.load(AtomicOrdering::Acquire);
                        conns.spawn(async move {
                            let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            let sni = acc
                                .client_hello()
                                .server_name()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let cfg = if sni == "a.example.com" && collide_a {
                                tls_k1
                            } else {
                                tls_k3
                            };
                            if let Ok(mut tls) = acc.into_stream(cfg).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(100),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let initial_snis = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];

        let mut rng = rand::rngs::OsRng;
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            live_addr.to_string(),
            "a.example.com".to_owned(),
            &initial_snis,
            Duration::from_secs(2),
            Duration::from_secs(900),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        state.set_own_cert_endpoints_override_for_test(Some(vec![live_addr, dead_addr]));

        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1])),
                leaf_pubkey: Some(k1),
                signing_key: Some(signing_k1),
                server_names: Arc::new(initial_snis.clone()),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            }),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let gen1 = security.generation();
        {
            let mut coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
            let init_seq = coordinator.allocate_probe_seq();
            coordinator.advance_global_fence(init_seq);
        }
        let auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(initial_snis),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![live_addr]),
        };
        security
            .update_own_cert_status_if_generation_and_epoch(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
            )
            .unwrap();
        metrics.set_ready(true);

        let in_flight = state
            .probe_candidate_own_cert(
                &security,
                &["b.example.com".to_owned()],
                Some(k1),
                Some(&policy),
                k2,
                &policy,
                &metrics,
            )
            .await
            .expect("in-flight K1 -> K2 probe must succeed with one live and one dead endpoint");
        let reload_seq = in_flight.probe_seq;

        // Flip `a.example.com` to colliding K1 while `b.example.com` stays Authenticated(K3)
        // on `live_addr`, and `dead_addr` returns `connect_refused` for both SNIs.
        a_collides.store(true, AtomicOrdering::Release);
        let _ = state
            .run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx)
            .await;
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        {
            let coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                coordinator
                    .sni_conflict_barriers
                    .get("a.example.com")
                    .is_some_and(|&barrier| barrier > reload_seq),
                "collided a.example.com must be fenced"
            );
            assert!(
                !coordinator
                    .sni_conflict_barriers
                    .contains_key("b.example.com"),
                "all-connect-refused dead endpoint must not falsely fence clean b.example.com"
            );
        }

        let gen2 = state
            .commit_own_cert_reload(in_flight, |exp_gen, exp_epoch, initial_status| {
                security.replace_with_own_cert_status_if(
                    exp_gen,
                    exp_epoch,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    initial_status,
                    Some((&metrics, true)),
                )
            })
            .expect(
                "key-rotation SIGHUP retaining clean b.example.com must commit without false fence",
            );
        assert!(gen2 > gen1);
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c13_01_stage2b_background_conflict_fences_auth_failed_sni() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::AsyncWriteExt as _;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let untrusted = uk_stealth::generate_self_signed_ed25519_cert("s9.example.com").unwrap();
        let cert_untrusted = CertificateDer::from_pem_slice(untrusted.cert_pem.as_bytes()).unwrap();
        let key_untrusted =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(untrusted.key_pem.as_bytes()).unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);
        let tls_untrusted = make_cfg(cert_untrusted, key_untrusted);

        let snis: Vec<String> = (0..10).map(|i| format!("s{i}.example.com")).collect();
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        let stage2b_active = Arc::new(AtomicBool::new(false));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let stage2b_srv = Arc::clone(&stage2b_active);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_k1 = Arc::clone(&tls_k1);
                        let tls_k3 = Arc::clone(&tls_k3);
                        let tls_untrusted = Arc::clone(&tls_untrusted);
                        let in_stage2b = stage2b_srv.load(AtomicOrdering::Acquire);
                        conns.spawn(async move {
                            let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            let sni = acc
                                .client_hello()
                                .server_name()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let cfg = if in_stage2b && sni == "s8.example.com" {
                                tls_k1
                            } else if in_stage2b && sni == "s9.example.com" {
                                tls_untrusted
                            } else {
                                tls_k3
                            };
                            if let Ok(mut tls) = acc.into_stream(cfg).await {
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let mut rng = rand::rngs::OsRng;
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            fb_addr.to_string(),
            "s0.example.com".to_owned(),
            &snis,
            Duration::from_secs(2),
            Duration::from_secs(4),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1])),
                leaf_pubkey: Some(k1),
                signing_key: Some(signing_k1),
                server_names: Arc::new(snis.clone()),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy,
            }),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let gen1 = security.generation();
        let pre_reload_seq = {
            let mut coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
            let init_seq = coordinator.allocate_probe_seq();
            coordinator.advance_global_fence(init_seq);
            coordinator.allocate_probe_seq()
        };
        let auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(snis),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        security
            .update_own_cert_status_if_generation_and_epoch(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
            )
            .unwrap();
        metrics.set_ready(true);

        let (first_eight_done_tx, first_eight_done_rx) = watch::channel(false);
        let first_eight_count = Arc::new(AtomicUsize::new(0));
        let stage1_done_count = Arc::new(AtomicUsize::new(0));
        let stage2b_hook = Arc::clone(&stage2b_active);
        state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
            if sni != "s8.example.com"
                && sni != "s9.example.com"
                && first_eight_count.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 8
            {
                let _ = first_eight_done_tx.send(true);
            }
            if stage1_done_count.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 10 {
                stage2b_hook.store(true, AtomicOrdering::Release);
            }
        })));
        state.set_stage1_worker_hook_for_test(Some(Arc::new(move |sni, _is_live| {
            let mut rx = first_eight_done_rx.clone();
            let is_overflow = sni == "s8.example.com" || sni == "s9.example.com";
            Box::pin(async move {
                if is_overflow {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            })
        })));

        let _ = time::timeout(
            Duration::from_secs(5),
            state.run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx),
        )
        .await
        .expect("Stage 2B background probe must finish promptly");
        state.set_stage1_worker_hook_for_test(None);
        state.set_stage1_consumed_hook_for_test(None);

        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        {
            let coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                coordinator
                    .sni_conflict_barriers
                    .get("s9.example.com")
                    .is_some_and(|&b| b > pre_reload_seq),
                "Stage 2B KeyPossessionProven (auth failure) on s9.example.com must remain fenced"
            );
        }

        let fenced = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen1,
                    expected_epoch_if_same_key: None,
                    probe_seq: pre_reload_seq,
                    authorization: OwnCertAuthorization {
                        uk_pubkey: k2,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["s9.example.com".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    },
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: HashMap::new(),
                },
                |_, _, _| Ok(gen1 + 1),
            )
            .expect_err("Stage 2B auth-failed s9.example.com must fence in-flight SIGHUP");
        assert!(fenced.contains("newer own_cert probe observation already applied"));

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c13_02_compute_own_cert_probe_delay_status_matrix() {
        let mut rng = rand::rngs::OsRng;
        let ttl = Duration::from_secs(900);
        let refresh_interval = ttl / 3;
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            ttl,
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let security = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();

        // 1. Unknown + None -> immediate probe (Duration::ZERO); Unknown + Some(60s) -> 60s.
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert_eq!(
            state.compute_own_cert_probe_delay(&security, &metrics, None),
            Duration::ZERO
        );
        assert_eq!(
            state.compute_own_cert_probe_delay(&security, &metrics, Some(Duration::from_secs(60))),
            Duration::from_secs(60)
        );

        // 2. VerifiedDistinct (fresh) -> capped by min(refresh_interval, remaining_ttl).
        let auth = OwnCertAuthorization {
            uk_pubkey: test_fp(0x41),
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                "127.0.0.1:443".parse().unwrap(),
            ]),
        };
        security
            .update_own_cert_status_if_generation_and_epoch(
                security.generation(),
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
            )
            .unwrap();
        let verified_delay = state.compute_own_cert_probe_delay(&security, &metrics, None);
        assert!(
            verified_delay <= refresh_interval && verified_delay > Duration::from_secs(290),
            "unexpected fresh VerifiedDistinct delay: {verified_delay:?}"
        );

        // 3. Conflicted + None -> refresh_interval (ttl / 3, never spins); Some(60s) -> 60s.
        let _ =
            security.latch_own_cert_conflicted_if_generation(security.generation(), Some(&metrics));
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert_eq!(
            state.compute_own_cert_probe_delay(&security, &metrics, None),
            refresh_interval
        );
        assert_eq!(
            state.compute_own_cert_probe_delay(&security, &metrics, Some(Duration::from_secs(60))),
            Duration::from_secs(60)
        );

        // 4. ExpiredNow transition clears readiness to 0 and returns Duration::ZERO when
        //    retry_backoff is None (never delays recovery by FLIGHT_PROBE_RETRY_BASE or ttl/3).
        let short_ttl = Duration::from_millis(40);
        let short_state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            short_ttl,
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let short_sec = SecurityState::new(
            None,
            Vec::new(),
            None,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let short_metrics = ServerMetrics::default();
        short_sec
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                short_sec.generation(),
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: test_fp(0x42),
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                        "127.0.0.1:443".parse().unwrap(),
                    ]),
                })),
                Some((&short_metrics, true)),
            )
            .unwrap();
        time::sleep(Duration::from_millis(60)).await;
        let expired_delay =
            short_state.compute_own_cert_probe_delay(&short_sec, &short_metrics, None);
        assert_eq!(expired_delay, Duration::ZERO);
        assert_eq!(short_sec.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(
            short_metrics
                .render()
                .contains("uncrowned_king_server_ready 0\n")
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c13_02_coalesced_reload_and_expiry_or_refresh_do_not_stall_while_pure_reload_skips_probe()
     {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k3], key_k3)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor_k3 = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let accepts_srv = Arc::clone(&accept_count);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        accepts_srv.fetch_add(1, AtomicOrdering::AcqRel);
                        let acc = acceptor_k3.clone();
                        conns.spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(100),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        // Long TTL (300s -> ttl/3 = 100s) so any stall would deterministically exceed the 3s timeout.
        let long_ttl = Duration::from_secs(300);
        let mut rng = rand::rngs::OsRng;
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            long_ttl,
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        ));
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let make_identity = || {
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1.clone()])),
                leaf_pubkey: Some(k1),
                signing_key: Some(Arc::clone(&signing_k1)),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            })
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            make_identity(),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let gen1 = security.generation();
        {
            let mut coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
            let init_seq = coordinator.allocate_probe_seq();
            coordinator.advance_global_fence(init_seq);
        }
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey: k1,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                })),
                Some((&metrics, true)),
            )
            .unwrap();
        let gen1_snap = security.authentication_snapshot();

        let (shut_tx, shut_rx) = watch::channel(false);
        let probe_completed = state.probe_completed_notifier();
        let probe_task = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx,
                Arc::clone(&metrics),
                None,
            )
            .expect("own_cert spawns background flight probe task");
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(accept_count.load(AtomicOrdering::Acquire), 0);

        let commit_healthy_next = || {
            let expected_gen = security.generation();
            let probe_seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let mut by_sni = HashMap::new();
            by_sni.insert("localhost".to_owned(), FallbackProfile::default());
            state
                .commit_own_cert_reload(
                    OwnCertCandidateReload {
                        expected_generation: expected_gen,
                        expected_epoch_if_same_key: None,
                        probe_seq,
                        authorization: OwnCertAuthorization {
                            uk_pubkey: k1,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(vec!["localhost".to_owned()]),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                        },
                        default_profile: FallbackProfile::default(),
                        profiles_by_sni: by_sni,
                    },
                    |exp_gen, exp_epoch, initial_status| {
                        security.replace_with_own_cert_status_if(
                            exp_gen,
                            exp_epoch,
                            None,
                            Vec::new(),
                            make_identity(),
                            uk_policy::PolicySet::default(),
                            Duration::from_secs(30),
                            initial_status,
                            Some((&metrics, true)),
                        )
                    },
                )
                .unwrap()
        };

        // 1. Pure healthy `commit_own_cert_reload` (plus a stale retired-Gen-1 expiry callback)
        //    MUST reschedule cleanly with ZERO extra probes.
        let gen2 = commit_healthy_next();
        assert!(gen2 > gen1);
        state.on_own_cert_lease_expired(
            gen1,
            gen1_snap.own_cert_status.state().epoch,
            &gen1_snap.own_cert_status,
            Some(&security),
            &metrics,
        );
        time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            accept_count.load(AtomicOrdering::Acquire),
            0,
            "pure healthy reload + retired-gen expiry must trigger zero extra probes"
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // 2. Path A: Coalesced `commit_own_cert_reload` (Gen 2 -> Gen 3) + immediate Gen 3
        //    TTL expiry (`on_own_cert_lease_expired`) with zero `.await` between them MUST NOT
        //    skip recovery for 100s (`ttl/3`); background loop must recover promptly!
        let path_a_done = probe_completed.notified();
        tokio::pin!(path_a_done);
        path_a_done.as_mut().enable();

        let gen3 = commit_healthy_next();
        assert!(gen3 > gen2);
        let gen3_snap = security.authentication_snapshot();
        let expired_epoch = match gen3_snap.own_cert_status.expire_if_stale(
            time::Instant::now() + long_ttl + Duration::from_secs(1),
            long_ttl,
        ) {
            OwnCertExpiryOutcome::ExpiredNow(ep) => ep,
            other => panic!("expected ExpiredNow on Gen 3, got {other:?}"),
        };
        state.on_own_cert_lease_expired(
            gen3,
            expired_epoch,
            &gen3_snap.own_cert_status,
            Some(&security),
            &metrics,
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        time::timeout(Duration::from_secs(3), path_a_done)
            .await
            .expect("coalesced reload + active lease expiry must trigger immediate recovery probe");
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
        let accepts_after_path_a = accept_count.load(AtomicOrdering::Acquire);
        assert!(accepts_after_path_a >= 1);

        // 3. Path B: Coalesced `commit_own_cert_reload` (Gen 3 -> Gen 4) + immediate
        //    `notify_probe_refresh()` with zero `.await` between them MUST execute a probe
        //    immediately rather than skipping via generation-change `continue`.
        let path_b_done = probe_completed.notified();
        tokio::pin!(path_b_done);
        path_b_done.as_mut().enable();

        let gen4 = commit_healthy_next();
        assert!(gen4 > gen3);
        state.notify_probe_refresh();

        time::timeout(Duration::from_secs(3), path_b_done)
            .await
            .expect("coalesced reload + notify_probe_refresh must run background probe promptly");
        let accepts_after_path_b = accept_count.load(AtomicOrdering::Acquire);
        assert!(
            accepts_after_path_b > accepts_after_path_a,
            "Path B explicit refresh must contact fallback backend"
        );

        // 4. Stale pre-commit `notify_probe_refresh()` cleared by a subsequent healthy
        //    `commit_own_cert_reload` (Gen 4 -> Gen 5) MUST NOT cause a spurious extra probe.
        state.notify_probe_refresh();
        let gen5 = commit_healthy_next();
        assert!(gen5 > gen4);
        time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            accept_count.load(AtomicOrdering::Acquire),
            accepts_after_path_b,
            "pre-commit notify_probe_refresh superseded by healthy reload must not trigger extra probe"
        );

        let _ = shut_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task)
            .await
            .expect("probe task must stop on shutdown");
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c13_02_commit_own_cert_reload_linearizes_refresh_request_and_preserves_on_err() {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::mpsc;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio_rustls::TlsAcceptor;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k3], key_k3)
            .unwrap();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor_k3 = TlsAcceptor::from(Arc::new(tls_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let accepts_srv = Arc::clone(&accept_count);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        accepts_srv.fetch_add(1, AtomicOrdering::AcqRel);
                        let acc = acceptor_k3.clone();
                        conns.spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 64];
                                let _ = time::timeout(
                                    Duration::from_millis(100),
                                    tls.read(&mut buf),
                                )
                                .await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let long_ttl = Duration::from_secs(300);
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let make_identity = || {
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1.clone()])),
                leaf_pubkey: Some(k1),
                signing_key: Some(Arc::clone(&signing_k1)),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            })
        };
        let make_harness = || {
            let mut rng = rand::rngs::OsRng;
            let state = Arc::new(StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rng).unwrap(),
                fb_addr.to_string(),
                "localhost".to_owned(),
                &["localhost".to_owned()],
                Duration::from_secs(2),
                long_ttl,
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1024,
            ));
            let security = SecurityState::new(
                None,
                Vec::new(),
                make_identity(),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let gen1 = security.generation();
            {
                let mut coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
                let init_seq = coordinator.allocate_probe_seq();
                coordinator.advance_global_fence(init_seq);
            }
            security
                .update_own_cert_status_if_generation_and_epoch_with_ready(
                    gen1,
                    0,
                    OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                        uk_pubkey: k1,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    })),
                    Some((&metrics, true)),
                )
                .unwrap();
            (state, security, metrics, gen1)
        };
        let make_reload = |state: &StealthState, expected_gen: u64| {
            let probe_seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let mut by_sni = HashMap::new();
            by_sni.insert("localhost".to_owned(), FallbackProfile::default());
            OwnCertCandidateReload {
                expected_generation: expected_gen,
                expected_epoch_if_same_key: None,
                probe_seq,
                authorization: OwnCertAuthorization {
                    uk_pubkey: k1,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                },
                default_profile: FallbackProfile::default(),
                profiles_by_sni: by_sni,
            }
        };

        // Case (a): Concurrent `notify_probe_refresh()` invoked from another thread AFTER
        // `replace_security` publishes Gen 2 and BEFORE `commit_own_cert_reload` clears
        // `probe_refresh_requested` and releases `probe_apply_lock` MUST block on
        // `probe_apply_lock`, serialize AFTER the clear, never be clobbered, and trigger an
        // immediate background probe (never stalling for `ttl/3 = 100s`).
        {
            let (state, security, metrics, gen1) = make_harness();
            let (shut_tx, shut_rx) = watch::channel(false);
            let probe_completed = state.probe_completed_notifier();
            let probe_task = state
                .spawn_flight_probe_task_with_backoff_for_test(
                    security.clone(),
                    shut_rx,
                    Arc::clone(&metrics),
                    None,
                )
                .expect("own_cert spawns background flight probe task");
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert_eq!(accept_count.load(AtomicOrdering::Acquire), 0);

            let probe_done = probe_completed.notified();
            tokio::pin!(probe_done);
            probe_done.as_mut().enable();

            let (entered_tx, entered_rx) = mpsc::channel::<()>();
            let (returned_tx, returned_rx) = mpsc::channel::<()>();
            let mut refresh_thread: Option<std::thread::JoinHandle<()>> = None;
            let state_for_thread = Arc::clone(&state);
            let metrics_for_replace = Arc::clone(&metrics);
            let reload = make_reload(&state, gen1);

            let gen2 = state
                .commit_own_cert_reload(reload, |exp_gen, exp_epoch, initial_status| {
                    let new_gen = security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        make_identity(),
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics_for_replace, true)),
                    )?;
                    assert_eq!(security.generation(), new_gen);

                    // Gen 2 is now publicly visible while `commit_own_cert_reload` still holds
                    // `probe_apply_lock`. Launch a concurrent caller of `notify_probe_refresh()`.
                    let t_state = Arc::clone(&state_for_thread);
                    refresh_thread = Some(std::thread::spawn(move || {
                        let _ = entered_tx.send(());
                        t_state.notify_probe_refresh();
                        let _ = returned_tx.send(());
                    }));
                    entered_rx
                        .recv_timeout(Duration::from_secs(2))
                        .expect("concurrent refresh thread must start");
                    assert!(
                        returned_rx
                            .recv_timeout(Duration::from_millis(50))
                            .is_err(),
                        "notify_probe_refresh must serialize behind probe_apply_lock instead of racing lock-free"
                    );
                    Ok(new_gen)
                })
                .expect("commit_own_cert_reload must publish Gen 2");
            assert!(gen2 > gen1);

            returned_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("notify_probe_refresh must complete once commit releases probe_apply_lock");
            refresh_thread
                .take()
                .expect("refresh thread must have been spawned")
                .join()
                .expect("refresh thread must not panic");

            time::timeout(Duration::from_secs(3), probe_done)
                .await
                .expect(
                    "concurrent post-publish notify_probe_refresh must not be clobbered by commit_own_cert_reload",
                );
            assert!(
                accept_count.load(AtomicOrdering::Acquire) >= 1,
                "post-publish notify_probe_refresh must contact fallback backend"
            );

            let _ = shut_tx.send(true);
            let _ = time::timeout(Duration::from_secs(2), probe_task)
                .await
                .expect("probe task must stop on shutdown");
        }

        // Case (b): When `replace_security` returns `Err(...)`, a pending
        // `probe_refresh_requested == true` on the unchanged active generation MUST be preserved
        // and still trigger an immediate background probe without waiting for backoff or `ttl/3`.
        {
            let accepts_before_b = accept_count.load(AtomicOrdering::Acquire);
            let (state, security, metrics, gen1) = make_harness();

            state.notify_probe_refresh();
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(coordinator.probe_refresh_requested);
            }

            let reload = make_reload(&state, gen1);
            let err = state
                .commit_own_cert_reload(reload, |_, _, _| Err("simulated epoch drift".to_owned()))
                .expect_err("failed replace_security must abort commit_own_cert_reload");
            assert!(err.contains("simulated epoch drift"), "{err}");
            assert_eq!(security.generation(), gen1);
            {
                let coordinator = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coordinator.probe_refresh_requested,
                    "failed replace_security must preserve pending probe_refresh_requested on Gen 1"
                );
            }

            let (shut_tx, shut_rx) = watch::channel(false);
            let probe_completed = state.probe_completed_notifier();
            let probe_done = probe_completed.notified();
            tokio::pin!(probe_done);
            probe_done.as_mut().enable();
            let probe_task = state
                .spawn_flight_probe_task_with_backoff_for_test(
                    security.clone(),
                    shut_rx,
                    Arc::clone(&metrics),
                    Some(Duration::from_secs(60)),
                )
                .expect("own_cert spawns background flight probe task");

            time::timeout(Duration::from_secs(3), probe_done)
                .await
                .expect(
                    "preserved probe_refresh_requested after failed commit must wake probe loop promptly",
                );
            assert!(
                accept_count.load(AtomicOrdering::Acquire) > accepts_before_b,
                "preserved refresh request must contact fallback backend"
            );

            let _ = shut_tx.send(true);
            let _ = time::timeout(Duration::from_secs(2), probe_task)
                .await
                .expect("probe task must stop on shutdown");
        }

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn se03_retired_gen_conflict_on_active_sni_wakes_immediate_unfenced_gen2_reprobe() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::AsyncWriteExt as _;
        use tokio_rustls::TlsAcceptor;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k2 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k2.as_ref()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut fb_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_k1], key_k1)
            .unwrap();
        fb_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let fb_acceptor = TlsAcceptor::from(Arc::new(fb_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = fb_acceptor.clone();
                        tokio::spawn(async move {
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = stop_rx.changed() => break,
                }
            }
        });

        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        // Long 300s TTL -> normal refresh interval is 100s; only an immediate
        // explicit refresh can wake the probe task within 3s.
        let long_ttl = Duration::from_secs(300);
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            fb_addr.to_string(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            long_ttl,
            ProxyProtocolVersion::default(),
            8,
            Duration::from_secs(300),
            1024,
        ));
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let make_identity = |pk: CertPublicKeyFingerprint, snis: Vec<String>| {
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: None,
                leaf_pubkey: Some(pk),
                signing_key: None,
                server_names: Arc::new(snis),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            })
        };
        let security = SecurityState::new(
            None,
            Vec::new(),
            make_identity(k1, vec!["localhost".to_owned()]),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let _ = state.record_active_own_cert_pubkey(k1);
        let gen1 = security.generation();
        let bg_gen1_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();

        // Commit Gen 2 (K2) keeping active SNI "localhost", while fallback now
        // serves quarantined prior UK key K1.
        let commit_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let gen2 = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen1,
                    expected_epoch_if_same_key: None,
                    probe_seq: commit_seq,
                    authorization: OwnCertAuthorization {
                        uk_pubkey: k2,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(vec!["localhost".to_owned()]),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    },
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: HashMap::new(),
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        make_identity(k2, vec!["localhost".to_owned()]),
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap();
        assert!(gen2 > gen1);

        let (shut_tx, shut_rx) = watch::channel(false);
        let (seq_before, fence_before) = {
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (coord.last_applied_probe_seq, coord.global_reload_fence_seq)
        };

        // 1. Retired-gen conflict on a REMOVED SNI must neither latch Gen 2,
        //    advance barriers, nor set probe_refresh_requested.
        let res_removed = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            0,
            bg_gen1_seq,
            Some(k1),
            OwnCertBackendOutcome::LiveConflicted {
                sni: "removed.example".to_owned(),
                pubkey_hex: format_sha256_hex(&k1.spki_sha256),
                conflicted_snis: vec!["removed.example".to_owned()],
            },
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(res_removed, None);
        {
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(!coord.probe_refresh_requested);
            assert_eq!(coord.last_applied_probe_seq, seq_before);
            assert_eq!(coord.global_reload_fence_seq, fence_before);
            assert!(coord.sni_conflict_barriers.is_empty());
        }

        // 2. Retired-gen conflict on ACTIVE SNI "localhost" must NOT directly
        //    latch Gen 2 or advance barriers, yet MUST set probe_refresh_requested
        //    and wake the background probe loop immediately (well under 100s TTL/3)
        //    so Gen 2 independently verifies fallback and latches Conflicted.
        let res_active = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            0,
            bg_gen1_seq,
            Some(k1),
            OwnCertBackendOutcome::LiveConflicted {
                sni: "localhost".to_owned(),
                pubkey_hex: format_sha256_hex(&k1.spki_sha256),
                conflicted_snis: vec!["localhost".to_owned()],
            },
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(res_active, None);
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        {
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                coord.probe_refresh_requested,
                "retired-gen conflict on active SNI must request immediate Gen 2 refresh"
            );
            assert_eq!(
                coord.last_applied_probe_seq, seq_before,
                "retired-gen observation must not advance last_applied_probe_seq"
            );
            assert_eq!(
                coord.global_reload_fence_seq, fence_before,
                "retired-gen observation must not advance global_reload_fence_seq"
            );
            assert!(coord.sni_conflict_barriers.is_empty());
        }

        let probe_completed = state.probe_completed_notifier();
        let done = probe_completed.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        let probe_task = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx,
                Arc::clone(&metrics),
                None,
            )
            .expect("own_cert spawns background flight probe task");

        time::timeout(Duration::from_secs(3), done)
            .await
            .expect("retired-gen active-SNI conflict must wake immediate Gen 2 re-probe");
        assert_eq!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::Conflicted,
            "fresh Gen 2 re-probe must independently detect quarantined prior UK key K1"
        );
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        let _ = shut_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task)
            .await
            .expect("probe task must stop on shutdown");
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn se_m1_in_flight_verified_probe_recovers_ttl_expired_unknown_and_respects_cancel_barrier()
     {
        let mut rng = rand::rngs::OsRng;
        let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
        let ttl = Duration::from_secs(30);
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            priv_key,
            "127.0.0.1:443".to_owned(),
            "localhost".to_owned(),
            &["localhost".to_owned()],
            Duration::from_secs(2),
            ttl,
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let k1 = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x22; 32],
        };
        let fb_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let identity = Some(StealthIdentitySnapshot {
            short_ids: Arc::new(Vec::new()),
            certs: None,
            leaf_pubkey: Some(k1),
            signing_key: None,
            server_names: Arc::new(vec!["localhost".to_owned()]),
            fallback_limits: FallbackRelayLimits::default(),
            fallback_auth_policy: FallbackAuthPolicy::default(),
        });
        let security = SecurityState::new(
            None,
            Vec::new(),
            identity,
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let gen1 = security.generation();

        // Install initial VerifiedDistinct at epoch 1.
        let initial_auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        let epoch1 = security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(initial_auth)),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(epoch1, 1);

        // Part A: Background refresh probe starts at epoch 1 (`probe_seq`), then
        // traffic path expires stale TTL -> Unknown at epoch 2 (`ready = 0`,
        // without advancing `last_applied_probe_seq`).
        let probe_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let snap1 = security.authentication_snapshot();
        let expired_epoch = match snap1
            .own_cert_status
            .expire_if_stale(time::Instant::now() + ttl + Duration::from_secs(1), ttl)
        {
            OwnCertExpiryOutcome::ExpiredNow(ep) => ep,
            other => panic!("expected ExpiredNow, got {other:?}"),
        };
        assert_eq!(expired_epoch, 2);
        state.on_own_cert_lease_expired(
            gen1,
            expired_epoch,
            &snap1.own_cert_status,
            Some(&security),
            &metrics,
        );
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // Completing the in-flight probe with fresh Verified evidence must
        // immediately restore VerifiedDistinct + ready = 1 (returning None,
        // NOT discarding into 5s backoff).
        let fresh_auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        let fresh_profile = FallbackProfile {
            total_flight_bytes: 3333,
            ..FallbackProfile::default()
        };
        let mut fresh_map = HashMap::new();
        fresh_map.insert("localhost".to_owned(), fresh_profile.clone());
        let next = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            epoch1,
            probe_seq,
            Some(k1),
            OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
                authorization: fresh_auth,
                default_profile: fresh_profile,
                profiles_by_sni: fresh_map,
            })),
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(next, None);
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        assert_eq!(
            security
                .authentication_snapshot()
                .own_cert_status
                .state()
                .epoch,
            3
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
        assert_eq!(state.fallback_profile().total_flight_bytes, 3333);

        // Delayed expiry callback for epoch 2 must not clobber restored ready = 1.
        state.on_own_cert_lease_expired(
            gen1,
            expired_epoch,
            &snap1.own_cert_status,
            Some(&security),
            &metrics,
        );
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // Part B: Cancellation barrier (`LiveVerificationCancelGuard`) advances
        // `last_applied_probe_seq` past an in-flight probe and sets
        // `pending_live_reverify_generation`: stale Verified probe MUST remain
        // fenced out and NOT overwrite conservative Unknown isolation.
        let epoch_before_cancel = security
            .authentication_snapshot()
            .own_cert_status
            .state()
            .epoch;
        let stale_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        {
            let mut coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let barrier_seq = coord.allocate_probe_seq();
            coord.advance_global_fence(barrier_seq);
            assert!(security.downgrade_own_cert_to_unknown_if_generation(gen1, Some(&metrics)));
            coord.pending_live_reverify_generation = Some(gen1);
        }
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        let fenced_res = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            epoch_before_cancel,
            stale_seq,
            Some(k1),
            OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
                authorization: OwnCertAuthorization {
                    uk_pubkey: k1,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                },
                default_profile: FallbackProfile::default(),
                profiles_by_sni: HashMap::new(),
            })),
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(fenced_res, Some(FLIGHT_PROBE_RETRY_BASE));
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Unknown);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // Part C: Conflicted latch must NEVER be overwritten by Verified recovery.
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(gen1, Some(&metrics)),
            Some(true)
        );
        let post_conflict_seq = state
            .probe_apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allocate_probe_seq();
        let conflicted_res = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            epoch_before_cancel,
            post_conflict_seq,
            Some(k1),
            OwnCertBackendOutcome::Verified(Box::new(OwnCertVerifiedOutcome {
                authorization: OwnCertAuthorization {
                    uk_pubkey: k1,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                },
                default_profile: FallbackProfile::default(),
                profiles_by_sni: HashMap::new(),
            })),
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(conflicted_res, Some(FLIGHT_PROBE_RETRY_BASE));
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn se_m2_replay_cache_saturation_records_resource_limit_not_replay_across_modes() {
        use tokio::io::AsyncWriteExt as _;
        use uk_stealth::client_hello::{StealthAuthInput, build_client_hello};

        let send_wire = |wire: Vec<u8>| async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.write_all(&wire).await.unwrap();
                client
            });
            let (server_tcp, _) = listener.accept().await.unwrap();
            let client_tcp = writer.await.unwrap();
            (server_tcp, client_tcp)
        };

        for mode in [StealthServerMode::OwnCert, StealthServerMode::Reality] {
            let mut rng = rand::rngs::OsRng;
            let priv_key = StealthPrivateKey::generate(&mut rng).unwrap();
            let pub_key = priv_key.public_key().unwrap();
            let short_id = ShortId([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]);
            let key_id = b"se-m2-key".to_vec();
            let cred = uk_auth::Credential::active(
                key_id.clone(),
                b"0123456789abcdef0123456789abcdef".to_vec(),
            )
            .unwrap();
            let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
            let uk_pubkey =
                uk_stealth::extract_cert_pubkey_fingerprint(generated.cert_der.as_ref()).unwrap();
            let signing_key =
                rustls::crypto::aws_lc_rs::sign::any_supported_type(&generated.key_der).unwrap();

            // Capacity = 1 so the 2nd distinct valid ClientHello hits ReplayCacheFull.
            let state = StealthState::new(
                mode,
                priv_key,
                "127.0.0.1:443".to_owned(),
                "localhost".to_owned(),
                &["localhost".to_owned()],
                Duration::from_secs(2),
                Duration::from_secs(60),
                ProxyProtocolVersion::default(),
                4,
                Duration::from_secs(300),
                1,
            );
            let snapshot = StealthIdentitySnapshot {
                short_ids: Arc::new(vec![(short_id.clone(), key_id)]),
                certs: (mode == StealthServerMode::OwnCert)
                    .then(|| Arc::new(vec![generated.cert_der])),
                leaf_pubkey: (mode == StealthServerMode::OwnCert).then_some(uk_pubkey),
                signing_key: (mode == StealthServerMode::OwnCert).then_some(signing_key),
                server_names: Arc::new(vec!["localhost".to_owned()]),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: FallbackAuthPolicy::default(),
            };
            let status = if mode == StealthServerMode::OwnCert {
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                    uk_pubkey,
                    verified_at: time::Instant::now(),
                    verified_snis: Arc::new(vec!["localhost".to_owned()]),
                    verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                        "127.0.0.1:443".parse().unwrap(),
                    ]),
                }))
            } else {
                OwnCertKeyStatus::Unknown
            };
            let auth_snapshot = AuthenticationSnapshot {
                generation: 1,
                tls_acceptor: None,
                credentials: Arc::new(vec![cred]),
                stealth: Some(snapshot),
                own_cert_status: OwnCertStatusHandle::new(status),
                auth_skew: Duration::from_secs(30),
            };
            let metrics = ServerMetrics::default();

            let ch1 = build_client_hello(
                &mut rng,
                uk_stealth::FingerprintProfile::Chrome,
                "localhost",
                Some(StealthAuthInput {
                    server_public_key: pub_key,
                    short_id: short_id.clone(),
                    unix_now: uk_auth::unix_now(),
                }),
                true,
            )
            .unwrap();
            let ch2 = build_client_hello(
                &mut rng,
                uk_stealth::FingerprintProfile::Chrome,
                "localhost",
                Some(StealthAuthInput {
                    server_public_key: pub_key,
                    short_id: short_id.clone(),
                    unix_now: uk_auth::unix_now(),
                }),
                true,
            )
            .unwrap();

            // 1. Fresh ClientHello #1 is admitted and fills replay_cache (1/1).
            let (srv1, cli1) = send_wire(ch1.wire_record.clone()).await;
            let adm1 = state
                .admit_or_fallback(srv1, &auth_snapshot, None, None, &metrics)
                .await
                .unwrap();
            assert!(matches!(adm1, StealthAdmission::Admitted(_)));
            drop((adm1, cli1));

            // 2. Fresh distinct ClientHello #2 hits ReplayCacheFull -> fails closed
            //    to Fallback and records reason="resource_limit", NOT replay!
            let (srv2, cli2) = send_wire(ch2.wire_record.clone()).await;
            let adm2 = state
                .admit_or_fallback(srv2, &auth_snapshot, None, None, &metrics)
                .await
                .unwrap();
            assert!(matches!(adm2, StealthAdmission::Fallback(_)));
            drop((adm2, cli2));

            let m_after_sat = metrics.render();
            assert!(
                m_after_sat.contains("uncrowned_king_server_stealth_replay_rejects_total 0\n"),
                "mode={mode:?} saturation must not increment stealth_replay_rejects_total:\n{m_after_sat}"
            );
            assert!(
                m_after_sat.contains(
                    "uncrowned_king_server_handshake_failures_total{reason=\"replay\"} 0\n"
                ),
                "mode={mode:?} saturation must not increment reason=replay:\n{m_after_sat}"
            );
            assert!(
                m_after_sat.contains(
                    "uncrowned_king_server_handshake_failures_total{reason=\"resource_limit\"} 1\n"
                ),
                "mode={mode:?} saturation must increment reason=resource_limit:\n{m_after_sat}"
            );

            // 3. Replaying exact ClientHello #1 while cache is full MUST still
            //    classify as genuine replay (both stealth_replay_rejects_total
            //    and reason="replay" increment, resource_limit stays 1).
            let (srv3, cli3) = send_wire(ch1.wire_record).await;
            let adm3 = state
                .admit_or_fallback(srv3, &auth_snapshot, None, None, &metrics)
                .await
                .unwrap();
            assert!(matches!(adm3, StealthAdmission::Fallback(_)));
            drop((adm3, cli3));

            let m_after_replay = metrics.render();
            assert!(
                m_after_replay.contains("uncrowned_king_server_stealth_replay_rejects_total 1\n"),
                "mode={mode:?} genuine replay must increment stealth_replay_rejects_total:\n{m_after_replay}"
            );
            assert!(
                m_after_replay.contains(
                    "uncrowned_king_server_handshake_failures_total{reason=\"replay\"} 1\n"
                ),
                "mode={mode:?} genuine replay must increment reason=replay:\n{m_after_replay}"
            );
            assert!(
                m_after_replay.contains(
                    "uncrowned_king_server_handshake_failures_total{reason=\"resource_limit\"} 1\n"
                ),
                "mode={mode:?} genuine replay must not increment reason=resource_limit:\n{m_after_replay}"
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_se_01_retired_gen_multi_sni_stage1_removed_first_wakes_gen2_reprobe() {
        use rustls::pki_types::pem::PemObject as _;
        use std::sync::atomic::AtomicBool;
        use tokio::io::AsyncWriteExt as _;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_clean =
            CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_clean =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k_clean = uk_stealth::extract_cert_pubkey_fingerprint(cert_clean.as_ref()).unwrap();
        let k2 = test_fp(0xc2);
        assert!(!k1.is_equivalent_ct(&k2) && !k1.is_equivalent_ct(&k_clean));
        assert!(!k2.is_equivalent_ct(&k_clean));

        let make_tls_cfg =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(cfg)
            };
        let tls_k1 = make_tls_cfg(cert_k1, key_k1);
        let tls_clean = make_tls_cfg(cert_clean, key_clean);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let make_identity = |pk: CertPublicKeyFingerprint, snis: Vec<String>| {
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: None,
                leaf_pubkey: Some(pk),
                signing_key: None,
                server_names: Arc::new(snis),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            })
        };

        let active_sni_serves_k1 = Arc::new(AtomicBool::new(true));
        let active_sni_probe_hits = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn({
            let tls_k1 = Arc::clone(&tls_k1);
            let tls_clean = Arc::clone(&tls_clean);
            let active_sni_serves_k1 = Arc::clone(&active_sni_serves_k1);
            let active_sni_probe_hits = Arc::clone(&active_sni_probe_hits);
            async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break };
                            let tls_k1 = Arc::clone(&tls_k1);
                            let tls_clean = Arc::clone(&tls_clean);
                            let active_sni_serves_k1 = Arc::clone(&active_sni_serves_k1);
                            let active_sni_probe_hits = Arc::clone(&active_sni_probe_hits);
                            conns.spawn(async move {
                                let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = accepted
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let cfg = if sni == "active.example.com" {
                                    active_sni_probe_hits.fetch_add(1, AtomicOrdering::AcqRel);
                                    if active_sni_serves_k1.load(AtomicOrdering::Acquire) {
                                        tls_k1
                                    } else {
                                        tls_clean
                                    }
                                } else {
                                    tls_k1
                                };
                                if let Ok(mut tls) = accepted.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            }
        });

        let long_ttl = Duration::from_secs(300);
        let gen1_snis = vec![
            "removed.example.com".to_owned(),
            "active.example.com".to_owned(),
        ];
        let gen2_snis = vec!["active.example.com".to_owned()];

        // --- Path 1: Gen 2 commits before either SNI finishes; "removed.example.com"
        //     conflicts first while "active.example.com" is held on a watch barrier.
        {
            active_sni_serves_k1.store(true, AtomicOrdering::Release);
            let state = Arc::new(StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
                fb_addr.to_string(),
                "active.example.com".to_owned(),
                &gen1_snis,
                Duration::from_secs(2),
                long_ttl,
                ProxyProtocolVersion::default(),
                8,
                Duration::from_secs(300),
                1024,
            ));
            let security = SecurityState::new(
                None,
                Vec::new(),
                make_identity(k1, gen1_snis.clone()),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let _ = state.record_active_own_cert_pubkey(k1);
            let gen1 = security.generation();
            let bg_gen1_seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let commit_seq = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allocate_probe_seq();
            let gen2 = state
                .commit_own_cert_reload(
                    OwnCertCandidateReload {
                        expected_generation: gen1,
                        expected_epoch_if_same_key: None,
                        probe_seq: commit_seq,
                        authorization: OwnCertAuthorization {
                            uk_pubkey: k2,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(gen2_snis.clone()),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                        },
                        default_profile: FallbackProfile::default(),
                        profiles_by_sni: HashMap::new(),
                    },
                    |exp_gen, exp_epoch, initial_status| {
                        security.replace_with_own_cert_status_if(
                            exp_gen,
                            exp_epoch,
                            None,
                            Vec::new(),
                            make_identity(k2, gen2_snis.clone()),
                            uk_policy::PolicySet::default(),
                            Duration::from_secs(30),
                            initial_status,
                            Some((&metrics, true)),
                        )
                    },
                )
                .unwrap();
            assert!(gen2 > gen1);

            let (seq_before, fence_before) = {
                let coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (coord.last_applied_probe_seq, coord.global_reload_fence_seq)
            };

            let (release_active_tx, release_active_rx) = watch::channel(false);
            let release_active_tx = Arc::new(release_active_tx);
            state.set_stage1_worker_hook_for_test(Some(Arc::new({
                let release_active_rx = release_active_rx.clone();
                move |sni, _is_live| {
                    let is_active = sni == "active.example.com";
                    let mut rx = release_active_rx.clone();
                    Box::pin(async move {
                        if is_active {
                            let _ = rx.wait_for(|&released| released).await;
                        }
                    })
                }
            })));
            state.set_stage1_consumed_hook_for_test(Some(Arc::new({
                let release_active_tx = Arc::clone(&release_active_tx);
                move |sni, _| {
                    if sni == "removed.example.com" {
                        let _ = release_active_tx.send(true);
                    }
                }
            })));

            let outcome = state
                .verify_own_cert_backends(
                    &security,
                    gen1,
                    Some(k1),
                    Some(&policy),
                    None,
                    &policy,
                    &gen1_snis,
                    &gen1_snis,
                    &[],
                    &[k1],
                    false,
                    &metrics,
                )
                .await;
            state.set_stage1_worker_hook_for_test(None);
            state.set_stage1_consumed_hook_for_test(None);

            match &outcome {
                OwnCertBackendOutcome::LiveConflicted {
                    sni,
                    conflicted_snis,
                    ..
                } => {
                    assert_eq!(sni, "removed.example.com");
                    assert!(
                        conflicted_snis
                            .iter()
                            .any(|name| name == "active.example.com"),
                        "retired Stage 1 must not abort/drop active SNI collision: {conflicted_snis:?}"
                    );
                }
                _ => panic!("expected LiveConflicted from Stage 1"),
            }

            let (shut_tx, shut_rx) = watch::channel(false);
            let next = state.apply_own_cert_background_probe_outcome(
                &security,
                gen1,
                0,
                bg_gen1_seq,
                Some(k1),
                outcome,
                &metrics,
                &shut_rx,
                None,
            );
            assert_eq!(next, None);
            assert!(matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ));
            {
                let coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coord.probe_refresh_requested,
                    "Path 1 retired multi-SNI conflict must request immediate Gen 2 refresh"
                );
                assert_eq!(
                    coord.last_applied_probe_seq, seq_before,
                    "c5_03 Part 6: retired-gen probe must not advance last_applied_probe_seq"
                );
                assert_eq!(
                    coord.global_reload_fence_seq, fence_before,
                    "c5_03 Part 6: retired-gen probe must not advance global_reload_fence_seq"
                );
                assert!(coord.sni_conflict_barriers.is_empty());
            }

            let probe_completed = state.probe_completed_notifier();
            let done = probe_completed.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            let probe_task = state
                .spawn_flight_probe_task_with_backoff_for_test(
                    security.clone(),
                    shut_rx,
                    Arc::clone(&metrics),
                    None,
                )
                .expect("own_cert spawns background flight probe task");
            time::timeout(Duration::from_secs(3), done)
                .await
                .expect("Path 1 must wake immediate Gen 2 re-probe well under 100s TTL/3");
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            let rendered = metrics.render();
            assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
            assert!(
                rendered
                    .contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
            );

            let _ = shut_tx.send(true);
            let _ = time::timeout(Duration::from_secs(2), probe_task)
                .await
                .expect("probe task must stop on shutdown");
        }

        // --- Path 2: "removed.example.com" collides while Gen 1 is STILL active,
        //     setting live_conflicted = Some("removed.example.com") + per-SNI barrier;
        //     SIGHUP then commits Gen 2 dropping "removed.example.com" and keeping
        //     "active.example.com"; finally "active.example.com" collides and must
        //     NOT be discarded by `if live_conflicted.is_none()`.
        {
            active_sni_serves_k1.store(true, AtomicOrdering::Release);
            let state = Arc::new(StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
                fb_addr.to_string(),
                "active.example.com".to_owned(),
                &gen1_snis,
                Duration::from_secs(2),
                long_ttl,
                ProxyProtocolVersion::default(),
                8,
                Duration::from_secs(300),
                1024,
            ));
            let security = SecurityState::new(
                None,
                Vec::new(),
                make_identity(k1, gen1_snis.clone()),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let _ = state.record_active_own_cert_pubkey(k1);
            let gen1 = security.generation();
            let (bg_gen1_seq, sighup_seq) = {
                let mut coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (coord.allocate_probe_seq(), coord.allocate_probe_seq())
            };

            let (removed_consumed_tx, mut removed_consumed_rx) = watch::channel(false);
            let removed_consumed_tx = Arc::new(removed_consumed_tx);
            let (release_active_tx, release_active_rx) = watch::channel(false);
            state.set_stage1_worker_hook_for_test(Some(Arc::new({
                let release_active_rx = release_active_rx.clone();
                move |sni, _is_live| {
                    let is_active = sni == "active.example.com";
                    let mut rx = release_active_rx.clone();
                    Box::pin(async move {
                        if is_active {
                            let _ = rx.wait_for(|&released| released).await;
                        }
                    })
                }
            })));
            state.set_stage1_consumed_hook_for_test(Some(Arc::new({
                let removed_consumed_tx = Arc::clone(&removed_consumed_tx);
                move |sni, _| {
                    if sni == "removed.example.com" {
                        let _ = removed_consumed_tx.send(true);
                    }
                }
            })));

            let bg_handle = tokio::spawn({
                let state = Arc::clone(&state);
                let security = security.clone();
                let policy = policy.clone();
                let gen1_snis = gen1_snis.clone();
                let metrics = Arc::clone(&metrics);
                async move {
                    state
                        .verify_own_cert_backends(
                            &security,
                            gen1,
                            Some(k1),
                            Some(&policy),
                            None,
                            &policy,
                            &gen1_snis,
                            &gen1_snis,
                            &[],
                            &[k1],
                            false,
                            &metrics,
                        )
                        .await
                }
            });

            time::timeout(
                Duration::from_secs(3),
                removed_consumed_rx.wait_for(|&done| done),
            )
            .await
            .expect("removed.example.com must collide first while Gen 1 is active")
            .unwrap();
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);

            // Commit Gen 2 dropping "removed.example.com" (not fenced by removed-SNI barrier).
            let gen2 = state
                .commit_own_cert_reload(
                    OwnCertCandidateReload {
                        expected_generation: gen1,
                        expected_epoch_if_same_key: None,
                        probe_seq: sighup_seq,
                        authorization: OwnCertAuthorization {
                            uk_pubkey: k2,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(gen2_snis.clone()),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                        },
                        default_profile: FallbackProfile::default(),
                        profiles_by_sni: HashMap::new(),
                    },
                    |exp_gen, exp_epoch, initial_status| {
                        security.replace_with_own_cert_status_if(
                            exp_gen,
                            exp_epoch,
                            None,
                            Vec::new(),
                            make_identity(k2, gen2_snis.clone()),
                            uk_policy::PolicySet::default(),
                            Duration::from_secs(30),
                            initial_status,
                            Some((&metrics, true)),
                        )
                    },
                )
                .unwrap();
            assert!(gen2 > gen1);

            let (seq_before, fence_before) = {
                let coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (coord.last_applied_probe_seq, coord.global_reload_fence_seq)
            };

            let _ = release_active_tx.send(true);
            let outcome = time::timeout(Duration::from_secs(3), bg_handle)
                .await
                .expect("Gen 1 background probe must complete")
                .unwrap();
            state.set_stage1_worker_hook_for_test(None);
            state.set_stage1_consumed_hook_for_test(None);

            match &outcome {
                OwnCertBackendOutcome::LiveConflicted {
                    sni,
                    conflicted_snis,
                    ..
                } => {
                    assert_eq!(sni, "removed.example.com");
                    assert!(
                        conflicted_snis
                            .iter()
                            .any(|name| name == "active.example.com"),
                        "Path 2 must retain active SNI collision instead of discarding when live_conflicted is already Some: {conflicted_snis:?}"
                    );
                }
                _ => panic!("expected LiveConflicted from Stage 1"),
            }

            let (shut_tx, shut_rx) = watch::channel(false);
            let next = state.apply_own_cert_background_probe_outcome(
                &security,
                gen1,
                0,
                bg_gen1_seq,
                Some(k1),
                outcome,
                &metrics,
                &shut_rx,
                None,
            );
            assert_eq!(next, None);
            {
                let coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(
                    coord.probe_refresh_requested,
                    "Path 2 active SNI collision must request immediate Gen 2 refresh"
                );
                assert_eq!(coord.last_applied_probe_seq, seq_before);
                assert_eq!(coord.global_reload_fence_seq, fence_before);
                assert!(coord.sni_conflict_barriers.is_empty());
            }

            let probe_completed = state.probe_completed_notifier();
            let done = probe_completed.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            let probe_task = state
                .spawn_flight_probe_task_with_backoff_for_test(
                    security.clone(),
                    shut_rx,
                    Arc::clone(&metrics),
                    None,
                )
                .expect("own_cert spawns background flight probe task");
            time::timeout(Duration::from_secs(3), done)
                .await
                .expect("Path 2 must wake immediate Gen 2 re-probe");
            assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
            assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

            let _ = shut_tx.send(true);
            let _ = time::timeout(Duration::from_secs(2), probe_task)
                .await
                .expect("probe task must stop on shutdown");
        }

        // --- Negative control: removed SNI collides with K1 while active SNI serves
        //     clean cert -> retired probe completes active SNI cleanly, must NOT set
        //     probe_refresh_requested or touch Gen 2 barriers.
        {
            active_sni_serves_k1.store(false, AtomicOrdering::Release);
            let hits_before = active_sni_probe_hits.load(AtomicOrdering::Acquire);
            let state = Arc::new(StealthState::new(
                StealthServerMode::OwnCert,
                StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
                fb_addr.to_string(),
                "active.example.com".to_owned(),
                &gen1_snis,
                Duration::from_secs(2),
                long_ttl,
                ProxyProtocolVersion::default(),
                8,
                Duration::from_secs(300),
                1024,
            ));
            let security = SecurityState::new(
                None,
                Vec::new(),
                make_identity(k1, gen1_snis.clone()),
                uk_policy::PolicySet::default(),
                Duration::from_secs(30),
            );
            let metrics = Arc::new(ServerMetrics::default());
            let _ = state.record_active_own_cert_pubkey(k1);
            let gen1 = security.generation();
            let (bg_gen1_seq, commit_seq) = {
                let mut coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (coord.allocate_probe_seq(), coord.allocate_probe_seq())
            };
            let _gen2 = state
                .commit_own_cert_reload(
                    OwnCertCandidateReload {
                        expected_generation: gen1,
                        expected_epoch_if_same_key: None,
                        probe_seq: commit_seq,
                        authorization: OwnCertAuthorization {
                            uk_pubkey: k2,
                            verified_at: time::Instant::now(),
                            verified_snis: Arc::new(gen2_snis.clone()),
                            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                        },
                        default_profile: FallbackProfile::default(),
                        profiles_by_sni: HashMap::new(),
                    },
                    |exp_gen, exp_epoch, initial_status| {
                        security.replace_with_own_cert_status_if(
                            exp_gen,
                            exp_epoch,
                            None,
                            Vec::new(),
                            make_identity(k2, gen2_snis.clone()),
                            uk_policy::PolicySet::default(),
                            Duration::from_secs(30),
                            initial_status,
                            Some((&metrics, true)),
                        )
                    },
                )
                .unwrap();

            let (seq_before, fence_before) = {
                let coord = state
                    .probe_apply_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (coord.last_applied_probe_seq, coord.global_reload_fence_seq)
            };

            let (release_active_tx, release_active_rx) = watch::channel(false);
            let release_active_tx = Arc::new(release_active_tx);
            state.set_stage1_worker_hook_for_test(Some(Arc::new({
                let release_active_rx = release_active_rx.clone();
                move |sni, _is_live| {
                    let is_active = sni == "active.example.com";
                    let mut rx = release_active_rx.clone();
                    Box::pin(async move {
                        if is_active {
                            let _ = rx.wait_for(|&released| released).await;
                        }
                    })
                }
            })));
            state.set_stage1_consumed_hook_for_test(Some(Arc::new({
                let release_active_tx = Arc::clone(&release_active_tx);
                move |sni, _| {
                    if sni == "removed.example.com" {
                        let _ = release_active_tx.send(true);
                    }
                }
            })));

            let outcome = state
                .verify_own_cert_backends(
                    &security,
                    gen1,
                    Some(k1),
                    Some(&policy),
                    None,
                    &policy,
                    &gen1_snis,
                    &gen1_snis,
                    &[],
                    &[k1],
                    false,
                    &metrics,
                )
                .await;
            state.set_stage1_worker_hook_for_test(None);
            state.set_stage1_consumed_hook_for_test(None);

            assert!(
                active_sni_probe_hits.load(AtomicOrdering::Acquire) > hits_before,
                "active.example.com must have been probed before concluding no active conflict"
            );
            match &outcome {
                OwnCertBackendOutcome::LiveConflicted {
                    sni,
                    conflicted_snis,
                    ..
                } => {
                    assert_eq!(sni, "removed.example.com");
                    assert_eq!(conflicted_snis, &vec!["removed.example.com".to_owned()]);
                }
                _ => panic!("expected LiveConflicted from Stage 1"),
            }

            let (_shut_tx, shut_rx) = watch::channel(false);
            let next = state.apply_own_cert_background_probe_outcome(
                &security,
                gen1,
                0,
                bg_gen1_seq,
                Some(k1),
                outcome,
                &metrics,
                &shut_rx,
                None,
            );
            assert_eq!(next, None);
            assert!(matches!(
                security.own_cert_key_status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ));
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                !coord.probe_refresh_requested,
                "removed-SNI-only conflict must not trigger spurious Gen 2 refresh"
            );
            assert_eq!(coord.last_applied_probe_seq, seq_before);
            assert_eq!(coord.global_reload_fence_seq, fence_before);
            assert!(coord.sni_conflict_barriers.is_empty());
        }

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c2_se_01_retired_gen_multi_sni_stage2b_removed_first_wakes_gen2_reprobe() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::AsyncWriteExt as _;

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_clean =
            CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_clean =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k_clean = uk_stealth::extract_cert_pubkey_fingerprint(cert_clean.as_ref()).unwrap();
        let k2 = test_fp(0xc3);
        assert!(!k1.is_equivalent_ct(&k2) && !k1.is_equivalent_ct(&k_clean));
        assert!(!k2.is_equivalent_ct(&k_clean));

        let make_tls_cfg =
            |cert: CertificateDer<'static>, key: rustls::pki_types::PrivateKeyDer<'static>| {
                let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
                let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap();
                cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                Arc::new(cfg)
            };
        let tls_k1 = make_tls_cfg(cert_k1, key_k1);
        let tls_clean = make_tls_cfg(cert_clean, key_clean);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };
        let make_identity = |pk: CertPublicKeyFingerprint, snis: Vec<String>| {
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: None,
                leaf_pubkey: Some(pk),
                signing_key: None,
                server_names: Arc::new(snis),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            })
        };

        // 13 SNIs: 8 retained (`sni-0..7`), 4 in Stage 2B Wave 1 (`removed-0..3`,
        // matching `FLIGHT_PROBE_CONCURRENCY == 4`), and 1 queued in Wave 2
        // (`active-overflow.example.com`). Wave 2 cannot even connect until at
        // least one Wave 1 removed SNI finishes and is processed by Stage 2B.
        let mut gen1_snis: Vec<String> = (0..MAX_RETAINED_SHAPING_SESSIONS)
            .map(|i| format!("sni-{i}.example.com"))
            .collect();
        for i in 0..FLIGHT_PROBE_CONCURRENCY {
            gen1_snis.push(format!("removed-{i}.example.com"));
        }
        gen1_snis.push("active-overflow.example.com".to_owned());
        let gen2_snis = vec!["active-overflow.example.com".to_owned()];

        let per_sni_hits: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let active_stage2b_hits = Arc::new(AtomicUsize::new(0));
        let (stage2b_arrived_tx, mut stage2b_arrived_rx) = watch::channel(false);
        let stage2b_arrived_tx = Arc::new(stage2b_arrived_tx);
        let (gen2_committed_tx, gen2_committed_rx) = watch::channel(false);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let fb_task = tokio::spawn({
            let tls_k1 = Arc::clone(&tls_k1);
            let tls_clean = Arc::clone(&tls_clean);
            let per_sni_hits = Arc::clone(&per_sni_hits);
            let active_stage2b_hits = Arc::clone(&active_stage2b_hits);
            let stage2b_arrived_tx = Arc::clone(&stage2b_arrived_tx);
            let gen2_committed_rx = gen2_committed_rx.clone();
            async move {
                let mut conns = JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        res = listener.accept() => {
                            let Ok((tcp, _)) = res else { break };
                            let tls_k1 = Arc::clone(&tls_k1);
                            let tls_clean = Arc::clone(&tls_clean);
                            let per_sni_hits = Arc::clone(&per_sni_hits);
                            let active_stage2b_hits = Arc::clone(&active_stage2b_hits);
                            let stage2b_arrived_tx = Arc::clone(&stage2b_arrived_tx);
                            let mut gen2_committed_rx = gen2_committed_rx.clone();
                            conns.spawn(async move {
                                let Ok(accepted) = tokio_rustls::LazyConfigAcceptor::new(
                                    rustls::server::Acceptor::default(),
                                    tcp,
                                )
                                .await
                                else {
                                    return;
                                };
                                let sni = accepted
                                    .client_hello()
                                    .server_name()
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                let hit = {
                                    let mut map = per_sni_hits
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let entry = map.entry(sni.clone()).or_insert(0);
                                    *entry += 1;
                                    *entry
                                };
                                let is_overflow = sni.starts_with("removed-")
                                    || sni == "active-overflow.example.com";
                                let cfg = if is_overflow && hit >= 2 {
                                    if sni.starts_with("removed-") {
                                        let _ = stage2b_arrived_tx.send(true);
                                        let _ = gen2_committed_rx.wait_for(|&done| done).await;
                                    } else {
                                        active_stage2b_hits.fetch_add(1, AtomicOrdering::AcqRel);
                                    }
                                    tls_k1
                                } else {
                                    tls_clean
                                };
                                if let Ok(mut tls) = accepted.into_stream(cfg).await {
                                    let _ = tls.flush().await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            }
        });

        let long_ttl = Duration::from_secs(300);
        let state = Arc::new(StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap(),
            fb_addr.to_string(),
            "sni-0.example.com".to_owned(),
            &gen1_snis,
            Duration::from_secs(2),
            long_ttl,
            ProxyProtocolVersion::default(),
            8,
            Duration::from_secs(300),
            1024,
        ));
        let security = SecurityState::new(
            None,
            Vec::new(),
            make_identity(k1, gen1_snis.clone()),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = Arc::new(ServerMetrics::default());
        let _ = state.record_active_own_cert_pubkey(k1);
        let gen1 = security.generation();
        let (bg_gen1_seq, commit_seq) = {
            let mut coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (coord.allocate_probe_seq(), coord.allocate_probe_seq())
        };

        // Deterministically ensure `sni-0..7` fill all 8 `retained_shaping_by_sni`
        // slots so `removed-0..3` and `active-overflow.example.com` always spill
        // into Stage 2B.
        let retained_done = Arc::new(AtomicUsize::new(0));
        let (release_overflow_tx, release_overflow_rx) = watch::channel(false);
        let release_overflow_tx = Arc::new(release_overflow_tx);
        state.set_stage1_worker_hook_for_test(Some(Arc::new({
            let release_overflow_rx = release_overflow_rx.clone();
            move |sni, _is_live| {
                let hold = sni.starts_with("removed-") || sni == "active-overflow.example.com";
                let mut rx = release_overflow_rx.clone();
                Box::pin(async move {
                    if hold {
                        let _ = rx.wait_for(|&released| released).await;
                    }
                })
            }
        })));
        state.set_stage1_consumed_hook_for_test(Some(Arc::new({
            let retained_done = Arc::clone(&retained_done);
            let release_overflow_tx = Arc::clone(&release_overflow_tx);
            move |sni, _| {
                if sni.starts_with("sni-")
                    && retained_done.fetch_add(1, AtomicOrdering::AcqRel) + 1
                        >= MAX_RETAINED_SHAPING_SESSIONS
                {
                    let _ = release_overflow_tx.send(true);
                }
            }
        })));

        let bg_handle = tokio::spawn({
            let state = Arc::clone(&state);
            let security = security.clone();
            let policy = policy.clone();
            let gen1_snis = gen1_snis.clone();
            let metrics = Arc::clone(&metrics);
            async move {
                state
                    .verify_own_cert_backends(
                        &security,
                        gen1,
                        Some(k1),
                        Some(&policy),
                        None,
                        &policy,
                        &gen1_snis,
                        &gen1_snis,
                        &[],
                        &[k1],
                        false,
                        &metrics,
                    )
                    .await
            }
        });

        // Wait for Stage 2B Wave 1 (`removed-*`) to connect, then commit Gen 2
        // keeping only `active-overflow.example.com`, and release Stage 2B.
        time::timeout(
            Duration::from_secs(5),
            stage2b_arrived_rx.wait_for(|&arrived| arrived),
        )
        .await
        .expect("Stage 2B Wave 1 must start for removed overflow SNIs")
        .unwrap();
        let gen2 = state
            .commit_own_cert_reload(
                OwnCertCandidateReload {
                    expected_generation: gen1,
                    expected_epoch_if_same_key: None,
                    probe_seq: commit_seq,
                    authorization: OwnCertAuthorization {
                        uk_pubkey: k2,
                        verified_at: time::Instant::now(),
                        verified_snis: Arc::new(gen2_snis.clone()),
                        verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
                    },
                    default_profile: FallbackProfile::default(),
                    profiles_by_sni: HashMap::new(),
                },
                |exp_gen, exp_epoch, initial_status| {
                    security.replace_with_own_cert_status_if(
                        exp_gen,
                        exp_epoch,
                        None,
                        Vec::new(),
                        make_identity(k2, gen2_snis.clone()),
                        uk_policy::PolicySet::default(),
                        Duration::from_secs(30),
                        initial_status,
                        Some((&metrics, true)),
                    )
                },
            )
            .unwrap();
        assert!(gen2 > gen1);

        let (seq_before, fence_before) = {
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (coord.last_applied_probe_seq, coord.global_reload_fence_seq)
        };
        let _ = gen2_committed_tx.send(true);

        let outcome = time::timeout(Duration::from_secs(5), bg_handle)
            .await
            .expect("Gen 1 Stage 2B background probe must finish")
            .unwrap();
        state.set_stage1_worker_hook_for_test(None);
        state.set_stage1_consumed_hook_for_test(None);

        assert!(
            active_stage2b_hits.load(AtomicOrdering::Acquire) >= 1,
            "Stage 2B Wave 2 active-overflow.example.com must not be aborted before probing"
        );
        match &outcome {
            OwnCertBackendOutcome::LiveConflicted {
                sni,
                conflicted_snis,
                ..
            } => {
                assert!(
                    sni.starts_with("removed-"),
                    "expected a Wave 1 removed SNI to collide first, got {sni}"
                );
                assert!(
                    conflicted_snis
                        .iter()
                        .any(|name| name == "active-overflow.example.com"),
                    "retired Stage 2B must retain active-overflow.example.com collision: {conflicted_snis:?}"
                );
            }
            _ => panic!("expected LiveConflicted from Stage 2B"),
        }

        let (shut_tx, shut_rx) = watch::channel(false);
        let next = state.apply_own_cert_background_probe_outcome(
            &security,
            gen1,
            0,
            bg_gen1_seq,
            Some(k1),
            outcome,
            &metrics,
            &shut_rx,
            None,
        );
        assert_eq!(next, None);
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        {
            let coord = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                coord.probe_refresh_requested,
                "Stage 2B retired active-SNI collision must request immediate Gen 2 refresh"
            );
            assert_eq!(
                coord.last_applied_probe_seq, seq_before,
                "c5_03 Part 6: retired Stage 2B probe must not advance last_applied_probe_seq"
            );
            assert_eq!(
                coord.global_reload_fence_seq, fence_before,
                "c5_03 Part 6: retired Stage 2B probe must not advance global_reload_fence_seq"
            );
            assert!(coord.sni_conflict_barriers.is_empty());
        }

        let probe_completed = state.probe_completed_notifier();
        let done = probe_completed.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        let probe_task = state
            .spawn_flight_probe_task_with_backoff_for_test(
                security.clone(),
                shut_rx,
                Arc::clone(&metrics),
                None,
            )
            .expect("own_cert spawns background flight probe task");
        time::timeout(Duration::from_secs(3), done)
            .await
            .expect("Stage 2B retired active-SNI collision must wake immediate Gen 2 re-probe");
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        let rendered = metrics.render();
        assert!(rendered.contains("uncrowned_king_server_ready 0\n"));
        assert!(
            rendered.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1\n")
        );

        let _ = shut_tx.send(true);
        let _ = time::timeout(Duration::from_secs(2), probe_task)
            .await
            .expect("probe task must stop on shutdown");
        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c3_se_01_stage2b_live_conflict_fences_disjoint_stage2a_key_rotation_sighup() {
        use rustls::pki_types::pem::PemObject as _;
        use tokio::io::AsyncWriteExt as _;

        #[derive(Clone, Copy)]
        enum WildcardBackendMode {
            AllClean,
            AllCollidingK1,
            OnlyOverflowCollidingK1,
        }

        let ca_der = CertificateDer::from_pem_slice(WILDCARD_TEST_CA_PEM.as_bytes()).unwrap();
        let cert_k1 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_B_PEM.as_bytes()).unwrap();
        let key_k1 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_B_PEM.as_bytes())
                .unwrap();
        let cert_k3 = CertificateDer::from_pem_slice(WILDCARD_TEST_CERT_C_PEM.as_bytes()).unwrap();
        let key_k3 =
            rustls::pki_types::PrivateKeyDer::from_pem_slice(WILDCARD_TEST_KEY_C_PEM.as_bytes())
                .unwrap();
        let k1 = uk_stealth::extract_cert_pubkey_fingerprint(cert_k1.as_ref()).unwrap();
        let k2 = test_fp(0x22);

        let make_cfg = |cert: CertificateDer<'static>,
                        key: rustls::pki_types::PrivateKeyDer<'static>| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(cfg)
        };
        let tls_k1 = make_cfg(cert_k1.clone(), key_k1.clone_key());
        let tls_k3 = make_cfg(cert_k3, key_k3);

        // 10 SNIs (`s0..s9`): 8 retained for Stage 2A (`s0..s7`), `s8..s9` overflow into Stage 2B.
        let all_snis: Vec<String> = (0..10).map(|i| format!("s{i}.example.com")).collect();
        let stage2a_snis: Vec<String> = (0..8).map(|i| format!("s{i}.example.com")).collect();
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_der]),
            pinned_cert_sha256: Vec::new(),
            unix_now: None,
        };

        let backend_mode = Arc::new(Mutex::new(WildcardBackendMode::AllClean));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let mode_srv = Arc::clone(&backend_mode);
        let fb_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break };
                        let tls_k1 = Arc::clone(&tls_k1);
                        let tls_k3 = Arc::clone(&tls_k3);
                        let mode = *mode_srv
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        conns.spawn(async move {
                            let Ok(acc) = tokio_rustls::LazyConfigAcceptor::new(
                                rustls::server::Acceptor::default(),
                                tcp,
                            )
                            .await
                            else {
                                return;
                            };
                            let sni = acc
                                .client_hello()
                                .server_name()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let serve_k1 = match mode {
                                WildcardBackendMode::AllClean => false,
                                WildcardBackendMode::AllCollidingK1 => true,
                                WildcardBackendMode::OnlyOverflowCollidingK1 => {
                                    sni == "s8.example.com" || sni == "s9.example.com"
                                }
                            };
                            let cfg = if serve_k1 { tls_k1 } else { tls_k3 };
                            if let Ok(mut tls) = acc.into_stream(cfg).await {
                                let _ = tls.flush().await;
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let mut rng = rand::rngs::OsRng;
        let state = StealthState::new(
            StealthServerMode::OwnCert,
            StealthPrivateKey::generate(&mut rng).unwrap(),
            fb_addr.to_string(),
            "s0.example.com".to_owned(),
            &all_snis,
            Duration::from_secs(2),
            Duration::from_secs(30),
            ProxyProtocolVersion::default(),
            4,
            Duration::from_secs(300),
            1024,
        );
        let signing_k1 = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_k1).unwrap();
        let security = SecurityState::new(
            None,
            Vec::new(),
            Some(StealthIdentitySnapshot {
                short_ids: Arc::new(Vec::new()),
                certs: Some(Arc::new(vec![cert_k1])),
                leaf_pubkey: Some(k1),
                signing_key: Some(signing_k1),
                server_names: Arc::new(all_snis.clone()),
                fallback_limits: FallbackRelayLimits::default(),
                fallback_auth_policy: policy.clone(),
            }),
            uk_policy::PolicySet::default(),
            Duration::from_secs(30),
        );
        let metrics = ServerMetrics::default();
        let (_shut_tx, shut_rx) = watch::channel(false);
        let gen1 = security.generation();
        {
            let mut coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(coordinator.try_record_uk_pubkey(k1), Ok(true));
            let init_seq = coordinator.allocate_probe_seq();
            coordinator.advance_global_fence(init_seq);
        }
        let auth = OwnCertAuthorization {
            uk_pubkey: k1,
            verified_at: time::Instant::now(),
            verified_snis: Arc::new(all_snis),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![fb_addr]),
        };
        security
            .update_own_cert_status_if_generation_and_epoch(
                gen1,
                0,
                OwnCertKeyStatus::VerifiedDistinct(Arc::new(auth)),
            )
            .unwrap();
        metrics.set_ready(true);

        // 1. Pre-flip concurrent key-rotation SIGHUP (`K1 -> K2`) shrinks `server_names` to
        //    the Stage-2A subset `s0..s7` (disjoint from Stage-2B `missing_snis = [s8, s9]`)
        //    while the backend is still serving clean `K3`.
        let stale_in_flight = state
            .probe_candidate_own_cert(
                &security,
                &stage2a_snis,
                Some(k1),
                Some(&policy),
                k2,
                &policy,
                &metrics,
            )
            .await
            .expect("pre-flip K1 -> K2 probe for s0..s7 must succeed while backend is clean");
        assert_eq!(stale_in_flight.expected_generation, gen1);
        assert_eq!(stale_in_flight.expected_epoch_if_same_key, None);
        let stale_reload_seq = stale_in_flight.probe_seq;

        // 2. Deterministically fill Stage 2A with `s0..s7` during Stage 1, then flip the
        //    shared wildcard fallback cert (`*.example.com`, covering ALL `s0..s9`) to live
        //    key `K1` right after Stage 1 finishes and before Stage 2B connects on `s8..s9`.
        let (first_eight_done_tx, first_eight_done_rx) = watch::channel(false);
        let first_eight_count = Arc::new(AtomicUsize::new(0));
        let stage1_done_count = Arc::new(AtomicUsize::new(0));
        let mode_hook = Arc::clone(&backend_mode);
        state.set_stage1_consumed_hook_for_test(Some(Arc::new(move |sni, _ts| {
            if sni != "s8.example.com"
                && sni != "s9.example.com"
                && first_eight_count.fetch_add(1, AtomicOrdering::AcqRel) + 1
                    >= MAX_RETAINED_SHAPING_SESSIONS
            {
                let _ = first_eight_done_tx.send(true);
            }
            if stage1_done_count.fetch_add(1, AtomicOrdering::AcqRel) + 1 >= 10 {
                *mode_hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    WildcardBackendMode::AllCollidingK1;
            }
        })));
        state.set_stage1_worker_hook_for_test(Some(Arc::new(move |sni, _is_live| {
            let mut rx = first_eight_done_rx.clone();
            let is_overflow = sni == "s8.example.com" || sni == "s9.example.com";
            Box::pin(async move {
                if is_overflow {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                }
            })
        })));

        let _ = time::timeout(
            Duration::from_secs(5),
            state.run_own_cert_background_probe_cycle_for_test(&security, &metrics, &shut_rx),
        )
        .await
        .expect("Stage 2B background probe cycle must complete within timeout");
        state.set_stage1_worker_hook_for_test(None);
        state.set_stage1_consumed_hook_for_test(None);

        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));
        {
            let coordinator = state
                .probe_apply_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(
                coordinator.global_reload_fence_seq > stale_reload_seq,
                "active-generation Stage 2B live conflict must advance global_reload_fence_seq \
                 past pre-flip reload_seq ({} <= {})",
                coordinator.global_reload_fence_seq,
                stale_reload_seq
            );
            assert!(
                coordinator
                    .sni_conflict_barriers
                    .get("s8.example.com")
                    .is_some_and(|&b| b > stale_reload_seq)
                    || coordinator
                        .sni_conflict_barriers
                        .get("s9.example.com")
                        .is_some_and(|&b| b > stale_reload_seq),
                "Stage 2B must preserve per-SNI conflict barriers alongside global fence"
            );
        }

        // 3. The stale pre-flip `K1 -> K2` SIGHUP retaining only disjoint Stage-2A SNIs
        //    `s0..s7` MUST be fenced and MUST NOT overwrite `Conflicted` / `ready=0`.
        let fenced_err = state
            .commit_own_cert_reload(stale_in_flight, |exp_gen, exp_epoch, initial_status| {
                security.replace_with_own_cert_status_if(
                    exp_gen,
                    exp_epoch,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    initial_status,
                    Some((&metrics, true)),
                )
            })
            .expect_err(
                "Stage 2B live conflict must fence stale pre-flip key-rotation SIGHUP targeting Stage-2A SNIs",
            );
        assert!(
            fenced_err.contains("newer own_cert probe observation already applied"),
            "unexpected fence error: {fenced_err}"
        );
        assert_eq!(security.generation(), gen1);
        assert_eq!(security.own_cert_key_status(), OwnCertKeyStatus::Conflicted);
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // 4. Verify zero recovery starvation (`c12_01`): once `s0..s7` are verified clean
        //    post-flip while `s8..s9` remain colliding `K1`, a fresh `K1 -> K2` SIGHUP
        //    dropping `s8..s9` succeeds and restores `VerifiedDistinct` + `ready=1` on the
        //    first attempt.
        *backend_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            WildcardBackendMode::OnlyOverflowCollidingK1;
        let fresh_recovery = state
            .probe_candidate_own_cert(
                &security,
                &stage2a_snis,
                Some(k1),
                Some(&policy),
                k2,
                &policy,
                &metrics,
            )
            .await
            .expect("fresh post-flip K1 -> K2 probe for clean s0..s7 must succeed");
        let gen2 = state
            .commit_own_cert_reload(fresh_recovery, |exp_gen, exp_epoch, initial_status| {
                security.replace_with_own_cert_status_if(
                    exp_gen,
                    exp_epoch,
                    None,
                    Vec::new(),
                    None,
                    uk_policy::PolicySet::default(),
                    Duration::from_secs(30),
                    initial_status,
                    Some((&metrics, true)),
                )
            })
            .expect("fresh post-flip recovery SIGHUP must commit without starvation");
        assert!(gen2 > gen1);
        assert!(matches!(
            security.own_cert_key_status(),
            OwnCertKeyStatus::VerifiedDistinct(_)
        ));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        let _ = stop_tx.send(true);
        let _ = fb_task.await;
    }
}
