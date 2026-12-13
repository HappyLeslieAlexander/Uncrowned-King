use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{sync::watch, time::Instant};
use tokio_rustls::TlsAcceptor;
use uk_auth::{AuthenticatedIdentity, Credential};
use uk_policy::PolicySet;
use uk_stealth::CertPublicKeyFingerprint;

use crate::observability::ServerMetrics;
use crate::stealth::StealthIdentitySnapshot;

const INITIAL_GENERATION: u64 = 1;

/// Concrete dialed fallback endpoint bound into an `own_cert` lease check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SelectedFallbackEndpoint {
    /// Dialed Unix domain socket path.
    #[cfg_attr(not(unix), allow(dead_code))]
    Unix(PathBuf),
    /// Dialed TCP socket address.
    Tcp(SocketAddr),
}

/// Fallback destination endpoints positively authenticated for an `own_cert`
/// security generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifiedFallbackEndpoints {
    /// Verified Unix domain socket fallback destination.
    #[cfg_attr(not(unix), allow(dead_code))]
    Unix(PathBuf),
    /// Verified TCP socket addresses for `fallback_dest`.
    Tcp(Vec<SocketAddr>),
}

impl VerifiedFallbackEndpoints {
    pub(crate) fn contains_endpoint(&self, endpoint: &SelectedFallbackEndpoint) -> bool {
        match (self, endpoint) {
            (Self::Unix(path), SelectedFallbackEndpoint::Unix(selected)) => path == selected,
            (Self::Tcp(addrs), SelectedFallbackEndpoint::Tcp(selected)) => addrs.contains(selected),
            _ => false,
        }
    }
}

/// Cryptographic authorization binding an `own_cert` generation's UK public key
/// to the specific fallback SNIs and endpoints proven distinct and authentic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnCertAuthorization {
    pub(crate) uk_pubkey: CertPublicKeyFingerprint,
    pub(crate) verified_at: Instant,
    pub(crate) verified_snis: Arc<Vec<String>>,
    pub(crate) verified_endpoints: VerifiedFallbackEndpoints,
}

/// Fail-closed runtime status of `own_cert` public-key separation and fallback
/// identity authentication for a single [`SecurityGeneration`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnCertKeyStatus {
    /// Fallback identity/separation has not been positively verified (or has
    /// expired past `fallback_verification_ttl`). Treated as fail-closed.
    Unknown,
    /// Fallback endpoints passed strict TLS 1.3 identity verification for all
    /// configured `server_names` with a public key distinct from `uk_pubkey`.
    VerifiedDistinct(Arc<OwnCertAuthorization>),
    /// At least one probed fallback target proved possession of a public key
    /// equivalent to this generation's UK leaf certificate. Latched for the
    /// remainder of this [`SecurityGeneration`].
    Conflicted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnCertStatusState {
    pub(crate) status: OwnCertKeyStatus,
    pub(crate) epoch: u64,
    /// Strictly monotonic revocation version incremented on every transition to
    /// `Unknown` or `Conflicted`, on generation retirement (`retire()`), and on
    /// any `VerifiedDistinct -> VerifiedDistinct` change to `uk_pubkey`,
    /// `verified_snis`, or `verified_endpoints`. Guarantees an invalidated
    /// lease can never resurrect after a later re-verification.
    pub(crate) lease_version: u64,
    /// Permanently set to `true` when `SecurityState` supersedes this
    /// generation with a newer generation.
    pub(crate) retired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnCertExpiryOutcome {
    Fresh,
    ExpiredNow(u64),
    NotVerified,
}

/// Bound lease verification parameters checked synchronously under the
/// `OwnCertStatusHandle` read lock.
pub(crate) struct OwnCertLeaseSpec<'a> {
    pub(crate) issued_lease_version: u64,
    pub(crate) expected_uk_pubkey: &'a CertPublicKeyFingerprint,
    pub(crate) sni: &'a str,
    pub(crate) selected_endpoint: Option<&'a SelectedFallbackEndpoint>,
    pub(crate) max_age: Duration,
    pub(crate) evidence_deadline: Instant,
}

/// Outcome of executing a synchronous non-blocking operation (such as the first
/// upstream `poll_write`) under a verified `own_cert` lease read guard.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LeaseWriteAttempt<T> {
    /// Lease was valid at the exact linearization point and `f()` executed
    /// while holding the read lock.
    Executed(T),
    /// Generation evidence just crossed `max_age` during this check and was
    /// atomically downgraded to `Unknown` at the returned `expired_epoch`
    /// (and `f()` was NOT called).
    ExpiredNow(u64),
    /// Generation is retired, `Conflicted`, `Unknown`, lease version changed,
    /// lease deadline elapsed, or key/SNI/endpoint no longer matches (`f()` was
    /// NOT called).
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnCertLeaseStatus {
    /// Generation is active (not retired), `lease_version` matches, still
    /// `VerifiedDistinct`, fresh within both `max_age` and `evidence_deadline`,
    /// matches `expected_uk_pubkey`, and authorizes `sni` and `selected_endpoint`.
    Valid,
    /// Evidence just crossed `max_age` during this check and was atomically
    /// downgraded to `Unknown` at the returned `expired_epoch`.
    ExpiredNow(u64),
    /// Generation is retired, `Conflicted`, `Unknown`, lease-version mismatched,
    /// past `evidence_deadline`, key-mismatched, or does not authorize `sni`/endpoint.
    Revoked,
}

#[derive(Clone)]
pub(crate) struct OwnCertStatusHandle {
    inner: Arc<RwLock<OwnCertStatusState>>,
    /// Monotonic sequence incremented whenever this generation transitions into
    /// `Conflicted`, `Unknown` (including TTL expiry), `retired`, or narrows/
    /// changes its verified authorization scope, waking any in-flight fallback
    /// dials or pending first writes racing against revocation.
    revocation_tx: Arc<watch::Sender<u64>>,
}

impl Default for OwnCertStatusHandle {
    fn default() -> Self {
        Self::new(OwnCertKeyStatus::Unknown)
    }
}

impl OwnCertStatusHandle {
    pub(crate) fn new(status: OwnCertKeyStatus) -> Self {
        let (revocation_tx, _) = watch::channel(0_u64);
        Self {
            inner: Arc::new(RwLock::new(OwnCertStatusState {
                status,
                epoch: 0,
                lease_version: 0,
                retired: false,
            })),
            revocation_tx: Arc::new(revocation_tx),
        }
    }

    pub(crate) fn state(&self) -> OwnCertStatusState {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn status(&self) -> OwnCertKeyStatus {
        self.state().status
    }

    #[cfg(test)]
    pub(crate) fn is_retired(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retired
    }

    pub(crate) fn subscribe_revocation(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    pub(crate) fn current_expiry_deadline(&self, max_age: Duration) -> Option<Instant> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.retired {
            return None;
        }
        match &guard.status {
            OwnCertKeyStatus::VerifiedDistinct(auth) => auth.verified_at.checked_add(max_age),
            OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted => None,
        }
    }

    /// Permanently retires this generation handle when superseded by a newer
    /// [`SecurityGeneration`], revoking all un-started fallback leases while
    /// preserving the last `status` snapshot for already-accepted authenticated
    /// UK straddle connections.
    pub(crate) fn retire(&self) {
        let new_epoch = {
            let mut state = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.retired {
                return;
            }
            state.retired = true;
            state.epoch = state.epoch.saturating_add(1);
            state.lease_version = state.lease_version.saturating_add(1);
            state.epoch
        };
        let _ = self.revocation_tx.send(new_epoch);
    }

    /// Latches this generation's status to [`OwnCertKeyStatus::Conflicted`].
    ///
    /// Returns `true` iff this call performed the transition into `Conflicted`;
    /// subsequent calls within the same generation return `false`.
    pub(crate) fn latch_conflicted(&self) -> bool {
        let new_epoch = {
            let mut state = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(state.status, OwnCertKeyStatus::Conflicted) {
                return false;
            }
            state.status = OwnCertKeyStatus::Conflicted;
            state.epoch = state.epoch.saturating_add(1);
            state.lease_version = state.lease_version.saturating_add(1);
            state.epoch
        };
        let _ = self.revocation_tx.send(new_epoch);
        true
    }

    /// Conservatively downgrades an active (non-retired, non-`Conflicted`)
    /// generation to [`OwnCertKeyStatus::Unknown`], advancing both `epoch` and
    /// `lease_version` and broadcasting revocation.
    ///
    /// Used when an outer `SIGHUP` cancellation/timeout interrupts live target
    /// checks after a candidate conflict has already been observed: never
    /// fabricates `Conflicted` without proof, yet stops new forwarding and
    /// invalidates in-flight leases and stale epochs until a fresh independent
    /// live verification succeeds.
    pub(crate) fn downgrade_to_unknown(&self) -> bool {
        let new_epoch = {
            let mut state = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.retired || matches!(state.status, OwnCertKeyStatus::Conflicted) {
                return false;
            }
            state.status = OwnCertKeyStatus::Unknown;
            state.epoch = state.epoch.saturating_add(1);
            state.lease_version = state.lease_version.saturating_add(1);
            state.epoch
        };
        let _ = self.revocation_tx.send(new_epoch);
        true
    }

    /// Conditionally updates this generation's status when `epoch == expected_epoch`,
    /// the generation is not retired, and it has NOT already latched `Conflicted`.
    pub(crate) fn update_if_epoch(
        &self,
        expected_epoch: u64,
        next: OwnCertKeyStatus,
    ) -> Result<u64, OwnCertStatusState> {
        let (new_epoch, should_broadcast_revocation) = {
            let mut state = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.retired
                || matches!(state.status, OwnCertKeyStatus::Conflicted)
                || state.epoch != expected_epoch
            {
                return Err(state.clone());
            }
            let scope_changed = match (&state.status, &next) {
                (
                    OwnCertKeyStatus::VerifiedDistinct(old),
                    OwnCertKeyStatus::VerifiedDistinct(new_auth),
                ) => {
                    !old.uk_pubkey.is_equivalent_ct(&new_auth.uk_pubkey)
                        || old.verified_snis != new_auth.verified_snis
                        || old.verified_endpoints != new_auth.verified_endpoints
                }
                (_, OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted) => true,
                (_, OwnCertKeyStatus::VerifiedDistinct(_)) => false,
            };
            state.status = next;
            state.epoch = state.epoch.saturating_add(1);
            if scope_changed {
                state.lease_version = state.lease_version.saturating_add(1);
            }
            (state.epoch, scope_changed)
        };
        if should_broadcast_revocation {
            let _ = self.revocation_tx.send(new_epoch);
        }
        Ok(new_epoch)
    }

    /// Atomically downgrades an expired [`OwnCertKeyStatus::VerifiedDistinct`]
    /// authorization to [`OwnCertKeyStatus::Unknown`], never overwriting
    /// [`OwnCertKeyStatus::Conflicted`] or mutating a retired generation.
    pub(crate) fn expire_if_stale(&self, now: Instant, max_age: Duration) -> OwnCertExpiryOutcome {
        {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.retired {
                return OwnCertExpiryOutcome::NotVerified;
            }
            match &guard.status {
                OwnCertKeyStatus::VerifiedDistinct(auth) => {
                    if now.saturating_duration_since(auth.verified_at) < max_age {
                        return OwnCertExpiryOutcome::Fresh;
                    }
                }
                OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted => {
                    return OwnCertExpiryOutcome::NotVerified;
                }
            }
        }
        let outcome = {
            let mut state = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.retired {
                OwnCertExpiryOutcome::NotVerified
            } else {
                match &state.status {
                    OwnCertKeyStatus::VerifiedDistinct(auth) => {
                        if now.saturating_duration_since(auth.verified_at) < max_age {
                            OwnCertExpiryOutcome::Fresh
                        } else {
                            state.status = OwnCertKeyStatus::Unknown;
                            state.epoch = state.epoch.saturating_add(1);
                            state.lease_version = state.lease_version.saturating_add(1);
                            OwnCertExpiryOutcome::ExpiredNow(state.epoch)
                        }
                    }
                    OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted => {
                        OwnCertExpiryOutcome::NotVerified
                    }
                }
            }
        };
        if let OwnCertExpiryOutcome::ExpiredNow(new_epoch) = outcome {
            let _ = self.revocation_tx.send(new_epoch);
        }
        outcome
    }

    /// Executes synchronous non-blocking closure `f` **while holding the
    /// status read lock** iff the bound `own_cert` lease is still valid at the
    /// timestamp sampled via `clock` **inside** the final read lock (immediately
    /// after verifying scope and right before invoking `f()`), making `f` (e.g.,
    /// the first non-blocking `poll_write` attempt) linearizable with
    /// `latch_conflicted()`, `retire()`, `expire_if_stale()`,
    /// `downgrade_to_unknown()`, and scope-changing `update_if_epoch()`.
    ///
    /// Never holds any lock across `.await`.
    pub(crate) fn with_valid_lease_with_clock<T, C, F>(
        &self,
        clock: C,
        spec: &OwnCertLeaseSpec<'_>,
        f: F,
    ) -> LeaseWriteAttempt<T>
    where
        C: Fn() -> Instant,
        F: FnOnce() -> T,
    {
        self.with_valid_lease_inner(clock, || (), spec, f)
    }

    fn with_valid_lease_inner<T, C, H, F>(
        &self,
        clock: C,
        before_expire: H,
        spec: &OwnCertLeaseSpec<'_>,
        f: F,
    ) -> LeaseWriteAttempt<T>
    where
        C: Fn() -> Instant,
        H: FnOnce(),
        F: FnOnce() -> T,
    {
        let auth_matches = |auth: &OwnCertAuthorization| {
            auth.uk_pubkey.is_equivalent_ct(spec.expected_uk_pubkey)
                && auth
                    .verified_snis
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(spec.sni))
                && spec
                    .selected_endpoint
                    .is_none_or(|ep| auth.verified_endpoints.contains_endpoint(ep))
        };
        let expired_now_at = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.retired || guard.lease_version != spec.issued_lease_version {
                return LeaseWriteAttempt::Revoked;
            }
            match &guard.status {
                OwnCertKeyStatus::VerifiedDistinct(auth) => {
                    if !auth_matches(auth) {
                        return LeaseWriteAttempt::Revoked;
                    }
                    let now = clock();
                    let current_fresh =
                        now.saturating_duration_since(auth.verified_at) < spec.max_age;
                    if current_fresh {
                        if now < spec.evidence_deadline {
                            return LeaseWriteAttempt::Executed(f());
                        }
                        return LeaseWriteAttempt::Revoked;
                    }
                    now
                }
                OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted => {
                    return LeaseWriteAttempt::Revoked;
                }
            }
        };
        before_expire();
        match self.expire_if_stale(expired_now_at, spec.max_age) {
            OwnCertExpiryOutcome::ExpiredNow(expired_epoch) => {
                return LeaseWriteAttempt::ExpiredNow(expired_epoch);
            }
            OwnCertExpiryOutcome::NotVerified => return LeaseWriteAttempt::Revoked,
            OwnCertExpiryOutcome::Fresh => {
                let second_expired_at = {
                    let guard = self
                        .inner
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.retired || guard.lease_version != spec.issued_lease_version {
                        return LeaseWriteAttempt::Revoked;
                    }
                    match &guard.status {
                        OwnCertKeyStatus::VerifiedDistinct(auth) => {
                            if !auth_matches(auth) {
                                return LeaseWriteAttempt::Revoked;
                            }
                            let now2 = clock();
                            if now2.saturating_duration_since(auth.verified_at) < spec.max_age {
                                if now2 < spec.evidence_deadline {
                                    return LeaseWriteAttempt::Executed(f());
                                }
                                return LeaseWriteAttempt::Revoked;
                            }
                            now2
                        }
                        OwnCertKeyStatus::Unknown | OwnCertKeyStatus::Conflicted => {
                            return LeaseWriteAttempt::Revoked;
                        }
                    }
                };
                if let OwnCertExpiryOutcome::ExpiredNow(expired_epoch) =
                    self.expire_if_stale(second_expired_at, spec.max_age)
                {
                    return LeaseWriteAttempt::ExpiredNow(expired_epoch);
                }
            }
        }
        LeaseWriteAttempt::Revoked
    }

    /// Executes synchronous non-blocking closure `f` under the status read
    /// lock, sampling [`Instant::now`] inside the final read lock right before
    /// invoking `f()`.
    pub(crate) fn with_valid_lease<T, F>(
        &self,
        spec: &OwnCertLeaseSpec<'_>,
        f: F,
    ) -> LeaseWriteAttempt<T>
    where
        F: FnOnce() -> T,
    {
        self.with_valid_lease_with_clock(Instant::now, spec, f)
    }

    /// Synchronously checks whether a bound `own_cert` fallback lease remains
    /// authorized by sampling [`Instant::now`] inside the status read lock,
    /// atomically downgrading and broadcasting revocation if `max_age` was just
    /// exceeded.
    pub(crate) fn verify_lease_now(&self, spec: &OwnCertLeaseSpec<'_>) -> OwnCertLeaseStatus {
        match self.with_valid_lease(spec, || ()) {
            LeaseWriteAttempt::Executed(()) => OwnCertLeaseStatus::Valid,
            LeaseWriteAttempt::ExpiredNow(expired_epoch) => {
                OwnCertLeaseStatus::ExpiredNow(expired_epoch)
            }
            LeaseWriteAttempt::Revoked => OwnCertLeaseStatus::Revoked,
        }
    }

    /// Synchronously checks whether a bound `own_cert` fallback lease remains
    /// authorized at `now`, atomically downgrading and broadcasting revocation
    /// if `max_age` was just exceeded.
    #[cfg(test)]
    pub(crate) fn verify_lease_at(
        &self,
        now: Instant,
        spec: &OwnCertLeaseSpec<'_>,
    ) -> OwnCertLeaseStatus {
        match self.with_valid_lease_with_clock(|| now, spec, || ()) {
            LeaseWriteAttempt::Executed(()) => OwnCertLeaseStatus::Valid,
            LeaseWriteAttempt::ExpiredNow(expired_epoch) => {
                OwnCertLeaseStatus::ExpiredNow(expired_epoch)
            }
            LeaseWriteAttempt::Revoked => OwnCertLeaseStatus::Revoked,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SecurityState {
    current: watch::Sender<Arc<SecurityGeneration>>,
    next_generation: Arc<AtomicU64>,
    replace_lock: Arc<Mutex<()>>,
}

struct SecurityGeneration {
    generation: u64,
    quic_config: Option<Arc<quinn::ServerConfig>>,
    /// `None` only in stealth `reality` mode where no static TLS cert/key is
    /// loaded on disk.
    tls_acceptor: Option<TlsAcceptor>,
    credentials: Arc<Vec<Credential>>,
    /// Per-generation hot-reloadable stealth identity snapshot (`short_id`
    /// allowlist + optional static cert/signing key).
    stealth: Option<StealthIdentitySnapshot>,
    /// Per-generation `own_cert` fallback SPKI separation status.
    own_cert_status: OwnCertStatusHandle,
    policy_set: Arc<PolicySet>,
    auth_skew: Duration,
}

pub(crate) struct AuthenticationSnapshot {
    pub(crate) generation: u64,
    pub(crate) tls_acceptor: Option<TlsAcceptor>,
    pub(crate) credentials: Arc<Vec<Credential>>,
    pub(crate) stealth: Option<StealthIdentitySnapshot>,
    pub(crate) own_cert_status: OwnCertStatusHandle,
    pub(crate) auth_skew: Duration,
}

pub(crate) struct PolicySnapshot {
    pub(crate) generation: u64,
    pub(crate) policy_set: Arc<PolicySet>,
}

impl SecurityState {
    #[cfg(test)]
    pub(crate) fn new(
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
    ) -> Self {
        Self::new_with_quic(
            tls_acceptor,
            credentials,
            stealth,
            policy_set,
            auth_skew,
            None,
        )
    }

    pub(crate) fn new_with_quic(
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
        quic_config: Option<quinn::ServerConfig>,
    ) -> Self {
        let state = Arc::new(SecurityGeneration {
            generation: INITIAL_GENERATION,
            quic_config: quic_config.map(Arc::new),
            tls_acceptor,
            credentials: Arc::new(credentials),
            stealth,
            own_cert_status: OwnCertStatusHandle::new(OwnCertKeyStatus::Unknown),
            policy_set: Arc::new(policy_set),
            auth_skew,
        });
        let (current, _) = watch::channel(state);
        Self {
            current,
            next_generation: Arc::new(AtomicU64::new(INITIAL_GENERATION + 1)),
            replace_lock: Arc::new(Mutex::new(())),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.current.borrow().generation
    }

    pub(crate) fn authentication_snapshot(&self) -> AuthenticationSnapshot {
        let state = self.current.borrow();
        Self::snapshot_from(&state)
    }

    pub(crate) fn quic_snapshot(
        &self,
    ) -> Option<(Arc<quinn::ServerConfig>, AuthenticationSnapshot)> {
        let state = self.current.borrow();
        Some((
            Arc::clone(state.quic_config.as_ref()?),
            Self::snapshot_from(&state),
        ))
    }

    fn snapshot_from(state: &SecurityGeneration) -> AuthenticationSnapshot {
        AuthenticationSnapshot {
            generation: state.generation,
            tls_acceptor: state.tls_acceptor.clone(),
            credentials: Arc::clone(&state.credentials),
            stealth: state.stealth.clone(),
            own_cert_status: state.own_cert_status.clone(),
            auth_skew: state.auth_skew,
        }
    }

    pub(crate) fn policy_snapshot(
        &self,
        identity: &AuthenticatedIdentity,
        now: u64,
    ) -> Option<PolicySnapshot> {
        let state = self.current.borrow();
        state.credentials.iter().find(|credential| {
            credential.key_id == identity.key_id
                && credential.policy_group == identity.policy_group
                && credential.is_active_at(now)
        })?;
        Some(PolicySnapshot {
            generation: state.generation,
            policy_set: Arc::clone(&state.policy_set),
        })
    }

    pub(crate) fn replace(
        &self,
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
    ) -> u64 {
        self.replace_with_own_cert_status(
            tls_acceptor,
            credentials,
            stealth,
            policy_set,
            auth_skew,
            OwnCertKeyStatus::Unknown,
        )
    }

    pub(crate) fn replace_with_own_cert_status(
        &self,
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
        own_cert_status: OwnCertKeyStatus,
    ) -> u64 {
        self.replace_transport(
            tls_acceptor,
            credentials,
            stealth,
            policy_set,
            auth_skew,
            own_cert_status,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn replace_transport(
        &self,
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
        own_cert_status: OwnCertKeyStatus,
        quic_config: Option<quinn::ServerConfig>,
    ) -> u64 {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = Arc::clone(&self.current.borrow());
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let new_gen = Arc::new(SecurityGeneration {
            generation,
            quic_config: quic_config.map(Arc::new),
            tls_acceptor,
            credentials: Arc::new(credentials),
            stealth,
            own_cert_status: OwnCertStatusHandle::new(own_cert_status),
            policy_set: Arc::new(policy_set),
            auth_skew,
        });
        // Retire the superseded generation BEFORE publishing `new_gen` so that
        // once any reader observes `new_gen` via `authentication_snapshot()`,
        // `prev` is already retired and no un-started old lease can succeed.
        prev.own_cert_status.retire();
        self.current.send_replace(new_gen);
        generation
    }

    /// Conditionally installs a new [`SecurityGeneration`] only when the active
    /// generation still matches `expected_generation` and (if the UK key is
    /// unchanged) the active generation has not latched `Conflicted` or drifted
    /// past `expected_epoch_if_same_key`.
    ///
    /// Retires the superseded generation's [`OwnCertStatusHandle`] **before**
    /// publishing the new generation and applies any requested readiness update
    /// under `replace_lock`, guaranteeing that once any reader observes the new
    /// generation no un-started old lease can succeed its first write and no
    /// retired generation can race against the new generation's readiness.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn replace_with_own_cert_status_if(
        &self,
        expected_generation: u64,
        expected_epoch_if_same_key: Option<u64>,
        tls_acceptor: Option<TlsAcceptor>,
        credentials: Vec<Credential>,
        stealth: Option<StealthIdentitySnapshot>,
        policy_set: PolicySet,
        auth_skew: Duration,
        own_cert_status: OwnCertKeyStatus,
        ready_update: Option<(&ServerMetrics, bool)>,
    ) -> Result<u64, String> {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = {
            let current = self.current.borrow();
            if current.generation != expected_generation {
                return Err(format!(
                    "refusing stale SIGHUP reload: security generation advanced from {expected_generation} to {}",
                    current.generation
                ));
            }
            if let Some(expected_epoch) = expected_epoch_if_same_key {
                let state = current.own_cert_status.state();
                if matches!(state.status, OwnCertKeyStatus::Conflicted) {
                    return Err(format!(
                        "refusing SIGHUP reload: generation {expected_generation} latched own_cert key conflict"
                    ));
                }
                if state.epoch != expected_epoch {
                    return Err(format!(
                        "refusing stale SIGHUP reload: generation {expected_generation} own_cert epoch advanced from {expected_epoch} to {}",
                        state.epoch
                    ));
                }
            }
            Arc::clone(&current)
        };
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        let new_gen = Arc::new(SecurityGeneration {
            generation,
            quic_config: None,
            tls_acceptor,
            credentials: Arc::new(credentials),
            stealth,
            own_cert_status: OwnCertStatusHandle::new(own_cert_status),
            policy_set: Arc::new(policy_set),
            auth_skew,
        });
        prev.own_cert_status.retire();
        self.current.send_replace(new_gen);
        if let Some((metrics, ready)) = ready_update {
            metrics.set_ready(ready);
        }
        Ok(generation)
    }

    /// Updates global `/readyz` readiness **only if** `expected_generation` is
    /// still the active generation, serialized under `replace_lock` so a
    /// retired generation can never overwrite a newer healthy generation's
    /// readiness.
    pub(crate) fn set_ready_if_generation(
        &self,
        expected_generation: u64,
        metrics: &ServerMetrics,
        ready: bool,
    ) -> bool {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.current.borrow().generation != expected_generation {
            return false;
        }
        metrics.set_ready(ready);
        true
    }

    /// Clears global `/readyz` readiness **only if** `expected_generation` is
    /// still the active generation AND its `own_cert_status` is non-retired,
    /// still at `expected_epoch`, and currently [`OwnCertKeyStatus::Unknown`].
    ///
    /// Serialized under `replace_lock` (preserving strict lock order
    /// `probe_apply_lock -> replace_lock -> own_cert_status.inner`) so a
    /// delayed TTL-expiry notification can never clobber a same-generation
    /// independent re-verification that has already restored
    /// `VerifiedDistinct` and `ready = true`.
    pub(crate) fn clear_ready_if_generation_epoch_unknown(
        &self,
        expected_generation: u64,
        expected_epoch: u64,
        metrics: &ServerMetrics,
    ) -> bool {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (generation, handle) = {
            let current = self.current.borrow();
            (current.generation, current.own_cert_status.clone())
        };
        if generation != expected_generation {
            return false;
        }
        let state = handle.state();
        if state.retired
            || state.epoch != expected_epoch
            || !matches!(state.status, OwnCertKeyStatus::Unknown)
        {
            return false;
        }
        metrics.set_ready(false);
        true
    }

    /// Latches `Conflicted` on `expected_generation` if it is still the active
    /// generation, and atomically clears global readiness under `replace_lock`
    /// when `metrics` is supplied.
    ///
    /// Returns `None` if generation already rotated away, `Some(true)` on the
    /// first transition to `Conflicted`, or `Some(false)` if already `Conflicted`.
    pub(crate) fn latch_own_cert_conflicted_if_generation(
        &self,
        expected_generation: u64,
        metrics: Option<&ServerMetrics>,
    ) -> Option<bool> {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (generation, handle) = {
            let current = self.current.borrow();
            (current.generation, current.own_cert_status.clone())
        };
        if generation != expected_generation {
            return None;
        }
        let first_transition = handle.latch_conflicted();
        if first_transition {
            if let Some(m) = metrics {
                m.set_ready(false);
            }
        }
        Some(first_transition)
    }

    /// Conservatively downgrades `expected_generation` to `Unknown` (never
    /// fabricating `Conflicted` and never mutating an already-`Conflicted` or
    /// superseded generation), atomically clearing global readiness under
    /// `replace_lock` when `metrics` is supplied.
    pub(crate) fn downgrade_own_cert_to_unknown_if_generation(
        &self,
        expected_generation: u64,
        metrics: Option<&ServerMetrics>,
    ) -> bool {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (generation, handle) = {
            let current = self.current.borrow();
            (current.generation, current.own_cert_status.clone())
        };
        if generation != expected_generation {
            return false;
        }
        let downgraded = handle.downgrade_to_unknown();
        if downgraded {
            if let Some(m) = metrics {
                m.set_ready(false);
            }
        }
        downgraded
    }

    /// Conditionally updates `own_cert_status` on `expected_generation` when
    /// `epoch == expected_epoch` and the generation is not `Conflicted`,
    /// atomically applying any `ready_update` under `replace_lock`.
    pub(crate) fn update_own_cert_status_if_generation_and_epoch_with_ready(
        &self,
        expected_generation: u64,
        expected_epoch: u64,
        status: OwnCertKeyStatus,
        ready_update: Option<(&ServerMetrics, bool)>,
    ) -> Result<u64, &'static str> {
        let _guard = self
            .replace_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (generation, handle) = {
            let current = self.current.borrow();
            (current.generation, current.own_cert_status.clone())
        };
        if generation != expected_generation {
            return Err("generation_mismatch");
        }
        let new_epoch = handle
            .update_if_epoch(expected_epoch, status)
            .map_err(|s| {
                if s.retired {
                    "retired"
                } else if matches!(s.status, OwnCertKeyStatus::Conflicted) {
                    "conflicted"
                } else {
                    "epoch_mismatch"
                }
            })?;
        if let Some((metrics, ready)) = ready_update {
            metrics.set_ready(ready);
        }
        Ok(new_epoch)
    }

    /// Conditionally updates `own_cert_status` on `expected_generation` when
    /// `epoch == expected_epoch` and the generation is not `Conflicted`.
    pub(crate) fn update_own_cert_status_if_generation_and_epoch(
        &self,
        expected_generation: u64,
        expected_epoch: u64,
        status: OwnCertKeyStatus,
    ) -> Result<u64, &'static str> {
        self.update_own_cert_status_if_generation_and_epoch_with_ready(
            expected_generation,
            expected_epoch,
            status,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn own_cert_key_status(&self) -> OwnCertKeyStatus {
        self.current.borrow().own_cert_status.status()
    }
}

#[cfg(test)]
pub(crate) fn test_tls_acceptor() -> TlsAcceptor {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
    config.alpn_protocols = vec![uk_proto::ALPN_PROTOCOL.to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credential(key_id: &[u8], secret: &[u8]) -> Credential {
        Credential::active(key_id.to_vec(), secret.to_vec()).unwrap()
    }

    #[test]
    fn quic_accept_snapshot_keeps_its_matching_credentials_after_reload() {
        let tls = test_tls_acceptor();
        let quic_config = || crate::quic::server_config(tls.config().as_ref().clone()).unwrap();
        let state = SecurityState::new_with_quic(
            Some(tls.clone()),
            vec![credential(b"old", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
            Some(quic_config()),
        );
        let (initial_transport, initial_auth) = state.quic_snapshot().unwrap();
        state.replace_transport(
            Some(tls.clone()),
            vec![credential(b"new", b"fedcba9876543210fedcba9876543210")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
            OwnCertKeyStatus::Unknown,
            Some(quic_config()),
        );
        let (next_transport, next_auth) = state.quic_snapshot().unwrap();
        assert!(!Arc::ptr_eq(&initial_transport, &next_transport));
        assert_eq!(initial_auth.credentials[0].key_id, b"old");
        assert_eq!(next_auth.credentials[0].key_id, b"new");
        assert_eq!(initial_auth.generation + 1, next_auth.generation);
    }

    #[test]
    fn replacement_is_visible_only_to_new_snapshots() {
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            vec![credential(b"old", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        let old_authentication = security.authentication_snapshot();
        let old_identity = AuthenticatedIdentity::from(&old_authentication.credentials[0]);
        let old_policy = security.policy_snapshot(&old_identity, 1).unwrap();

        let generation = security.replace(
            Some(test_tls_acceptor()),
            vec![credential(b"new", b"fedcba9876543210fedcba9876543210")],
            None,
            PolicySet::default(),
            Duration::from_secs(60),
        );
        let new_authentication = security.authentication_snapshot();
        let new_identity = AuthenticatedIdentity::from(&new_authentication.credentials[0]);
        let new_policy = security.policy_snapshot(&new_identity, 1).unwrap();

        assert_eq!(generation, 2);
        assert_eq!(security.generation(), 2);
        assert_eq!(old_authentication.generation, 1);
        assert_eq!(old_authentication.credentials[0].key_id, b"old");
        assert_eq!(old_authentication.auth_skew, Duration::from_secs(30));
        assert_eq!(old_policy.generation, 1);
        assert_eq!(new_authentication.generation, 2);
        assert_eq!(new_authentication.credentials[0].key_id, b"new");
        assert_eq!(new_authentication.auth_skew, Duration::from_secs(60));
        assert_eq!(new_policy.generation, 2);
        assert!(!Arc::ptr_eq(&old_policy.policy_set, &new_policy.policy_set));
        assert!(security.policy_snapshot(&old_identity, 1).is_none());
    }

    fn test_auth(byte: u8, verified_at: Instant) -> OwnCertKeyStatus {
        OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
            uk_pubkey: CertPublicKeyFingerprint {
                canonical_pubkey_sha256: [byte; 32],
                spki_sha256: [byte; 32],
            },
            verified_at,
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![
                "127.0.0.1:443".parse().unwrap(),
            ]),
        }))
    }

    #[test]
    fn per_generation_own_cert_status_is_isolated_across_replacements() {
        let now = Instant::now();
        let auth_k1 = test_auth(0x11, now);
        let auth_k2 = test_auth(0x22, now);
        let security = SecurityState::new(
            None,
            vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        let snap_gen1 = security.authentication_snapshot();
        assert_eq!(
            snap_gen1.own_cert_status.status(),
            OwnCertKeyStatus::Unknown
        );
        assert_eq!(snap_gen1.own_cert_status.state().epoch, 0);

        let epoch1 = security
            .update_own_cert_status_if_generation_and_epoch(
                snap_gen1.generation,
                0,
                auth_k1.clone(),
            )
            .expect("gen 1 must match");
        assert_eq!(epoch1, 1);
        assert_eq!(snap_gen1.own_cert_status.status(), auth_k1);

        let gen2 = security.replace_with_own_cert_status(
            None,
            vec![credential(b"c2", b"fedcba9876543210fedcba9876543210")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
            auth_k2.clone(),
        );
        let snap_gen2 = security.authentication_snapshot();
        assert_eq!(snap_gen2.generation, gen2);
        assert_eq!(snap_gen2.own_cert_status.status(), auth_k2);
        assert_eq!(snap_gen2.own_cert_status.state().epoch, 0);

        // Stale gen 1 latch/update must be ignored and must not touch gen 2.
        assert!(snap_gen1.own_cert_status.is_retired());
        assert!(!snap_gen2.own_cert_status.is_retired());
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(snap_gen1.generation, None),
            None
        );
        assert_eq!(
            security.update_own_cert_status_if_generation_and_epoch(
                snap_gen1.generation,
                epoch1,
                OwnCertKeyStatus::Unknown,
            ),
            Err("generation_mismatch")
        );
        assert_eq!(snap_gen2.own_cert_status.status(), auth_k2);
        // Existing gen 1 snapshot keeps its VerifiedDistinct status for already-accepted
        // authenticated UK straddle connections, while retirement blocks new fallback leases.
        assert_eq!(snap_gen1.own_cert_status.status(), auth_k1);
    }

    #[test]
    fn own_cert_conflicted_latch_blocks_intra_gen_transitions_and_ttl_expiry_preserves_conflict() {
        let t0 = Instant::now();
        let auth_k1 = test_auth(0x11, t0);
        let handle = OwnCertStatusHandle::new(auth_k1.clone());

        // TTL boundary: < max_age is Fresh; >= max_age atomically downgrades to Unknown.
        assert_eq!(
            handle.expire_if_stale(t0 + Duration::from_secs(4), Duration::from_secs(5)),
            OwnCertExpiryOutcome::Fresh
        );
        assert_eq!(
            handle.expire_if_stale(t0 + Duration::from_secs(5), Duration::from_secs(5)),
            OwnCertExpiryOutcome::ExpiredNow(1)
        );
        assert_eq!(handle.status(), OwnCertKeyStatus::Unknown);
        assert_eq!(
            handle.expire_if_stale(t0 + Duration::from_secs(10), Duration::from_secs(5)),
            OwnCertExpiryOutcome::NotVerified
        );

        // Update back to VerifiedDistinct with current epoch 1 succeeds.
        let epoch2 = handle.update_if_epoch(1, auth_k1.clone()).unwrap();
        assert_eq!(epoch2, 2);

        // Latch Conflicted: first returns true, second returns false; intra-gen transitions are refused.
        assert!(handle.latch_conflicted());
        assert!(!handle.latch_conflicted());
        assert_eq!(handle.status(), OwnCertKeyStatus::Conflicted);
        let conflicted_epoch = handle.state().epoch;
        assert_eq!(conflicted_epoch, 3);

        assert!(handle.update_if_epoch(conflicted_epoch, auth_k1).is_err());
        assert!(
            handle
                .update_if_epoch(conflicted_epoch, OwnCertKeyStatus::Unknown)
                .is_err()
        );
        assert_eq!(
            handle.expire_if_stale(t0 + Duration::from_secs(100), Duration::from_secs(5)),
            OwnCertExpiryOutcome::NotVerified
        );
        assert_eq!(handle.status(), OwnCertKeyStatus::Conflicted);
    }

    #[test]
    fn conditional_replace_enforces_generation_and_same_key_epoch_preconditions() {
        let now = Instant::now();
        let auth_k1 = test_auth(0x11, now);
        let auth_k2 = test_auth(0x22, now);
        let security = SecurityState::new(
            None,
            vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );

        // Wrong generation is rejected.
        let err = security
            .replace_with_own_cert_status_if(
                99,
                Some(0),
                None,
                vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                auth_k1.clone(),
                None,
            )
            .unwrap_err();
        assert!(err.contains("stale SIGHUP"), "{err}");

        // Same-key epoch drift is rejected.
        let epoch1 = security
            .update_own_cert_status_if_generation_and_epoch(1, 0, auth_k1.clone())
            .unwrap();
        assert_eq!(epoch1, 1);
        let err = security
            .replace_with_own_cert_status_if(
                1,
                Some(0),
                None,
                vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                auth_k1.clone(),
                None,
            )
            .unwrap_err();
        assert!(err.contains("epoch advanced"), "{err}");

        // Latch Conflicted on gen 1: same-key reload rejected even with matching epoch,
        // while key-rotation (expected_epoch_if_same_key = None) succeeds cleanly!
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(1, None),
            Some(true)
        );
        let conflict_epoch = security
            .authentication_snapshot()
            .own_cert_status
            .state()
            .epoch;
        let err = security
            .replace_with_own_cert_status_if(
                1,
                Some(conflict_epoch),
                None,
                vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                auth_k1,
                None,
            )
            .unwrap_err();
        assert!(err.contains("latched own_cert key conflict"), "{err}");

        let gen2 = security
            .replace_with_own_cert_status_if(
                1,
                None,
                None,
                vec![credential(b"c2", b"fedcba9876543210fedcba9876543210")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                auth_k2.clone(),
                None,
            )
            .unwrap();
        assert_eq!(gen2, 2);
        assert_eq!(security.own_cert_key_status(), auth_k2);
    }

    #[test]
    fn disabled_or_reassigned_credentials_cannot_open_new_flows() {
        let mut active = credential(b"client", b"0123456789abcdef0123456789abcdef");
        active.policy_group = Some("default".to_owned());
        let identity = AuthenticatedIdentity::from(&active);
        let security = SecurityState::new(
            Some(test_tls_acceptor()),
            vec![active],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        assert!(security.policy_snapshot(&identity, 1).is_some());

        let mut disabled = credential(b"client", b"fedcba9876543210fedcba9876543210");
        disabled.status = uk_auth::CredentialStatus::Disabled;
        disabled.policy_group = Some("default".to_owned());
        security.replace(
            Some(test_tls_acceptor()),
            vec![disabled],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        assert!(security.policy_snapshot(&identity, 1).is_none());

        let mut reassigned = credential(b"client", b"abcdef0123456789abcdef0123456789");
        reassigned.policy_group = Some("admins".to_owned());
        security.replace(
            Some(test_tls_acceptor()),
            vec![reassigned],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        assert!(security.policy_snapshot(&identity, 1).is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn own_cert_status_handle_broadcasts_revocation_on_conflict_and_expiry_and_validates_leases() {
        fn make_spec<'a>(
            ver: u64,
            fp: &'a CertPublicKeyFingerprint,
            sni: &'a str,
            ep: Option<&'a SelectedFallbackEndpoint>,
            max_age: Duration,
            dl: Instant,
        ) -> OwnCertLeaseSpec<'a> {
            OwnCertLeaseSpec {
                issued_lease_version: ver,
                expected_uk_pubkey: fp,
                sni,
                selected_endpoint: ep,
                max_age,
                evidence_deadline: dl,
            }
        }

        let t0 = Instant::now();
        let uk_fp = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x11; 32],
        };
        let other_fp = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x22; 32],
            spki_sha256: [0x22; 32],
        };
        let ep_ok = SelectedFallbackEndpoint::Tcp("127.0.0.1:443".parse().unwrap());
        let ep_other = SelectedFallbackEndpoint::Tcp("127.0.0.1:8443".parse().unwrap());
        let ttl = Duration::from_secs(5);
        let auth = test_auth(0x11, t0);
        let handle = OwnCertStatusHandle::new(auth.clone());
        let mut rev_rx = handle.subscribe_revocation();
        assert!(!rev_rx.has_changed().unwrap());

        // Fresh lease matching key, SNI (case-insensitive), and endpoint is Valid;
        // wrong SNI, wrong key, or wrong endpoint is Revoked.
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(4),
                &make_spec(0, &uk_fp, "LOCALHOST", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Valid
        );
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(4),
                &make_spec(0, &uk_fp, "evil.example", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Revoked
        );
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(4),
                &make_spec(0, &other_fp, "localhost", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Revoked
        );
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(4),
                &make_spec(0, &uk_fp, "localhost", Some(&ep_other), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Revoked
        );
        assert!(!rev_rx.has_changed().unwrap());

        // Crossing TTL atomically downgrades to Unknown and notifies revocation subscribers.
        assert_eq!(
            handle.verify_lease_at(
                t0 + ttl,
                &make_spec(0, &uk_fp, "localhost", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::ExpiredNow(1)
        );
        assert_eq!(handle.status(), OwnCertKeyStatus::Unknown);
        assert!(rev_rx.has_changed().unwrap());
        let expired_seq = *rev_rx.borrow_and_update();
        assert_eq!(expired_seq, 1);

        // Re-verify fresh epoch: lease_version bumped to 1 on expiry, so old lease
        // issued at lease_version 0 CANNOT resurrect even after Unknown -> VerifiedDistinct!
        let epoch2 = handle.update_if_epoch(1, auth).unwrap();
        assert_eq!(epoch2, 2);
        assert!(!rev_rx.has_changed().unwrap());
        assert_eq!(handle.state().lease_version, 1);
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(1),
                &make_spec(0, &uk_fp, "localhost", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Revoked
        );
        // New lease issued at lease_version 1 IS valid until Conflicted is latched.
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(1),
                &make_spec(1, &uk_fp, "localhost", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Valid
        );
        assert!(handle.latch_conflicted());
        assert!(rev_rx.has_changed().unwrap());
        assert_eq!(*rev_rx.borrow_and_update(), 3);
        assert_eq!(
            handle.verify_lease_at(
                t0 + Duration::from_secs(1),
                &make_spec(1, &uk_fp, "localhost", Some(&ep_ok), ttl, t0 + ttl),
            ),
            OwnCertLeaseStatus::Revoked
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn own_cert_bound_lease_forbids_resurrection_endpoint_contraction_ttl_extension_and_stale_ready_clobber()
     {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(5);
        let uk_fp = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x11; 32],
        };
        let addr_a: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let ep_a = SelectedFallbackEndpoint::Tcp(addr_a);
        let ep_b = SelectedFallbackEndpoint::Tcp(addr_b);

        // 1. Endpoint contraction (VerifiedDistinct([A, B]) -> VerifiedDistinct([B]))
        //    bumps lease_version, broadcasts revocation, and revokes leases for A.
        let auth_ab = OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
            uk_pubkey: uk_fp,
            verified_at: t0,
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr_a, addr_b]),
        }));
        let auth_b_only = OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
            uk_pubkey: uk_fp,
            verified_at: t0 + Duration::from_secs(2),
            verified_snis: Arc::new(vec!["localhost".to_owned()]),
            verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr_b]),
        }));
        let handle = OwnCertStatusHandle::new(auth_ab);
        let mut rev_rx = handle.subscribe_revocation();
        let lease_v0_a = OwnCertLeaseSpec {
            issued_lease_version: 0,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep_a),
            max_age: ttl,
            evidence_deadline: t0 + ttl,
        };
        assert_eq!(
            handle.verify_lease_at(t0 + Duration::from_secs(1), &lease_v0_a),
            OwnCertLeaseStatus::Valid
        );
        // Same-scope TTL refresh (VerifiedDistinct([A, B]) -> VerifiedDistinct([A, B]) with newer verified_at)
        // keeps lease_version unchanged, yet CANNOT extend an earlier lease past its own evidence_deadline!
        let auth_ab_refreshed =
            OwnCertKeyStatus::VerifiedDistinct(Arc::new(OwnCertAuthorization {
                uk_pubkey: uk_fp,
                verified_at: t0 + Duration::from_secs(3),
                verified_snis: Arc::new(vec!["localhost".to_owned()]),
                verified_endpoints: VerifiedFallbackEndpoints::Tcp(vec![addr_a, addr_b]),
            }));
        let ep1 = handle.update_if_epoch(0, auth_ab_refreshed).unwrap();
        assert_eq!(ep1, 1);
        assert_eq!(handle.state().lease_version, 0);
        assert!(!rev_rx.has_changed().unwrap());
        assert_eq!(
            handle.verify_lease_at(t0 + Duration::from_secs(4), &lease_v0_a),
            OwnCertLeaseStatus::Valid
        );
        assert_eq!(
            handle.verify_lease_at(t0 + ttl, &lease_v0_a),
            OwnCertLeaseStatus::Revoked,
            "newer background refresh must NEVER extend an older lease past its original evidence_deadline"
        );

        // Contracting endpoints [A, B] -> [B] broadcasts revocation and invalidates A.
        let ep2 = handle.update_if_epoch(ep1, auth_b_only).unwrap();
        assert_eq!(ep2, 2);
        assert!(rev_rx.has_changed().unwrap());
        let _ = rev_rx.borrow_and_update();
        assert_eq!(handle.state().lease_version, 1);
        assert_eq!(
            handle.verify_lease_at(t0 + Duration::from_secs(3), &lease_v0_a),
            OwnCertLeaseStatus::Revoked
        );
        let lease_v1_a = OwnCertLeaseSpec {
            issued_lease_version: 1,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep_a),
            max_age: ttl,
            evidence_deadline: t0 + Duration::from_secs(7),
        };
        let lease_v1_b = OwnCertLeaseSpec {
            issued_lease_version: 1,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep_b),
            max_age: ttl,
            evidence_deadline: t0 + Duration::from_secs(7),
        };
        assert_eq!(
            handle.verify_lease_at(t0 + Duration::from_secs(3), &lease_v1_a),
            OwnCertLeaseStatus::Revoked
        );
        assert_eq!(
            handle.verify_lease_at(t0 + Duration::from_secs(3), &lease_v1_b),
            OwnCertLeaseStatus::Valid
        );

        // 2. Generation replacement atomically retires old handle, wakes its
        //    revocation subscribers, invalidates old leases, and prevents the
        //    retired generation from clearing the new generation's /readyz.
        let metrics = ServerMetrics::default();
        let security = SecurityState::new(
            None,
            vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        let snap1 = security.authentication_snapshot();
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                snap1.generation,
                0,
                test_auth(0x11, t0),
                Some((&metrics, true)),
            )
            .unwrap();
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
        let gen1_rev_rx = snap1.own_cert_status.subscribe_revocation();
        let gen1_lease = OwnCertLeaseSpec {
            issued_lease_version: snap1.own_cert_status.state().lease_version,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep_a),
            max_age: ttl,
            evidence_deadline: t0 + ttl,
        };
        assert_eq!(
            snap1
                .own_cert_status
                .verify_lease_at(t0 + Duration::from_secs(1), &gen1_lease),
            OwnCertLeaseStatus::Valid
        );

        let gen2 = security
            .replace_with_own_cert_status_if(
                snap1.generation,
                None,
                None,
                vec![credential(b"c2", b"fedcba9876543210fedcba9876543210")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                test_auth(0x22, t0 + Duration::from_secs(1)),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(gen2, 2);
        assert!(snap1.own_cert_status.is_retired());
        assert!(gen1_rev_rx.has_changed().unwrap());
        assert_eq!(
            snap1
                .own_cert_status
                .verify_lease_at(t0 + Duration::from_secs(1), &gen1_lease),
            OwnCertLeaseStatus::Revoked
        );
        // Retired Gen 1 cannot mutate global readiness via set_ready_if_generation,
        // latch_own_cert_conflicted_if_generation, or downgrade_own_cert_to_unknown_if_generation!
        assert!(!security.set_ready_if_generation(snap1.generation, &metrics, false));
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(snap1.generation, Some(&metrics)),
            None
        );
        assert!(
            !security
                .downgrade_own_cert_to_unknown_if_generation(snap1.generation, Some(&metrics),)
        );
        assert!(
            metrics.render().contains("uncrowned_king_server_ready 1\n"),
            "retired Gen 1 must NEVER clobber active healthy Gen 2 readiness"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn generation_replacement_retires_previous_handle_before_publishing_new_generation() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
            mpsc,
        };

        let t0 = Instant::now();
        let ttl = Duration::from_secs(60);
        let uk_fp_1 = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x11; 32],
        };
        let uk_fp_2 = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x22; 32],
            spki_sha256: [0x22; 32],
        };
        let ep = SelectedFallbackEndpoint::Tcp("127.0.0.1:443".parse().unwrap());
        let metrics = Arc::new(ServerMetrics::default());
        let security = SecurityState::new(
            None,
            vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );
        let auth_1 = test_auth(0x11, t0);
        let auth_2 = test_auth(0x22, t0);
        let auth_3 = test_auth(0x33, t0);
        security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                auth_1.clone(),
                Some((&metrics, true)),
            )
            .unwrap();

        // Part 1: Deterministic barrier proof for BOTH `replace_with_own_cert_status_if`
        // (Gen 1 -> Gen 2) and `replace_with_own_cert_status` (Gen 2 -> Gen 3).
        // Hold `prev.own_cert_status` read lock inside `with_valid_lease` while
        // the replacer thread attempts replacement:
        // - While the read lock is held, `prev.retire()` blocks and the new
        //   generation MUST NOT become visible via `authentication_snapshot()`.
        // - The exact instant an observer thread sees the new generation, `prev`
        //   is ALREADY retired and `with_valid_lease` on `prev` returns `Revoked`
        //   with 0 executions of `f()`.
        for (use_conditional, expected_prev_gen, prev_fp, prev_auth, next_auth) in [
            (true, 1_u64, uk_fp_1, auth_1, auth_2.clone()),
            (false, 2_u64, uk_fp_2, auth_2, auth_3),
        ] {
            let expected_next_gen = expected_prev_gen + 1;
            let prev_snap = security.authentication_snapshot();
            assert_eq!(prev_snap.generation, expected_prev_gen);
            let prev_ver = prev_snap.own_cert_status.state().lease_version;

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let holder_handle = prev_snap.own_cert_status.clone();
            let holder_ep = ep.clone();
            let holder_thread = std::thread::spawn(move || {
                let spec = OwnCertLeaseSpec {
                    issued_lease_version: prev_ver,
                    expected_uk_pubkey: &prev_fp,
                    sni: "localhost",
                    selected_endpoint: Some(&holder_ep),
                    max_age: ttl,
                    evidence_deadline: t0 + ttl,
                };
                let res = holder_handle.with_valid_lease(&spec, || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    42_u8
                });
                assert_eq!(res, LeaseWriteAttempt::Executed(42_u8));
            });
            entered_rx.recv().unwrap();

            let (replacer_ready_tx, replacer_ready_rx) = mpsc::channel();
            let sec_rep = security.clone();
            let met_rep = Arc::clone(&metrics);
            let replacer_thread = std::thread::spawn(move || {
                replacer_ready_tx.send(()).unwrap();
                if use_conditional {
                    let g = sec_rep
                        .replace_with_own_cert_status_if(
                            expected_prev_gen,
                            None,
                            None,
                            vec![credential(b"c2", b"fedcba9876543210fedcba9876543210")],
                            None,
                            PolicySet::default(),
                            Duration::from_secs(30),
                            next_auth,
                            Some((&met_rep, true)),
                        )
                        .unwrap();
                    assert_eq!(g, expected_next_gen);
                } else {
                    let g = sec_rep.replace_with_own_cert_status(
                        None,
                        vec![credential(b"c3", b"abcdef0123456789abcdef0123456789")],
                        None,
                        PolicySet::default(),
                        Duration::from_secs(30),
                        next_auth,
                    );
                    assert_eq!(g, expected_next_gen);
                }
            });
            replacer_ready_rx.recv().unwrap();

            // Wait until the replacer holds `replace_lock` (and is therefore
            // blocked inside `prev.own_cert_status.retire()` waiting on `holder_thread`).
            // Do NOT acquire `prev.own_cert_status.inner.read()` here: on
            // writer-preferring `RwLock` implementations, a new reader would
            // block behind the queued `retire()` writer held back by `holder_thread`.
            while security.replace_lock.try_lock().is_ok() {
                std::thread::yield_now();
            }
            let observe_until = Instant::now() + Duration::from_millis(10);
            while Instant::now() < observe_until {
                assert_eq!(
                    security.authentication_snapshot().generation,
                    expected_prev_gen,
                    "new generation {expected_next_gen} must NOT be published before prev gen {expected_prev_gen} finishes retire()"
                );
                std::thread::yield_now();
            }

            // Spawn observer waiting for the exact moment `expected_next_gen` becomes visible.
            let sec_obs = security.clone();
            let prev_handle_obs = prev_snap.own_cert_status.clone();
            let obs_ep = ep.clone();
            let late_executions = Arc::new(AtomicUsize::new(0));
            let late_exec_obs = Arc::clone(&late_executions);
            let observer_thread = std::thread::spawn(move || {
                while sec_obs.authentication_snapshot().generation != expected_next_gen {
                    std::hint::spin_loop();
                }
                assert!(
                    prev_handle_obs.is_retired(),
                    "prev generation must ALREADY be retired the instant gen {expected_next_gen} is observed"
                );
                let spec = OwnCertLeaseSpec {
                    issued_lease_version: prev_ver,
                    expected_uk_pubkey: &prev_fp,
                    sni: "localhost",
                    selected_endpoint: Some(&obs_ep),
                    max_age: ttl,
                    evidence_deadline: t0 + ttl,
                };
                let attempt = prev_handle_obs.with_valid_lease(&spec, || {
                    late_exec_obs.fetch_add(1, AtomicOrdering::SeqCst);
                });
                assert_eq!(attempt, LeaseWriteAttempt::Revoked);
            });

            release_tx.send(()).unwrap();
            holder_thread.join().unwrap();
            replacer_thread.join().unwrap();
            observer_thread.join().unwrap();
            assert_eq!(late_executions.load(AtomicOrdering::SeqCst), 0);
            // Status snapshot on `prev` must stay preserved for already-accepted
            // authenticated UK straddle connections.
            assert_eq!(prev_snap.own_cert_status.status(), prev_auth);
        }

        // Part 2: Tight concurrent race stress across 64 consecutive rotations.
        let mut cur_gen = security.generation();
        for i in 0..64_u8 {
            let prev_snap = security.authentication_snapshot();
            assert_eq!(prev_snap.generation, cur_gen);
            let prev_ver = prev_snap.own_cert_status.state().lease_version;
            let prev_fp = match prev_snap.own_cert_status.status() {
                OwnCertKeyStatus::VerifiedDistinct(auth) => auth.uk_pubkey,
                other => panic!("expected VerifiedDistinct, got {other:?}"),
            };
            let next_gen = cur_gen + 1;
            let start_barrier = Arc::new(std::sync::Barrier::new(2));

            let obs_barrier = Arc::clone(&start_barrier);
            let sec_obs = security.clone();
            let prev_handle = prev_snap.own_cert_status.clone();
            let obs_ep = ep.clone();
            let obs_execs = Arc::new(AtomicUsize::new(0));
            let obs_execs_clone = Arc::clone(&obs_execs);
            let observer = std::thread::spawn(move || {
                obs_barrier.wait();
                while sec_obs.authentication_snapshot().generation != next_gen {
                    std::hint::spin_loop();
                }
                assert!(prev_handle.is_retired());
                let spec = OwnCertLeaseSpec {
                    issued_lease_version: prev_ver,
                    expected_uk_pubkey: &prev_fp,
                    sni: "localhost",
                    selected_endpoint: Some(&obs_ep),
                    max_age: ttl,
                    evidence_deadline: t0 + ttl,
                };
                assert_eq!(
                    prev_handle.with_valid_lease(&spec, || {
                        obs_execs_clone.fetch_add(1, AtomicOrdering::SeqCst);
                    }),
                    LeaseWriteAttempt::Revoked
                );
            });

            start_barrier.wait();
            cur_gen = security
                .replace_with_own_cert_status_if(
                    cur_gen,
                    None,
                    None,
                    vec![credential(b"rot", b"0123456789abcdef0123456789abcdef")],
                    None,
                    PolicySet::default(),
                    Duration::from_secs(30),
                    test_auth(0x40_u8.wrapping_add(i), t0),
                    Some((&metrics, true)),
                )
                .unwrap();
            assert_eq!(cur_gen, next_gen);
            observer.join().unwrap();
            assert_eq!(obs_execs.load(AtomicOrdering::SeqCst), 0);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn with_valid_lease_samples_clock_inside_final_read_lock_including_retry_path() {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
            mpsc,
        };

        let t0 = Instant::now();
        let uk_fp = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x11; 32],
        };
        let ep = SelectedFallbackEndpoint::Tcp("127.0.0.1:443".parse().unwrap());

        // Case 1: Clock crosses `evidence_deadline` while caller waits to acquire
        // `inner.read()`. Because `clock()` is invoked ONLY AFTER acquiring the
        // read lock, `f()` MUST execute 0 times and return `Revoked` (while
        // leaving still-fresh `VerifiedDistinct` intact).
        {
            let handle = OwnCertStatusHandle::new(test_auth(0x11, t0));
            let clock_offset_secs = Arc::new(AtomicU64::new(1));
            let clock_calls = Arc::new(AtomicUsize::new(0));
            let executed = Arc::new(AtomicUsize::new(0));
            let write_guard = handle.inner.write().unwrap();

            let (entering_tx, entering_rx) = mpsc::channel();
            let h_worker = handle.clone();
            let ep_worker = ep.clone();
            let offset_worker = Arc::clone(&clock_offset_secs);
            let calls_worker = Arc::clone(&clock_calls);
            let exec_worker = Arc::clone(&executed);
            let worker = std::thread::spawn(move || {
                let spec = OwnCertLeaseSpec {
                    issued_lease_version: 0,
                    expected_uk_pubkey: &uk_fp,
                    sni: "localhost",
                    selected_endpoint: Some(&ep_worker),
                    max_age: Duration::from_secs(10),
                    evidence_deadline: t0 + Duration::from_secs(5),
                };
                entering_tx.send(()).unwrap();
                h_worker.with_valid_lease_with_clock(
                    || {
                        calls_worker.fetch_add(1, AtomicOrdering::SeqCst);
                        t0 + Duration::from_secs(offset_worker.load(AtomicOrdering::Acquire))
                    },
                    &spec,
                    || {
                        exec_worker.fetch_add(1, AtomicOrdering::SeqCst);
                    },
                )
            });

            entering_rx.recv().unwrap();
            for _ in 0..128 {
                assert_eq!(
                    clock_calls.load(AtomicOrdering::Acquire),
                    0,
                    "clock() MUST NOT be sampled before acquiring the status read lock"
                );
                std::thread::yield_now();
            }
            // Advance clock past `evidence_deadline` (5s) while still < `max_age` (10s).
            clock_offset_secs.store(5, AtomicOrdering::Release);
            drop(write_guard);

            assert_eq!(worker.join().unwrap(), LeaseWriteAttempt::Revoked);
            assert_eq!(clock_calls.load(AtomicOrdering::Acquire), 1);
            assert_eq!(executed.load(AtomicOrdering::Acquire), 0);
            assert!(matches!(
                handle.status(),
                OwnCertKeyStatus::VerifiedDistinct(_)
            ));
        }

        // Case 2: Clock crosses `max_age` while caller waits to acquire `inner.read()`.
        // Must atomically downgrade to `Unknown` at epoch 1 and execute `f()` 0 times.
        {
            let handle = OwnCertStatusHandle::new(test_auth(0x11, t0));
            let clock_offset_secs = Arc::new(AtomicU64::new(1));
            let clock_calls = Arc::new(AtomicUsize::new(0));
            let executed = Arc::new(AtomicUsize::new(0));
            let write_guard = handle.inner.write().unwrap();

            let (entering_tx, entering_rx) = mpsc::channel();
            let h_worker = handle.clone();
            let ep_worker = ep.clone();
            let offset_worker = Arc::clone(&clock_offset_secs);
            let calls_worker = Arc::clone(&clock_calls);
            let exec_worker = Arc::clone(&executed);
            let worker = std::thread::spawn(move || {
                let spec = OwnCertLeaseSpec {
                    issued_lease_version: 0,
                    expected_uk_pubkey: &uk_fp,
                    sni: "localhost",
                    selected_endpoint: Some(&ep_worker),
                    max_age: Duration::from_secs(5),
                    evidence_deadline: t0 + Duration::from_secs(10),
                };
                entering_tx.send(()).unwrap();
                h_worker.with_valid_lease_with_clock(
                    || {
                        calls_worker.fetch_add(1, AtomicOrdering::SeqCst);
                        t0 + Duration::from_secs(offset_worker.load(AtomicOrdering::Acquire))
                    },
                    &spec,
                    || {
                        exec_worker.fetch_add(1, AtomicOrdering::SeqCst);
                    },
                )
            });

            entering_rx.recv().unwrap();
            for _ in 0..128 {
                assert_eq!(clock_calls.load(AtomicOrdering::Acquire), 0);
                std::thread::yield_now();
            }
            // Advance clock past `max_age` (5s) while still < `evidence_deadline` (10s).
            clock_offset_secs.store(5, AtomicOrdering::Release);
            drop(write_guard);

            assert_eq!(worker.join().unwrap(), LeaseWriteAttempt::ExpiredNow(1));
            assert_eq!(clock_calls.load(AtomicOrdering::Acquire), 1);
            assert_eq!(executed.load(AtomicOrdering::Acquire), 0);
            assert_eq!(handle.status(), OwnCertKeyStatus::Unknown);
        }

        // Case 3: Retry path after `expire_if_stale` returns `Fresh` (because a
        // same-scope refresh updated `verified_at` concurrently) MUST sample
        // `clock()` a SECOND time inside the re-acquired read lock right before
        // `f()` and reject with 0 executions if `now2` crossed `evidence_deadline`
        // or the refreshed `max_age`.
        for (evidence_deadline_secs, second_clock_secs, expect_expired) in [
            (6_u64, 6_u64, false), // now2 hits evidence_deadline (6s) while fresh against t0+4s
            (20_u64, 9_u64, true), // now2 hits refreshed max_age (t0+4s + 5s = 9s)
        ] {
            let handle = OwnCertStatusHandle::new(test_auth(0x11, t0));
            let clock_calls = Arc::new(AtomicUsize::new(0));
            let executed = Arc::new(AtomicUsize::new(0));
            let auth_refreshed = test_auth(0x11, t0 + Duration::from_secs(4));

            let spec = OwnCertLeaseSpec {
                issued_lease_version: 0,
                expected_uk_pubkey: &uk_fp,
                sni: "localhost",
                selected_endpoint: Some(&ep),
                max_age: Duration::from_secs(5),
                evidence_deadline: t0 + Duration::from_secs(evidence_deadline_secs),
            };
            let attempt = handle.with_valid_lease_inner(
                || {
                    let n = clock_calls.fetch_add(1, AtomicOrdering::SeqCst);
                    if n == 0 {
                        t0 + Duration::from_secs(5)
                    } else {
                        t0 + Duration::from_secs(second_clock_secs)
                    }
                },
                || {
                    // Deterministically simulate a concurrent same-scope refresh
                    // landing after the first read lock drops and before
                    // `expire_if_stale`, forcing `expire_if_stale` to return `Fresh`.
                    assert_eq!(handle.update_if_epoch(0, auth_refreshed), Ok(1));
                },
                &spec,
                || {
                    executed.fetch_add(1, AtomicOrdering::SeqCst);
                },
            );
            assert_eq!(executed.load(AtomicOrdering::Acquire), 0);
            assert_eq!(
                clock_calls.load(AtomicOrdering::Acquire),
                2,
                "retry path after Fresh must re-sample clock() inside re-acquired read lock"
            );
            if expect_expired {
                assert_eq!(attempt, LeaseWriteAttempt::ExpiredNow(2));
                assert_eq!(handle.status(), OwnCertKeyStatus::Unknown);
            } else {
                assert_eq!(attempt, LeaseWriteAttempt::Revoked);
                assert!(matches!(
                    handle.status(),
                    OwnCertKeyStatus::VerifiedDistinct(_)
                ));
            }
        }
    }

    #[test]
    fn clear_ready_if_generation_epoch_unknown_ignores_stale_expiry_after_same_gen_reverify() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(5);
        let uk_fp = CertPublicKeyFingerprint {
            canonical_pubkey_sha256: [0x11; 32],
            spki_sha256: [0x11; 32],
        };
        let ep = SelectedFallbackEndpoint::Tcp("127.0.0.1:443".parse().unwrap());
        let metrics = ServerMetrics::default();
        let security = SecurityState::new(
            None,
            vec![credential(b"c1", b"0123456789abcdef0123456789abcdef")],
            None,
            PolicySet::default(),
            Duration::from_secs(30),
        );

        let ep_verified_1 = security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                0,
                test_auth(0x11, t0),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(ep_verified_1, 1);
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // 1. Gen 1 expires at `t0 + ttl`, transitioning to Unknown at `ep_expired == 2`.
        let snap1 = security.authentication_snapshot();
        let lease_v0 = OwnCertLeaseSpec {
            issued_lease_version: snap1.own_cert_status.state().lease_version,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep),
            max_age: ttl,
            evidence_deadline: t0 + ttl,
        };
        assert_eq!(
            snap1.own_cert_status.verify_lease_at(t0 + ttl, &lease_v0),
            OwnCertLeaseStatus::ExpiredNow(2)
        );
        assert_eq!(snap1.own_cert_status.status(), OwnCertKeyStatus::Unknown);

        // 2. Before the delayed expiry readiness clear runs, Gen 1 independently
        //    re-verifies back to `VerifiedDistinct` at `ep_reverified == 3` with `ready = true`.
        let t_fresh = t0 + ttl + Duration::from_secs(1);
        let ep_reverified = security
            .update_own_cert_status_if_generation_and_epoch_with_ready(
                1,
                2,
                test_auth(0x11, t_fresh),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(ep_reverified, 3);
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // Delayed readiness clear carrying stale `expired_epoch == 2` MUST return
        // `false` and MUST NOT clear `ready = true`!
        assert!(!security.clear_ready_if_generation_epoch_unknown(1, 2, &metrics));
        assert!(
            metrics.render().contains("uncrowned_king_server_ready 1\n"),
            "delayed expiry notification must NOT clobber same-generation re-verified readiness"
        );
        // Even with the current epoch 3, status is VerifiedDistinct (not Unknown) -> false!
        assert!(!security.clear_ready_if_generation_epoch_unknown(1, ep_reverified, &metrics));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));

        // 3. Positive control: when Gen 1 expires again to Unknown at `ep_expired_2 == 4`
        //    and has NOT yet re-verified, matching `(1, 4, Unknown)` DOES clear readiness.
        let lease_v1 = OwnCertLeaseSpec {
            issued_lease_version: snap1.own_cert_status.state().lease_version,
            expected_uk_pubkey: &uk_fp,
            sni: "localhost",
            selected_endpoint: Some(&ep),
            max_age: ttl,
            evidence_deadline: t_fresh + ttl,
        };
        assert_eq!(
            snap1
                .own_cert_status
                .verify_lease_at(t_fresh + ttl, &lease_v1),
            OwnCertLeaseStatus::ExpiredNow(4)
        );
        assert!(security.clear_ready_if_generation_epoch_unknown(1, 4, &metrics));
        assert!(metrics.render().contains("uncrowned_king_server_ready 0\n"));

        // 4. Negative controls: Conflicted status and retired generation both return false.
        assert_eq!(
            security.latch_own_cert_conflicted_if_generation(1, Some(&metrics)),
            Some(true)
        );
        let conflict_epoch = snap1.own_cert_status.state().epoch;
        assert!(!security.clear_ready_if_generation_epoch_unknown(1, conflict_epoch, &metrics));

        let gen2 = security
            .replace_with_own_cert_status_if(
                1,
                None,
                None,
                vec![credential(b"c2", b"fedcba9876543210fedcba9876543210")],
                None,
                PolicySet::default(),
                Duration::from_secs(30),
                test_auth(0x22, t_fresh),
                Some((&metrics, true)),
            )
            .unwrap();
        assert_eq!(gen2, 2);
        assert!(!security.clear_ready_if_generation_epoch_unknown(1, 4, &metrics));
        assert!(metrics.render().contains("uncrowned_king_server_ready 1\n"));
    }
}
