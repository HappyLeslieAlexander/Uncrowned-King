//! Fixed-capacity time-windowed replay cache for stealth `ClientHello` tokens.
//!
//! Entries expire monotonically after `retention` (at least
//! [`min_replay_retention_seconds`] = `2 * auth_skew + 1`, initialized from
//! `replay_cache_window_seconds`, default 300 seconds) so captured
//! `ClientHello` messages can never be replayed while their truncated integer
//! Unix timestamp is still accepted by [`crate::auth::check_timestamp_skew`],
//! and restarts/evictions cannot allow stale captures to pass because
//! timestamps expire independently.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use crate::error::StealthError;

/// Default maximum number of active replay entries retained in memory.
pub const DEFAULT_REPLAY_CAPACITY: usize = 65_536;

/// Upper bound on configurable replay cache capacity.
pub const MAX_REPLAY_CAPACITY: usize = 1_048_576;

/// Returns the minimum safe monotonic replay-cache retention in whole seconds
/// required to cover every `ClientHello` timestamp accepted by
/// [`crate::auth::check_timestamp_skew`] for `skew_seconds`.
///
/// Because [`crate::auth::check_timestamp_skew`] compares truncated integer
/// Unix seconds inclusively (`|client_ts - floor(wall_now)| <= skew_seconds`),
/// a token stamped `T` is accepted from continuous wall time
/// `T - skew_seconds + 0.0s` through `T + skew_seconds + 0.999_999_999s` — a
/// real-time span strictly less than `2 * skew_seconds + 1` seconds. Because
/// [`StealthReplayCache`] evicts entries once monotonic elapsed time reaches
/// `>= retention`, any retention shorter than `2 * skew_seconds + 1` seconds
/// leaves up to a full second of replay exposure across the integer-second
/// truncation boundary (including when `skew_seconds == 0`).
pub const fn min_replay_retention_seconds(skew_seconds: u64) -> u64 {
    skew_seconds.saturating_mul(2).saturating_add(1)
}

/// Returns [`min_replay_retention_seconds`] as a [`Duration`] for initializing
/// or monotonically extending [`StealthReplayCache`].
pub const fn min_replay_retention(skew_seconds: u64) -> Duration {
    Duration::from_secs(min_replay_retention_seconds(skew_seconds))
}

/// Bounded time-windowed replay cache keyed by the 16-byte AEAD tag from
/// `ClientHello.legacy_session_id[16..32]`.
///
/// Callers enforcing `auth_skew_seconds` via
/// [`crate::auth::check_timestamp_skew`] MUST configure `retention` to at least
/// [`min_replay_retention`]`(auth_skew_seconds)` (`2 * skew + 1` seconds) so an
/// accepted token is never evicted while still within the integer-second clock
/// skew window.
#[derive(Debug)]
pub struct StealthReplayCache {
    retention: Duration,
    max_entries: usize,
    entries: HashMap<[u8; 16], Instant>,
    order: VecDeque<([u8; 16], Instant)>,
}

impl StealthReplayCache {
    /// Creates a new replay cache with the given monotonic retention window
    /// and entry cap.
    pub fn new(retention: Duration, max_entries: usize) -> Self {
        let cap = max_entries.clamp(1, MAX_REPLAY_CAPACITY);
        Self {
            retention,
            max_entries: cap,
            entries: HashMap::with_capacity(cap.min(65_536)),
            order: VecDeque::with_capacity(cap.min(65_536)),
        }
    }

    /// Checks whether `tag` was already observed within `retention` and inserts
    /// it atomically if fresh.
    ///
    /// Fails closed with [`StealthError::ReplayDetected`] if `tag` is already
    /// active within `retention`, or [`StealthError::ReplayCacheFull`] if the
    /// cache is completely full of unexpired entries (never evicts unexpired
    /// replay protection entries).
    pub fn check_and_insert(&mut self, tag: [u8; 16]) -> Result<(), StealthError> {
        self.check_and_insert_at(tag, Instant::now())
    }

    /// Deterministic clock variant of [`Self::check_and_insert`] for unit tests.
    pub fn check_and_insert_at(&mut self, tag: [u8; 16], now: Instant) -> Result<(), StealthError> {
        self.prune_expired(now);

        if let Some(&seen_at) = self.entries.get(&tag) {
            if now.saturating_duration_since(seen_at) < self.retention {
                return Err(StealthError::ReplayDetected);
            }
            self.entries.remove(&tag);
        }

        if self.entries.len() >= self.max_entries {
            return Err(StealthError::ReplayCacheFull);
        }

        self.entries.insert(tag, now);
        self.order.push_back((tag, now));
        Ok(())
    }

    /// Returns the currently configured monotonic retention window.
    pub const fn retention(&self) -> Duration {
        self.retention
    }

    /// Monotonically extends the replay retention window (`self.retention =
    /// self.retention.max(retention)`).
    ///
    /// Never shrinks `retention` below the active window so previously accepted
    /// tokens from a wider `auth_skew_seconds` window cannot be pruned early
    /// while still fresh.
    pub fn set_retention(&mut self, retention: Duration) {
        if retention > self.retention {
            self.retention = retention;
        }
    }

    /// Number of currently retained replay tags.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no replay tags are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some(&(tag, inserted_at)) = self.order.front() {
            if now.saturating_duration_since(inserted_at) >= self.retention {
                self.order.pop_front();
                if self.entries.get(&tag).copied() == Some(inserted_at) {
                    self.entries.remove(&tag);
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_cache_set_retention_extends_active_entries_and_is_monotonic() {
        let t0 = Instant::now();
        let mut cache = StealthReplayCache::new(Duration::from_secs(60), 16);
        assert_eq!(cache.retention(), Duration::from_secs(60));

        let tag_a = [0xaa_u8; 16];
        let tag_b = [0xbb_u8; 16];
        cache.check_and_insert_at(tag_a, t0).expect("insert a");

        // Extending retention keeps existing entries alive across the wider window.
        cache.set_retention(Duration::from_secs(240));
        assert_eq!(cache.retention(), Duration::from_secs(240));
        assert!(matches!(
            cache.check_and_insert_at(tag_a, t0 + Duration::from_secs(120)),
            Err(StealthError::ReplayDetected)
        ));

        // Shrinking retention is rejected (monotonicity preserved).
        cache.set_retention(Duration::from_secs(60));
        assert_eq!(cache.retention(), Duration::from_secs(240));
        assert!(matches!(
            cache.check_and_insert_at(tag_a, t0 + Duration::from_secs(200)),
            Err(StealthError::ReplayDetected)
        ));

        // Once the extended window elapses, the entry expires cleanly.
        cache
            .check_and_insert_at(tag_b, t0 + Duration::from_secs(241))
            .expect("insert b prunes expired a");
        cache
            .check_and_insert_at(tag_a, t0 + Duration::from_secs(242))
            .expect("re-insert a after expiry");
    }

    #[test]
    fn replay_cache_exact_retention_expiry_boundary() {
        let t0 = Instant::now();
        let retention = Duration::from_secs(60);
        let mut cache = StealthReplayCache::new(retention, 4);
        let tag = [0x42_u8; 16];

        cache.check_and_insert_at(tag, t0).expect("initial insert");
        assert!(matches!(
            cache.check_and_insert_at(
                tag,
                (t0 + retention)
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap()
            ),
            Err(StealthError::ReplayDetected)
        ));
        cache
            .check_and_insert_at(tag, t0 + retention)
            .expect("exact t0 + retention boundary must expire entry");
    }

    #[test]
    fn r6_08_dual_clock_replay_retention_covers_full_integer_second_skew_span() {
        use std::time::UNIX_EPOCH;

        use crate::auth::check_timestamp_skew;

        // Constant formula checks including zero skew and saturating overflow.
        assert_eq!(min_replay_retention_seconds(0), 1);
        assert_eq!(min_replay_retention_seconds(1), 3);
        assert_eq!(min_replay_retention_seconds(30), 61);
        assert_eq!(min_replay_retention_seconds(60), 121);
        assert_eq!(min_replay_retention_seconds(300), 601);
        assert_eq!(min_replay_retention_seconds(u64::MAX), u64::MAX);
        assert_eq!(min_replay_retention(30), Duration::from_secs(61));

        // Dual-clock boundary proof: synchronized continuous wall clock (`SystemTime`,
        // truncated to whole Unix seconds by `check_timestamp_skew`) and monotonic
        // clock (`Instant`, used by `StealthReplayCache`).
        let base_unix = 1_750_000_000_u64;
        let wall_base = UNIX_EPOCH + Duration::from_secs(base_unix);
        let mono_base = Instant::now();
        let tag = [0x68_u8; 16];

        for skew in [0_u64, 1, 5, 30, 60, 300] {
            // A token with `client_ts = base_unix + skew` is first accepted at
            // `wall = base_unix + 0.000_000_000s` (floor = base_unix) and stays
            // accepted through `wall = base_unix + 2*skew + 0.999_999_999s`.
            let client_ts = u32::try_from(base_unix + skew).expect("u32 timestamp");

            for start_ns in [0_u32, 1, 250_000_000, 999_999_999] {
                let start_offset = Duration::new(0, start_ns);
                let wall_start = wall_base + start_offset;
                let mono_start = mono_base + start_offset;
                let unix_start = wall_start
                    .duration_since(UNIX_EPOCH)
                    .expect("after epoch")
                    .as_secs();
                check_timestamp_skew(client_ts, unix_start, skew)
                    .expect("initial observation must be accepted by check_timestamp_skew");

                let mut safe_cache = StealthReplayCache::new(min_replay_retention(skew), 16);
                safe_cache
                    .check_and_insert_at(tag, mono_start)
                    .expect("initial insert into safe cache");

                // Latest continuous instant where `floor(wall) == client_ts + skew`
                // and `check_timestamp_skew` still returns `Ok(())`.
                let latest_offset = Duration::new(skew * 2, 999_999_999);
                let wall_latest = wall_base + latest_offset;
                let mono_latest = mono_base + latest_offset;
                let unix_latest = wall_latest
                    .duration_since(UNIX_EPOCH)
                    .expect("after epoch")
                    .as_secs();
                check_timestamp_skew(client_ts, unix_latest, skew)
                    .expect("latest sub-second boundary must still be accepted by skew check");
                assert!(
                    matches!(
                        safe_cache.check_and_insert_at(tag, mono_latest),
                        Err(StealthError::ReplayDetected)
                    ),
                    "min_replay_retention({skew}) must never evict before skew check rejects (start_ns={start_ns})"
                );

                // Also verify the exact `2 * skew` delta and mid-second replay.
                if start_ns == 0 {
                    for replay_delta in [
                        Duration::from_secs(skew * 2),
                        Duration::new(skew * 2, 500_000_000),
                        Duration::new(skew * 2, 999_999_999),
                    ] {
                        let wall_r = wall_base + replay_delta;
                        let unix_r = wall_r
                            .duration_since(UNIX_EPOCH)
                            .expect("after epoch")
                            .as_secs();
                        check_timestamp_skew(client_ts, unix_r, skew)
                            .expect("replay timestamp still within skew");
                        assert!(matches!(
                            safe_cache.check_and_insert_at(tag, mono_start + replay_delta),
                            Err(StealthError::ReplayDetected)
                        ));

                        // Contrast with the legacy `2 * skew` retention: it prematurely
                        // evicts and leaks the replay while `check_timestamp_skew` still passes.
                        let mut legacy_cache =
                            StealthReplayCache::new(Duration::from_secs(skew * 2), 16);
                        legacy_cache
                            .check_and_insert_at(tag, mono_start)
                            .expect("legacy initial insert");
                        assert!(
                            legacy_cache
                                .check_and_insert_at(tag, mono_start + replay_delta)
                                .is_ok(),
                            "legacy 2*skew retention leaks replay at delta={replay_delta:?} for skew={skew}"
                        );
                    }

                    // At `2 * skew + 1` seconds, `floor(wall) == client_ts + skew + 1`, so
                    // `check_timestamp_skew` rejects AND `safe_cache` cleanly expires the entry.
                    let expired_delta = Duration::from_secs(min_replay_retention_seconds(skew));
                    let unix_expired = (wall_base + expired_delta)
                        .duration_since(UNIX_EPOCH)
                        .expect("after epoch")
                        .as_secs();
                    assert!(matches!(
                        check_timestamp_skew(client_ts, unix_expired, skew),
                        Err(StealthError::ClockSkew)
                    ));
                    safe_cache
                        .check_and_insert_at(tag, mono_start + expired_delta)
                        .expect("safe cache expires entry once skew window has permanently closed");
                }
            }
        }
    }

    #[test]
    fn st06_replay_cache_full_distinct_from_replay_detected() {
        let t0 = Instant::now();
        let retention = Duration::from_secs(60);
        let mut cache = StealthReplayCache::new(retention, 2);
        let tag_a = [0x11_u8; 16];
        let tag_b = [0x22_u8; 16];
        let tag_c = [0x33_u8; 16];

        cache.check_and_insert_at(tag_a, t0).expect("insert a");
        cache
            .check_and_insert_at(tag_b, t0 + Duration::from_secs(1))
            .expect("insert b");

        // Fresh unseen tag at capacity must fail closed with ReplayCacheFull.
        assert!(matches!(
            cache.check_and_insert_at(tag_c, t0 + Duration::from_secs(2)),
            Err(StealthError::ReplayCacheFull)
        ));
        assert_eq!(cache.len(), 2, "unexpired entries must never be evicted");

        // Replaying an active tag while at capacity must STILL report ReplayDetected.
        assert!(matches!(
            cache.check_and_insert_at(tag_a, t0 + Duration::from_secs(2)),
            Err(StealthError::ReplayDetected)
        ));

        // Once tag_a expires, tag_c succeeds while tag_b remains protected.
        cache
            .check_and_insert_at(tag_c, t0 + retention)
            .expect("insert c after tag_a expires");
        assert!(matches!(
            cache.check_and_insert_at(tag_b, t0 + retention),
            Err(StealthError::ReplayDetected)
        ));
    }
}
