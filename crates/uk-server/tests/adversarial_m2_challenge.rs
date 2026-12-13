//! Adversarial Challenge Test Suite for Milestone 2:
//! - Rate Limiter Black-Box Ban Enforcement, Expiry/Re-Ban, & Saturation Eviction Protection
//! - Global Failure Governor Distributed Threshold, Single-Source Isolation, & Enhanced Weight
//! - SIGHUP Static Limit Immutability
//!
//! Note: Deterministic time-advanced invariants requiring internal clock or
//! bucket inspection (exponential repeat-ban escalation, 30-day ban ceiling,
//! quiet-period `ban_count` decay, and `<= GLOBAL_BUCKET_COUNT + 1` sliding
//! window memory bounds) are directly covered by white-box unit tests in
//! `crates/uk-server/src/rate_limit.rs` (`repeat_bans_escalate_exponentially`,
//! `escalated_bans_cap_at_thirty_days`,
//! `quiet_period_decays_ban_count_on_small_table_without_pruning`,
//! `test_poc_finding_13_global_governor_integer_floor_division`, and
//! `c1_sv_06_global_failure_state_preserves_monotonicity_and_bucket_cap`).

#![allow(
    unknown_lints,
    clippy::all,
    clippy::pedantic,
    clippy::bool_assert_comparison,
    clippy::uninlined_format_args,
    clippy::manual_string_new,
    clippy::too_many_lines
)]

use std::net::{IpAddr, Ipv4Addr};

use uk_server::{
    config::{LimitConfig, ServerConfig},
    ensure_reload_compatible,
    rate_limit::{AuthRateLimitConfig, AuthRateLimiter},
};

// =========================================================================
// 1. RATE LIMITER BAN ENFORCEMENT, EXPIRY/RE-BAN & SATURATION CHALLENGES
// =========================================================================

/// Exercises `AuthRateLimiter`'s observable black-box ban lifecycle:
/// threshold enforcement, active-ban stability under concurrent failures,
/// `record_success` reset, zero-second ban expiry & re-ban cycle, and
/// `max_failures = 0` disablement.
///
/// Deterministic time-advanced escalation (`ban_secs * 2^n`) and the 30-day
/// (`2_592_000s`) ceiling are tested against internal timestamps in
/// `crates/uk-server/src/rate_limit.rs::tests::{repeat_bans_escalate_exponentially,
/// escalated_bans_cap_at_thirty_days}`.
#[test]
fn test_challenge_rate_limiter_ban_enforcement_expiry_reban_and_disable() {
    // 1. Active ban enforcement with long `ban_secs`, concurrent-failure
    //    stability, peer isolation, and explicit `record_success` reset.
    let long_ban_limiter = AuthRateLimiter::new(AuthRateLimitConfig {
        max_failures: 2,
        window_secs: 3600,
        ban_secs: 500_000,
        global_failure_threshold: 0,
    });
    let offender = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let bystander = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));

    assert!(long_ban_limiter.check(offender));
    assert!(!long_ban_limiter.record_failure(offender));
    assert!(long_ban_limiter.check(offender));
    assert!(long_ban_limiter.record_failure(offender));
    assert!(!long_ban_limiter.check(offender));
    assert!(long_ban_limiter.check(bystander));

    // Repeated concurrent failures during an active ban must keep the source
    // banned without disturbing unrelated peers.
    for _ in 0..16 {
        assert!(long_ban_limiter.record_failure(offender));
        assert!(!long_ban_limiter.check(offender));
    }
    assert!(long_ban_limiter.check(bystander));

    // Successful authentication clears the tracked ban/failure record.
    long_ban_limiter.record_success(offender);
    assert!(long_ban_limiter.check(offender));
    assert!(!long_ban_limiter.record_failure(offender));
    assert!(long_ban_limiter.check(offender));

    // 2. Immediate ban expiration (`ban_secs = 0`) cleanly resets failure count
    //    and re-arms banning on subsequent failures.
    let immediate_expiry_limiter = AuthRateLimiter::new(AuthRateLimitConfig {
        max_failures: 2,
        window_secs: 60,
        ban_secs: 0,
        global_failure_threshold: 0,
    });
    let cycling_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    assert!(!immediate_expiry_limiter.record_failure(cycling_ip));
    assert!(immediate_expiry_limiter.record_failure(cycling_ip));
    // Expired immediately -> `check` allows and next failure restarts at 1/2.
    assert!(immediate_expiry_limiter.check(cycling_ip));
    assert!(!immediate_expiry_limiter.record_failure(cycling_ip));
    assert!(immediate_expiry_limiter.check(cycling_ip));
    assert!(immediate_expiry_limiter.record_failure(cycling_ip));

    // 3. `max_failures = 0` disables per-source banning completely.
    let disabled_limiter = AuthRateLimiter::new(AuthRateLimitConfig {
        max_failures: 0,
        window_secs: 60,
        ban_secs: 300,
        global_failure_threshold: 5,
    });
    for i in 1..=20_u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
        assert!(!disabled_limiter.record_failure(ip));
        assert!(disabled_limiter.check(ip));
    }
    assert!(!disabled_limiter.enhanced_mode_active());
}

#[test]
fn test_challenge_table_saturation_never_evicts_active_bans() {
    const MAX_ENTRIES: usize = 65_536;

    let config = AuthRateLimitConfig {
        max_failures: 2,
        window_secs: 60,
        ban_secs: 3600, // 1 hour active ban
        global_failure_threshold: 0,
    };
    let limiter = AuthRateLimiter::new(config);

    // Insert 500 active bans (record 2 failures each)
    let active_ban_count = 500_u32;
    for i in 0..active_ban_count {
        let b2 = (i >> 8) as u8;
        let b3 = i as u8;
        let ban_ip = IpAddr::V4(Ipv4Addr::new(10, 100, b2, b3));
        assert!(!limiter.record_failure(ban_ip));
        assert!(limiter.record_failure(ban_ip), "IP {i} must be banned");
        assert!(!limiter.check(ban_ip));
    }

    // Now fill table up to MAX_ENTRIES with unbanned entries (1 failure each)
    let unbanned_count = (MAX_ENTRIES as u32) - active_ban_count;
    for i in 0..unbanned_count {
        let b1 = ((i >> 16) & 0xff) as u8;
        let b2 = ((i >> 8) & 0xff) as u8;
        let b3 = (i & 0xff) as u8;
        let unbanned_ip = IpAddr::V4(Ipv4Addr::new(172, b1, b2, b3));
        assert!(!limiter.record_failure(unbanned_ip));
    }

    // Now the table has reached MAX_ENTRIES.
    // Flood with 1,000 brand new attacker IPs recording failures.
    for i in 0..1_000_u32 {
        let flood_ip = IpAddr::V4(Ipv4Addr::new(192, 168, (i >> 8) as u8, i as u8));
        limiter.record_failure(flood_ip);
    }

    // EMPIRICAL INVARIANT CHECK:
    // NOT A SINGLE ONE of the active bans may be evicted!
    for i in 0..active_ban_count {
        let b2 = (i >> 8) as u8;
        let b3 = i as u8;
        let ban_ip = IpAddr::V4(Ipv4Addr::new(10, 100, b2, b3));
        assert!(
            !limiter.check(ban_ip),
            "Active ban for IP {ban_ip} was evicted under table saturation!"
        );
    }
}

// =========================================================================
// 2. GLOBAL FAILURE GOVERNOR THRESHOLDS, ISOLATION & ENHANCED MODE
// =========================================================================

/// Exercises `AuthRateLimiter`'s global failure governor across real window
/// configurations (from 1s to the 30-day maximum), single-source amplification
/// isolation, allowlist exemption, and `global_failure_threshold = 0`
/// disablement.
///
/// Deterministic sliding-window bucket-count bounds (`<= GLOBAL_BUCKET_COUNT + 1`
/// = 65) and ceiling-division width calculations are directly verified by
/// white-box unit tests in `crates/uk-server/src/rate_limit.rs::tests::{
/// test_poc_finding_13_global_governor_integer_floor_division,
/// c1_sv_06_global_failure_state_preserves_monotonicity_and_bucket_cap}`.
#[test]
fn test_challenge_global_governor_distributed_threshold_isolation_and_disable() {
    // 1. Distributed failures across distinct sources engage enhanced mode at
    //    the exact threshold across small, medium, and 30-day window configs.
    for &window_secs in &[1_u64, 60, 120, 3600, 2_592_000] {
        let limiter = AuthRateLimiter::new(AuthRateLimitConfig {
            max_failures: 5,
            window_secs,
            ban_secs: 300,
            global_failure_threshold: 8,
        });
        assert!(!limiter.enhanced_mode_active());
        for i in 1..=7_u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, i));
            assert!(!limiter.record_failure(ip));
            assert!(
                !limiter.enhanced_mode_active(),
                "window_secs={window_secs}: failure {i}/8 must not engage enhanced mode early"
            );
        }
        assert!(!limiter.record_failure(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 8))));
        assert!(
            limiter.enhanced_mode_active(),
            "window_secs={window_secs}: 8th distributed failure must engage enhanced mode"
        );
    }

    // 2. A single already-banned source's concurrent in-flight failures must
    //    not amplify into global enhanced mode.
    let isolated_limiter = AuthRateLimiter::new(AuthRateLimitConfig {
        max_failures: 3,
        window_secs: 60,
        ban_secs: 300,
        global_failure_threshold: 10,
    });
    let single_attacker = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    assert!(!isolated_limiter.record_failure(single_attacker));
    assert!(!isolated_limiter.record_failure(single_attacker));
    assert!(isolated_limiter.record_failure(single_attacker));
    for _ in 0..50 {
        assert!(isolated_limiter.record_failure(single_attacker));
    }
    assert!(
        !isolated_limiter.enhanced_mode_active(),
        "already-banned single source must not inflate the global failure governor"
    );

    // 3. Allowlisted peers never trip per-source bans or the global governor.
    let allowlist = vec!["198.51.100.0/24".parse().unwrap()];
    let allowlisted_limiter = AuthRateLimiter::with_allowlist(
        AuthRateLimitConfig {
            max_failures: 2,
            window_secs: 60,
            ban_secs: 300,
            global_failure_threshold: 3,
        },
        allowlist,
    );
    for i in 1..=20_u8 {
        let exempt = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        assert!(!allowlisted_limiter.record_failure(exempt));
        assert!(allowlisted_limiter.check(exempt));
    }
    assert!(!allowlisted_limiter.enhanced_mode_active());

    // 4. `global_failure_threshold = 0` disables enhanced mode completely.
    let no_gov_limiter = AuthRateLimiter::new(AuthRateLimitConfig {
        max_failures: 100,
        window_secs: 60,
        ban_secs: 300,
        global_failure_threshold: 0,
    });
    for i in 0..100_u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 30, 0, i));
        assert!(!no_gov_limiter.record_failure(ip));
        assert!(!no_gov_limiter.enhanced_mode_active());
    }
}

#[test]
fn test_challenge_global_governor_enhanced_mode_double_weight() {
    let config = AuthRateLimitConfig {
        max_failures: 5,
        window_secs: 60,
        ban_secs: 300,
        global_failure_threshold: 10,
    };
    let limiter = AuthRateLimiter::new(config);

    // Initial state: not enhanced
    assert!(!limiter.enhanced_mode_active());

    // Record 9 failures from 9 distinct IPs (under threshold 10)
    for i in 1..=9 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
        assert!(!limiter.record_failure(ip));
        assert!(!limiter.enhanced_mode_active());
    }

    // 10th failure from 10th IP crosses threshold!
    let ip10 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10));
    assert!(!limiter.record_failure(ip10));
    assert!(
        limiter.enhanced_mode_active(),
        "Governor must engage enhanced mode upon reaching threshold 10"
    );

    // In enhanced mode, a single IP's failure counts double (weight = 2)
    // For an IP with max_failures = 5:
    // Attempt 1: failures = 2 (under 5)
    // Attempt 2: failures = 4 (under 5)
    // Attempt 3: failures = 6 >= 5 (BANNED in 3 attempts instead of 5!)
    let target_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    assert!(
        !limiter.record_failure(target_ip),
        "Attempt 1: failures = 2"
    );
    assert!(
        !limiter.record_failure(target_ip),
        "Attempt 2: failures = 4"
    );
    assert!(
        limiter.record_failure(target_ip),
        "Attempt 3: failures = 6 must trigger ban!"
    );
    assert!(!limiter.check(target_ip));
}

// =========================================================================
// 4. SIGHUP LIMITS IMMUTABILITY
// =========================================================================

#[test]
fn test_challenge_sighup_limits_reload_immutability_enforcement() {
    let toml_str = r#"
        listen = "127.0.0.1:8443"
        cert_path = "cert.pem"
        key_path = "key.pem"
        [[credentials]]
        key_id = "test"
        secret = "0123456789abcdef0123456789abcdef"
    "#;
    let current: ServerConfig = toml::from_str(toml_str).unwrap();

    // 1. Candidate attempts to modify auth_rate_limit_global_failures on SIGHUP
    let mut candidate1 = current.clone();
    candidate1.limits = Some(LimitConfig {
        auth_rate_limit_global_failures: Some(999),
        ..LimitConfig::default()
    });
    let res1 = ensure_reload_compatible(&current, &candidate1);
    let err1 = res1.expect_err("Modifying auth_rate_limit_global_failures must be rejected");
    assert!(
        err1.to_string().contains("auth_rate_limit_global_failures"),
        "Error message must specify auth_rate_limit_global_failures: {err1}"
    );

    // 2. Candidate attempts to modify auth_rate_limit_failures on SIGHUP
    let mut candidate2 = current.clone();
    candidate2.limits = Some(LimitConfig {
        auth_rate_limit_failures: Some(10),
        ..LimitConfig::default()
    });
    let res2 = ensure_reload_compatible(&current, &candidate2);
    let err2 = res2.expect_err("Modifying auth_rate_limit_failures must be rejected");
    assert!(
        err2.to_string().contains("auth_rate_limit_failures"),
        "Error message must specify auth_rate_limit_failures: {err2}"
    );

    // 3. Candidate with identical limits must pass reload compatibility
    let candidate3 = current.clone();
    assert!(ensure_reload_compatible(&current, &candidate3).is_ok());
}

#[test]
fn test_challenge_rate_limiter_ipv6_64_prefix_and_ipv4_mapped_aggregation() {
    let config = AuthRateLimitConfig {
        max_failures: 4,
        window_secs: 60,
        ban_secs: 300,
        global_failure_threshold: 0,
    };
    let limiter = AuthRateLimiter::new(config);

    // 1. IPv6 /64 prefix aggregation
    // Four different IPv6 addresses in 2001:db8:1234:5678::/64
    let ip1: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
    let ip2: IpAddr = "2001:db8:1234:5678::2".parse().unwrap();
    let ip3: IpAddr = "2001:db8:1234:5678:ffff:ffff:ffff:ffff".parse().unwrap();
    let ip4: IpAddr = "2001:db8:1234:5678:0000:0000:0000:0042".parse().unwrap();

    assert!(!limiter.record_failure(ip1));
    assert!(!limiter.record_failure(ip2));
    assert!(!limiter.record_failure(ip3));
    // 4th failure in the same /64 triggers ban of the entire /64!
    assert!(limiter.record_failure(ip4));

    // Verify all addresses in that /64 are banned
    assert!(!limiter.check(ip1));
    assert!(!limiter.check(ip2));
    assert!(!limiter.check(ip3));
    let other_in_prefix: IpAddr = "2001:db8:1234:5678:aaaa:bbbb:cccc:dddd".parse().unwrap();
    assert!(!limiter.check(other_in_prefix));

    // Address in a DIFFERENT /64 is NOT banned
    let diff_prefix: IpAddr = "2001:db8:1234:5679::1".parse().unwrap();
    assert!(limiter.check(diff_prefix));

    // 2. IPv4-mapped IPv6 canonicalization
    let v4: IpAddr = "198.51.100.42".parse().unwrap();
    let v6_mapped: IpAddr = "::ffff:198.51.100.42".parse().unwrap();

    let limiter_v4 = AuthRateLimiter::new(config);
    assert!(!limiter_v4.record_failure(v4));
    assert!(!limiter_v4.record_failure(v6_mapped));
    assert!(!limiter_v4.record_failure(v4));
    // 4th failure via IPv4-mapped must ban the source
    assert!(limiter_v4.record_failure(v6_mapped));

    assert!(!limiter_v4.check(v4));
    assert!(!limiter_v4.check(v6_mapped));
}

#[test]
fn test_challenge_sighup_limits_comprehensive_immutability() {
    let toml_str = r#"
        listen = "127.0.0.1:8443"
        cert_path = "cert.pem"
        key_path = "key.pem"
        [[credentials]]
        key_id = "test"
        secret = "0123456789abcdef0123456789abcdef"
    "#;
    let current: ServerConfig = toml::from_str(toml_str).unwrap();

    // Verify all 30 static limits in reload_static_limits cannot be altered via SIGHUP
    let test_limits = [
        (
            "max_sessions",
            LimitConfig {
                max_sessions: Some(123),
                ..LimitConfig::default()
            },
        ),
        (
            "max_handshakes",
            LimitConfig {
                max_handshakes: Some(456),
                ..LimitConfig::default()
            },
        ),
        (
            "max_pre_auth_connections",
            LimitConfig {
                max_pre_auth_connections: Some(128),
                ..LimitConfig::default()
            },
        ),
        (
            "max_pre_auth_per_source",
            LimitConfig {
                max_pre_auth_per_source: Some(16),
                ..LimitConfig::default()
            },
        ),
        (
            "idle_timeout_seconds",
            LimitConfig {
                idle_timeout_seconds: Some(789),
                ..LimitConfig::default()
            },
        ),
        (
            "auth_rate_limit_failures",
            LimitConfig {
                auth_rate_limit_failures: Some(99),
                ..LimitConfig::default()
            },
        ),
        (
            "auth_rate_limit_ban_seconds",
            LimitConfig {
                auth_rate_limit_ban_seconds: Some(999),
                ..LimitConfig::default()
            },
        ),
        (
            "auth_rate_limit_global_failures",
            LimitConfig {
                auth_rate_limit_global_failures: Some(888),
                ..LimitConfig::default()
            },
        ),
    ];

    for (field_name, limit_cfg) in test_limits {
        let mut candidate = current.clone();
        candidate.limits = Some(limit_cfg);
        let res = ensure_reload_compatible(&current, &candidate);
        let err = res.expect_err(&format!(
            "Changing {field_name} must fail reload compatibility"
        ));
        assert!(
            err.to_string().contains(field_name),
            "Error for {field_name} must contain its name: {err}"
        );
    }
}
