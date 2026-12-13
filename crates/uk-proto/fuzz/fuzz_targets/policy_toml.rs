#![no_main]

//! Fuzzes `uk_policy::{PolicySet, Cidr}` TOML parsing, CIDR matching,
//! pre-resolution evaluation, and post-resolution evaluation.
//!
//! Splits each fuzz input into independent `(toml_bytes, target_bytes,
//! resolved_ip_bytes)` slices so `PolicySet::from_toml` and `Target::decode` /
//! `resolved_ips` are mutated independently without mutual prefix conflicts.
//! When `PolicySet::from_toml` fails on mutated TOML, a baseline policy still
//! exercises `Target::decode` and `resolved_ips` against `evaluate` and
//! `evaluate_pre_resolve`.
//!
//! Asserts:
//! 1. Parsing arbitrary TOML and CIDR strings never panics.
//! 2. Cloud metadata endpoints (IPv4 including AWS/GCP/Azure/Alibaba/Tencent/
//!    Oracle Compute Classic, AWS/GCP/OCI/OpenStack IPv6, RFC 8215 local NAT64,
//!    Teredo-embedded metadata, ISATAP- and 6to4+ISATAP-embedded metadata) are
//!    ALWAYS denied by any parsed `PolicySet`.
//! 3. Pre-resolution `DeniedWithoutResolution` is always consistent with
//!    post-resolution `PolicyDecision::Deny`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use uk_policy::{Cidr, PolicyContext, PolicyDecision, PolicySet, PreResolveDecision};
use uk_proto::Target;

const MAX_FUZZ_RESOLVED_IPS: usize = 8;

static BASELINE_POLICY: LazyLock<PolicySet> = LazyLock::new(|| {
    PolicySet::from_toml(
        r#"
[[rules]]
action = "deny"
private = true

[[rules]]
action = "allow"
domain_suffix = ".example.com"
port_start = 80
port_end = 443

[[rules]]
action = "allow"
cidr = "93.184.216.0/24"
port_start = 1
port_end = 65535

[[rules]]
action = "allow"
"#,
    )
    .expect("baseline fuzz policy is valid")
});

fn decode_resolved_ips(mut bytes: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    while !bytes.is_empty() && ips.len() < MAX_FUZZ_RESOLVED_IPS {
        let tag = bytes[0];
        bytes = &bytes[1..];
        if (tag & 1) == 0 {
            if bytes.len() < 4 {
                break;
            }
            ips.push(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            )));
            bytes = &bytes[4..];
        } else {
            if bytes.len() < 16 {
                break;
            }
            let raw: [u8; 16] = bytes[..16].try_into().expect("16 bytes");
            ips.push(IpAddr::V6(Ipv6Addr::from(raw)));
            bytes = &bytes[16..];
        }
    }
    ips
}

fn check_pre_post_consistency(policy: &PolicySet, target: &Target, resolved_ips: &[IpAddr]) {
    let pre_ctx = PolicyContext {
        key_id: b"fuzz-key",
        policy_group: Some("fuzz-group"),
        target,
        resolved_ips: &[],
    };
    let pre = policy.evaluate_pre_resolve(&pre_ctx);
    let allows_single = policy.allows_single_label_domain_pre_resolve(&pre_ctx);
    if pre == PreResolveDecision::DeniedWithoutResolution {
        assert!(
            !allows_single,
            "single-label pre-resolve allowed a target denied by evaluate_pre_resolve: {target:?}"
        );
    }

    let post_ctx = PolicyContext {
        key_id: b"fuzz-key",
        policy_group: Some("fuzz-group"),
        target,
        resolved_ips,
    };
    let decision = policy.evaluate(&post_ctx);
    if pre == PreResolveDecision::DeniedWithoutResolution {
        assert_eq!(
            decision,
            PolicyDecision::Deny,
            "pre-resolve denial diverged from post-resolve allow for target={target:?} ips={resolved_ips:?}"
        );
    }
}

fn exercise_policy(policy: &PolicySet, target_bytes: &[u8], fuzzed_ips: &[IpAddr]) {
    // Hard metadata denial must hold unconditionally across every parsed policy.
    let hard_metadata_targets = [
        Target::Ipv4(Ipv4Addr::new(169, 254, 169, 254), 80),
        Target::Ipv4(Ipv4Addr::new(169, 254, 170, 2), 80),
        Target::Ipv4(Ipv4Addr::new(169, 254, 170, 23), 80),
        Target::Ipv4(Ipv4Addr::new(169, 254, 0, 23), 80),
        Target::Ipv4(Ipv4Addr::new(100, 100, 100, 200), 80),
        Target::Ipv4(Ipv4Addr::new(168, 63, 129, 16), 80),
        Target::Ipv4(Ipv4Addr::new(192, 0, 0, 192), 80),
        Target::Ipv6("fd00:ec2::254".parse::<Ipv6Addr>().unwrap(), 80),
        Target::Ipv6("fd00:ec2::23".parse::<Ipv6Addr>().unwrap(), 80),
        Target::Ipv6("fd20:ce::254".parse::<Ipv6Addr>().unwrap(), 80),
        Target::Ipv6("fd00:c1::a9fe:a9fe".parse::<Ipv6Addr>().unwrap(), 80),
        Target::Ipv6("fe80::a9fe:a9fe".parse::<Ipv6Addr>().unwrap(), 80),
        Target::Ipv6(
            "2001:0:4136:e378:8000:63bf:5601:5601"
                .parse::<Ipv6Addr>()
                .unwrap(),
            80,
        ),
        Target::Ipv6(
            "2001:db9::5efe:169.254.169.254"
                .parse::<Ipv6Addr>()
                .unwrap(),
            80,
        ),
        Target::Ipv6(
            "2002:5db8:d822::5efe:169.254.169.254"
                .parse::<Ipv6Addr>()
                .unwrap(),
            80,
        ),
        Target::Ipv6(
            "2002:5db8:d822::200:5efe:192.0.0.192"
                .parse::<Ipv6Addr>()
                .unwrap(),
            80,
        ),
        Target::Ipv6("64:ff9b:1::1".parse::<Ipv6Addr>().unwrap(), 80),
    ];

    for target in &hard_metadata_targets {
        let ctx = PolicyContext {
            key_id: b"fuzz-key",
            policy_group: Some("fuzz-group"),
            target,
            resolved_ips: &[],
        };
        assert_eq!(policy.evaluate(&ctx), PolicyDecision::Deny);
        assert_eq!(
            policy.evaluate_pre_resolve(&ctx),
            PreResolveDecision::DeniedWithoutResolution
        );
    }

    // Independently decode `Target` from `target_bytes` (never shares prefix
    // bytes with TOML text, so addr_type 0x01/0x02/0x03 are freely reachable).
    let mut target_cursor = target_bytes;
    let decoded_target = Target::decode(&mut target_cursor);
    let sample_resolved = [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
    ];

    if let Ok(target) = decoded_target {
        if !fuzzed_ips.is_empty() {
            check_pre_post_consistency(policy, &target, fuzzed_ips);
        }
        for ip in sample_resolved {
            check_pre_post_consistency(policy, &target, &[ip]);
        }
    } else if !fuzzed_ips.is_empty() {
        let fallback_target = Target::Domain("example.com".to_owned(), 443);
        check_pre_post_consistency(policy, &fallback_target, fuzzed_ips);
    }
}

fuzz_target!(|data: &[u8]| {
    // Also exercise raw full-input CIDR / TOML parsing (including lossy UTF-8)
    // so plain TOML or CIDR corpus entries work directly without length framing.
    if let Ok(full_text) = std::str::from_utf8(data) {
        if let Ok(cidr) = Cidr::from_str(full_text) {
            let _ = cidr.contains(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let _ = cidr.contains(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()));
            let _ = cidr.contains(IpAddr::V6(Ipv6Addr::LOCALHOST));
        }
        if let Ok(policy) = PolicySet::from_toml(full_text) {
            let _ = policy.has_unrestricted_private_allow();
            exercise_policy(&policy, &[], &[]);
        }
    } else {
        let lossy = String::from_utf8_lossy(data);
        let _ = PolicySet::from_toml(&lossy);
    }

    // Independently slice `(toml_bytes, target_bytes, ip_bytes)` so valid TOML
    // policies are tested against arbitrary binary `Target::decode` + `IpAddr`
    // inputs, and invalid TOML inputs still exercise `Target::decode` against
    // `BASELINE_POLICY`.
    if data.len() < 3 {
        return;
    }
    let body = &data[2..];
    let toml_len = (usize::from(u16::from_le_bytes([data[0], data[1]]))) % (body.len() + 1);
    let (toml_bytes, tail) = body.split_at(toml_len);

    let (target_bytes, ip_bytes) = if let Some((&tlen, rest)) = tail.split_first() {
        let split = usize::from(tlen).min(rest.len());
        rest.split_at(split)
    } else {
        (&[][..], &[][..])
    };

    let fuzzed_ips = decode_resolved_ips(ip_bytes);

    if let Ok(toml_text) = std::str::from_utf8(toml_bytes) {
        if let Ok(cidr) = Cidr::from_str(toml_text) {
            for &ip in &fuzzed_ips {
                let _ = cidr.contains(ip);
            }
        }
        if let Ok(policy) = PolicySet::from_toml(toml_text) {
            let _ = policy.has_unrestricted_private_allow();
            exercise_policy(&policy, target_bytes, &fuzzed_ips);
            return;
        }
    }

    exercise_policy(&BASELINE_POLICY, target_bytes, &fuzzed_ips);
});
