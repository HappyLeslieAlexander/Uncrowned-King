#![no_main]

//! Fuzzes the v1 and v3 authentication verification paths with arbitrary bytes.
//!
//! Decoded (or synthesized) v1 challenge/response pairs and v3 client-speaks-first
//! responses + mutual `AuthAck` payloads are run through the stateless verifiers,
//! tag computation, and replay cache. Verification must never panic; it may only
//! return `Ok` or an `AuthError`.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uk_auth::{
    compute_auth_tag, verify_auth_response, verify_auth_response_identity_stateless,
    verify_auth_response_stateless, verify_auth_response_v3_stateless,
    verify_auth_response_v3_with_ack, AuthAck, AuthChallenge, AuthError, AuthResponse,
    AuthResponseV3, Credential, CredentialStatus, ReplayCache, MAX_AUTH_CAPABILITIES_LEN,
    UNREADABLE_CLOCK,
};

/// Fixed credential valid under `Credential::active` (key id within limits,
/// 32-byte secret that is not a single repeated byte).
fn fuzz_credential() -> Credential {
    let mut secret = [0u8; 32];
    for (i, byte) in secret.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    Credential::active(b"fuzz-key-01".to_vec(), secret.to_vec())
        .expect("fixed fuzz credential is valid")
}

fn u64_from(data: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = data.len().min(8);
    buf[..n].copy_from_slice(&data[..n]);
    u64::from_le_bytes(buf)
}

fn bytes32_from(data: &[u8], fill: u8) -> [u8; 32] {
    let mut buf = [fill; 32];
    let n = data.len().min(32);
    buf[..n].copy_from_slice(&data[..n]);
    buf
}

fuzz_target!(|data: &[u8]| {
    // Split the input: challenge/ack bytes, response bytes, control bytes.
    let third = data.len() / 3;
    let (chal_bytes, rest) = data.split_at(third);
    let (resp_bytes, ctrl) = rest.split_at(rest.len() / 2);

    let credential = fuzz_credential();
    let credentials = [credential];
    let exporter = bytes32_from(ctrl, 0x5a);
    // `now` swings over a wide range, including `UNREADABLE_CLOCK`, and skew is
    // derived from an independent slice to stress timestamp skew checks.
    let ctrl_flags = ctrl.first().copied().unwrap_or(0);
    let now = if (ctrl_flags & 0x20) != 0 {
        UNREADABLE_CLOCK
    } else {
        u64_from(ctrl.get(1..).unwrap_or(ctrl))
    };
    let skew_src = ctrl.get(9..).unwrap_or(ctrl);
    let allowed_skew = Duration::from_secs(u64_from(skew_src) % 7200);

    // --- UK v1 authentication path ---
    let mut chal_input = chal_bytes;
    let challenge =
        AuthChallenge::decode(&mut chal_input).unwrap_or_else(|_| AuthChallenge::generate(now));

    let mut resp_input = resp_bytes;
    if let Ok(response) = AuthResponse::decode(&mut resp_input) {
        let _ = verify_auth_response_stateless(
            &credentials,
            &exporter,
            &challenge,
            &response,
            now,
            allowed_skew,
        );
        let _ = verify_auth_response_identity_stateless(
            &credentials,
            &exporter,
            &challenge,
            &response,
            now,
            allowed_skew,
        );

        let _ = compute_auth_tag(
            &credentials[0].secret,
            &exporter,
            &challenge,
            &response.key_id,
            &response.client_nonce,
            response.client_time,
            &response.client_capabilities,
        );
        let mut replay = ReplayCache::with_max_entries(Duration::from_secs(300), 16);
        let _ = replay.check_and_insert(challenge.server_nonce, response.client_nonce);
        let _ = replay.check_and_insert(challenge.server_nonce, response.client_nonce);
    }

    // --- UK v3 client-speaks-first + mutual AuthAck path ---
    let mut v3_input = resp_bytes;
    if let Ok(v3_response) = AuthResponseV3::decode(&mut v3_input) {
        let _ = verify_auth_response_v3_stateless(
            &credentials,
            &exporter,
            &v3_response,
            now,
            allowed_skew,
        );
        let mut v3_replay = ReplayCache::with_max_entries(Duration::from_secs(300), 16);
        let _ = verify_auth_response_v3_with_ack(
            &credentials,
            &exporter,
            &v3_response,
            now,
            allowed_skew,
            &mut v3_replay,
        );
        // Computing and verifying mutual `AuthAck` must roundtrip cleanly.
        if let Ok(ack) = AuthAck::compute(&credentials[0].secret, &exporter, &v3_response.tag) {
            assert!(ack
                .verify(&credentials[0].secret, &exporter, &v3_response.tag)
                .is_ok());
            let mut tampered_tag = v3_response.tag;
            tampered_tag[0] ^= 0x01;
            assert!(ack
                .verify(&credentials[0].secret, &exporter, &tampered_tag)
                .is_err());
        }
    }

    // Exercise `AuthAck::decode` and `AuthAck::verify` on arbitrary bytes.
    let mut ack_input = chal_bytes;
    let client_tag = bytes32_from(resp_bytes, 0xa5);
    if let Ok(decoded_ack) = AuthAck::decode(&mut ack_input) {
        let _ = decoded_ack.verify(&credentials[0].secret, &exporter, &client_tag);
    } else {
        let synth_ack = AuthAck {
            tag: bytes32_from(chal_bytes, 0x3c),
        };
        let _ = synth_ack.verify(&credentials[0].secret, &exporter, &client_tag);
    }

    // --- Validly-signed post-HMAC paths (v1 & v3) ---
    // `uk-auth` verifies the 256-bit HMAC tag before checking credential
    // lifecycle, timestamp skew, replay cache, or emitting `AuthAck`, so raw
    // fuzzed tags can never reach those branches. Sign fuzzed timestamps,
    // capabilities, and credential windows with the valid fuzz secret to
    // exercise every post-HMAC branch directly.
    let mut signed_cred = fuzz_credential();
    match ctrl_flags & 0x07 {
        0..=3 => {}
        4 => signed_cred.not_before = Some(now.saturating_add(1)),
        5 => signed_cred.not_after = Some(now.saturating_sub(1)),
        6 => signed_cred.status = CredentialStatus::Disabled,
        _ => signed_cred.status = CredentialStatus::Retired,
    }
    let signed_credentials = [signed_cred];

    let delta_src = ctrl.get(17..).unwrap_or(ctrl);
    let client_delta = i64::from(i16::from_le_bytes([
        delta_src.first().copied().unwrap_or(0),
        delta_src.get(1).copied().unwrap_or(0),
    ]));
    let server_delta = i64::from(i16::from_le_bytes([
        delta_src.get(2).copied().unwrap_or(0),
        delta_src.get(3).copied().unwrap_or(0),
    ]));
    let signed_client_time = if (ctrl_flags & 0x08) == 0 {
        now.wrapping_add_signed(client_delta)
    } else {
        u64_from(resp_bytes)
    };
    let mut signed_challenge = challenge.clone();
    if (ctrl_flags & 0x10) == 0 {
        signed_challenge.server_time = now.wrapping_add_signed(server_delta);
    }
    let signed_client_nonce = bytes32_from(resp_bytes, 0x7e);
    let signed_caps = &resp_bytes[..resp_bytes.len().min(MAX_AUTH_CAPABILITIES_LEN)];

    let signed_v1_tag = compute_auth_tag(
        &signed_credentials[0].secret,
        &exporter,
        &signed_challenge,
        &signed_credentials[0].key_id,
        &signed_client_nonce,
        signed_client_time,
        signed_caps,
    )
    .expect("valid fuzz credential and challenge compute v1 tag");
    let signed_v1 = AuthResponse {
        key_id: signed_credentials[0].key_id.clone(),
        client_nonce: signed_client_nonce,
        client_time: signed_client_time,
        client_capabilities: signed_caps.to_vec(),
        tag: signed_v1_tag,
    };
    let mut signed_v1_replay = ReplayCache::with_max_entries(Duration::from_secs(300), 16);
    match verify_auth_response(
        &signed_credentials,
        &exporter,
        &signed_challenge,
        &signed_v1,
        now,
        allowed_skew,
        &mut signed_v1_replay,
    ) {
        Ok(verified) => {
            assert_eq!(verified.key_id, signed_credentials[0].key_id);
            assert!(verify_auth_response_identity_stateless(
                &signed_credentials,
                &exporter,
                &signed_challenge,
                &signed_v1,
                now,
                allowed_skew,
            )
            .is_ok());
            assert_eq!(
                verify_auth_response(
                    &signed_credentials,
                    &exporter,
                    &signed_challenge,
                    &signed_v1,
                    now,
                    allowed_skew,
                    &mut signed_v1_replay,
                ),
                Err(AuthError::Replay)
            );
        }
        Err(err) => {
            assert!(
                matches!(err, AuthError::CredentialNotActive | AuthError::ClockSkew),
                "validly signed v1 response failed with unexpected error: {err:?}"
            );
        }
    }

    let signed_v3 = AuthResponseV3::new(
        signed_credentials[0].key_id.clone(),
        &signed_credentials[0].secret,
        &exporter,
        signed_client_time,
        signed_caps.to_vec(),
    )
    .expect("valid fuzz credential signs v3 response");
    let mut signed_v3_replay = ReplayCache::with_max_entries(Duration::from_secs(300), 16);
    match verify_auth_response_v3_with_ack(
        &signed_credentials,
        &exporter,
        &signed_v3,
        now,
        allowed_skew,
        &mut signed_v3_replay,
    ) {
        Ok((identity, ack)) => {
            assert_eq!(identity.key_id, signed_credentials[0].key_id);
            assert!(ack
                .verify(&signed_credentials[0].secret, &exporter, &signed_v3.tag)
                .is_ok());
            assert_eq!(
                verify_auth_response_v3_with_ack(
                    &signed_credentials,
                    &exporter,
                    &signed_v3,
                    now,
                    allowed_skew,
                    &mut signed_v3_replay,
                ),
                Err(AuthError::Replay)
            );
        }
        Err(err) => {
            assert!(
                matches!(err, AuthError::CredentialNotActive | AuthError::ClockSkew),
                "validly signed v3 response failed with unexpected error: {err:?}"
            );
        }
    }
});
