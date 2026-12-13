//! Pure-Rust browser-fingerprinted TLS 1.3 stealth carrier (`uk-stealth`).
//!
//! Provides:
//! - Chrome/Firefox `ClientHello` serialization (GREASE, randomized extension
//!   order, `X25519MLKEM768` + `X25519`, Brotli cert compression, browser-standard
//!   ALPN `["h2", "http/1.1"]`).
//! - Hidden X25519 `ClientHello` authentication sealed into `legacy_session_id`
//!   with the entire raw `ClientHello` (zeroed `session_id`) as AES-128-GCM AAD.
//! - Monotonic time-windowed fail-closed replay protection (`StealthReplayCache`).
//! - Dual-side TLS 1.3 1-RTT engine with RFC 8446 §5.4 encrypted handshake
//!   flight zero-padding, RFC 8446 §7.5 `TLS-Exporter`, and three certificate
//!   modes (`OwnCert`, `PinnedSelfSigned`, `Reality`).
//! - Zero-modification transparent TCP fallback relay (`fallback::relay_to_fallback`).

#![forbid(unsafe_code)]

pub mod auth;
pub mod client_hello;
pub mod error;
pub mod fallback;
pub mod handshake_client;
pub mod handshake_server;
pub mod key_schedule;
pub mod probe;
pub mod reality_cert;
pub mod record;
pub mod replay;
pub mod verifier;

pub use auth::{
    AuthPayload, SHORT_ID_LEN, ShortId, StealthPrivateKey, StealthPublicKey, check_timestamp_skew,
    derive_auth_key, find_short_id_ct, open_session_id,
};
pub use client_hello::{
    ClientHelloReadStatus, FingerprintProfile, ParsedClientHello, ReadClientHelloOutcome,
    extract_tls_client_hello_sni, read_client_hello_from_stream, read_client_hello_into_buffer,
    try_parse_wire_client_hello,
};
pub use error::StealthError;
pub use fallback::{
    DEFAULT_FALLBACK_IDLE_TIMEOUT, FallbackDirectionLimit, FallbackRelayLimits,
    FallbackRelayOptions, FallbackRelayStats, ProxyProtocolVersion, encode_proxy_protocol_header,
    parse_unix_fallback_path, relay_stream_to_fallback, relay_stream_to_fallback_after_prefix,
    relay_to_fallback, relay_to_fallback_with_limits, relay_to_fallback_with_options,
    relay_to_fallback_with_resolved_addr,
};
pub use handshake_client::{StealthClientConfig, connect_stealth_tls};
pub use handshake_server::{ServerCertProvider, accept_stealth_tls};
pub use probe::{
    AuthenticatedFallbackProbeResult, DEFAULT_TARGET_FLIGHT_BYTES, FallbackAuthPolicy,
    FallbackIdentityOutcome, FallbackProbeOptions, FallbackProfile, FallbackShapingSession,
    MAX_MIRRORED_POST_HS_RECORD_LEN, MAX_MIRRORED_POST_HS_RECORDS, MAX_SECOND_RTT_DELAY,
    MAX_SECOND_RTT_JITTER, MIN_SECOND_RTT_COMPENSATION_THRESHOLD, ResolvedFallbackTarget,
    VerifiedFallbackIdentity, probe_and_verify_fallback_identity, probe_fallback_flight_len,
    probe_fallback_profile, probe_fallback_profile_resolved, probe_fallback_profile_with_options,
    probe_fallback_profile_with_resolved_addr, verify_fallback_identity_fast,
    verify_fallback_identity_with_deadline,
};
pub use reality_cert::{
    CertPublicKeyFingerprint, GeneratedSelfSignedCert, extract_cert_canonical_pubkey_sha256,
    extract_cert_pubkey_fingerprint, extract_cert_spki_sha256, generate_self_signed_ed25519_cert,
};
pub use record::{MAX_PLAINTEXT_LEN, MAX_USELESS_RECORDS, StealthStream};
pub use replay::{
    DEFAULT_REPLAY_CAPACITY, MAX_REPLAY_CAPACITY, StealthReplayCache, min_replay_retention,
    min_replay_retention_seconds,
};
pub use verifier::{
    CertCheckOutcome, CertSha256, CertVerifyMode, StealthLeafCertMode,
    validate_leaf_cert_tls13_pubkey_algorithm, validate_stealth_leaf_cert_for_mode,
};

#[cfg(test)]
mod tests {
    use std::{
        io,
        pin::Pin,
        sync::{Arc, Mutex},
        task::{Context, Poll},
        time::{Duration, Instant},
    };

    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use sha2::{Digest, Sha256};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::TcpListener,
    };

    use super::*;
    use crate::{
        client_hello::{
            EXT_ENCRYPTED_CLIENT_HELLO, StealthAuthInput, build_client_hello,
            parse_client_hello_handshake,
        },
        verifier::verify_server_certificate,
    };
    use zeroize::Zeroizing;

    const TEST_RSA_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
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

    const TEST_RSA_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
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

    fn test_rsa_cert_and_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>, CertSha256) {
        let cert = CertificateDer::from_pem_slice(TEST_RSA_CERT_PEM.as_bytes()).expect("rsa cert");
        let key = PrivateKeyDer::from_pem_slice(TEST_RSA_KEY_PEM.as_bytes()).expect("rsa key");
        let sha: [u8; 32] = Sha256::digest(cert.as_ref()).into();
        (cert, key, CertSha256(sha))
    }

    struct WriteRecorder<S> {
        inner: S,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for WriteRecorder<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for WriteRecorder<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => {
                    self.writes
                        .lock()
                        .expect("writes lock")
                        .push(buf[..n].to_vec());
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn parse_tls_record_headers(mut data: &[u8]) -> Vec<(u8, usize)> {
        let mut records = Vec::new();
        while data.len() >= 5 {
            let ct = data[0];
            let len = usize::from(u16::from_be_bytes([data[3], data[4]]));
            assert!(
                data.len() >= 5 + len,
                "truncated TLS record in captured write"
            );
            records.push((ct, len));
            data = &data[5 + len..];
        }
        assert!(data.is_empty(), "trailing unframed bytes after TLS records");
        records
    }

    fn client_hello_has_extension(handshake_msg: &[u8], target_ext: u16) -> bool {
        // Handshake header (4) + legacy_version (2) + random (32)
        let mut pos = 38;
        let sid_len = usize::from(*handshake_msg.get(pos).unwrap_or(&0));
        pos += 1 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([
            handshake_msg[pos],
            handshake_msg[pos + 1],
        ]));
        pos += 2 + cs_len;
        let comp_len = usize::from(handshake_msg[pos]);
        pos += 1 + comp_len;
        let total_exts_len = usize::from(u16::from_be_bytes([
            handshake_msg[pos],
            handshake_msg[pos + 1],
        ]));
        pos += 2;
        let end = pos + total_exts_len;
        while pos + 4 <= end {
            let ext_type = u16::from_be_bytes([handshake_msg[pos], handshake_msg[pos + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([
                handshake_msg[pos + 2],
                handshake_msg[pos + 3],
            ]));
            if ext_type == target_ext {
                return true;
            }
            pos += 4 + ext_len;
        }
        false
    }

    fn test_signing_key(
        key_der: &rustls_pki_types::PrivateKeyDer<'static>,
    ) -> Arc<dyn rustls::sign::SigningKey> {
        rustls::crypto::aws_lc_rs::sign::any_supported_type(key_der).expect("aws-lc-rs signing key")
    }

    #[test]
    fn cert_sha256_parses_openssl_and_hex_formats() {
        let cert = generate_self_signed_ed25519_cert("test.invalid").expect("generate cert");
        let fp = CertSha256(cert.cert_sha256);
        let openssl_fmt = format!("SHA256 Fingerprint={}", fp.to_colon_hex());
        assert_eq!(CertSha256::parse(&openssl_fmt).expect("parse openssl"), fp);
        assert_eq!(
            CertSha256::parse(&fp.to_colon_hex()).expect("parse colons"),
            fp
        );
        assert_eq!(
            CertSha256::parse(&format!("sha256:{}", fp.to_hex())).expect("parse prefix"),
            fp
        );
        assert_eq!(CertSha256::parse(&fp.to_hex()).expect("parse raw"), fp);
        assert!(CertSha256::parse("not-hex").is_err());
    }

    #[test]
    fn client_hello_full_aad_rejects_any_byte_tampering() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);
        let now = 1_750_000_000_u64;

        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "example.com",
            Some(StealthAuthInput {
                server_public_key: server_pub,
                short_id: short_id.clone(),
                unix_now: now,
            }),
            true,
        )
        .expect("build client hello");

        let parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse hello");
        assert!(parsed.supports_tls13);
        assert_eq!(parsed.sni.as_deref(), Some("example.com"));
        assert_eq!(
            parsed.alpn,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "plaintext ALPN must be browser standard"
        );

        let client_pub = parsed.auth_x25519_pub.expect("x25519 share");
        let ecdhe = server_priv.agree(&client_pub).expect("ecdh");
        let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
        let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
        let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");

        let payload = open_session_id(
            &auth_key,
            &nonce,
            &parsed.session_id,
            &parsed.aad_zeroed_sid,
        )
        .expect("valid auth payload");
        assert_eq!(payload.short_id, short_id);
        assert_eq!(u64::from(payload.timestamp), now);

        // Flip 1 bit in extensions (simulating MITM modifying key_share or supported_groups)
        let mut tampered_aad = parsed.aad_zeroed_sid.clone();
        let last = tampered_aad.len() - 1;
        tampered_aad[last] ^= 0x01;
        assert!(matches!(
            open_session_id(&auth_key, &nonce, &parsed.session_id, &tampered_aad),
            Err(StealthError::AuthFailed)
        ));
    }

    #[test]
    fn replay_cache_rejects_duplicate_and_fails_closed_at_capacity() {
        let t0 = Instant::now();
        let mut cache = StealthReplayCache::new(Duration::from_secs(60), 2);
        let a = [1_u8; 16];
        let b = [2_u8; 16];
        let c = [3_u8; 16];

        cache.check_and_insert_at(a, t0).expect("insert a");
        assert!(matches!(
            cache.check_and_insert_at(a, t0 + Duration::from_secs(10)),
            Err(StealthError::ReplayDetected)
        ));
        cache
            .check_and_insert_at(b, t0 + Duration::from_secs(5))
            .expect("insert b");
        // Capacity reached with unexpired entries -> fail closed with distinct
        // ReplayCacheFull error, while active duplicates still return ReplayDetected.
        assert!(matches!(
            cache.check_and_insert_at(c, t0 + Duration::from_secs(10)),
            Err(StealthError::ReplayCacheFull)
        ));
        assert!(matches!(
            cache.check_and_insert_at(a, t0 + Duration::from_secs(10)),
            Err(StealthError::ReplayDetected)
        ));
        // After retention expires, a is pruned and c succeeds
        cache
            .check_and_insert_at(c, t0 + Duration::from_secs(61))
            .expect("insert c after expiry");
    }

    #[tokio::test]
    async fn stealth_handshake_roundtrip_pinned_self_signed_and_exporter_match() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);
        let self_signed = generate_self_signed_ed25519_cert("cdn.example.invalid").expect("cert");
        let pin = CertSha256(self_signed.cert_sha256);
        let signing_key = test_signing_key(&self_signed.key_der);

        let (client_io, server_io) = tokio::io::duplex(65_536);

        let server_task = tokio::spawn({
            let cert_der = self_signed.cert_der.clone();
            let expected_short_id = short_id.clone();
            async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let parsed = outcome.parsed.expect("parsed ch");
                let ecdhe = server_priv
                    .agree(&parsed.auth_x25519_pub.expect("x25519"))
                    .expect("ecdh");
                let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                let payload = open_session_id(
                    &auth_key,
                    &nonce,
                    &parsed.session_id,
                    &parsed.aad_zeroed_sid,
                )
                .expect("open sid");
                assert_eq!(payload.short_id, expected_short_id);

                let provider = ServerCertProvider::PinnedSelfSigned {
                    certs: vec![cert_der],
                    signing_key,
                    profile: FallbackProfile::with_total_flight_bytes(3200),
                };
                let mut tls = accept_stealth_tls(
                    stream,
                    &parsed,
                    outcome.trailing_wire,
                    &auth_key,
                    &provider,
                )
                .await
                .expect("server accept");
                let exp = tls
                    .export_keying_material(b"uk-test-v3")
                    .expect("server exp");
                let mut buf = [0_u8; 5];
                tls.read_exact(&mut buf).await.expect("server read");
                assert_eq!(&buf, b"hello");
                tls.write_all(b"world").await.expect("server write");
                tls.flush().await.expect("server flush");
                exp
            }
        });

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "www.example.com".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![pin],
            },
            unix_now: Some(1_750_000_000),
        };
        let mut client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("client connect");
        assert_eq!(client_tls.alpn_protocol(), b"h2");
        let client_exp = client_tls
            .export_keying_material(b"uk-test-v3")
            .expect("client exp");
        client_tls.write_all(b"hello").await.expect("client write");
        client_tls.flush().await.expect("client flush");
        let mut reply = [0_u8; 5];
        client_tls
            .read_exact(&mut reply)
            .await
            .expect("client read");
        assert_eq!(&reply, b"world");

        let server_exp = server_task.await.expect("server join");
        assert_eq!(client_exp, server_exp);
    }

    #[tokio::test]
    async fn stealth_handshake_roundtrip_reality_mode_with_padding() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);

        let (client_io, server_io) = tokio::io::duplex(65_536);

        let server_task = tokio::spawn(async move {
            let mut stream = server_io;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("read ch");
            let parsed = outcome.parsed.expect("parsed ch");
            let ecdhe = server_priv
                .agree(&parsed.auth_x25519_pub.expect("x25519"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
            let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
            let _ = open_session_id(
                &auth_key,
                &nonce,
                &parsed.session_id,
                &parsed.aad_zeroed_sid,
            )
            .expect("open sid");

            let provider = ServerCertProvider::Reality {
                profile: FallbackProfile::with_total_flight_bytes(3400),
            };
            let mut tls =
                accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                    .await
                    .expect("reality accept");
            let mut buf = [0_u8; 4];
            tls.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write");
            tls.flush().await.expect("flush");
            tls.export_keying_material(b"uk-reality-exp").expect("exp")
        });

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Firefox,
            sni: "www.example.com".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: Some(1_750_000_000),
        };
        let mut client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("reality client connect");
        client_tls.write_all(b"ping").await.expect("write");
        client_tls.flush().await.expect("flush");
        let mut reply = [0_u8; 4];
        client_tls.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"pong");
        let client_exp = client_tls
            .export_keying_material(b"uk-reality-exp")
            .expect("exp");
        let server_exp = server_task.await.expect("server join");
        assert_eq!(client_exp, server_exp);
    }

    #[tokio::test]
    async fn stealth_client_interops_with_rustls_server_and_exports_identical_key() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        // Real WebPKI servers use RSA / ECDSA certs (Chrome omits 0x0807 Ed25519).
        let (cert_der, key_der, pin) = test_rsa_cert_and_key();

        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("rustls server cfg");
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let (client_io, server_io) = tokio::io::duplex(65_536);

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("rustls accept");
            let mut exp = [0_u8; 32];
            tls.get_ref()
                .1
                .export_keying_material(&mut exp, b"uk-cross-stack", None)
                .expect("rustls exporter");
            let mut buf = [0_u8; 6];
            tls.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"client");
            tls.write_all(b"rustls").await.expect("write");
            tls.flush().await.expect("flush");
            exp
        });

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![pin],
            },
            unix_now: Some(1_750_000_000),
        };
        let mut client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("stealth client -> rustls server");
        let client_exp = client_tls
            .export_keying_material(b"uk-cross-stack")
            .expect("stealth exporter");
        client_tls.write_all(b"client").await.expect("write");
        client_tls.flush().await.expect("flush");
        let mut reply = [0_u8; 6];
        client_tls.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"rustls");

        let rustls_exp = server_task.await.expect("server join");
        assert_eq!(*client_exp, rustls_exp);
    }

    #[tokio::test]
    async fn probe_measures_padded_server_flight_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cert = generate_self_signed_ed25519_cert("probe.test").expect("cert");
        let signing_key = test_signing_key(&cert.key_der);

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let outcome = read_client_hello_from_stream(&mut sock)
                .await
                .expect("read");
            let parsed = outcome.parsed.expect("parsed");
            let provider = ServerCertProvider::PinnedSelfSigned {
                certs: vec![cert.cert_der],
                signing_key,
                profile: FallbackProfile::with_total_flight_bytes(3456),
            };
            let _ =
                accept_stealth_tls(sock, &parsed, outcome.trailing_wire, &[0_u8; 32], &provider)
                    .await;
        });

        let measured =
            probe_fallback_flight_len(&addr.to_string(), "probe.test", Duration::from_secs(3))
                .await
                .expect("probed flight size");
        assert_eq!(measured, 3456);
        server_task.await.expect("server join");
    }

    #[test]
    fn chrome_client_hello_omits_ed25519_and_includes_grease_ech() {
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "cdn.example.com",
            None,
            true,
        )
        .expect("build chrome ch");
        let parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse chrome ch");
        assert!(
            !parsed.signature_algorithms.contains(&0x0807),
            "Chrome BoringSSL ClientHello must not advertise 0x0807 (Ed25519)"
        );
        assert!(
            client_hello_has_extension(&built.handshake_msg, EXT_ENCRYPTED_CLIENT_HELLO),
            "Chrome ClientHello must include GREASE ECH (0xfe0d)"
        );
    }

    #[tokio::test]
    async fn server_mirrors_multi_record_flight_and_post_handshake_nst_lengths() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);

        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded_server_io = WriteRecorder {
            inner: server_io,
            writes: Arc::clone(&server_writes),
        };

        let target_profile = FallbackProfile {
            cipher_suite: Some(key_schedule::CipherSuite::TlsAes256GcmSha384),
            key_share_group: Some(client_hello::GROUP_X25519),
            flight_record_lens: vec![64, 1400, 320],
            total_flight_bytes: (5 + 64) + (5 + 1400) + (5 + 320),
            post_handshake_nst_lens: vec![240, 240],
            post_handshake_record_lens: vec![240, 240],
            ..FallbackProfile::default()
        };

        let server_task = tokio::spawn(async move {
            let mut stream = recorded_server_io;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("read ch");
            let parsed = outcome.parsed.expect("parsed ch");
            let ecdhe = server_priv
                .agree(&parsed.auth_x25519_pub.expect("x25519"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
            let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
            let _ = open_session_id(
                &auth_key,
                &nonce,
                &parsed.session_id,
                &parsed.aad_zeroed_sid,
            )
            .expect("open sid");

            let provider = ServerCertProvider::Reality {
                profile: target_profile,
            };
            let mut tls =
                accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                    .await
                    .expect("reality accept");
            let mut buf = [0_u8; 4];
            tls.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write");
            tls.flush().await.expect("flush");
        });

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "cdn.example.com".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: Some(1_750_000_000),
        };
        let mut client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("chrome reality client connect");
        client_tls.write_all(b"ping").await.expect("write");
        client_tls.flush().await.expect("flush");
        let mut reply = [0_u8; 4];
        client_tls.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"pong");
        server_task.await.expect("server join");

        let writes = server_writes.lock().expect("writes lock");
        assert!(
            writes.len() >= 2,
            "expected coalesced ServerFlight write + coalesced NST write"
        );
        // Write 0: ServerHello || CCS || 3 mirrored encrypted Server Flight records.
        let flight_recs = parse_tls_record_headers(&writes[0]);
        assert_eq!(flight_recs[0].0, record::CT_HANDSHAKE);
        assert_eq!(flight_recs[1], (record::CT_CHANGE_CIPHER_SPEC, 1));
        let encrypted_flight_lens: Vec<usize> = flight_recs[2..]
            .iter()
            .map(|&(ct, len)| {
                assert_eq!(ct, record::CT_APPLICATION_DATA);
                len
            })
            .collect();
        assert_eq!(encrypted_flight_lens, vec![64, 1400, 320]);

        // Write 1: 2 mirrored post-handshake NewSessionTicket records coalesced.
        let nst_recs = parse_tls_record_headers(&writes[1]);
        let nst_lens: Vec<usize> = nst_recs
            .iter()
            .map(|&(ct, len)| {
                assert_eq!(ct, record::CT_APPLICATION_DATA);
                len
            })
            .collect();
        assert_eq!(nst_lens, vec![240, 240]);
    }

    #[tokio::test]
    async fn probe_fallback_profile_captures_rustls_cipher_group_flight_and_nst() {
        let (cert_der, key_der, _) = test_rsa_cert_and_key();
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("rustls server cfg");
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(sock).await.expect("rustls accept");
            // Ensure queued NewSessionTicket records are flushed, then close cleanly.
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
        });

        let profile =
            probe_fallback_profile(&addr.to_string(), "localhost", Duration::from_secs(3))
                .await
                .expect("probed fallback profile");
        assert!(profile.cipher_suite.is_some());
        assert!(profile.key_share_group.is_some());
        assert_ne!(profile.flight_record_lens, [] as [usize; 0]);
        assert!(profile.total_flight_bytes >= 512);
        assert!(
            !profile.post_handshake_record_lens.is_empty(),
            "tokio-rustls TLS 1.3 server emits NewSessionTicket records that probe must capture"
        );
        server_task.await.expect("server join");
    }

    #[tokio::test]
    async fn fallback_relay_enforces_idle_timeout_and_post_allowance_rate_limit() {
        // 1. Idle timeout closes a quiet fallback connection promptly.
        let idle_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let idle_addr = idle_listener.local_addr().expect("addr");
        let idle_backend = tokio::spawn(async move {
            let (mut sock, _) = idle_listener.accept().await.expect("accept");
            let mut sink = [0_u8; 64];
            // Read the replayed prefix and then hold the socket open quietly
            // until the relay closes it due to idle_timeout.
            while sock.read(&mut sink).await.unwrap_or(0) > 0 {}
        });

        let (mut client_end, relay_end) = tokio::io::duplex(4096);
        let started = Instant::now();
        let limits = FallbackRelayLimits {
            idle_timeout: Some(Duration::from_millis(120)),
            upload: None,
            download: None,
        };
        let relay_task = tokio::spawn(async move {
            relay_to_fallback_with_limits(
                relay_end,
                b"HI",
                &idle_addr.to_string(),
                Duration::from_secs(2),
                limits,
            )
            .await
        });
        let mut buf = [0_u8; 8];
        let n = client_end
            .read(&mut buf)
            .await
            .expect("eof on idle timeout");
        assert_eq!(n, 0);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(relay_task.await.expect("join relay").is_ok());
        idle_backend.await.expect("join idle backend");

        // 2. Post-allowance download rate limit throttles excess bytes cleanly
        // (with effective_burst clamped >= bytes_per_sec).
        let bulk_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let bulk_addr = bulk_listener.local_addr().expect("addr");
        let bulk_backend = tokio::spawn(async move {
            let (mut sock, _) = bulk_listener.accept().await.expect("accept");
            let payload = vec![0x5a_u8; 64 * 1024];
            sock.write_all(&payload).await.expect("write bulk");
            let _ = sock.shutdown().await;
        });

        let (mut client_bulk, relay_bulk) = tokio::io::duplex(128 * 1024);
        let rate_limits = FallbackRelayLimits {
            idle_timeout: Some(Duration::from_secs(5)),
            upload: None,
            download: Some(FallbackDirectionLimit {
                after_bytes: 16 * 1024,
                bytes_per_sec: 32 * 1024,
                burst_bytes: 4096, // clamped up to 32 KiB == bytes_per_sec
            }),
        };
        let t0 = Instant::now();
        let bulk_relay = tokio::spawn(async move {
            relay_to_fallback_with_limits(
                relay_bulk,
                &[],
                &bulk_addr.to_string(),
                Duration::from_secs(2),
                rate_limits,
            )
            .await
        });
        let mut received = Vec::new();
        client_bulk
            .read_to_end(&mut received)
            .await
            .expect("read bulk");
        let _ = client_bulk.shutdown().await;
        drop(client_bulk);
        assert_eq!(received.len(), 64 * 1024);
        // 16 KiB free + 32 KiB clamped burst + 16 KiB paced at 32 KiB/s (~500ms).
        assert!(
            t0.elapsed() >= Duration::from_millis(250),
            "expected post-allowance rate limit to pace download (elapsed {:?})",
            t0.elapsed()
        );
        assert!(bulk_relay.await.expect("join bulk relay").is_ok());
        bulk_backend.await.expect("join bulk backend");
    }

    /// Mock `AsyncRead + AsyncWrite` wrapper that yields `Poll::Pending` after
    /// writing `max_chunk_per_write` bytes once, then wakes via `cx.waker()`
    /// on the next poll to deterministically exercise `Pending` drain paths.
    struct ChunkedPendingStream<S> {
        inner: S,
        max_chunk: usize,
        force_pending_once: bool,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ChunkedPendingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ChunkedPendingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.force_pending_once {
                self.force_pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let take = buf.len().min(self.max_chunk);
            match Pin::new(&mut self.inner).poll_write(cx, &buf[..take]) {
                Poll::Ready(Ok(n)) => {
                    self.writes
                        .lock()
                        .expect("writes lock")
                        .push(buf[..n].to_vec());
                    if take < buf.len() {
                        self.force_pending_once = true;
                    }
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    async fn establish_test_stealth_pair<C, S>(
        client_io: C,
        server_io: S,
        profile: FingerprintProfile,
    ) -> (StealthStream<C>, StealthStream<S>)
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);
        let self_signed = generate_self_signed_ed25519_cert("cdn.example.invalid").expect("cert");
        let pin = CertSha256(self_signed.cert_sha256);
        let signing_key = test_signing_key(&self_signed.key_der);

        let server_task = tokio::spawn(async move {
            let mut stream = server_io;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("read ch");
            let parsed = outcome.parsed.expect("parsed ch");
            let ecdhe = server_priv
                .agree(&parsed.auth_x25519_pub.expect("x25519"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
            let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
            let _ = open_session_id(
                &auth_key,
                &nonce,
                &parsed.session_id,
                &parsed.aad_zeroed_sid,
            )
            .expect("open sid");
            let provider = ServerCertProvider::PinnedSelfSigned {
                certs: vec![self_signed.cert_der],
                signing_key,
                profile: FallbackProfile::with_total_flight_bytes(2048),
            };
            accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                .await
                .expect("accept")
        });

        let cfg = StealthClientConfig {
            profile,
            sni: "www.example.com".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![pin],
            },
            unix_now: Some(1_750_000_000),
        };
        let client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("client connect");
        let server_tls = server_task.await.expect("server join");
        (client_tls, server_tls)
    }

    #[tokio::test]
    async fn poll_write_vectored_coalesces_slices_and_handles_edges() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let client_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded_client = WriteRecorder {
            inner: client_io,
            writes: Arc::clone(&client_writes),
        };
        let (mut client_tls, mut server_tls) =
            establish_test_stealth_pair(recorded_client, server_io, FingerprintProfile::Chrome)
                .await;

        assert!(client_tls.is_write_vectored());

        // Clear handshake writes before recording application writes.
        client_writes.lock().expect("lock").clear();

        // 1. Coalesce [header, payload] into ONE TLS 1.3 record.
        let header = [1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let payload = vec![0xab_u8; 128];
        let n = std::future::poll_fn(|cx| {
            Pin::new(&mut client_tls)
                .poll_write_vectored(cx, &[io::IoSlice::new(&header), io::IoSlice::new(&payload)])
        })
        .await
        .expect("vectored write");
        assert_eq!(n, header.len() + payload.len());
        client_tls.flush().await.expect("flush");

        {
            let writes = client_writes.lock().expect("lock");
            assert_eq!(writes.len(), 1, "expected exactly 1 coalesced write");
            let recs = parse_tls_record_headers(&writes[0]);
            assert_eq!(
                recs,
                vec![(
                    record::CT_APPLICATION_DATA,
                    header.len() + payload.len() + 17
                )]
            );
        }

        let mut got = vec![0_u8; header.len() + payload.len()];
        server_tls.read_exact(&mut got).await.expect("server read");
        assert_eq!(&got[..header.len()], &header);
        assert_eq!(&got[header.len()..], &payload[..]);

        // 2. All-empty slices return Ok(0) and emit zero records.
        client_writes.lock().expect("lock").clear();
        let zero = std::future::poll_fn(|cx| {
            Pin::new(&mut client_tls)
                .poll_write_vectored(cx, &[io::IoSlice::new(b""), io::IoSlice::new(b"")])
        })
        .await
        .expect("empty vectored write");
        assert_eq!(zero, 0);
        assert!(client_writes.lock().expect("lock").is_empty());

        // 3. Leading/interleaved empty slices + cap at MAX_PLAINTEXT_LEN (16384B).
        let big = vec![0xcd_u8; 20_000];
        let capped = std::future::poll_fn(|cx| {
            Pin::new(&mut client_tls).poll_write_vectored(
                cx,
                &[
                    io::IoSlice::new(b""),
                    io::IoSlice::new(&header),
                    io::IoSlice::new(b""),
                    io::IoSlice::new(&big),
                ],
            )
        })
        .await
        .expect("capped vectored write");
        assert_eq!(capped, record::MAX_PLAINTEXT_LEN);
        {
            let writes = client_writes.lock().expect("lock");
            assert_eq!(writes.len(), 1);
            let recs = parse_tls_record_headers(&writes[0]);
            assert_eq!(
                recs,
                vec![(record::CT_APPLICATION_DATA, record::MAX_PLAINTEXT_LEN + 17)]
            );
        }
        let mut big_got = vec![0_u8; record::MAX_PLAINTEXT_LEN];
        server_tls
            .read_exact(&mut big_got)
            .await
            .expect("server read capped");
        assert_eq!(&big_got[..header.len()], &header);
        assert_eq!(
            &big_got[header.len()..],
            &big[..record::MAX_PLAINTEXT_LEN - header.len()]
        );
    }

    #[tokio::test]
    async fn poll_write_vectored_drains_pending_wire_write_buf_before_new_plaintext() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let client_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let throttled_client = ChunkedPendingStream {
            inner: client_io,
            max_chunk: 19, // smaller than a single TLS record so wire_write_buf stays non-empty
            force_pending_once: false,
            writes: Arc::clone(&client_writes),
        };
        let (mut client_tls, mut server_tls) =
            establish_test_stealth_pair(throttled_client, server_io, FingerprintProfile::Chrome)
                .await;

        let n1 = std::future::poll_fn(|cx| {
            Pin::new(&mut client_tls)
                .poll_write_vectored(cx, &[io::IoSlice::new(b"first-"), io::IoSlice::new(b"msg")])
        })
        .await
        .expect("first write");
        assert_eq!(n1, 9);

        // Next vectored write must drain remaining wire_write_buf bytes before encrypting "second".
        let n2 = std::future::poll_fn(|cx| {
            Pin::new(&mut client_tls)
                .poll_write_vectored(cx, &[io::IoSlice::new(b"|"), io::IoSlice::new(b"second")])
        })
        .await
        .expect("second write");
        assert_eq!(n2, 7);
        client_tls.flush().await.expect("flush");

        let mut got = [0_u8; 16];
        server_tls.read_exact(&mut got).await.expect("server read");
        assert_eq!(&got, b"first-msg|second");
    }

    #[test]
    fn try_parse_wire_client_hello_tri_state_classification() {
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "example.com",
            None,
            true,
        )
        .expect("build ch");

        // NeedMore on empty and partial headers / truncated ClientHello.
        assert!(matches!(
            try_parse_wire_client_hello(&[]),
            ClientHelloReadStatus::NeedMore
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&[0x16]),
            ClientHelloReadStatus::NeedMore
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&[0x16, 0x03, 0x01]),
            ClientHelloReadStatus::NeedMore
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&built.wire_record[..built.wire_record.len() - 1]),
            ClientHelloReadStatus::NeedMore
        ));

        // Parsed on single record and multi-record split.
        match try_parse_wire_client_hello(&built.wire_record) {
            ClientHelloReadStatus::Parsed(parsed, consumed) => {
                assert_eq!(consumed, built.wire_record.len());
                assert!(parsed.supports_tls13);
            }
            other => panic!("expected Parsed, got {other:?}"),
        }
        let mid = built.handshake_msg.len() / 2;
        let mut multi = Vec::new();
        multi.extend_from_slice(&[record::CT_HANDSHAKE, 0x03, 0x01]);
        multi.extend_from_slice(&(mid as u16).to_be_bytes());
        multi.extend_from_slice(&built.handshake_msg[..mid]);
        multi.extend_from_slice(&[record::CT_HANDSHAKE, 0x03, 0x03]);
        multi.extend_from_slice(&((built.handshake_msg.len() - mid) as u16).to_be_bytes());
        multi.extend_from_slice(&built.handshake_msg[mid..]);
        assert!(matches!(
            try_parse_wire_client_hello(&multi),
            ClientHelloReadStatus::Parsed(_, len) if len == multi.len()
        ));

        // FallbackNow on non-TLS, invalid record len, handshake != 0x01, sid_len != 32,
        // TLS 1.2-only, and multi-message overflow.
        assert!(matches!(
            try_parse_wire_client_hello(b"GET / HTTP/1.1\r\n"),
            ClientHelloReadStatus::FallbackNow
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            ClientHelloReadStatus::FallbackNow
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&[0x16, 0x03, 0x01, 0x40, 0x01]),
            ClientHelloReadStatus::FallbackNow
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x10, 0x02, 0x00, 0x00, 0x0c]),
            ClientHelloReadStatus::FallbackNow
        ));

        // Zero session_id ClientHello -> FallbackNow.
        let mut zero_sid_body = Vec::new();
        zero_sid_body.extend_from_slice(&[0x03, 0x03]);
        zero_sid_body.extend_from_slice(&[0_u8; 32]);
        zero_sid_body.push(0); // sid_len = 0
        zero_sid_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00]);
        let mut zero_sid_rec = vec![0x16, 0x03, 0x01];
        zero_sid_rec.extend_from_slice(&((4 + zero_sid_body.len()) as u16).to_be_bytes());
        zero_sid_rec.push(0x01);
        zero_sid_rec.extend_from_slice(&[0, 0, zero_sid_body.len() as u8]);
        zero_sid_rec.extend_from_slice(&zero_sid_body);
        assert!(matches!(
            try_parse_wire_client_hello(&zero_sid_rec),
            ClientHelloReadStatus::FallbackNow
        ));

        // TLS 1.2-only (32-byte session_id, no 0x0304 supported_versions) -> FallbackNow.
        let mut tls12_body = Vec::new();
        tls12_body.extend_from_slice(&[0x03, 0x03]);
        tls12_body.extend_from_slice(&[0x11_u8; 32]);
        tls12_body.push(32);
        tls12_body.extend_from_slice(&[0x22_u8; 32]);
        tls12_body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f, 0x01, 0x00]);
        tls12_body.extend_from_slice(&[0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x03]);
        let mut tls12_rec = vec![0x16, 0x03, 0x01];
        tls12_rec.extend_from_slice(&((4 + tls12_body.len()) as u16).to_be_bytes());
        tls12_rec.push(0x01);
        tls12_rec.extend_from_slice(&[0, 0, tls12_body.len() as u8]);
        tls12_rec.extend_from_slice(&tls12_body);
        assert!(matches!(
            try_parse_wire_client_hello(&tls12_rec),
            ClientHelloReadStatus::FallbackNow
        ));

        // Multi-message overflow in one TLS record -> FallbackNow.
        let mut overflow = Vec::new();
        overflow.push(0x16);
        overflow.extend_from_slice(&[0x03, 0x01]);
        overflow.extend_from_slice(&((built.handshake_msg.len() + 4) as u16).to_be_bytes());
        overflow.extend_from_slice(&built.handshake_msg);
        overflow.extend_from_slice(&[0x14, 0x00, 0x00, 0x00]);
        assert!(matches!(
            try_parse_wire_client_hello(&overflow),
            ClientHelloReadStatus::FallbackNow
        ));
    }

    #[tokio::test]
    async fn read_client_hello_into_buffer_preserves_wire_on_eof_fallback_and_parsed() {
        // 1. Partial TLS prefix followed by EOF preserves exact bytes.
        let (mut w1, mut r1) = tokio::io::duplex(4096);
        w1.write_all(&[0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00])
            .await
            .expect("write partial");
        drop(w1);
        let mut raw_buf1 = bytes::BytesMut::new();
        let res1 = read_client_hello_into_buffer(&mut r1, &mut raw_buf1)
            .await
            .expect("eof");
        assert!(res1.is_none());
        assert_eq!(
            raw_buf1.as_ref(),
            &[0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00]
        );

        // 2. Non-TLS HTTP request triggers immediate FallbackNow while keeping raw_wire intact.
        let (mut w2, mut r2) = tokio::io::duplex(4096);
        w2.write_all(b"GET /index.html HTTP/1.1\r\n\r\n")
            .await
            .expect("write http");
        let mut raw_buf2 = bytes::BytesMut::new();
        let res2 = read_client_hello_into_buffer(&mut r2, &mut raw_buf2)
            .await
            .expect("http fallback");
        assert!(res2.is_none());
        assert_eq!(raw_buf2.as_ref(), b"GET /index.html HTTP/1.1\r\n\r\n");

        // 3. Valid ClientHello + trailing bytes returns trailing_wire cleanly.
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Firefox,
            "example.org",
            None,
            true,
        )
        .expect("build");
        let (mut w3, mut r3) = tokio::io::duplex(8192);
        w3.write_all(&built.wire_record).await.expect("write ch");
        w3.write_all(b"TRAILING").await.expect("write trailing");
        drop(w3);
        let mut raw_buf3 = bytes::BytesMut::new();
        let (parsed, trailing) = read_client_hello_into_buffer(&mut r3, &mut raw_buf3)
            .await
            .expect("read ok")
            .expect("parsed");
        assert_eq!(parsed.session_id, built.session_id);
        assert_eq!(trailing.as_ref(), b"TRAILING");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn post_handshake_ccs_and_useless_records_enforced_with_fatal_alerts() {
        let key = Zeroizing::new(vec![0x42_u8; 32]);
        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let mut peer_write = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut peer_read = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let our_read = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let our_write = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let io = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new());
        let mut stream = io.into_stream(
            our_read,
            our_write,
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            key_schedule::CipherSuite::TlsAes128GcmSha256,
        );

        // Inject valid plaintext CCS post-handshake -> must abort with encrypted [2, 10].
        raw_peer
            .write_all(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await
            .expect("write ccs");
        let mut buf = [0_u8; 16];
        let err = stream.read(&mut buf).await.expect_err("ccs must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut hdr = [0_u8; 5];
        raw_peer.read_exact(&mut hdr).await.expect("read alert hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        raw_peer
            .read_exact(&mut body)
            .await
            .expect("read alert body");
        let (ct, pt) = peer_read
            .decrypt_record(hdr, &mut body)
            .expect("decrypt alert");
        assert_eq!(ct, record::CT_ALERT);
        assert_eq!(pt, vec![2, 10]);

        // 2. Invalid CCS payload triggers decode_error(50).
        let (mut raw_peer2, raw_ours2) = tokio::io::duplex(65_536);
        let mut peer_read2 = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut stream2 = record::HandshakeIo::new(raw_ours2, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            key_schedule::CipherSuite::TlsAes128GcmSha256,
        );
        raw_peer2
            .write_all(&[
                record::CT_CHANGE_CIPHER_SPEC,
                0x03,
                0x03,
                0x00,
                0x02,
                0x01,
                0x01,
            ])
            .await
            .expect("write bad ccs");
        assert!(stream2.read(&mut buf).await.is_err());
        raw_peer2
            .read_exact(&mut hdr)
            .await
            .expect("read alert hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        raw_peer2
            .read_exact(&mut body)
            .await
            .expect("read alert body");
        let (ct, pt) = peer_read2
            .decrypt_record(hdr, &mut body)
            .expect("decrypt alert");
        assert_eq!((ct, pt), (record::CT_ALERT, vec![2, 50]));

        // 3. MAX_USELESS_RECORDS = 32 resets on non-empty app data, aborts on 33rd.
        let (mut raw_peer3, raw_ours3) = tokio::io::duplex(65_536);
        let mut peer_read3 = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut stream3 = record::HandshakeIo::new(raw_ours3, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            key_schedule::CipherSuite::TlsAes128GcmSha256,
        );
        for _ in 0..record::MAX_USELESS_RECORDS {
            let rec = peer_write
                .encrypt_record(record::CT_APPLICATION_DATA, &[], 0)
                .expect("enc empty");
            raw_peer3.write_all(&rec).await.expect("write empty");
        }
        let real = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"ok", 0)
            .expect("enc real");
        raw_peer3.write_all(&real).await.expect("write real");
        let mut out = [0_u8; 2];
        stream3.read_exact(&mut out).await.expect("read ok");
        assert_eq!(&out, b"ok");

        // Now send 33 consecutive useless records (mix of empty app data, user_canceled, NST).
        for i in 0..=record::MAX_USELESS_RECORDS {
            let rec = match i % 3 {
                0 => peer_write
                    .encrypt_record(record::CT_APPLICATION_DATA, &[], 0)
                    .expect("enc empty"),
                1 => peer_write
                    .encrypt_record(record::CT_ALERT, &[1, 90], 0)
                    .expect("enc user_canceled"),
                _ => peer_write
                    .encrypt_record(
                        record::CT_HANDSHAKE,
                        &[record::HS_NEW_SESSION_TICKET, 0, 0, 1, 0],
                        0,
                    )
                    .expect("enc nst"),
            };
            raw_peer3.write_all(&rec).await.expect("write useless");
        }
        assert!(stream3.read(&mut buf).await.is_err());
        raw_peer3
            .read_exact(&mut hdr)
            .await
            .expect("read alert hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        raw_peer3
            .read_exact(&mut body)
            .await
            .expect("read alert body");
        let (ct, pt) = peer_read3
            .decrypt_record(hdr, &mut body)
            .expect("decrypt alert");
        assert_eq!((ct, pt), (record::CT_ALERT, vec![2, 10]));
    }

    #[tokio::test]
    async fn poll_shutdown_sends_single_idempotent_close_notify_and_rejects_writes() {
        let key = Zeroizing::new(vec![0x55_u8; 32]);
        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let throttled = ChunkedPendingStream {
            inner: raw_ours,
            max_chunk: 7,
            force_pending_once: false,
            writes: Arc::clone(&writes),
        };
        let mut peer_read = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut stream = record::HandshakeIo::new(throttled, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            key_schedule::CipherSuite::TlsAes128GcmSha256,
        );

        // First shutdown completes across Pending drains; second shutdown is idempotent.
        stream.shutdown().await.expect("shutdown 1");
        stream.shutdown().await.expect("shutdown 2");

        // Subsequent writes fail with BrokenPipe.
        let write_err = stream
            .write_all(b"after")
            .await
            .expect_err("write after shutdown");
        assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);

        // Peer receives exactly one encrypted close_notify [1, 0] followed by EOF.
        let mut wire = Vec::new();
        raw_peer.read_to_end(&mut wire).await.expect("read all");
        let recs = parse_tls_record_headers(&wire);
        assert_eq!(recs.len(), 1, "expected exactly 1 close_notify TLS record");
        let hdr: [u8; 5] = wire[..5].try_into().unwrap();
        let (ct, pt) = peer_read
            .decrypt_record(hdr, &mut wire[5..])
            .expect("decrypt close_notify");
        assert_eq!((ct, pt), (record::CT_ALERT, vec![1, 0]));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn fatal_alerts_emitted_on_aead_tamper_cert_pin_and_protocol_errors() {
        // 1. AEAD tamper -> encrypted bad_record_mac(20).
        let key = Zeroizing::new(vec![0x77_u8; 32]);
        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let mut peer_write = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut peer_read = record::RecordCipher::from_secret(
            key_schedule::CipherSuite::TlsAes128GcmSha256,
            key.clone(),
        )
        .expect("cipher");
        let mut stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            record::RecordCipher::from_secret(
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                key.clone(),
            )
            .expect("cipher"),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            key_schedule::CipherSuite::TlsAes128GcmSha256,
        );
        let mut tampered = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"secret", 0)
            .expect("enc");
        tampered[10] ^= 0xff;
        raw_peer.write_all(&tampered).await.expect("write");
        let mut buf = [0_u8; 16];
        assert!(stream.read(&mut buf).await.is_err());
        let mut hdr = [0_u8; 5];
        raw_peer.read_exact(&mut hdr).await.expect("alert hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        raw_peer.read_exact(&mut body).await.expect("alert body");
        let (ct, pt) = peer_read.decrypt_record(hdr, &mut body).expect("decrypt");
        assert_eq!((ct, pt), (record::CT_ALERT, vec![2, 20]));

        // 2. accept_stealth_tls with !supports_tls13 -> plaintext protocol_version(70).
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "example.com",
            None,
            true,
        )
        .expect("ch");
        let mut parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse");
        parsed.supports_tls13 = false;
        let cert = generate_self_signed_ed25519_cert("test.invalid").expect("cert");
        let provider = ServerCertProvider::PinnedSelfSigned {
            certs: vec![cert.cert_der],
            signing_key: test_signing_key(&cert.key_der),
            profile: FallbackProfile::default(),
        };
        let (mut client_sock, server_sock) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            accept_stealth_tls(
                server_sock,
                &parsed,
                bytes::BytesMut::new(),
                &[0_u8; 32],
                &provider,
            )
            .await
        });
        let mut alert_rec = [0_u8; 7];
        client_sock
            .read_exact(&mut alert_rec)
            .await
            .expect("read plaintext alert");
        assert_eq!(alert_rec, [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 70]);
        assert!(srv.await.expect("join").is_err());

        // 3. PinnedSelfSigned pin mismatch -> server receives encrypted bad_certificate(42).
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let srv_cert = generate_self_signed_ed25519_cert("pin.test").expect("cert");
        let signing_key = test_signing_key(&srv_cert.key_der);
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server_task = tokio::spawn(async move {
            let mut s = server_io;
            let outcome = read_client_hello_from_stream(&mut s).await.expect("read");
            let parsed_ch = outcome.parsed.expect("parsed");
            let ecdhe = server_priv
                .agree(&parsed_ch.auth_x25519_pub.expect("pub"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed_ch.random[..20].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("ak");
            let prov = ServerCertProvider::PinnedSelfSigned {
                certs: vec![srv_cert.cert_der],
                signing_key,
                profile: FallbackProfile::with_total_flight_bytes(2048),
            };
            accept_stealth_tls(s, &parsed_ch, outcome.trailing_wire, &auth_key, &prov).await
        });
        let wrong_pin = CertSha256([0xff_u8; 32]);
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "pin.test".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![wrong_pin],
            },
            unix_now: Some(1_750_000_000),
        };
        let client_err = connect_stealth_tls(client_io, &cfg)
            .await
            .err()
            .expect("pin mismatch");
        assert!(matches!(client_err, StealthError::UntrustedCertificate(_)));
        let srv_err = server_task
            .await
            .expect("join")
            .err()
            .expect("server sees alert");
        assert!(
            srv_err.to_string().contains("42"),
            "expected bad_certificate(42) alert on server, got: {srv_err}"
        );
    }

    #[tokio::test]
    async fn chrome_grease_ech_and_firefox_hello_148_fingerprints_and_roundtrip() {
        let mut rng = rand::rngs::OsRng;

        // 1. Chrome GREASE ECH invariants across 16 samples.
        for _ in 0..16 {
            let built = build_client_hello(
                &mut rng,
                FingerprintProfile::Chrome,
                "cdn.example.com",
                None,
                true,
            )
            .expect("chrome ch");
            let exts = extract_client_hello_extensions(&built.handshake_msg);
            let (_, ech) = exts
                .iter()
                .find(|(t, _)| *t == EXT_ENCRYPTED_CLIENT_HELLO)
                .expect("grease ech present");
            assert_eq!(ech[0], 0x00);
            assert_eq!(&ech[1..3], &[0x00, 0x01]); // kdf_id = HKDF-SHA256
            assert_eq!(&ech[3..5], &[0x00, 0x01]); // aead_id = AES-128-GCM ONLY
            let enc_len = usize::from(u16::from_be_bytes([ech[6], ech[7]]));
            assert_eq!(enc_len, 32);
            let enc = &ech[8..8 + 32];
            assert_eq!(enc[31] & 0x80, 0, "X25519 enc bit 255 must be 0");
            let payload_len = usize::from(u16::from_be_bytes([ech[40], ech[41]]));
            assert!([144, 176, 208, 240].contains(&payload_len));
        }

        // 2. Firefox HelloFirefox_148 exact 15-extension order, 3 key shares, shared X25519.
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let built_ff = build_client_hello(
            &mut rng,
            FingerprintProfile::Firefox,
            "cdn.example.com",
            Some(StealthAuthInput {
                server_public_key: server_pub,
                short_id,
                unix_now: 1_750_000_000,
            }),
            true,
        )
        .expect("firefox ch");
        let exts = extract_client_hello_extensions(&built_ff.handshake_msg);
        let ext_ids: Vec<u16> = exts.iter().map(|(t, _)| *t).collect();
        assert_eq!(
            ext_ids,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033,
                0x002b, 0x000d, 0x001c, 0x001b, 0xfe0d
            ]
        );
        let (_, comp_cert) = exts.iter().find(|(t, _)| *t == 0x001b).unwrap();
        assert_eq!(comp_cert, &[0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03]);
        let (_, ech_ff) = exts.iter().find(|(t, _)| *t == 0xfe0d).unwrap();
        let ff_aead = u16::from_be_bytes([ech_ff[3], ech_ff[4]]);
        assert!([0x0001, 0x0003].contains(&ff_aead));
        assert_eq!(u16::from_be_bytes([ech_ff[40], ech_ff[41]]), 239);
        assert_eq!(ech_ff[8 + 31] & 0x80, 0);

        let parsed_ff = parse_client_hello_handshake(&built_ff.handshake_msg).expect("parse ff");
        assert_eq!(parsed_ff.key_shares.len(), 3);
        assert_eq!(
            parsed_ff.key_shares[0].0,
            client_hello::GROUP_X25519_MLKEM768
        );
        assert_eq!(parsed_ff.key_shares[1].0, client_hello::GROUP_X25519);
        assert_eq!(parsed_ff.key_shares[2].0, client_hello::GROUP_SECP256R1);
        assert_eq!(
            &parsed_ff.key_shares[0].1[client_hello::MLKEM768_ENCAP_LEN..],
            &parsed_ff.key_shares[1].1[..],
            "Firefox must share exact X25519 key between X25519MLKEM768 and X25519"
        );
        assert_eq!(parsed_ff.key_shares[2].1.len(), 65);
        assert_eq!(parsed_ff.key_shares[2].1[0], 0x04);

        // Full Firefox handshake roundtrip selecting X25519MLKEM768 with shared key.
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let (mut c_tls, mut s_tls) =
            establish_test_stealth_pair(client_io, server_io, FingerprintProfile::Firefox).await;
        c_tls.write_all(b"ff-ok").await.expect("write");
        c_tls.flush().await.expect("flush");
        let mut r = [0_u8; 5];
        s_tls.read_exact(&mut r).await.expect("read");
        assert_eq!(&r, b"ff-ok");
    }

    fn extract_client_hello_extensions(handshake_msg: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut pos = 38;
        let sid_len = usize::from(handshake_msg[pos]);
        pos += 1 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([
            handshake_msg[pos],
            handshake_msg[pos + 1],
        ]));
        pos += 2 + cs_len;
        let comp_len = usize::from(handshake_msg[pos]);
        pos += 1 + comp_len;
        let ext_total = usize::from(u16::from_be_bytes([
            handshake_msg[pos],
            handshake_msg[pos + 1],
        ]));
        pos += 2;
        let end = pos + ext_total;
        let mut out = Vec::new();
        while pos + 4 <= end {
            let t = u16::from_be_bytes([handshake_msg[pos], handshake_msg[pos + 1]]);
            let l = usize::from(u16::from_be_bytes([
                handshake_msg[pos + 2],
                handshake_msg[pos + 3],
            ]));
            out.push((t, handshake_msg[pos + 4..pos + 4 + l].to_vec()));
            pos += 4 + l;
        }
        out
    }

    #[test]
    fn hrr_client_hello2_preserves_ch1_fields_and_extension_order() {
        let mut rng = rand::rngs::OsRng;
        let ch1 = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "hrr.example.com",
            None,
            true,
        )
        .expect("ch1");
        let parsed1 = parse_client_hello_handshake(&ch1.handshake_msg).expect("p1");
        let exts1 = extract_client_hello_extensions(&ch1.handshake_msg);

        // 1. HRR requesting secp384r1 + cookie
        let ch2 = handshake_client::build_hrr_client_hello2(
            &ch1.handshake_msg,
            Some(client_hello::GROUP_SECP384R1),
            Some(b"stateless-cookie"),
        )
        .expect("ch2");
        let parsed2 = parse_client_hello_handshake(&ch2.handshake_msg).expect("p2");
        assert_eq!(parsed2.random, parsed1.random);
        assert_eq!(parsed2.session_id, parsed1.session_id);
        assert_eq!(parsed2.cipher_suites, parsed1.cipher_suites);
        assert_eq!(parsed2.signature_algorithms, parsed1.signature_algorithms);
        assert!(!parsed2.signature_algorithms.contains(&0x0807));
        assert_eq!(parsed2.key_shares.len(), 1);
        assert_eq!(parsed2.key_shares[0].0, client_hello::GROUP_SECP384R1);

        let exts2 = extract_client_hello_extensions(&ch2.handshake_msg);
        assert_eq!(exts2.len(), exts1.len() + 1);
        // Trailing GREASE extension remains at the end; cookie is inserted right before it.
        assert_eq!(exts2.last().unwrap().0, exts1.last().unwrap().0);
        assert_eq!(exts2[exts2.len() - 2].0, 0x002c);
        // Every non-key_share, non-cookie extension matches CH1 verbatim in order.
        let mut idx1 = 0;
        for (t2, b2) in &exts2 {
            if *t2 == 0x002c {
                continue;
            }
            let (t1, b1) = &exts1[idx1];
            assert_eq!(t2, t1);
            if *t2 != 0x0033 {
                assert_eq!(b2, b1);
            }
            idx1 += 1;
        }

        // 2. Cookie-only HRR preserves CH1 key_share verbatim.
        let ch2_cookie_only = handshake_client::build_hrr_client_hello2(
            &ch1.handshake_msg,
            None,
            Some(b"cookie-only"),
        )
        .expect("ch2 cookie only");
        let parsed2_co =
            parse_client_hello_handshake(&ch2_cookie_only.handshake_msg).expect("p2co");
        assert_eq!(parsed2_co.key_shares, parsed1.key_shares);
    }

    #[allow(clippy::too_many_lines)]
    async fn run_mock_hrr_roundtrip(
        profile: FingerprintProfile,
        hrr_group: Option<u16>,
        hrr_cookie: Option<&[u8]>,
    ) -> Vec<Vec<u8>> {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let cert = generate_self_signed_ed25519_cert("hrr.test").expect("cert");
        let pin = CertSha256(cert.cert_sha256);
        let signing_key = test_signing_key(&cert.key_der);

        let (client_io, server_io) = tokio::io::duplex(65_536);
        let client_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded_client = WriteRecorder {
            inner: client_io,
            writes: Arc::clone(&client_writes),
        };
        let cookie_owned = hrr_cookie.map(<[u8]>::to_vec);

        let server_task = tokio::spawn(async move {
            let mut s = server_io;
            let out1 = read_client_hello_from_stream(&mut s).await.expect("ch1");
            let ch1 = out1.parsed.expect("p1");

            // Send HRR ServerHello
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let mut hrr_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
            if let Some(g) = hrr_group {
                hrr_exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x02]);
                hrr_exts.extend_from_slice(&g.to_be_bytes());
            }
            if let Some(c) = &cookie_owned {
                hrr_exts.extend_from_slice(&[0x00, 0x2c]);
                hrr_exts.extend_from_slice(&((2 + c.len()) as u16).to_be_bytes());
                hrr_exts.extend_from_slice(&(c.len() as u16).to_be_bytes());
                hrr_exts.extend_from_slice(c);
            }
            let hrr_random: [u8; 32] = [
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ];
            let mut hrr_body = Vec::new();
            hrr_body.extend_from_slice(&[0x03, 0x03]);
            hrr_body.extend_from_slice(&hrr_random);
            hrr_body.push(32);
            hrr_body.extend_from_slice(&ch1.session_id);
            hrr_body.extend_from_slice(&(suite as u16).to_be_bytes());
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
            hrr_body.extend_from_slice(&hrr_exts);
            let mut hrr_hs = vec![0x02, 0, 0, hrr_body.len() as u8];
            hrr_hs.extend_from_slice(&hrr_body);
            let mut hrr_rec = vec![0x16, 0x03, 0x03];
            hrr_rec.extend_from_slice(&(hrr_hs.len() as u16).to_be_bytes());
            hrr_rec.extend_from_slice(&hrr_hs);
            s.write_all(&hrr_rec).await.expect("write hrr");
            s.flush().await.expect("flush hrr");

            // Read CH2 (skipping CCS emitted by client)
            let mut io = record::HandshakeIo::new(s, out1.trailing_wire);
            let (content_type, ch2_raw) = io.read_record().await.expect("read ch2");
            assert_eq!(content_type, record::CT_HANDSHAKE);
            let ch2 = parse_client_hello_handshake(&ch2_raw).expect("parse ch2");

            // Compute shared secret (P-384 / P-521 if requested, else X25519 for cookie-only)
            let (sel_group, srv_share, shared_secret) = match hrr_group {
                Some(client_hello::GROUP_SECP384R1) => {
                    let (_, cli_pub) = ch2
                        .key_shares
                        .iter()
                        .find(|(g, _)| *g == client_hello::GROUP_SECP384R1)
                        .expect("p384 share");
                    let srv_k = aws_lc_rs::agreement::PrivateKey::generate(
                        &aws_lc_rs::agreement::ECDH_P384,
                    )
                    .expect("p384 key");
                    let srv_p = srv_k.compute_public_key().expect("pub").as_ref().to_vec();
                    let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(
                        &aws_lc_rs::agreement::ECDH_P384,
                        cli_pub,
                    );
                    let ss = aws_lc_rs::agreement::agree(&srv_k, peer, (), |b| Ok(b.to_vec()))
                        .expect("agree");
                    (client_hello::GROUP_SECP384R1, srv_p, Zeroizing::new(ss))
                }
                Some(client_hello::GROUP_SECP521R1) => {
                    let (_, cli_pub) = ch2
                        .key_shares
                        .iter()
                        .find(|(g, _)| *g == client_hello::GROUP_SECP521R1)
                        .expect("p521 share");
                    assert_eq!(cli_pub.len(), 133, "P-521 uncompressed point is 133 bytes");
                    let srv_k = aws_lc_rs::agreement::PrivateKey::generate(
                        &aws_lc_rs::agreement::ECDH_P521,
                    )
                    .expect("p521 key");
                    let srv_p = srv_k.compute_public_key().expect("pub").as_ref().to_vec();
                    let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(
                        &aws_lc_rs::agreement::ECDH_P521,
                        cli_pub,
                    );
                    let ss = aws_lc_rs::agreement::agree(&srv_k, peer, (), |b| Ok(b.to_vec()))
                        .expect("agree");
                    (client_hello::GROUP_SECP521R1, srv_p, Zeroizing::new(ss))
                }
                None => {
                    let (_, cli_pub) = ch2
                        .key_shares
                        .iter()
                        .find(|(g, _)| *g == client_hello::GROUP_X25519)
                        .expect("x25519 share");
                    let srv_k =
                        aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                            .expect("x25519 key");
                    let srv_p = srv_k.compute_public_key().expect("pub").as_ref().to_vec();
                    let peer_arr: [u8; 32] = cli_pub.as_slice().try_into().unwrap();
                    let ss = auth::x25519_agree(&srv_k, &peer_arr).expect("agree");
                    (
                        client_hello::GROUP_X25519,
                        srv_p,
                        Zeroizing::new(ss.to_vec()),
                    )
                }
                other => panic!("unsupported test group {other:?}"),
            };

            let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
            sh_exts.extend_from_slice(&[0x00, 0x33]);
            sh_exts.extend_from_slice(&((4 + srv_share.len()) as u16).to_be_bytes());
            sh_exts.extend_from_slice(&sel_group.to_be_bytes());
            sh_exts.extend_from_slice(&(srv_share.len() as u16).to_be_bytes());
            sh_exts.extend_from_slice(&srv_share);
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x99_u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&ch2.session_id);
            sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);
            let mut sh_hs = vec![0x02, 0, 0, sh_body.len() as u8];
            sh_hs.extend_from_slice(&sh_body);

            let mut tr = key_schedule::Transcript::new(suite);
            tr.update(&ch1.handshake_msg);
            tr.replace_with_message_hash();
            tr.update(&hrr_hs);
            tr.update(&ch2.handshake_msg);
            tr.update(&sh_hs);

            let hs_sec =
                key_schedule::HandshakeSecrets::derive(suite, &shared_secret, &tr.current_hash())
                    .expect("hs");
            io.set_write_cipher(
                record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap(),
            );
            io.set_read_cipher(
                record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone()).unwrap(),
            );

            // EncryptedExtensions(h2)
            let ee = vec![
                0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
            ];
            tr.update(&ee);
            // Certificate
            let c_bytes = cert.cert_der.as_ref();
            let list_len = 3 + c_bytes.len() + 2;
            let mut cert_body = vec![0x00];
            cert_body.extend_from_slice(&[
                ((list_len >> 16) & 0xff) as u8,
                ((list_len >> 8) & 0xff) as u8,
                (list_len & 0xff) as u8,
                ((c_bytes.len() >> 16) & 0xff) as u8,
                ((c_bytes.len() >> 8) & 0xff) as u8,
                (c_bytes.len() & 0xff) as u8,
            ]);
            cert_body.extend_from_slice(c_bytes);
            cert_body.extend_from_slice(&[0x00, 0x00]);
            let mut cert_hs = vec![
                0x0b,
                ((cert_body.len() >> 16) & 0xff) as u8,
                ((cert_body.len() >> 8) & 0xff) as u8,
                (cert_body.len() & 0xff) as u8,
            ];
            cert_hs.extend_from_slice(&cert_body);
            tr.update(&cert_hs);
            // CertificateVerify
            let pre_cv = tr.current_hash();
            let signer = signing_key
                .choose_scheme(&[rustls::SignatureScheme::ED25519])
                .expect("ed25519");
            let sig = signer
                .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                .expect("sign");
            let mut cv_body = vec![0x08, 0x07];
            cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            cv_body.extend_from_slice(&sig);
            let mut cv_hs = vec![0x0f, 0, 0, cv_body.len() as u8];
            cv_hs.extend_from_slice(&cv_body);
            tr.update(&cv_hs);
            // Server Finished
            let sf_vd = key_schedule::compute_finished_verify_data(
                suite,
                &hs_sec.server_hs_secret,
                &tr.current_hash(),
            )
            .expect("sf");
            let mut server_fin_hs = vec![0x14, 0, 0, sf_vd.len() as u8];
            server_fin_hs.extend_from_slice(&sf_vd);
            tr.update(&server_fin_hs);
            let sf_hash = tr.current_hash();
            let app_sec = hs_sec.derive_application(&sf_hash).expect("app");

            let mut flight = Vec::new();
            flight.extend_from_slice(&ee);
            flight.extend_from_slice(&cert_hs);
            flight.extend_from_slice(&cv_hs);
            flight.extend_from_slice(&server_fin_hs);
            let enc = io
                .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                .unwrap();
            let mut sh_rec = vec![0x16, 0x03, 0x03];
            sh_rec.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
            sh_rec.extend_from_slice(&sh_hs);
            sh_rec.extend_from_slice(&enc);
            io.write_raw_all(&sh_rec).await.expect("write sh2");

            let (cf_t, cf_raw) = io.read_record().await.expect("read cf");
            assert_eq!(cf_t, record::CT_HANDSHAKE);
            assert_eq!(cf_raw[0], 0x14);
            let mut tls = io.into_stream(
                record::RecordCipher::from_secret(suite, app_sec.client_app_secret).unwrap(),
                record::RecordCipher::from_secret(suite, app_sec.server_app_secret).unwrap(),
                b"h2".to_vec(),
                app_sec.exporter_master_secret,
                suite,
            );
            let mut msg = [0_u8; 3];
            tls.read_exact(&mut msg).await.expect("read app");
            assert_eq!(&msg, b"hrr");
        });

        let cfg = StealthClientConfig {
            profile,
            sni: "hrr.test".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![pin],
            },
            unix_now: Some(1_750_000_000),
        };
        let mut client_tls = connect_stealth_tls(recorded_client, &cfg)
            .await
            .expect("hrr client connect");
        client_tls.write_all(b"hrr").await.expect("write");
        client_tls.flush().await.expect("flush");
        server_task.await.expect("server join");

        client_writes.lock().expect("lock").clone()
    }

    #[tokio::test]
    async fn hrr_roundtrips_secp384r1_and_cookie_only_emit_at_most_one_ccs() {
        for (profile, group, cookie) in [
            (
                FingerprintProfile::Chrome,
                Some(client_hello::GROUP_SECP384R1),
                Some(b"ck".as_slice()),
            ),
            (
                FingerprintProfile::Firefox,
                Some(client_hello::GROUP_SECP521R1),
                Some(b"p521".as_slice()),
            ),
            (
                FingerprintProfile::Chrome,
                None,
                Some(b"cookie-only".as_slice()),
            ),
        ] {
            let writes = run_mock_hrr_roundtrip(profile, group, cookie).await;
            let mut ccs_count = 0_usize;
            for w in &writes {
                for (ct, len) in parse_tls_record_headers(w) {
                    if ct == record::CT_CHANGE_CIPHER_SPEC {
                        assert_eq!(len, 1);
                        ccs_count += 1;
                    }
                }
            }
            assert_eq!(
                ccs_count, 1,
                "RFC 8446 §5 requires at most 1 middlebox CCS per connection across HRR"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn hrr_negative_cases_emit_expected_fatal_alerts() {
        async fn expect_hrr_alert(
            sh_builder: impl FnOnce([u8; 32]) -> Vec<u8> + Send + 'static,
            expected_alert: u8,
        ) {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let (client_io, mut server_io) = tokio::io::duplex(65_536);

            let srv = tokio::spawn(async move {
                let out = read_client_hello_from_stream(&mut server_io)
                    .await
                    .expect("read ch");
                let ch1 = out.parsed.expect("ch1");
                let resp = sh_builder(ch1.session_id);
                server_io.write_all(&resp).await.expect("write sh");
                server_io.flush().await.expect("flush");
                let mut alert = [0_u8; 7];
                server_io.read_exact(&mut alert).await.expect("read alert");
                alert
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "neg.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![CertSha256([0_u8; 32])],
                },
                unix_now: Some(1_750_000_000),
            };
            assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
            let alert = srv.await.expect("join");
            assert_eq!(
                alert,
                [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, expected_alert]
            );
        }

        fn make_sh_with_suite(is_hrr: bool, sid: [u8; 32], suite: u16, exts: &[u8]) -> Vec<u8> {
            let random = if is_hrr {
                [
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]
            } else {
                [0x44_u8; 32]
            };
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]);
            body.extend_from_slice(&random);
            body.push(32);
            body.extend_from_slice(&sid);
            body.extend_from_slice(&suite.to_be_bytes());
            body.push(0x00);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
            let mut hs = vec![0x02, 0, 0, body.len() as u8];
            hs.extend_from_slice(&body);
            let mut rec = vec![0x16, 0x03, 0x03];
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);
            rec
        }

        fn make_sh(is_hrr: bool, sid: [u8; 32], exts: &[u8]) -> Vec<u8> {
            make_sh_with_suite(is_hrr, sid, 0x1301, exts)
        }

        // 1. Empty HRR (only supported_versions, no key_share or cookie) -> illegal_parameter(47).
        expect_hrr_alert(
            |sid| make_sh(true, sid, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]),
            47,
        )
        .await;

        // 2. HRR requesting unoffered group (0x001d=X25519 already sent, 0x0019=secp521r1 unoffered in Chrome) -> 47.
        expect_hrr_alert(
            |sid| {
                make_sh(
                    true,
                    sid,
                    &[
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x19,
                    ],
                )
            },
            47,
        )
        .await;
        expect_hrr_alert(
            |sid| {
                make_sh(
                    true,
                    sid,
                    &[
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x1d,
                    ],
                )
            },
            47,
        )
        .await;

        // 3. EXT_COOKIE in non-HRR ServerHello -> unsupported_extension(110).
        expect_hrr_alert(
            |sid| {
                make_sh(
                    false,
                    sid,
                    &[
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x2c, 0x00, 0x04, 0x00, 0x02,
                        0xaa, 0xbb,
                    ],
                )
            },
            110,
        )
        .await;

        // 4. ServerHello TLS 1.2 downgrade -> protocol_version(70).
        expect_hrr_alert(
            |sid| make_sh(false, sid, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x03]),
            70,
        )
        .await;

        // 5. ServerHello missing supported_versions -> missing_extension(109).
        expect_hrr_alert(|sid| make_sh(false, sid, &[]), 109).await;

        // 6. Non-HRR ServerHello missing key_share -> missing_extension(109).
        expect_hrr_alert(
            |sid| make_sh(false, sid, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]),
            109,
        )
        .await;

        // 7. Forbidden EXT_ALPN / EXT_SERVER_NAME in ServerHello -> unsupported_extension(110).
        expect_hrr_alert(
            |sid| {
                make_sh(
                    false,
                    sid,
                    &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x10, 0x00, 0x00],
                )
            },
            110,
        )
        .await;
        expect_hrr_alert(
            |sid| {
                make_sh(
                    false,
                    sid,
                    &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00],
                )
            },
            110,
        )
        .await;

        // 8. SH1 session_id echo mismatch & unsupported cipher suite -> illegal_parameter(47).
        expect_hrr_alert(
            |mut sid| {
                sid[0] ^= 0xff;
                make_sh(false, sid, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
            },
            47,
        )
        .await;
        expect_hrr_alert(
            |sid| make_sh_with_suite(false, sid, 0x002f, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]),
            47,
        )
        .await;

        // 9. SH2 cipher/session_id/group mismatches after HRR -> illegal_parameter(47).
        for sh2_case in [0_u8, 1, 2] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let (client_io, mut server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let out = read_client_hello_from_stream(&mut server_io).await.unwrap();
                let ch1 = out.parsed.unwrap();
                let hrr = make_sh(
                    true,
                    ch1.session_id,
                    &[
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x18,
                    ],
                );
                server_io.write_all(&hrr).await.unwrap();
                let mut io = record::HandshakeIo::new(server_io, out.trailing_wire);
                let _ = io.read_record().await.unwrap(); // CH2
                let sh2 = match sh2_case {
                    0 => make_sh_with_suite(
                        false,
                        ch1.session_id,
                        0x1302, // changed cipher suite
                        &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04],
                    ),
                    1 => {
                        let mut bad_sid = ch1.session_id;
                        bad_sid[1] ^= 0xff;
                        make_sh(false, bad_sid, &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
                    }
                    _ => {
                        // key_share group 0x0017 instead of HRR-selected 0x0018
                        make_sh(
                            false,
                            ch1.session_id,
                            &[
                                0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x05, 0x00,
                                0x17, 0x00, 0x01, 0x04,
                            ],
                        )
                    }
                };
                io.write_raw_all(&sh2).await.unwrap();
                io.read_record().await.unwrap_err()
            });
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "neg.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![CertSha256([0_u8; 32])],
                },
                unix_now: Some(1_750_000_000),
            };
            assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
            let err = srv.await.unwrap();
            assert!(
                err.to_string().contains("47"),
                "SH2 mismatch case {sh2_case} expected alert 47, got {err}"
            );
        }

        // 10. Consecutive HRR -> unexpected_message(10).
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let (client_io, mut server_io) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(async move {
            let out = read_client_hello_from_stream(&mut server_io).await.unwrap();
            let ch1 = out.parsed.unwrap();
            let hrr1 = make_sh(
                true,
                ch1.session_id,
                &[
                    0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x18,
                ],
            );
            server_io.write_all(&hrr1).await.unwrap();
            let mut io = record::HandshakeIo::new(server_io, out.trailing_wire);
            let _ = io.read_record().await.unwrap(); // CH2
            let hrr2 = make_sh(
                true,
                ch1.session_id,
                &[
                    0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x17,
                ],
            );
            io.write_raw_all(&hrr2).await.unwrap();
            io.read_record().await.unwrap_err()
        });
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "neg.test".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![CertSha256([0_u8; 32])],
            },
            unix_now: Some(1_750_000_000),
        };
        assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
        let err = srv.await.unwrap();
        assert!(
            err.to_string().contains("10"),
            "expected alert 10, got {err}"
        );
    }

    #[test]
    fn proxy_protocol_and_unix_fallback_path_encoding() {
        assert_eq!(
            parse_unix_fallback_path("unix:///run/nginx.sock"),
            Some("/run/nginx.sock")
        );
        assert_eq!(
            parse_unix_fallback_path("unix:/run/nginx.sock"),
            Some("/run/nginx.sock")
        );
        assert_eq!(
            parse_unix_fallback_path("/run/nginx.sock"),
            Some("/run/nginx.sock")
        );
        assert_eq!(parse_unix_fallback_path("127.0.0.1:443"), None);
        assert_eq!(parse_unix_fallback_path("unix://"), None);

        let c4: std::net::SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let s4: std::net::SocketAddr = "[::ffff:203.0.113.9]:443".parse().unwrap();
        assert_eq!(
            encode_proxy_protocol_header(ProxyProtocolVersion::Disabled, Some(c4), Some(s4)),
            [] as [u8; 0]
        );
        assert_eq!(
            encode_proxy_protocol_header(ProxyProtocolVersion::V1, Some(c4), Some(s4)),
            b"PROXY TCP4 198.51.100.7 203.0.113.9 54321 443\r\n"
        );
        assert_eq!(
            encode_proxy_protocol_header(ProxyProtocolVersion::V1, None, Some(s4)),
            b"PROXY UNKNOWN\r\n"
        );
        let v2 = encode_proxy_protocol_header(ProxyProtocolVersion::V2, Some(c4), Some(s4));
        assert_eq!(v2.len(), 28);
        assert_eq!(&v2[12..16], &[0x21, 0x11, 0x00, 0x0c]);
        assert_eq!(&v2[16..20], &[198, 51, 100, 7]);
        assert_eq!(&v2[20..24], &[203, 0, 113, 9]);
        assert_eq!(&v2[24..28], &[0xd4, 0x31, 0x01, 0xbb]);
    }

    struct ErrorAfterReadStream<S> {
        inner: S,
        error_on_second_read: bool,
        reads: usize,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for ErrorAfterReadStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.error_on_second_read && self.reads > 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "simulated RST",
                )));
            }
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(res, Poll::Ready(Ok(()))) && !buf.filled().is_empty() {
                self.reads += 1;
            }
            res
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for ErrorAfterReadStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn fallback_relay_shared_idle_half_close_and_rst_cancellation() {
        // 1. Shared bidirectional idle timer survives a one-way stream longer than idle_timeout.
        let (mut c_app, c_relay) = tokio::io::duplex(65_536);
        let (mut u_app, u_relay) = tokio::io::duplex(65_536);
        let opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::from_millis(250)),
                upload: None,
                download: None,
            },
            ..FallbackRelayOptions::default()
        };
        let relay =
            tokio::spawn(
                async move { relay_stream_to_fallback(c_relay, u_relay, b"PRE", opts).await },
            );
        let mut pre = [0_u8; 3];
        u_app.read_exact(&mut pre).await.expect("pre");
        assert_eq!(&pre, b"PRE");

        // Stream one-way chunks every 45ms for 360ms (> 250ms idle_timeout) while client sends nothing.
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(45)).await;
            u_app.write_all(b"chunk").await.expect("write chunk");
            let mut got = [0_u8; 5];
            c_app.read_exact(&mut got).await.expect("read chunk");
            assert_eq!(&got, b"chunk");
        }
        // Clean half-close: client shuts down write side, upstream still sends final bytes.
        c_app.shutdown().await.expect("c shutdown");
        u_app.write_all(b"final").await.expect("u final");
        u_app.shutdown().await.expect("u shutdown");
        let mut fin = Vec::new();
        c_app.read_to_end(&mut fin).await.expect("read final");
        assert_eq!(&fin, b"final");
        let stats = relay.await.expect("join").expect("relay ok");
        assert_eq!(stats.c2u_bytes, 3);
        assert_eq!(stats.u2c_bytes, 8 * 5 + 5);

        // 2. RST / IO error on one direction cancels sibling immediately (< 200ms vs 10s idle_timeout).
        let (mut c_app2, c_relay2) = tokio::io::duplex(4096);
        let (mut u_app2, u_relay2) = tokio::io::duplex(4096);
        let rst_client = ErrorAfterReadStream {
            inner: c_relay2,
            error_on_second_read: true,
            reads: 0,
        };
        let opts2 = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::from_secs(10)),
                upload: None,
                download: None,
            },
            ..FallbackRelayOptions::default()
        };
        let started = Instant::now();
        let relay2 = tokio::spawn(async move {
            relay_stream_to_fallback(rst_client, u_relay2, &[], opts2).await
        });
        c_app2.write_all(b"x").await.expect("first byte");
        let mut x = [0_u8; 1];
        u_app2.read_exact(&mut x).await.expect("read x");
        // Second read on rst_client triggers ConnectionReset while u_app2 stays open silently.
        let stats2 = relay2.await.expect("join").expect("relay2");
        assert_eq!(stats2.c2u_bytes, 1);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "sibling direction was not cancelled promptly on RST: {:?}",
            started.elapsed()
        );
        drop(u_app2);
    }

    #[test]
    fn reality_mode_appends_custom_roots_while_own_cert_isolates() {
        let (rsa_cert, _, rsa_pin) = test_rsa_cert_and_key();
        let other_ca = generate_self_signed_ed25519_cert("other-ca.invalid").expect("other ca");
        // 2027-01-15 is within TEST_RSA_CERT_PEM's 2026-07-03..2036-06-30 validity window.
        let now_unix = 1_800_000_000_u64;

        // OwnCert with custom_roots = Some([other_ca]) rejects rsa_cert (strict override isolation).
        let own_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![rsa_pin],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![other_ca.cert_der.clone()]),
            },
            std::slice::from_ref(&rsa_cert),
            "localhost",
            None,
            now_unix,
        );
        assert!(matches!(
            own_res,
            Err((
                record::TlsAlert::UnknownCa,
                StealthError::UntrustedCertificate(_)
            ))
        ));

        // Reality with custom_roots = Some([rsa_cert]) accepts rsa_cert as RealSiteFallback.
        let reality_mode = CertVerifyMode::Reality {
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![rsa_cert.clone()]),
        };
        let reality_res = verify_server_certificate(
            &reality_mode,
            std::slice::from_ref(&rsa_cert),
            "localhost",
            Some(&[0x11_u8; 32]),
            now_unix,
        )
        .expect("reality custom root fallback");
        assert_eq!(reality_res, CertCheckOutcome::RealSiteFallback);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn relay_to_fallback_with_options_supports_unix_socket_and_proxy_v1() {
        let dir = std::env::temp_dir().join(format!("uk-stealth-uds-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("fallback.sock");
        let _ = std::fs::remove_file(&sock_path);

        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind uds");
        let uds_server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept uds");
            let mut head = vec![0_u8; 48];
            sock.read_exact(&mut head).await.expect("read proxy+prefix");
            sock.write_all(b"OK").await.expect("write ok");
            let _ = sock.shutdown().await;
            head
        });

        let (mut c_app, c_relay) = tokio::io::duplex(4096);
        let dest = format!("unix://{}", sock_path.display());
        let opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::from_secs(2)),
                upload: None,
                download: None,
            },
            proxy_protocol: ProxyProtocolVersion::V1,
            client_peer_addr: Some("192.0.2.10:12345".parse().unwrap()),
            server_local_addr: Some("192.0.2.1:443".parse().unwrap()),
        };
        let relay = tokio::spawn(async move {
            relay_to_fallback_with_options(c_relay, b"GET /", &dest, Duration::from_secs(2), opts)
                .await
        });
        c_app.shutdown().await.expect("c shutdown");
        let mut resp = Vec::new();
        c_app.read_to_end(&mut resp).await.expect("read resp");
        assert_eq!(&resp, b"OK");

        let stats = relay.await.expect("join relay").expect("relay ok");
        assert_eq!(stats.c2u_bytes, 5);
        assert_eq!(stats.u2c_bytes, 2);

        let head = uds_server.await.expect("join uds server");
        assert_eq!(&head, b"PROXY TCP4 192.0.2.10 192.0.2.1 12345 443\r\nGET /");
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    fn parse_server_hello_ext_order(sh_record: &[u8]) -> Vec<u16> {
        // sh_record is TLSPlaintext: 5B header + 4B handshake header + body
        let body = &sh_record[9..];
        let sid_len = usize::from(body[34]);
        let pos = 35 + sid_len + 2 + 1;
        let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        let mut cur = pos + 2;
        let end = cur + ext_total;
        let mut order = Vec::new();
        while cur + 4 <= end {
            let ext_type = u16::from_be_bytes([body[cur], body[cur + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[cur + 2], body[cur + 3]]));
            order.push(ext_type);
            cur += 4 + ext_len;
        }
        order
    }

    #[allow(clippy::struct_excessive_bools)]
    struct MockTls13ServerOpts<'a> {
        sh_ext_order: &'a [u16],
        send_ccs: bool,
        initial_nst_ct_lens: &'a [usize],
        post_nst_ct_lens: &'a [usize],
        post_nst_delay: Option<Duration>,
        send_close_notify: bool,
        inject_post_hs_ccs: bool,
        hold_open_after: bool,
    }

    #[allow(clippy::too_many_lines)]
    async fn run_custom_tls13_mock_server<S>(mut stream: S, opts: MockTls13ServerOpts<'_>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use aws_lc_rs::agreement;
        use rand::RngCore;

        let outcome = read_client_hello_from_stream(&mut stream)
            .await
            .expect("read ch outcome");
        let ch = outcome.parsed.expect("parse ch");
        let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
        let (_g, client_x25519) = ch
            .key_shares
            .iter()
            .find(|(g, bytes)| *g == client_hello::GROUP_X25519 && bytes.len() == 32)
            .expect("client x25519 share");
        let srv_priv =
            agreement::PrivateKey::generate(&agreement::X25519).expect("srv x25519 keygen");
        let srv_pub = srv_priv.compute_public_key().expect("srv x25519 pub");
        let peer_pub: [u8; 32] = client_x25519.as_slice().try_into().expect("32B");
        let ss = auth::x25519_agree(&srv_priv, &peer_pub).expect("agree");

        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let mut random = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let mut exts = Vec::new();
        for &ext_id in opts.sh_ext_order {
            if ext_id == client_hello::EXT_SUPPORTED_VERSIONS {
                exts.extend_from_slice(&ext_id.to_be_bytes());
                exts.extend_from_slice(&2_u16.to_be_bytes());
                exts.extend_from_slice(&[0x03, 0x04]);
            } else if ext_id == client_hello::EXT_KEY_SHARE {
                exts.extend_from_slice(&ext_id.to_be_bytes());
                exts.extend_from_slice(&(4_u16 + 32).to_be_bytes());
                exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                exts.extend_from_slice(&32_u16.to_be_bytes());
                exts.extend_from_slice(srv_pub.as_ref());
            }
        }
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&random);
        sh_body.push(32);
        sh_body.extend_from_slice(&ch.session_id);
        sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&exts);
        let mut sh_msg = vec![0x02, 0, 0, 0];
        let sh_len = sh_body.len();
        sh_msg[1] = ((sh_len >> 16) & 0xff) as u8;
        sh_msg[2] = ((sh_len >> 8) & 0xff) as u8;
        sh_msg[3] = (sh_len & 0xff) as u8;
        sh_msg.extend_from_slice(&sh_body);

        let mut transcript = key_schedule::Transcript::new(suite);
        transcript.update(&ch.handshake_msg);
        transcript.update(&sh_msg);
        let hs_secrets =
            key_schedule::HandshakeSecrets::derive(suite, &*ss, &transcript.current_hash())
                .expect("hs secrets");
        let mut server_hs =
            record::RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
                .expect("server_hs");
        let client_hs =
            record::RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())
                .expect("client_hs");

        // EncryptedExtensions (ALPN h2)
        let ee_msg = vec![0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0, 5, 0, 3, 2, b'h', b'2'];
        transcript.update(&ee_msg);

        // Certificate
        let cert = generate_self_signed_ed25519_cert("mock.test").expect("cert");
        let signing_key = test_signing_key(&cert.key_der);
        let cert_bytes = cert.cert_der.as_ref();
        let mut cert_entry = Vec::new();
        cert_entry.push(((cert_bytes.len() >> 16) & 0xff) as u8);
        cert_entry.push(((cert_bytes.len() >> 8) & 0xff) as u8);
        cert_entry.push((cert_bytes.len() & 0xff) as u8);
        cert_entry.extend_from_slice(cert_bytes);
        cert_entry.extend_from_slice(&[0, 0]);
        let mut cert_body = vec![0x00];
        let clen = cert_entry.len();
        cert_body.push(((clen >> 16) & 0xff) as u8);
        cert_body.push(((clen >> 8) & 0xff) as u8);
        cert_body.push((clen & 0xff) as u8);
        cert_body.extend_from_slice(&cert_entry);
        let mut cert_msg = vec![0x0b, 0, 0, 0];
        let cert_msg_body_len = cert_body.len();
        cert_msg[1] = ((cert_msg_body_len >> 16) & 0xff) as u8;
        cert_msg[2] = ((cert_msg_body_len >> 8) & 0xff) as u8;
        cert_msg[3] = (cert_msg_body_len & 0xff) as u8;
        cert_msg.extend_from_slice(&cert_body);
        transcript.update(&cert_msg);

        // CertificateVerify
        let pre_cv_hash = transcript.current_hash();
        let signer = signing_key
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .expect("ed25519 signer");
        let sig = signer
            .sign(&key_schedule::server_certificate_verify_message(
                &pre_cv_hash,
            ))
            .expect("sign");
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&0x0807_u16.to_be_bytes());
        cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&sig);
        let mut cv_msg = vec![0x0f, 0, 0, 0];
        let cv_body_len = cv_body.len();
        cv_msg[1] = ((cv_body_len >> 16) & 0xff) as u8;
        cv_msg[2] = ((cv_body_len >> 8) & 0xff) as u8;
        cv_msg[3] = (cv_body_len & 0xff) as u8;
        cv_msg.extend_from_slice(&cv_body);
        transcript.update(&cv_msg);

        // Server Finished
        let sf_vd = key_schedule::compute_finished_verify_data(
            suite,
            &hs_secrets.server_hs_secret,
            &transcript.current_hash(),
        )
        .expect("sf vd");
        let mut finished_msg = vec![0x14, 0, 0, sf_vd.len() as u8];
        finished_msg.extend_from_slice(&sf_vd);
        transcript.update(&finished_msg);

        let sf_hash = transcript.current_hash();
        let app_secrets = hs_secrets.derive_application(&sf_hash).expect("app");
        let mut write_app =
            record::RecordCipher::from_secret(suite, app_secrets.server_app_secret.clone())
                .expect("write_app");

        let mut flight = Vec::new();
        flight.extend_from_slice(&ee_msg);
        flight.extend_from_slice(&cert_msg);
        flight.extend_from_slice(&cv_msg);
        flight.extend_from_slice(&finished_msg);
        let enc_flight = server_hs
            .encrypt_record(record::CT_HANDSHAKE, &flight, 600)
            .expect("enc flight");

        let build_nst = |ct_len: usize, seq: u64| -> Vec<u8> {
            let pt_len = ct_len - 17;
            let ticket_len = pt_len - 25;
            let mut body = Vec::new();
            body.extend_from_slice(&7200_u32.to_be_bytes());
            body.extend_from_slice(&1_u32.to_be_bytes());
            body.push(8);
            body.extend_from_slice(&seq.to_be_bytes());
            body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
            body.extend_from_slice(&vec![0xaa_u8; ticket_len]);
            body.extend_from_slice(&0_u16.to_be_bytes());
            let mut msg = vec![record::HS_NEW_SESSION_TICKET, 0, 0, 0];
            let blen = body.len();
            msg[1] = ((blen >> 16) & 0xff) as u8;
            msg[2] = ((blen >> 8) & 0xff) as u8;
            msg[3] = (blen & 0xff) as u8;
            msg.extend_from_slice(&body);
            msg
        };

        let mut coalesced = record::HandshakeIo::<tokio::net::TcpStream>::encode_plaintext_records(
            record::CT_HANDSHAKE,
            &sh_msg,
        );
        if opts.send_ccs {
            coalesced.extend_from_slice(&record::FAKE_CCS_RECORD);
        }
        coalesced.extend_from_slice(&enc_flight);
        let mut seq = 0_u64;
        for &ct_len in opts.initial_nst_ct_lens {
            let nst = build_nst(ct_len, seq);
            seq += 1;
            let rec = write_app
                .encrypt_record(record::CT_HANDSHAKE, &nst, 0)
                .expect("enc initial nst");
            coalesced.extend_from_slice(&rec);
        }
        io.write_raw_all(&coalesced).await.expect("write coalesced");

        io.set_read_cipher(client_hs);
        let _ = io.read_record().await; // Client Finished (or probe close)

        if opts.inject_post_hs_ccs {
            let read_app =
                record::RecordCipher::from_secret(suite, app_secrets.client_app_secret.clone())
                    .expect("read_app");
            io.set_read_cipher(read_app);
            let mut post_wire = record::FAKE_CCS_RECORD.to_vec();
            for &ct_len in opts.post_nst_ct_lens {
                let nst = build_nst(ct_len, seq);
                seq += 1;
                let rec = write_app
                    .encrypt_record(record::CT_HANDSHAKE, &nst, 0)
                    .expect("enc sentinel post nst after ccs");
                post_wire.extend_from_slice(&rec);
            }
            io.write_raw_all(&post_wire)
                .await
                .expect("write post-hs ccs + sentinel nst");
            // Probe must abort immediately with client_app-encrypted UnexpectedMessage(10).
            let alert_err = tokio::time::timeout(Duration::from_secs(2), io.read_record())
                .await
                .expect("probe must emit fatal alert on post-hs CCS before timeout")
                .expect_err("expected encrypted UnexpectedMessage(10) alert from probe");
            assert!(
                alert_err
                    .to_string()
                    .contains("peer sent encrypted TLS alert (10)"),
                "expected encrypted UnexpectedMessage(10) alert under client_app, got {alert_err}"
            );
            return;
        }

        if let Some(delay) = opts.post_nst_delay {
            tokio::time::sleep(delay).await;
        }
        if !opts.post_nst_ct_lens.is_empty() {
            let mut post_wire = Vec::new();
            for &ct_len in opts.post_nst_ct_lens {
                let nst = build_nst(ct_len, seq);
                seq += 1;
                let rec = write_app
                    .encrypt_record(record::CT_HANDSHAKE, &nst, 0)
                    .expect("enc post nst");
                post_wire.extend_from_slice(&rec);
            }
            let _ = io.write_raw_all(&post_wire).await;
        }
        if opts.send_close_notify {
            let cn = write_app
                .encrypt_record(record::CT_ALERT, &[1, 0], 0)
                .expect("close_notify");
            let _ = io.write_raw_all(&cn).await;
        }
        if opts.hold_open_after {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn f7a_probe_and_server_mirror_sh_ext_order_no_ccs_and_initial_vs_post_nst() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let mock_server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_KEY_SHARE,
                        client_hello::EXT_SUPPORTED_VERSIONS,
                    ],
                    send_ccs: false,
                    initial_nst_ct_lens: &[192],
                    post_nst_ct_lens: &[240],
                    post_nst_delay: None,
                    send_close_notify: true,
                    inject_post_hs_ccs: false,
                    hold_open_after: false,
                },
            )
            .await;
        });

        let profile =
            probe_fallback_profile(&addr.to_string(), "mock.test", Duration::from_secs(3))
                .await
                .expect("probed profile");
        mock_server.await.expect("mock server join");

        assert_eq!(
            profile.sh_ext_order,
            vec![
                client_hello::EXT_KEY_SHARE,
                client_hello::EXT_SUPPORTED_VERSIONS
            ]
        );
        assert!(!profile.sent_ccs);
        assert_eq!(profile.initial_flight_nst_lens, vec![192]);
        assert_eq!(profile.post_handshake_nst_lens, vec![240]);
        assert_eq!(profile.post_handshake_record_lens, vec![240]);
        assert_eq!(profile.rtt_samples.len(), 1);
        assert!(profile.rtt_median.is_some());

        // Now verify `accept_stealth_tls` in both Reality and PinnedSelfSigned modes
        // mirrors `sh_ext_order`, omits CCS, coalesces initial-flight NST, and
        // sends post-Finished NST after Client Finished, while OwnCert keeps defaults.
        for use_reality in [true, false] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("mock.test").expect("cert");
            let pin = CertSha256::from_cert_der(&cert.cert_der);
            let signing_key = test_signing_key(&cert.key_der);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let server_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let recorded_server_io = WriteRecorder {
                inner: server_io,
                writes: Arc::clone(&server_writes),
            };
            let prof_clone = profile.clone();
            let srv_task = tokio::spawn(async move {
                let mut stream = recorded_server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let parsed = outcome.parsed.expect("parsed ch");
                let ecdhe = server_priv
                    .agree(&parsed.auth_x25519_pub.expect("x25519"))
                    .expect("ecdh");
                let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                let _ = open_session_id(
                    &auth_key,
                    &nonce,
                    &parsed.session_id,
                    &parsed.aad_zeroed_sid,
                )
                .expect("open sid");
                let provider = if use_reality {
                    ServerCertProvider::Reality {
                        profile: prof_clone,
                    }
                } else {
                    ServerCertProvider::PinnedSelfSigned {
                        certs: vec![cert.cert_der],
                        signing_key,
                        profile: prof_clone,
                    }
                };
                let mut tls = accept_stealth_tls(
                    stream,
                    &parsed,
                    outcome.trailing_wire,
                    &auth_key,
                    &provider,
                )
                .await
                .expect("accept");
                let mut buf = [0_u8; 2];
                tls.read_exact(&mut buf).await.expect("read ok");
                assert_eq!(&buf, b"ok");
                tls.write_all(b"yo").await.expect("write yo");
                tls.flush().await.expect("flush yo");
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "mock.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: if use_reality {
                    CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    }
                } else {
                    CertVerifyMode::PinnedSelfSigned {
                        pinned_cert_sha256: vec![pin],
                    }
                },
                unix_now: Some(1_750_000_000),
            };
            let mut client_tls = connect_stealth_tls(client_io, &cfg)
                .await
                .expect("client connect");
            client_tls.write_all(b"ok").await.expect("write ok");
            client_tls.flush().await.expect("flush ok");
            let mut got = [0_u8; 2];
            client_tls.read_exact(&mut got).await.expect("read yo");
            assert_eq!(&got, b"yo");
            srv_task.await.expect("srv join");

            let writes = server_writes.lock().expect("writes");
            assert!(writes.len() >= 2);
            let w0_recs = parse_tls_record_headers(&writes[0]);
            // ServerHello (0x16), NO CCS, Encrypted Server Flight, then 192B initial-flight NST.
            assert_eq!(w0_recs[0].0, record::CT_HANDSHAKE);
            assert!(
                w0_recs
                    .iter()
                    .all(|&(ct, _)| ct != record::CT_CHANGE_CIPHER_SPEC),
                "sent_ccs=false must omit FAKE_CCS_RECORD"
            );
            let sh_len = 5 + w0_recs[0].1;
            assert_eq!(
                parse_server_hello_ext_order(&writes[0][..sh_len]),
                vec![
                    client_hello::EXT_KEY_SHARE,
                    client_hello::EXT_SUPPORTED_VERSIONS
                ]
            );
            assert_eq!(
                w0_recs.last().copied(),
                Some((record::CT_APPLICATION_DATA, 192))
            );

            let w1_recs = parse_tls_record_headers(&writes[1]);
            assert_eq!(w1_recs, vec![(record::CT_APPLICATION_DATA, 240)]);
        }

        // OwnCert retains default [0x002b, 0x0033] order and FAKE_CCS_RECORD.
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let (rsa_cert, rsa_key, rsa_pin) = test_rsa_cert_and_key();
        let signing_key = test_signing_key(&rsa_key);
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let own_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded_own_io = WriteRecorder {
            inner: server_io,
            writes: Arc::clone(&own_writes),
        };
        let own_provider_cert = rsa_cert.clone();
        let srv_task = tokio::spawn(async move {
            let mut stream = recorded_own_io;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("read ch");
            let parsed = outcome.parsed.expect("parsed ch");
            let ecdhe = server_priv
                .agree(&parsed.auth_x25519_pub.expect("x25519"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
            let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
            let _ = open_session_id(
                &auth_key,
                &nonce,
                &parsed.session_id,
                &parsed.aad_zeroed_sid,
            )
            .expect("open sid");
            let provider = ServerCertProvider::OwnCert {
                certs: vec![own_provider_cert],
                signing_key,
                profile: None,
            };
            let _ =
                accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                    .await
                    .expect("own accept");
        });
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![rsa_pin],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![rsa_cert]),
            },
            unix_now: Some(1_800_000_000),
        };
        let _ = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("own connect");
        srv_task.await.expect("srv join");
        let writes = own_writes.lock().expect("writes");
        let w0_recs = parse_tls_record_headers(&writes[0]);
        assert_eq!(w0_recs[1], (record::CT_CHANGE_CIPHER_SPEC, 1));
        let sh_len = 5 + w0_recs[0].1;
        assert_eq!(
            parse_server_hello_ext_order(&writes[0][..sh_len]),
            vec![
                client_hello::EXT_SUPPORTED_VERSIONS,
                client_hello::EXT_KEY_SHARE
            ]
        );
    }

    #[tokio::test]
    async fn f7a_probe_expanded_nst_window_silence_exit_and_deadline_clamping() {
        // 1. Delayed post-Finished NST (450ms > old 350ms cap) with keep-alive open:
        //    captured cleanly and exits via 150ms silence gap in < 1.5s.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_SUPPORTED_VERSIONS,
                        client_hello::EXT_KEY_SHARE,
                    ],
                    send_ccs: true,
                    initial_nst_ct_lens: &[],
                    post_nst_ct_lens: &[210],
                    post_nst_delay: Some(Duration::from_millis(450)),
                    send_close_notify: false,
                    inject_post_hs_ccs: false,
                    hold_open_after: true,
                },
            )
            .await;
        });
        let started = Instant::now();
        let profile =
            probe_fallback_profile(&addr.to_string(), "mock.test", Duration::from_secs(6))
                .await
                .expect("delayed NST probe must succeed");
        let elapsed = started.elapsed();
        assert_eq!(profile.post_handshake_nst_lens, vec![210]);
        assert!(
            elapsed < Duration::from_secs(2),
            "silence gap should exit early instead of waiting full 4s window: {elapsed:?}"
        );
        srv.abort();

        // 2. Zero NSTs + keep-alive open + probe_timeout = 550ms (< 4s window):
        //    overall_deadline clamping ensures Some(profile) is still returned.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let srv2 = tokio::spawn(async move {
            let (sock, _) = listener2.accept().await.expect("accept2");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_SUPPORTED_VERSIONS,
                        client_hello::EXT_KEY_SHARE,
                    ],
                    send_ccs: true,
                    initial_nst_ct_lens: &[],
                    post_nst_ct_lens: &[],
                    post_nst_delay: None,
                    send_close_notify: false,
                    inject_post_hs_ccs: false,
                    hold_open_after: true,
                },
            )
            .await;
        });
        let profile2 =
            probe_fallback_profile(&addr2.to_string(), "mock.test", Duration::from_millis(550))
                .await
                .expect("clamped probe must return Some(profile) instead of timing out to None");
        assert_eq!(profile2.post_handshake_nst_lens, [] as [usize; 0]);
        assert!(profile2.cipher_suite.is_some());
        srv2.abort();
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn f7a_probe_mixed_initial_nst_and_delayed_post_nst_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let mock_server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_KEY_SHARE,
                        client_hello::EXT_SUPPORTED_VERSIONS,
                    ],
                    send_ccs: false,
                    initial_nst_ct_lens: &[192, 256],
                    post_nst_ct_lens: &[240],
                    post_nst_delay: Some(Duration::from_millis(600)),
                    send_close_notify: true,
                    inject_post_hs_ccs: false,
                    hold_open_after: false,
                },
            )
            .await;
        });

        let profile =
            probe_fallback_profile(&addr.to_string(), "mock.test", Duration::from_secs(4))
                .await
                .expect("probed profile");
        mock_server.await.expect("mock server join");

        assert_eq!(
            profile.sh_ext_order,
            vec![
                client_hello::EXT_KEY_SHARE,
                client_hello::EXT_SUPPORTED_VERSIONS
            ]
        );
        assert!(!profile.sent_ccs);
        assert_eq!(profile.initial_flight_nst_lens, vec![192, 256]);
        assert_eq!(profile.post_handshake_nst_lens, vec![240]);
        assert_eq!(profile.post_handshake_record_lens, vec![240]);

        for use_reality in [true, false] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("mock.test").expect("cert");
            let pin = CertSha256::from_cert_der(&cert.cert_der);
            let signing_key = test_signing_key(&cert.key_der);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let server_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let recorded_server_io = WriteRecorder {
                inner: server_io,
                writes: Arc::clone(&server_writes),
            };
            let prof_clone = profile.clone();
            let srv_task = tokio::spawn(async move {
                let mut stream = recorded_server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let parsed = outcome.parsed.expect("parsed ch");
                let ecdhe = server_priv
                    .agree(&parsed.auth_x25519_pub.expect("x25519"))
                    .expect("ecdh");
                let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                let _ = open_session_id(
                    &auth_key,
                    &nonce,
                    &parsed.session_id,
                    &parsed.aad_zeroed_sid,
                )
                .expect("open sid");
                let provider = if use_reality {
                    ServerCertProvider::Reality {
                        profile: prof_clone,
                    }
                } else {
                    ServerCertProvider::PinnedSelfSigned {
                        certs: vec![cert.cert_der],
                        signing_key,
                        profile: prof_clone,
                    }
                };
                let mut tls = accept_stealth_tls(
                    stream,
                    &parsed,
                    outcome.trailing_wire,
                    &auth_key,
                    &provider,
                )
                .await
                .expect("accept");
                let mut buf = vec![0_u8; 20_000];
                tls.read_exact(&mut buf).await.expect("read 20k");
                assert!(buf.iter().all(|&b| b == 0x5a));
                tls.write_all(&vec![0xa5_u8; 20_000])
                    .await
                    .expect("write 20k");
                tls.flush().await.expect("flush 20k");
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "mock.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: if use_reality {
                    CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    }
                } else {
                    CertVerifyMode::PinnedSelfSigned {
                        pinned_cert_sha256: vec![pin],
                    }
                },
                unix_now: Some(1_750_000_000),
            };
            let mut client_tls = connect_stealth_tls(client_io, &cfg)
                .await
                .expect("client connect");
            client_tls
                .write_all(&vec![0x5a_u8; 20_000])
                .await
                .expect("client write 20k");
            client_tls.flush().await.expect("client flush 20k");
            let mut got = vec![0_u8; 20_000];
            client_tls
                .read_exact(&mut got)
                .await
                .expect("client read 20k");
            assert!(got.iter().all(|&b| b == 0xa5));
            srv_task.await.expect("srv join");

            let writes = server_writes.lock().expect("writes");
            assert!(writes.len() >= 2);
            let w0_recs = parse_tls_record_headers(&writes[0]);
            assert!(
                w0_recs
                    .iter()
                    .all(|&(ct, _)| ct != record::CT_CHANGE_CIPHER_SPEC)
            );
            assert!(w0_recs.len() >= 4);
            assert_eq!(
                &w0_recs[w0_recs.len() - 2..],
                &[
                    (record::CT_APPLICATION_DATA, 192),
                    (record::CT_APPLICATION_DATA, 256)
                ]
            );
            let w1_recs = parse_tls_record_headers(&writes[1]);
            assert_eq!(w1_recs, vec![(record::CT_APPLICATION_DATA, 240)]);
        }
    }

    #[tokio::test]
    async fn f7a_multi_sample_rtt_and_mad_jitter_stats() {
        let mut stats_profile = FallbackProfile::default();
        stats_profile.record_rtt_sample(Duration::from_millis(10));
        stats_profile.record_rtt_sample(Duration::from_millis(12));
        stats_profile.record_rtt_sample(Duration::from_millis(50));
        assert_eq!(stats_profile.rtt_median, Some(Duration::from_millis(12)));
        assert_eq!(stats_profile.rtt_jitter, Some(Duration::from_millis(2)));

        let (cert_der, key_der, _) = test_rsa_cert_and_key();
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("rustls cfg");
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((sock, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(sock).await {
                            let _ = tls.flush().await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        let opts = FallbackProbeOptions {
            proxy_protocol: ProxyProtocolVersion::Disabled,
            rtt_sample_count: 3,
        };
        let profile = probe_fallback_profile_with_options(
            &addr.to_string(),
            "localhost",
            Duration::from_secs(4),
            opts,
        )
        .await
        .expect("multi-sample RTT probe");
        srv.await.expect("srv join");
        assert_eq!(profile.rtt_samples.len(), 3);
        assert!(profile.rtt_median.is_some());
        assert!(profile.rtt_jitter.is_some());
    }

    #[tokio::test]
    async fn f11c_bare_ip_and_uds_omit_sni_extension_in_probe() {
        assert_eq!(probe::resolve_probe_sni("127.0.0.1:443", ""), "");
        assert_eq!(probe::resolve_probe_sni("[::1]:443", ""), "");
        assert_eq!(probe::resolve_probe_sni("[fe80::1%eth0]:443", ""), "");
        assert_eq!(probe::resolve_probe_sni("::1", ""), "");
        assert_eq!(probe::resolve_probe_sni("203.0.113.5", ""), "");
        assert_eq!(probe::resolve_probe_sni("unix:///run/nginx.sock", ""), "");
        assert_eq!(
            probe::resolve_probe_sni("127.0.0.1:443", "decoy.example"),
            "decoy.example"
        );
        assert_eq!(
            probe::resolve_probe_sni("decoy.example:443", ""),
            "decoy.example"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0_u8; 4096];
            let n = sock.read(&mut buf).await.expect("read ch");
            // 5B TLS record header + handshake message
            buf[5..n].to_vec()
        });
        let res = probe_fallback_profile(&addr.to_string(), "", Duration::from_millis(500)).await;
        assert!(res.is_none());
        let ch_hs = srv.await.expect("srv join");
        assert!(
            !client_hello_has_extension(&ch_hs, client_hello::EXT_SERVER_NAME),
            "bare IP probe without fallback_sni must omit SNI (0x0000)"
        );
    }

    #[tokio::test]
    async fn m2_probe_with_options_tcp_proxy_protocol_and_public_key_hex() {
        let mut rng = rand::rngs::OsRng;
        let sk = StealthPrivateKey::generate(&mut rng).expect("sk");
        let hex = sk.to_hex();
        let sk2 = StealthPrivateKey::from_hex(&hex).expect("from_hex");
        assert_eq!(
            sk2.public_key_hex().expect("public_key_hex"),
            sk.public_key().expect("pk").to_hex()
        );

        for ver in [ProxyProtocolVersion::V1, ProxyProtocolVersion::V2] {
            let (cert_der, key_der, _) = test_rsa_cert_and_key();
            let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("rustls cfg");
            rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut hdr_prefix = Vec::new();
                if ver == ProxyProtocolVersion::V1 {
                    let mut b = [0_u8; 1];
                    while !hdr_prefix.ends_with(b"\r\n") {
                        sock.read_exact(&mut b).await.expect("read v1");
                        hdr_prefix.push(b[0]);
                    }
                    assert!(hdr_prefix.starts_with(b"PROXY TCP4 "));
                } else {
                    let mut fixed = [0_u8; 16];
                    sock.read_exact(&mut fixed).await.expect("read v2");
                    assert_eq!(
                        &fixed[..12],
                        b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"
                    );
                    let rem = usize::from(u16::from_be_bytes([fixed[14], fixed[15]]));
                    let mut rest = vec![0_u8; rem];
                    sock.read_exact(&mut rest).await.expect("read v2 addrs");
                }
                let mut tls = acceptor.accept(sock).await.expect("accept");
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });

            let opts = FallbackProbeOptions {
                proxy_protocol: ver,
                rtt_sample_count: 1,
            };
            let profile = probe_fallback_profile_with_options(
                &addr.to_string(),
                "localhost",
                Duration::from_secs(3),
                opts,
            )
            .await
            .expect("tcp proxy probe");
            assert!(profile.cipher_suite.is_some());
            srv.await.expect("srv join");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn m2_probe_with_options_uds_and_proxy_protocol() {
        let dir = std::env::temp_dir().join(format!(
            "uk-stealth-probe-uds-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("probe.sock");
        let _ = std::fs::remove_file(&sock_path);

        let (cert_der, key_der, _) = test_rsa_cert_and_key();
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("rustls cfg");
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind uds");
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept uds");
            let mut v1 = [0_u8; 15];
            sock.read_exact(&mut v1).await.expect("read PROXY UNKNOWN");
            assert_eq!(&v1, b"PROXY UNKNOWN\r\n");
            let mut tls = acceptor.accept(sock).await.expect("rustls uds accept");
            let _ = tls.flush().await;
            let _ = tls.shutdown().await;
        });

        let dest = format!("unix://{}", sock_path.display());
        let opts = FallbackProbeOptions {
            proxy_protocol: ProxyProtocolVersion::V1,
            rtt_sample_count: 1,
        };
        let profile =
            probe_fallback_profile_with_options(&dest, "localhost", Duration::from_secs(3), opts)
                .await
                .expect("uds probe");
        assert!(profile.cipher_suite.is_some());
        srv.await.expect("srv join");
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn m1_polish_1_probe_rejects_post_finished_plaintext_ccs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_SUPPORTED_VERSIONS,
                        client_hello::EXT_KEY_SHARE,
                    ],
                    send_ccs: true,
                    initial_nst_ct_lens: &[],
                    post_nst_ct_lens: &[210],
                    post_nst_delay: None,
                    send_close_notify: false,
                    inject_post_hs_ccs: true,
                    hold_open_after: false,
                },
            )
            .await;
        });
        let profile =
            probe_fallback_profile(&addr.to_string(), "mock.test", Duration::from_secs(3))
                .await
                .expect("probe still returns profile after breaking out on unexpected post-hs CCS");
        assert!(
            profile.post_handshake_nst_lens.is_empty(),
            "probe must abort on post-hs CCS and never capture sentinel NST [210]: {:?}",
            profile.post_handshake_nst_lens
        );
        srv.await.expect("srv join");
    }

    #[tokio::test]
    async fn m1_polish_2_hrr_client_hello2_multi_record_and_cookie_bounds() {
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "hrr.example.com",
            None,
            true,
        )
        .expect("ch1");

        // Empty cookie and 65_534B cookie must be rejected cleanly (no silent u16 truncation).
        assert!(
            handshake_client::build_hrr_client_hello2(&built.handshake_msg, None, Some(&[]))
                .is_err()
        );
        let oversized_cookie = vec![0xab_u8; 65_534];
        assert!(
            handshake_client::build_hrr_client_hello2(
                &built.handshake_msg,
                None,
                Some(&oversized_cookie),
            )
            .is_err()
        );

        // 17_000B cookie pushes CH2 > 16_384B and must split into 2 valid CT_HANDSHAKE records.
        let large_cookie = vec![0x42_u8; 17_000];
        let ch2 = handshake_client::build_hrr_client_hello2(
            &built.handshake_msg,
            Some(client_hello::GROUP_SECP384R1),
            Some(&large_cookie),
        )
        .expect("large hrr ch2");
        assert!(ch2.handshake_msg.len() > 16_384);
        let recs = parse_tls_record_headers(&ch2.wire_record);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], (record::CT_HANDSHAKE, 16_384));
        assert_eq!(
            recs[1],
            (record::CT_HANDSHAKE, ch2.handshake_msg.len() - 16_384)
        );

        // Reassemble records and confirm they equal ch2.handshake_msg verbatim.
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&ch2.wire_record[5..5 + 16_384]);
        reassembled.extend_from_slice(&ch2.wire_record[5 + 16_384 + 5..]);
        assert_eq!(reassembled, ch2.handshake_msg);
    }

    #[allow(clippy::too_many_lines)]
    fn decode_hpack_test_block(mut data: &[u8]) -> Vec<(String, String)> {
        // Minimal RFC 7541 decoder for test verification (static table + dynamic table + Huffman).
        const STATIC: &[(&str, &str)] = &[
            (":authority", ""),
            (":method", "GET"),
            (":method", "POST"),
            (":path", "/"),
            (":path", "/index.html"),
            (":scheme", "http"),
            (":scheme", "https"),
            (":status", "200"),
            (":status", "204"),
            (":status", "206"),
            (":status", "304"),
            (":status", "400"),
            (":status", "404"),
            (":status", "500"),
            ("accept-charset", ""),
            ("accept-encoding", "gzip, deflate"),
            ("accept-language", ""),
            ("accept-ranges", ""),
            ("accept", ""),
            ("access-control-allow-origin", ""),
            ("age", ""),
            ("allow", ""),
            ("authorization", ""),
            ("cache-control", ""),
            ("content-disposition", ""),
            ("content-encoding", ""),
            ("content-language", ""),
            ("content-length", ""),
            ("content-location", ""),
            ("content-range", ""),
            ("content-type", ""),
            ("cookie", ""),
            ("date", ""),
            ("etag", ""),
            ("expect", ""),
            ("expires", ""),
            ("from", ""),
            ("host", ""),
            ("if-match", ""),
            ("if-modified-since", ""),
            ("if-none-match", ""),
            ("if-range", ""),
            ("if-unmodified-since", ""),
            ("last-modified", ""),
            ("link", ""),
            ("location", ""),
            ("max-forwards", ""),
            ("proxy-authenticate", ""),
            ("proxy-authorization", ""),
            ("range", ""),
            ("referer", ""),
            ("refresh", ""),
            ("retry-after", ""),
            ("server", ""),
            ("set-cookie", ""),
            ("strict-transport-security", ""),
            ("transfer-encoding", ""),
            ("user-agent", ""),
            ("vary", ""),
            ("via", ""),
            ("www-authenticate", ""),
        ];
        fn decode_int(buf: &mut &[u8], prefix: u8) -> usize {
            let mask = (1_u8 << prefix) - 1;
            let mut val = usize::from(buf[0] & mask);
            *buf = &buf[1..];
            if val < usize::from(mask) {
                return val;
            }
            let mut m = 0_u32;
            loop {
                let b = buf[0];
                *buf = &buf[1..];
                val += usize::from(b & 0x7f) << m;
                if b & 0x80 == 0 {
                    break;
                }
                m += 7;
            }
            val
        }
        fn decode_huff(raw: &[u8]) -> String {
            let mut out = Vec::new();
            let mut acc: u64 = 0;
            let mut nbits: u8 = 0;
            for &b in raw {
                acc = (acc << 8) | u64::from(b);
                nbits += 8;
                loop {
                    let mut matched = false;
                    for sym in 0..=255_u8 {
                        let len = handshake_client::HPACK_HUFFMAN_CODE_LENS[usize::from(sym)];
                        if nbits >= len {
                            let shift = nbits - len;
                            let code = handshake_client::HPACK_HUFFMAN_CODES[usize::from(sym)];
                            if ((acc >> shift) as u32) == code {
                                out.push(sym);
                                nbits -= len;
                                acc &= if nbits == 0 { 0 } else { (1_u64 << nbits) - 1 };
                                matched = true;
                                break;
                            }
                        }
                    }
                    if !matched {
                        break;
                    }
                }
            }
            if nbits > 0 {
                assert_eq!(acc, (1_u64 << nbits) - 1, "invalid Huffman EOS padding");
            }
            String::from_utf8(out).expect("utf8")
        }
        fn decode_str(buf: &mut &[u8]) -> String {
            let huff = (buf[0] & 0x80) != 0;
            let len = decode_int(buf, 7);
            let slice = &buf[..len];
            *buf = &buf[len..];
            if huff {
                decode_huff(slice)
            } else {
                String::from_utf8(slice.to_vec()).expect("utf8")
            }
        }
        let mut dyn_table: Vec<(String, String)> = Vec::new();
        let mut out = Vec::new();
        while !data.is_empty() {
            let first = data[0];
            if first & 0x80 != 0 {
                let idx = decode_int(&mut data, 7);
                let (k, v) = if idx <= STATIC.len() {
                    (STATIC[idx - 1].0.to_owned(), STATIC[idx - 1].1.to_owned())
                } else {
                    dyn_table[idx - STATIC.len() - 1].clone()
                };
                out.push((k, v));
            } else if first & 0x40 != 0 {
                let idx = decode_int(&mut data, 6);
                let name = if idx == 0 {
                    decode_str(&mut data)
                } else if idx <= STATIC.len() {
                    STATIC[idx - 1].0.to_owned()
                } else {
                    dyn_table[idx - STATIC.len() - 1].0.clone()
                };
                let val = decode_str(&mut data);
                dyn_table.insert(0, (name.clone(), val.clone()));
                out.push((name, val));
            } else if first & 0xe0 == 0x20 {
                let _ = decode_int(&mut data, 5);
            } else {
                let idx = decode_int(&mut data, 4);
                let name = if idx == 0 {
                    decode_str(&mut data)
                } else if idx <= STATIC.len() {
                    STATIC[idx - 1].0.to_owned()
                } else {
                    dyn_table[idx - STATIC.len() - 1].0.clone()
                };
                let val = decode_str(&mut data);
                out.push((name, val));
            }
        }
        out
    }

    #[test]
    fn f12_hpack_rfc7541_appendix_c_huffman_vectors() {
        let mut out = Vec::new();
        handshake_client::hpack_encode_string(&mut out, b"www.example.com");
        assert_eq!(
            out,
            [
                0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );

        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"no-cache");
        assert_eq!(out, [0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);

        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"custom-key");
        assert_eq!(out, [0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f]);

        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"custom-value");
        assert_eq!(
            out,
            [0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf]
        );

        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"302");
        assert_eq!(out, [0x82, 0x64, 0x02]);

        // Uncompressed when Huffman len >= raw len
        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"a");
        assert_eq!(out, [0x01, 0x61]);

        out.clear();
        handshake_client::hpack_encode_string(&mut out, b"");
        assert_eq!(out, [0x00]);

        // RFC 7541 C.4.1 / C.4.2 / C.4.3 literal fields
        out.clear();
        out.push(0x82); // :method GET
        out.push(0x86); // :scheme http
        out.push(0x84); // :path /
        handshake_client::hpack_literal_indexed_name(&mut out, 1, b"www.example.com", true);
        assert_eq!(
            out,
            [
                0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
                0x90, 0xf4, 0xff
            ]
        );
        out.clear();
        handshake_client::hpack_literal_indexed_name(&mut out, 24, b"no-cache", true);
        assert_eq!(out, [0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
        out.clear();
        handshake_client::hpack_literal_new_name(&mut out, b"custom-key", b"custom-value", true);
        assert_eq!(
            out,
            [
                0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49,
                0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
            ]
        );
    }

    fn parse_h2_frames(mut bytes: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        while bytes.len() >= 9 {
            let len = ((usize::from(bytes[0])) << 16)
                | ((usize::from(bytes[1])) << 8)
                | usize::from(bytes[2]);
            let ftype = bytes[3];
            let flags = bytes[4];
            let sid = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
            let payload = bytes[9..9 + len].to_vec();
            frames.push((ftype, flags, sid, payload));
            bytes = &bytes[9 + len..];
        }
        assert_eq!(bytes, [] as [u8; 0]);
        frames
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn f12_h2_spider_chrome_firefox_settings_acks_huffman_and_close_notify() {
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let (c_raw, s_raw) = tokio::io::duplex(65_536);
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let c_secret = Zeroizing::new(vec![0x11_u8; 32]);
            let s_secret = Zeroizing::new(vec![0x22_u8; 32]);
            let exp_secret = Zeroizing::new(vec![0x33_u8; 32]);

            let mut c_io = record::HandshakeIo::new(c_raw, bytes::BytesMut::new());
            c_io.set_read_cipher(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
            );
            c_io.set_write_cipher(
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            );
            let mut client_stream = c_io.into_stream(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
                b"h2".to_vec(),
                exp_secret.clone(),
                suite,
            );

            let mut s_io = record::HandshakeIo::new(s_raw, bytes::BytesMut::new());
            s_io.set_read_cipher(
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            );
            s_io.set_write_cipher(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
            );
            let mut server_stream = s_io.into_stream(
                record::RecordCipher::from_secret(suite, c_secret).unwrap(),
                record::RecordCipher::from_secret(suite, s_secret).unwrap(),
                b"h2".to_vec(),
                exp_secret,
                suite,
            );

            let server_task = tokio::spawn(async move {
                let mut preface = [0_u8; 24];
                server_stream
                    .read_exact(&mut preface)
                    .await
                    .expect("preface");
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

                // Send server SETTINGS + PING + HEADERS + DATA(END_STREAM)
                let mut srv_frames = Vec::new();
                // Server SETTINGS (empty)
                srv_frames.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
                // Server PING
                srv_frames
                    .extend_from_slice(&[0, 0, 8, 0x06, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
                // Server HEADERS (200) on stream 1
                srv_frames.extend_from_slice(&[0, 0, 1, 0x01, 0x04, 0, 0, 0, 1, 0x88]);
                // Server DATA(END_STREAM) on stream 1
                srv_frames.extend_from_slice(&[0, 0, 2, 0x00, 0x01, 0, 0, 0, 1, b'o', b'k']);
                server_stream
                    .write_all(&srv_frames)
                    .await
                    .expect("srv frames");
                server_stream.flush().await.expect("srv flush");

                let mut rest = Vec::new();
                server_stream
                    .read_to_end(&mut rest)
                    .await
                    .expect("read until close_notify EOF");
                rest
            });

            handshake_client::perform_benign_fallback_spider(
                &mut client_stream,
                profile,
                "decoy.example",
                "/spider-test",
            )
            .await;

            let client_wire = server_task.await.expect("srv join");
            let frames = parse_h2_frames(&client_wire);
            // SETTINGS, WINDOW_UPDATE, HEADERS, SETTINGS ACK, PING ACK, GOAWAY
            assert_eq!(frames[0].0, 0x04);
            assert_eq!(frames[1].0, 0x08);
            assert_eq!(frames[2].0, 0x01);
            if profile == FingerprintProfile::Chrome {
                assert_eq!(
                    frames[0].3,
                    vec![
                        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x04, 0x00, 0x60, 0x00, 0x00, 0x00, 0x06, 0x00, 0x04, 0x00, 0x00,
                    ]
                );
                assert_eq!(frames[1].3, 15_663_105_u32.to_be_bytes());
            } else {
                assert_eq!(
                    frames[0].3,
                    vec![
                        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x40, 0x00,
                    ]
                );
                assert_eq!(frames[1].3, 12_517_377_u32.to_be_bytes());
            }

            let headers = decode_hpack_test_block(&frames[2].3);
            let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
            if profile == FingerprintProfile::Chrome {
                assert_eq!(&names[..4], &[":method", ":authority", ":scheme", ":path"]);
                assert!(names.contains(&"sec-ch-ua"));
                assert!(names.contains(&"cache-control"));
                let expected_ua = format!(
                    "Chrome/{}.0.0.0",
                    client_hello::CHROME_PROFILE_MAJOR_VERSION
                );
                let expected_ch_ua =
                    format!("v=\"{}\"", client_hello::CHROME_PROFILE_MAJOR_VERSION);
                assert!(
                    headers
                        .iter()
                        .any(|(k, v)| k == "user-agent" && v.contains(&expected_ua))
                );
                assert!(
                    headers
                        .iter()
                        .any(|(k, v)| k == "sec-ch-ua" && v.contains(&expected_ch_ua))
                );
            } else {
                assert_eq!(&names[..4], &[":method", ":path", ":authority", ":scheme"]);
                assert!(!names.contains(&"sec-ch-ua"));
                assert!(!names.contains(&"cache-control"));
                let expected_ua =
                    format!("Firefox/{}.0", client_hello::FIREFOX_PROFILE_MAJOR_VERSION);
                assert!(
                    headers
                        .iter()
                        .any(|(k, v)| k == "user-agent" && v.contains(&expected_ua))
                );
                assert!(
                    headers
                        .iter()
                        .any(|(k, v)| k == "accept-language" && v == "en-US,en;q=0.5")
                );
            }
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == ":path" && v == "/spider-test")
            );
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "accept-encoding" && v == "gzip, deflate, br, zstd")
            );
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "priority" && v == "u=0, i")
            );
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "cookie" && v.starts_with("padding="))
            );

            assert!(
                frames
                    .iter()
                    .any(|(t, f, s, p)| *t == 0x04 && *f == 0x01 && *s == 0 && p.is_empty())
            );
            assert!(frames.iter().any(|(t, f, s, p)| *t == 0x06
                && *f == 0x01
                && *s == 0
                && p == &[1, 2, 3, 4, 5, 6, 7, 8]));
            assert_eq!(
                frames.last().map(|(t, f, s, p)| (*t, *f, *s, p.as_slice())),
                Some((0x07, 0x00, 0, &[0_u8; 8][..]))
            );
        }

        // Non-H2 server payload resilience (HTTP/1.1 bytes on ALPN h2 mock): exits immediately without OOM or hang.
        let (c_raw, s_raw) = tokio::io::duplex(65_536);
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let c_secret = Zeroizing::new(vec![0x44_u8; 32]);
        let s_secret = Zeroizing::new(vec![0x55_u8; 32]);
        let exp_secret = Zeroizing::new(vec![0x66_u8; 32]);
        let mut c_io = record::HandshakeIo::new(c_raw, bytes::BytesMut::new());
        c_io.set_read_cipher(record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap());
        c_io.set_write_cipher(record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap());
        let mut client_stream = c_io.into_stream(
            record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
            record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            b"h2".to_vec(),
            exp_secret.clone(),
            suite,
        );
        let mut s_io = record::HandshakeIo::new(s_raw, bytes::BytesMut::new());
        s_io.set_read_cipher(record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap());
        s_io.set_write_cipher(record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap());
        let mut server_stream = s_io.into_stream(
            record::RecordCipher::from_secret(suite, c_secret).unwrap(),
            record::RecordCipher::from_secret(suite, s_secret).unwrap(),
            b"h2".to_vec(),
            exp_secret,
            suite,
        );
        let srv2 = tokio::spawn(async move {
            let mut tmp = [0_u8; 24];
            server_stream.read_exact(&mut tmp).await.expect("preface");
            server_stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .expect("http1");
            server_stream.flush().await.expect("flush");
            let mut sink = Vec::new();
            let _ = server_stream.read_to_end(&mut sink).await;
            sink
        });
        let started = Instant::now();
        handshake_client::perform_benign_fallback_spider(
            &mut client_stream,
            FingerprintProfile::Chrome,
            "mock.test",
            "/",
        )
        .await;
        assert!(started.elapsed() < Duration::from_millis(500));
        let sink = srv2.await.expect("srv2 join");
        assert!(sink.windows(17).any(|w| {
            w == [
                0x00, 0x00, 0x08, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]
        }));
    }

    #[test]
    fn client_hello_omits_sni_for_empty_and_ip_literals_in_chrome_and_firefox() {
        let mut rng = rand::rngs::OsRng;
        let omit_inputs = [
            "",
            "   ",
            "127.0.0.1",
            " 127.0.0.1 ",
            "::1",
            "2001:db8::1",
            "[::1]",
            "[2001:db8::1]",
            "fe80::1%eth0",
            "[fe80::1%eth0]",
        ];
        let expected_ff_14_exts = vec![
            0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b, 0x000d,
            0x001c, 0x001b, 0xfe0d,
        ];
        let expected_ff_15_exts = vec![
            0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b,
            0x000d, 0x001c, 0x001b, 0xfe0d,
        ];

        for sni in omit_inputs {
            for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
                let built = build_client_hello(&mut rng, profile, sni, None, true)
                    .expect("build client hello");
                assert!(
                    !client_hello_has_extension(
                        &built.handshake_msg,
                        client_hello::EXT_SERVER_NAME
                    ),
                    "profile {profile:?} must omit EXT_SERVER_NAME for sni={sni:?}"
                );
                let parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse ch");
                assert!(
                    parsed.sni.is_none(),
                    "profile {profile:?} must parse sni=None for sni={sni:?}"
                );

                let ext_ids: Vec<u16> = extract_client_hello_extensions(&built.handshake_msg)
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                match profile {
                    FingerprintProfile::Firefox => {
                        assert_eq!(
                            ext_ids, expected_ff_14_exts,
                            "Firefox 14-extension HelloFirefox_148 order mismatch for sni={sni:?}"
                        );
                    }
                    FingerprintProfile::Chrome => {
                        assert_eq!(
                            ext_ids.len(),
                            18,
                            "Chrome without SNI must have 18 extensions (leading/trailing GREASE + 16 middle) for sni={sni:?}"
                        );
                        assert!(!ext_ids.contains(&client_hello::EXT_SERVER_NAME));
                    }
                }
            }
        }

        for dns_sni in ["example.com", " example.com "] {
            for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
                let built = build_client_hello(&mut rng, profile, dns_sni, None, true)
                    .expect("build dns client hello");
                assert!(
                    client_hello_has_extension(&built.handshake_msg, client_hello::EXT_SERVER_NAME),
                    "profile {profile:?} must retain EXT_SERVER_NAME for sni={dns_sni:?}"
                );
                let parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse ch");
                assert_eq!(parsed.sni.as_deref(), Some("example.com"));
                let ext_ids: Vec<u16> = extract_client_hello_extensions(&built.handshake_msg)
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                match profile {
                    FingerprintProfile::Firefox => assert_eq!(ext_ids, expected_ff_15_exts),
                    FingerprintProfile::Chrome => assert_eq!(ext_ids.len(), 19),
                }
            }
        }
    }

    #[test]
    fn hrr_client_hello2_preserves_sni_omission_for_bare_ip_and_empty_sni() {
        let mut rng = rand::rngs::OsRng;
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            for sni in ["127.0.0.1", "[::1]", ""] {
                let ch1 = build_client_hello(&mut rng, profile, sni, None, true).expect("ch1");
                assert!(!client_hello_has_extension(
                    &ch1.handshake_msg,
                    client_hello::EXT_SERVER_NAME
                ));

                for requested_group in [Some(client_hello::GROUP_SECP384R1), None] {
                    let ch2 = handshake_client::build_hrr_client_hello2(
                        &ch1.handshake_msg,
                        requested_group,
                        Some(b"stateless-cookie"),
                    )
                    .expect("ch2");
                    assert!(
                        !client_hello_has_extension(
                            &ch2.handshake_msg,
                            client_hello::EXT_SERVER_NAME
                        ),
                        "HRR CH2 for {profile:?} sni={sni:?} group={requested_group:?} must omit SNI"
                    );
                    let parsed2 =
                        parse_client_hello_handshake(&ch2.handshake_msg).expect("parse ch2");
                    assert!(parsed2.sni.is_none());
                }
            }

            let ch1_dns =
                build_client_hello(&mut rng, profile, "hrr.example.com", None, true).expect("ch1");
            for requested_group in [Some(client_hello::GROUP_SECP384R1), None] {
                let ch2_dns = handshake_client::build_hrr_client_hello2(
                    &ch1_dns.handshake_msg,
                    requested_group,
                    Some(b"stateless-cookie"),
                )
                .expect("ch2 dns");
                assert!(client_hello_has_extension(
                    &ch2_dns.handshake_msg,
                    client_hello::EXT_SERVER_NAME
                ));
                let parsed2 =
                    parse_client_hello_handshake(&ch2_dns.handshake_msg).expect("parse ch2 dns");
                assert_eq!(parsed2.sni.as_deref(), Some("hrr.example.com"));
            }
        }
    }

    #[tokio::test]
    async fn stealth_handshake_roundtrip_with_bare_ip_omits_sni_and_authenticates_aad() {
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
            let server_pub = server_priv.public_key().expect("server pub");
            let short_id = ShortId::generate(&mut rng);
            let self_signed = generate_self_signed_ed25519_cert("127.0.0.1").expect("cert");
            let pin = CertSha256(self_signed.cert_sha256);
            let signing_key = test_signing_key(&self_signed.key_der);

            let (client_io, server_io) = tokio::io::duplex(65_536);

            let server_task = tokio::spawn({
                let cert_der = self_signed.cert_der.clone();
                let expected_short_id = short_id.clone();
                async move {
                    let mut stream = server_io;
                    let outcome = read_client_hello_from_stream(&mut stream)
                        .await
                        .expect("read ch");
                    let parsed = outcome.parsed.expect("parsed ch");
                    assert!(
                        parsed.sni.is_none(),
                        "wire ClientHello for bare IP must omit SNI"
                    );
                    let ecdhe = server_priv
                        .agree(&parsed.auth_x25519_pub.expect("x25519"))
                        .expect("ecdh");
                    let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                    let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                    let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                    let payload = open_session_id(
                        &auth_key,
                        &nonce,
                        &parsed.session_id,
                        &parsed.aad_zeroed_sid,
                    )
                    .expect("open sid with full-ClientHello AAD");
                    assert_eq!(payload.short_id, expected_short_id);

                    let provider = ServerCertProvider::PinnedSelfSigned {
                        certs: vec![cert_der],
                        signing_key,
                        profile: FallbackProfile::with_total_flight_bytes(3200),
                    };
                    let mut tls = accept_stealth_tls(
                        stream,
                        &parsed,
                        outcome.trailing_wire,
                        &auth_key,
                        &provider,
                    )
                    .await
                    .expect("server accept");
                    let exp = tls
                        .export_keying_material(b"uk-bare-ip-sni")
                        .expect("server exp");
                    let mut buf = [0_u8; 4];
                    tls.read_exact(&mut buf).await.expect("server read");
                    assert_eq!(&buf, b"ping");
                    tls.write_all(b"pong").await.expect("server write");
                    tls.flush().await.expect("server flush");
                    exp
                }
            });

            let cfg = StealthClientConfig {
                profile,
                sni: "127.0.0.1".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            let mut client_tls = connect_stealth_tls(client_io, &cfg)
                .await
                .expect("client connect with bare IP sni");
            client_tls.write_all(b"ping").await.expect("client write");
            client_tls.flush().await.expect("client flush");
            let mut reply = [0_u8; 4];
            client_tls
                .read_exact(&mut reply)
                .await
                .expect("client read");
            assert_eq!(&reply, b"pong");
            let client_exp = client_tls
                .export_keying_material(b"uk-bare-ip-sni")
                .expect("client exp");
            let server_exp = server_task.await.expect("server join");
            assert_eq!(client_exp, server_exp);
        }
    }

    async fn read_and_decrypt_alert(
        peer_io: &mut (impl AsyncRead + Unpin),
        peer_read: &mut record::RecordCipher,
    ) -> (u8, Vec<u8>) {
        let mut hdr = [0_u8; 5];
        peer_io.read_exact(&mut hdr).await.expect("read alert hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        peer_io
            .read_exact(&mut body)
            .await
            .expect("read alert body");
        peer_read
            .decrypt_record(hdr, &mut body)
            .expect("decrypt alert")
    }

    #[tokio::test]
    async fn fragmented_post_handshake_ct_handshake_caps_at_max_useless_records() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let key = Zeroizing::new(vec![0x34_u8; 32]);
        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let mut peer_write = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut peer_read = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
            record::RecordCipher::from_secret(suite, key).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );

        // 31 incomplete fragments + 1 completing fragment = 32 records (<= MAX_USELESS_RECORDS).
        let hdr_rec = peer_write
            .encrypt_record(
                record::CT_HANDSHAKE,
                &[record::HS_NEW_SESSION_TICKET, 0, 0, 40],
                0,
            )
            .unwrap();
        raw_peer.write_all(&hdr_rec).await.unwrap();
        for _ in 0..30 {
            let f = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &[0xaa], 0)
                .unwrap();
            raw_peer.write_all(&f).await.unwrap();
        }
        let finish_rec = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[0xaa; 10], 0)
            .unwrap();
        raw_peer.write_all(&finish_rec).await.unwrap();
        let ok_rec = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"OK", 0)
            .unwrap();
        raw_peer.write_all(&ok_rec).await.unwrap();
        let mut out = [0_u8; 2];
        stream.read_exact(&mut out).await.expect("32 fragments OK");
        assert_eq!(&out, b"OK");

        // Now send 33 fragmented CT_HANDSHAKE records ([4, 0, 0, 64] + 32 x [0xaa]) -> abort with UnexpectedMessage(10).
        let hdr_rec2 = peer_write
            .encrypt_record(
                record::CT_HANDSHAKE,
                &[record::HS_NEW_SESSION_TICKET, 0, 0, 64],
                0,
            )
            .unwrap();
        raw_peer.write_all(&hdr_rec2).await.unwrap();
        for _ in 0..record::MAX_USELESS_RECORDS {
            let f = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &[0xaa], 0)
                .unwrap();
            raw_peer.write_all(&f).await.unwrap();
        }
        let mut buf = [0_u8; 8];
        let err = stream
            .read(&mut buf)
            .await
            .expect_err("33rd fragmented CT_HANDSHAKE must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let (ct, pt) = read_and_decrypt_alert(&mut raw_peer, &mut peer_read).await;
        assert_eq!((ct, pt), (record::CT_ALERT, vec![2, 10]));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stealth_stream_key_update_and_post_handshake_interleaving() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let peer_to_ours_secret = Zeroizing::new(vec![0x61_u8; 32]);
        let ours_to_peer_secret = Zeroizing::new(vec![0x62_u8; 32]);

        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let throttled_ours = ChunkedPendingStream {
            inner: raw_ours,
            max_chunk: 7,
            force_pending_once: true,
            writes: Arc::clone(&writes),
        };
        let mut peer_write =
            record::RecordCipher::from_secret(suite, peer_to_ours_secret.clone()).unwrap();
        let mut peer_read =
            record::RecordCipher::from_secret(suite, ours_to_peer_secret.clone()).unwrap();
        let mut stream = record::HandshakeIo::new(throttled_ours, bytes::BytesMut::new())
            .into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours_secret).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer_secret).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );

        // 1. KeyUpdate(0): update_not_requested -> rotates read keys without sending reciprocal KeyUpdate.
        let ku0 = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 0], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let data0 = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"after-ku0", 0)
            .unwrap();
        raw_peer.write_all(&ku0).await.unwrap();
        raw_peer.write_all(&data0).await.unwrap();
        let mut buf0 = [0_u8; 9];
        stream.read_exact(&mut buf0).await.expect("read after ku0");
        assert_eq!(&buf0, b"after-ku0");

        // 2. KeyUpdate(1): update_requested across Poll::Pending write drain.
        let ku1 = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let data1 = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"after-ku1", 0)
            .unwrap();
        raw_peer.write_all(&ku1).await.unwrap();
        raw_peer.write_all(&data1).await.unwrap();
        let mut buf1 = [0_u8; 9];
        stream.read_exact(&mut buf1).await.expect("read after ku1");
        assert_eq!(&buf1, b"after-ku1");

        // Drain queued reciprocal KeyUpdate(0) across Poll::Pending, then write app data under updated keys.
        stream.write_all(b"reply-after-ku1").await.unwrap();
        stream.flush().await.unwrap();

        // Peer decrypts reciprocal KeyUpdate(0) using its OLD read cipher, then rotates read keys.
        let mut hdr = [0_u8; 5];
        raw_peer.read_exact(&mut hdr).await.expect("read ku0 hdr");
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0_u8; len];
        raw_peer.read_exact(&mut body).await.expect("read ku0 body");
        let (ct, pt) = peer_read
            .decrypt_record(hdr, &mut body)
            .expect("decrypt reciprocal ku0");
        assert_eq!((ct, pt), (record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]));
        peer_read.update_keys().unwrap();

        // Subsequent write from StealthStream uses updated write keys.
        let mut reply_hdr = [0_u8; 5];
        raw_peer.read_exact(&mut reply_hdr).await.unwrap();
        let rlen = usize::from(u16::from_be_bytes([reply_hdr[3], reply_hdr[4]]));
        let mut rbody = vec![0_u8; rlen];
        raw_peer.read_exact(&mut rbody).await.unwrap();
        let reply = peer_read.decrypt_record(reply_hdr, &mut rbody).unwrap();
        assert_eq!(
            reply,
            (record::CT_APPLICATION_DATA, b"reply-after-ku1".to_vec())
        );

        // 3. KeyUpdate msg_len != 1 -> DecodeError(50).
        {
            let k = Zeroizing::new(vec![0x63_u8; 32]);
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut pw = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, k.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, k).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let bad = pw
                .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 2, 0, 0], 0)
                .unwrap();
            rp.write_all(&bad).await.unwrap();
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, 50])
            );
        }

        // 4. KeyUpdate request > 1 -> IllegalParameter(47).
        {
            let k = Zeroizing::new(vec![0x64_u8; 32]);
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut pw = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, k.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, k).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let bad = pw
                .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 2], 0)
                .unwrap();
            rp.write_all(&bad).await.unwrap();
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, 47])
            );
        }

        // 5. KeyUpdate counts toward MAX_USELESS_RECORDS -> 33rd emits UnexpectedMessage(10).
        {
            let k = Zeroizing::new(vec![0x65_u8; 32]);
            let (mut rp, ro) = tokio::io::duplex(65_536);
            let mut pw = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, k.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, k).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            for _ in 0..=record::MAX_USELESS_RECORDS {
                let rec = pw
                    .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 0], 0)
                    .unwrap();
                pw.update_keys().unwrap();
                rp.write_all(&rec).await.unwrap();
            }
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, 10])
            );
        }

        // 6. Interleaved CT_APPLICATION_DATA while !post_hs_buf.is_empty() -> UnexpectedMessage(10).
        {
            let k = Zeroizing::new(vec![0x66_u8; 32]);
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut pw = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, k.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, k).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let partial_hs = pw
                .encrypt_record(record::CT_HANDSHAKE, &[4, 0, 0, 20], 0)
                .unwrap();
            let interleave_app = pw
                .encrypt_record(record::CT_APPLICATION_DATA, b"interleave", 0)
                .unwrap();
            rp.write_all(&partial_hs).await.unwrap();
            rp.write_all(&interleave_app).await.unwrap();
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, 10])
            );
        }
    }

    fn encode_brotli_uncompressed(raw: &[u8]) -> Vec<u8> {
        assert!(!raw.is_empty() && raw.len() <= 65_536);
        let mlen_m1 = (raw.len() - 1) as u32;
        // RFC 7932 §9.1-9.2: WBITS=0 (1b), ISLAST=0 (1b), MNIBBLES=00 (2b, 4 nibbles),
        // MLEN-1 (16b), ISUNCOMPRESSED=1 (1b), 3 zero pad bits to byte boundary,
        // raw bytes, then final empty meta-block (ISLAST=1, ISLASTEMPTY=1 => 0x03).
        let hdr = (mlen_m1 << 4) | (1_u32 << 20);
        let mut out = Vec::with_capacity(4 + raw.len());
        out.extend_from_slice(&hdr.to_le_bytes()[..3]);
        out.extend_from_slice(raw);
        out.push(0x03);
        out
    }

    fn build_certificate_body(certs: &[&[u8]]) -> Vec<u8> {
        let mut entries = Vec::new();
        for c in certs {
            entries.push(((c.len() >> 16) & 0xff) as u8);
            entries.push(((c.len() >> 8) & 0xff) as u8);
            entries.push((c.len() & 0xff) as u8);
            entries.extend_from_slice(c);
            entries.extend_from_slice(&[0x00, 0x00]);
        }
        let mut body = vec![0x00];
        body.push(((entries.len() >> 16) & 0xff) as u8);
        body.push(((entries.len() >> 8) & 0xff) as u8);
        body.push((entries.len() & 0xff) as u8);
        body.extend_from_slice(&entries);
        body
    }

    fn wrap_hs_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![
            msg_type,
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        out.extend_from_slice(body);
        out
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn certificate_verify_failures_and_reality_never_falls_back_on_invalid_sig() {
        #[derive(Clone, Copy)]
        enum CvFailureCase {
            RealityValidCaBadSig,
            PinnedBadSig,
            ForbiddenTls12Scheme,
        }

        for case in [
            CvFailureCase::RealityValidCaBadSig,
            CvFailureCase::PinnedBadSig,
            CvFailureCase::ForbiddenTls12Scheme,
        ] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let (rsa_cert, rsa_key, rsa_pin) = test_rsa_cert_and_key();
            let ed_cert = generate_self_signed_ed25519_cert("cv.test").expect("ed cert");
            let ed_pin = CertSha256(ed_cert.cert_sha256);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let (verify_mode, sni, unix_now, server_cert, server_signing_key) = match case {
                CvFailureCase::RealityValidCaBadSig => (
                    CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: Some(vec![rsa_cert.clone()]),
                    },
                    "localhost",
                    1_800_000_000_u64,
                    rsa_cert,
                    test_signing_key(&rsa_key),
                ),
                CvFailureCase::PinnedBadSig => (
                    CertVerifyMode::PinnedSelfSigned {
                        pinned_cert_sha256: vec![ed_pin],
                    },
                    "cv.test",
                    1_750_000_000_u64,
                    ed_cert.cert_der,
                    test_signing_key(&ed_cert.key_der),
                ),
                CvFailureCase::ForbiddenTls12Scheme => (
                    CertVerifyMode::OwnCert {
                        pinned_cert_sha256: vec![rsa_pin],
                        spider_path: "/".to_owned(),
                        custom_roots: Some(vec![rsa_cert.clone()]),
                    },
                    "localhost",
                    1_800_000_000_u64,
                    rsa_cert,
                    test_signing_key(&rsa_key),
                ),
            };

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch outcome");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x77_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);
                let cert_hs = wrap_hs_msg(0x0b, &build_certificate_body(&[server_cert.as_ref()]));
                tr.update(&cert_hs);

                let pre_cv = tr.current_hash();
                let (scheme_u16, mut sig) = match case {
                    CvFailureCase::ForbiddenTls12Scheme => {
                        let signer = server_signing_key
                            .choose_scheme(&[rustls::SignatureScheme::RSA_PSS_SHA256])
                            .unwrap();
                        let s = signer
                            .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                            .unwrap();
                        (0x0401_u16, s)
                    }
                    CvFailureCase::RealityValidCaBadSig => {
                        let signer = server_signing_key
                            .choose_scheme(&[rustls::SignatureScheme::RSA_PSS_SHA256])
                            .unwrap();
                        let mut s = signer
                            .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                            .unwrap();
                        s[0] ^= 0xff;
                        (0x0804_u16, s)
                    }
                    CvFailureCase::PinnedBadSig => {
                        let signer = server_signing_key
                            .choose_scheme(&[rustls::SignatureScheme::ED25519])
                            .unwrap();
                        let mut s = signer
                            .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                            .unwrap();
                        s[0] ^= 0xff;
                        (0x0807_u16, s)
                    }
                };
                sig[1] ^= 0x01;
                let mut cv_body = Vec::new();
                cv_body.extend_from_slice(&scheme_u16.to_be_bytes());
                cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&sig);
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_hs);
                flight.extend_from_slice(&cv_hs);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();
                io.read_record().await.unwrap_err()
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: sni.to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode,
                unix_now: Some(unix_now),
            };
            let client_err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("invalid CertificateVerify must fail closed");
            assert!(
                matches!(client_err, StealthError::UntrustedCertificate(_)),
                "must fail with UntrustedCertificate (never FallbackDetected), got {client_err:?}"
            );
            let srv_err = srv.await.expect("srv join");
            let expected = match case {
                CvFailureCase::ForbiddenTls12Scheme => "47",
                CvFailureCase::RealityValidCaBadSig | CvFailureCase::PinnedBadSig => "51",
            };
            assert!(
                srv_err.to_string().contains(expected),
                "expected encrypted alert {expected}, got {srv_err}"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn compressed_certificate_brotli_roundtrip_and_rejections() {
        #[derive(Clone, Copy)]
        enum CompCase {
            ValidBrotli,
            UnsupportedAlg,
            LengthMismatch,
            BombExceedingDeclaredLen,
        }

        // Confirm our helper produces valid RFC 7932 Brotli stream first.
        let sample = b"hello-brotli-certificate-body";
        let compressed_sample = encode_brotli_uncompressed(sample);
        let mut decomp_out = Vec::new();
        brotli_decompressor::BrotliDecompress(
            &mut std::io::Cursor::new(&compressed_sample),
            &mut decomp_out,
        )
        .expect("valid brotli");
        assert_eq!(decomp_out, sample);

        for case in [
            CompCase::ValidBrotli,
            CompCase::UnsupportedAlg,
            CompCase::LengthMismatch,
            CompCase::BombExceedingDeclaredLen,
        ] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("comp.test").expect("cert");
            let pin = CertSha256(cert.cert_sha256);
            let signing_key = test_signing_key(&cert.key_der);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch outcome");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);

                let cert_body = build_certificate_body(&[cert.cert_der.as_ref()]);
                let compressed = encode_brotli_uncompressed(&cert_body);
                let (alg, uncomp_len, comp_payload): (u16, usize, Vec<u8>) = match case {
                    CompCase::ValidBrotli => (0x0002, cert_body.len(), compressed),
                    CompCase::UnsupportedAlg => (0x0001, cert_body.len(), compressed),
                    CompCase::LengthMismatch => (0x0002, cert_body.len() + 7, compressed),
                    CompCase::BombExceedingDeclaredLen => (0x0002, 10, compressed),
                };
                let mut comp_cert_body = Vec::new();
                comp_cert_body.extend_from_slice(&alg.to_be_bytes());
                comp_cert_body.push(((uncomp_len >> 16) & 0xff) as u8);
                comp_cert_body.push(((uncomp_len >> 8) & 0xff) as u8);
                comp_cert_body.push((uncomp_len & 0xff) as u8);
                comp_cert_body.push(((comp_payload.len() >> 16) & 0xff) as u8);
                comp_cert_body.push(((comp_payload.len() >> 8) & 0xff) as u8);
                comp_cert_body.push((comp_payload.len() & 0xff) as u8);
                comp_cert_body.extend_from_slice(&comp_payload);
                // RFC 8879 §4: transcript hash uses the raw CompressedCertificate message.
                let comp_cert_msg = wrap_hs_msg(0x19, &comp_cert_body);
                tr.update(&comp_cert_msg);

                let pre_cv = tr.current_hash();
                let signer = signing_key
                    .choose_scheme(&[rustls::SignatureScheme::ED25519])
                    .unwrap();
                let sig = signer
                    .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                    .unwrap();
                let mut cert_verify_body = vec![0x08, 0x07];
                cert_verify_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cert_verify_body.extend_from_slice(&sig);
                let cert_verify_msg = wrap_hs_msg(0x0f, &cert_verify_body);
                tr.update(&cert_verify_msg);

                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let finished_msg = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&finished_msg);
                let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&comp_cert_msg);
                flight.extend_from_slice(&cert_verify_msg);
                flight.extend_from_slice(&finished_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                if matches!(case, CompCase::ValidBrotli) {
                    let (cf_t, _) = io.read_record().await.expect("read cf");
                    assert_eq!(cf_t, record::CT_HANDSHAKE);
                    let mut tls = io.into_stream(
                        record::RecordCipher::from_secret(suite, app_sec.client_app_secret)
                            .unwrap(),
                        record::RecordCipher::from_secret(suite, app_sec.server_app_secret)
                            .unwrap(),
                        b"h2".to_vec(),
                        app_sec.exporter_master_secret,
                        suite,
                    );
                    let mut buf = [0_u8; 4];
                    tls.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"comp");
                    Ok(())
                } else {
                    Err(io.read_record().await.unwrap_err())
                }
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "comp.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            let res = connect_stealth_tls(client_io, &cfg).await;
            if matches!(case, CompCase::ValidBrotli) {
                let mut tls = res.expect("valid Brotli CompressedCertificate must succeed");
                tls.write_all(b"comp").await.unwrap();
                tls.flush().await.unwrap();
                assert!(srv.await.unwrap().is_ok());
            } else {
                assert!(res.is_err());
                let expected_alert = match case {
                    CompCase::UnsupportedAlg => "47",
                    CompCase::LengthMismatch | CompCase::BombExceedingDeclaredLen => "42",
                    CompCase::ValidBrotli => unreachable!(),
                };
                let srv_err = srv.await.unwrap().expect_err("expected fatal TLS alert");
                assert!(
                    srv_err.to_string().contains(expected_alert),
                    "expected TLS alert ({expected_alert}), got {srv_err}"
                );
            }
        }
    }

    #[test]
    fn hrr_client_hello2_supports_x25519_mlkem768_and_agree_roundtrip() {
        let mut rng = rand::rngs::OsRng;
        let ch1 = build_client_hello(
            &mut rng,
            FingerprintProfile::Firefox,
            "pq-hrr.example.com",
            None,
            false,
        )
        .expect("ch1 no pq");
        let ch2 = handshake_client::build_hrr_client_hello2(
            &ch1.handshake_msg,
            Some(client_hello::GROUP_X25519_MLKEM768),
            Some(b"pq-cookie"),
        )
        .expect("ch2 pq hrr");
        let parsed2 = parse_client_hello_handshake(&ch2.handshake_msg).expect("parse ch2");
        assert_eq!(parsed2.key_shares.len(), 1);
        assert_eq!(parsed2.key_shares[0].0, client_hello::GROUP_X25519_MLKEM768);
        assert_eq!(
            parsed2.key_shares[0].1.len(),
            client_hello::MLKEM768_ENCAP_LEN + auth::X25519_KEY_LEN
        );
        let dk = ch2.mlkem_dk.expect("mlkem_dk");
        let pq_x = ch2.pq_x25519_priv.expect("pq_x25519_priv");
        let ek = aws_lc_rs::kem::EncapsulationKey::new(
            &aws_lc_rs::kem::ML_KEM_768,
            &parsed2.key_shares[0].1[..client_hello::MLKEM768_ENCAP_LEN],
        )
        .expect("ek");
        let (ct, srv_mlkem_ss) = ek.encapsulate().expect("encap");
        let cli_mlkem_ss = dk.decapsulate(ct).expect("decap");
        assert_eq!(cli_mlkem_ss.as_ref(), srv_mlkem_ss.as_ref());

        let srv_x =
            aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519).unwrap();
        let srv_x_pub: [u8; 32] = srv_x
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        let cli_x_pub: [u8; 32] = parsed2.key_shares[0].1[client_hello::MLKEM768_ENCAP_LEN..]
            .try_into()
            .unwrap();
        assert_eq!(
            *auth::x25519_agree(&pq_x, &srv_x_pub).unwrap(),
            *auth::x25519_agree(&srv_x, &cli_x_pub).unwrap()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn try_parse_wire_client_hello_16384_boundary_and_malformed_extensions() {
        let mut rng = rand::rngs::OsRng;
        let built = build_client_hello(
            &mut rng,
            FingerprintProfile::Chrome,
            "boundary.example.com",
            None,
            true,
        )
        .expect("ch");

        // Fragmented 5B 2nd-record header across NeedMore -> Parsed.
        let split_at = built.handshake_msg.len() / 2;
        let mut two_rec = Vec::new();
        two_rec.extend_from_slice(&[record::CT_HANDSHAKE, 0x03, 0x01]);
        two_rec.extend_from_slice(&(split_at as u16).to_be_bytes());
        two_rec.extend_from_slice(&built.handshake_msg[..split_at]);
        two_rec.extend_from_slice(&[record::CT_HANDSHAKE, 0x03, 0x03]);
        two_rec.extend_from_slice(&((built.handshake_msg.len() - split_at) as u16).to_be_bytes());
        two_rec.extend_from_slice(&built.handshake_msg[split_at..]);
        let second_hdr_start = 5 + split_at;
        assert!(matches!(
            try_parse_wire_client_hello(&two_rec[..second_hdr_start + 3]),
            ClientHelloReadStatus::NeedMore
        ));
        assert!(matches!(
            try_parse_wire_client_hello(&two_rec),
            ClientHelloReadStatus::Parsed(_, len) if len == two_rec.len()
        ));

        // Exact 16_384B wire boundary (`Parsed`) vs 16_385B (`FallbackNow`).
        // Build a synthetic ClientHello with padding extension (0x0015) so wire len == 16_384.
        let mut pad_body = built.handshake_msg[4..].to_vec();
        let old_ext_pos = {
            let sid_len = usize::from(pad_body[34]);
            let cs_len = usize::from(u16::from_be_bytes([
                pad_body[35 + sid_len],
                pad_body[36 + sid_len],
            ]));
            let comp_len = usize::from(pad_body[35 + sid_len + 2 + cs_len]);
            35 + sid_len + 2 + cs_len + 1 + comp_len
        };
        let old_ext_len = usize::from(u16::from_be_bytes([
            pad_body[old_ext_pos],
            pad_body[old_ext_pos + 1],
        ]));
        // Wire = 5 (TLS hdr) + 4 (HS hdr) + pad_body.len() + 4 (pad ext hdr) + pad_len == 16384
        let pad_len = 16_384 - (5 + 4 + pad_body.len() + 4);
        let new_ext_len = (old_ext_len + 4 + pad_len) as u16;
        pad_body[old_ext_pos..old_ext_pos + 2].copy_from_slice(&new_ext_len.to_be_bytes());
        pad_body.extend_from_slice(&0x0015_u16.to_be_bytes());
        pad_body.extend_from_slice(&(pad_len as u16).to_be_bytes());
        pad_body.resize(pad_body.len() + pad_len, 0x00);
        let hs_16379 = wrap_hs_msg(0x01, &pad_body);
        assert_eq!(hs_16379.len(), 16_384 - 5);
        let wire_16384 = record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
            record::CT_HANDSHAKE,
            &hs_16379,
        );
        assert_eq!(wire_16384.len(), 16_384);
        assert!(matches!(
            try_parse_wire_client_hello(&wire_16384),
            ClientHelloReadStatus::Parsed(_, 16_384)
        ));

        // 16_385B wire ClientHello -> FallbackNow.
        pad_body.push(0x00);
        let ext_len_16385 = new_ext_len + 1;
        pad_body[old_ext_pos..old_ext_pos + 2].copy_from_slice(&ext_len_16385.to_be_bytes());
        let pad_len_pos = pad_body.len() - pad_len - 3;
        pad_body[pad_len_pos..pad_len_pos + 2]
            .copy_from_slice(&((pad_len + 1) as u16).to_be_bytes());
        let hs_16380 = wrap_hs_msg(0x01, &pad_body);
        let wire_16385 = record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
            record::CT_HANDSHAKE,
            &hs_16380,
        );
        assert_eq!(wire_16385.len(), 16_385);
        assert!(matches!(
            try_parse_wire_client_hello(&wire_16385),
            ClientHelloReadStatus::FallbackNow
        ));

        // Malformed extensions inside parse_client_hello_handshake must return None.
        let make_ch_with_exts = |exts: &[u8]| -> Vec<u8> {
            let mut b = vec![0x03, 0x03];
            b.extend_from_slice(&[0x11_u8; 32]);
            b.push(32);
            b.extend_from_slice(&[0x22_u8; 32]);
            b.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(exts);
            wrap_hs_msg(0x01, &b)
        };
        // Truncated extension header (only 2 bytes)
        assert!(parse_client_hello_handshake(&make_ch_with_exts(&[0x00, 0x00])).is_none());
        // Bad SNI list_len
        assert!(
            parse_client_hello_handshake(&make_ch_with_exts(&[
                0x00, 0x00, 0x00, 0x03, 0x00, 0x05, 0x00
            ]))
            .is_none()
        );
        // 0-len ALPN entry
        assert!(
            parse_client_hello_handshake(&make_ch_with_exts(&[
                0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00
            ]))
            .is_none()
        );
        // Odd supported_versions list
        assert!(
            parse_client_hello_handshake(&make_ch_with_exts(&[0x00, 0x2b, 0x00, 0x02, 0x01, 0x03]))
                .is_none()
        );
        // key_share length mismatch
        assert!(
            parse_client_hello_handshake(&make_ch_with_exts(&[
                0x00, 0x33, 0x00, 0x04, 0x00, 0x08, 0x00, 0x1d
            ]))
            .is_none()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn record_cipher_stealth_stream_and_handshake_io_error_alerts() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let key = Zeroizing::new(vec![0x88_u8; 32]);

        // 1. RecordCipher::decrypt_record_with_alert error branches
        let mut rc = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let hdr = [record::CT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x10];
        let mut short_ct = vec![0_u8; 16];
        assert!(matches!(
            rc.decrypt_record_with_alert(hdr, &mut short_ct),
            Err((record::TlsAlert::BadRecordMac, _))
        ));
        let mut over_ct = vec![0_u8; record::MAX_CIPHERTEXT_LEN + 1];
        assert!(matches!(
            rc.decrypt_record_with_alert(hdr, &mut over_ct),
            Err((record::TlsAlert::RecordOverflow, _))
        ));
        // Valid AEAD record whose inner plaintext is all zeros (end == 0) -> UnexpectedMessage(10).
        let mut writer = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut zero_inner = writer.encrypt_record(0, &[], 0).unwrap();
        let zhdr: [u8; 5] = zero_inner[..5].try_into().unwrap();
        assert!(matches!(
            rc.decrypt_record_with_alert(zhdr, &mut zero_inner[5..]),
            Err((record::TlsAlert::UnexpectedMessage, _))
        ));

        // 2. StealthStream::poll_read error alerts: RecordOverflow(22), outer != 23 (10), unexpected inner (10).
        for case in [0_u8, 1, 2] {
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut pw = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let wire = match case {
                0 => {
                    let ov = (record::MAX_CIPHERTEXT_LEN + 1) as u16;
                    let mut h = vec![record::CT_APPLICATION_DATA, 0x03, 0x03];
                    h.extend_from_slice(&ov.to_be_bytes());
                    h
                }
                1 => vec![record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x01, 0x00],
                _ => pw.encrypt_record(0xff, b"bad", 0).unwrap(),
            };
            rp.write_all(&wire).await.unwrap();
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            let expected = if case == 0 { 22 } else { 10 };
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, expected])
            );
        }

        // 3. HandshakeIo::read_record hitting MAX_USELESS_RECORDS on CCS and user_canceled(90).
        for use_ccs in [true, false] {
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut io = record::HandshakeIo::new(ro, bytes::BytesMut::new());
            for _ in 0..=record::MAX_USELESS_RECORDS {
                if use_ccs {
                    rp.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
                } else {
                    rp.write_all(&[record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 1, 90])
                        .await
                        .unwrap();
                }
            }
            assert!(io.read_record().await.is_err());
            let mut alert = [0_u8; 7];
            rp.read_exact(&mut alert).await.unwrap();
            assert_eq!(alert, [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 10]);
        }
    }

    struct FailFirstWriteStream<S> {
        inner: S,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for FailFirstWriteStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for FailFirstWriteStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated downstream write failure",
            )))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn proxy_protocol_ipv6_mismatched_and_fallback_write_error_cancel() {
        let c6: std::net::SocketAddr = "[2001:db8::1]:54321".parse().unwrap();
        let s6: std::net::SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let c4: std::net::SocketAddr = "198.51.100.7:54321".parse().unwrap();

        assert_eq!(
            encode_proxy_protocol_header(ProxyProtocolVersion::V1, Some(c6), Some(s6)),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 54321 443\r\n"
        );
        let v2_6 = encode_proxy_protocol_header(ProxyProtocolVersion::V2, Some(c6), Some(s6));
        assert_eq!(v2_6.len(), 52);
        assert_eq!(&v2_6[12..16], &[0x21, 0x21, 0x00, 0x24]);

        // Mismatched families (IPv4 + IPv6) -> PROXY UNKNOWN / AF_UNSPEC.
        assert_eq!(
            encode_proxy_protocol_header(ProxyProtocolVersion::V1, Some(c4), Some(s6)),
            b"PROXY UNKNOWN\r\n"
        );
        let v2_unspec = encode_proxy_protocol_header(ProxyProtocolVersion::V2, Some(c4), Some(s6));
        assert_eq!(v2_unspec.len(), 16);
        assert_eq!(&v2_unspec[12..16], &[0x21, 0x00, 0x00, 0x00]);

        // Downstream c_write error cancels c2u immediately despite long idle_timeout.
        let (c_app, c_relay) = tokio::io::duplex(4096);
        let (mut u_app, u_relay) = tokio::io::duplex(4096);
        let failing_client = FailFirstWriteStream { inner: c_relay };
        let opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::from_secs(10)),
                upload: None,
                download: None,
            },
            ..FallbackRelayOptions::default()
        };
        let started = Instant::now();
        let relay = tokio::spawn(async move {
            relay_stream_to_fallback(failing_client, u_relay, &[], opts).await
        });
        u_app.write_all(b"boom").await.unwrap();
        let stats = relay.await.unwrap().unwrap();
        assert_eq!(stats.u2c_bytes, 0);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop((c_app, u_app));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn reality_http11_spider_fallback_and_chacha20_poly1305_interop() {
        // 1. REALITY real-site fallback with http/1.1 ALPN Spider (Chrome & Firefox).
        let (rsa_cert, rsa_key, _) = test_rsa_cert_and_key();
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rsa_cert.clone()], rsa_key.clone_key())
            .unwrap();
            rustls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.expect("rustls accept");
                let mut req = Vec::new();
                let mut tmp = [0_u8; 1024];
                loop {
                    let n = tls.read(&mut tmp).await.expect("read spider");
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&tmp[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .unwrap();
                        tls.flush().await.unwrap();
                    }
                }
                String::from_utf8(req).expect("utf8 http1")
            });

            let mut rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut rng)
                .unwrap()
                .public_key()
                .unwrap();
            let cfg = StealthClientConfig {
                profile,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: ShortId::generate(&mut rng),
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/http1-probe".to_owned(),
                    custom_roots: Some(vec![rsa_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("must detect fallback");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "expected FallbackDetected, got {err:?}"
            );
            let req = srv.await.unwrap();
            assert!(req.starts_with("GET /http1-probe HTTP/1.1\r\nHost: localhost\r\n"));
            assert!(req.contains("Connection: close\r\n\r\n"));
            match profile {
                FingerprintProfile::Chrome => {
                    assert!(req.contains(&format!(
                        "Chrome/{}.0.0.0",
                        client_hello::CHROME_PROFILE_MAJOR_VERSION
                    )));
                    assert!(req.contains(&format!(
                        "Sec-CH-UA: \"Chromium\";v=\"{0}\", \"Google Chrome\";v=\"{0}\"",
                        client_hello::CHROME_PROFILE_MAJOR_VERSION
                    )));
                }
                FingerprintProfile::Firefox => assert!(req.contains(&format!(
                    "Firefox/{}.0",
                    client_hello::FIREFOX_PROFILE_MAJOR_VERSION
                ))),
            }
        }

        // 2. CipherSuite::TlsChaCha20Poly1305Sha256 (0x1303) rustls interop + exporter match.
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites =
            vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256];
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![rsa_cert.clone()], rsa_key)
            .unwrap();
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let (client_io, server_io) = tokio::io::duplex(65_536);
        let srv = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("chacha accept");
            assert_eq!(
                tls.get_ref().1.negotiated_cipher_suite().unwrap().suite(),
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            );
            let mut exp = [0_u8; 32];
            tls.get_ref()
                .1
                .export_keying_material(&mut exp, b"uk-chacha", None)
                .unwrap();
            let mut buf = [0_u8; 6];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"chacha");
            tls.write_all(b"poly20").await.unwrap();
            tls.flush().await.unwrap();
            exp
        });

        let mut rng = rand::rngs::OsRng;
        let server_pub = StealthPrivateKey::generate(&mut rng)
            .unwrap()
            .public_key()
            .unwrap();
        let pin = CertSha256::from_cert_der(rsa_cert.as_ref());
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: server_pub,
            short_id: ShortId::generate(&mut rng),
            verify_mode: CertVerifyMode::PinnedSelfSigned {
                pinned_cert_sha256: vec![pin],
            },
            unix_now: Some(1_800_000_000),
        };
        let mut c_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("chacha client connect");
        let c_exp = c_tls.export_keying_material(b"uk-chacha").unwrap();
        c_tls.write_all(b"chacha").await.unwrap();
        c_tls.flush().await.unwrap();
        let mut reply = [0_u8; 6];
        c_tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"poly20");
        assert_eq!(*c_exp, srv.await.unwrap());
    }

    struct SingleWriteWakerState {
        write_budget: usize,
        flush_pending: bool,
        shutdown_pending: bool,
        write_waker: Option<std::task::Waker>,
        write_pending_count: usize,
        written: Vec<u8>,
        inbound: std::collections::VecDeque<u8>,
        inbound_eof: bool,
        read_waker: Option<std::task::Waker>,
        read_poll_count: usize,
    }

    #[derive(Clone)]
    struct SingleWriteWakerController {
        state: Arc<Mutex<SingleWriteWakerState>>,
        write_pending_notify: Arc<tokio::sync::Notify>,
        read_poll_notify: Arc<tokio::sync::Notify>,
        written_notify: Arc<tokio::sync::Notify>,
    }

    impl SingleWriteWakerController {
        fn new(initial_write_budget: usize) -> (Self, SingleWriteWakerStream) {
            let state = Arc::new(Mutex::new(SingleWriteWakerState {
                write_budget: initial_write_budget,
                flush_pending: false,
                shutdown_pending: false,
                write_waker: None,
                write_pending_count: 0,
                written: Vec::new(),
                inbound: std::collections::VecDeque::new(),
                inbound_eof: false,
                read_waker: None,
                read_poll_count: 0,
            }));
            let write_pending_notify = Arc::new(tokio::sync::Notify::new());
            let read_poll_notify = Arc::new(tokio::sync::Notify::new());
            let written_notify = Arc::new(tokio::sync::Notify::new());
            let ctrl = Self {
                state: Arc::clone(&state),
                write_pending_notify: Arc::clone(&write_pending_notify),
                read_poll_notify: Arc::clone(&read_poll_notify),
                written_notify: Arc::clone(&written_notify),
            };
            let stream = SingleWriteWakerStream {
                state,
                write_pending_notify,
                read_poll_notify,
                written_notify,
            };
            (ctrl, stream)
        }

        fn write_pending_count(&self) -> usize {
            self.state.lock().expect("state lock").write_pending_count
        }

        fn read_poll_count(&self) -> usize {
            self.state.lock().expect("state lock").read_poll_count
        }

        async fn wait_write_pending_above(&self, prev: usize) {
            loop {
                let notified = self.write_pending_notify.notified();
                if self.write_pending_count() > prev {
                    return;
                }
                notified.await;
            }
        }

        async fn wait_read_poll_above(&self, prev: usize) {
            loop {
                let notified = self.read_poll_notify.notified();
                if self.read_poll_count() > prev {
                    return;
                }
                notified.await;
            }
        }

        fn set_write_budget(&self, budget: usize) {
            self.state.lock().expect("state lock").write_budget = budget;
        }

        fn set_shutdown_pending(&self, pending: bool) {
            self.state.lock().expect("state lock").shutdown_pending = pending;
        }

        fn set_flush_pending(&self, pending: bool) {
            self.state.lock().expect("state lock").flush_pending = pending;
        }

        /// Unblocks writes up to `budget` and wakes ONLY the single registered
        /// `write_waker` (never `read_waker`), faithfully modeling `TcpStream`'s
        /// single write-readiness registration.
        fn unblock_writes_only(&self, budget: usize) {
            let waker = {
                let mut st = self.state.lock().expect("state lock");
                st.write_budget = budget;
                st.write_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn unblock_shutdown_only(&self) {
            let waker = {
                let mut st = self.state.lock().expect("state lock");
                st.shutdown_pending = false;
                st.write_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn unblock_flush_only(&self) {
            let waker = {
                let mut st = self.state.lock().expect("state lock");
                st.flush_pending = false;
                st.write_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn push_inbound(&self, bytes: &[u8]) {
            let waker = {
                let mut st = self.state.lock().expect("state lock");
                st.inbound.extend(bytes);
                st.read_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn close_inbound(&self) {
            let waker = {
                let mut st = self.state.lock().expect("state lock");
                st.inbound_eof = true;
                st.read_waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn take_written(&self) -> Vec<u8> {
            let mut st = self.state.lock().expect("state lock");
            std::mem::take(&mut st.written)
        }

        async fn wait_written_nonempty(&self) {
            loop {
                let notified = self.written_notify.notified();
                if !self.state.lock().expect("state lock").written.is_empty() {
                    return;
                }
                notified.await;
            }
        }
    }

    struct SingleWriteWakerStream {
        state: Arc<Mutex<SingleWriteWakerState>>,
        write_pending_notify: Arc<tokio::sync::Notify>,
        read_poll_notify: Arc<tokio::sync::Notify>,
        written_notify: Arc<tokio::sync::Notify>,
    }

    impl AsyncRead for SingleWriteWakerStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut st = self.state.lock().expect("state lock");
            st.read_poll_count += 1;
            self.read_poll_notify.notify_waiters();
            if !st.inbound.is_empty() {
                let take = buf.remaining().min(st.inbound.len());
                for _ in 0..take {
                    if let Some(b) = st.inbound.pop_front() {
                        buf.put_slice(&[b]);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if st.inbound_eof {
                return Poll::Ready(Ok(()));
            }
            st.read_waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for SingleWriteWakerStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut st = self.state.lock().expect("state lock");
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if st.write_budget == 0 {
                // Intentionally overwrite the single write_waker slot, matching
                // tokio::net::TcpStream's single Registration::poll_write_ready.
                st.write_waker = Some(cx.waker().clone());
                st.write_pending_count += 1;
                self.write_pending_notify.notify_waiters();
                return Poll::Pending;
            }
            let take = buf.len().min(st.write_budget);
            st.written.extend_from_slice(&buf[..take]);
            st.write_budget -= take;
            self.written_notify.notify_waiters();
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut st = self.state.lock().expect("state lock");
            if st.flush_pending {
                st.write_waker = Some(cx.waker().clone());
                st.write_pending_count += 1;
                self.write_pending_notify.notify_waiters();
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut st = self.state.lock().expect("state lock");
            if st.shutdown_pending {
                st.write_waker = Some(cx.waker().clone());
                st.write_pending_count += 1;
                self.write_pending_notify.notify_waiters();
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }
    }

    fn decrypt_all_wire_records(
        wire: &[u8],
        peer_read: &mut record::RecordCipher,
    ) -> Vec<(u8, Vec<u8>)> {
        let mut cursor = wire;
        let mut out = Vec::new();
        while !cursor.is_empty() {
            assert!(cursor.len() >= 5, "truncated TLS record header");
            let hdr: [u8; 5] = cursor[..5].try_into().unwrap();
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            assert!(cursor.len() >= 5 + len, "truncated TLS record body");
            let mut body = cursor[5..5 + len].to_vec();
            let (ct, pt) = peer_read
                .decrypt_record(hdr, &mut body)
                .expect("decrypt record");
            if ct == record::CT_HANDSHAKE && pt == [24, 0, 0, 1, 0] {
                peer_read.update_keys().expect("peer_read update_keys");
            }
            out.push((ct, pt));
            cursor = &cursor[5 + len..];
        }
        out
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::too_many_lines)]
    async fn stealth_stream_split_preserves_write_waker_under_flush_vectored_shutdown_and_key_update()
     {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let peer_to_ours_secret = Zeroizing::new(vec![0x71_u8; 32]);
        let ours_to_peer_secret = Zeroizing::new(vec![0x72_u8; 32]);

        let (ctrl, mock_io) = SingleWriteWakerController::new(8);
        let mut peer_write =
            record::RecordCipher::from_secret(suite, peer_to_ours_secret.clone()).unwrap();
        let mut peer_read =
            record::RecordCipher::from_secret(suite, ours_to_peer_secret.clone()).unwrap();

        let stealth = record::HandshakeIo::new(mock_io, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, peer_to_ours_secret).unwrap(),
            record::RecordCipher::from_secret(suite, ours_to_peer_secret).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );
        let (mut rd, mut wr) = tokio::io::split(stealth);

        let (in_tx, mut in_rx) = tokio::sync::mpsc::unbounded_channel::<(u8, Vec<u8>)>();
        let rd_task = tokio::spawn(async move {
            let mut buf = [0_u8; 64];
            loop {
                let n = rd.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<(), io::Error>(());
                }
                let _ = in_tx.send((record::CT_APPLICATION_DATA, buf[..n].to_vec()));
            }
        });

        // 1. WriteHalf parked in `poll_flush` while ReadHalf concurrently polls `poll_read`
        // (including reading inbound app data and re-entering the poll_read loop).
        wr.write_all(b"hello-flush-backpressure").await.unwrap();
        let prev_writes = ctrl.write_pending_count();
        let flush_task = tokio::spawn(async move {
            wr.flush().await.unwrap();
            wr
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("WriteHalf must park in poll_flush");

        let prev_reads = ctrl.read_poll_count();
        let ping1 = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"ping-during-flush", 0)
            .unwrap();
        ctrl.push_inbound(&ping1);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must process inbound and re-park in poll_read");
        assert_eq!(in_rx.recv().await.unwrap().1, b"ping-during-flush".to_vec());

        ctrl.unblock_writes_only(usize::MAX);
        let mut wr = tokio::time::timeout(Duration::from_secs(3), flush_task)
            .await
            .expect("poll_flush must not deadlock after ReadHalf::poll_read")
            .expect("flush_task join");
        assert_eq!(
            decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read),
            vec![(
                record::CT_APPLICATION_DATA,
                b"hello-flush-backpressure".to_vec()
            )]
        );

        // 2. WriteHalf parked in `poll_flush` inside underlying `stream.poll_flush`
        // (wire_write_buf empty, stream.poll_flush returns Pending) while KeyUpdate(1) arrives.
        ctrl.set_flush_pending(true);
        let prev_writes = ctrl.write_pending_count();
        let stream_flush_task = tokio::spawn(async move {
            wr.flush().await.unwrap();
            wr
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("WriteHalf must park in stream.poll_flush");

        let prev_reads = ctrl.read_poll_count();
        let ku_during_stream_flush = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let after_ku_stream_flush = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"after-ku-stream-flush", 0)
            .unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&ku_during_stream_flush);
        combined.extend_from_slice(&after_ku_stream_flush);
        ctrl.push_inbound(&combined);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must process KeyUpdate(1) while WriteHalf parked in stream.poll_flush");
        assert_eq!(
            in_rx.recv().await.unwrap().1,
            b"after-ku-stream-flush".to_vec()
        );

        ctrl.unblock_flush_only();
        let mut wr = tokio::time::timeout(Duration::from_secs(3), stream_flush_task)
            .await
            .expect("stream.poll_flush must not deadlock")
            .expect("stream_flush_task join");
        assert_eq!(
            decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read),
            vec![(record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0])]
        );

        // 3. KeyUpdate(1) arriving while WriteHalf is IDLE (pending_write_waker is None),
        // including backpressure while ReadHalf flushes KeyUpdate(0).
        ctrl.set_write_budget(0);
        let prev_writes = ctrl.write_pending_count();
        let prev_reads = ctrl.read_poll_count();
        let ku_idle = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let data_idle = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"after-ku-idle", 0)
            .unwrap();
        let mut idle_wire = Vec::new();
        idle_wire.extend_from_slice(&ku_idle);
        idle_wire.extend_from_slice(&data_idle);
        ctrl.push_inbound(&idle_wire);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("ReadHalf must attempt drain_wire_write when WriteHalf is idle");
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must deliver app data");
        assert_eq!(in_rx.recv().await.unwrap().1, b"after-ku-idle".to_vec());

        // Waking ONLY write_waker wakes ReadHalf to flush the queued KeyUpdate(0)
        // before WriteHalf is touched at all!
        ctrl.unblock_writes_only(usize::MAX);
        tokio::time::timeout(Duration::from_secs(3), ctrl.wait_written_nonempty())
            .await
            .expect("ReadHalf must drain KeyUpdate(0) itself when WriteHalf is idle");
        assert_eq!(
            decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read),
            vec![(record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0])]
        );

        wr.write_all(b"post-idle-ku-write").await.unwrap();
        wr.flush().await.unwrap();
        assert_eq!(
            decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read),
            vec![(record::CT_APPLICATION_DATA, b"post-idle-ku-write".to_vec())]
        );

        // 4. WriteHalf parked in `poll_write_vectored` (large payload > MAX_PLAINTEXT_LEN)
        // AND `KeyUpdate(1)` arriving while `WriteHalf` is parked!
        let hdr_slice = vec![0xaa_u8; 64];
        let body_slice = vec![0xbb_u8; 20_000];
        let mut expected_vectored = Vec::with_capacity(hdr_slice.len() + body_slice.len());
        expected_vectored.extend_from_slice(&hdr_slice);
        expected_vectored.extend_from_slice(&body_slice);

        // Allow 16 bytes on first poll_write_vectored so it returns Ready(Ok(16384)),
        // then second poll_write_vectored hits !wire_write_buf.is_empty() and parks!
        ctrl.set_write_budget(16);
        let prev_writes = ctrl.write_pending_count();
        let vectored_task = tokio::spawn(async move {
            let first = std::future::poll_fn(|cx| {
                Pin::new(&mut wr).poll_write_vectored(
                    cx,
                    &[io::IoSlice::new(&hdr_slice), io::IoSlice::new(&body_slice)],
                )
            })
            .await
            .unwrap();
            assert_eq!(first, record::MAX_PLAINTEXT_LEN);
            // Second vectored write parks on Pending inside poll_write_vectored.
            let mut offset = first;
            while offset < expected_vectored.len() {
                let n = std::future::poll_fn(|cx| {
                    Pin::new(&mut wr)
                        .poll_write_vectored(cx, &[io::IoSlice::new(&expected_vectored[offset..])])
                })
                .await
                .unwrap();
                offset += n;
            }
            wr.flush().await.unwrap();
            (wr, expected_vectored)
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("WriteHalf must park inside poll_write_vectored");

        // Now send KeyUpdate(1) + app data while WriteHalf is parked in poll_write_vectored!
        let prev_reads = ctrl.read_poll_count();
        let ku_parked = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let data_parked = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"during-vectored-park", 0)
            .unwrap();
        let mut parked_wire = Vec::new();
        parked_wire.extend_from_slice(&ku_parked);
        parked_wire.extend_from_slice(&data_parked);
        ctrl.push_inbound(&parked_wire);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must process KeyUpdate(1) without overwriting WriteHalf waker");
        assert_eq!(
            in_rx.recv().await.unwrap().1,
            b"during-vectored-park".to_vec()
        );

        ctrl.unblock_writes_only(usize::MAX);
        let (mut wr, expected_vectored) =
            tokio::time::timeout(Duration::from_secs(3), vectored_task)
                .await
                .expect(
                    "poll_write_vectored must not deadlock when KeyUpdate(1) arrives while parked",
                )
                .expect("vectored_task join");

        let recs = decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read);
        assert_eq!(recs.len(), 3);
        // Record 0: coalesced first 16384B under old key.
        assert_eq!(recs[0].0, record::CT_APPLICATION_DATA);
        assert_eq!(recs[0].1, expected_vectored[..record::MAX_PLAINTEXT_LEN]);
        // Record 1: KeyUpdate(0) queued behind record 0 under old key.
        assert_eq!(recs[1], (record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]));
        // Record 2: remainder of vectored write encrypted under UPDATED key!
        assert_eq!(recs[2].0, record::CT_APPLICATION_DATA);
        assert_eq!(recs[2].1, expected_vectored[record::MAX_PLAINTEXT_LEN..]);

        // 5. WriteHalf parked in `poll_shutdown` (both drain_wire_write backpressure AND
        // stream.poll_shutdown backpressure) while ReadHalf::poll_read is active.
        ctrl.set_write_budget(0);
        ctrl.set_shutdown_pending(true);
        let prev_writes = ctrl.write_pending_count();
        let shutdown_task = tokio::spawn(async move {
            wr.shutdown().await.unwrap();
        });
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("WriteHalf must park draining close_notify in poll_shutdown");

        let prev_reads = ctrl.read_poll_count();
        let pre_eof_rec = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"pre-eof", 0)
            .unwrap();
        ctrl.push_inbound(&pre_eof_rec);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must process inbound while poll_shutdown is draining");
        assert_eq!(in_rx.recv().await.unwrap().1, b"pre-eof".to_vec());

        // Drain close_notify, then park in inner stream.poll_shutdown.
        let prev_writes = ctrl.write_pending_count();
        ctrl.unblock_writes_only(usize::MAX);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_write_pending_above(prev_writes),
        )
        .await
        .expect("WriteHalf must park in inner stream.poll_shutdown");

        // Even if KeyUpdate(1) arrives while parked in inner stream.poll_shutdown,
        // ReadHalf must not overwrite write_waker and must not emit post-close_notify records.
        let prev_reads = ctrl.read_poll_count();
        let late_ku = peer_write
            .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
            .unwrap();
        peer_write.update_keys().unwrap();
        let late_app = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, b"late-app", 0)
            .unwrap();
        let mut late_wire = Vec::new();
        late_wire.extend_from_slice(&late_ku);
        late_wire.extend_from_slice(&late_app);
        ctrl.push_inbound(&late_wire);
        tokio::time::timeout(
            Duration::from_secs(3),
            ctrl.wait_read_poll_above(prev_reads + 1),
        )
        .await
        .expect("ReadHalf must read late records without stealing shutdown waker");
        assert_eq!(in_rx.recv().await.unwrap().1, b"late-app".to_vec());

        ctrl.unblock_shutdown_only();
        tokio::time::timeout(Duration::from_secs(3), shutdown_task)
            .await
            .expect("poll_shutdown must not deadlock")
            .expect("shutdown_task join");
        assert_eq!(
            decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read),
            vec![(record::CT_ALERT, vec![1, 0])]
        );

        // Local shutdown does not authenticate the peer's EOF. This mock
        // deliberately closes TCP after a complete app record without an alert.
        ctrl.close_inbound();
        let truncated = tokio::time::timeout(Duration::from_secs(3), rd_task)
            .await
            .expect("rd_task join timeout")
            .expect("rd_task join")
            .expect_err("peer omitted close_notify");
        assert_eq!(truncated.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stealth_stream_split_real_tcp_4mib_backpressure_no_deadlock() {
        const PAYLOAD_LEN: usize = 4 * 1024 * 1024;
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let c2s_secret = Zeroizing::new(vec![0x81_u8; 32]);
        let s2c_secret = Zeroizing::new(vec![0x82_u8; 32]);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (client_tcp, server_tcp) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let client_tcp = client_tcp.expect("client connect");
        let (server_tcp, _) = server_tcp.expect("server accept");

        let client_tls = record::HandshakeIo::new(client_tcp, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, s2c_secret.clone()).unwrap(),
            record::RecordCipher::from_secret(suite, c2s_secret.clone()).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );
        let server_tls = record::HandshakeIo::new(server_tcp, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, c2s_secret).unwrap(),
            record::RecordCipher::from_secret(suite, s2c_secret).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );

        let (mut s_rd, mut s_wr) = tokio::io::split(server_tls);
        let (mut c_rd, mut c_wr) = tokio::io::split(client_tls);

        let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
        let expected_payload = payload.clone();

        let (ping_tx, ping_rx) = tokio::sync::oneshot::channel::<()>();
        let s_rd_task = tokio::spawn(async move {
            let mut ping_tx = Some(ping_tx);
            let mut buf = [0_u8; 128];
            let mut total = 0_usize;
            loop {
                let n = s_rd.read(&mut buf).await?;
                if n == 0 {
                    return Ok::<usize, io::Error>(total);
                }
                total += n;
                if let Some(tx) = ping_tx.take() {
                    let _ = tx.send(());
                }
            }
        });

        let s_wr_task = tokio::spawn(async move {
            s_wr.write_all(&payload).await?;
            s_wr.flush().await?;
            s_wr.shutdown().await?;
            Ok::<(), io::Error>(())
        });

        // Drive server ReadHalf::poll_read while server WriteHalf is experiencing
        // real TCP send-buffer backpressure on the 4 MiB write.
        c_wr.write_all(b"ping-1").await.unwrap();
        c_wr.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), ping_rx)
            .await
            .expect("server read ping-1")
            .expect("ping_rx");

        let c_wr_task = tokio::spawn(async move {
            for idx in 0..8_u8 {
                c_wr.write_all(&[b'p', idx]).await?;
                c_wr.flush().await?;
            }
            c_wr.shutdown().await?;
            Ok::<(), io::Error>(())
        });

        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        tokio::time::timeout(Duration::from_secs(10), c_rd.read_to_end(&mut received))
            .await
            .expect("client read_to_end must complete without server write deadlock")
            .expect("client read_to_end ok");
        assert_eq!(received, expected_payload);

        tokio::time::timeout(Duration::from_secs(5), s_wr_task)
            .await
            .expect("s_wr_task timeout")
            .expect("s_wr_task join")
            .expect("s_wr_task ok");
        tokio::time::timeout(Duration::from_secs(5), c_wr_task)
            .await
            .expect("c_wr_task timeout")
            .expect("c_wr_task join")
            .expect("c_wr_task ok");
        let server_read_bytes = tokio::time::timeout(Duration::from_secs(5), s_rd_task)
            .await
            .expect("s_rd_task timeout")
            .expect("s_rd_task join")
            .expect("s_rd_task ok");
        assert_eq!(server_read_bytes, 6 + 16);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r1_server_finished_post_handshake_alerts_use_server_app_secret() {
        #[derive(Clone, Copy)]
        enum BadClientFinishedCase {
            VerifyDataMismatch,
            UnexpectedMessageType,
        }

        for initial_nst_lens in [vec![], vec![192_usize]] {
            for case in [
                BadClientFinishedCase::VerifyDataMismatch,
                BadClientFinishedCase::UnexpectedMessageType,
            ] {
                let mut rng = rand::rngs::OsRng;
                let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
                let server_pub = server_priv.public_key().expect("pub");
                let short_id = ShortId::generate(&mut rng);
                let cert = generate_self_signed_ed25519_cert("r1.test").expect("cert");
                let signing_key = test_signing_key(&cert.key_der);

                let (mut client_io, mut server_io) = tokio::io::duplex(65_536);

                let profile = FallbackProfile {
                    cipher_suite: Some(key_schedule::CipherSuite::TlsAes128GcmSha256),
                    key_share_group: Some(client_hello::GROUP_X25519),
                    sh_ext_order: vec![
                        client_hello::EXT_SUPPORTED_VERSIONS,
                        client_hello::EXT_KEY_SHARE,
                    ],
                    sent_ccs: true,
                    initial_flight_nst_lens: initial_nst_lens.clone(),
                    ..FallbackProfile::default()
                };
                let provider = ServerCertProvider::PinnedSelfSigned {
                    certs: vec![cert.cert_der.clone()],
                    signing_key,
                    profile,
                };

                let srv = tokio::spawn(async move {
                    let outcome = read_client_hello_from_stream(&mut server_io)
                        .await
                        .expect("read ch");
                    let parsed = outcome.parsed.expect("parsed ch");
                    let ecdhe = server_priv
                        .agree(&parsed.auth_x25519_pub.expect("x25519"))
                        .expect("agree");
                    let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                    let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                    let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                    let _ = open_session_id(
                        &auth_key,
                        &nonce,
                        &parsed.session_id,
                        &parsed.aad_zeroed_sid,
                    )
                    .expect("open sid");
                    accept_stealth_tls(
                        server_io,
                        &parsed,
                        outcome.trailing_wire,
                        &auth_key,
                        &provider,
                    )
                    .await
                });

                let unix_now = 1_750_000_000_u64;
                let built = build_client_hello(
                    &mut rng,
                    FingerprintProfile::Chrome,
                    "r1.test",
                    Some(StealthAuthInput {
                        server_public_key: server_pub,
                        short_id,
                        unix_now,
                    }),
                    true,
                )
                .expect("build ch");
                client_io
                    .write_all(&built.wire_record)
                    .await
                    .expect("write ch");
                client_io.flush().await.expect("flush ch");

                // Read ServerHello record.
                let mut hdr = [0_u8; 5];
                client_io.read_exact(&mut hdr).await.expect("sh hdr");
                assert_eq!(hdr[0], record::CT_HANDSHAKE);
                assert_eq!(&hdr[1..3], &[0x03, 0x03]);
                let sh_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut sh_raw = vec![0_u8; sh_len];
                client_io.read_exact(&mut sh_raw).await.expect("sh body");
                let sh = handshake_client::parse_server_hello(&sh_raw[4..]).expect("parse sh");
                let suite = sh.cipher_suite;

                let (group, server_share) = sh.server_key_share.expect("server key share");
                assert_eq!(group, client_hello::GROUP_X25519);
                let peer_x: [u8; 32] = server_share.as_slice().try_into().expect("x25519 share");
                let shared_secret =
                    auth::x25519_agree(&built.keys.x25519_priv, &peer_x).expect("x25519 agree");
                let mut transcript = key_schedule::Transcript::new(suite);
                transcript.update(&built.handshake_msg);
                transcript.update(&sh_raw);
                let hs_secrets = key_schedule::HandshakeSecrets::derive(
                    suite,
                    &*shared_secret,
                    &transcript.current_hash(),
                )
                .expect("hs secrets");

                let mut server_hs_cipher =
                    record::RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
                        .expect("server_hs_cipher");
                let mut client_hs_cipher =
                    record::RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())
                        .expect("client_hs_cipher");

                // Read CCS + Encrypted Server Flight through ServerFinished.
                let mut hs_buf = Vec::new();
                let mut saw_server_finished = false;
                while !saw_server_finished {
                    let mut rh = [0_u8; 5];
                    client_io.read_exact(&mut rh).await.expect("flight hdr");
                    let rlen = usize::from(u16::from_be_bytes([rh[3], rh[4]]));
                    let mut rbody = vec![0_u8; rlen];
                    client_io.read_exact(&mut rbody).await.expect("flight body");
                    if rh[0] == record::CT_CHANGE_CIPHER_SPEC {
                        continue;
                    }
                    assert_eq!(rh[0], record::CT_APPLICATION_DATA);
                    let (inner_ct, pt) = server_hs_cipher
                        .decrypt_record(rh, &mut rbody)
                        .expect("decrypt server hs flight");
                    assert_eq!(inner_ct, record::CT_HANDSHAKE);
                    hs_buf.extend_from_slice(&pt);
                    while hs_buf.len() >= 4 {
                        let mlen = ((usize::from(hs_buf[1])) << 16)
                            | ((usize::from(hs_buf[2])) << 8)
                            | usize::from(hs_buf[3]);
                        if hs_buf.len() < 4 + mlen {
                            break;
                        }
                        let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                        transcript.update(&msg);
                        if msg[0] == 0x14 {
                            saw_server_finished = true;
                        }
                    }
                }

                let app_secrets = hs_secrets
                    .derive_application(&transcript.current_hash())
                    .expect("app secrets");
                let mut server_app_cipher =
                    record::RecordCipher::from_secret(suite, app_secrets.server_app_secret)
                        .expect("server_app_cipher");

                // Drain any coalesced initial-flight NST records using server_app_cipher
                // so `server_app_cipher.seq` stays synchronized with the server.
                for &expected_ct_len in &initial_nst_lens {
                    let mut nst_hdr = [0_u8; 5];
                    client_io
                        .read_exact(&mut nst_hdr)
                        .await
                        .expect("initial nst hdr");
                    let nst_len = usize::from(u16::from_be_bytes([nst_hdr[3], nst_hdr[4]]));
                    assert_eq!(nst_len, expected_ct_len);
                    let mut nst_body = vec![0_u8; nst_len];
                    client_io
                        .read_exact(&mut nst_body)
                        .await
                        .expect("initial nst body");
                    let (inner_ct, pt) = server_app_cipher
                        .decrypt_record(nst_hdr, &mut nst_body)
                        .expect("decrypt initial-flight NST with server_app_secret");
                    assert_eq!(inner_ct, record::CT_HANDSHAKE);
                    assert_eq!(pt[0], 0x04);
                }

                // Send bad ClientFinished (or unexpected handshake msg) under client_hs_cipher.
                let bad_hs_msg = match case {
                    BadClientFinishedCase::VerifyDataMismatch => {
                        let mut vd = key_schedule::compute_finished_verify_data(
                            suite,
                            &hs_secrets.client_hs_secret,
                            &transcript.current_hash(),
                        )
                        .expect("cf vd");
                        vd[0] ^= 0x01;
                        wrap_hs_msg(0x14, &vd)
                    }
                    BadClientFinishedCase::UnexpectedMessageType => {
                        wrap_hs_msg(0x08, &[0x00, 0x00])
                    }
                };
                let bad_rec = client_hs_cipher
                    .encrypt_record(record::CT_HANDSHAKE, &bad_hs_msg, 0)
                    .expect("encrypt bad cf");
                client_io.write_all(&bad_rec).await.expect("write bad cf");
                client_io.flush().await.expect("flush bad cf");

                // Server must emit an encrypted fatal Alert under server_application_traffic_secret_0.
                let mut alert_hdr = [0_u8; 5];
                client_io
                    .read_exact(&mut alert_hdr)
                    .await
                    .expect("alert hdr");
                assert_eq!(alert_hdr[0], record::CT_APPLICATION_DATA);
                assert_eq!(&alert_hdr[1..3], &[0x03, 0x03]);
                let alert_len = usize::from(u16::from_be_bytes([alert_hdr[3], alert_hdr[4]]));
                let mut alert_body = vec![0_u8; alert_len];
                client_io
                    .read_exact(&mut alert_body)
                    .await
                    .expect("alert body");

                // Confirm decrypting with server_hs_cipher fails (bad_record_mac).
                let mut hs_attempt = alert_body.clone();
                assert!(
                    server_hs_cipher
                        .decrypt_record(alert_hdr, &mut hs_attempt)
                        .is_err(),
                    "post-ServerFinished alert must NOT be encrypted under server_hs_secret"
                );

                // Confirm decrypting with server_app_cipher (at seq 0 or 1) succeeds cleanly!
                let (alert_type, alert_payload) = server_app_cipher
                    .decrypt_record(alert_hdr, &mut alert_body)
                    .expect("post-ServerFinished alert MUST decrypt under server_application_traffic_secret_0");
                assert_eq!(alert_type, record::CT_ALERT);
                let expected_desc = match case {
                    BadClientFinishedCase::VerifyDataMismatch => 51_u8,
                    BadClientFinishedCase::UnexpectedMessageType => 10_u8,
                };
                assert_eq!(alert_payload, vec![2_u8, expected_desc]);
                let srv_res = srv.await.expect("srv join");
                assert!(srv_res.is_err());
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r4_4a_strict_legacy_record_version_0303_enforcement() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let bad_versions = [
            [0x03, 0x00],
            [0x03, 0x01],
            [0x03, 0x02],
            [0x03, 0x04],
            [0x00, 0x00],
        ];

        // 1. RecordCipher::decrypt_record_with_alert rejects all non-0x0303 versions.
        let secret = Zeroizing::new(vec![0x33_u8; 32]);
        let mut enc = record::RecordCipher::from_secret(suite, secret.clone()).unwrap();
        let mut dec = record::RecordCipher::from_secret(suite, secret.clone()).unwrap();
        let valid_rec = enc
            .encrypt_record(record::CT_APPLICATION_DATA, b"hello", 0)
            .unwrap();
        for bad_ver in bad_versions {
            let hdr = [
                valid_rec[0],
                bad_ver[0],
                bad_ver[1],
                valid_rec[3],
                valid_rec[4],
            ];
            let mut ct = valid_rec[5..].to_vec();
            let err = dec
                .decrypt_record_with_alert(hdr, &mut ct)
                .expect_err("non-0x0303 must fail");
            assert_eq!(err.0, record::TlsAlert::ProtocolVersion);
        }
        // Valid 0x0303 record still decrypts cleanly (seq was not incremented on rejected calls).
        let (ct, pt) = dec
            .decrypt_record_with_alert(
                [
                    valid_rec[0],
                    valid_rec[1],
                    valid_rec[2],
                    valid_rec[3],
                    valid_rec[4],
                ],
                &mut valid_rec[5..].to_vec(),
            )
            .expect("valid 0x0303 must decrypt");
        assert_eq!(
            (ct, pt.as_slice()),
            (record::CT_APPLICATION_DATA, b"hello".as_slice())
        );

        // 2. HandshakeIo::read_record rejects non-0x0303 on plaintext/CCS/Alert/encrypted records
        //    and emits ProtocolVersion(70).
        for bad_ver in bad_versions {
            let (mut peer, local) = tokio::io::duplex(4096);
            let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
            let mut bad_rec = vec![
                record::CT_HANDSHAKE,
                bad_ver[0],
                bad_ver[1],
                0x00,
                0x04,
                2,
                0,
                0,
                0,
            ];
            peer.write_all(&bad_rec).await.unwrap();
            peer.flush().await.unwrap();
            let err = io.read_record().await.expect_err("bad ver plaintext");
            assert!(err.to_string().contains("legacy_record_version"));
            let mut alert = [0_u8; 7];
            peer.read_exact(&mut alert).await.unwrap();
            assert_eq!(alert, [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 70]);

            // Encrypted record with bad version emits encrypted ProtocolVersion(70) alert.
            let (mut peer2, local2) = tokio::io::duplex(4096);
            let mut io2 = record::HandshakeIo::new(local2, bytes::BytesMut::new());
            let r_sec = Zeroizing::new(vec![0x11_u8; 32]);
            let w_sec = Zeroizing::new(vec![0x22_u8; 32]);
            io2.set_read_cipher(record::RecordCipher::from_secret(suite, r_sec).unwrap());
            io2.set_write_cipher(record::RecordCipher::from_secret(suite, w_sec.clone()).unwrap());
            io2.enable_encrypted_alerts();
            bad_rec[0] = record::CT_APPLICATION_DATA;
            peer2.write_all(&bad_rec).await.unwrap();
            peer2.flush().await.unwrap();
            assert!(io2.read_record().await.is_err());
            let mut peer_read = record::RecordCipher::from_secret(suite, w_sec).unwrap();
            let mut ahdr = [0_u8; 5];
            peer2.read_exact(&mut ahdr).await.unwrap();
            let alen = usize::from(u16::from_be_bytes([ahdr[3], ahdr[4]]));
            let mut abody = vec![0_u8; alen];
            peer2.read_exact(&mut abody).await.unwrap();
            let alert = peer_read.decrypt_record(ahdr, &mut abody).unwrap();
            assert_eq!(alert, (record::CT_ALERT, vec![2, 70]));
        }

        // 3. StealthStream::poll_read rejects non-0x0303 (both 0x0301 and 0x0304, CT_APPLICATION_DATA and CCS).
        for (outer_ct, bad_ver) in [
            (record::CT_APPLICATION_DATA, [0x03, 0x01]),
            (record::CT_APPLICATION_DATA, [0x03, 0x04]),
            (record::CT_CHANGE_CIPHER_SPEC, [0x03, 0x01]),
        ] {
            let (mut peer, local) = tokio::io::duplex(4096);
            let s_in = Zeroizing::new(vec![0x44_u8; 32]);
            let s_out = Zeroizing::new(vec![0x55_u8; 32]);
            let mut tls = record::HandshakeIo::new(local, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, s_in).unwrap(),
                record::RecordCipher::from_secret(suite, s_out.clone()).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            peer.write_all(&[outer_ct, bad_ver[0], bad_ver[1], 0x00, 0x01, 0x01])
                .await
                .unwrap();
            peer.flush().await.unwrap();
            let mut buf = [0_u8; 8];
            let io_err = tls.read(&mut buf).await.expect_err("must fail poll_read");
            assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
            let mut peer_read = record::RecordCipher::from_secret(suite, s_out).unwrap();
            let mut ahdr = [0_u8; 5];
            peer.read_exact(&mut ahdr).await.unwrap();
            let alen = usize::from(u16::from_be_bytes([ahdr[3], ahdr[4]]));
            let mut abody = vec![0_u8; alen];
            peer.read_exact(&mut abody).await.unwrap();
            let alert = peer_read.decrypt_record(ahdr, &mut abody).unwrap();
            assert_eq!(alert, (record::CT_ALERT, vec![2, 70]));
        }

        // 4. connect_stealth_tls rejects ServerHello with 0x0301 and emits ProtocolVersion(70).
        let mut rng = rand::rngs::OsRng;
        let server_pub = StealthPrivateKey::generate(&mut rng)
            .unwrap()
            .public_key()
            .unwrap();
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            let outcome = read_client_hello_from_stream(&mut server_io)
                .await
                .expect("read ch");
            assert!(outcome.parsed.is_some());
            // Send ServerHello record with invalid 0x0301 record version.
            server_io
                .write_all(&[record::CT_HANDSHAKE, 0x03, 0x01, 0x00, 0x04, 2, 0, 0, 0])
                .await
                .unwrap();
            server_io.flush().await.unwrap();
            let mut alert = [0_u8; 7];
            server_io.read_exact(&mut alert).await.unwrap();
            alert
        });
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "ver.test".to_owned(),
            server_public_key: server_pub,
            short_id: ShortId::generate(&mut rng),
            verify_mode: CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: Some(1_750_000_000),
        };
        assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
        assert_eq!(
            srv.await.unwrap(),
            [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 70]
        );
    }

    #[test]
    fn r4_3_chrome_155_trust_anchors_mldsa_and_hrr_preservation() {
        let mut rng = rand::rngs::OsRng;
        let mut seen_grease_sig = Vec::new();
        for _ in 0..8 {
            let built = build_client_hello(
                &mut rng,
                FingerprintProfile::Chrome,
                "www.example.com",
                None,
                true,
            )
            .expect("chrome 155 ch");
            let parsed = parse_client_hello_handshake(&built.handshake_msg).expect("parse ch");
            assert_eq!(parsed.signature_algorithms.len(), 12);
            let g = parsed.signature_algorithms[0];
            assert_eq!((g >> 8) as u8, (g & 0xff) as u8);
            assert_eq!(g & 0x0f, 0x0a);
            seen_grease_sig.push(g);
            assert_eq!(
                &parsed.signature_algorithms[1..],
                &[
                    0x0904, 0x0905, 0x0906, // MLDSA44, MLDSA65, MLDSA87
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
                ]
            );
            assert!(!parsed.signature_algorithms.contains(&0x0807));

            let exts = extract_client_hello_extensions(&built.handshake_msg);
            let (_, trust_anchors) = exts
                .iter()
                .find(|(t, _)| *t == client_hello::EXT_TRUST_ANCHORS)
                .expect("0xca34 trust_anchors present");
            assert_eq!(trust_anchors.len(), 186);
            assert_eq!(&trust_anchors[..2], &[0x00, 0xb8]);
            // Verify first and last entries match utls chrome155_clienthello.hex.
            assert_eq!(&trust_anchors[2..8], &[0x05, 0x82, 0xdf, 0x13, 0x02, 0x01]);
            assert_eq!(
                &trust_anchors[trust_anchors.len() - 5..],
                &[0x04, 0xd6, 0x79, 0x09, 0x0f]
            );

            // Count all 28 non-empty trust anchor IDs.
            let mut pos = 2_usize;
            let mut count = 0_usize;
            while pos < trust_anchors.len() {
                let id_len = usize::from(trust_anchors[pos]);
                assert!(id_len > 0);
                pos += 1 + id_len;
                count += 1;
            }
            assert_eq!(pos, trust_anchors.len());
            assert_eq!(count, 28);

            // HRR ClientHello2 must preserve 0xca34 and 0x000d verbatim.
            let ch2 = handshake_client::build_hrr_client_hello2(
                &built.handshake_msg,
                Some(client_hello::GROUP_SECP256R1),
                None,
            )
            .expect("hrr ch2");
            let exts2 = extract_client_hello_extensions(&ch2.handshake_msg);
            let (_, ta2) = exts2
                .iter()
                .find(|(t, _)| *t == client_hello::EXT_TRUST_ANCHORS)
                .expect("0xca34 preserved in HRR CH2");
            assert_eq!(ta2, trust_anchors);
            let parsed2 = parse_client_hello_handshake(&ch2.handshake_msg).expect("parse ch2");
            assert_eq!(parsed2.signature_algorithms, parsed.signature_algorithms);
        }
        // Independent random GREASE slot must not hardcode a single value across 8 runs.
        assert!(
            seen_grease_sig.iter().any(|&v| v != seen_grease_sig[0]),
            "expected varied GREASE sig_alg values, got {seen_grease_sig:?}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r4_3_compressed_certificate_zlib_brotli_zstd_and_hardening() {
        use std::io::Write as _;

        #[derive(Clone, Copy)]
        enum CompCase {
            FirefoxValidZlib,
            FirefoxValidBrotli,
            FirefoxValidZstd,
            ChromeRejectsZlib,
            ChromeRejectsZstd,
            FirefoxRejectsTrailingZlib,
            FirefoxRejectsTrailingBrotli,
            FirefoxRejectsTrailingZstd,
            FirefoxRejectsZstdBomb,
            FirefoxRejectsZlibBomb,
            FirefoxRejectsZstdHugeWindow,
        }

        for case in [
            CompCase::FirefoxValidZlib,
            CompCase::FirefoxValidBrotli,
            CompCase::FirefoxValidZstd,
            CompCase::ChromeRejectsZlib,
            CompCase::ChromeRejectsZstd,
            CompCase::FirefoxRejectsTrailingZlib,
            CompCase::FirefoxRejectsTrailingBrotli,
            CompCase::FirefoxRejectsTrailingZstd,
            CompCase::FirefoxRejectsZstdBomb,
            CompCase::FirefoxRejectsZlibBomb,
            CompCase::FirefoxRejectsZstdHugeWindow,
        ] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("comp-r43.test").expect("cert");
            let pin = CertSha256(cert.cert_sha256);
            let signing_key = test_signing_key(&cert.key_der);

            let profile = match case {
                CompCase::ChromeRejectsZlib | CompCase::ChromeRejectsZstd => {
                    FingerprintProfile::Chrome
                }
                _ => FingerprintProfile::Firefox,
            };
            let expect_ok = matches!(
                case,
                CompCase::FirefoxValidZlib
                    | CompCase::FirefoxValidBrotli
                    | CompCase::FirefoxValidZstd
            );

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);

                let cert_body = build_certificate_body(&[cert.cert_der.as_ref()]);
                let zlib_encode = |data: &[u8]| -> Vec<u8> {
                    let mut e =
                        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                    e.write_all(data).unwrap();
                    e.finish().unwrap()
                };
                let zstd_encode_window = |data: &[u8], window_log: u32| -> Vec<u8> {
                    let mut cctx = zstd::zstd_safe::CCtx::create();
                    cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(window_log))
                        .unwrap();
                    let mut enc = zstd::stream::write::Encoder::with_context(Vec::new(), &mut cctx);
                    enc.write_all(data).unwrap();
                    enc.finish().unwrap()
                };

                let (alg, uncomp_len, comp_payload): (u16, usize, Vec<u8>) = match case {
                    CompCase::FirefoxValidZlib | CompCase::ChromeRejectsZlib => {
                        (0x0001, cert_body.len(), zlib_encode(&cert_body))
                    }
                    CompCase::FirefoxValidBrotli => (
                        0x0002,
                        cert_body.len(),
                        encode_brotli_uncompressed(&cert_body),
                    ),
                    CompCase::FirefoxValidZstd | CompCase::ChromeRejectsZstd => (
                        0x0003,
                        cert_body.len(),
                        zstd::encode_all(cert_body.as_slice(), 3).unwrap(),
                    ),
                    CompCase::FirefoxRejectsTrailingZlib => {
                        let mut p = zlib_encode(&cert_body);
                        p.extend_from_slice(&[0xde, 0xad]);
                        (0x0001, cert_body.len(), p)
                    }
                    CompCase::FirefoxRejectsTrailingBrotli => {
                        let mut p = encode_brotli_uncompressed(&cert_body);
                        p.extend_from_slice(&[0xde, 0xad]);
                        (0x0002, cert_body.len(), p)
                    }
                    CompCase::FirefoxRejectsTrailingZstd => {
                        let mut p = zstd::encode_all(cert_body.as_slice(), 3).unwrap();
                        p.extend_from_slice(&[0xde, 0xad]);
                        (0x0003, cert_body.len(), p)
                    }
                    CompCase::FirefoxRejectsZstdBomb => (
                        0x0003,
                        10,
                        zstd::encode_all(cert_body.as_slice(), 3).unwrap(),
                    ),
                    CompCase::FirefoxRejectsZlibBomb => (0x0001, 10, zlib_encode(&cert_body)),
                    CompCase::FirefoxRejectsZstdHugeWindow => {
                        // Craft a valid zstd frame with WindowLog=20 (> WindowLogMax(18)).
                        let big = vec![0x41_u8; 4096];
                        let p = zstd_encode_window(&big, 20);
                        (0x0003, big.len(), p)
                    }
                };
                let mut comp_cert_body = Vec::new();
                comp_cert_body.extend_from_slice(&alg.to_be_bytes());
                comp_cert_body.push(((uncomp_len >> 16) & 0xff) as u8);
                comp_cert_body.push(((uncomp_len >> 8) & 0xff) as u8);
                comp_cert_body.push((uncomp_len & 0xff) as u8);
                comp_cert_body.push(((comp_payload.len() >> 16) & 0xff) as u8);
                comp_cert_body.push(((comp_payload.len() >> 8) & 0xff) as u8);
                comp_cert_body.push((comp_payload.len() & 0xff) as u8);
                comp_cert_body.extend_from_slice(&comp_payload);
                let comp_cert_msg = wrap_hs_msg(0x19, &comp_cert_body);
                tr.update(&comp_cert_msg);

                let pre_cv = tr.current_hash();
                let signer = signing_key
                    .choose_scheme(&[rustls::SignatureScheme::ED25519])
                    .unwrap();
                let sig = signer
                    .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                    .unwrap();
                let mut cert_verify_body = vec![0x08, 0x07];
                cert_verify_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cert_verify_body.extend_from_slice(&sig);
                let cert_verify_msg = wrap_hs_msg(0x0f, &cert_verify_body);
                tr.update(&cert_verify_msg);

                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let finished_msg = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&finished_msg);
                let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&comp_cert_msg);
                flight.extend_from_slice(&cert_verify_msg);
                flight.extend_from_slice(&finished_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                if expect_ok {
                    let (cf_t, _) = io.read_record().await.expect("read cf");
                    assert_eq!(cf_t, record::CT_HANDSHAKE);
                    let mut tls = io.into_stream(
                        record::RecordCipher::from_secret(suite, app_sec.client_app_secret)
                            .unwrap(),
                        record::RecordCipher::from_secret(suite, app_sec.server_app_secret)
                            .unwrap(),
                        b"h2".to_vec(),
                        app_sec.exporter_master_secret,
                        suite,
                    );
                    let mut buf = [0_u8; 4];
                    tls.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"r43!");
                    Ok(())
                } else {
                    Err(io.read_record().await.unwrap_err())
                }
            });

            let cfg = StealthClientConfig {
                profile,
                sni: "comp-r43.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            let res = connect_stealth_tls(client_io, &cfg).await;
            if expect_ok {
                let mut tls = res.expect("valid Firefox CompressedCertificate must succeed");
                tls.write_all(b"r43!").await.unwrap();
                tls.flush().await.unwrap();
                assert!(srv.await.unwrap().is_ok());
            } else {
                assert!(res.is_err());
                let expected_alert = match case {
                    CompCase::ChromeRejectsZlib | CompCase::ChromeRejectsZstd => "47",
                    CompCase::FirefoxRejectsTrailingZlib
                    | CompCase::FirefoxRejectsTrailingBrotli
                    | CompCase::FirefoxRejectsTrailingZstd
                    | CompCase::FirefoxRejectsZstdBomb
                    | CompCase::FirefoxRejectsZlibBomb
                    | CompCase::FirefoxRejectsZstdHugeWindow => "42",
                    CompCase::FirefoxValidZlib
                    | CompCase::FirefoxValidBrotli
                    | CompCase::FirefoxValidZstd => unreachable!(),
                };
                let srv_err = srv.await.unwrap().expect_err("expected fatal TLS alert");
                assert!(
                    srv_err.to_string().contains(expected_alert),
                    "expected TLS alert ({expected_alert}), got {srv_err}"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r2_zero_nst_decoy_completes_all_rtt_samples_and_resolved_addr_helpers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (close_tx, close_rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(async move {
            let mut hold_tasks = tokio::task::JoinSet::new();
            for idx in 0..3 {
                let (sock, _) = listener.accept().await.expect("accept");
                let mut sig_rx = close_rx.clone();
                hold_tasks.spawn(async move {
                    // Simulate 30ms remote CH->SH RTT and 0 NSTs while keeping conn 0 open.
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    if idx == 0 {
                        let (rd, wr) = tokio::io::split(sock);
                        let srv_handle = tokio::spawn(async move {
                            let joined = tokio::io::join(rd, wr);
                            run_custom_tls13_mock_server(
                                joined,
                                MockTls13ServerOpts {
                                    sh_ext_order: &[
                                        client_hello::EXT_SUPPORTED_VERSIONS,
                                        client_hello::EXT_KEY_SHARE,
                                    ],
                                    send_ccs: true,
                                    initial_nst_ct_lens: &[],
                                    post_nst_ct_lens: &[],
                                    post_nst_delay: None,
                                    send_close_notify: false,
                                    inject_post_hs_ccs: false,
                                    hold_open_after: true,
                                },
                            )
                            .await;
                        });
                        let _ = sig_rx.wait_for(|&closed| closed).await;
                        srv_handle.abort();
                        let _ = srv_handle.await;
                    } else {
                        run_custom_tls13_mock_server(
                            sock,
                            MockTls13ServerOpts {
                                sh_ext_order: &[
                                    client_hello::EXT_SUPPORTED_VERSIONS,
                                    client_hello::EXT_KEY_SHARE,
                                ],
                                send_ccs: true,
                                initial_nst_ct_lens: &[],
                                post_nst_ct_lens: &[],
                                post_nst_delay: None,
                                send_close_notify: false,
                                inject_post_hs_ccs: false,
                                hold_open_after: false,
                            },
                        )
                        .await;
                    }
                });
            }
            while hold_tasks.join_next().await.is_some() {}
        });

        let opts = FallbackProbeOptions {
            proxy_protocol: ProxyProtocolVersion::Disabled,
            rtt_sample_count: 3,
        };
        // probe_timeout = 4100ms: probe_once spends ~4030ms waiting on 0-NST 4s window,
        // leaving < 70ms of the primary budget. Independent RTT budget must still
        // collect all 3 samples!
        let profile = probe_fallback_profile_with_resolved_addr(
            "ignored.invalid:443",
            Some(addr),
            "mock.test",
            Duration::from_millis(4100),
            opts,
        )
        .await
        .expect("0-NST decoy must still collect 3 RTT samples");
        let _ = close_tx.send(true);
        srv.await.expect("srv join");

        assert_eq!(profile.rtt_samples.len(), 3);
        let median = profile.rtt_median.expect("rtt_median");
        assert!(
            median >= Duration::from_millis(25),
            "expected connect+CH->SH RTT >= 25ms, got {median:?}"
        );

        // Verify relay_to_fallback_with_resolved_addr routes to `resolved_addr` directly.
        let fb_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fb");
        let fb_addr = fb_listener.local_addr().expect("fb addr");
        let fb_srv = tokio::spawn(async move {
            let (mut s, _) = fb_listener.accept().await.expect("accept fb");
            let mut got = [0_u8; 4];
            s.read_exact(&mut got).await.expect("read prefix");
            s.write_all(b"PONG").await.expect("write pong");
            let _ = s.shutdown().await;
            got
        });
        let (mut c_app, c_relay) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            relay_to_fallback_with_resolved_addr(
                c_relay,
                b"PING",
                "unresolvable.invalid:443",
                Some(fb_addr),
                Duration::from_secs(2),
                FallbackRelayOptions::default(),
            )
            .await
        });
        c_app.shutdown().await.expect("c shutdown");
        let mut pong = Vec::new();
        c_app.read_to_end(&mut pong).await.expect("read pong");
        assert_eq!(&pong, b"PONG");
        let stats = relay.await.expect("relay join").expect("relay ok");
        assert_eq!(stats.c2u_bytes, 4);
        assert_eq!(stats.u2c_bytes, 4);
        assert_eq!(&fb_srv.await.expect("fb join"), b"PING");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r4_2_mss_split_initial_flight_nst_and_cancellation_safe_read_record() {
        // 1. HandshakeIo::read_record is cancellation-safe across tokio::time::timeout.
        let (mut peer, local) = tokio::io::duplex(4096);
        let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
        // Write 5-byte header + 2 of 4 body bytes.
        peer.write_all(&[record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x04, 0x08, 0x00])
            .await
            .unwrap();
        peer.flush().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), io.read_record())
                .await
                .is_err(),
            "incomplete record must time out"
        );
        // Remaining 2 body bytes arrive; subsequent read_record must return the full 4B payload.
        peer.write_all(&[0x00, 0x00]).await.unwrap();
        peer.flush().await.unwrap();
        let (ct, body) = io
            .read_record()
            .await
            .expect("reassembled record after timeout");
        assert_eq!(ct, record::CT_HANDSHAKE);
        assert_eq!(body, vec![0x08, 0x00, 0x00, 0x00]);

        // 2. MSS-split initial-flight NST (delayed after ServerFinished AND split between header & body).
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let outcome = read_client_hello_from_stream(&mut sock).await.expect("ch");
            let ch = outcome.parsed.expect("parsed ch");
            let mut io = record::HandshakeIo::new(sock, outcome.trailing_wire);
            let (_, cli_x) = ch
                .key_shares
                .iter()
                .find(|(g, _)| *g == client_hello::GROUP_X25519)
                .expect("x25519");
            let srv_k =
                aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519).unwrap();
            let srv_p = srv_k.compute_public_key().unwrap();
            let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let sh_exts = {
                let mut e = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                e.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                e.extend_from_slice(&32_u16.to_be_bytes());
                e.extend_from_slice(srv_p.as_ref());
                e
            };
            let mut sh_body = vec![0x03, 0x03];
            sh_body.extend_from_slice(&[0x33_u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&ch.session_id);
            sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);
            let sh_hs = wrap_hs_msg(0x02, &sh_body);

            let mut tr = key_schedule::Transcript::new(suite);
            tr.update(&ch.handshake_msg);
            tr.update(&sh_hs);
            let hs_sec =
                key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash()).unwrap();
            let mut w_hs =
                record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap();
            io.set_read_cipher(
                record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone()).unwrap(),
            );

            let cert = generate_self_signed_ed25519_cert("mss-nst.test").unwrap();
            let sk = test_signing_key(&cert.key_der);
            let ee = vec![
                0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
            ];
            let cert_hs = wrap_hs_msg(0x0b, &build_certificate_body(&[cert.cert_der.as_ref()]));
            tr.update(&ee);
            tr.update(&cert_hs);
            let pre_cv = tr.current_hash();
            let sig = sk
                .choose_scheme(&[rustls::SignatureScheme::ED25519])
                .unwrap()
                .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                .unwrap();
            let mut cv_body = vec![0x08, 0x07];
            cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            cv_body.extend_from_slice(&sig);
            let cv_hs = wrap_hs_msg(0x0f, &cv_body);
            tr.update(&cv_hs);
            let sf_vd = key_schedule::compute_finished_verify_data(
                suite,
                &hs_sec.server_hs_secret,
                &tr.current_hash(),
            )
            .unwrap();
            let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
            tr.update(&server_finished_hs);
            let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();
            let mut w_app =
                record::RecordCipher::from_secret(suite, app_sec.server_app_secret).unwrap();

            let mut flight = Vec::new();
            flight.extend_from_slice(&ee);
            flight.extend_from_slice(&cert_hs);
            flight.extend_from_slice(&cv_hs);
            flight.extend_from_slice(&server_finished_hs);
            let mut w1 = record::HandshakeIo::<tokio::net::TcpStream>::encode_plaintext_records(
                record::CT_HANDSHAKE,
                &sh_hs,
            );
            w1.extend_from_slice(&record::FAKE_CCS_RECORD);
            w1.extend_from_slice(
                &w_hs
                    .encrypt_record(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap(),
            );
            // Write #1: ServerHello..ServerFinished ONLY (empty read_buf on client right after SF).
            io.write_raw_all(&w1).await.unwrap();

            // Delayed MSS segment #1: 5B header of initial-flight NST (192B ciphertext).
            tokio::time::sleep(Duration::from_millis(25)).await;
            let nst_msg = wrap_hs_msg(0x04, &[0xaa_u8; 192 - 17 - 4]);
            let nst_rec = w_app
                .encrypt_record(record::CT_HANDSHAKE, &nst_msg, 0)
                .unwrap();
            io.write_raw_all(&nst_rec[..5]).await.unwrap();

            // Delayed MSS segment #2: NST body.
            tokio::time::sleep(Duration::from_millis(15)).await;
            io.write_raw_all(&nst_rec[5..]).await.unwrap();

            // Read ClientFinished and close cleanly (0 post-handshake NSTs).
            let (cf_t, _) = io.read_record().await.expect("cf");
            assert_eq!(cf_t, record::CT_HANDSHAKE);
            let cn = w_app.encrypt_record(record::CT_ALERT, &[1, 0], 0).unwrap();
            let _ = io.write_raw_all(&cn).await;
        });

        let profile =
            probe_fallback_profile(&addr.to_string(), "mss-nst.test", Duration::from_secs(4))
                .await
                .expect("mss-split initial NST probe");
        srv.await.expect("srv join");
        assert_eq!(profile.initial_flight_nst_lens, vec![192]);
        assert_eq!(profile.post_handshake_nst_lens, [] as [usize; 0]);
    }

    fn test_der_ext(oid_body: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&reality_cert::der_tlv(0x06, oid_body));
        if critical {
            ext.extend_from_slice(&[0x01, 0x01, 0xff]);
        }
        ext.extend_from_slice(&reality_cert::der_tlv(0x04, value_der));
        reality_cert::der_tlv(0x30, &ext)
    }

    fn test_der_cn(cn: &str) -> Vec<u8> {
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&reality_cert::der_tlv(0x0c, cn.as_bytes()));
        let seq = reality_cert::der_tlv(0x30, &atv);
        let attributes = reality_cert::der_tlv(0x31, &seq);
        reality_cert::der_tlv(0x30, &attributes)
    }

    struct TestX509Params<'a> {
        serial: &'a [u8],
        sig_alg_der: &'a [u8],
        issuer_cn: &'a str,
        not_before: &'a [u8],
        not_after: &'a [u8],
        subject_cn: &'a str,
        spki_der: &'a [u8],
        extensions: &'a [Vec<u8>],
    }

    fn test_build_x509_with_spki(
        params: &TestX509Params<'_>,
        sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> CertificateDer<'static> {
        let mut tbs_body = Vec::new();
        // [0] EXPLICIT Version v3 (2)
        tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs_body.extend_from_slice(&reality_cert::der_tlv(0x02, params.serial));
        tbs_body.extend_from_slice(params.sig_alg_der);
        tbs_body.extend_from_slice(&test_der_cn(params.issuer_cn));
        let mut validity = Vec::new();
        validity.extend_from_slice(&reality_cert::der_tlv(0x17, params.not_before));
        validity.extend_from_slice(&reality_cert::der_tlv(0x17, params.not_after));
        tbs_body.extend_from_slice(&reality_cert::der_tlv(0x30, &validity));
        tbs_body.extend_from_slice(&test_der_cn(params.subject_cn));
        tbs_body.extend_from_slice(params.spki_der);
        if !params.extensions.is_empty() {
            let mut exts_body = Vec::new();
            for ext in params.extensions {
                exts_body.extend_from_slice(ext);
            }
            let exts_seq = reality_cert::der_tlv(0x30, &exts_body);
            tbs_body.extend_from_slice(&reality_cert::der_tlv(0xa3, &exts_seq));
        }
        let tbs_der = reality_cert::der_tlv(0x30, &tbs_body);
        let sig = sign_fn(&tbs_der);
        let mut sig_bits = Vec::with_capacity(1 + sig.len());
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);

        let mut cert_body =
            Vec::with_capacity(tbs_der.len() + params.sig_alg_der.len() + 8 + sig.len());
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(params.sig_alg_der);
        cert_body.extend_from_slice(&reality_cert::der_tlv(0x03, &sig_bits));
        CertificateDer::from(reality_cert::der_tlv(0x30, &cert_body))
    }

    fn test_generate_ecdsa_p256_ca(
        cn: &str,
    ) -> (
        CertificateDer<'static>,
        aws_lc_rs::signature::EcdsaKeyPair,
        [u8; 32],
    ) {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        const EC_P256_SPKI_ALG: &[u8] = &[
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        const EC_SHA256_SIG_ALG: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen p256 ca");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .expect("load p256 ca");
        let mut pub_bits = Vec::with_capacity(1 + kp.public_key().as_ref().len());
        pub_bits.push(0x00);
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let mut spki_body = EC_P256_SPKI_ALG.to_vec();
        spki_body.extend_from_slice(&reality_cert::der_tlv(0x03, &pub_bits));
        let spki_der = reality_cert::der_tlv(0x30, &spki_body);
        let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();

        // BasicConstraints cA=TRUE, KeyUsage keyCertSign
        let bc = test_der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x03, 0x01, 0x01, 0xff]);
        let ku = test_der_ext(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x02, 0x04]);
        let cert = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x01],
                sig_alg_der: EC_SHA256_SIG_ALG,
                issuer_cn: cn,
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: cn,
                spki_der: &spki_der,
                extensions: &[bc, ku],
            },
            |tbs| kp.sign(&rng, tbs).expect("sign ca").as_ref().to_vec(),
        );
        (cert, kp, spki_sha256)
    }

    fn test_generate_ecdsa_p256_leaf_signed_by_ca(
        ca_cn: &str,
        ca_kp: &aws_lc_rs::signature::EcdsaKeyPair,
        san_dns: &str,
        serial_byte: u8,
    ) -> (
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
        CertSha256,
        [u8; 32],
    ) {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        const EC_P256_SPKI_ALG: &[u8] = &[
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        const EC_SHA256_SIG_ALG: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen p256 leaf");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .expect("load p256 leaf");
        let mut pub_bits = Vec::with_capacity(1 + kp.public_key().as_ref().len());
        pub_bits.push(0x00);
        pub_bits.extend_from_slice(kp.public_key().as_ref());
        let mut spki_body = EC_P256_SPKI_ALG.to_vec();
        spki_body.extend_from_slice(&reality_cert::der_tlv(0x03, &pub_bits));
        let spki_der = reality_cert::der_tlv(0x30, &spki_body);
        let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();

        // BasicConstraints cA=FALSE, SAN dNSName, EKU serverAuth
        let bc = test_der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]);
        let san_seq = reality_cert::der_tlv(0x30, &reality_cert::der_tlv(0x82, san_dns.as_bytes()));
        let san = test_der_ext(&[0x55, 0x1d, 0x11], false, &san_seq);
        let eku_seq = reality_cert::der_tlv(
            0x30,
            &reality_cert::der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
        );
        let eku = test_der_ext(&[0x55, 0x1d, 0x25], false, &eku_seq);

        let cert = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[serial_byte],
                sig_alg_der: EC_SHA256_SIG_ALG,
                issuer_cn: ca_cn,
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: san_dns,
                spki_der: &spki_der,
                extensions: &[bc, san, eku],
            },
            |tbs| ca_kp.sign(&rng, tbs).expect("sign leaf").as_ref().to_vec(),
        );
        let cert_pin = CertSha256::from_cert_der(cert.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            pkcs8.as_ref().to_vec(),
        ));
        (cert, key_der, cert_pin, spki_sha256)
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn extract_cert_spki_sha256_covers_rsa_ecdsa_ed25519_and_same_key_der_renewal() {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
        };
        const RSA_SPKI_ALG: &[u8] = &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        const RSA_SHA256_SIG_ALG: &[u8] = &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ];
        const EC_P256_SPKI_ALG: &[u8] = &[
            0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
            0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ];
        const EC_SHA256_SIG_ALG: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        ];
        const EC_P384_SPKI_ALG: &[u8] = &[
            0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
            0x81, 0x04, 0x00, 0x22,
        ];
        const EC_SHA384_SIG_ALG: &[u8] = &[
            0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
        ];
        const ED25519_ALG: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

        // 1. RSA-2048 (existing static TEST_RSA_CERT_PEM / TEST_RSA_KEY_PEM)
        let (rsa_cert, rsa_key, rsa_pin) = test_rsa_cert_and_key();
        let rsa_kp = RsaKeyPair::from_pkcs8(rsa_key.secret_der()).expect("rsa keypair");
        let mut rsa_pub_bits = Vec::with_capacity(1 + rsa_kp.public_key().as_ref().len());
        rsa_pub_bits.push(0x00);
        rsa_pub_bits.extend_from_slice(rsa_kp.public_key().as_ref());
        let mut rsa_spki_body = RSA_SPKI_ALG.to_vec();
        rsa_spki_body.extend_from_slice(&reality_cert::der_tlv(0x03, &rsa_pub_bits));
        let rsa_spki_der = reality_cert::der_tlv(0x30, &rsa_spki_body);
        let expected_rsa_spki: [u8; 32] = Sha256::digest(&rsa_spki_der).into();
        let got_rsa_spki = extract_cert_spki_sha256(rsa_cert.as_ref()).expect("rsa spki");
        assert_eq!(got_rsa_spki, expected_rsa_spki);

        // Same-key RSA renewal with different serial & validity -> different cert DER, same SPKI.
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let rsa_renewed = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x09, 0x99],
                sig_alg_der: RSA_SHA256_SIG_ALG,
                issuer_cn: "localhost",
                not_before: b"270101000000Z",
                not_after: b"370101000000Z",
                subject_cn: "localhost",
                spki_der: &rsa_spki_der,
                extensions: &[],
            },
            |tbs| {
                let mut sig = vec![0_u8; rsa_kp.public_modulus_len()];
                rsa_kp
                    .sign(&RSA_PKCS1_SHA256, &rng, tbs, &mut sig)
                    .expect("rsa sign");
                sig
            },
        );
        assert_ne!(CertSha256::from_cert_der(rsa_renewed.as_ref()), rsa_pin);
        assert_eq!(
            extract_cert_spki_sha256(rsa_renewed.as_ref()),
            Some(got_rsa_spki)
        );

        // 2. ECDSA P-256
        let p256_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("p256");
        let p256_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref())
                .expect("p256 kp");
        let mut p256_bits = vec![0x00];
        p256_bits.extend_from_slice(p256_kp.public_key().as_ref());
        let p256_spki_der = reality_cert::der_tlv(
            0x30,
            &[EC_P256_SPKI_ALG, &reality_cert::der_tlv(0x03, &p256_bits)].concat(),
        );
        let expected_p256_spki: [u8; 32] = Sha256::digest(&p256_spki_der).into();
        let p256_cert = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x11],
                sig_alg_der: EC_SHA256_SIG_ALG,
                issuer_cn: "p256.test",
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: "p256.test",
                spki_der: &p256_spki_der,
                extensions: &[],
            },
            |tbs| {
                p256_kp
                    .sign(&rng, tbs)
                    .expect("p256 sign")
                    .as_ref()
                    .to_vec()
            },
        );
        assert_eq!(
            extract_cert_spki_sha256(p256_cert.as_ref()),
            Some(expected_p256_spki)
        );

        // 3. ECDSA P-384
        let p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).expect("p384");
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, p384_pkcs8.as_ref())
                .expect("p384 kp");
        let mut p384_bits = vec![0x00];
        p384_bits.extend_from_slice(p384_kp.public_key().as_ref());
        let p384_spki_der = reality_cert::der_tlv(
            0x30,
            &[EC_P384_SPKI_ALG, &reality_cert::der_tlv(0x03, &p384_bits)].concat(),
        );
        let expected_p384_spki: [u8; 32] = Sha256::digest(&p384_spki_der).into();
        let p384_cert = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x12],
                sig_alg_der: EC_SHA384_SIG_ALG,
                issuer_cn: "p384.test",
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: "p384.test",
                spki_der: &p384_spki_der,
                extensions: &[],
            },
            |tbs| {
                p384_kp
                    .sign(&rng, tbs)
                    .expect("p384 sign")
                    .as_ref()
                    .to_vec()
            },
        );
        assert_eq!(
            extract_cert_spki_sha256(p384_cert.as_ref()),
            Some(expected_p384_spki)
        );

        // 4. Ed25519 + same-key different-DER renewal
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519");
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).expect("ed kp");
        let mut ed_bits = vec![0x00];
        ed_bits.extend_from_slice(ed_kp.public_key().as_ref());
        let ed_spki_der = reality_cert::der_tlv(
            0x30,
            &[ED25519_ALG, &reality_cert::der_tlv(0x03, &ed_bits)].concat(),
        );
        let expected_ed_spki: [u8; 32] = Sha256::digest(&ed_spki_der).into();
        let ed_c1 = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x01],
                sig_alg_der: ED25519_ALG,
                issuer_cn: "ed1.test",
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: "ed1.test",
                spki_der: &ed_spki_der,
                extensions: &[],
            },
            |tbs| ed_kp.sign(tbs).as_ref().to_vec(),
        );
        let ed_c2 = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x02],
                sig_alg_der: ED25519_ALG,
                issuer_cn: "ed2.test",
                not_before: b"250101000000Z",
                not_after: b"350101000000Z",
                subject_cn: "ed2.test",
                spki_der: &ed_spki_der,
                extensions: &[],
            },
            |tbs| ed_kp.sign(tbs).as_ref().to_vec(),
        );
        let ed_other = generate_self_signed_ed25519_cert("ed-other.test").expect("ed other");
        assert_ne!(
            CertSha256::from_cert_der(ed_c1.as_ref()),
            CertSha256::from_cert_der(ed_c2.as_ref())
        );
        assert_eq!(
            extract_cert_spki_sha256(ed_c1.as_ref()),
            Some(expected_ed_spki)
        );
        assert_eq!(
            extract_cert_spki_sha256(ed_c2.as_ref()),
            Some(expected_ed_spki)
        );
        assert_ne!(
            extract_cert_spki_sha256(ed_other.cert_der.as_ref()),
            Some(expected_ed_spki)
        );

        // 5. Optional OpenSSL CLI cross-check across RSA, P-256, P-384, and Ed25519.
        for (label, cert_der, expected) in [
            ("rsa", rsa_cert.as_ref(), got_rsa_spki),
            ("p256", p256_cert.as_ref(), expected_p256_spki),
            ("p384", p384_cert.as_ref(), expected_p384_spki),
            ("ed25519", ed_c1.as_ref(), expected_ed_spki),
        ] {
            if let Ok(mut child) = std::process::Command::new("openssl")
                .args(["x509", "-inform", "DER", "-pubkey", "-noout"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
            {
                use std::io::Write as _;
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(cert_der);
                }
                if let Ok(x509_out) = child.wait_with_output() {
                    if x509_out.status.success() {
                        if let Ok(mut pkey_child) = std::process::Command::new("openssl")
                            .args(["pkey", "-pubin", "-outform", "DER"])
                            .stdin(std::process::Stdio::piped())
                            .stdout(std::process::Stdio::piped())
                            .spawn()
                        {
                            if let Some(mut stdin) = pkey_child.stdin.take() {
                                let _ = stdin.write_all(&x509_out.stdout);
                            }
                            if let Ok(pkey_out) = pkey_child.wait_with_output() {
                                if pkey_out.status.success() {
                                    let openssl_sha: [u8; 32] =
                                        Sha256::digest(&pkey_out.stdout).into();
                                    assert_eq!(
                                        openssl_sha, expected,
                                        "OpenSSL SPKI SHA-256 mismatch for {label}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn extract_cert_spki_sha256_rejects_malformed_truncated_and_trailing_der() {
        let (rsa_cert, _, _) = test_rsa_cert_and_key();
        let raw = rsa_cert.as_ref();

        // Empty and every truncated prefix must return None.
        assert_eq!(extract_cert_spki_sha256(&[]), None);
        for len in 0..raw.len() {
            assert_eq!(
                extract_cert_spki_sha256(&raw[..len]),
                None,
                "truncated prefix len={len} must fail"
            );
        }

        // Trailing garbage after outer Certificate SEQUENCE.
        let mut with_outer_tail = raw.to_vec();
        with_outer_tail.push(0x00);
        assert_eq!(extract_cert_spki_sha256(&with_outer_tail), None);

        // Helper to build minimal Ed25519 cert with custom SPKI bytes.
        let make_cert_with_spki = |spki_der: &[u8]| -> Vec<u8> {
            const ED_ALG: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
            test_build_x509_with_spki(
                &TestX509Params {
                    serial: &[0x01],
                    sig_alg_der: ED_ALG,
                    issuer_cn: "malformed.test",
                    not_before: b"240101000000Z",
                    not_after: b"360101000000Z",
                    subject_cn: "malformed.test",
                    spki_der,
                    extensions: &[],
                },
                |_| vec![0x42_u8; 64],
            )
            .as_ref()
            .to_vec()
        };

        // Valid baseline SPKI works.
        let valid_spki = reality_cert::der_tlv(
            0x30,
            &[
                &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70][..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x11_u8; 32][..]].concat()),
            ]
            .concat(),
        );
        assert!(extract_cert_spki_sha256(&make_cert_with_spki(&valid_spki)).is_some());

        // Trailing NULL inside SPKI SEQUENCE -> None.
        let spki_with_tail = reality_cert::der_tlv(
            0x30,
            &[
                &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70][..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x11_u8; 32][..]].concat()),
                &[0x05, 0x00],
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_spki_sha256(&make_cert_with_spki(&spki_with_tail)),
            None
        );

        // Non-zero unused-bits byte in subjectPublicKey BIT STRING -> None.
        let spki_nonzero_unused = reality_cert::der_tlv(
            0x30,
            &[
                &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70][..],
                &reality_cert::der_tlv(0x03, &[&[0x01][..], &[0x11_u8; 32][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_spki_sha256(&make_cert_with_spki(&spki_nonzero_unused)),
            None
        );

        // Empty BIT STRING in subjectPublicKey -> None.
        let spki_empty_bits = reality_cert::der_tlv(
            0x30,
            &[
                &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70][..],
                &reality_cert::der_tlv(0x03, &[0x00]),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_spki_sha256(&make_cert_with_spki(&spki_empty_bits)),
            None
        );

        // Empty OID in AlgorithmIdentifier -> None.
        let spki_empty_oid = reality_cert::der_tlv(
            0x30,
            &[
                &[0x30, 0x02, 0x06, 0x00][..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x11_u8; 32][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_spki_sha256(&make_cert_with_spki(&spki_empty_oid)),
            None
        );

        // Non-minimal DER length encoding (0x81 0x05 for length 5) -> None.
        let non_minimal_alg: &[u8] = &[0x30, 0x81, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let spki_non_minimal = reality_cert::der_tlv(
            0x30,
            &[
                non_minimal_alg,
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x11_u8; 32][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_spki_sha256(&make_cert_with_spki(&spki_non_minimal)),
            None
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn probe_and_verify_fallback_identity_authenticates_certificate_and_compressed_certificate()
     {
        // Case A: Standard HS_CERTIFICATE via tokio_rustls + probe_fallback_profile
        // (shaping only) and probe_and_verify_fallback_identity (authenticated).
        let (rsa_cert, rsa_key, rsa_pin) = test_rsa_cert_and_key();
        let expected_rsa_fp =
            extract_cert_pubkey_fingerprint(rsa_cert.as_ref()).expect("rsa fingerprint");
        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![rsa_cert.clone()], rsa_key)
        .unwrap();
        rustls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(rustls_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_a = tokio::spawn(async move {
            for _ in 0..2 {
                let (sock, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(sock).await.expect("rustls accept");
                let mut buf = [0_u8; 64];
                let _ = tokio::time::timeout(Duration::from_millis(200), tls.read(&mut buf)).await;
            }
        });

        let profile_a =
            probe_fallback_profile(&addr.to_string(), "localhost", Duration::from_secs(4))
                .await
                .expect("probe HS_CERTIFICATE");
        assert!(profile_a.total_flight_bytes > 0);

        let policy_a = FallbackAuthPolicy {
            custom_roots: Some(vec![rsa_cert]),
            pinned_cert_sha256: vec![rsa_pin],
            unix_now: Some(1_800_000_000),
        };
        let auth_a = probe_and_verify_fallback_identity(
            &addr.to_string(),
            None,
            "localhost",
            Duration::from_secs(4),
            FallbackProbeOptions::default(),
            &policy_a,
        )
        .await;
        srv_a.await.expect("srv_a join");
        assert!(auth_a.profile.is_some());
        match auth_a.identity {
            FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                sni,
                leaf_cert_sha256,
                pubkey,
                verified_at: _,
            }) => {
                assert_eq!(sni, "localhost");
                assert_eq!(leaf_cert_sha256, rsa_pin);
                assert_eq!(pubkey, expected_rsa_fp);
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }

        // Case B & Case C: HS_COMPRESSED_CERTIFICATE (Brotli) with [leaf, ca] chain -> Authenticated,
        // and malformed cert body failing closed to Unverified with profile = None.
        let (ca_cert, ca_kp, ca_spki) = test_generate_ecdsa_p256_ca("Probe Test CA");
        let (leaf_cert, leaf_key, leaf_pin, leaf_spki) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("Probe Test CA", &ca_kp, "localhost", 7);
        assert_ne!(leaf_spki, ca_spki);
        let expected_leaf_fp =
            extract_cert_pubkey_fingerprint(leaf_cert.as_ref()).expect("leaf fp");

        for valid_cert in [true, false] {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let leaf_c = leaf_cert.clone();
            let ca_c = ca_cert.clone();
            let leaf_sk = test_signing_key(&leaf_key);

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parsed ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let sh_exts = {
                    let mut e = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                    e.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                    e.extend_from_slice(&32_u16.to_be_bytes());
                    e.extend_from_slice(srv_p.as_ref());
                    e
                };
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                let mut w_hs =
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap();
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                let cert_hs = if valid_cert {
                    let raw_cert_body = build_certificate_body(&[leaf_c.as_ref(), ca_c.as_ref()]);
                    let compressed = encode_brotli_uncompressed(&raw_cert_body);
                    let mut comp_body = Vec::with_capacity(8 + compressed.len());
                    comp_body.extend_from_slice(&0x0002_u16.to_be_bytes()); // Brotli
                    comp_body.push(((raw_cert_body.len() >> 16) & 0xff) as u8);
                    comp_body.push(((raw_cert_body.len() >> 8) & 0xff) as u8);
                    comp_body.push((raw_cert_body.len() & 0xff) as u8);
                    comp_body.push(((compressed.len() >> 16) & 0xff) as u8);
                    comp_body.push(((compressed.len() >> 8) & 0xff) as u8);
                    comp_body.push((compressed.len() & 0xff) as u8);
                    comp_body.extend_from_slice(&compressed);
                    wrap_hs_msg(0x19, &comp_body)
                } else {
                    // Malformed HS_CERTIFICATE (non-zero context)
                    wrap_hs_msg(0x0b, &[0x01, 0x00, 0x00, 0x00])
                };

                tr.update(&ee);
                tr.update(&cert_hs);
                let pre_cv = tr.current_hash();
                let sig = leaf_sk
                    .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                    .unwrap()
                    .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                    .unwrap();
                let mut cv_body = vec![0x04, 0x03];
                cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&sig);
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_hs);
                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&server_finished_hs);
                let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();
                let mut w_app =
                    record::RecordCipher::from_secret(suite, app_sec.server_app_secret).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_hs);
                flight.extend_from_slice(&cv_hs);
                flight.extend_from_slice(&server_finished_hs);
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&record::FAKE_CCS_RECORD);
                wire.extend_from_slice(
                    &w_hs
                        .encrypt_record(record::CT_HANDSHAKE, &flight, 0)
                        .unwrap(),
                );
                io.write_raw_all(&wire).await.unwrap();

                let _ = io.read_record().await;
                let cn = w_app.encrypt_record(record::CT_ALERT, &[1, 0], 0).unwrap();
                let _ = io.write_raw_all(&cn).await;
            });

            let now = tokio::time::Instant::now();
            let policy = FallbackAuthPolicy {
                custom_roots: Some(vec![ca_cert.clone()]),
                pinned_cert_sha256: Vec::new(),
                unix_now: Some(1_800_000_000),
            };
            let res = handshake_client::probe_server_handshake_and_verify(
                client_io,
                "localhost",
                now,
                Duration::from_millis(50),
                now + Duration::from_secs(4),
                &policy,
            )
            .await;
            srv.await.expect("srv join");

            if valid_cert {
                assert!(res.profile.is_some());
                match res.identity {
                    FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                        sni,
                        leaf_cert_sha256,
                        pubkey,
                        verified_at: _,
                    }) => {
                        assert_eq!(sni, "localhost");
                        assert_eq!(leaf_cert_sha256, leaf_pin);
                        assert_eq!(pubkey, expected_leaf_fp);
                    }
                    other => panic!("expected Authenticated, got {other:?}"),
                }
            } else {
                assert!(res.profile.is_none());
                assert!(matches!(
                    res.identity,
                    FallbackIdentityOutcome::Unverified {
                        connect_refused: false,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn own_cert_verifier_fail_closed_and_fallback_outcomes() {
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("OwnCert Test CA");
        let (other_ca, _, _) = test_generate_ecdsa_p256_ca("Untrusted Test CA");
        let (leaf_a, _, pin_a, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("OwnCert Test CA", &ca_kp, "localhost", 1);
        let (leaf_b, _, pin_b, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("OwnCert Test CA", &ca_kp, "localhost", 2);
        let now_unix = 1_800_000_000_u64;

        // 1. Empty pinned_cert_sha256 fails closed with InternalError + StealthError::Config.
        let empty_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: Vec::new(),
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_cert.clone()]),
            },
            std::slice::from_ref(&leaf_a),
            "localhost",
            None,
            now_unix,
        );
        assert!(matches!(
            empty_res,
            Err((record::TlsAlert::InternalError, StealthError::Config(_)))
        ));

        // 2. Untrusted CA with non-empty pin returns UnknownCa + UntrustedCertificate.
        let bad_ca_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![other_ca]),
            },
            std::slice::from_ref(&leaf_a),
            "localhost",
            None,
            now_unix,
        );
        assert!(matches!(
            bad_ca_res,
            Err((
                record::TlsAlert::UnknownCa,
                StealthError::UntrustedCertificate(_)
            ))
        ));

        // 3. Wrong SNI with valid CA & non-empty pin returns BadCertificate + UntrustedCertificate.
        let wrong_sni_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_cert.clone()]),
            },
            std::slice::from_ref(&leaf_a),
            "wrong.localhost",
            None,
            now_unix,
        );
        assert!(matches!(
            wrong_sni_res,
            Err((
                record::TlsAlert::BadCertificate,
                StealthError::UntrustedCertificate(_)
            ))
        ));

        // 4. Valid CA + matching SNI + unpinned cert -> RealSiteFallback.
        let fallback_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a],
                spider_path: "/decoy".to_owned(),
                custom_roots: Some(vec![ca_cert.clone()]),
            },
            std::slice::from_ref(&leaf_b),
            "localhost",
            None,
            now_unix,
        )
        .expect("valid CA unpinned cert should trigger fallback");
        assert_eq!(fallback_res, CertCheckOutcome::RealSiteFallback);

        // 5. Valid CA + matching SNI + pinned cert (including multi-pin) -> StealthServer.
        let pinned_res = verifier::verify_server_certificate_with_alert(
            &CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_b, pin_a],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_cert]),
            },
            std::slice::from_ref(&leaf_a),
            "localhost",
            None,
            now_unix,
        )
        .expect("pinned cert should succeed");
        assert_eq!(pinned_res, CertCheckOutcome::StealthServer);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_connect_stealth_tls_enforces_empty_pin_invalid_ca_spider_fallback_and_pinned_success()
     {
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("OwnCert E2E CA");
        let (other_ca, other_ca_kp, _) = test_generate_ecdsa_p256_ca("Other E2E CA");
        let (leaf_a, key_a, pin_a, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("OwnCert E2E CA", &ca_kp, "localhost", 10);
        let (leaf_b, key_b, _pin_b, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("OwnCert E2E CA", &ca_kp, "localhost", 20);
        let (untrusted_leaf, untrusted_key, _, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "Other E2E CA",
            &other_ca_kp,
            "localhost",
            30,
        );
        let (wrong_sni_leaf, wrong_sni_key, _, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "OwnCert E2E CA",
            &ca_kp,
            "wrong.invalid",
            40,
        );

        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("server key");
        let server_pub = server_priv.public_key().expect("server pub");
        let short_id = ShortId::generate(&mut rng);

        let make_rustls_acceptor =
            |cert: CertificateDer<'static>, key: PrivateKeyDer<'static>, alpn: Vec<&[u8]>| {
                let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
                cfg.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
                tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
            };

        // 1. Empty pin -> Config error, 0 decrypted app bytes on server.
        {
            let acceptor = make_rustls_acceptor(leaf_a.clone(), key_a.clone_key(), vec![b"h2"]);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                match acceptor.accept(server_io).await {
                    Ok(mut tls) => {
                        let mut app = Vec::new();
                        let _ = tls.read_to_end(&mut app).await;
                        app
                    }
                    Err(_) => Vec::new(),
                }
            });
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: short_id.clone(),
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: Vec::new(),
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("empty pin must fail");
            assert!(matches!(err, StealthError::Config(_)), "got {err:?}");
            let app_bytes = srv.await.expect("srv join");
            assert!(app_bytes.is_empty(), "expected 0 app bytes on empty pin");
        }

        // 2. Invalid CA and wrong SNI -> fatal TLS alert, 0 HTTP / 0 UK bytes.
        for (cert, key, desc) in [
            (untrusted_leaf, untrusted_key, "untrusted CA"),
            (wrong_sni_leaf, wrong_sni_key, "wrong SNI"),
        ] {
            let _ = &other_ca;
            let acceptor = make_rustls_acceptor(cert, key, vec![b"h2"]);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                match acceptor.accept(server_io).await {
                    Ok(mut tls) => {
                        let mut app = Vec::new();
                        let _ = tls.read_to_end(&mut app).await;
                        app
                    }
                    Err(_) => Vec::new(),
                }
            });
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: short_id.clone(),
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![pin_a],
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("invalid cert must fail");
            assert!(
                matches!(err, StealthError::UntrustedCertificate(_)),
                "{desc}: got {err:?}"
            );
            let app_bytes = srv.await.expect("srv join");
            assert!(
                app_bytes.is_empty(),
                "{desc}: expected 0 HTTP and 0 UK bytes, got {} bytes",
                app_bytes.len()
            );
        }

        // 3. Valid CA + matching SNI + unpinned Leaf B -> H2 (wait-for-data until EOF) & HTTP/1.1 spider.
        for (profile, alpn) in [
            (FingerprintProfile::Chrome, b"h2".as_slice()),
            (FingerprintProfile::Firefox, b"h2".as_slice()),
            (FingerprintProfile::Chrome, b"http/1.1".as_slice()),
        ] {
            let acceptor = make_rustls_acceptor(leaf_b.clone(), key_b.clone_key(), vec![alpn]);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.expect("fallback accept");
                let mut app = Vec::new();
                // Wait-for-data until client sends encrypted close_notify (clean EOF).
                tls.read_to_end(&mut app).await.expect("read until EOF");
                app
            });
            let cfg = StealthClientConfig {
                profile,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: short_id.clone(),
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![pin_a],
                    spider_path: "/own-cert-decoy".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("unpinned valid CA cert must trigger FallbackDetected");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "expected FallbackDetected, got {err:?}"
            );
            let app = srv.await.expect("srv join");
            if alpn == b"h2" {
                const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                assert!(app.starts_with(PREFACE), "missing H2 preface");
                let frames = parse_h2_frames(&app[PREFACE.len()..]);
                assert!(frames.iter().any(|(t, _, _, _)| *t == 0x04), "SETTINGS");
                assert!(
                    frames.iter().any(|(t, _, _, _)| *t == 0x08),
                    "WINDOW_UPDATE"
                );
                let headers_frame = frames
                    .iter()
                    .find(|(t, _, _, _)| *t == 0x01)
                    .expect("HEADERS");
                let decoded = decode_hpack_test_block(&headers_frame.3);
                assert!(
                    decoded
                        .iter()
                        .any(|(k, v)| k == ":path" && v == "/own-cert-decoy")
                );
                assert!(frames.iter().any(|(t, _, _, _)| *t == 0x07), "GOAWAY");
            } else {
                let req = String::from_utf8(app).expect("utf8 http1");
                assert!(req.starts_with("GET /own-cert-decoy HTTP/1.1\r\nHost: localhost\r\n"));
                assert!(req.ends_with("Connection: close\r\n\r\n"));
                assert!(req.contains(&format!(
                    "Chrome/{}.0.0.0",
                    client_hello::CHROME_PROFILE_MAJOR_VERSION
                )));
            }
        }

        // 4. Valid CA + matching SNI + pinned Leaf A -> Ok(stream) with h2, Protocol err with http/1.1.
        {
            let acceptor = make_rustls_acceptor(leaf_a.clone(), key_a.clone_key(), vec![b"h2"]);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.expect("pinned accept");
                let mut buf = [0_u8; 4];
                tls.read_exact(&mut buf).await.expect("read ping");
                assert_eq!(&buf, b"ping");
                tls.write_all(b"pong").await.expect("write pong");
                tls.flush().await.expect("flush");
                let mut srv_exp = [0_u8; 32];
                tls.get_ref()
                    .1
                    .export_keying_material(&mut srv_exp, b"EXPORTER-UK-v3", None)
                    .expect("srv exporter");
                srv_exp
            });
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: short_id.clone(),
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![pin_a],
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let mut stream = connect_stealth_tls(client_io, &cfg)
                .await
                .expect("pinned own_cert h2 connect");
            stream.write_all(b"ping").await.expect("write ping");
            stream.flush().await.expect("flush ping");
            let mut reply = [0_u8; 4];
            stream.read_exact(&mut reply).await.expect("read pong");
            assert_eq!(&reply, b"pong");
            let cli_exp = stream
                .export_keying_material(b"EXPORTER-UK-v3")
                .expect("cli exporter");
            let srv_exp = srv.await.expect("srv join");
            assert_eq!(*cli_exp, srv_exp);
        }

        {
            let acceptor = make_rustls_acceptor(leaf_a, key_a, vec![b"http/1.1"]);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let _ = acceptor.accept(server_io).await;
            });
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![pin_a],
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("pinned own_cert without h2 ALPN must fail");
            assert!(matches!(err, StealthError::Protocol(_)), "got {err:?}");
            srv.await.expect("srv join");
        }
    }

    #[test]
    fn spider_user_agent_and_sec_ch_ua_match_profile_major_version_constants() {
        assert_eq!(client_hello::CHROME_PROFILE_MAJOR_VERSION, 155);
        assert_eq!(client_hello::FIREFOX_PROFILE_MAJOR_VERSION, 148);
        assert!(handshake_client::CHROME_SPIDER_UA.contains(&format!(
            "Chrome/{}.0.0.0",
            client_hello::CHROME_PROFILE_MAJOR_VERSION
        )));
        assert!(handshake_client::CHROME_SEC_CH_UA.contains(&format!(
            "\"Chromium\";v=\"{}\"",
            client_hello::CHROME_PROFILE_MAJOR_VERSION
        )));
        assert!(handshake_client::CHROME_SEC_CH_UA.contains(&format!(
            "\"Google Chrome\";v=\"{}\"",
            client_hello::CHROME_PROFILE_MAJOR_VERSION
        )));
        assert!(handshake_client::FIREFOX_SPIDER_UA.contains(&format!(
            "rv:{}.0",
            client_hello::FIREFOX_PROFILE_MAJOR_VERSION
        )));
        assert!(handshake_client::FIREFOX_SPIDER_UA.contains(&format!(
            "Firefox/{}.0",
            client_hello::FIREFOX_PROFILE_MAJOR_VERSION
        )));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn own_cert_aligns_server_flight_to_fallback_profile_independently() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let (rsa_cert, rsa_key, rsa_pin) = test_rsa_cert_and_key();

        // Part A: Non-default FallbackProfile alignment in ServerCertProvider::OwnCert.
        let target_profile = FallbackProfile {
            cipher_suite: Some(key_schedule::CipherSuite::TlsAes256GcmSha384),
            key_share_group: Some(client_hello::GROUP_X25519),
            sh_ext_order: vec![
                client_hello::EXT_KEY_SHARE,
                client_hello::EXT_SUPPORTED_VERSIONS,
            ],
            sent_ccs: false,
            flight_record_lens: vec![64, 1400, 320],
            total_flight_bytes: (5 + 64) + (5 + 1400) + (5 + 320),
            initial_flight_nst_lens: vec![192],
            post_handshake_nst_lens: vec![240],
            post_handshake_record_lens: vec![240],
            ..FallbackProfile::default()
        };

        let (client_io, server_io) = tokio::io::duplex(65_536);
        let writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recorded_io = WriteRecorder {
            inner: server_io,
            writes: Arc::clone(&writes),
        };
        let srv_cert = rsa_cert.clone();
        let srv_sk = test_signing_key(&rsa_key);
        let srv_priv_a = server_priv.clone();
        let srv_task = tokio::spawn(async move {
            let mut stream = recorded_io;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("read ch");
            let parsed = outcome.parsed.expect("parsed ch");
            let ecdhe = srv_priv_a
                .agree(&parsed.auth_x25519_pub.expect("x25519"))
                .expect("ecdh");
            let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
            let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
            let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
            let _ = open_session_id(
                &auth_key,
                &nonce,
                &parsed.session_id,
                &parsed.aad_zeroed_sid,
            )
            .expect("open sid");
            let provider = ServerCertProvider::OwnCert {
                certs: vec![srv_cert],
                signing_key: srv_sk,
                profile: Some(target_profile),
            };
            let mut tls =
                accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                    .await
                    .expect("own_cert accept");
            let mut buf = [0_u8; 4];
            tls.read_exact(&mut buf).await.expect("read ping");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write pong");
            tls.flush().await.expect("flush pong");
        });

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: server_pub,
            short_id: short_id.clone(),
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![rsa_pin],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![rsa_cert.clone()]),
            },
            unix_now: Some(1_800_000_000),
        };
        let mut client_tls = connect_stealth_tls(client_io, &cfg)
            .await
            .expect("own_cert aligned connect");
        client_tls.write_all(b"ping").await.expect("write ping");
        client_tls.flush().await.expect("flush");
        let mut pong = [0_u8; 4];
        client_tls.read_exact(&mut pong).await.expect("read pong");
        assert_eq!(&pong, b"pong");
        srv_task.await.expect("srv join");

        {
            let captured = writes.lock().expect("writes lock");
            let w0_recs = parse_tls_record_headers(&captured[0]);
            assert_eq!(w0_recs[0].0, record::CT_HANDSHAKE);
            assert!(
                w0_recs
                    .iter()
                    .all(|(ct, _)| *ct != record::CT_CHANGE_CIPHER_SPEC),
                "expected sent_ccs=false to suppress CCS"
            );
            let sh_len = 5 + w0_recs[0].1;
            assert_eq!(
                parse_server_hello_ext_order(&captured[0][..sh_len]),
                vec![
                    client_hello::EXT_KEY_SHARE,
                    client_hello::EXT_SUPPORTED_VERSIONS
                ]
            );
            // ServerHello wire layout: 5B record hdr + 4B hs hdr + 2B legacy_ver + 32B random + 1B sid_len(32) + 32B sid + 2B cipher_suite
            assert_eq!(
                &captured[0][5 + 4 + 2 + 32 + 1 + 32..5 + 4 + 2 + 32 + 1 + 32 + 2],
                &(key_schedule::CipherSuite::TlsAes256GcmSha384 as u16).to_be_bytes()
            );
            let app_lens: Vec<usize> = w0_recs[1..].iter().map(|(_, len)| *len).collect();
            assert_eq!(app_lens, vec![64, 1400, 320, 192]);
            assert_eq!(
                parse_tls_record_headers(&captured[1]),
                vec![(record::CT_APPLICATION_DATA, 240)]
            );
        }

        // Part B: Mutated FallbackProfile never alters certificate/pin trust verdicts.
        let other_ca = generate_self_signed_ed25519_cert("untrusted-b3.invalid").expect("other ca");
        let mutated_profile = FallbackProfile {
            sent_ccs: true,
            total_flight_bytes: 2048,
            ..FallbackProfile::default()
        };
        for (client_pins, client_roots, expect_fallback) in [
            (
                vec![CertSha256([0xbb_u8; 32])],
                Some(vec![rsa_cert.clone()]),
                true,
            ),
            (vec![rsa_pin], Some(vec![other_ca.cert_der]), false),
        ] {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let p_cert = rsa_cert.clone();
            let p_sk = test_signing_key(&rsa_key);
            let p_prof = mutated_profile.clone();
            let p_priv = server_priv.clone();
            let srv = tokio::spawn(async move {
                let mut stream = s_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let parsed = outcome.parsed.expect("parsed ch");
                let ecdhe = p_priv
                    .agree(&parsed.auth_x25519_pub.expect("x25519"))
                    .expect("ecdh");
                let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                let _ = open_session_id(
                    &auth_key,
                    &nonce,
                    &parsed.session_id,
                    &parsed.aad_zeroed_sid,
                )
                .expect("open sid");
                let provider = ServerCertProvider::OwnCert {
                    certs: vec![p_cert],
                    signing_key: p_sk,
                    profile: Some(p_prof),
                };
                accept_stealth_tls(stream, &parsed, outcome.trailing_wire, &auth_key, &provider)
                    .await
            });
            let c_cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "localhost".to_owned(),
                server_public_key: server_pub,
                short_id: short_id.clone(),
                verify_mode: CertVerifyMode::OwnCert {
                    pinned_cert_sha256: client_pins,
                    spider_path: "/".to_owned(),
                    custom_roots: client_roots,
                },
                unix_now: Some(1_800_000_000),
            };
            let res = connect_stealth_tls(c_io, &c_cfg).await;
            if expect_fallback {
                assert!(matches!(res, Err(StealthError::FallbackDetected)));
                let mut srv_stream = srv.await.expect("srv join").expect("server finishes HS");
                let mut spider_bytes = Vec::new();
                srv_stream
                    .read_to_end(&mut spider_bytes)
                    .await
                    .expect("read spider");
                assert!(spider_bytes.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
            } else {
                assert!(matches!(res, Err(StealthError::UntrustedCertificate(_))));
                let srv_res = srv.await.expect("srv join");
                assert!(srv_res.is_err());
            }
        }
    }

    fn test_make_cert_with_custom_spki(spki_der: &[u8]) -> Vec<u8> {
        const ED_ALG: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x01],
                sig_alg_der: ED_ALG,
                issuer_cn: "spki-test.invalid",
                not_before: b"240101000000Z",
                not_after: b"360101000000Z",
                subject_cn: "spki-test.invalid",
                spki_der,
                extensions: &[],
            },
            |_| vec![0x42_u8; 64],
        )
        .as_ref()
        .to_vec()
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn cert_pubkey_fingerprint_canonicalizes_rsa_pkcs1_and_pss_and_rejects_malformed_ints() {
        use aws_lc_rs::signature::{KeyPair, RsaKeyPair};

        const RSA_OID: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        const RSA_PSS_OID: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ];

        let (rsa_cert, rsa_key, _) = test_rsa_cert_and_key();
        let rsa_kp = RsaKeyPair::from_pkcs8(rsa_key.secret_der()).expect("rsa keypair");
        let rsa_pub_der = rsa_kp.public_key().as_ref();
        let mut rsa_pub_bits = Vec::with_capacity(1 + rsa_pub_der.len());
        rsa_pub_bits.push(0x00);
        rsa_pub_bits.extend_from_slice(rsa_pub_der);
        let pub_bitstring_tlv = reality_cert::der_tlv(0x03, &rsa_pub_bits);

        let build_spki = |alg_body: &[u8]| -> Vec<u8> {
            reality_cert::der_tlv(
                0x30,
                &[
                    &reality_cert::der_tlv(0x30, alg_body)[..],
                    &pub_bitstring_tlv,
                ]
                .concat(),
            )
        };

        let fp_pkcs1_null =
            extract_cert_pubkey_fingerprint(rsa_cert.as_ref()).expect("pkcs1 null fp");
        assert_eq!(
            extract_cert_canonical_pubkey_sha256(rsa_cert.as_ref()),
            Some(fp_pkcs1_null.canonical_pubkey_sha256)
        );

        let cert_pkcs1_no_param = test_make_cert_with_custom_spki(&build_spki(RSA_OID));
        let fp_pkcs1_no_param =
            extract_cert_pubkey_fingerprint(&cert_pkcs1_no_param).expect("pkcs1 no-param fp");

        let cert_pss_no_param = test_make_cert_with_custom_spki(&build_spki(RSA_PSS_OID));
        let fp_pss_no_param =
            extract_cert_pubkey_fingerprint(&cert_pss_no_param).expect("pss no-param fp");

        let pss_params_seq = reality_cert::der_tlv(0x30, &[]);
        let cert_pss_with_params =
            test_make_cert_with_custom_spki(&build_spki(&[RSA_PSS_OID, &pss_params_seq].concat()));
        let fp_pss_with_params =
            extract_cert_pubkey_fingerprint(&cert_pss_with_params).expect("pss params fp");

        for (label, other) in [
            ("pkcs1_no_param", fp_pkcs1_no_param),
            ("pss_no_param", fp_pss_no_param),
            ("pss_with_params", fp_pss_with_params),
        ] {
            assert_ne!(
                other.spki_sha256, fp_pkcs1_null.spki_sha256,
                "{label} must have distinct raw SPKI"
            );
            assert_eq!(
                other.canonical_pubkey_sha256, fp_pkcs1_null.canonical_pubkey_sha256,
                "{label} must share canonical RSA pubkey"
            );
            assert!(
                fp_pkcs1_null.is_equivalent_ct(&other),
                "{label} must be constant-time equivalent"
            );
        }

        // Different RSA key must not match.
        let mut other_mod = vec![0x00, 0x81];
        other_mod.extend_from_slice(&[0x5a_u8; 255]);
        let other_rsa_seq = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x02, &other_mod)[..],
                &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
            ]
            .concat(),
        );
        let mut other_bits = vec![0x00];
        other_bits.extend_from_slice(&other_rsa_seq);
        let other_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[RSA_OID, &[0x05, 0x00]].concat())[..],
                &reality_cert::der_tlv(0x03, &other_bits),
            ]
            .concat(),
        );
        let other_cert = test_make_cert_with_custom_spki(&other_spki);
        let other_fp = extract_cert_pubkey_fingerprint(&other_cert).expect("other rsa fp");
        assert!(!fp_pkcs1_null.is_equivalent_ct(&other_fp));

        // Reject NULL params on id-RSASSA-PSS.
        let pss_null_cert =
            test_make_cert_with_custom_spki(&build_spki(&[RSA_PSS_OID, &[0x05, 0x00]].concat()));
        assert_eq!(extract_cert_pubkey_fingerprint(&pss_null_cert), None);

        // Helper for malformed RSAPublicKey sequences.
        let make_rsa_spki_cert = |rsa_pub_seq_body: &[u8], unused_bits: u8| -> Vec<u8> {
            let rsa_seq = reality_cert::der_tlv(0x30, rsa_pub_seq_body);
            let mut bits = vec![unused_bits];
            bits.extend_from_slice(&rsa_seq);
            let spki = reality_cert::der_tlv(
                0x30,
                &[
                    &reality_cert::der_tlv(0x30, &[RSA_OID, &[0x05, 0x00]].concat())[..],
                    &reality_cert::der_tlv(0x03, &bits),
                ]
                .concat(),
            );
            test_make_cert_with_custom_spki(&spki)
        };

        // e == 0 -> None
        let zero_e = [
            &reality_cert::der_tlv(0x02, &[0x00, 0x81])[..],
            &reality_cert::der_tlv(0x02, &[0x00]),
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&zero_e, 0)),
            None
        );

        // Negative modulus (MSB == 1 without leading 0x00) -> None
        let neg_n = [
            &reality_cert::der_tlv(0x02, &[0x81, 0x01])[..],
            &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&neg_n, 0)),
            None
        );

        // Non-minimal INTEGER (0x00, 0x01) -> None
        let non_min_n = [
            &reality_cert::der_tlv(0x02, &[0x00, 0x01])[..],
            &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&non_min_n, 0)),
            None
        );

        // Non-minimal exponent (0x00, 0x7f) -> None
        let non_min_e = [
            &reality_cert::der_tlv(0x02, &[0x00, 0x81])[..],
            &reality_cert::der_tlv(0x02, &[0x00, 0x7f]),
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&non_min_e, 0)),
            None
        );

        // Trailing bytes inside RSAPublicKey SEQUENCE -> None
        let trailing_rsa = [
            &reality_cert::der_tlv(0x02, &[0x00, 0x81])[..],
            &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
            &[0x05, 0x00],
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&trailing_rsa, 0)),
            None
        );

        // Non-zero BIT STRING unused bits -> None
        let valid_tiny_rsa = [
            &reality_cert::der_tlv(0x02, &[0x00, 0x81])[..],
            &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
        ]
        .concat();
        assert_eq!(
            extract_cert_pubkey_fingerprint(&make_rsa_spki_cert(&valid_tiny_rsa, 1)),
            None
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn cert_pubkey_fingerprint_canonicalizes_ecdsa_compressed_and_uncompressed_p256_p384_p521() {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING,
            ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        };

        const EC_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        const OID_P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
        const OID_SECP256K1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let mut curve_fps = Vec::new();

        for (name, alg, curve_oid_tlv, coord_len) in [
            ("P-256", &ECDSA_P256_SHA256_ASN1_SIGNING, OID_P256, 32_usize),
            ("P-384", &ECDSA_P384_SHA384_ASN1_SIGNING, OID_P384, 48_usize),
            ("P-521", &ECDSA_P521_SHA512_ASN1_SIGNING, OID_P521, 66_usize),
        ] {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("ec keygen");
            let kp = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).expect("ec kp");
            let uncompressed = kp.public_key().as_ref();
            assert_eq!(uncompressed.len(), 1 + 2 * coord_len);
            assert_eq!(uncompressed[0], 0x04);

            let y_is_odd = (uncompressed[uncompressed.len() - 1] & 1) == 1;
            let mut compressed = Vec::with_capacity(1 + coord_len);
            compressed.push(if y_is_odd { 0x03 } else { 0x02 });
            compressed.extend_from_slice(&uncompressed[1..=coord_len]);

            let make_ec_spki = |point: &[u8]| -> Vec<u8> {
                let mut bits = Vec::with_capacity(1 + point.len());
                bits.push(0x00);
                bits.extend_from_slice(point);
                reality_cert::der_tlv(
                    0x30,
                    &[
                        &reality_cert::der_tlv(0x30, &[EC_OID, curve_oid_tlv].concat())[..],
                        &reality_cert::der_tlv(0x03, &bits),
                    ]
                    .concat(),
                )
            };

            let cert_uncomp = test_make_cert_with_custom_spki(&make_ec_spki(uncompressed));
            let cert_comp = test_make_cert_with_custom_spki(&make_ec_spki(&compressed));

            let fp_uncomp = extract_cert_pubkey_fingerprint(&cert_uncomp).expect(name);
            let fp_comp = extract_cert_pubkey_fingerprint(&cert_comp).expect(name);
            assert_ne!(
                fp_uncomp.spki_sha256, fp_comp.spki_sha256,
                "{name} compressed vs uncompressed must have distinct raw SPKI"
            );
            assert_eq!(
                fp_uncomp.canonical_pubkey_sha256, fp_comp.canonical_pubkey_sha256,
                "{name} compressed vs uncompressed must have identical canonical hash"
            );
            assert!(fp_uncomp.is_equivalent_ct(&fp_comp));
            curve_fps.push(fp_uncomp);

            // Different key on same curve must not match.
            let pkcs8_2 = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect("ec keygen 2");
            let kp2 = EcdsaKeyPair::from_pkcs8(alg, pkcs8_2.as_ref()).expect("ec kp 2");
            let cert_other =
                test_make_cert_with_custom_spki(&make_ec_spki(kp2.public_key().as_ref()));
            let fp_other = extract_cert_pubkey_fingerprint(&cert_other).expect("other ec fp");
            assert!(!fp_uncomp.is_equivalent_ct(&fp_other));

            // Off-curve uncompressed point (flip LSB of y) -> None.
            let mut off_curve = uncompressed.to_vec();
            let last_idx = off_curve.len() - 1;
            off_curve[last_idx] ^= 0x01;
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &off_curve
                ))),
                None
            );

            // x == 0 or y == 0 -> None.
            let mut zero_x = uncompressed.to_vec();
            zero_x[1..=coord_len].fill(0x00);
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &zero_x
                ))),
                None
            );
            let mut zero_y = uncompressed.to_vec();
            zero_y[1 + coord_len..].fill(0x00);
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &zero_y
                ))),
                None
            );

            // x >= p (all 0xff) -> None.
            let mut over_p = vec![0x02; 1 + coord_len];
            over_p[1..].fill(0xff);
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &over_p
                ))),
                None
            );

            // Point at infinity, hybrid 0x06, wrong length -> None.
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &[0x00]
                ))),
                None
            );
            let mut hybrid = uncompressed.to_vec();
            hybrid[0] = 0x06;
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &hybrid
                ))),
                None
            );
            assert_eq!(
                extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&make_ec_spki(
                    &compressed[..coord_len]
                ))),
                None
            );
        }

        // Cross-curve fingerprints must be distinct.
        assert!(!curve_fps[0].is_equivalent_ct(&curve_fps[1]));
        assert!(!curve_fps[1].is_equivalent_ct(&curve_fps[2]));

        // Compressed quadratic non-residue x on P-256 (find smallest x with non-residue rhs).
        let (p256_pk, _) = {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("p256");
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .expect("p256 kp");
            (kp.public_key().as_ref().to_vec(), kp)
        };
        // Explicit ECParameters (SEQUENCE) -> None.
        let mut p256_bits = vec![0x00];
        p256_bits.extend_from_slice(&p256_pk);
        let explicit_ec_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[EC_OID, &reality_cert::der_tlv(0x30, &[])].concat())
                    [..],
                &reality_cert::der_tlv(0x03, &p256_bits),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&explicit_ec_spki)),
            None
        );

        // Unknown curve OID (secp256k1) -> None.
        let secp256k1_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[EC_OID, OID_SECP256K1].concat())[..],
                &reality_cert::der_tlv(0x03, &p256_bits),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&secp256k1_spki)),
            None
        );

        // Compressed P-256 point with x = 1 (verified non-residue mod p256) -> None.
        let mut non_res = vec![0_u8; 33];
        non_res[0] = 0x02;
        non_res[32] = 0x01;
        let mut non_res_bits = vec![0x00];
        non_res_bits.extend_from_slice(&non_res);
        let non_res_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[EC_OID, OID_P256].concat())[..],
                &reality_cert::der_tlv(0x03, &non_res_bits),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&non_res_spki)),
            None
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn cert_pubkey_fingerprint_covers_ed25519_ed448_and_unknown_oid() {
        const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
        const ED448_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x71];
        const UNKNOWN_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x72];

        let ed1 = generate_self_signed_ed25519_cert("ed1.invalid").expect("ed1");
        let ed2 = generate_self_signed_ed25519_cert("ed2.invalid").expect("ed2");
        let fp1 = extract_cert_pubkey_fingerprint(ed1.cert_der.as_ref()).expect("ed1 fp");
        let fp2 = extract_cert_pubkey_fingerprint(ed2.cert_der.as_ref()).expect("ed2 fp");
        assert!(!fp1.is_equivalent_ct(&fp2));

        // Renewed Ed25519 cert with identical 32-byte key -> equivalent.
        let (ed_pub, _) =
            reality_cert::extract_ed25519_cert_pubkey_and_signature(ed1.cert_der.as_ref())
                .expect("ed pub");
        let mut ed_bits = vec![0x00];
        ed_bits.extend_from_slice(&ed_pub);
        let ed_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, ED25519_OID)[..],
                &reality_cert::der_tlv(0x03, &ed_bits),
            ]
            .concat(),
        );
        let ed1_renewed = test_make_cert_with_custom_spki(&ed_spki);
        let fp1_renewed = extract_cert_pubkey_fingerprint(&ed1_renewed).expect("ed1 renewed fp");
        assert!(fp1.is_equivalent_ct(&fp1_renewed));

        // Ed25519 with NULL param or wrong length -> None.
        let ed25519_null_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[ED25519_OID, &[0x05, 0x00]].concat())[..],
                &reality_cert::der_tlv(0x03, &ed_bits),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&ed25519_null_spki)),
            None
        );
        let ed25519_31_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, ED25519_OID)[..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x11_u8; 31][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&ed25519_31_spki)),
            None
        );

        // Ed448 valid (57B, parameterless) -> Some; with NULL param or 56B -> None.
        let ed448_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, ED448_OID)[..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x33_u8; 57][..]].concat()),
            ]
            .concat(),
        );
        assert!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&ed448_spki))
                .is_some()
        );

        let ed448_null_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[ED448_OID, &[0x05, 0x00]].concat())[..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x33_u8; 57][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&ed448_null_spki)),
            None
        );
        let ed448_56_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, ED448_OID)[..],
                &reality_cert::der_tlv(0x03, &[&[0x00][..], &[0x33_u8; 56][..]].concat()),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&ed448_56_spki)),
            None
        );

        // Unknown OID -> None.
        let unknown_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, UNKNOWN_OID)[..],
                &reality_cert::der_tlv(0x03, &ed_bits),
            ]
            .concat(),
        );
        assert_eq!(
            extract_cert_pubkey_fingerprint(&test_make_cert_with_custom_spki(&unknown_spki)),
            None
        );

        // Truncated and trailing cert DER -> None.
        let raw = ed1.cert_der.as_ref();
        assert_eq!(extract_cert_pubkey_fingerprint(&[]), None);
        assert_eq!(extract_cert_pubkey_fingerprint(&raw[..raw.len() - 1]), None);
        let mut with_tail = raw.to_vec();
        with_tail.push(0x00);
        assert_eq!(extract_cert_pubkey_fingerprint(&with_tail), None);
    }

    fn build_tls12_client_hello_wire(
        sid_len: usize,
        exts_payload: Option<&[u8]>,
        split_in_two_records: bool,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11_u8; 32]); // random
        body.push(sid_len as u8);
        body.extend_from_slice(&vec![0x22_u8; sid_len]);
        body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods
        if let Some(exts) = exts_payload {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
        }
        let hs = wrap_hs_msg(0x01, &body);
        if split_in_two_records {
            let mid = hs.len() / 2;
            let mut wire = Vec::new();
            wire.push(record::CT_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&(mid as u16).to_be_bytes());
            wire.extend_from_slice(&hs[..mid]);
            wire.push(record::CT_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&((hs.len() - mid) as u16).to_be_bytes());
            wire.extend_from_slice(&hs[mid..]);
            wire
        } else {
            let mut wire = Vec::new();
            wire.push(record::CT_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            wire.extend_from_slice(&hs);
            wire
        }
    }

    fn encode_sni_ext_tlv(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let entry_len = 3 + name.len();
        let mut data = Vec::with_capacity(2 + entry_len);
        data.extend_from_slice(&(entry_len as u16).to_be_bytes());
        data.push(0x00);
        data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        data.extend_from_slice(name);

        let mut ext = Vec::with_capacity(4 + data.len());
        ext.extend_from_slice(&client_hello::EXT_SERVER_NAME.to_be_bytes());
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&data);
        ext
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn extract_tls_client_hello_sni_covers_tls12_tls13_sid_lens_multi_record_and_rejects_invalid() {
        let mut rng = rand::rngs::OsRng;

        // 1. TLS 1.3 Chrome & Firefox ClientHello with mixed-case DNS vs bare IP.
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let built =
                client_hello::build_client_hello(&mut rng, profile, "Example.COM", None, true)
                    .expect("build ch");
            assert_eq!(
                extract_tls_client_hello_sni(&built.wire_record),
                Some("example.com".to_owned())
            );
            let bare_ip =
                client_hello::build_client_hello(&mut rng, profile, "127.0.0.1", None, true)
                    .expect("build bare ip ch");
            assert_eq!(extract_tls_client_hello_sni(&bare_ip.wire_record), None);
        }

        // 2. TLS 1.2 ClientHello with sid_len in {0, 16, 32}, single & 2-record split.
        let sni_ext = encode_sni_ext_tlv("Api.Test.Invalid");
        for sid_len in [0_usize, 16, 32] {
            for split in [false, true] {
                let wire = build_tls12_client_hello_wire(sid_len, Some(&sni_ext), split);
                assert_eq!(
                    extract_tls_client_hello_sni(&wire),
                    Some("api.test.invalid".to_owned())
                );
            }
        }

        // Trailing record after complete ClientHello still succeeds.
        let mut with_trailing_rec = build_tls12_client_hello_wire(0, Some(&sni_ext), false);
        with_trailing_rec.extend_from_slice(&record::FAKE_CCS_RECORD);
        assert_eq!(
            extract_tls_client_hello_sni(&with_trailing_rec),
            Some("api.test.invalid".to_owned())
        );

        // 3. Extensionless TLS 1.2 and empty extensions -> None.
        assert_eq!(
            extract_tls_client_hello_sni(&build_tls12_client_hello_wire(0, None, false)),
            None
        );
        assert_eq!(
            extract_tls_client_hello_sni(&build_tls12_client_hello_wire(32, Some(&[]), false)),
            None
        );

        // 4. Invalid DNS hostnames & IP literals inside SNI extension -> None.
        for bad_sni in [
            "127.0.0.1",
            "::1",
            "example.com.",
            ".example.com",
            "a..b.com",
            "-a.com",
            "a-.com",
            "a_b.com",
            "12345",
            "",
        ] {
            let wire = build_tls12_client_hello_wire(0, Some(&encode_sni_ext_tlv(bad_sni)), false);
            assert_eq!(
                extract_tls_client_hello_sni(&wire),
                None,
                "bad SNI '{bad_sni}' must be rejected"
            );
        }

        // 5. Duplicate EXT_SERVER_NAME -> None.
        let dup_sni_exts = [sni_ext.as_slice(), sni_ext.as_slice()].concat();
        assert_eq!(
            extract_tls_client_hello_sni(&build_tls12_client_hello_wire(
                0,
                Some(&dup_sni_exts),
                false
            )),
            None
        );

        // 6. Duplicate host_name (0x00) inside ServerNameList -> None.
        let mut dup_host_list = Vec::new();
        for host in [b"a.invalid".as_slice(), b"b.invalid".as_slice()] {
            dup_host_list.push(0x00);
            dup_host_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
            dup_host_list.extend_from_slice(host);
        }
        let mut dup_host_data = Vec::new();
        dup_host_data.extend_from_slice(&(dup_host_list.len() as u16).to_be_bytes());
        dup_host_data.extend_from_slice(&dup_host_list);
        let mut dup_host_ext = Vec::new();
        dup_host_ext.extend_from_slice(&client_hello::EXT_SERVER_NAME.to_be_bytes());
        dup_host_ext.extend_from_slice(&(dup_host_data.len() as u16).to_be_bytes());
        dup_host_ext.extend_from_slice(&dup_host_data);
        assert_eq!(
            extract_tls_client_hello_sni(&build_tls12_client_hello_wire(
                0,
                Some(&dup_host_ext),
                false
            )),
            None
        );

        // 7. Truncated prefixes, HTTP plaintext, trailing garbage, coalesced extra hs msg -> None.
        let valid_wire = build_tls12_client_hello_wire(16, Some(&sni_ext), true);
        for len in 0..valid_wire.len() {
            assert_eq!(
                extract_tls_client_hello_sni(&valid_wire[..len]),
                None,
                "truncated prefix len={len} must fail"
            );
        }
        assert_eq!(
            extract_tls_client_hello_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            None
        );

        // Trailing garbage inside handshake body (extension total shorter than body).
        let mut bad_body_wire = build_tls12_client_hello_wire(0, Some(&sni_ext), false);
        bad_body_wire.push(0x00);
        let new_rec_len = u16::from_be_bytes([bad_body_wire[3], bad_body_wire[4]]) + 1;
        bad_body_wire[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
        assert_eq!(extract_tls_client_hello_sni(&bad_body_wire), None);

        // Coalesced second handshake message in the same TLS record.
        let single_wire = build_tls12_client_hello_wire(0, Some(&sni_ext), false);
        let mut coalesced = Vec::new();
        let hs_slice = &single_wire[5..];
        let mut double_hs = hs_slice.to_vec();
        double_hs.extend_from_slice(&[0x14, 0x00, 0x00, 0x00]);
        coalesced.push(record::CT_HANDSHAKE);
        coalesced.extend_from_slice(&[0x03, 0x01]);
        coalesced.extend_from_slice(&(double_hs.len() as u16).to_be_bytes());
        coalesced.extend_from_slice(&double_hs);
        assert_eq!(extract_tls_client_hello_sni(&coalesced), None);
    }

    #[test]
    fn extract_tls_client_hello_sni_reassembles_sub4_byte_initial_records_and_1byte_chunks() {
        fn chunk_hs_as_tls_records(hs: &[u8], first_len: usize, rest_chunk_len: usize) -> Vec<u8> {
            let mut wire = Vec::new();
            let first = &hs[..first_len.min(hs.len())];
            wire.push(record::CT_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x01]);
            wire.extend_from_slice(&u16::try_from(first.len()).expect("u16").to_be_bytes());
            wire.extend_from_slice(first);
            for chunk in hs[first.len()..].chunks(rest_chunk_len) {
                wire.push(record::CT_HANDSHAKE);
                wire.extend_from_slice(&[0x03, 0x01]);
                wire.extend_from_slice(&u16::try_from(chunk.len()).expect("u16").to_be_bytes());
                wire.extend_from_slice(chunk);
            }
            wire
        }

        let sni_ext = encode_sni_ext_tlv("Split.Example.COM");
        for sid_len in [0_usize, 16, 32] {
            let single = build_tls12_client_hello_wire(sid_len, Some(&sni_ext), false);
            let hs = &single[5..];

            // First record carries 1, 2, or 3 handshake bytes; second carries the remainder.
            for first_len in [1_usize, 2, 3] {
                let split_wire = chunk_hs_as_tls_records(hs, first_len, hs.len());
                assert_eq!(
                    extract_tls_client_hello_sni(&split_wire),
                    Some("split.example.com".to_owned()),
                    "TLS 1.2 sid_len={sid_len}, first_len={first_len} must extract SNI"
                );
            }

            // 1-byte chunked records across the entire ClientHello.
            let one_byte_wire = chunk_hs_as_tls_records(hs, 1, 1);
            assert_eq!(
                extract_tls_client_hello_sni(&one_byte_wire),
                Some("split.example.com".to_owned()),
                "TLS 1.2 sid_len={sid_len}, 1-byte records must extract SNI"
            );
        }

        // TLS 1.3 Chrome & Firefox ClientHello with 1/2/3-byte first record and 1-byte chunks.
        let mut rng = rand::rngs::OsRng;
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let built = client_hello::build_client_hello(
                &mut rng,
                profile,
                "Tls13-Split.Example",
                None,
                true,
            )
            .expect("build tls13 ch");
            let hs = &built.handshake_msg;
            for first_len in [1_usize, 2, 3] {
                let split_wire = chunk_hs_as_tls_records(hs, first_len, hs.len());
                assert_eq!(
                    extract_tls_client_hello_sni(&split_wire),
                    Some("tls13-split.example".to_owned()),
                    "TLS 1.3 {profile:?} first_len={first_len} must extract SNI"
                );
            }
            let one_byte_wire = chunk_hs_as_tls_records(hs, 1, 1);
            assert_eq!(
                extract_tls_client_hello_sni(&one_byte_wire),
                Some("tls13-split.example".to_owned()),
                "TLS 1.3 {profile:?} 1-byte records must extract SNI"
            );
        }

        // Truncated 1-3 byte handshake record without continuation still returns None.
        let sample = build_tls12_client_hello_wire(0, Some(&sni_ext), false);
        let sample_hs = &sample[5..];
        for trunc_len in [1_usize, 2, 3] {
            let mut trunc_wire = vec![record::CT_HANDSHAKE, 0x03, 0x01];
            trunc_wire.extend_from_slice(&u16::try_from(trunc_len).expect("u16").to_be_bytes());
            trunc_wire.extend_from_slice(&sample_hs[..trunc_len]);
            assert_eq!(
                extract_tls_client_hello_sni(&trunc_wire),
                None,
                "truncated {trunc_len}-byte handshake record without continuation must return None"
            );
        }

        // Non-ClientHello handshake type (0x02) in 1-byte first record returns None.
        let mut bad_type_hs = sample_hs.to_vec();
        bad_type_hs[0] = 0x02;
        assert_eq!(
            extract_tls_client_hello_sni(&chunk_hs_as_tls_records(&bad_type_hs, 1, 1)),
            None
        );

        // 1-byte records exceeding MAX_CLIENT_HELLO_WIRE_BYTES (16_384) return None.
        // Each 1-byte record is 6 wire bytes, so 2731 records = 16_386 > 16_384.
        let huge_body_len = 2731_usize;
        let mut huge_hs = vec![
            0x01,
            ((huge_body_len >> 16) & 0xff) as u8,
            ((huge_body_len >> 8) & 0xff) as u8,
            (huge_body_len & 0xff) as u8,
        ];
        huge_hs.resize(4 + huge_body_len, 0x00);
        assert_eq!(
            extract_tls_client_hello_sni(&chunk_hs_as_tls_records(&huge_hs, 1, 1)),
            None
        );
    }

    #[derive(Clone, Copy)]
    enum MockAuthProbeFault {
        None,
        TamperCv,
        TamperSf,
        SkipCv,
    }

    struct MockAuthProbeTailHooks {
        entered_cf_wait_tx: tokio::sync::watch::Sender<bool>,
        exited_cf_wait_tx: tokio::sync::watch::Sender<bool>,
        received_cf_record: Arc<std::sync::atomic::AtomicBool>,
        release_after_cf_wait_rx: Option<tokio::sync::watch::Receiver<bool>>,
    }

    struct MockAuthProbeConfig {
        cert_chain: Vec<CertificateDer<'static>>,
        signing_key: Arc<dyn rustls::sign::SigningKey>,
        fault: MockAuthProbeFault,
        use_hrr: bool,
        tail_hooks: Option<MockAuthProbeTailHooks>,
    }

    #[allow(clippy::too_many_lines)]
    async fn run_mock_auth_probe_server<S>(mut stream: S, cfg: MockAuthProbeConfig)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let outcome = read_client_hello_from_stream(&mut stream)
            .await
            .expect("read ch1");
        let ch1 = outcome.parsed.expect("parsed ch1");
        let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let mut tr = key_schedule::Transcript::new(suite);
        tr.update(&ch1.handshake_msg);

        let (ch_final, server_group, server_share, ss) = if cfg.use_hrr {
            let hrr_exts = [
                0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions 1.3
                0x00, 0x33, 0x00, 0x02, 0x00, 0x17, // key_share secp256r1
            ];
            let mut hrr_body = vec![0x03, 0x03];
            hrr_body.extend_from_slice(&[
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ]);
            hrr_body.push(32);
            hrr_body.extend_from_slice(&ch1.session_id);
            hrr_body.extend_from_slice(&(suite as u16).to_be_bytes());
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
            hrr_body.extend_from_slice(&hrr_exts);
            let hrr_hs = wrap_hs_msg(0x02, &hrr_body);
            tr.replace_with_message_hash();
            tr.update(&hrr_hs);
            let hrr_wire =
                record::HandshakeIo::<S>::encode_plaintext_records(record::CT_HANDSHAKE, &hrr_hs);
            io.write_raw_all(&hrr_wire).await.expect("write hrr");

            let mut reader = handshake_client::HandshakeMessageReader::new();
            let (ch2_type, ch2_raw) = reader.read_message(&mut io).await.expect("read ch2");
            assert_eq!(ch2_type, 0x01);
            let ch2 = client_hello::parse_client_hello_handshake(&ch2_raw).expect("parse ch2");
            tr.update(&ch2.handshake_msg);

            let (_, cli_p256) = ch2
                .key_shares
                .iter()
                .find(|(g, _)| *g == client_hello::GROUP_SECP256R1)
                .expect("p256 key_share in ch2");
            let srv_k =
                aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::ECDH_P256)
                    .expect("srv p256");
            let srv_p = srv_k.compute_public_key().expect("srv p256 pub");
            let ss = aws_lc_rs::agreement::agree(
                &srv_k,
                aws_lc_rs::agreement::UnparsedPublicKey::new(
                    &aws_lc_rs::agreement::ECDH_P256,
                    cli_p256,
                ),
                (),
                |bytes| Ok(bytes.to_vec()),
            )
            .expect("p256 agree");
            (
                ch2,
                client_hello::GROUP_SECP256R1,
                srv_p.as_ref().to_vec(),
                ss,
            )
        } else {
            let (_, cli_x) = ch1
                .key_shares
                .iter()
                .find(|(g, _)| *g == client_hello::GROUP_X25519)
                .expect("x25519");
            let srv_k = aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                .expect("srv x25519");
            let srv_p = srv_k.compute_public_key().expect("srv x25519 pub");
            let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap())
                .expect("x25519 agree");
            (
                ch1,
                client_hello::GROUP_X25519,
                srv_p.as_ref().to_vec(),
                ss.to_vec(),
            )
        };

        let sh_exts = {
            let mut e = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
            e.extend_from_slice(&((4 + server_share.len()) as u16).to_be_bytes());
            e.extend_from_slice(&server_group.to_be_bytes());
            e.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
            e.extend_from_slice(&server_share);
            e
        };
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x55_u8; 32]);
        sh_body.push(32);
        sh_body.extend_from_slice(&ch_final.session_id);
        sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);
        let sh_hs = wrap_hs_msg(0x02, &sh_body);
        tr.update(&sh_hs);

        let hs_sec =
            key_schedule::HandshakeSecrets::derive(suite, &ss, &tr.current_hash()).expect("hs sec");
        let mut w_hs =
            record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap();
        io.set_read_cipher(
            record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone()).unwrap(),
        );

        let ee = vec![
            0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
        ];
        let cert_refs: Vec<&[u8]> = cfg.cert_chain.iter().map(AsRef::as_ref).collect();
        let cert_hs = wrap_hs_msg(0x0b, &build_certificate_body(&cert_refs));
        tr.update(&ee);
        tr.update(&cert_hs);

        let mut flight = Vec::new();
        flight.extend_from_slice(&ee);
        flight.extend_from_slice(&cert_hs);

        if !matches!(cfg.fault, MockAuthProbeFault::SkipCv) {
            let pre_cv = tr.current_hash();
            let mut sig = cfg
                .signing_key
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .expect("scheme")
                .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                .expect("sign cv");
            if matches!(cfg.fault, MockAuthProbeFault::TamperCv) {
                let last = sig.len() - 1;
                sig[last] ^= 0xff;
            }
            let mut cv_body = vec![0x04, 0x03];
            cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            cv_body.extend_from_slice(&sig);
            let cv_hs = wrap_hs_msg(0x0f, &cv_body);
            tr.update(&cv_hs);
            flight.extend_from_slice(&cv_hs);
        }

        let mut sf_vd = key_schedule::compute_finished_verify_data(
            suite,
            &hs_sec.server_hs_secret,
            &tr.current_hash(),
        )
        .expect("sf vd");
        if matches!(cfg.fault, MockAuthProbeFault::TamperSf) {
            sf_vd[0] ^= 0xff;
        }
        let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
        tr.update(&server_finished_hs);
        flight.extend_from_slice(&server_finished_hs);

        let mut wire =
            record::HandshakeIo::<S>::encode_plaintext_records(record::CT_HANDSHAKE, &sh_hs);
        wire.extend_from_slice(&record::FAKE_CCS_RECORD);
        wire.extend_from_slice(
            &w_hs
                .encrypt_record(record::CT_HANDSHAKE, &flight, 0)
                .unwrap(),
        );
        let _ = io.write_raw_all(&wire).await;
        if let Some(hooks) = &cfg.tail_hooks {
            let _ = hooks.entered_cf_wait_tx.send(true);
        }

        let cf_read = io.read_record().await;
        if let Some(hooks) = &cfg.tail_hooks {
            if cf_read.is_ok() {
                hooks
                    .received_cf_record
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = hooks.exited_cf_wait_tx.send(true);
            if let Some(mut rel_rx) = hooks.release_after_cf_wait_rx.clone() {
                while !*rel_rx.borrow() {
                    if rel_rx.changed().await.is_err() {
                        break;
                    }
                }
            }
        }
        if cf_read.is_ok() {
            if let Ok(app_sec) = hs_sec.derive_application(&tr.current_hash()) {
                if let Ok(mut w_app) =
                    record::RecordCipher::from_secret(suite, app_sec.server_app_secret)
                {
                    if let Ok(cn) = w_app.encrypt_record(record::CT_ALERT, &[1, 0], 0) {
                        let _ = io.write_raw_all(&cn).await;
                    }
                }
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn probe_and_verify_rejects_forged_backends_and_classifies_key_possession() {
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("Auth Probe CA");
        let (other_ca_cert, other_ca_kp, _) = test_generate_ecdsa_p256_ca("Other Probe CA");

        let (leaf_ok, key_ok, pin_ok, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("Auth Probe CA", &ca_kp, "localhost", 10);
        let fp_ok = extract_cert_pubkey_fingerprint(leaf_ok.as_ref()).expect("fp_ok");

        let (leaf_untrusted, key_untrusted, _, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "Other Probe CA",
            &other_ca_kp,
            "localhost",
            11,
        );
        let fp_untrusted =
            extract_cert_pubkey_fingerprint(leaf_untrusted.as_ref()).expect("fp_untrusted");

        let (leaf_wrong_sni, key_wrong_sni, _, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "Auth Probe CA",
            &ca_kp,
            "wrong.invalid",
            12,
        );
        let fp_wrong_sni =
            extract_cert_pubkey_fingerprint(leaf_wrong_sni.as_ref()).expect("fp_wrong_sni");

        // Expired leaf cert (not_after = 250101000000Z < unix_now = 1_800_000_000 [2027-01-15]).
        let (leaf_expired, key_expired, fp_expired) = {
            use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
            const EC_P256_SPKI_ALG: &[u8] = &[
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
                0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            const EC_SHA256_SIG_ALG: &[u8] = &[
                0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
            ];
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .expect("expired keygen");
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                .expect("expired kp");
            let mut pub_bits = vec![0x00];
            pub_bits.extend_from_slice(kp.public_key().as_ref());
            let spki_der = reality_cert::der_tlv(
                0x30,
                &[EC_P256_SPKI_ALG, &reality_cert::der_tlv(0x03, &pub_bits)].concat(),
            );
            let bc = test_der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]);
            let san_seq = reality_cert::der_tlv(0x30, &reality_cert::der_tlv(0x82, b"localhost"));
            let san = test_der_ext(&[0x55, 0x1d, 0x11], false, &san_seq);
            let eku_seq = reality_cert::der_tlv(
                0x30,
                &reality_cert::der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
            );
            let eku = test_der_ext(&[0x55, 0x1d, 0x25], false, &eku_seq);
            let cert = test_build_x509_with_spki(
                &TestX509Params {
                    serial: &[0x13],
                    sig_alg_der: EC_SHA256_SIG_ALG,
                    issuer_cn: "Auth Probe CA",
                    not_before: b"240101000000Z",
                    not_after: b"250101000000Z",
                    subject_cn: "localhost",
                    spki_der: &spki_der,
                    extensions: &[bc, san, eku],
                },
                |tbs| {
                    ca_kp
                        .sign(&rng, tbs)
                        .expect("sign expired")
                        .as_ref()
                        .to_vec()
                },
            );
            let fp = extract_cert_pubkey_fingerprint(cert.as_ref()).expect("fp_expired");
            let sk = PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                pkcs8.as_ref().to_vec(),
            ));
            (cert, sk, fp)
        };

        let policy_no_pin = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: Vec::new(),
            unix_now: Some(1_800_000_000),
        };
        let policy_match_pin = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![pin_ok],
            unix_now: Some(1_800_000_000),
        };
        let policy_mismatch_pin = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![CertSha256([0xaa_u8; 32])],
            unix_now: Some(1_800_000_000),
        };

        // Cases 1-3: Forged handshake (bad CV, bad SF, skipped CV) -> Unverified, profile = None.
        for (label, fault) in [
            ("bad_cv", MockAuthProbeFault::TamperCv),
            ("bad_sf", MockAuthProbeFault::TamperSf),
            ("skip_cv", MockAuthProbeFault::SkipCv),
        ] {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok.clone(), ca_cert.clone()],
                    signing_key: test_signing_key(&key_ok),
                    fault,
                    use_hrr: false,
                    tail_hooks: None,
                },
            ));
            let now = tokio::time::Instant::now();
            let res = handshake_client::probe_server_handshake_and_verify(
                c_io,
                "localhost",
                now,
                Duration::from_millis(50),
                now + Duration::from_secs(4),
                &policy_no_pin,
            )
            .await;
            srv.await.expect("srv join");
            assert!(res.profile.is_none(), "{label} must yield profile = None");
            assert!(
                matches!(
                    res.identity,
                    FallbackIdentityOutcome::Unverified {
                        connect_refused: false,
                        ..
                    }
                ),
                "{label} must yield Unverified"
            );
        }

        // Cases 4-7: Valid CV + SF, failing WebPKI/SNI/expiry/pin -> KeyPossessionProven.
        for (label, chain, key, expected_fp, policy) in [
            (
                "untrusted_ca",
                vec![leaf_untrusted, other_ca_cert],
                &key_untrusted,
                fp_untrusted,
                &policy_no_pin,
            ),
            (
                "wrong_sni",
                vec![leaf_wrong_sni, ca_cert.clone()],
                &key_wrong_sni,
                fp_wrong_sni,
                &policy_no_pin,
            ),
            (
                "expired_cert",
                vec![leaf_expired, ca_cert.clone()],
                &key_expired,
                fp_expired,
                &policy_no_pin,
            ),
            (
                "pin_mismatch",
                vec![leaf_ok.clone(), ca_cert.clone()],
                &key_ok,
                fp_ok,
                &policy_mismatch_pin,
            ),
        ] {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: chain,
                    signing_key: test_signing_key(key),
                    fault: MockAuthProbeFault::None,
                    use_hrr: false,
                    tail_hooks: None,
                },
            ));
            let now = tokio::time::Instant::now();
            let res = handshake_client::probe_server_handshake_and_verify(
                c_io,
                "localhost",
                now,
                Duration::from_millis(50),
                now + Duration::from_secs(4),
                policy,
            )
            .await;
            srv.await.expect("srv join");
            match res.identity {
                FallbackIdentityOutcome::KeyPossessionProven { pubkey, .. } => {
                    assert_eq!(pubkey, expected_fp, "{label} pubkey mismatch");
                }
                other => panic!("{label} expected KeyPossessionProven, got {other:?}"),
            }
        }

        // Case 8: Valid CA + matching SNI (with and without pin) -> Authenticated + profile.
        for (label, policy) in [
            ("auth_no_pin", &policy_no_pin),
            ("auth_match_pin", &policy_match_pin),
        ] {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok.clone(), ca_cert.clone()],
                    signing_key: test_signing_key(&key_ok),
                    fault: MockAuthProbeFault::None,
                    use_hrr: false,
                    tail_hooks: None,
                },
            ));
            let now = tokio::time::Instant::now();
            let res = handshake_client::probe_server_handshake_and_verify(
                c_io,
                "localhost",
                now,
                Duration::from_millis(50),
                now + Duration::from_secs(4),
                policy,
            )
            .await;
            srv.await.expect("srv join");
            assert!(res.profile.is_some(), "{label} must return profile");
            match res.identity {
                FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                    sni,
                    leaf_cert_sha256,
                    pubkey,
                    verified_at: _,
                }) => {
                    assert_eq!(sni, "localhost");
                    assert_eq!(leaf_cert_sha256, pin_ok);
                    assert_eq!(pubkey, fp_ok);
                }
                other => panic!("expected Authenticated for {label}, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn probe_and_verify_handles_hrr_invalid_sni_refused_and_timeout() {
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("HRR Probe CA");
        let (leaf_ok, key_ok, pin_ok, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("HRR Probe CA", &ca_kp, "localhost", 21);
        let fp_ok = extract_cert_pubkey_fingerprint(leaf_ok.as_ref()).expect("fp_ok");
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![pin_ok],
            unix_now: Some(1_800_000_000),
        };

        // 1. Empty / whitespace / IP-literal / trailing-dot SNI -> Unverified { connect_refused: false }.
        for bad_sni in ["", "   ", "127.0.0.1", "[::1]", "example.com."] {
            let res = probe_and_verify_fallback_identity(
                "127.0.0.1:443",
                None,
                bad_sni,
                Duration::from_millis(100),
                FallbackProbeOptions::default(),
                &policy,
            )
            .await;
            assert!(res.profile.is_none());
            assert!(matches!(
                res.identity,
                FallbackIdentityOutcome::Unverified {
                    connect_refused: false,
                    ..
                }
            ));
        }

        // 2. Closed TCP port -> Unverified { connect_refused: true }.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);
        let refused_res = probe_and_verify_fallback_identity(
            &closed_addr.to_string(),
            None,
            "localhost",
            Duration::from_secs(2),
            FallbackProbeOptions::default(),
            &policy,
        )
        .await;
        assert!(refused_res.profile.is_none());
        assert!(matches!(
            refused_res.identity,
            FallbackIdentityOutcome::Unverified {
                connect_refused: true,
                ..
            }
        ));

        // 3. Hung TCP server (accepts socket, sends zero bytes) -> Unverified { connect_refused: false }.
        let hung_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let hung_addr = hung_listener.local_addr().expect("addr");
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let hung_srv = tokio::spawn(async move {
            let (_sock, _) = hung_listener.accept().await.expect("accept");
            let _ = done_rx.await;
        });
        let timeout_res = probe_and_verify_fallback_identity(
            &hung_addr.to_string(),
            None,
            "localhost",
            Duration::from_millis(120),
            FallbackProbeOptions::default(),
            &policy,
        )
        .await;
        let _ = done_tx.send(());
        hung_srv.await.expect("hung srv join");
        assert!(timeout_res.profile.is_none());
        assert!(matches!(
            timeout_res.identity,
            FallbackIdentityOutcome::Unverified {
                connect_refused: false,
                ..
            }
        ));

        // 4. HRR (secp256r1) before valid ServerHello -> Authenticated + profile.
        let hrr_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let hrr_addr = hrr_listener.local_addr().expect("addr");
        let hrr_srv = tokio::spawn(async move {
            let (sock, _) = hrr_listener.accept().await.expect("accept");
            run_mock_auth_probe_server(
                sock,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok, ca_cert],
                    signing_key: test_signing_key(&key_ok),
                    fault: MockAuthProbeFault::None,
                    use_hrr: true,
                    tail_hooks: None,
                },
            )
            .await;
        });
        let hrr_res = probe_and_verify_fallback_identity(
            &hrr_addr.to_string(),
            None,
            "LOCALHOST",
            Duration::from_secs(4),
            FallbackProbeOptions::default(),
            &policy,
        )
        .await;
        hrr_srv.await.expect("hrr srv join");
        assert!(hrr_res.profile.is_some());
        match hrr_res.identity {
            FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                sni,
                leaf_cert_sha256,
                pubkey,
                verified_at: _,
            }) => {
                assert_eq!(sni, "localhost");
                assert_eq!(leaf_cert_sha256, pin_ok);
                assert_eq!(pubkey, fp_ok);
            }
            other => panic!("expected Authenticated for HRR probe, got {other:?}"),
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn verify_fallback_identity_fast_returns_immediately_without_waiting_for_nst_or_rtt() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::{net::TcpListener, sync::watch};

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("Fast Stage1 CA");
        let (leaf_ok, key_ok, pin_ok, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("Fast Stage1 CA", &ca_kp, "localhost", 20);
        let fp_ok = extract_cert_pubkey_fingerprint(leaf_ok.as_ref()).expect("fp_ok");

        // Case 1: Authenticated peer that flushes ServerFinished and parks inside
        // its ClientFinished read returns immediately (< 1s, zero 4s NST wait /
        // zero extra RTT probes) with accurate `verified_at`, an open Stage 2
        // `FallbackShapingSession`, exact server-side accept_count == 1, and a
        // true bidirectional barrier proving the mock server has already entered
        // and is STILL actively parked in its ClientFinished wait.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chain_ok = vec![leaf_ok.clone(), ca_cert.clone()];
        let sk_ok = test_signing_key(&key_ok);
        let accept_count_ok = Arc::new(AtomicUsize::new(0));
        let accept_count_ok_srv = Arc::clone(&accept_count_ok);
        let (entered_cf_wait_tx, mut entered_cf_wait_rx) = watch::channel(false);
        let (exited_cf_wait_tx, mut exited_cf_wait_rx) = watch::channel(false);
        let received_cf_record = Arc::new(AtomicBool::new(false));
        let received_cf_record_srv = Arc::clone(&received_cf_record);
        let (release_tail_tx, release_tail_rx) = watch::channel(false);
        let (stop_ok_tx, mut stop_ok_rx) = watch::channel(false);
        let srv_ok = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_ok_rx.changed() => {
                        if changed.is_err() || *stop_ok_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        accept_count_ok_srv.fetch_add(1, Ordering::SeqCst);
                        let chain = chain_ok.clone();
                        let sk = Arc::clone(&sk_ok);
                        let entered_tx = entered_cf_wait_tx.clone();
                        let exited_tx = exited_cf_wait_tx.clone();
                        let received_cf = Arc::clone(&received_cf_record_srv);
                        let rel_rx = release_tail_rx.clone();
                        conns.spawn(async move {
                            run_mock_auth_probe_server(
                                sock,
                                MockAuthProbeConfig {
                                    cert_chain: chain,
                                    signing_key: sk,
                                    fault: MockAuthProbeFault::None,
                                    use_hrr: false,
                                    tail_hooks: Some(MockAuthProbeTailHooks {
                                        entered_cf_wait_tx: entered_tx,
                                        exited_cf_wait_tx: exited_tx,
                                        received_cf_record: received_cf,
                                        release_after_cf_wait_rx: Some(rel_rx),
                                    }),
                                },
                            )
                            .await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        let policy_ok = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![pin_ok],
            unix_now: Some(1_800_000_000),
        };
        let opts = FallbackProbeOptions {
            proxy_protocol: ProxyProtocolVersion::Disabled,
            rtt_sample_count: 3,
        };
        let before = tokio::time::Instant::now();
        let (outcome, shaping) = verify_fallback_identity_fast(
            &addr.to_string(),
            None,
            "localhost",
            Duration::from_secs(5),
            opts,
            &policy_ok,
        )
        .await;
        let after = tokio::time::Instant::now();
        assert!(
            after.saturating_duration_since(before) < Duration::from_secs(1),
            "Stage 1 must return immediately without waiting for 4s NST or extra RTT probes (elapsed={:?})",
            after.saturating_duration_since(before)
        );
        assert_eq!(
            accept_count_ok.load(Ordering::SeqCst),
            1,
            "Stage 1 must open exactly 1 TCP connection (zero extra RTT dials)"
        );
        tokio::time::timeout(
            Duration::from_secs(1),
            entered_cf_wait_rx.wait_for(|&entered| entered),
        )
        .await
        .expect("mock server must signal entered_cf_wait immediately after flushing ServerFinished")
        .expect("entered_cf_wait channel open");
        assert!(
            *entered_cf_wait_rx.borrow(),
            "mock server must have flushed ServerFinished and entered its ClientFinished wait"
        );
        assert!(
            !*exited_cf_wait_rx.borrow(),
            "Stage 1 must return while mock server is STILL actively parked waiting for ClientFinished"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                exited_cf_wait_rx.wait_for(|&exited| exited),
            )
            .await
            .is_err(),
            "mock server must remain actively parked in its ClientFinished read while Stage 2 session is held"
        );
        assert!(
            !*exited_cf_wait_rx.borrow(),
            "mock server must still not have exited ClientFinished wait before shaping session drop"
        );
        assert!(
            shaping.is_some(),
            "Authenticated Stage 1 must yield Stage 2 shaping session"
        );
        match outcome {
            FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                sni,
                leaf_cert_sha256,
                pubkey,
                verified_at,
            }) => {
                assert_eq!(sni, "localhost");
                assert_eq!(leaf_cert_sha256, pin_ok);
                assert_eq!(pubkey, fp_ok);
                assert!(verified_at >= before && verified_at <= after);
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }
        drop(shaping);
        tokio::time::timeout(
            Duration::from_secs(1),
            exited_cf_wait_rx.wait_for(|&exited| exited),
        )
        .await
        .expect("dropping Stage 2 shaping session must unblock mock server ClientFinished read")
        .expect("exited_cf_wait channel open");
        assert!(
            *exited_cf_wait_rx.borrow(),
            "mock server must exit ClientFinished wait once Stage 2 shaping session is dropped"
        );
        assert!(
            !received_cf_record.load(Ordering::SeqCst),
            "Stage 1 must never transmit ClientFinished before Stage 2 runs"
        );
        let _ = release_tail_tx.send(true);
        let _ = stop_ok_tx.send(true);
        srv_ok.await.unwrap();
        assert_eq!(accept_count_ok.load(Ordering::SeqCst), 1);

        // Case 2: Pin-mismatched (KeyPossessionProven) peer returns immediately (< 1s)
        // with None shaping session and exact accept_count == 1 so conflict latching
        // is never blocked by NST or extra RTT probes.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let chain_kp = vec![leaf_ok, ca_cert.clone()];
        let sk_kp = test_signing_key(&key_ok);
        let accept_count_kp = Arc::new(AtomicUsize::new(0));
        let accept_count_kp_srv = Arc::clone(&accept_count_kp);
        let (stop_kp_tx, mut stop_kp_rx) = watch::channel(false);
        let srv_kp = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_kp_rx.changed() => {
                        if changed.is_err() || *stop_kp_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener2.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        accept_count_kp_srv.fetch_add(1, Ordering::SeqCst);
                        let chain = chain_kp.clone();
                        let sk = Arc::clone(&sk_kp);
                        conns.spawn(async move {
                            run_mock_auth_probe_server(
                                sock,
                                MockAuthProbeConfig {
                                    cert_chain: chain,
                                    signing_key: sk,
                                    fault: MockAuthProbeFault::None,
                                    use_hrr: false,
                                    tail_hooks: None,
                                },
                            )
                            .await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });
        let policy_bad_pin = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert]),
            pinned_cert_sha256: vec![CertSha256([0xff_u8; 32])],
            unix_now: Some(1_800_000_000),
        };
        let before2 = tokio::time::Instant::now();
        let (outcome2, shaping2) = verify_fallback_identity_fast(
            &addr2.to_string(),
            None,
            "localhost",
            Duration::from_secs(5),
            opts,
            &policy_bad_pin,
        )
        .await;
        assert!(
            before2.elapsed() < Duration::from_secs(1),
            "KeyPossessionProven must return immediately without NST/RTT wait (elapsed={:?})",
            before2.elapsed()
        );
        assert_eq!(
            accept_count_kp.load(Ordering::SeqCst),
            1,
            "KeyPossessionProven path must open exactly 1 TCP connection (zero extra RTT dials)"
        );
        assert!(shaping2.is_none());
        match outcome2 {
            FallbackIdentityOutcome::KeyPossessionProven { pubkey, .. } => {
                assert_eq!(pubkey, fp_ok);
            }
            other => panic!("expected KeyPossessionProven, got {other:?}"),
        }
        let _ = stop_kp_tx.send(true);
        srv_kp.await.unwrap();
        assert_eq!(accept_count_kp.load(Ordering::SeqCst), 1);
    }

    struct CountingStream<S> {
        inner: S,
        read_calls: Arc<std::sync::atomic::AtomicUsize>,
        read_bytes: Arc<std::sync::atomic::AtomicUsize>,
        write_calls: Arc<std::sync::atomic::AtomicUsize>,
        written_bytes: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl<S> CountingStream<S> {
        fn new(
            inner: S,
            read_calls: Arc<std::sync::atomic::AtomicUsize>,
            read_bytes: Arc<std::sync::atomic::AtomicUsize>,
            write_calls: Arc<std::sync::atomic::AtomicUsize>,
            written_bytes: Arc<std::sync::atomic::AtomicUsize>,
        ) -> Self {
            Self {
                inner,
                read_calls,
                read_bytes,
                write_calls,
                written_bytes,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            use std::sync::atomic::Ordering;
            self.read_calls.fetch_add(1, Ordering::SeqCst);
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(res, Poll::Ready(Ok(()))) {
                let delta = buf.filled().len().saturating_sub(before);
                if delta > 0 {
                    self.read_bytes.fetch_add(delta, Ordering::SeqCst);
                }
            }
            res
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            use std::sync::atomic::Ordering;
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = res {
                self.written_bytes.fetch_add(n, Ordering::SeqCst);
            }
            res
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            use std::sync::atomic::Ordering;
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            let res = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
            if let Poll::Ready(Ok(n)) = res {
                self.written_bytes.fetch_add(n, Ordering::SeqCst);
            }
            res
        }

        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn expired_stage2_shaping_deadline_returns_none_with_zero_writes() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::{net::TcpListener, sync::watch};

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("Expired Stage2 CA");
        let (leaf_ok, key_ok, pin_ok, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "Expired Stage2 CA",
            &ca_kp,
            "localhost",
            25,
        );
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![pin_ok],
            unix_now: Some(1_800_000_000),
        };

        // Case 1: Already-expired `overall_deadline` passed into
        // `collect_verified_handshake_profile_tail` over an abstract counting
        // AsyncRead+AsyncWrite stream must return None with 0 poll_write calls,
        // 0 written bytes, and 0 poll_read calls.
        {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let read_calls = Arc::new(AtomicUsize::new(0));
            let read_bytes = Arc::new(AtomicUsize::new(0));
            let write_calls = Arc::new(AtomicUsize::new(0));
            let written_bytes = Arc::new(AtomicUsize::new(0));
            let counting_c_io = CountingStream::new(
                c_io,
                Arc::clone(&read_calls),
                Arc::clone(&read_bytes),
                Arc::clone(&write_calls),
                Arc::clone(&written_bytes),
            );
            let (entered_tx, mut entered_rx) = watch::channel(false);
            let (exited_tx, mut exited_rx) = watch::channel(false);
            let received_cf = Arc::new(AtomicBool::new(false));
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok.clone(), ca_cert.clone()],
                    signing_key: test_signing_key(&key_ok),
                    fault: MockAuthProbeFault::None,
                    use_hrr: false,
                    tail_hooks: Some(MockAuthProbeTailHooks {
                        entered_cf_wait_tx: entered_tx,
                        exited_cf_wait_tx: exited_tx,
                        received_cf_record: Arc::clone(&received_cf),
                        release_after_cf_wait_rx: None,
                    }),
                },
            ));

            let now = tokio::time::Instant::now();
            let (identity, maybe_tail) = handshake_client::verify_server_handshake_identity(
                counting_c_io,
                "localhost",
                now,
                &policy,
            )
            .await;
            assert!(matches!(
                identity,
                FallbackIdentityOutcome::Authenticated(_)
            ));
            let tail = maybe_tail.expect("authenticated Stage 1 must yield tail");

            tokio::time::timeout(Duration::from_secs(1), entered_rx.wait_for(|&v| v))
                .await
                .expect("server entered cf wait")
                .expect("watch open");
            assert!(!*exited_rx.borrow());

            // Reset client counters right before invoking Stage 2 with an already-expired deadline.
            read_calls.store(0, Ordering::SeqCst);
            read_bytes.store(0, Ordering::SeqCst);
            write_calls.store(0, Ordering::SeqCst);
            written_bytes.store(0, Ordering::SeqCst);

            let expired_deadline = tokio::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(5)).await;

            let profile = handshake_client::collect_verified_handshake_profile_tail(
                tail,
                Duration::from_millis(200),
                expired_deadline,
            )
            .await;
            assert!(
                profile.is_none(),
                "already-expired Stage 2 deadline must return None"
            );
            assert_eq!(
                write_calls.load(Ordering::SeqCst),
                0,
                "already-expired Stage 2 must execute zero poll_write calls"
            );
            assert_eq!(
                written_bytes.load(Ordering::SeqCst),
                0,
                "already-expired Stage 2 must write zero bytes"
            );
            assert_eq!(
                read_calls.load(Ordering::SeqCst),
                0,
                "already-expired Stage 2 must execute zero poll_read calls"
            );

            tokio::time::timeout(Duration::from_secs(1), exited_rx.wait_for(|&v| v))
                .await
                .expect("dropping expired tail closes stream")
                .expect("watch open");
            assert!(
                !received_cf.load(Ordering::SeqCst),
                "mock server must not receive ClientFinished when Stage 2 deadline is expired"
            );
            srv.await.expect("srv join");
        }

        // Case 2: `overall_deadline` expires while awaiting initial-flight NSTs
        // inside `collect_verified_handshake_profile_tail`; Stage 2 must bail
        // BEFORE encrypting/writing ClientFinished with 0 poll_write calls and 0 bytes.
        {
            let (c_io, s_io) = tokio::io::duplex(65_536);
            let read_calls = Arc::new(AtomicUsize::new(0));
            let read_bytes = Arc::new(AtomicUsize::new(0));
            let write_calls = Arc::new(AtomicUsize::new(0));
            let written_bytes = Arc::new(AtomicUsize::new(0));
            let counting_c_io = CountingStream::new(
                c_io,
                Arc::clone(&read_calls),
                Arc::clone(&read_bytes),
                Arc::clone(&write_calls),
                Arc::clone(&written_bytes),
            );
            let (entered_tx, mut entered_rx) = watch::channel(false);
            let (exited_tx, mut exited_rx) = watch::channel(false);
            let received_cf = Arc::new(AtomicBool::new(false));
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok.clone(), ca_cert.clone()],
                    signing_key: test_signing_key(&key_ok),
                    fault: MockAuthProbeFault::None,
                    use_hrr: false,
                    tail_hooks: Some(MockAuthProbeTailHooks {
                        entered_cf_wait_tx: entered_tx,
                        exited_cf_wait_tx: exited_tx,
                        received_cf_record: Arc::clone(&received_cf),
                        release_after_cf_wait_rx: None,
                    }),
                },
            ));

            let now = tokio::time::Instant::now();
            let (identity, maybe_tail) = handshake_client::verify_server_handshake_identity(
                counting_c_io,
                "localhost",
                now,
                &policy,
            )
            .await;
            assert!(matches!(
                identity,
                FallbackIdentityOutcome::Authenticated(_)
            ));
            let tail = maybe_tail.expect("authenticated Stage 1 must yield tail");

            tokio::time::timeout(Duration::from_secs(1), entered_rx.wait_for(|&v| v))
                .await
                .expect("server entered cf wait")
                .expect("watch open");

            write_calls.store(0, Ordering::SeqCst);
            written_bytes.store(0, Ordering::SeqCst);

            // Short deadline (< 50ms initial-flight NST wait floor) so the NST
            // loop runs and times out right at `overall_deadline`.
            let tight_deadline = tokio::time::Instant::now() + Duration::from_millis(20);
            let profile = handshake_client::collect_verified_handshake_profile_tail(
                tail,
                Duration::from_millis(200),
                tight_deadline,
            )
            .await;
            assert!(
                profile.is_none(),
                "Stage 2 deadline expiring during initial-flight NST wait must return None"
            );
            assert_eq!(
                write_calls.load(Ordering::SeqCst),
                0,
                "Stage 2 expiring before ClientFinished must make zero poll_write calls"
            );
            assert_eq!(
                written_bytes.load(Ordering::SeqCst),
                0,
                "Stage 2 expiring before ClientFinished must write zero bytes"
            );

            tokio::time::timeout(Duration::from_secs(1), exited_rx.wait_for(|&v| v))
                .await
                .expect("dropping expired tail closes stream")
                .expect("watch open");
            assert!(
                !received_cf.load(Ordering::SeqCst),
                "mock server must not receive ClientFinished when deadline expired in NST wait"
            );
            srv.await.expect("srv join");
        }

        // Case 3: `FallbackShapingSession::collect_profile_until` with an already-
        // expired `shared_deadline` returns None immediately before `timeout_at`,
        // delivering 0 wire bytes after ServerFinished and 0 extra RTT dials.
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let chain = vec![leaf_ok, ca_cert];
            let sk = test_signing_key(&key_ok);
            let accept_count = Arc::new(AtomicUsize::new(0));
            let accept_count_srv = Arc::clone(&accept_count);
            let srv_read_calls = Arc::new(AtomicUsize::new(0));
            let srv_read_bytes = Arc::new(AtomicUsize::new(0));
            let srv_write_calls = Arc::new(AtomicUsize::new(0));
            let srv_written_bytes = Arc::new(AtomicUsize::new(0));
            let srv_read_calls_clone = Arc::clone(&srv_read_calls);
            let srv_read_bytes_clone = Arc::clone(&srv_read_bytes);
            let srv_write_calls_clone = Arc::clone(&srv_write_calls);
            let srv_written_bytes_clone = Arc::clone(&srv_written_bytes);
            let (entered_tx, mut entered_rx) = watch::channel(false);
            let (exited_tx, mut exited_rx) = watch::channel(false);
            let received_cf = Arc::new(AtomicBool::new(false));
            let received_cf_srv = Arc::clone(&received_cf);
            let (stop_tx, mut stop_rx) = watch::channel(false);

            let srv = tokio::spawn(async move {
                let mut conns = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        accepted = listener.accept() => {
                            let Ok((sock, _)) = accepted else { break };
                            accept_count_srv.fetch_add(1, Ordering::SeqCst);
                            let counting_sock = CountingStream::new(
                                sock,
                                Arc::clone(&srv_read_calls_clone),
                                Arc::clone(&srv_read_bytes_clone),
                                Arc::clone(&srv_write_calls_clone),
                                Arc::clone(&srv_written_bytes_clone),
                            );
                            let chain_c = chain.clone();
                            let sk_c = Arc::clone(&sk);
                            let entered_c = entered_tx.clone();
                            let exited_c = exited_tx.clone();
                            let received_c = Arc::clone(&received_cf_srv);
                            conns.spawn(async move {
                                run_mock_auth_probe_server(
                                    counting_sock,
                                    MockAuthProbeConfig {
                                        cert_chain: chain_c,
                                        signing_key: sk_c,
                                        fault: MockAuthProbeFault::None,
                                        use_hrr: false,
                                        tail_hooks: Some(MockAuthProbeTailHooks {
                                            entered_cf_wait_tx: entered_c,
                                            exited_cf_wait_tx: exited_c,
                                            received_cf_record: received_c,
                                            release_after_cf_wait_rx: None,
                                        }),
                                    },
                                )
                                .await;
                            });
                        }
                    }
                }
                conns.abort_all();
                while conns.join_next().await.is_some() {}
            });

            let opts = FallbackProbeOptions {
                proxy_protocol: ProxyProtocolVersion::Disabled,
                rtt_sample_count: 3,
            };
            let (outcome, shaping) = verify_fallback_identity_fast(
                &addr.to_string(),
                None,
                "localhost",
                Duration::from_secs(5),
                opts,
                &policy,
            )
            .await;
            assert!(matches!(outcome, FallbackIdentityOutcome::Authenticated(_)));
            let session = shaping.expect("Stage 1 must yield shaping session");

            tokio::time::timeout(Duration::from_secs(1), entered_rx.wait_for(|&v| v))
                .await
                .expect("server entered cf wait")
                .expect("watch open");
            assert!(!*exited_rx.borrow());
            let bytes_before_stage2 = srv_read_bytes.load(Ordering::SeqCst);

            let expired_shared_deadline = tokio::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(5)).await;

            let profile = session
                .collect_profile_until(Duration::from_millis(200), expired_shared_deadline)
                .await;
            assert!(
                profile.is_none(),
                "FallbackShapingSession::collect_profile_until with expired shared_deadline must return None"
            );

            tokio::time::timeout(Duration::from_secs(1), exited_rx.wait_for(|&v| v))
                .await
                .expect("expired collect_profile_until drops stream")
                .expect("watch open");
            assert_eq!(
                srv_read_bytes.load(Ordering::SeqCst),
                bytes_before_stage2,
                "expired collect_profile_until must write zero additional wire bytes to peer"
            );
            assert!(
                !received_cf.load(Ordering::SeqCst),
                "expired collect_profile_until must never transmit ClientFinished"
            );
            assert_eq!(
                accept_count.load(Ordering::SeqCst),
                1,
                "expired collect_profile_until must open zero extra RTT connections"
            );

            let _ = stop_tx.send(true);
            srv.await.expect("srv join");
            assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        }
    }

    // -------------------------------------------------------------------------
    // Wave 1 Security Hardening Regression Tests (STEALTH-01..07 + Info #1/#2)
    // -------------------------------------------------------------------------

    /// Controllable mock transport whose write half can be deterministically
    /// gated to `Poll::Pending` (simulating TCP zero-window / write backpressure).
    struct GatedWriteStream<S> {
        inner: S,
        writable: Arc<std::sync::atomic::AtomicBool>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for GatedWriteStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for GatedWriteStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.writable.load(std::sync::atomic::Ordering::Acquire) {
                *self.write_waker.lock().expect("waker lock") = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !self.writable.load(std::sync::atomic::Ordering::Acquire) {
                *self.write_waker.lock().expect("waker lock") = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stealth_01_key_update_interleaved_under_zero_window_bounded_and_aborts() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        // Part A: Zero-window peer interleaving 32× KeyUpdate(1) + 1B app data
        // cannot bypass wire_write_buf / pending KeyUpdate cap.
        {
            let peer_to_ours = Zeroizing::new(vec![0x71_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0x72_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(256 * 1024);
            let writable = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let gated = GatedWriteStream {
                inner: raw_ours,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
            };
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let mut stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );

            // Enqueue 3 rounds × (32× KeyUpdate(1) + 1B CT_APPLICATION_DATA).
            let mut wire_attack = Vec::new();
            for _round in 0..3 {
                for _ in 0..record::MAX_USELESS_RECORDS {
                    let ku = peer_write
                        .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
                        .unwrap();
                    wire_attack.extend_from_slice(&ku);
                    peer_write.update_keys().unwrap();
                }
                let one_byte = peer_write
                    .encrypt_record(record::CT_APPLICATION_DATA, b"x", 0)
                    .unwrap();
                wire_attack.extend_from_slice(&one_byte);
            }
            raw_peer.write_all(&wire_attack).await.unwrap();

            let mut sink = [0_u8; 64];
            let mut read_err = None;
            for _ in 0..16 {
                match stream.read(&mut sink).await {
                    Ok(0) => panic!("unexpected clean EOF"),
                    Ok(_) => {}
                    Err(e) => {
                        read_err = Some(e);
                        break;
                    }
                }
            }
            let err = read_err.expect("interleaved KeyUpdate(1) under zero window must abort");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(
                stream.wire_write_buf_len() <= 64 * 1024 + 64,
                "wire_write_buf must stay strictly bounded, got {} bytes",
                stream.wire_write_buf_len()
            );

            // Unblock writes and confirm the peer receives the 4 queued KeyUpdate(0)
            // replies followed by a fatal UnexpectedMessage(10) alert under synced keys.
            writable.store(true, Ordering::Release);
            let _ = stream.flush().await;
            for _ in 0..4 {
                let mut hdr = [0_u8; 5];
                raw_peer.read_exact(&mut hdr).await.unwrap();
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = vec![0_u8; len];
                raw_peer.read_exact(&mut body).await.unwrap();
                let (ct, pt) = peer_read.decrypt_record(hdr, &mut body).unwrap();
                assert_eq!((ct, pt), (record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]));
                peer_read.update_keys().unwrap();
            }
            let alert = read_and_decrypt_alert(&mut raw_peer, &mut peer_read).await;
            assert_eq!(alert, (record::CT_ALERT, vec![2, 10]));
        }

        // Part B: Legitimate KeyUpdate(1) interleaved with app data when peer
        // drains writes succeeds repeatedly without false positives.
        {
            let peer_to_ours = Zeroizing::new(vec![0x73_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0x74_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let mut stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                    record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                );

            for i in 0_u8..10 {
                let ku = peer_write
                    .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
                    .unwrap();
                peer_write.update_keys().unwrap();
                let app = peer_write
                    .encrypt_record(record::CT_APPLICATION_DATA, &[i], 0)
                    .unwrap();
                raw_peer.write_all(&ku).await.unwrap();
                raw_peer.write_all(&app).await.unwrap();

                let mut b = [0_u8; 1];
                stream.read_exact(&mut b).await.expect("legit KeyUpdate ok");
                assert_eq!(b[0], i);

                let mut hdr = [0_u8; 5];
                raw_peer.read_exact(&mut hdr).await.unwrap();
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = vec![0_u8; len];
                raw_peer.read_exact(&mut body).await.unwrap();
                let (ct, pt) = peer_read.decrypt_record(hdr, &mut body).unwrap();
                assert_eq!((ct, pt), (record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]));
                peer_read.update_keys().unwrap();
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stealth_02_brotli_compressed_cert_rejects_wbits24_islast0_and_accepts_large_wbits_islast1()
     {
        fn encode_brotli_wbits24_single_block(raw: &[u8]) -> Vec<u8> {
            assert!(!raw.is_empty() && raw.len() <= 65_536);
            let mlen_m1 = (raw.len() - 1) as u32;
            let hdr = 0x0f_u32 | (mlen_m1 << 7) | (1_u32 << 23);
            let mut out = Vec::with_capacity(4 + raw.len());
            out.extend_from_slice(&hdr.to_le_bytes()[..3]);
            out.extend_from_slice(raw);
            out.push(0x03);
            out
        }

        // 1. Craft a 9-byte valid RFC 7932 Brotli stream with WBITS=24 and two
        //    non-final metablocks (ISLAST=0, next_block_header=0x00 != 0x03) so
        //    brotli-decompressor skips ringbuffer shrinking and requests a full
        //    (1 << 24) + 66 = 16,777,282 byte heap allocation:
        //    - Block 1: WBITS=24 (0b1111), ISLAST=0, MNIBBLES=4, MLEN=1, ISUNCOMPRESSED=1 -> [0x0f, 0x00, 0x80], data='A'
        //    - Block 2: ISLAST=0, MNIBBLES=4, MLEN=1, ISUNCOMPRESSED=1, 4 pad bits -> [0x00, 0x00, 0x08], data='B'
        //    - Block 3: ISLAST=1, ISEMPTY=1 -> [0x03]
        let malicious_wbits24_islast0 = [0x0f_u8, 0x00, 0x80, 0x41, 0x00, 0x00, 0x08, 0x42, 0x03];
        let mut sanity = Vec::new();
        brotli_decompressor::BrotliDecompress(
            &mut std::io::Cursor::new(&malicious_wbits24_islast0),
            &mut sanity,
        )
        .expect("unbounded StandardAlloc accepts valid 9-byte WBITS=24 ISLAST=0 stream");
        assert_eq!(sanity, b"AB");

        // 2. Encode a legitimate single-metablock WBITS=24 stream followed by
        //    ISLAST+ISEMPTY (0x03), which brotli-decompressor shrinks cleanly
        //    into ~2 × cert_body.len() (< 1 MiB) — matching real CDN lgwin=22..24 certs.

        let cert = generate_self_signed_ed25519_cert("brotli-wbits24.test").expect("cert");
        let pin = CertSha256(cert.cert_sha256);
        let signing_key = test_signing_key(&cert.key_der);
        let cert_body = build_certificate_body(&[cert.cert_der.as_ref()]);
        let valid_wbits24_islast1 = encode_brotli_wbits24_single_block(&cert_body);

        // Sanity check that valid_wbits24_islast1 decompresses cleanly to cert_body.
        let mut dec_check = Vec::new();
        brotli_decompressor::BrotliDecompress(
            &mut std::io::Cursor::new(&valid_wbits24_islast1),
            &mut dec_check,
        )
        .expect("valid WBITS=24 single-block stream");
        assert_eq!(dec_check, cert_body);

        for (expect_ok, uncomp_len, payload) in [
            (false, 2_usize, malicious_wbits24_islast0.to_vec()),
            (true, cert_body.len(), valid_wbits24_islast1),
        ] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).unwrap();
            let server_pub = server_priv.public_key().unwrap();
            let short_id = ShortId::generate(&mut rng);
            let cert_c = cert.cert_der.clone();
            let sk = Arc::clone(&signing_key);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream).await.unwrap();
                let ch = outcome.parsed.unwrap();
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .unwrap();
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x33_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);

                let mut comp_body = Vec::new();
                comp_body.extend_from_slice(&0x0002_u16.to_be_bytes());
                comp_body.push(((uncomp_len >> 16) & 0xff) as u8);
                comp_body.push(((uncomp_len >> 8) & 0xff) as u8);
                comp_body.push((uncomp_len & 0xff) as u8);
                comp_body.push(((payload.len() >> 16) & 0xff) as u8);
                comp_body.push(((payload.len() >> 8) & 0xff) as u8);
                comp_body.push((payload.len() & 0xff) as u8);
                comp_body.extend_from_slice(&payload);
                let comp_msg = wrap_hs_msg(0x19, &comp_body);
                tr.update(&comp_msg);

                let pre_cv = tr.current_hash();
                let signer = sk
                    .choose_scheme(&[rustls::SignatureScheme::ED25519])
                    .unwrap();
                let sig = signer
                    .sign(&key_schedule::server_certificate_verify_message(&pre_cv))
                    .unwrap();
                let mut cv_body = vec![0x08, 0x07];
                cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&sig);
                let cv_msg = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_msg);
                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let sf_msg = wrap_hs_msg(0x14, &sf_vd);
                let _ = cert_c;

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&comp_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&sf_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                if expect_ok {
                    let (cf_t, _) = io.read_record().await.expect("client finished");
                    assert_eq!(cf_t, record::CT_HANDSHAKE);
                    Ok(())
                } else {
                    Err(io.read_record().await.unwrap_err())
                }
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "brotli-wbits24.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            let res = connect_stealth_tls(client_io, &cfg).await;
            if expect_ok {
                assert!(
                    res.is_ok(),
                    "legitimate WBITS=24 ISLAST=1 Brotli cert must succeed: {:?}",
                    res.err()
                );
                assert!(srv.await.unwrap().is_ok());
            } else {
                assert!(res.is_err(), "WBITS=24 ISLAST=0 must be rejected");
                let srv_err = srv.await.unwrap().expect_err("expected BadCertificate(42)");
                assert!(
                    srv_err.to_string().contains("42"),
                    "expected BadCertificate(42), got {srv_err}"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn stealth_03_rfc8446_key_change_record_boundaries_enforce_unexpected_message() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        // (a) ServerHello + trailing handshake byte in same plaintext record -> UnexpectedMessage(10).
        // (b) HRR + pre-stuffed second ServerHello in same plaintext record -> UnexpectedMessage(10).
        for is_hrr in [false, true] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).unwrap();
            let server_pub = server_priv.public_key().unwrap();
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("bound-sh.test").unwrap();
            let pin = CertSha256(cert.cert_sha256);

            let (client_io, mut server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let outcome = read_client_hello_from_stream(&mut server_io).await.unwrap();
                let ch = outcome.parsed.unwrap();
                let mut sh_body = vec![0x03, 0x03];
                if is_hrr {
                    sh_body.extend_from_slice(&[
                        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02,
                        0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
                        0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                    ]);
                } else {
                    sh_body.extend_from_slice(&[0x44_u8; 32]);
                }
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                let exts: Vec<u8> = if is_hrr {
                    vec![
                        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x17,
                    ]
                } else {
                    let srv_k =
                        aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                            .unwrap();
                    let srv_p = srv_k.compute_public_key().unwrap();
                    let mut e = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                    e.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                    e.extend_from_slice(&32_u16.to_be_bytes());
                    e.extend_from_slice(srv_p.as_ref());
                    e
                };
                sh_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&exts);

                let mut coalesced_hs = wrap_hs_msg(0x02, &sh_body);
                // Append illegal trailing handshake bytes inside the SAME plaintext record.
                coalesced_hs.extend_from_slice(&wrap_hs_msg(0x02, &sh_body));
                let rec = record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                    record::CT_HANDSHAKE,
                    &coalesced_hs,
                );
                server_io.write_all(&rec).await.unwrap();
                server_io.flush().await.unwrap();

                let mut alert_rec = [0_u8; 7];
                server_io.read_exact(&mut alert_rec).await.unwrap();
                alert_rec
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "bound-sh.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
            let alert_rec = srv.await.unwrap();
            assert_eq!(alert_rec, [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 10]);
        }

        // (c) ServerFinished + trailing handshake bytes in same encrypted record -> UnexpectedMessage(10).
        {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).unwrap();
            let server_pub = server_priv.public_key().unwrap();
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("bound-sf.test").unwrap();
            let pin = CertSha256(cert.cert_sha256);
            let signing_key = test_signing_key(&cert.key_der);

            let (client_io, mut server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let outcome = read_client_hello_from_stream(&mut server_io).await.unwrap();
                let ch = outcome.parsed.unwrap();
                let mut io = record::HandshakeIo::new(server_io, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .unwrap();
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);
                let cert_msg =
                    wrap_hs_msg(0x0b, &build_certificate_body(&[cert.cert_der.as_ref()]));
                tr.update(&cert_msg);
                let signer = signing_key
                    .choose_scheme(&[rustls::SignatureScheme::ED25519])
                    .unwrap();
                let sig = signer
                    .sign(&key_schedule::server_certificate_verify_message(
                        &tr.current_hash(),
                    ))
                    .unwrap();
                let mut cv_body = vec![0x08, 0x07];
                cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&sig);
                let cv_msg = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_msg);
                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let sf_msg = wrap_hs_msg(0x14, &sf_vd);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&sf_msg);
                // Illegal trailing handshake bytes after ServerFinished in the same record.
                flight.extend_from_slice(&[0x04, 0x00, 0x00, 0x01, 0xaa]);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                io.read_record().await.unwrap_err()
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "bound-sf.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
            let srv_err = srv.await.unwrap();
            assert!(
                srv_err.to_string().contains("10"),
                "expected UnexpectedMessage(10), got {srv_err}"
            );
        }

        // (d) ClientFinished + trailing handshake bytes in same encrypted record -> server
        //     emits UnexpectedMessage(10) encrypted under server_application_traffic_secret_0.
        {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).unwrap();
            let server_pub = server_priv.public_key().unwrap();
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("bound-cf.test").unwrap();
            let signing_key = test_signing_key(&cert.key_der);
            let provider = ServerCertProvider::PinnedSelfSigned {
                certs: vec![cert.cert_der.clone()],
                signing_key,
                profile: FallbackProfile {
                    cipher_suite: Some(suite),
                    key_share_group: Some(client_hello::GROUP_X25519),
                    sent_ccs: false,
                    ..FallbackProfile::default()
                },
            };

            let (mut client_io, mut server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let outcome = read_client_hello_from_stream(&mut server_io).await.unwrap();
                let parsed = outcome.parsed.unwrap();
                let ecdhe = server_priv.agree(&parsed.auth_x25519_pub.unwrap()).unwrap();
                let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                let auth_key = derive_auth_key(&ecdhe, &salt).unwrap();
                accept_stealth_tls(
                    server_io,
                    &parsed,
                    outcome.trailing_wire,
                    &auth_key,
                    &provider,
                )
                .await
            });

            let built = build_client_hello(
                &mut rng,
                FingerprintProfile::Chrome,
                "bound-cf.test",
                Some(StealthAuthInput {
                    server_public_key: server_pub,
                    short_id,
                    unix_now: 1_750_000_000,
                }),
                true,
            )
            .unwrap();
            client_io.write_all(&built.wire_record).await.unwrap();
            client_io.flush().await.unwrap();

            let mut hdr = [0_u8; 5];
            client_io.read_exact(&mut hdr).await.unwrap();
            let sh_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut sh_raw = vec![0_u8; sh_len];
            client_io.read_exact(&mut sh_raw).await.unwrap();
            let sh = handshake_client::parse_server_hello(&sh_raw[4..]).unwrap();
            let (_, server_share) = sh.server_key_share.unwrap();
            let shared = auth::x25519_agree(
                &built.keys.x25519_priv,
                server_share.as_slice().try_into().unwrap(),
            )
            .unwrap();
            let mut tr = key_schedule::Transcript::new(suite);
            tr.update(&built.handshake_msg);
            tr.update(&sh_raw);
            let hs_sec =
                key_schedule::HandshakeSecrets::derive(suite, &*shared, &tr.current_hash())
                    .unwrap();
            let mut srv_hs =
                record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap();
            let mut cli_hs =
                record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone()).unwrap();

            let mut hs_buf = Vec::new();
            let mut saw_sf = false;
            while !saw_sf {
                let mut rh = [0_u8; 5];
                client_io.read_exact(&mut rh).await.unwrap();
                let rlen = usize::from(u16::from_be_bytes([rh[3], rh[4]]));
                let mut rbody = vec![0_u8; rlen];
                client_io.read_exact(&mut rbody).await.unwrap();
                let (_, pt) = srv_hs.decrypt_record(rh, &mut rbody).unwrap();
                hs_buf.extend_from_slice(&pt);
                while hs_buf.len() >= 4 {
                    let mlen = ((usize::from(hs_buf[1])) << 16)
                        | ((usize::from(hs_buf[2])) << 8)
                        | usize::from(hs_buf[3]);
                    if hs_buf.len() < 4 + mlen {
                        break;
                    }
                    let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                    tr.update(&msg);
                    if msg[0] == 0x14 {
                        saw_sf = true;
                    }
                }
            }
            let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();
            let mut srv_app =
                record::RecordCipher::from_secret(suite, app_sec.server_app_secret).unwrap();
            let cf_vd = key_schedule::compute_finished_verify_data(
                suite,
                &hs_sec.client_hs_secret,
                &tr.current_hash(),
            )
            .unwrap();
            let mut cf_plus_trailing = wrap_hs_msg(0x14, &cf_vd);
            cf_plus_trailing.extend_from_slice(&[24, 0, 0, 1, 0]);
            let cf_rec = cli_hs
                .encrypt_record(record::CT_HANDSHAKE, &cf_plus_trailing, 0)
                .unwrap();
            client_io.write_all(&cf_rec).await.unwrap();
            client_io.flush().await.unwrap();

            let alert = read_and_decrypt_alert(&mut client_io, &mut srv_app).await;
            assert_eq!(alert, (record::CT_ALERT, vec![2, 10]));
            assert!(srv.await.unwrap().is_err());
        }

        // (e) KeyUpdate + trailing handshake message in same record -> UnexpectedMessage(10).
        {
            let k = Zeroizing::new(vec![0x77_u8; 32]);
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut pw = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut pr = record::RecordCipher::from_secret(suite, k.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, k.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, k).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            // Coalesce KeyUpdate(0) || KeyUpdate(0) inside one TLS record.
            let bad = pw
                .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 0, 24, 0, 0, 1, 0], 0)
                .unwrap();
            rp.write_all(&bad).await.unwrap();
            let mut b = [0_u8; 4];
            assert!(st.read(&mut b).await.is_err());
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut pr).await,
                (record::CT_ALERT, vec![2, 10])
            );
        }
    }

    #[tokio::test]
    async fn stealth_04_fallback_rate_limit_clamps_after_bytes_crossing_for_low_rate_small_burst() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let backend = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            // Send 512B unthrottled allowance + 4096B throttled tail in a single write.
            let mut payload = vec![0x41_u8; 512];
            payload.extend_from_slice(&vec![0x42_u8; 4096]);
            let _ = sock.write_all(&payload).await;
            let _ = sock.flush().await;
            let mut drain = [0_u8; 64];
            let _ = sock.read(&mut drain).await;
        });

        let (mut client_end, relay_end) = tokio::io::duplex(32 * 1024);
        let limits = FallbackRelayLimits {
            idle_timeout: Some(Duration::from_secs(2)),
            upload: None,
            // Low rate (< 16 KiB/s) + explicit small burst (< 16 KiB) + non-zero after_bytes.
            // Without crossing clamp, a single 4608B read would stall ALL bytes (including the
            // 512B unthrottled prefix) for (4096 - 128) / 128 = 31 seconds!
            download: Some(FallbackDirectionLimit {
                after_bytes: 512,
                bytes_per_sec: 128,
                burst_bytes: 128,
            }),
        };
        let relay = tokio::spawn(async move {
            relay_to_fallback_with_limits(
                relay_end,
                &[],
                &addr.to_string(),
                Duration::from_secs(2),
                limits,
            )
            .await
        });

        // The 512 unthrottled `after_bytes` must arrive immediately without waiting
        // on the throttled 4096-byte tail.
        let mut prefix = [0_u8; 512];
        tokio::time::timeout(
            Duration::from_millis(500),
            client_end.read_exact(&mut prefix),
        )
        .await
        .expect("unthrottled after_bytes must not stall on low-rate crossing read")
        .expect("read unthrottled prefix");
        assert!(prefix.iter().all(|&b| b == 0x41));

        // The first burst (128B) of throttled data must also arrive promptly.
        let mut first_burst = [0_u8; 128];
        tokio::time::timeout(
            Duration::from_millis(500),
            client_end.read_exact(&mut first_burst),
        )
        .await
        .expect("initial post-allowance burst must arrive promptly")
        .expect("read first burst");
        assert!(first_burst.iter().all(|&b| b == 0x42));

        drop(client_end);
        assert!(relay.await.expect("join relay").is_ok());
        backend.await.expect("join backend");
    }

    #[tokio::test]
    async fn stealth_05_flight_padding_and_fake_nst_respect_aead_bounds_and_no_empty_handshake() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let secret = Zeroizing::new(vec![0x88_u8; 32]);

        // 1. target_record_lens > MAX_AEAD_CIPHERTEXT_LEN (16401) must not fail
        //    encrypt_record; it falls back cleanly and emits valid non-empty records.
        {
            let (_a, b) = tokio::io::duplex(64);
            let mut io = record::HandshakeIo::new(b, bytes::BytesMut::new());
            io.set_write_cipher(record::RecordCipher::from_secret(suite, secret.clone()).unwrap());
            let payload = vec![0xab_u8; 256];
            let wire = io
                .encrypt_flight_records(record::CT_HANDSHAKE, &payload, &[16_402], 512, 16_000)
                .expect("oversized target_record_lens falls back cleanly");
            let mut dec = record::RecordCipher::from_secret(suite, secret.clone()).unwrap();
            let recs = decrypt_all_wire_records(&wire, &mut dec);
            assert_ne!(recs, [] as [(u8, Vec<u8>); 0]);
            let mut reassembled = Vec::new();
            for (ct, pt) in recs {
                assert_eq!(ct, record::CT_HANDSHAKE);
                assert!(!pt.is_empty(), "zero-length CT_HANDSHAKE record forbidden");
                reassembled.extend_from_slice(&pt);
            }
            assert_eq!(reassembled, payload);
        }

        // 2. Fallback padding crossing MAX_PLAINTEXT_LEN (16384) via encrypt_flight_records
        //    and write_encrypted_padded must NEVER emit zero-length CT_HANDSHAKE records.
        for (payload_len, target_wire, pad_direct) in [
            (3_000_usize, 18_000_usize, 15_000_usize),
            (16_384, 16_600, 100),
            (1, 20_000, 20_000),
        ] {
            let payload = vec![0xcd_u8; payload_len];
            // encrypt_flight_records
            let (_a, b) = tokio::io::duplex(64);
            let mut io = record::HandshakeIo::new(b, bytes::BytesMut::new());
            io.set_write_cipher(record::RecordCipher::from_secret(suite, secret.clone()).unwrap());
            let wire = io
                .encrypt_flight_records(record::CT_HANDSHAKE, &payload, &[], target_wire, 16_000)
                .expect("encrypt_flight_records crossing 16 KiB");
            let mut dec = record::RecordCipher::from_secret(suite, secret.clone()).unwrap();
            let recs = decrypt_all_wire_records(&wire, &mut dec);
            let mut reassembled = Vec::new();
            for (ct, pt) in recs {
                assert_eq!(ct, record::CT_HANDSHAKE);
                assert!(!pt.is_empty(), "RFC 8446 §5.1 forbids empty CT_HANDSHAKE");
                reassembled.extend_from_slice(&pt);
            }
            assert_eq!(reassembled, payload);

            // write_encrypted_padded
            let (mut reader, writer) = tokio::io::duplex(64 * 1024);
            let mut io2 = record::HandshakeIo::new(writer, bytes::BytesMut::new());
            io2.set_write_cipher(record::RecordCipher::from_secret(suite, secret.clone()).unwrap());
            let payload_c = payload.clone();
            let writer_task = tokio::spawn(async move {
                io2.write_encrypted_padded(record::CT_HANDSHAKE, &payload_c, pad_direct)
                    .await
                    .expect("write_encrypted_padded crossing 16 KiB");
            });
            let mut wire2 = Vec::new();
            reader.read_to_end(&mut wire2).await.unwrap();
            writer_task.await.unwrap();
            let mut dec2 = record::RecordCipher::from_secret(suite, secret.clone()).unwrap();
            let recs2 = decrypt_all_wire_records(&wire2, &mut dec2);
            let mut reassembled2 = Vec::new();
            for (ct, pt) in recs2 {
                assert_eq!(ct, record::CT_HANDSHAKE);
                assert!(!pt.is_empty(), "RFC 8446 §5.1 forbids empty CT_HANDSHAKE");
                reassembled2.extend_from_slice(&pt);
            }
            assert_eq!(reassembled2, payload);
        }

        // Empty CT_HANDSHAKE payload is rejected.
        {
            let (_a, b) = tokio::io::duplex(64);
            let mut io = record::HandshakeIo::new(b, bytes::BytesMut::new());
            io.set_write_cipher(record::RecordCipher::from_secret(suite, secret).unwrap());
            assert!(
                io.encrypt_flight_records(record::CT_HANDSHAKE, &[], &[], 512, 100)
                    .is_err()
            );
            assert!(
                io.write_encrypted_padded(record::CT_HANDSHAKE, &[], 100)
                    .await
                    .is_err()
            );
        }

        // 3. build_fake_new_session_ticket enforces exact MAX_AEAD_CIPHERTEXT_LEN (16401) bound.
        assert!(handshake_server::build_fake_new_session_ticket(35, 0).is_none());
        let min_nst = handshake_server::build_fake_new_session_ticket(36, 0).expect("min NST");
        assert_eq!(min_nst.len() + 17, 36);
        let max_nst =
            handshake_server::build_fake_new_session_ticket(16_401, 1).expect("max AEAD NST");
        assert_eq!(max_nst.len() + 17, 16_401);
        assert!(handshake_server::build_fake_new_session_ticket(16_402, 2).is_none());
        assert!(handshake_server::build_fake_new_session_ticket(70_000, 3).is_none());
    }

    #[test]
    fn stealth_06_mldsa_signature_schemes_and_spki_canonicalization() {
        use rustls::SignatureScheme;

        // 1. verifier permits ML-DSA-44/65/87 and rustls aws-lc-rs provider maps all three.
        let supported =
            rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        for scheme in [
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ] {
            assert!(verifier::is_tls13_signature_scheme(scheme));
            assert!(
                supported
                    .mapping
                    .iter()
                    .any(|(s, algs)| *s == scheme && !algs.is_empty()),
                "rustls provider must map {scheme:?}"
            );
        }

        // 2. SPKI canonicalization covers NIST FIPS 204 ML-DSA-44/65/87 OIDs & exact key lengths.
        let mldsa_cases: &[(&[u8], usize, u16)] = &[
            (
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
                1312,
                0x0904,
            ),
            (
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
                1952,
                0x0905,
            ),
            (
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
                2592,
                0x0906,
            ),
        ];
        let mut seen_canon = Vec::new();
        for &(oid, pub_len, scheme_u16) in mldsa_cases {
            let alg_der = reality_cert::der_tlv(0x30, &reality_cert::der_tlv(0x06, oid));
            let mut pub_bits = Vec::with_capacity(1 + pub_len);
            pub_bits.push(0x00);
            pub_bits.resize(1 + pub_len, 0x5a);
            let mut spki_body = alg_der.clone();
            spki_body.extend_from_slice(&reality_cert::der_tlv(0x03, &pub_bits));
            let spki_der = reality_cert::der_tlv(0x30, &spki_body);
            let cert_der = test_make_cert_with_custom_spki(&spki_der);

            let fp = extract_cert_pubkey_fingerprint(&cert_der)
                .expect("valid ML-DSA SPKI must canonicalize");
            assert!(!seen_canon.contains(&fp.canonical_pubkey_sha256));
            seen_canon.push(fp.canonical_pubkey_sha256);

            // Confirm verify_certificate_verify_with_alert resolves the ML-DSA algorithm
            // and invokes aws-lc-rs verification (returning DecryptError, NOT IllegalParameter).
            let cert_typed = CertificateDer::from(cert_der);
            let (alert, _) = verifier::verify_certificate_verify_with_alert(
                &cert_typed,
                scheme_u16,
                &[0_u8; 32],
                &[0x11_u8; 32],
            )
            .expect_err("forged ML-DSA signature must fail verification");
            assert_eq!(alert, record::TlsAlert::DecryptError);

            // Reject wrong public key length (off by 1 byte).
            let mut bad_pub_bits = Vec::with_capacity(pub_len);
            bad_pub_bits.push(0x00);
            bad_pub_bits.resize(pub_len, 0x5a);
            let mut bad_spki_body = alg_der;
            bad_spki_body.extend_from_slice(&reality_cert::der_tlv(0x03, &bad_pub_bits));
            let bad_cert =
                test_make_cert_with_custom_spki(&reality_cert::der_tlv(0x30, &bad_spki_body));
            assert!(extract_cert_pubkey_fingerprint(&bad_cert).is_none());

            // Reject disallowed trailing AlgorithmIdentifier parameters (e.g. NULL).
            let mut bad_alg_body = reality_cert::der_tlv(0x06, oid);
            bad_alg_body.extend_from_slice(&[0x05, 0x00]);
            let mut bad_param_spki = reality_cert::der_tlv(0x30, &bad_alg_body);
            bad_param_spki.extend_from_slice(&reality_cert::der_tlv(0x03, &pub_bits));
            let bad_param_cert =
                test_make_cert_with_custom_spki(&reality_cert::der_tlv(0x30, &bad_param_spki));
            assert!(extract_cert_pubkey_fingerprint(&bad_param_cert).is_none());
        }
    }

    #[test]
    fn stealth_07_server_hello_strict_allowlist_and_duplicate_extension_rejections() {
        let build_sh = |is_hrr: bool, exts: &[(u16, &[u8])]| -> Vec<u8> {
            let mut ext_bytes = Vec::new();
            for &(t, data) in exts {
                ext_bytes.extend_from_slice(&t.to_be_bytes());
                ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext_bytes.extend_from_slice(data);
            }
            let mut body = vec![0x03, 0x03];
            if is_hrr {
                body.extend_from_slice(&[
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]);
            } else {
                body.extend_from_slice(&[0x22_u8; 32]);
            }
            body.push(32);
            body.extend_from_slice(&[0x11_u8; 32]);
            body.extend_from_slice(&0x1301_u16.to_be_bytes());
            body.push(0x00);
            body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext_bytes);
            body
        };

        let mut ks_x25519 = vec![0x00, 0x1d, 0x00, 32];
        ks_x25519.extend_from_slice(&[0x99_u8; 32]);

        // Valid ServerHello & valid HRR pass.
        assert!(
            handshake_client::parse_server_hello(&build_sh(
                false,
                &[(0x002b, &[0x03, 0x04]), (0x0033, &ks_x25519)],
            ))
            .is_ok()
        );
        assert!(
            handshake_client::parse_server_hello(&build_sh(
                true,
                &[
                    (0x002b, &[0x03, 0x04]),
                    (0x0033, &[0x00, 0x17]),
                    (0x002c, &[0x00, 0x02, 0xaa, 0xbb]),
                ],
            ))
            .is_ok()
        );

        // Unpermitted extensions in ServerHello (pre_shared_key 0x0029, renegotiation_info
        // 0xff01, unknown 0x9999, cookie 0x002c in non-HRR) -> UnsupportedExtension(110).
        for unpermitted in [0x0029_u16, 0xff01, 0x9999, 0x002c] {
            let (alert, _) = handshake_client::parse_server_hello(&build_sh(
                false,
                &[
                    (0x002b, &[0x03, 0x04]),
                    (0x0033, &ks_x25519),
                    (unpermitted, &[0x00, 0x01, 0x01]),
                ],
            ))
            .err()
            .expect("unpermitted ServerHello extension must fail");
            assert_eq!(alert, record::TlsAlert::UnsupportedExtension);
        }

        // Duplicate extensions in ServerHello and HRR -> IllegalParameter(47).
        let (dup_sh_alert, _) = handshake_client::parse_server_hello(&build_sh(
            false,
            &[
                (0x002b, &[0x03, 0x04]),
                (0x0033, &ks_x25519),
                (0x002b, &[0x03, 0x04]),
            ],
        ))
        .err()
        .expect("duplicate ServerHello ext must fail");
        assert_eq!(dup_sh_alert, record::TlsAlert::IllegalParameter);

        let (dup_hrr_alert, _) = handshake_client::parse_server_hello(&build_sh(
            true,
            &[
                (0x002b, &[0x03, 0x04]),
                (0x002c, &[0x00, 0x01, 0xaa]),
                (0x002c, &[0x00, 0x01, 0xbb]),
            ],
        ))
        .err()
        .expect("duplicate HRR cookie must fail");
        assert_eq!(dup_hrr_alert, record::TlsAlert::IllegalParameter);

        // Duplicate EXT_ALPN in EncryptedExtensions -> IllegalParameter(47).
        let alpn_ext = [0x00_u8, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2'];
        let mut ee_dup = Vec::new();
        let total = (alpn_ext.len() * 2) as u16;
        ee_dup.extend_from_slice(&total.to_be_bytes());
        ee_dup.extend_from_slice(&alpn_ext);
        ee_dup.extend_from_slice(&alpn_ext);
        let (dup_ee_alert, _) = handshake_client::parse_encrypted_extensions_alpn(&ee_dup)
            .expect_err("duplicate EXT_ALPN in EncryptedExtensions must fail");
        assert_eq!(dup_ee_alert, record::TlsAlert::IllegalParameter);
    }

    #[tokio::test]
    async fn stealth_info_1_split_writer_drains_queued_fatal_alert_best_effort_on_wake() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let peer_to_ours = Zeroizing::new(vec![0x91_u8; 32]);
        let ours_to_peer = Zeroizing::new(vec![0x92_u8; 32]);

        let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
        let writable = Arc::new(AtomicBool::new(false));
        let write_waker = Arc::new(Mutex::new(None));
        let gated = GatedWriteStream {
            inner: raw_ours,
            writable: Arc::clone(&writable),
            write_waker: Arc::clone(&write_waker),
        };
        let mut peer_read = record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
        let stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
            record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );
        let (mut reader, mut writer) = tokio::io::split(stream);

        // First write buffers record 0 (writable == false -> returns Ok immediately with
        // wire_write_buf non-empty); second write parks WriteHalf setting pending_write_waker!
        writer.write_all(b"first").await.expect("first buffered");
        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
        let writer_task = tokio::spawn(async move {
            let mut parked_tx = Some(parked_tx);
            let mut second = std::pin::pin!(writer.write_all(b"second"));
            std::future::poll_fn(|cx| {
                let poll = second.as_mut().poll(cx);
                if poll.is_pending() {
                    if let Some(tx) = parked_tx.take() {
                        let _ = tx.send(());
                    }
                }
                poll
            })
            .await
        });
        parked_rx.await.expect("writer parked");

        // Unblock inner transport right before reader injects fatal alert so when
        // send_fatal_alert_nonblocking wakes WriteHalf, WriteHalf drains both
        // record 0 and the queued fatal alert before returning BrokenPipe.
        writable.store(true, Ordering::Release);
        raw_peer
            .write_all(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await
            .unwrap();
        let mut rbuf = [0_u8; 8];
        assert!(reader.read(&mut rbuf).await.is_err());

        let w_err = writer_task
            .await
            .expect("writer join")
            .expect_err("writer must fail with BrokenPipe");
        assert_eq!(w_err.kind(), io::ErrorKind::BrokenPipe);

        // Peer must receive record 0 ("first") followed by the fatal UnexpectedMessage(10) alert!
        let mut h0 = [0_u8; 5];
        raw_peer.read_exact(&mut h0).await.unwrap();
        let l0 = usize::from(u16::from_be_bytes([h0[3], h0[4]]));
        let mut b0 = vec![0_u8; l0];
        raw_peer.read_exact(&mut b0).await.unwrap();
        let (ct0, pt0) = peer_read.decrypt_record(h0, &mut b0).unwrap();
        assert_eq!((ct0, pt0), (record::CT_APPLICATION_DATA, b"first".to_vec()));

        let alert = read_and_decrypt_alert(&mut raw_peer, &mut peer_read).await;
        assert_eq!(alert, (record::CT_ALERT, vec![2, 10]));
    }

    #[tokio::test]
    async fn stealth_info_2_spider_path_sanitizes_control_and_whitespace_chars() {
        assert_eq!(handshake_client::sanitize_spider_path("/"), "/");
        assert_eq!(
            handshake_client::sanitize_spider_path("/index.html?q=1&v=2"),
            "/index.html?q=1&v=2"
        );
        for bad in [
            "",
            "relative/path",
            "/evil\r\nX-Injected: 1",
            "/evil\nbar",
            "/evil\0bar",
            "/evil path",
            "/evil\tpath",
            "/evil\x7fpath",
        ] {
            assert_eq!(
                handshake_client::sanitize_spider_path(bad),
                "/",
                "unsafe spider_path {bad:?} must sanitize to '/'"
            );
        }

        // End-to-end HTTP/1.1 spider with CRLF injection attempt emits clean "GET / HTTP/1.1".
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let c2s = Zeroizing::new(vec![0xa1_u8; 32]);
        let s2c = Zeroizing::new(vec![0xa2_u8; 32]);
        let (mut raw_srv, raw_cli) = tokio::io::duplex(65_536);
        let mut srv_read = record::RecordCipher::from_secret(suite, c2s.clone()).unwrap();
        let mut cli_stream = record::HandshakeIo::new(raw_cli, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, s2c).unwrap(),
            record::RecordCipher::from_secret(suite, c2s).unwrap(),
            b"http/1.1".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );
        let spider_task = tokio::spawn(async move {
            handshake_client::perform_benign_fallback_spider(
                &mut cli_stream,
                FingerprintProfile::Chrome,
                "example.com",
                "/evil\r\nX-Injected: 1",
            )
            .await;
        });

        let mut req_bytes = Vec::new();
        let mut saw_close_notify = false;
        while !saw_close_notify {
            let mut hdr = [0_u8; 5];
            raw_srv.read_exact(&mut hdr).await.unwrap();
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0_u8; len];
            raw_srv.read_exact(&mut body).await.unwrap();
            let (ct, pt) = srv_read.decrypt_record(hdr, &mut body).unwrap();
            if ct == record::CT_APPLICATION_DATA {
                req_bytes.extend_from_slice(&pt);
                let _ = raw_srv.shutdown().await;
            } else if ct == record::CT_ALERT && pt == [1, 0] {
                saw_close_notify = true;
            }
        }
        spider_task.await.unwrap();
        let req_text = String::from_utf8(req_bytes).expect("utf8 http1.1 request");
        assert!(req_text.starts_with("GET / HTTP/1.1\r\n"));
        assert!(!req_text.contains("X-Injected"));
    }

    // -------------------------------------------------------------------------
    // Review-6 Security Hardening Regression Tests (R6-07, R6-10, Stage-2 DeadlineWriter)
    // -------------------------------------------------------------------------

    // `AtomicUsize::try_update` was stabilized in Rust 1.90 and
    // `fetch_update` deprecated thereafter; keep the mock usable on
    // the MSRV (1.85) toolchain where only `fetch_update` exists.
    fn write_budget_fetch_update<F>(
        budget: &std::sync::atomic::AtomicUsize,
        f: F,
    ) -> Result<usize, ()>
    where
        F: FnMut(usize) -> Option<usize>,
    {
        use std::sync::atomic::Ordering;
        #[allow(deprecated)]
        let result = budget.fetch_update(Ordering::AcqRel, Ordering::Acquire, f);
        result.map_err(|_| ())
    }

    /// Controllable mock stream whose `poll_write` and `poll_flush` can be
    /// gated independently to `Poll::Pending` with an atomic byte-write budget
    /// (`usize::MAX` = unlimited when allowed) and monotonic `watch` counters
    /// signaling every parked poll.
    struct ControllableFallbackUpstream {
        allow_write: Arc<std::sync::atomic::AtomicBool>,
        allow_flush: Arc<std::sync::atomic::AtomicBool>,
        write_budget: Arc<std::sync::atomic::AtomicUsize>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
        flush_waker: Arc<Mutex<Option<std::task::Waker>>>,
        write_parked_tx: tokio::sync::watch::Sender<usize>,
        flush_parked_tx: tokio::sync::watch::Sender<usize>,
        written: Arc<Mutex<Vec<u8>>>,
        write_calls: Arc<std::sync::atomic::AtomicUsize>,
        flush_calls: Arc<std::sync::atomic::AtomicUsize>,
        shutdown_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for ControllableFallbackUpstream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ControllableFallbackUpstream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            use std::sync::atomic::Ordering;
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            if !self.allow_write.load(Ordering::Acquire) {
                *self.write_waker.lock().expect("write waker lock") = Some(cx.waker().clone());
                let next = *self.write_parked_tx.borrow() + 1;
                let _ = self.write_parked_tx.send(next);
                return Poll::Pending;
            }
            let mut n = 0_usize;
            let _ = write_budget_fetch_update(&self.write_budget, |budget| {
                if budget == 0 {
                    None
                } else if budget == usize::MAX {
                    n = buf.len();
                    Some(usize::MAX)
                } else {
                    n = buf.len().min(budget);
                    Some(budget - n)
                }
            });
            if n == 0 {
                *self.write_waker.lock().expect("write waker lock") = Some(cx.waker().clone());
                let next = *self.write_parked_tx.borrow() + 1;
                let _ = self.write_parked_tx.send(next);
                return Poll::Pending;
            }
            self.written
                .lock()
                .expect("written lock")
                .extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            use std::sync::atomic::Ordering;
            self.flush_calls.fetch_add(1, Ordering::SeqCst);
            if !self.allow_flush.load(Ordering::Acquire) {
                *self.flush_waker.lock().expect("flush waker lock") = Some(cx.waker().clone());
                let next = *self.flush_parked_tx.borrow() + 1;
                let _ = self.flush_parked_tx.send(next);
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r6_07_fallback_prefix_write_and_flush_enforce_idle_timeout_and_release_permit() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::{Semaphore, watch};

        let make_upstream = |allow_write: bool, allow_flush: bool, initial_budget: usize| {
            let aw = Arc::new(AtomicBool::new(allow_write));
            let af = Arc::new(AtomicBool::new(allow_flush));
            let wb = Arc::new(AtomicUsize::new(initial_budget));
            let ww = Arc::new(Mutex::new(None));
            let fw = Arc::new(Mutex::new(None));
            let (wp_tx, wp_rx) = watch::channel(0_usize);
            let (fp_tx, fp_rx) = watch::channel(0_usize);
            let written = Arc::new(Mutex::new(Vec::new()));
            let upstream = ControllableFallbackUpstream {
                allow_write: Arc::clone(&aw),
                allow_flush: Arc::clone(&af),
                write_budget: Arc::clone(&wb),
                write_waker: Arc::clone(&ww),
                flush_waker: Arc::clone(&fw),
                write_parked_tx: wp_tx,
                flush_parked_tx: fp_tx,
                written: Arc::clone(&written),
                write_calls: Arc::new(AtomicUsize::new(0)),
                flush_calls: Arc::new(AtomicUsize::new(0)),
                shutdown_calls: Arc::new(AtomicUsize::new(0)),
            };
            (upstream, aw, af, wb, ww, fw, wp_rx, fp_rx, written)
        };

        let idle_timeout = Duration::from_millis(80);
        let base_opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(idle_timeout),
                upload: None,
                download: None,
            },
            proxy_protocol: ProxyProtocolVersion::V1,
            client_peer_addr: Some("127.0.0.1:41000".parse().unwrap()),
            server_local_addr: Some("127.0.0.1:443".parse().unwrap()),
        };

        // Case 1: `relay_stream_to_fallback` stalls forever on prefix write
        // (`proxy_header` + `raw_prefix`) -> aborts at `idle_timeout` and releases permit.
        {
            let permits = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&permits).try_acquire_owned().expect("permit");
            let (_client_peer, client_stream) = tokio::io::duplex(4096);
            let (upstream, _, _, _, _, _, mut wp_rx, _, written) =
                make_upstream(false, true, usize::MAX);

            let task = tokio::spawn(async move {
                let _permit = permit;
                relay_stream_to_fallback(client_stream, upstream, b"GET / HTTP/1.1\r\n", base_opts)
                    .await
            });

            tokio::time::timeout(Duration::from_secs(2), wp_rx.wait_for(|&c| c >= 1))
                .await
                .expect("write_parked timeout")
                .expect("watch open");
            assert_eq!(
                permits.available_permits(),
                0,
                "permit must remain held while prefix write is parked"
            );

            let res = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("stalled prefix write must abort on idle_timeout without hanging")
                .expect("join relay task");
            let err = res.expect_err("stalled prefix write must abort with TimedOut");
            assert!(
                matches!(err, StealthError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
                "expected TimedOut, got {err:?}"
            );
            assert_eq!(
                permits.available_permits(),
                1,
                "outer permit must be released"
            );
            assert!(written.lock().expect("written").is_empty());
        }

        // Case 2: `relay_stream_to_fallback` writes prefix immediately, then stalls on `flush()`
        // -> aborts at `idle_timeout` and releases permit.
        {
            let permits = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&permits).try_acquire_owned().expect("permit");
            let (_client_peer, client_stream) = tokio::io::duplex(4096);
            let (upstream, _, _, _, _, _, _, mut fp_rx, written) =
                make_upstream(true, false, usize::MAX);

            let task = tokio::spawn(async move {
                let _permit = permit;
                relay_stream_to_fallback(client_stream, upstream, b"PREFIX", base_opts).await
            });

            tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&c| c >= 1))
                .await
                .expect("flush_parked timeout")
                .expect("watch open");
            assert_eq!(permits.available_permits(), 0);

            let res = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("stalled prefix flush must abort on idle_timeout without hanging")
                .expect("join flush task");
            let err = res.expect_err("stalled prefix flush must abort with TimedOut");
            assert!(
                matches!(err, StealthError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
                "expected TimedOut, got {err:?}"
            );
            assert_eq!(permits.available_permits(), 1);
            assert!(written.lock().expect("written").ends_with(b"PREFIX"));
        }

        // Case 3: `relay_stream_to_fallback_after_prefix` (`own_cert` continuation path)
        // stalls on `remaining_prefix` AND stalls on `flush()` -> both abort at `idle_timeout`.
        for (remaining, allow_write, allow_flush) in [
            (b"REMAINING".as_slice(), false, true),
            (b"".as_slice(), true, false),
        ] {
            let permits = Arc::new(Semaphore::new(1));
            let permit = Arc::clone(&permits).try_acquire_owned().expect("permit");
            let (_client_peer, client_stream) = tokio::io::duplex(4096);
            let (upstream, _, _, _, _, _, mut wp_rx, mut fp_rx, _) =
                make_upstream(allow_write, allow_flush, usize::MAX);

            let task = tokio::spawn(async move {
                let _permit = permit;
                relay_stream_to_fallback_after_prefix(
                    client_stream,
                    upstream,
                    remaining,
                    true,
                    16,
                    base_opts,
                )
                .await
            });

            if allow_write {
                tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&c| c >= 1))
                    .await
                    .expect("flush parked")
                    .expect("watch open");
            } else {
                tokio::time::timeout(Duration::from_secs(2), wp_rx.wait_for(|&c| c >= 1))
                    .await
                    .expect("remaining_prefix parked")
                    .expect("watch open");
            }
            assert_eq!(permits.available_permits(), 0);

            let err = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("stalled after_prefix phase must abort on idle_timeout")
                .expect("join after_prefix task")
                .expect_err("stalled after_prefix phase must abort with TimedOut");
            assert!(
                matches!(err, StealthError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
                "expected TimedOut, got {err:?}"
            );
            assert_eq!(permits.available_permits(), 1);
        }

        // Case 4: Non-zero partial prefix writes refresh ActivityClock so a prefix
        // spread across multiple chunks exceeding a single `idle_timeout` completes
        // cleanly and transitions into bidirectional relay.
        {
            let (mut client_peer, client_stream) = tokio::io::duplex(4096);
            let (
                upstream,
                _allow_write,
                allow_flush,
                write_budget,
                write_waker,
                flush_waker,
                mut wp_rx,
                mut fp_rx,
                written,
            ) = make_upstream(true, false, 0);
            let opts = FallbackRelayOptions {
                limits: FallbackRelayLimits {
                    idle_timeout: Some(Duration::from_millis(240)),
                    upload: None,
                    download: None,
                },
                proxy_protocol: ProxyProtocolVersion::Disabled,
                client_peer_addr: None,
                server_local_addr: None,
            };

            let task = tokio::spawn(async move {
                relay_stream_to_fallback(client_stream, upstream, b"0123456789", opts).await
            });

            // Grant exactly 2 bytes at a time spaced 60ms apart (300ms total > 240ms
            // idle_timeout, with 4× per-step headroom against CI scheduler jitter).
            for (step_idx, expected_len) in [2_usize, 4, 6, 8, 10].into_iter().enumerate() {
                let target_park = step_idx + 1;
                tokio::time::timeout(
                    Duration::from_secs(2),
                    wp_rx.wait_for(|&c| c >= target_park),
                )
                .await
                .expect("chunk parked")
                .expect("watch open");
                tokio::time::sleep(Duration::from_millis(60)).await;
                write_budget.fetch_add(2, Ordering::AcqRel);
                if let Some(w) = write_waker.lock().expect("waker").take() {
                    w.wake();
                }
                while written.lock().expect("written").len() < expected_len {
                    tokio::task::yield_now().await;
                }
            }

            tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&c| c >= 1))
                .await
                .expect("flush parked")
                .expect("watch open");
            allow_flush.store(true, Ordering::Release);
            if let Some(w) = flush_waker.lock().expect("waker").take() {
                w.wake();
            }

            // Close client write half; relay exits cleanly after idle timeout on silent upstream.
            client_peer.shutdown().await.expect("client shutdown");
            let stats = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("progressive relay join timeout")
                .expect("join progressive relay")
                .expect("progressive prefix write must succeed");
            assert_eq!(written.lock().expect("written").as_slice(), b"0123456789");
            assert_eq!(stats.c2u_bytes, 10);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r6_07_fallback_idle_timeout_zero_disables_timeout_for_prefix_and_after_prefix() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::watch;

        struct GatedDuplexUpstream<S> {
            inner: S,
            allow_write: Arc<AtomicBool>,
            allow_flush: Arc<AtomicBool>,
            write_waker: Arc<Mutex<Option<std::task::Waker>>>,
            flush_waker: Arc<Mutex<Option<std::task::Waker>>>,
            write_parked_tx: watch::Sender<bool>,
            flush_parked_tx: watch::Sender<bool>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for GatedDuplexUpstream<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for GatedDuplexUpstream<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if !self.allow_write.load(Ordering::Acquire) {
                    *self.write_waker.lock().expect("write waker") = Some(cx.waker().clone());
                    let _ = self.write_parked_tx.send(true);
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !self.allow_flush.load(Ordering::Acquire) {
                    *self.flush_waker.lock().expect("flush waker") = Some(cx.waker().clone());
                    let _ = self.flush_parked_tx.send(true);
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let opts = FallbackRelayOptions {
            limits: FallbackRelayLimits {
                idle_timeout: Some(Duration::ZERO),
                upload: None,
                download: None,
            },
            proxy_protocol: ProxyProtocolVersion::V1,
            client_peer_addr: Some("127.0.0.1:42000".parse().unwrap()),
            server_local_addr: Some("127.0.0.1:443".parse().unwrap()),
        };

        // Case A: `relay_stream_to_fallback` with `idle_timeout: Some(Duration::ZERO)`
        // must disable idle timeout (not immediately abort with TimedOut) across Pending
        // prefix write, Pending flush, and full bidirectional relay.
        {
            let (mut client_peer, client_relay) = tokio::io::duplex(4096);
            let (mut upstream_peer, upstream_inner) = tokio::io::duplex(4096);
            let allow_write = Arc::new(AtomicBool::new(false));
            let allow_flush = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let flush_waker = Arc::new(Mutex::new(None));
            let (wp_tx, mut wp_rx) = watch::channel(false);
            let (fp_tx, mut fp_rx) = watch::channel(false);
            let gated_upstream = GatedDuplexUpstream {
                inner: upstream_inner,
                allow_write: Arc::clone(&allow_write),
                allow_flush: Arc::clone(&allow_flush),
                write_waker: Arc::clone(&write_waker),
                flush_waker: Arc::clone(&flush_waker),
                write_parked_tx: wp_tx,
                flush_parked_tx: fp_tx,
            };

            let task = tokio::spawn(async move {
                relay_stream_to_fallback(client_relay, gated_upstream, b"HELLO_PREFIX", opts).await
            });

            tokio::time::timeout(Duration::from_secs(2), wp_rx.wait_for(|&v| v))
                .await
                .expect("prefix write parked")
                .expect("watch open");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                !task.is_finished(),
                "Some(Duration::ZERO) must disable idle timeout rather than aborting prefix write"
            );
            allow_write.store(true, Ordering::Release);
            if let Some(w) = write_waker.lock().expect("waker").take() {
                w.wake();
            }

            tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&v| v))
                .await
                .expect("prefix flush parked")
                .expect("watch open");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                !task.is_finished(),
                "Some(Duration::ZERO) must disable idle timeout rather than aborting prefix flush"
            );
            allow_flush.store(true, Ordering::Release);
            if let Some(w) = flush_waker.lock().expect("waker").take() {
                w.wake();
            }

            client_peer.write_all(b"|CLIENT_BODY").await.unwrap();
            client_peer.shutdown().await.unwrap();

            let mut up_got = Vec::new();
            upstream_peer.read_to_end(&mut up_got).await.unwrap();
            let expected_up =
                b"PROXY TCP4 127.0.0.1 127.0.0.1 42000 443\r\nHELLO_PREFIX|CLIENT_BODY";
            assert_eq!(up_got.as_slice(), expected_up);

            upstream_peer.write_all(b"UPSTREAM_REPLY").await.unwrap();
            upstream_peer.shutdown().await.unwrap();

            let mut cli_got = Vec::new();
            client_peer.read_to_end(&mut cli_got).await.unwrap();
            assert_eq!(cli_got.as_slice(), b"UPSTREAM_REPLY");

            let stats = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("relay_stream_to_fallback join timeout")
                .expect("join relay")
                .expect("Duration::ZERO relay must succeed");
            assert_eq!(stats.c2u_bytes, (b"HELLO_PREFIX|CLIENT_BODY".len()) as u64);
            assert_eq!(stats.u2c_bytes, (b"UPSTREAM_REPLY".len()) as u64);
        }

        // Case B: `relay_stream_to_fallback_after_prefix` with `idle_timeout: Some(Duration::ZERO)`
        // must likewise disable idle timeout across Pending remaining_prefix, flush, and relay.
        {
            let (mut client_peer, client_relay) = tokio::io::duplex(4096);
            let (mut upstream_peer, upstream_inner) = tokio::io::duplex(4096);
            let allow_write = Arc::new(AtomicBool::new(false));
            let allow_flush = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let flush_waker = Arc::new(Mutex::new(None));
            let (wp_tx, mut wp_rx) = watch::channel(false);
            let (fp_tx, mut fp_rx) = watch::channel(false);
            let gated_upstream = GatedDuplexUpstream {
                inner: upstream_inner,
                allow_write: Arc::clone(&allow_write),
                allow_flush: Arc::clone(&allow_flush),
                write_waker: Arc::clone(&write_waker),
                flush_waker: Arc::clone(&flush_waker),
                write_parked_tx: wp_tx,
                flush_parked_tx: fp_tx,
            };

            let task = tokio::spawn(async move {
                relay_stream_to_fallback_after_prefix(
                    client_relay,
                    gated_upstream,
                    b"TAIL_PREFIX",
                    true,
                    20,
                    opts,
                )
                .await
            });

            tokio::time::timeout(Duration::from_secs(2), wp_rx.wait_for(|&v| v))
                .await
                .expect("remaining_prefix parked")
                .expect("watch open");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!task.is_finished());
            allow_write.store(true, Ordering::Release);
            if let Some(w) = write_waker.lock().expect("waker").take() {
                w.wake();
            }

            tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&v| v))
                .await
                .expect("after_prefix flush parked")
                .expect("watch open");
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!task.is_finished());
            allow_flush.store(true, Ordering::Release);
            if let Some(w) = flush_waker.lock().expect("waker").take() {
                w.wake();
            }

            client_peer.write_all(b"+MORE").await.unwrap();
            client_peer.shutdown().await.unwrap();

            let mut up_got = Vec::new();
            upstream_peer.read_to_end(&mut up_got).await.unwrap();
            assert_eq!(up_got.as_slice(), b"TAIL_PREFIX+MORE");

            upstream_peer.write_all(b"DOWN_OK").await.unwrap();
            upstream_peer.shutdown().await.unwrap();

            let mut cli_got = Vec::new();
            client_peer.read_to_end(&mut cli_got).await.unwrap();
            assert_eq!(cli_got.as_slice(), b"DOWN_OK");

            let stats = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("after_prefix join timeout")
                .expect("join after_prefix")
                .expect("Duration::ZERO after_prefix relay must succeed");
            assert_eq!(stats.c2u_bytes, 20 + b"+MORE".len() as u64);
            assert_eq!(stats.u2c_bytes, b"DOWN_OK".len() as u64);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r6_10_proactive_key_update_record_and_byte_limits_end_to_end() {
        use std::io::IoSlice;

        // 1. Verify conservative per-cipher-suite RFC 8446 §5.5 / NIST SP 800-38D limits.
        for (suite, expected_records, expected_bytes) in [
            (
                key_schedule::CipherSuite::TlsAes128GcmSha256,
                1_u64 << 23,
                1_u64 << 36,
            ),
            (
                key_schedule::CipherSuite::TlsAes256GcmSha384,
                1_u64 << 23,
                1_u64 << 36,
            ),
            (
                key_schedule::CipherSuite::TlsChaCha20Poly1305Sha256,
                1_u64 << 32,
                1_u64 << 42,
            ),
        ] {
            let secret = Zeroizing::new(vec![0x51_u8; suite.hash_len()]);
            let cipher = record::RecordCipher::from_secret(suite, secret).expect("cipher");
            assert_eq!(cipher.rekey_limits().max_records, expected_records);
            assert_eq!(cipher.rekey_limits().max_bytes, expected_bytes);
        }

        // 2. Record-count threshold shared across `poll_write`, `poll_write_vectored`,
        //    and `poll_shutdown` (`close_notify`): exact wire trace
        //    [K0 "alpha"] -> [K0 "beta"] -> [K0 KeyUpdate(0)] -> [K1 "gamma"] ->
        //    [K1 "delta"] -> [K1 KeyUpdate(0)] -> [K2 close_notify], seamlessly
        //    decrypted end-to-end by peer `StealthStream`.
        {
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let c2s = Zeroizing::new(vec![0xa1_u8; 32]);
            let s2c = Zeroizing::new(vec![0xa2_u8; 32]);
            let (raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let wire_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let recorded = WriteRecorder {
                inner: raw_ours,
                writes: Arc::clone(&wire_writes),
            };

            let mut sender = record::HandshakeIo::new(recorded, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, s2c.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, c2s.clone()).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                );
            sender.set_write_rekey_limits_for_test(2, u64::MAX);

            let mut receiver = record::HandshakeIo::new(raw_peer, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, c2s.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, s2c).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                );

            let recv_task = tokio::spawn(async move {
                let mut out = Vec::new();
                receiver
                    .read_to_end(&mut out)
                    .await
                    .expect("peer StealthStream must seamlessly decrypt across KeyUpdates");
                out
            });

            sender.write_all(b"alpha").await.expect("write 1");
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 6));

            let n_vec1 = sender
                .write_vectored(&[IoSlice::new(b"be"), IoSlice::new(b"ta")])
                .await
                .expect("vectored write 2");
            assert_eq!(n_vec1, 4);
            assert_eq!(sender.write_cipher_usage_for_test(), (2, 11));

            // 3rd record hits max_records=2 -> emits [K0 KeyUpdate(0)], rotates K0->K1,
            // and seals "gamma" under K1.
            sender.write_all(b"gamma").await.expect("write 3");
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 6));

            let n_vec2 = sender
                .write_vectored(&[IoSlice::new(b"de"), IoSlice::new(b"lta")])
                .await
                .expect("vectored write 4");
            assert_eq!(n_vec2, 5);
            assert_eq!(sender.write_cipher_usage_for_test(), (2, 12));

            // Control record (`close_notify`) shares the same write-key budget ->
            // emits [K1 KeyUpdate(0)], rotates K1->K2, seals `close_notify` under K2.
            sender.shutdown().await.expect("shutdown");
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 3));

            let decrypted_payload = recv_task.await.expect("join receiver");
            assert_eq!(decrypted_payload, b"alphabetagammadelta");

            // Independently decrypt the raw captured wire records tracking exact key epochs.
            let captured: Vec<u8> = wire_writes
                .lock()
                .expect("writes lock")
                .iter()
                .flat_map(|v| v.iter().copied())
                .collect();
            let mut dec = record::RecordCipher::from_secret(suite, c2s).unwrap();
            let mut epoch = 0_usize;
            let mut offset = 0_usize;
            let mut events = Vec::new();
            while offset < captured.len() {
                let hdr: [u8; 5] = captured[offset..offset + 5].try_into().unwrap();
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = captured[offset + 5..offset + 5 + len].to_vec();
                offset += 5 + len;
                let (ct, pt) = dec.decrypt_record(hdr, &mut body).expect("decrypt wire");
                events.push((epoch, ct, pt.clone()));
                if ct == record::CT_HANDSHAKE && pt == [24, 0, 0, 1, 0] {
                    dec.update_keys().unwrap();
                    epoch += 1;
                }
            }
            assert_eq!(
                events,
                vec![
                    (0, record::CT_APPLICATION_DATA, b"alpha".to_vec()),
                    (0, record::CT_APPLICATION_DATA, b"beta".to_vec()),
                    (0, record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]),
                    (1, record::CT_APPLICATION_DATA, b"gamma".to_vec()),
                    (1, record::CT_APPLICATION_DATA, b"delta".to_vec()),
                    (1, record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]),
                    (2, record::CT_ALERT, vec![1, 0]),
                ]
            );
        }

        // 3. Byte-threshold proactive rotation on AES-256-GCM and ChaCha20-Poly1305.
        for suite in [
            key_schedule::CipherSuite::TlsAes256GcmSha384,
            key_schedule::CipherSuite::TlsChaCha20Poly1305Sha256,
        ] {
            let c2s = Zeroizing::new(vec![0xb1_u8; suite.hash_len()]);
            let s2c = Zeroizing::new(vec![0xb2_u8; suite.hash_len()]);
            let (raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let wire_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let recorded = WriteRecorder {
                inner: raw_ours,
                writes: Arc::clone(&wire_writes),
            };

            let mut sender = record::HandshakeIo::new(recorded, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, s2c.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, c2s.clone()).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; suite.hash_len()]),
                    suite,
                );
            // 12B -> inner 13B, + 10B -> inner 24B <= 25B, + 5B -> inner 30B > 25B -> rekey!
            sender.set_write_rekey_limits_for_test(100, 25);

            let mut receiver = record::HandshakeIo::new(raw_peer, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, c2s.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, s2c).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; suite.hash_len()]),
                    suite,
                );

            let recv_task = tokio::spawn(async move {
                let mut out = Vec::new();
                receiver.read_to_end(&mut out).await.expect("peer read");
                out
            });

            sender.write_all(b"0123456789ab").await.unwrap();
            sender.write_all(b"cdefghijkl").await.unwrap();
            assert_eq!(sender.write_cipher_usage_for_test(), (2, 24));
            sender.write_all(b"mnopq").await.unwrap();
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 6));
            sender.shutdown().await.unwrap();

            assert_eq!(recv_task.await.unwrap(), b"0123456789abcdefghijklmnopq");

            let captured: Vec<u8> = wire_writes
                .lock()
                .unwrap()
                .iter()
                .flat_map(|v| v.iter().copied())
                .collect();
            let mut dec = record::RecordCipher::from_secret(suite, c2s).unwrap();
            let mut epoch = 0_usize;
            let mut offset = 0_usize;
            let mut key_updates = 0_usize;
            while offset < captured.len() {
                let hdr: [u8; 5] = captured[offset..offset + 5].try_into().unwrap();
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let mut body = captured[offset + 5..offset + 5 + len].to_vec();
                offset += 5 + len;
                let (ct, pt) = dec.decrypt_record(hdr, &mut body).unwrap();
                if ct == record::CT_HANDSHAKE && pt == [24, 0, 0, 1, 0] {
                    key_updates += 1;
                    dec.update_keys().unwrap();
                    epoch += 1;
                }
            }
            assert_eq!(key_updates, 1);
            assert_eq!(epoch, 1);
        }

        // 4. Fail-closed when control write buffer cap cannot fit proactive KeyUpdate(0):
        //    refuses write and shutdown without encrypting past the key usage limit.
        {
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let c2s = Zeroizing::new(vec![0xc1_u8; 32]);
            let s2c = Zeroizing::new(vec![0xc2_u8; 32]);
            let (_raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let wire_writes = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
            let recorded = WriteRecorder {
                inner: raw_ours,
                writes: Arc::clone(&wire_writes),
            };

            let mut sender = record::HandshakeIo::new(recorded, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, s2c).unwrap(),
                    record::RecordCipher::from_secret(suite, c2s).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                );
            sender.set_write_rekey_limits_for_test(1, u64::MAX);
            sender.set_max_control_write_bytes_for_test(16); // < 27B KeyUpdate wire record

            sender
                .write_all(b"ok")
                .await
                .expect("first record under limit");
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 3));
            let wire_count_after_first = wire_writes.lock().unwrap().len();

            let err = sender.write_all(b"over-limit").await.expect_err(
                "full control buffer must fail closed instead of encrypting over limit",
            );
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 3));
            assert_eq!(wire_writes.lock().unwrap().len(), wire_count_after_first);

            let shut_err = sender
                .shutdown()
                .await
                .expect_err("control close_notify must also fail closed when KeyUpdate cannot fit");
            assert_eq!(shut_err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(sender.write_cipher_usage_for_test(), (1, 3));
            assert_eq!(wire_writes.lock().unwrap().len(), wire_count_after_first);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn r6_stage2_deadline_writer_zero_bytes_after_pending_wakeup() {
        use std::{
            io::IoSlice,
            sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use tokio::sync::watch;

        // Part A: Direct unit tests for `DeadlineWriter<W>` across poll_write,
        // poll_write_vectored, poll_flush, and poll_shutdown when first poll returns
        // `Poll::Pending` and the writer is woken after `deadline` elapses.
        {
            let allow_write = Arc::new(AtomicBool::new(false));
            let allow_flush = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let flush_waker = Arc::new(Mutex::new(None));
            let (wp_tx, _wp_rx) = watch::channel(0_usize);
            let (fp_tx, _fp_rx) = watch::channel(0_usize);
            let written = Arc::new(Mutex::new(Vec::new()));
            let write_calls = Arc::new(AtomicUsize::new(0));
            let flush_calls = Arc::new(AtomicUsize::new(0));
            let shutdown_calls = Arc::new(AtomicUsize::new(0));

            let mock = ControllableFallbackUpstream {
                allow_write: Arc::clone(&allow_write),
                allow_flush: Arc::clone(&allow_flush),
                write_budget: Arc::new(AtomicUsize::new(usize::MAX)),
                write_waker: Arc::clone(&write_waker),
                flush_waker: Arc::clone(&flush_waker),
                write_parked_tx: wp_tx,
                flush_parked_tx: fp_tx,
                written: Arc::clone(&written),
                write_calls: Arc::clone(&write_calls),
                flush_calls: Arc::clone(&flush_calls),
                shutdown_calls: Arc::clone(&shutdown_calls),
            };

            let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
            let mut dw = record::DeadlineWriter::new(mock, deadline);

            // 1. Poll `write_all` while `allow_write == false` -> parks on first poll.
            let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
            let write_task = tokio::spawn(async move {
                let mut parked_tx = Some(parked_tx);
                let mut fut = std::pin::pin!(dw.write_all(b"MUST_NOT_SEND"));
                let write_res = std::future::poll_fn(|cx| {
                    let poll = fut.as_mut().poll(cx);
                    if poll.is_pending() {
                        if let Some(tx) = parked_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                    poll
                })
                .await;
                (dw, write_res)
            });

            parked_rx.await.expect("write parked");
            assert_eq!(write_calls.load(Ordering::SeqCst), 1);
            assert!(written.lock().unwrap().is_empty());

            // Wait deterministically until strictly past `deadline`, flip `allow_write`,
            // and wake the parked writer.
            tokio::time::sleep_until(deadline + Duration::from_millis(5)).await;
            allow_write.store(true, Ordering::Release);
            allow_flush.store(true, Ordering::Release);
            write_waker
                .lock()
                .unwrap()
                .take()
                .expect("captured write waker")
                .wake();

            let (mut dw, write_res) = write_task.await.expect("join write_task");
            let write_err = write_res.expect_err("woken write past deadline must fail");
            assert_eq!(write_err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                write_calls.load(Ordering::SeqCst),
                1,
                "underlying poll_write must NOT be called again after deadline"
            );
            assert!(
                written.lock().unwrap().is_empty(),
                "zero bytes may be written after deadline"
            );

            // 2. Subsequent vectored write, flush, and shutdown past deadline all fail
            //    with TimedOut and make zero calls into the inner writer.
            let vec_err = dw
                .write_vectored(&[IoSlice::new(b"NO"), IoSlice::new(b"PE")])
                .await
                .expect_err("poll_write_vectored past deadline must fail");
            assert_eq!(vec_err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(write_calls.load(Ordering::SeqCst), 1);

            let flush_err = dw
                .flush()
                .await
                .expect_err("poll_flush past deadline must fail");
            assert_eq!(flush_err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(flush_calls.load(Ordering::SeqCst), 0);

            let shut_err = dw
                .shutdown()
                .await
                .expect_err("poll_shutdown past deadline must fail");
            assert_eq!(shut_err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(shutdown_calls.load(Ordering::SeqCst), 0);
            assert!(written.lock().unwrap().is_empty());
        }

        // Part A2: `poll_flush` parked in `Poll::Pending` BEFORE `deadline` and woken
        // AFTER `deadline` returns `TimedOut` without re-calling inner `poll_flush`.
        {
            let allow_flush = Arc::new(AtomicBool::new(false));
            let flush_waker = Arc::new(Mutex::new(None));
            let (wp_tx, _wp_rx) = watch::channel(0_usize);
            let (fp_tx, mut fp_rx) = watch::channel(0_usize);
            let flush_calls = Arc::new(AtomicUsize::new(0));
            let mock = ControllableFallbackUpstream {
                allow_write: Arc::new(AtomicBool::new(true)),
                allow_flush: Arc::clone(&allow_flush),
                write_budget: Arc::new(AtomicUsize::new(usize::MAX)),
                write_waker: Arc::new(Mutex::new(None)),
                flush_waker: Arc::clone(&flush_waker),
                write_parked_tx: wp_tx,
                flush_parked_tx: fp_tx,
                written: Arc::new(Mutex::new(Vec::new())),
                write_calls: Arc::new(AtomicUsize::new(0)),
                flush_calls: Arc::clone(&flush_calls),
                shutdown_calls: Arc::new(AtomicUsize::new(0)),
            };
            let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
            let mut dw = record::DeadlineWriter::new(mock, deadline);
            let flush_task = tokio::spawn(async move { dw.flush().await });

            tokio::time::timeout(Duration::from_secs(2), fp_rx.wait_for(|&c| c >= 1))
                .await
                .expect("flush parked")
                .expect("watch open");
            assert_eq!(flush_calls.load(Ordering::SeqCst), 1);

            tokio::time::sleep_until(deadline + Duration::from_millis(5)).await;
            allow_flush.store(true, Ordering::Release);
            flush_waker
                .lock()
                .unwrap()
                .take()
                .expect("captured flush waker")
                .wake();

            let err = flush_task
                .await
                .expect("join flush_task")
                .expect_err("woken flush past deadline must fail");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert_eq!(
                flush_calls.load(Ordering::SeqCst),
                1,
                "inner poll_flush must NOT be called again after deadline"
            );
        }

        // Part B: End-to-end Stage-2 `collect_verified_handshake_profile_tail`:
        // `Client Finished` starts before `overall_deadline`, parks on `Poll::Pending`,
        // then becomes writable AFTER `overall_deadline` -> 0 bytes reach the server.
        {
            struct NotifyingGatedWriteStream<S> {
                inner: S,
                writable: Arc<AtomicBool>,
                write_waker: Arc<Mutex<Option<std::task::Waker>>>,
                parked_tx: watch::Sender<bool>,
            }
            impl<S: AsyncRead + Unpin> AsyncRead for NotifyingGatedWriteStream<S> {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_read(cx, buf)
                }
            }
            impl<S: AsyncWrite + Unpin> AsyncWrite for NotifyingGatedWriteStream<S> {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    if !self.writable.load(Ordering::Acquire) {
                        *self.write_waker.lock().expect("waker lock") = Some(cx.waker().clone());
                        let _ = self.parked_tx.send(true);
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_write(cx, buf)
                }
                fn poll_flush(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    if !self.writable.load(Ordering::Acquire) {
                        *self.write_waker.lock().expect("waker lock") = Some(cx.waker().clone());
                        let _ = self.parked_tx.send(true);
                        return Poll::Pending;
                    }
                    Pin::new(&mut self.inner).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.inner).poll_shutdown(cx)
                }
            }

            let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("Stage2 DeadlineWriter CA");
            let (leaf_ok, key_ok, pin_ok, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
                "Stage2 DeadlineWriter CA",
                &ca_kp,
                "localhost",
                25,
            );
            let policy = FallbackAuthPolicy {
                custom_roots: Some(vec![ca_cert.clone()]),
                pinned_cert_sha256: vec![pin_ok],
                unix_now: Some(1_800_000_000),
            };

            let (c_io, s_io) = tokio::io::duplex(65_536);
            let writable = Arc::new(AtomicBool::new(true));
            let write_waker = Arc::new(Mutex::new(None));
            let (parked_tx, mut parked_rx) = watch::channel(false);
            let read_calls = Arc::new(AtomicUsize::new(0));
            let read_bytes = Arc::new(AtomicUsize::new(0));
            let write_calls = Arc::new(AtomicUsize::new(0));
            let written_bytes = Arc::new(AtomicUsize::new(0));
            let counting_c_io = CountingStream::new(
                c_io,
                Arc::clone(&read_calls),
                Arc::clone(&read_bytes),
                Arc::clone(&write_calls),
                Arc::clone(&written_bytes),
            );
            let gated_c_io = NotifyingGatedWriteStream {
                inner: counting_c_io,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
                parked_tx,
            };

            let (entered_tx, mut entered_rx) = watch::channel(false);
            let (exited_tx, mut exited_rx) = watch::channel(false);
            let received_cf = Arc::new(AtomicBool::new(false));
            let srv = tokio::spawn(run_mock_auth_probe_server(
                s_io,
                MockAuthProbeConfig {
                    cert_chain: vec![leaf_ok, ca_cert],
                    signing_key: test_signing_key(&key_ok),
                    fault: MockAuthProbeFault::None,
                    use_hrr: false,
                    tail_hooks: Some(MockAuthProbeTailHooks {
                        entered_cf_wait_tx: entered_tx,
                        exited_cf_wait_tx: exited_tx,
                        received_cf_record: Arc::clone(&received_cf),
                        release_after_cf_wait_rx: None,
                    }),
                },
            ));

            let now = tokio::time::Instant::now();
            let (identity, maybe_tail) = handshake_client::verify_server_handshake_identity(
                gated_c_io,
                "localhost",
                now,
                &policy,
            )
            .await;
            assert!(matches!(
                identity,
                FallbackIdentityOutcome::Authenticated(_)
            ));
            let tail = maybe_tail.expect("Stage 1 yields tail");

            tokio::time::timeout(Duration::from_secs(2), entered_rx.wait_for(|&v| v))
                .await
                .expect("server entered cf wait")
                .expect("watch open");

            // Reset counters and gate client writes so ClientFinished parks in Pending.
            written_bytes.store(0, Ordering::SeqCst);
            write_calls.store(0, Ordering::SeqCst);
            writable.store(false, Ordering::Release);

            // Overall deadline leaves ample room for the 50ms initial-flight NST wait
            // to complete and park inside `Client Finished` write before expiring.
            let overall_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            let stage2_task = tokio::spawn(async move {
                handshake_client::collect_verified_handshake_profile_tail(
                    tail,
                    Duration::from_millis(200),
                    overall_deadline,
                )
                .await
            });

            // Deterministically wait until `Client Finished` write parks in Pending.
            tokio::time::timeout(Duration::from_secs(2), parked_rx.wait_for(|&v| v))
                .await
                .expect("Stage-2 ClientFinished write parked")
                .expect("watch open");
            assert_eq!(written_bytes.load(Ordering::SeqCst), 0);

            // Wait deterministically until strictly past `overall_deadline`, unblock
            // the underlying writer, and wake the parked Stage-2 task.
            tokio::time::sleep_until(overall_deadline + Duration::from_millis(5)).await;
            writable.store(true, Ordering::Release);
            write_waker
                .lock()
                .unwrap()
                .take()
                .expect("captured Stage-2 write waker")
                .wake();

            let profile = tokio::time::timeout(Duration::from_secs(2), stage2_task)
                .await
                .expect("stage2 join timeout")
                .expect("join stage2");
            assert!(
                profile.is_none(),
                "Stage 2 resumed past deadline must abort and return None"
            );
            assert_eq!(
                write_calls.load(Ordering::SeqCst),
                0,
                "DeadlineWriter must block underlying poll_write once deadline elapsed"
            );
            assert_eq!(
                written_bytes.load(Ordering::SeqCst),
                0,
                "zero bytes of ClientFinished may be written after deadline"
            );

            tokio::time::timeout(Duration::from_secs(2), exited_rx.wait_for(|&v| v))
                .await
                .expect("server observed EOF")
                .expect("watch open");
            assert!(
                !received_cf.load(Ordering::SeqCst),
                "server must receive zero ClientFinished bytes"
            );
            srv.await.expect("join mock server");
        }
    }

    // -------------------------------------------------------------------------
    // Wave 1 Hardening Remediation Tests (RCT-02, RCT-03, RCT-04, RCT-05/RPP-03,
    // RCT-06, RCIO-04)
    // -------------------------------------------------------------------------

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rct_03_encrypted_extensions_strict_allowlist_and_alpn_membership() {
        fn build_ee(exts: &[(u16, &[u8])]) -> Vec<u8> {
            let mut body = Vec::new();
            for &(ext_type, data) in exts {
                body.extend_from_slice(&ext_type.to_be_bytes());
                body.extend_from_slice(&(data.len() as u16).to_be_bytes());
                body.extend_from_slice(data);
            }
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            out
        }

        fn encode_alpn_single(proto: &[u8]) -> Vec<u8> {
            let list_len = (1 + proto.len()) as u16;
            let mut out = Vec::with_capacity(3 + proto.len());
            out.extend_from_slice(&list_len.to_be_bytes());
            out.push(proto.len() as u8);
            out.extend_from_slice(proto);
            out
        }

        let alpn_h2 = encode_alpn_single(b"h2");
        let alpn_h1 = encode_alpn_single(b"http/1.1");
        let alpn_forged = encode_alpn_single(b"uk/1");
        let supported_groups = [0x00_u8, 0x02, 0x00, 0x1d];
        let ech_retry = [0x00_u8, 0x04, 0xfe, 0x0d, 0x00, 0x00];
        // draft-ietf-tls-trust-anchor-ids AvailableTrustAnchorList<1..2^16-1>:
        // single non-empty TrustAnchorID (ISRG PEN 44947) and multi-ID list (ISRG + GTS).
        let trust_anchors_single = [0x00_u8, 0x06, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01];
        let trust_anchors_multi = [
            0x00_u8, 0x0b, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x01,
        ];
        let rsl_valid = [0x40_u8, 0x01];
        let rsl_too_small = [0x00_u8, 0x3f]; // 63 < RFC 8449 minimum 64

        // Valid Chrome EE (server_name + alpn h2 + supported_groups + ALPS + trust_anchors + ECH).
        for ta_payload in [
            trust_anchors_single.as_slice(),
            trust_anchors_multi.as_slice(),
        ] {
            let chrome_ee = build_ee(&[
                (client_hello::EXT_SERVER_NAME, &[]),
                (client_hello::EXT_ALPN, &alpn_h2),
                (client_hello::EXT_SUPPORTED_GROUPS, &supported_groups),
                (client_hello::EXT_APPLICATION_SETTINGS, b"alps"),
                (client_hello::EXT_TRUST_ANCHORS, ta_payload),
                (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_retry),
            ]);
            assert_eq!(
                handshake_client::parse_encrypted_extensions_strict(
                    &chrome_ee,
                    FingerprintProfile::Chrome,
                    true,
                )
                .expect("valid chrome EE"),
                handshake_client::ParsedEncryptedExtensions {
                    alpn: Some(b"h2".to_vec()),
                    negotiated_alps: true,
                    peer_record_size_limit: None,
                }
            );
        }

        // C4-ST-02: Malformed EncryptedExtensions trust_anchors payloads on Chrome -> DecodeError(50):
        // empty AvailableTrustAnchorList, truncated outer length, outer length mismatch,
        // zero-length inner TrustAnchorID, and truncated inner TrustAnchorIDs.
        let malformed_trust_anchors: &[&[u8]] = &[
            &[],
            &[0x00],
            &[0x00, 0x00],             // empty AvailableTrustAnchorList<1..2^16-1>
            &[0x00, 0x04, 0x01, 0xaa], // outer list_len mismatch
            &[0x00, 0x01, 0x00],       // zero-length inner TrustAnchorID
            &[0x00, 0x02, 0x05, 0xaa], // truncated inner TrustAnchorID
            &[0x00, 0x04, 0x01, 0xaa, 0x02, 0xbb], // second inner TrustAnchorID truncated
            &[0x00, 0x03, 0x01, 0xaa, 0x00], // second inner TrustAnchorID zero-length
        ];
        for bad_ta in malformed_trust_anchors {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &build_ee(&[(client_hello::EXT_TRUST_ANCHORS, bad_ta)]),
                FingerprintProfile::Chrome,
                true,
            )
            .expect_err("malformed trust_anchors in EE must fail");
            assert_eq!(
                alert,
                record::TlsAlert::DecodeError,
                "malformed trust_anchors {bad_ta:02x?} must yield DecodeError(50)"
            );
        }

        // Valid Firefox EE (server_name + alpn http/1.1 + record_size_limit + ECH).
        let firefox_ee = build_ee(&[
            (client_hello::EXT_SERVER_NAME, &[]),
            (client_hello::EXT_ALPN, &alpn_h1),
            (client_hello::EXT_RECORD_SIZE_LIMIT, &rsl_valid),
            (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_retry),
        ]);
        assert_eq!(
            handshake_client::parse_encrypted_extensions_strict(
                &firefox_ee,
                FingerprintProfile::Firefox,
                true,
            )
            .expect("valid firefox EE"),
            handshake_client::ParsedEncryptedExtensions {
                alpn: Some(b"http/1.1".to_vec()),
                negotiated_alps: false,
                peer_record_size_limit: Some(0x4001),
            }
        );

        // RFC 7301 §3.2: Forged / unoffered ALPN -> IllegalParameter(47).
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &build_ee(&[(client_hello::EXT_ALPN, &alpn_forged)]),
                profile,
                true,
            )
            .expect_err("forged ALPN must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }

        // Unoffered server_name (bare IP / sent_sni == false) -> UnsupportedExtension(110).
        let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
            &build_ee(&[(client_hello::EXT_SERVER_NAME, &[])]),
            FingerprintProfile::Chrome,
            false,
        )
        .expect_err("unoffered server_name must fail");
        assert_eq!(alert, record::TlsAlert::UnsupportedExtension);

        // Non-empty server_name response -> DecodeError(50).
        let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
            &build_ee(&[(client_hello::EXT_SERVER_NAME, &[0x00])]),
            FingerprintProfile::Chrome,
            true,
        )
        .expect_err("non-empty server_name must fail");
        assert_eq!(alert, record::TlsAlert::DecodeError);

        // Cross-profile unoffered extensions -> UnsupportedExtension(110).
        let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
            &build_ee(&[(client_hello::EXT_RECORD_SIZE_LIMIT, &rsl_valid)]),
            FingerprintProfile::Chrome,
            true,
        )
        .expect_err("record_size_limit on Chrome must fail");
        assert_eq!(alert, record::TlsAlert::UnsupportedExtension);

        for ext_id in [
            client_hello::EXT_APPLICATION_SETTINGS,
            client_hello::EXT_TRUST_ANCHORS,
        ] {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &build_ee(&[(ext_id, &trust_anchors_single)]),
                FingerprintProfile::Firefox,
                true,
            )
            .expect_err("Chrome-only EE ext on Firefox must fail");
            assert_eq!(alert, record::TlsAlert::UnsupportedExtension);
        }

        // record_size_limit < 64 on Firefox -> IllegalParameter(47).
        let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
            &build_ee(&[(client_hello::EXT_RECORD_SIZE_LIMIT, &rsl_too_small)]),
            FingerprintProfile::Firefox,
            true,
        )
        .expect_err("record_size_limit < 64 must fail");
        assert_eq!(alert, record::TlsAlert::IllegalParameter);

        // RFC 8446 §4.2 forbidden extensions in EncryptedExtensions -> IllegalParameter(47).
        for forbidden_ext in [
            client_hello::EXT_KEY_SHARE,
            client_hello::EXT_SUPPORTED_VERSIONS,
            0x002c_u16, // cookie
            client_hello::EXT_SIGNATURE_ALGORITHMS,
            client_hello::EXT_STATUS_REQUEST,
            client_hello::EXT_SCT,
            client_hello::EXT_COMPRESS_CERTIFICATE,
            client_hello::EXT_DELEGATED_CREDENTIALS,
            client_hello::EXT_RENEGOTIATION_INFO,
        ] {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &build_ee(&[(forbidden_ext, &[0x00, 0x00])]),
                FingerprintProfile::Chrome,
                true,
            )
            .expect_err("forbidden EE extension must fail");
            assert_eq!(
                alert,
                record::TlsAlert::IllegalParameter,
                "forbidden EE ext 0x{forbidden_ext:04x} must yield IllegalParameter"
            );
        }

        // Unoffered / unknown / GREASE extensions -> UnsupportedExtension(110).
        for unknown_ext in [0x002a_u16, 0x0a0a_u16, 0xbeef_u16] {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &build_ee(&[(unknown_ext, &[])]),
                FingerprintProfile::Chrome,
                true,
            )
            .expect_err("unoffered EE extension must fail");
            assert_eq!(
                alert,
                record::TlsAlert::UnsupportedExtension,
                "unoffered EE ext 0x{unknown_ext:04x} must yield UnsupportedExtension"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rct_03_certless_mitm_ee_injection_and_forged_alpn_emit_fatal_alerts() {
        type MitmEeCase<'a> = (&'a str, &'a [(u16, &'a [u8])], u8);
        async fn run_certless_mitm_server<S: AsyncRead + AsyncWrite + Unpin>(
            stream: S,
            injected_ee_exts: &[(u16, &[u8])],
        ) -> u8 {
            let mut stream = stream;
            let outcome = read_client_hello_from_stream(&mut stream)
                .await
                .expect("mitm read CH");
            let ch = outcome.parsed.expect("mitm parsed CH");
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let (_, client_x25519) = ch
                .key_shares
                .iter()
                .find(|(g, bytes)| *g == client_hello::GROUP_X25519 && bytes.len() == 32)
                .expect("client x25519 share");
            let srv_priv =
                aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                    .expect("mitm x25519");
            let srv_pub = srv_priv.compute_public_key().expect("mitm pub");
            let peer_pk: [u8; 32] = client_x25519.as_slice().try_into().unwrap();
            let ss = auth::x25519_agree(&srv_priv, &peer_pk).expect("mitm agree");

            // Minimal valid TLS 1.3 ServerHello (no certificate needed!).
            let mut sh_exts = Vec::new();
            sh_exts.extend_from_slice(&client_hello::EXT_SUPPORTED_VERSIONS.to_be_bytes());
            sh_exts.extend_from_slice(&2_u16.to_be_bytes());
            sh_exts.extend_from_slice(&[0x03, 0x04]);
            sh_exts.extend_from_slice(&client_hello::EXT_KEY_SHARE.to_be_bytes());
            sh_exts.extend_from_slice(&(4_u16 + 32).to_be_bytes());
            sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
            sh_exts.extend_from_slice(&32_u16.to_be_bytes());
            sh_exts.extend_from_slice(srv_pub.as_ref());

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x55_u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&ch.session_id);
            sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);

            let mut sh_msg = vec![0x02_u8, 0, 0, 0];
            let sh_len = sh_body.len();
            sh_msg[1] = ((sh_len >> 16) & 0xff) as u8;
            sh_msg[2] = ((sh_len >> 8) & 0xff) as u8;
            sh_msg[3] = (sh_len & 0xff) as u8;
            sh_msg.extend_from_slice(&sh_body);

            let mut transcript = key_schedule::Transcript::new(suite);
            transcript.update(&ch.handshake_msg);
            transcript.update(&sh_msg);
            let hs_secrets =
                key_schedule::HandshakeSecrets::derive(suite, &*ss, &transcript.current_hash())
                    .expect("hs secrets");

            let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
            let srv_hs =
                record::RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
                    .unwrap();
            let cli_hs =
                record::RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())
                    .unwrap();
            io.write_plaintext_record(record::CT_HANDSHAKE, &sh_msg)
                .await
                .unwrap();
            io.set_write_cipher(srv_hs);
            io.set_read_cipher(cli_hs);

            // Build malicious EncryptedExtensions (cert-less MITM stops here and awaits alert).
            let mut ext_bytes = Vec::new();
            for &(ext_type, data) in injected_ee_exts {
                ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
                ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext_bytes.extend_from_slice(data);
            }
            let mut ee_body = Vec::with_capacity(2 + ext_bytes.len());
            ee_body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
            ee_body.extend_from_slice(&ext_bytes);
            let mut ee_msg = vec![0x08_u8, 0, 0, 0];
            ee_msg[1] = ((ee_body.len() >> 16) & 0xff) as u8;
            ee_msg[2] = ((ee_body.len() >> 8) & 0xff) as u8;
            ee_msg[3] = (ee_body.len() & 0xff) as u8;
            ee_msg.extend_from_slice(&ee_body);
            io.write_encrypted_padded(record::CT_HANDSHAKE, &ee_msg, 0)
                .await
                .unwrap();

            // Client MUST abort with an encrypted fatal alert matching RFC 8446 §4.2 / RFC 7301.
            let err = io
                .read_record()
                .await
                .expect_err("client must abort with encrypted fatal alert");
            let msg = err.to_string();
            let prefix = "peer sent encrypted TLS alert (";
            let start = msg
                .find(prefix)
                .unwrap_or_else(|| panic!("expected encrypted TLS alert, got: {msg}"));
            let rest = &msg[start + prefix.len()..];
            let end = rest.find(')').expect("closing paren");
            rest[..end].parse::<u8>().expect("alert code u8")
        }

        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId::generate(&mut rng);
        let forged_alpn = [0x00_u8, 0x05, 0x04, b'u', b'k', b'/', b'1'];

        let cases: &[MitmEeCase<'_>] = &[
            (
                "forbidden key_share in EE",
                &[(client_hello::EXT_KEY_SHARE, &[0x00, 0x1d, 0x00, 0x00])],
                record::TlsAlert::IllegalParameter as u8,
            ),
            (
                "unoffered unknown extension in EE",
                &[(0xbeef, &[0x01, 0x02])],
                record::TlsAlert::UnsupportedExtension as u8,
            ),
            (
                "forged ALPN uk/1 in EE",
                &[(client_hello::EXT_ALPN, &forged_alpn)],
                record::TlsAlert::IllegalParameter as u8,
            ),
        ];

        for &(label, exts, expected_alert) in cases {
            // 1. connect_stealth_tls (REALITY fallback-capable client)
            {
                let (c_io, s_io) = tokio::io::duplex(65_536);
                let exts_owned: Vec<(u16, Vec<u8>)> =
                    exts.iter().map(|(t, d)| (*t, d.to_vec())).collect();
                let mitm = tokio::spawn(async move {
                    let refs: Vec<(u16, &[u8])> =
                        exts_owned.iter().map(|(t, d)| (*t, d.as_slice())).collect();
                    run_certless_mitm_server(s_io, &refs).await
                });
                let cfg = StealthClientConfig {
                    profile: FingerprintProfile::Chrome,
                    sni: "example.com".to_owned(),
                    server_public_key: server_pub,
                    short_id: short_id.clone(),
                    verify_mode: CertVerifyMode::Reality {
                        spider_path: "/".to_owned(),
                        custom_roots: None,
                    },
                    unix_now: Some(1_800_000_000),
                };
                let err = connect_stealth_tls(c_io, &cfg)
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{label}: connect_stealth_tls must fail"));
                assert!(
                    matches!(err, StealthError::Protocol(_)),
                    "{label}: unexpected err {err:?}"
                );
                let got_alert = mitm.await.expect("join mitm");
                assert_eq!(got_alert, expected_alert, "{label}: client alert mismatch");
            }

            // 2. verify_server_handshake_identity (own_cert fallback verifier)
            {
                let (c_io, s_io) = tokio::io::duplex(65_536);
                let exts_owned: Vec<(u16, Vec<u8>)> =
                    exts.iter().map(|(t, d)| (*t, d.to_vec())).collect();
                let mitm = tokio::spawn(async move {
                    let refs: Vec<(u16, &[u8])> =
                        exts_owned.iter().map(|(t, d)| (*t, d.as_slice())).collect();
                    run_certless_mitm_server(s_io, &refs).await
                });
                let policy = FallbackAuthPolicy::default();
                let (outcome, tail) = handshake_client::verify_server_handshake_identity(
                    c_io,
                    "example.com",
                    tokio::time::Instant::now(),
                    &policy,
                )
                .await;
                assert!(
                    matches!(outcome, FallbackIdentityOutcome::Unverified { .. }),
                    "{label}: verifier must fail closed, got {outcome:?}"
                );
                assert!(tail.is_none());
                let got_alert = mitm.await.expect("join mitm");
                assert_eq!(
                    got_alert, expected_alert,
                    "{label}: verifier alert mismatch"
                );
            }
        }
    }

    #[test]
    fn rct_02_split_rtt_stats_and_second_rtt_delay_bounds() {
        let mut rng = rand::rngs::OsRng;
        let mut prof = FallbackProfile::default();

        // Total RTT alone (without ch_sh_rtt) must never trigger 2nd-RTT delay.
        prof.record_rtt_sample(Duration::from_millis(120));
        assert_eq!(prof.rtt_median, Some(Duration::from_millis(120)));
        assert_eq!(prof.ch_sh_rtt_median, None);
        assert_eq!(prof.compute_second_rtt_delay(&mut rng), None);

        // Loopback (< 2 ms) ch_sh_rtt returns None so local tests pay 0 ms.
        let mut local = FallbackProfile::default();
        local.record_split_rtt_sample(
            Duration::from_micros(300),
            Duration::from_micros(900),
            Duration::from_micros(1200),
        );
        assert_eq!(local.connect_rtt_median, Some(Duration::from_micros(300)));
        assert_eq!(local.ch_sh_rtt_median, Some(Duration::from_micros(900)));
        assert_eq!(local.compute_second_rtt_delay(&mut rng), None);

        // Remote decoy: split connect_rtt vs ch_sh_rtt with MAD jitter.
        let mut remote = FallbackProfile::default();
        for (conn, ch_sh) in [(30_u64, 40_u64), (35, 50), (45, 60)] {
            remote.record_split_rtt_sample(
                Duration::from_millis(conn),
                Duration::from_millis(ch_sh),
                Duration::from_millis(conn + ch_sh),
            );
        }
        assert_eq!(remote.connect_rtt_median, Some(Duration::from_millis(35)));
        assert_eq!(remote.ch_sh_rtt_median, Some(Duration::from_millis(50)));
        assert_eq!(remote.ch_sh_rtt_jitter, Some(Duration::from_millis(10)));
        assert_eq!(remote.rtt_median, Some(Duration::from_millis(85)));
        for _ in 0..32 {
            let d = remote
                .compute_second_rtt_delay(&mut rng)
                .expect("non-zero 2nd-RTT delay");
            assert!(
                (Duration::from_millis(40)..=Duration::from_millis(60)).contains(&d),
                "2nd-RTT delay {d:?} outside [40ms, 60ms]"
            );
        }

        // Extreme latency decoy clamps cleanly at MAX_SECOND_RTT_DELAY (350 ms).
        let mut slow = FallbackProfile::default();
        slow.record_split_rtt_sample(
            Duration::from_millis(400),
            Duration::from_millis(900),
            Duration::from_millis(1300),
        );
        let capped = slow
            .compute_second_rtt_delay(&mut rng)
            .expect("capped delay");
        assert_eq!(capped, MAX_SECOND_RTT_DELAY);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rct_02_accept_stealth_tls_applies_second_rtt_delay_only_when_post_cf_nst_sent() {
        for (label, ch_sh_rtt, post_nst_lens, expect_compensated, expected_min_delay) in [
            (
                "remote decoy with post-CF NST",
                Duration::from_millis(60),
                vec![240_usize],
                true,
                // Single-sample 60ms falls back to 10% jitter => [54ms, 66ms].
                Duration::from_millis(50),
            ),
            (
                "remote decoy without post-CF NST",
                Duration::from_millis(60),
                Vec::new(),
                false,
                Duration::ZERO,
            ),
            (
                "loopback decoy with post-CF NST",
                Duration::from_micros(500),
                vec![240_usize],
                false,
                Duration::ZERO,
            ),
        ] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("rct02.test").expect("cert");
            let pin = CertSha256(cert.cert_sha256);
            let signing_key = test_signing_key(&cert.key_der);

            let mut profile = FallbackProfile {
                post_handshake_nst_lens: post_nst_lens.clone(),
                post_handshake_record_lens: post_nst_lens,
                ..FallbackProfile::default()
            };
            profile.record_split_rtt_sample(ch_sh_rtt, ch_sh_rtt, ch_sh_rtt * 2);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn({
                let cert_der = cert.cert_der.clone();
                async move {
                    let mut stream = server_io;
                    let outcome = read_client_hello_from_stream(&mut stream)
                        .await
                        .expect("read ch");
                    let parsed = outcome.parsed.expect("parsed ch");
                    let ecdhe = server_priv
                        .agree(&parsed.auth_x25519_pub.expect("x25519"))
                        .expect("ecdh");
                    let salt: [u8; 20] = parsed.random[..20].try_into().unwrap();
                    let nonce: [u8; 12] = parsed.random[20..32].try_into().unwrap();
                    let auth_key = derive_auth_key(&ecdhe, &salt).expect("auth_key");
                    let _ = open_session_id(
                        &auth_key,
                        &nonce,
                        &parsed.session_id,
                        &parsed.aad_zeroed_sid,
                    )
                    .expect("open sid");
                    let provider = ServerCertProvider::PinnedSelfSigned {
                        certs: vec![cert_der],
                        signing_key,
                        profile,
                    };
                    let started = tokio::time::Instant::now();
                    let mut tls = accept_stealth_tls(
                        stream,
                        &parsed,
                        outcome.trailing_wire,
                        &auth_key,
                        &provider,
                    )
                    .await
                    .expect("accept");
                    let elapsed = started.elapsed();
                    let compensated = tls.second_rtt_compensated();
                    let mut buf = [0_u8; 2];
                    tls.read_exact(&mut buf).await.expect("read ok");
                    assert_eq!(&buf, b"ok");
                    (compensated, elapsed)
                }
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "rct02.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_800_000_000),
            };
            let mut client_tls = connect_stealth_tls(client_io, &cfg)
                .await
                .expect("client connect");
            client_tls.write_all(b"ok").await.expect("write");
            client_tls.flush().await.expect("flush");

            let (compensated, elapsed) = srv.await.expect("srv join");
            assert_eq!(compensated, expect_compensated, "{label}");
            if expect_compensated {
                assert!(
                    elapsed >= expected_min_delay,
                    "{label}: expected 2nd-RTT delay >= {expected_min_delay:?}, got {elapsed:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rcio_04_stage2_collect_profile_until_succeeds_after_stage1_probe_timeout_elapsed() {
        use tokio::sync::watch;

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("RCIO04 Stage2 CA");
        let (leaf_ok, key_ok, pin_ok, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("RCIO04 Stage2 CA", &ca_kp, "localhost", 41);
        let policy = FallbackAuthPolicy {
            custom_roots: Some(vec![ca_cert.clone()]),
            pinned_cert_sha256: vec![pin_ok],
            unix_now: Some(1_800_000_000),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chain = vec![leaf_ok, ca_cert];
        let sk = test_signing_key(&key_ok);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let srv = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        let chain_c = chain.clone();
                        let sk_c = Arc::clone(&sk);
                        conns.spawn(async move {
                            run_mock_auth_probe_server(
                                sock,
                                MockAuthProbeConfig {
                                    cert_chain: chain_c,
                                    signing_key: sk_c,
                                    fault: MockAuthProbeFault::None,
                                    use_hrr: false,
                                    tail_hooks: None,
                                },
                            )
                            .await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        // Stage 1 completes fast inside a tight 80ms `probe_timeout`.
        let stage1_timeout = Duration::from_millis(80);
        let (outcome, shaping) = verify_fallback_identity_fast(
            &addr.to_string(),
            None,
            "localhost",
            stage1_timeout,
            FallbackProbeOptions {
                proxy_protocol: ProxyProtocolVersion::Disabled,
                rtt_sample_count: 2,
            },
            &policy,
        )
        .await;
        assert!(matches!(outcome, FallbackIdentityOutcome::Authenticated(_)));
        let session = shaping.expect("Stage 1 must yield retained shaping session");

        // Wait until strictly past Stage 1's `probe_deadline` (simulating a multi-SNI
        // Stage 1 batch taking longer than a single endpoint's probe_timeout while still
        // well within fallback_verification_ttl).
        tokio::time::sleep(Duration::from_millis(120)).await;

        let stage2_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let profile = session
            .collect_profile_until(Duration::from_millis(150), stage2_deadline)
            .await
            .expect(
                "Stage 2 collect_profile_until must succeed within independent stage2_deadline",
            );
        assert!(profile.cipher_suite.is_some());
        assert_ne!(profile.flight_record_lens, [] as [usize; 0]);
        assert!(profile.connect_rtt_median.is_some());
        assert!(profile.ch_sh_rtt_median.is_some());
        assert_eq!(profile.ch_sh_rtt_samples.len(), 2);
        assert_eq!(profile.connect_rtt_samples.len(), 2);

        let _ = stop_tx.send(true);
        srv.await.expect("join mock server");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rct_04_validate_leaf_cert_tls13_pubkey_algorithm_rejects_rsassa_pss_and_unsupported() {
        const RSA_OID: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        const RSA_PSS_OID: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ];
        const EC_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const OID_SECP256K1: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a];
        const OID_ED448: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x71];
        const OID_ML_DSA_65: &[u8] = &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ];

        // 1. Valid rsaEncryption leaf cert -> Ok.
        let (rsa_cert, _, _) = test_rsa_cert_and_key();
        validate_leaf_cert_tls13_pubkey_algorithm(rsa_cert.as_ref())
            .expect("rsaEncryption leaf cert must be accepted");

        // 2. Valid Ed25519 leaf cert -> Ok.
        let ed_cert = generate_self_signed_ed25519_cert("ed25519.test").expect("ed cert");
        validate_leaf_cert_tls13_pubkey_algorithm(ed_cert.cert_der.as_ref())
            .expect("Ed25519 leaf cert must be accepted");

        // 3. Valid ECDSA P-256 leaf cert -> Ok.
        let (_, ca_kp, _) = test_generate_ecdsa_p256_ca("RCT04 CA");
        let (ec_leaf, _, _, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("RCT04 CA", &ca_kp, "ec.test", 7);
        validate_leaf_cert_tls13_pubkey_algorithm(ec_leaf.as_ref())
            .expect("ECDSA P-256 leaf cert must be accepted");

        // 4. Valid ML-DSA-65 SPKI leaf cert -> Ok.
        let mut mldsa_bits = vec![0x00_u8];
        mldsa_bits.extend_from_slice(&[0x33_u8; 1952]);
        let mldsa_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, OID_ML_DSA_65)[..],
                &reality_cert::der_tlv(0x03, &mldsa_bits),
            ]
            .concat(),
        );
        let mldsa_cert = test_make_cert_with_custom_spki(&mldsa_spki);
        validate_leaf_cert_tls13_pubkey_algorithm(&mldsa_cert)
            .expect("ML-DSA-65 leaf cert must be accepted");

        // 5. id-RSASSA-PSS leaf cert (both absent params and explicit SEQUENCE params) -> Err,
        //    while canonical fingerprint extraction still works for conflict detection.
        let mut modulus = vec![0x00, 0x81];
        modulus.extend_from_slice(&[0x42_u8; 255]);
        let rsa_pub_seq = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x02, &modulus)[..],
                &reality_cert::der_tlv(0x02, &[0x01, 0x00, 0x01]),
            ]
            .concat(),
        );
        let mut rsa_bits = vec![0x00_u8];
        rsa_bits.extend_from_slice(&rsa_pub_seq);
        let build_rsa_spki = |alg_inner: &[u8]| {
            reality_cert::der_tlv(
                0x30,
                &[
                    &reality_cert::der_tlv(0x30, alg_inner)[..],
                    &reality_cert::der_tlv(0x03, &rsa_bits),
                ]
                .concat(),
            )
        };
        let rsa_enc_cert =
            test_make_cert_with_custom_spki(&build_rsa_spki(&[RSA_OID, &[0x05, 0x00]].concat()));
        validate_leaf_cert_tls13_pubkey_algorithm(&rsa_enc_cert)
            .expect("synthetic rsaEncryption cert accepted");

        for pss_alg in [RSA_PSS_OID.to_vec(), [RSA_PSS_OID, &[0x30, 0x00]].concat()] {
            let pss_cert = test_make_cert_with_custom_spki(&build_rsa_spki(&pss_alg));
            assert!(
                extract_cert_pubkey_fingerprint(&pss_cert).is_some(),
                "canonical conflict fingerprinting must still accept id-RSASSA-PSS"
            );
            let err = validate_leaf_cert_tls13_pubkey_algorithm(&pss_cert)
                .expect_err("id-RSASSA-PSS leaf cert must be rejected for TLS 1.3");
            assert!(
                err.to_string().contains("id-RSASSA-PSS"),
                "unexpected error message: {err}"
            );
        }

        // 6. Ed448 leaf cert -> Err.
        let mut ed448_bits = vec![0x00_u8];
        ed448_bits.extend_from_slice(&[0x77_u8; 57]);
        let ed448_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, OID_ED448)[..],
                &reality_cert::der_tlv(0x03, &ed448_bits),
            ]
            .concat(),
        );
        let ed448_cert = test_make_cert_with_custom_spki(&ed448_spki);
        let err = validate_leaf_cert_tls13_pubkey_algorithm(&ed448_cert)
            .expect_err("Ed448 must be rejected");
        assert!(err.to_string().contains("Ed448"), "unexpected error: {err}");

        // 7. Unsupported EC curve secp256k1 -> Err.
        let mut k1_bits = vec![0x00_u8, 0x04];
        k1_bits.extend_from_slice(&[0x11_u8; 64]);
        let k1_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, &[EC_OID, OID_SECP256K1].concat())[..],
                &reality_cert::der_tlv(0x03, &k1_bits),
            ]
            .concat(),
        );
        let k1_cert = test_make_cert_with_custom_spki(&k1_spki);
        assert!(validate_leaf_cert_tls13_pubkey_algorithm(&k1_cert).is_err());

        // 8. Truncated DER -> Err.
        assert!(validate_leaf_cert_tls13_pubkey_algorithm(&[0x30, 0x03, 0x01]).is_err());
    }

    #[test]
    fn rct_05_rpp_03_debug_redacts_short_id_and_zeroizing_types() {
        let mut rng = rand::rngs::OsRng;
        let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
        let server_pub = server_priv.public_key().expect("pub");
        let short_id = ShortId([0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe]);
        let secret_hex = short_id.to_hex();
        assert_eq!(secret_hex, "deadbeefcafebabe");

        let sid_dbg = format!("{short_id:?}");
        assert_eq!(sid_dbg, "ShortId(<redacted>)");
        assert!(!sid_dbg.contains("deadbeef"));

        let payload = AuthPayload::new(short_id.clone(), 1_800_000_000);
        let payload_dbg = format!("{payload:?}");
        assert!(!payload_dbg.contains("deadbeef"));
        assert!(payload_dbg.contains("<redacted>"));

        let auth_in = StealthAuthInput {
            server_public_key: server_pub,
            short_id: short_id.clone(),
            unix_now: 1_800_000_000,
        };
        let auth_in_dbg = format!("{auth_in:?}");
        assert!(!auth_in_dbg.contains("deadbeef"));
        assert!(auth_in_dbg.contains("<redacted>"));

        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "example.com".to_owned(),
            server_public_key: server_pub,
            short_id,
            verify_mode: CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: Some(1_800_000_000),
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("deadbeef"));
        assert!(!cfg_dbg.contains("cafebabe"));
        assert!(cfg_dbg.contains("ShortId(<redacted>)"));

        // Compile-time Zeroizing wrapper assertion on GeneratedSelfSignedCert.key_der.
        let cert = generate_self_signed_ed25519_cert("zeroize.test").expect("cert");
        std::hint::black_box::<&Zeroizing<PrivateKeyDer<'static>>>(&cert.key_der);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rct_06_server_rejects_client_nst_plaintext_user_canceled_and_truncated_post_hs_eof() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let peer_to_ours = Zeroizing::new(vec![0x41_u8; 32]);
        let ours_to_peer = Zeroizing::new(vec![0x42_u8; 32]);

        // (a) Server-side StealthStream MUST reject client-sent NewSessionTicket with
        //     fatal UnexpectedMessage(10), while client-side StealthStream accepts it.
        {
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let mut srv_stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new())
                .into_stream_with_role(
                    record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                    true,
                    false,
                );

            let nst_msg = handshake_server::build_fake_new_session_ticket(64, 0).expect("nst");
            let nst_rec = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &nst_msg, 0)
                .unwrap();
            raw_peer.write_all(&nst_rec).await.unwrap();
            raw_peer.flush().await.unwrap();

            let mut buf = [0_u8; 16];
            let err = srv_stream
                .read(&mut buf)
                .await
                .expect_err("server must reject client-sent NewSessionTicket");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("NewSessionTicket"));

            // Verify encrypted fatal alert UnexpectedMessage(10) was emitted on wire.
            let mut hdr = [0_u8; 5];
            raw_peer.read_exact(&mut hdr).await.expect("alert header");
            assert_eq!(hdr[0], record::CT_APPLICATION_DATA);
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0_u8; len];
            raw_peer.read_exact(&mut body).await.expect("alert body");
            let (inner_ct, alert_plain) = peer_read.decrypt_record(hdr, &mut body).unwrap();
            assert_eq!(inner_ct, record::CT_ALERT);
            assert_eq!(
                alert_plain,
                vec![2, record::TlsAlert::UnexpectedMessage as u8]
            );
        }
        {
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut cli_stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new())
                .into_stream_with_role(
                    record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                    false,
                    false,
                );
            let nst_msg = handshake_server::build_fake_new_session_ticket(64, 1).expect("nst");
            let nst_rec = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &nst_msg, 0)
                .unwrap();
            let app_rec = peer_write
                .encrypt_record(record::CT_APPLICATION_DATA, b"hi", 0)
                .unwrap();
            raw_peer.write_all(&nst_rec).await.unwrap();
            raw_peer.write_all(&app_rec).await.unwrap();
            raw_peer.flush().await.unwrap();

            let mut buf = [0_u8; 2];
            cli_stream
                .read_exact(&mut buf)
                .await
                .expect("client reads past NST");
            assert_eq!(&buf, b"hi");
        }

        // (b) HandshakeIo::read_record MUST reject plaintext Warning(UserCanceled) once
        //     read_cipher is installed, emitting an encrypted fatal UnexpectedMessage(10).
        {
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let mut io = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new());
            io.set_read_cipher(
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap(),
            );
            io.set_write_cipher(
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap(),
            );
            io.enable_encrypted_alerts();

            // Plaintext Alert(Warning=1, UserCanceled=90) while encrypted phase is active.
            raw_peer
                .write_all(&[record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 90])
                .await
                .unwrap();
            raw_peer.flush().await.unwrap();

            let err = io
                .read_record()
                .await
                .expect_err("encrypted-phase plaintext user_canceled must fail");
            assert!(
                matches!(err, StealthError::Protocol(_)),
                "unexpected err: {err:?}"
            );

            let mut hdr = [0_u8; 5];
            raw_peer.read_exact(&mut hdr).await.expect("alert header");
            assert_eq!(hdr[0], record::CT_APPLICATION_DATA);
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0_u8; len];
            raw_peer.read_exact(&mut body).await.expect("alert body");
            let (inner_ct, alert_plain) = peer_read.decrypt_record(hdr, &mut body).unwrap();
            assert_eq!(inner_ct, record::CT_ALERT);
            assert_eq!(
                alert_plain,
                vec![2, record::TlsAlert::UnexpectedMessage as u8]
            );
        }

        // (c) StealthStream::poll_read MUST return UnexpectedEof when TCP EOF occurs
        //     with a partial/truncated post-handshake message buffered in post_hs_buf.
        {
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut cli_stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new())
                .into_stream_with_role(
                    record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                    record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                    false,
                    false,
                );

            // Send only the 4-byte header of a 20-byte NewSessionTicket, then close TCP (EOF).
            let partial_nst = [record::HS_NEW_SESSION_TICKET, 0x00, 0x00, 0x10];
            let rec = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &partial_nst, 0)
                .unwrap();
            raw_peer.write_all(&rec).await.unwrap();
            raw_peer.flush().await.unwrap();
            drop(raw_peer);

            let mut buf = [0_u8; 16];
            let err = cli_stream
                .read(&mut buf)
                .await
                .expect_err("truncated post-handshake message at EOF must fail");
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    /// Strict BoringSSL/AWS-LC ALPS mock server (`tls13_server.cc:1041-1096`):
    /// requires client `EncryptedExtensions` (`0x08`) carrying `0x44cd` BEFORE
    /// `Client Finished`, hashes it into the transcript, verifies `Client Finished`,
    /// emits 1 post-`ClientFinished` `NewSessionTicket`, and optionally verifies
    /// the HTTP/2 fallback spider preface.
    #[allow(clippy::too_many_lines)]
    async fn run_strict_alps_server<S>(
        mut stream: S,
        cert_chain: Vec<CertificateDer<'static>>,
        signing_key: Arc<dyn rustls::sign::SigningKey>,
        expect_h2_spider: bool,
    ) -> bool
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let outcome = read_client_hello_from_stream(&mut stream)
            .await
            .expect("read ch");
        let ch = outcome.parsed.expect("parsed ch");
        let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let mut tr = key_schedule::Transcript::new(suite);
        tr.update(&ch.handshake_msg);

        let (_, cli_x) = ch
            .key_shares
            .iter()
            .find(|(g, _)| *g == client_hello::GROUP_X25519)
            .expect("x25519 share");
        let srv_k = aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
            .expect("srv x25519");
        let srv_p = srv_k.compute_public_key().expect("srv x25519 pub");
        let ss =
            auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).expect("x25519 agree");

        let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
        sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
        sh_exts.extend_from_slice(&32_u16.to_be_bytes());
        sh_exts.extend_from_slice(srv_p.as_ref());
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x66_u8; 32]);
        sh_body.push(32);
        sh_body.extend_from_slice(&ch.session_id);
        sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);
        let sh_hs = wrap_hs_msg(0x02, &sh_body);
        tr.update(&sh_hs);

        let hs_sec = key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
            .expect("hs sec");
        let mut w_hs =
            record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap();
        io.set_read_cipher(
            record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone()).unwrap(),
        );
        io.set_write_cipher(
            record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone()).unwrap(),
        );
        io.enable_encrypted_alerts();

        // Server EncryptedExtensions with ALPN "h2" + ALPS 0x44cd.
        let ee_body = [
            0x00, 0x0d, // extensions_len = 9 (ALPN) + 4 (ALPS) = 13
            0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2', // ALPN "h2"
            0x44, 0xcd, 0x00, 0x00, // application_settings (empty server H2 settings)
        ];
        let ee_hs = wrap_hs_msg(0x08, &ee_body);
        let cert_refs: Vec<&[u8]> = cert_chain.iter().map(AsRef::as_ref).collect();
        let cert_hs = wrap_hs_msg(0x0b, &build_certificate_body(&cert_refs));
        tr.update(&ee_hs);
        tr.update(&cert_hs);

        let signer = signing_key
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("p256 signer");
        let cv_msg_bytes = key_schedule::server_certificate_verify_message(&tr.current_hash());
        let sig = signer.sign(&cv_msg_bytes).expect("sign cv");
        let mut cv_body = Vec::with_capacity(4 + sig.len());
        cv_body.extend_from_slice(&u16::from(signer.scheme()).to_be_bytes());
        cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv_body.extend_from_slice(&sig);
        let cv_hs = wrap_hs_msg(0x0f, &cv_body);
        tr.update(&cv_hs);

        let sf_vd = key_schedule::compute_finished_verify_data(
            suite,
            &hs_sec.server_hs_secret,
            &tr.current_hash(),
        )
        .expect("sf vd");
        let server_fin_hs = wrap_hs_msg(0x14, &sf_vd);
        tr.update(&server_fin_hs);

        // Derive application secrets strictly through Server Finished (RFC 8446 §7.1).
        let app_sec = hs_sec
            .derive_application(&tr.current_hash())
            .expect("app sec");

        let mut enc_flight = Vec::new();
        enc_flight.extend_from_slice(&ee_hs);
        enc_flight.extend_from_slice(&cert_hs);
        enc_flight.extend_from_slice(&cv_hs);
        enc_flight.extend_from_slice(&server_fin_hs);
        let sh_wire =
            record::HandshakeIo::<S>::encode_plaintext_records(record::CT_HANDSHAKE, &sh_hs);
        let flight_wire = w_hs
            .encrypt_record(record::CT_HANDSHAKE, &enc_flight, 0)
            .expect("enc flight");
        let mut out_wire = Vec::with_capacity(sh_wire.len() + 6 + flight_wire.len());
        out_wire.extend_from_slice(&sh_wire);
        out_wire.extend_from_slice(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 1]);
        out_wire.extend_from_slice(&flight_wire);
        io.write_raw_all(&out_wire)
            .await
            .expect("write server flight");

        // Strict BoringSSL ALPS read: MUST receive client EncryptedExtensions (0x08)
        // carrying 0x44cd BEFORE Client Finished (0x14).
        let mut hs_reader = handshake_client::HandshakeMessageReader::new();
        let (msg1_type, msg1_raw) = hs_reader
            .read_message(&mut io)
            .await
            .expect("read client EE");
        if msg1_type != 0x08 {
            io.send_fatal_alert_best_effort(record::TlsAlert::UnexpectedMessage)
                .await;
            panic!("expected ALPS client EncryptedExtensions (8), got {msg1_type}");
        }
        let body = &msg1_raw[4..];
        assert!(body.len() >= 6, "client EE too short");
        let ext_total = usize::from(u16::from_be_bytes([body[0], body[1]]));
        assert_eq!(body.len(), 2 + ext_total);
        let ext_type = u16::from_be_bytes([body[2], body[3]]);
        let ext_len = usize::from(u16::from_be_bytes([body[4], body[5]]));
        assert_eq!(ext_type, client_hello::EXT_APPLICATION_SETTINGS);
        assert_eq!(ext_total, 4 + ext_len);
        tr.update(&msg1_raw);

        // Next message MUST be Client Finished over transcript including client EE.
        let (msg2_type, msg2_raw) = hs_reader
            .read_message(&mut io)
            .await
            .expect("read client Finished");
        assert_eq!(msg2_type, 0x14);
        let expected_cf = key_schedule::compute_finished_verify_data(
            suite,
            &hs_sec.client_hs_secret,
            &tr.current_hash(),
        )
        .expect("expected cf");
        assert_eq!(&msg2_raw[4..], expected_cf.as_slice());

        // Switch to application keys and emit a post-ClientFinished NewSessionTicket.
        let mut w_app =
            record::RecordCipher::from_secret(suite, app_sec.server_app_secret.clone()).unwrap();
        let r_app =
            record::RecordCipher::from_secret(suite, app_sec.client_app_secret.clone()).unwrap();
        let nst = handshake_server::build_fake_new_session_ticket(128, 0).expect("nst");
        let nst_rec = w_app
            .encrypt_record(record::CT_HANDSHAKE, &nst, 0)
            .expect("enc nst");
        let _ = io.write_raw_all(&nst_rec).await;

        if !expect_h2_spider {
            return true;
        }
        let mut tls = io.into_stream_with_role(
            r_app,
            w_app,
            b"h2".to_vec(),
            app_sec.exporter_master_secret,
            suite,
            true,
            false,
        );
        let mut preface = [0_u8; 24];
        tls.read_exact(&mut preface)
            .await
            .expect("read H2 spider preface over ALPS connection");
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let srv_h2 = [
            0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, // empty SETTINGS
            0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let _ = tls.write_all(&srv_h2).await;
        let _ = tls.flush().await;
        let mut drain = [0_u8; 512];
        while let Ok(n) = tls.read(&mut drain).await {
            if n == 0 {
                break;
            }
        }
        true
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c1_st_01_alps_ee_validation_and_strict_boringssl_client_ee_handshake() {
        fn build_ee_body(exts: &[(u16, &[u8])]) -> Vec<u8> {
            let mut body = Vec::new();
            for &(ext_type, data) in exts {
                body.extend_from_slice(&ext_type.to_be_bytes());
                body.extend_from_slice(&(data.len() as u16).to_be_bytes());
                body.extend_from_slice(data);
            }
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            out
        }

        let alpn_h2 = [0x00_u8, 0x03, 0x02, b'h', b'2'];
        let alpn_h1 = [
            0x00_u8, 0x09, 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
        ];

        // (a) ALPS extension before ALPN "h2" is order-independent and accepted.
        let alps_before_alpn = build_ee_body(&[
            (client_hello::EXT_APPLICATION_SETTINGS, b""),
            (client_hello::EXT_ALPN, &alpn_h2),
        ]);
        assert_eq!(
            handshake_client::parse_encrypted_extensions_strict(
                &alps_before_alpn,
                FingerprintProfile::Chrome,
                true,
            )
            .expect("ALPS with ALPN h2 must succeed regardless of extension order"),
            handshake_client::ParsedEncryptedExtensions {
                alpn: Some(b"h2".to_vec()),
                negotiated_alps: true,
                peer_record_size_limit: None,
            }
        );

        // (b) ALPS without ALPN or with ALPN "http/1.1" MUST abort with IllegalParameter(47).
        for bad_ee in [
            build_ee_body(&[(client_hello::EXT_APPLICATION_SETTINGS, b"")]),
            build_ee_body(&[
                (client_hello::EXT_ALPN, &alpn_h1),
                (client_hello::EXT_APPLICATION_SETTINGS, b""),
            ]),
        ] {
            let (alert, _) = handshake_client::parse_encrypted_extensions_strict(
                &bad_ee,
                FingerprintProfile::Chrome,
                true,
            )
            .expect_err("ALPS without ALPN h2 must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("ALPS Decoy CA");
        let (leaf_cert, leaf_key, _, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("ALPS Decoy CA", &ca_kp, "alps.test", 91);
        let chain = vec![leaf_cert, ca_cert.clone()];
        let sk = test_signing_key(&leaf_key);

        // 1. connect_stealth_tls fallback spider against strict ALPS server.
        {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_strict_alps_server(
                server_io,
                chain.clone(),
                Arc::clone(&sk),
                true,
            ));
            let mut rng = rand::rngs::OsRng;
            let dummy_pub = StealthPrivateKey::generate(&mut rng)
                .expect("k")
                .public_key()
                .expect("pk");
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "alps.test".to_owned(),
                server_public_key: dummy_pub,
                short_id: ShortId::generate(&mut rng),
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("real CA ALPS server must trigger FallbackDetected");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "expected FallbackDetected after clean ALPS spider, got {err:?}"
            );
            assert!(srv.await.expect("alps spider server join"));
        }

        // 2. probe_server_handshake_profile against strict ALPS server captures post-CF NST.
        {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_strict_alps_server(
                server_io,
                chain.clone(),
                Arc::clone(&sk),
                false,
            ));
            let now = tokio::time::Instant::now();
            let profile = handshake_client::probe_server_handshake_profile(
                client_io,
                "alps.test",
                now,
                Duration::from_millis(1),
                Duration::from_millis(250),
                now + Duration::from_secs(2),
            )
            .await
            .expect("probe_server_handshake_profile must succeed on ALPS server");
            assert_eq!(
                profile.post_handshake_nst_lens.len(),
                1,
                "post-CF NST must be captured after ALPS client EE + Finished"
            );
            assert!(srv.await.expect("alps probe server join"));
        }

        // 3. own_cert Stage-1 + Stage-2 (`probe_server_handshake_and_verify`) captures post-CF NST.
        {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(run_strict_alps_server(server_io, chain, sk, false));
            let policy = FallbackAuthPolicy {
                custom_roots: Some(vec![ca_cert]),
                pinned_cert_sha256: Vec::new(),
                unix_now: Some(1_800_000_000),
            };
            let now = tokio::time::Instant::now();
            let res = handshake_client::probe_server_handshake_and_verify(
                client_io,
                "alps.test",
                now,
                Duration::from_millis(250),
                now + Duration::from_secs(2),
                &policy,
            )
            .await;
            assert!(matches!(
                res.identity,
                FallbackIdentityOutcome::Authenticated(_)
            ));
            let profile = res.profile.expect("Stage-2 profile on ALPS server");
            assert_eq!(profile.post_handshake_nst_lens.len(), 1);
            assert!(srv.await.expect("alps own_cert server join"));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c1_st_02_validate_stealth_leaf_cert_for_mode_enforces_browser_compatibility() {
        use aws_lc_rs::signature::{
            ECDSA_P384_SHA384_ASN1_SIGNING, ECDSA_P521_SHA512_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        };

        const EC_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const OID_P384_TLV: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        const OID_P521_TLV: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
        const OID_ML_DSA_65: &[u8] = &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ];

        let (rsa_cert, _, _) = test_rsa_cert_and_key();
        let (_, ca_kp, _) = test_generate_ecdsa_p256_ca("C1ST02 CA");
        let (p256_cert, _, _, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("C1ST02 CA", &ca_kp, "p256.test", 11);
        let ed_cert = generate_self_signed_ed25519_cert("ed.test").expect("ed cert");

        let build_ec_cert = |alg: &'static aws_lc_rs::signature::EcdsaSigningAlgorithm,
                             curve_tlv: &[u8]| {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &aws_lc_rs::rand::SystemRandom::new())
                .expect("ec keygen");
            let kp = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).expect("ec kp");
            let mut bits = Vec::with_capacity(1 + kp.public_key().as_ref().len());
            bits.push(0x00);
            bits.extend_from_slice(kp.public_key().as_ref());
            let spki = reality_cert::der_tlv(
                0x30,
                &[
                    &reality_cert::der_tlv(0x30, &[EC_OID, curve_tlv].concat())[..],
                    &reality_cert::der_tlv(0x03, &bits),
                ]
                .concat(),
            );
            test_make_cert_with_custom_spki(&spki)
        };
        let p384_cert = build_ec_cert(&ECDSA_P384_SHA384_ASN1_SIGNING, OID_P384_TLV);
        let p521_cert = build_ec_cert(&ECDSA_P521_SHA512_ASN1_SIGNING, OID_P521_TLV);

        let mut mldsa_bits = vec![0x00_u8];
        mldsa_bits.extend_from_slice(&[0x33_u8; 1952]);
        let mldsa_spki = reality_cert::der_tlv(
            0x30,
            &[
                &reality_cert::der_tlv(0x30, OID_ML_DSA_65)[..],
                &reality_cert::der_tlv(0x03, &mldsa_bits),
            ]
            .concat(),
        );
        let mldsa_cert = test_make_cert_with_custom_spki(&mldsa_spki);

        // Generic TLS 1.3 validator continues to accept all 6 algorithms.
        for cert in [
            rsa_cert.as_ref(),
            p256_cert.as_ref(),
            p384_cert.as_slice(),
            p521_cert.as_slice(),
            ed_cert.cert_der.as_ref(),
            mldsa_cert.as_slice(),
        ] {
            validate_leaf_cert_tls13_pubkey_algorithm(cert)
                .expect("generic TLS 1.3 validator accepts cert");
        }

        // OwnCert: accepts RSA, P-256, P-384; rejects Ed25519, P-521, ML-DSA.
        for ok_cert in [rsa_cert.as_ref(), p256_cert.as_ref(), p384_cert.as_slice()] {
            validate_stealth_leaf_cert_for_mode(ok_cert, StealthLeafCertMode::OwnCert)
                .expect("own_cert must accept RSA/P-256/P-384");
        }
        let err_ed = validate_stealth_leaf_cert_for_mode(
            ed_cert.cert_der.as_ref(),
            StealthLeafCertMode::OwnCert,
        )
        .expect_err("own_cert must reject Ed25519");
        assert!(err_ed.to_string().contains("Ed25519"), "err: {err_ed}");
        let err_p521 =
            validate_stealth_leaf_cert_for_mode(&p521_cert, StealthLeafCertMode::OwnCert)
                .expect_err("own_cert must reject P-521");
        assert!(err_p521.to_string().contains("P-521"), "err: {err_p521}");
        let err_mldsa =
            validate_stealth_leaf_cert_for_mode(&mldsa_cert, StealthLeafCertMode::OwnCert)
                .expect_err("own_cert must reject ML-DSA");
        assert!(err_mldsa.to_string().contains("ML-DSA"), "err: {err_mldsa}");

        // PinnedSelfSigned: accepts RSA, P-256, P-384, Ed25519; rejects P-521, ML-DSA.
        for ok_cert in [
            rsa_cert.as_ref(),
            p256_cert.as_ref(),
            p384_cert.as_slice(),
            ed_cert.cert_der.as_ref(),
        ] {
            validate_stealth_leaf_cert_for_mode(ok_cert, StealthLeafCertMode::PinnedSelfSigned)
                .expect("pinned_self_signed must accept RSA/P-256/P-384/Ed25519");
        }
        assert!(
            validate_stealth_leaf_cert_for_mode(&p521_cert, StealthLeafCertMode::PinnedSelfSigned)
                .is_err()
        );
        assert!(
            validate_stealth_leaf_cert_for_mode(
                &mldsa_cert,
                StealthLeafCertMode::PinnedSelfSigned,
            )
            .is_err()
        );
    }

    #[test]
    fn c1_st_03_single_sample_and_zero_mad_second_rtt_delay_uses_default_jitter() {
        let mut rng = rand::rngs::OsRng;

        // 1. Single sample (Stage-2B overflow SNIs or degraded probes) must leave
        //    `ch_sh_rtt_jitter = None` so `compute_second_rtt_delay` applies ±10% jitter.
        let mut single = FallbackProfile::default();
        single.record_split_rtt_sample(
            Duration::from_millis(20),
            Duration::from_millis(50),
            Duration::from_millis(70),
        );
        assert_eq!(single.ch_sh_rtt_median, Some(Duration::from_millis(50)));
        assert_eq!(single.ch_sh_rtt_jitter, None);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let d = single
                .compute_second_rtt_delay(&mut rng)
                .expect("non-zero single-sample 2nd-RTT delay");
            assert!(
                (Duration::from_millis(45)..=Duration::from_millis(55)).contains(&d),
                "single-sample 2nd-RTT delay {d:?} outside [45ms, 55ms]"
            );
            seen.insert(d);
        }
        assert!(
            seen.len() > 1,
            "single-sample 2nd-RTT delay must be jittered rather than constant"
        );

        // 2. Identical multi-sample (MAD == 0) must also fall back to ±10% jitter.
        let mut flat = FallbackProfile::default();
        for _ in 0..3 {
            flat.record_split_rtt_sample(
                Duration::from_millis(10),
                Duration::from_millis(50),
                Duration::from_millis(60),
            );
        }
        assert_eq!(flat.ch_sh_rtt_jitter, None);
        let mut flat_seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let d = flat
                .compute_second_rtt_delay(&mut rng)
                .expect("non-zero zero-MAD 2nd-RTT delay");
            assert!((Duration::from_millis(45)..=Duration::from_millis(55)).contains(&d));
            flat_seen.insert(d);
        }
        assert!(flat_seen.len() > 1);

        // 3. Explicit manual `Some(Duration::ZERO)` retains zero-jitter semantics for callers/tests.
        let explicit_zero = FallbackProfile {
            ch_sh_rtt_median: Some(Duration::from_millis(50)),
            ch_sh_rtt_jitter: Some(Duration::ZERO),
            ..FallbackProfile::default()
        };
        for _ in 0..16 {
            assert_eq!(
                explicit_zero.compute_second_rtt_delay(&mut rng),
                Some(Duration::from_millis(50))
            );
        }
    }

    #[tokio::test]
    async fn blind_rs_01_probe_fallback_profile_resolved_forbids_implicit_dns() {
        let opts = FallbackProbeOptions {
            proxy_protocol: ProxyProtocolVersion::Disabled,
            rtt_sample_count: 1,
        };

        // 1. Mismatched Unix target for a DNS fallback_dest fails closed immediately without DNS.
        assert!(
            probe_fallback_profile_resolved(
                "nonexistent.invalid:443",
                ResolvedFallbackTarget::Unix,
                "nonexistent.invalid",
                Duration::from_secs(2),
                opts,
            )
            .await
            .is_none()
        );

        // 2. Mismatched Tcp target for a UDS fallback_dest fails closed immediately.
        let dummy_addr: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(
            probe_fallback_profile_resolved(
                "unix:/tmp/ignored-uk-test.sock",
                ResolvedFallbackTarget::Tcp(dummy_addr),
                "mock.test",
                Duration::from_secs(2),
                opts,
            )
            .await
            .is_none()
        );

        // 3. Valid pre-resolved Tcp target succeeds with unresolvable DNS fallback_dest.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            run_custom_tls13_mock_server(
                sock,
                MockTls13ServerOpts {
                    sh_ext_order: &[
                        client_hello::EXT_SUPPORTED_VERSIONS,
                        client_hello::EXT_KEY_SHARE,
                    ],
                    send_ccs: true,
                    initial_nst_ct_lens: &[],
                    post_nst_ct_lens: &[],
                    post_nst_delay: None,
                    send_close_notify: true,
                    inject_post_hs_ccs: false,
                    hold_open_after: false,
                },
            )
            .await;
        });

        let profile = probe_fallback_profile_resolved(
            "unresolvable.invalid:443",
            ResolvedFallbackTarget::Tcp(addr),
            "mock.test",
            Duration::from_secs(2),
            opts,
        )
        .await
        .expect("pre-resolved TCP target must succeed without DNS");
        srv.await.expect("srv join");
        assert!(profile.cipher_suite.is_some());
        assert_ne!(profile.flight_record_lens, [] as [usize; 0]);
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c5_06_spider_bounds_blocked_writes_control_ack_flood_and_nonzero_stream_id() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct StalledIo {
            block_write: bool,
            block_shutdown: bool,
        }

        impl tokio::io::AsyncRead for StalledIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl tokio::io::AsyncWrite for StalledIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.block_write {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(buf.len()))
                }
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.block_write {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.block_shutdown {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }

        let make_stream = |raw: StalledIo, alpn: &[u8]| {
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let c_secret = Zeroizing::new(vec![0x11_u8; 32]);
            let s_secret = Zeroizing::new(vec![0x22_u8; 32]);
            let exp_secret = Zeroizing::new(vec![0x33_u8; 32]);
            let mut io = record::HandshakeIo::new(raw, bytes::BytesMut::new());
            io.set_read_cipher(record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap());
            io.set_write_cipher(
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            );
            io.into_stream(
                record::RecordCipher::from_secret(suite, s_secret).unwrap(),
                record::RecordCipher::from_secret(suite, c_secret).unwrap(),
                alpn.to_vec(),
                exp_secret,
                suite,
            )
        };

        // 1. Zero budget must return immediately with zero writes/reads/panic,
        //    and huge budget (Duration::MAX) must not panic on Instant overflow.
        let mut zero_budget_stream = make_stream(
            StalledIo {
                block_write: true,
                block_shutdown: true,
            },
            b"h2",
        );
        tokio::time::timeout(
            Duration::from_secs(2),
            handshake_client::perform_benign_fallback_spider_with_budget(
                &mut zero_budget_stream,
                FingerprintProfile::Chrome,
                "decoy.example",
                "/",
                Duration::ZERO,
            ),
        )
        .await
        .expect("zero-budget spider must return immediately");

        let mut max_budget_stream = make_stream(
            StalledIo {
                block_write: false,
                block_shutdown: false,
            },
            b"http/1.1",
        );
        tokio::time::timeout(
            Duration::from_secs(2),
            handshake_client::perform_benign_fallback_spider_with_budget(
                &mut max_budget_stream,
                FingerprintProfile::Firefox,
                "decoy.example",
                "/",
                Duration::MAX,
            ),
        )
        .await
        .expect("Duration::MAX spider budget must fall back safely without Instant overflow");

        // 2. Stalled writes on both HTTP/2 and HTTP/1.1 must terminate within budget.
        for alpn in [b"h2".as_slice(), b"http/1.1".as_slice()] {
            let mut stalled_write = make_stream(
                StalledIo {
                    block_write: true,
                    block_shutdown: true,
                },
                alpn,
            );
            tokio::time::timeout(
                Duration::from_secs(2),
                handshake_client::perform_benign_fallback_spider_with_budget(
                    &mut stalled_write,
                    FingerprintProfile::Chrome,
                    "decoy.example",
                    "/",
                    Duration::from_millis(60),
                ),
            )
            .await
            .expect("stalled spider write must respect end-to-end budget");
        }

        // 3. Stalled shutdown (close_notify) must also terminate within budget.
        let mut stalled_shutdown = make_stream(
            StalledIo {
                block_write: false,
                block_shutdown: true,
            },
            b"http/1.1",
        );
        tokio::time::timeout(
            Duration::from_secs(2),
            handshake_client::perform_benign_fallback_spider_with_budget(
                &mut stalled_shutdown,
                FingerprintProfile::Firefox,
                "decoy.example",
                "/",
                Duration::from_millis(60),
            ),
        )
        .await
        .expect("stalled spider shutdown must respect end-to-end budget");

        // 4. Non-zero stream_id SETTINGS/PING and invalid-length PING/SETTINGS are
        //    ignored, and valid control ACK flood is capped at 8 followed by GOAWAY + close_notify.
        let make_duplex_pair = || {
            let (c_raw, s_raw) = tokio::io::duplex(65_536);
            let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
            let c_secret = Zeroizing::new(vec![0x44_u8; 32]);
            let s_secret = Zeroizing::new(vec![0x55_u8; 32]);
            let exp_secret = Zeroizing::new(vec![0x66_u8; 32]);

            let mut c_io = record::HandshakeIo::new(c_raw, bytes::BytesMut::new());
            c_io.set_read_cipher(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
            );
            c_io.set_write_cipher(
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            );
            let client_stream = c_io.into_stream(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
                b"h2".to_vec(),
                exp_secret.clone(),
                suite,
            );

            let mut s_io = record::HandshakeIo::new(s_raw, bytes::BytesMut::new());
            s_io.set_read_cipher(
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
            );
            s_io.set_write_cipher(
                record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
            );
            let server_stream = s_io.into_stream(
                record::RecordCipher::from_secret(suite, c_secret).unwrap(),
                record::RecordCipher::from_secret(suite, s_secret).unwrap(),
                b"h2".to_vec(),
                exp_secret,
                suite,
            );
            (client_stream, server_stream)
        };

        let (mut client_stream, mut server_stream) = make_duplex_pair();
        let server_task = tokio::spawn(async move {
            let mut preface = [0_u8; 24];
            server_stream
                .read_exact(&mut preface)
                .await
                .expect("preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            let mut flood = Vec::new();
            // Malformed SETTINGS on non-zero stream_id = 1 (must be ignored).
            flood.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 1]);
            // Malformed PING on non-zero stream_id = 1 (must be ignored).
            flood.extend_from_slice(&[0, 0, 8, 0x06, 0x00, 0, 0, 0, 1, 9, 9, 9, 9, 9, 9, 9, 9]);
            // Malformed PING on stream_id = 0 with invalid 7-byte payload (must be ignored).
            flood.extend_from_slice(&[0, 0, 7, 0x06, 0x00, 0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7]);
            // Malformed SETTINGS on stream_id = 0 with invalid payload len = 5 (must be ignored).
            flood.extend_from_slice(&[0, 0, 5, 0x04, 0x00, 0, 0, 0, 0, 1, 2, 3, 4, 5]);
            // Flood 20 valid PINGs on stream_id = 0 (must cap total control ACKs at 8).
            for i in 0_u8..20 {
                flood.extend_from_slice(&[0, 0, 8, 0x06, 0x00, 0, 0, 0, 0, i, 1, 2, 3, 4, 5, 6, 7]);
            }
            server_stream.write_all(&flood).await.expect("write flood");
            server_stream.flush().await.expect("flush flood");

            let mut wire = Vec::new();
            server_stream
                .read_to_end(&mut wire)
                .await
                .expect("read until close_notify EOF");
            wire
        });

        handshake_client::perform_benign_fallback_spider_with_budget(
            &mut client_stream,
            FingerprintProfile::Chrome,
            "decoy.example",
            "/",
            Duration::from_millis(500),
        )
        .await;

        let client_wire = server_task.await.expect("srv join");
        let frames = parse_h2_frames(&client_wire);
        let settings_acks: Vec<_> = frames
            .iter()
            .filter(|(ft, flags, _, _)| *ft == 0x04 && (*flags & 0x01) != 0)
            .collect();
        let ping_acks: Vec<_> = frames
            .iter()
            .filter(|(ft, flags, _, _)| *ft == 0x06 && (*flags & 0x01) != 0)
            .collect();
        assert!(
            settings_acks.is_empty(),
            "malformed SETTINGS (nonzero stream_id / bad length) must never be ACKed"
        );
        assert_eq!(
            ping_acks.len(),
            8,
            "valid PING flood must be capped at MAX_SPIDER_CONTROL_ACKS (8)"
        );
        assert!(
            ping_acks
                .iter()
                .all(|(_, _, sid, payload)| *sid == 0 && payload[0] < 8),
            "malformed PINGs (nonzero stream_id / 7B len) must be ignored and only first 8 valid PINGs ACKed"
        );
        assert!(
            frames.iter().any(|(ft, _, _, _)| *ft == 0x07),
            "spider must emit clean GOAWAY after hitting control ACK cap"
        );

        // 5. Flood exceeding MAX_SPIDER_FRAMES (64) of non-control WINDOW_UPDATE frames
        //    must break out of the read loop and still emit GOAWAY + encrypted close_notify.
        let (mut client_frames_cap, mut server_frames_cap) = make_duplex_pair();
        let server_frames_task = tokio::spawn(async move {
            let mut preface = [0_u8; 24];
            server_frames_cap
                .read_exact(&mut preface)
                .await
                .expect("preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            let mut non_control_flood = Vec::new();
            for _ in 0..70 {
                // WINDOW_UPDATE (type 0x08), stream 0, increment = 1
                non_control_flood.extend_from_slice(&[0, 0, 4, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0, 1]);
            }
            server_frames_cap
                .write_all(&non_control_flood)
                .await
                .expect("write non-control flood");
            server_frames_cap.flush().await.expect("flush flood");

            let mut wire = Vec::new();
            server_frames_cap
                .read_to_end(&mut wire)
                .await
                .expect("read until close_notify EOF");
            wire
        });

        handshake_client::perform_benign_fallback_spider_with_budget(
            &mut client_frames_cap,
            FingerprintProfile::Firefox,
            "decoy.example",
            "/",
            Duration::from_millis(500),
        )
        .await;

        let frames_cap_wire = server_frames_task.await.expect("srv join");
        let frames_cap = parse_h2_frames(&frames_cap_wire);
        assert!(
            frames_cap.iter().any(|(ft, _, _, _)| *ft == 0x07),
            "spider must still emit clean GOAWAY + close_notify after hitting MAX_SPIDER_FRAMES"
        );
    }

    #[test]
    fn c5_07_der_tlv_long_lengths_roundtrip_and_self_signed_cn_validation() {
        // 1. Minimal definite-length X.690 DER encoding across 1-, 2-, 3-, and 4-byte length forms.
        for (len, expected_prefix) in [
            (0_usize, &[0x04_u8, 0x00][..]),
            (127, &[0x04, 0x7f]),
            (128, &[0x04, 0x81, 0x80]),
            (255, &[0x04, 0x81, 0xff]),
            (256, &[0x04, 0x82, 0x01, 0x00]),
            (65_535, &[0x04, 0x82, 0xff, 0xff]),
            (65_536, &[0x04, 0x83, 0x01, 0x00, 0x00]),
            (70_000, &[0x04, 0x83, 0x01, 0x11, 0x70]),
            (0x0100_0000, &[0x04, 0x84, 0x01, 0x00, 0x00, 0x00]),
        ] {
            let body = vec![0x5a_u8; len];
            let encoded = reality_cert::der_tlv(0x04, &body);
            assert!(
                encoded.starts_with(expected_prefix),
                "unexpected DER length prefix for len={len}: {:?}",
                &encoded[..expected_prefix.len().min(encoded.len())]
            );
            assert_eq!(encoded.len(), expected_prefix.len() + len);
            let (decoded, rest) =
                reality_cert::read_der_tlv(&encoded, 0x04).expect("read_der_tlv roundtrip");
            assert_eq!(rest, [] as [u8; 0]);
            assert_eq!(decoded.len(), len);
            assert_eq!(decoded, body.as_slice());
        }

        // 2. Self-signed certificate Common Name validation (RFC 5280 ub-common-name = 64).
        assert!(matches!(
            generate_self_signed_ed25519_cert(""),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert(&"a".repeat(65)),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert(&"a".repeat(33_000)),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert("bad\0cn"),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert("bad\ncn"),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert("bad\x7fcn"),
            Err(StealthError::Config(_))
        ));
        assert!(matches!(
            generate_self_signed_ed25519_cert("bad\u{0085}cn"),
            Err(StealthError::Config(_))
        ));

        let max_cn = "a".repeat(64);
        let ok_cert = generate_self_signed_ed25519_cert(&max_cn)
            .expect("64-byte CN within RFC 5280 ub-common-name must succeed");
        assert!(extract_cert_spki_sha256(ok_cert.cert_der.as_ref()).is_some());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c11_03_firefox_record_size_limit_enforces_rfc8449_outbound_fragmentation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn build_ee_body(exts: &[(u16, &[u8])]) -> Vec<u8> {
            let mut body = Vec::new();
            for &(ext_type, data) in exts {
                body.extend_from_slice(&ext_type.to_be_bytes());
                body.extend_from_slice(&(data.len() as u16).to_be_bytes());
                body.extend_from_slice(data);
            }
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            out
        }

        fn wrap_hs_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
            let len = body.len();
            let mut out = Vec::with_capacity(4 + len);
            out.push(msg_type);
            out.push(((len >> 16) & 0xff) as u8);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
            out.extend_from_slice(body);
            out
        }

        fn decrypt_all_wire_records(
            wire: &[u8],
            cipher: &mut record::RecordCipher,
        ) -> Vec<(u8, Vec<u8>)> {
            let mut pos = 0_usize;
            let mut out = Vec::new();
            while pos < wire.len() {
                assert!(pos + 5 <= wire.len(), "truncated TLS record header");
                let hdr: [u8; 5] = wire[pos..pos + 5].try_into().expect("5B header");
                assert_eq!(hdr[0], record::CT_APPLICATION_DATA);
                assert_eq!([hdr[1], hdr[2]], record::LEGACY_RECORD_VERSION);
                let ct_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                pos += 5;
                assert!(pos + ct_len <= wire.len(), "truncated TLS record payload");
                let mut ct = wire[pos..pos + ct_len].to_vec();
                pos += ct_len;
                let (inner_type, plaintext) = cipher
                    .decrypt_record(hdr, &mut ct)
                    .expect("decrypt TLS 1.3 record");
                out.push((inner_type, plaintext));
            }
            out
        }

        // 1. Parser preserves `peer_record_size_limit` across min (64), mid (128), and max (65535).
        for limit in [64_u16, 128, 16_385, u16::MAX] {
            let ee = build_ee_body(&[(client_hello::EXT_RECORD_SIZE_LIMIT, &limit.to_be_bytes())]);
            let parsed = handshake_client::parse_encrypted_extensions_strict(
                &ee,
                FingerprintProfile::Firefox,
                true,
            )
            .expect("valid Firefox record_size_limit");
            assert_eq!(parsed.peer_record_size_limit, Some(limit));
        }

        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let c_secret = zeroize::Zeroizing::new(vec![0x11_u8; 32]);
        let s_secret = zeroize::Zeroizing::new(vec![0x22_u8; 32]);

        // 2. limit = 64 -> max 63B application payload per record (64B inner plaintext incl. inner_type)
        //    across both `write_all` and `write_vectored`.
        {
            let (client_raw, mut server_raw) = tokio::io::duplex(65_536);
            let mut client = record::HandshakeIo::new(client_raw, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
                    b"h2".to_vec(),
                    zeroize::Zeroizing::new(vec![0x33_u8; 32]),
                    suite,
                );
            client.set_max_write_plaintext_len(63);
            assert_eq!(client.max_write_plaintext_len(), 63);

            let payload: Vec<u8> = (0..200_u8).collect();
            let write_task = tokio::spawn(async move {
                client.write_all(&payload).await.expect("write_all 200B");
                let vec_part_a = [0xaa_u8; 40];
                let vec_part_b = [0xbb_u8; 40];
                let mut offset = 0_usize;
                let combined = [vec_part_a.as_slice(), vec_part_b.as_slice()].concat();
                while offset < combined.len() {
                    let s1 = &combined[offset..combined.len().min(offset + 40)];
                    let s2 = &combined[combined.len().min(offset + 40)..];
                    let slices = [io::IoSlice::new(s1), io::IoSlice::new(s2)];
                    let n = client
                        .write_vectored(&slices)
                        .await
                        .expect("write_vectored");
                    assert!(n <= 63, "write_vectored must consume at most 63B, got {n}");
                    offset += n;
                }
                client.flush().await.expect("flush");
                client.shutdown().await.expect("shutdown");
            });

            let mut wire = Vec::new();
            server_raw.read_to_end(&mut wire).await.expect("read wire");
            write_task.await.expect("write task join");

            let mut srv_read_cipher =
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap();
            let records = decrypt_all_wire_records(&wire, &mut srv_read_cipher);
            let mut reassembled = Vec::new();
            let mut app_lens = Vec::new();
            for (inner_type, pt) in &records {
                let inner_plaintext_len = pt.len() + 1;
                assert!(
                    inner_plaintext_len <= 64,
                    "RFC 8449 limit=64 violated: inner_plaintext_len={inner_plaintext_len}"
                );
                if *inner_type == record::CT_APPLICATION_DATA {
                    app_lens.push(pt.len());
                    reassembled.extend_from_slice(pt);
                }
            }
            assert_eq!(app_lens, vec![63, 63, 63, 11, 63, 17]);
            let mut expected = (0..200_u8).collect::<Vec<_>>();
            expected.extend_from_slice(&[0xaa_u8; 40]);
            expected.extend_from_slice(&[0xbb_u8; 40]);
            assert_eq!(reassembled, expected);
            assert!(
                records
                    .last()
                    .is_some_and(|(t, pt)| *t == record::CT_ALERT && pt.as_slice() == [1, 0]),
                "must end with encrypted close_notify"
            );
        }

        // 3. limit = 65535 clamps to MAX_PLAINTEXT_LEN (16384) and `None` keeps 16384B single-record hot path.
        for negotiated_limit in [Some(u16::MAX), None] {
            let (client_raw, mut server_raw) = tokio::io::duplex(65_536);
            let mut client = record::HandshakeIo::new(client_raw, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, s_secret.clone()).unwrap(),
                    record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap(),
                    b"h2".to_vec(),
                    zeroize::Zeroizing::new(vec![0x33_u8; 32]),
                    suite,
                );
            if let Some(limit) = negotiated_limit {
                let clamped = usize::from(limit)
                    .saturating_sub(1)
                    .clamp(63, MAX_PLAINTEXT_LEN);
                client.set_max_write_plaintext_len(clamped);
            }
            assert_eq!(client.max_write_plaintext_len(), MAX_PLAINTEXT_LEN);

            let write_task = tokio::spawn(async move {
                let full_record = vec![0x5c_u8; MAX_PLAINTEXT_LEN];
                client.write_all(&full_record).await.expect("write 16384B");
                client.flush().await.expect("flush");
                client.shutdown().await.expect("shutdown");
            });

            let mut wire = Vec::new();
            server_raw.read_to_end(&mut wire).await.expect("read wire");
            write_task.await.expect("write task join");

            let mut srv_read_cipher =
                record::RecordCipher::from_secret(suite, c_secret.clone()).unwrap();
            let records = decrypt_all_wire_records(&wire, &mut srv_read_cipher);
            let app_records: Vec<usize> = records
                .iter()
                .filter(|(t, _)| *t == record::CT_APPLICATION_DATA)
                .map(|(_, pt)| pt.len())
                .collect();
            assert_eq!(
                app_records,
                vec![MAX_PLAINTEXT_LEN],
                "limit={negotiated_limit:?} must emit exactly one 16384B application record"
            );
        }

        // 4. End-to-end Firefox fallback spider against a TLS 1.3 server advertising
        //    `record_size_limit = 128` across both `h2` and `http/1.1` ALPNs:
        //    every post-ClientFinished wire record must decrypt to `inner_plaintext.len() <= 128`.
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("RSL Decoy CA");
        let (leaf_cert, leaf_key, _, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("RSL Decoy CA", &ca_kp, "rsl.test", 97);
        let chain = vec![leaf_cert, ca_cert.clone()];
        let sk = test_signing_key(&leaf_key);

        for (alpn_proto, expected_prefix) in [
            (
                b"h2".as_slice(),
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".as_slice(),
            ),
            (b"http/1.1".as_slice(), b"GET / HTTP/1.1\r\n".as_slice()),
        ] {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let chain_clone = chain.clone();
            let sk_clone = Arc::clone(&sk);
            let alpn_owned = alpn_proto.to_vec();

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let mut raw_wire = bytes::BytesMut::new();
                let (ch, trailing) =
                    client_hello::read_client_hello_into_buffer(&mut stream, &mut raw_wire)
                        .await
                        .expect("read CH")
                        .expect("parsed CH");
                let mut io = record::HandshakeIo::new(stream, trailing);
                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);

                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, b)| *g == client_hello::GROUP_X25519 && b.len() == 32)
                    .expect("client X25519 share");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap())
                    .expect("x25519 agree");

                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x77_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);
                tr.update(&sh_hs);

                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .expect("hs sec");
                let mut w_hs =
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap();
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.enable_encrypted_alerts();

                let mut alpn_ext = Vec::with_capacity(3 + alpn_owned.len());
                alpn_ext.extend_from_slice(&((1 + alpn_owned.len()) as u16).to_be_bytes());
                alpn_ext.push(alpn_owned.len() as u8);
                alpn_ext.extend_from_slice(&alpn_owned);
                let ee_body = build_ee_body(&[
                    (client_hello::EXT_ALPN, &alpn_ext),
                    (client_hello::EXT_RECORD_SIZE_LIMIT, &128_u16.to_be_bytes()),
                ]);
                let ee_hs = wrap_hs_msg(0x08, &ee_body);
                let cert_refs: Vec<&[u8]> = chain_clone.iter().map(AsRef::as_ref).collect();
                let cert_hs = wrap_hs_msg(0x0b, &build_certificate_body(&cert_refs));
                tr.update(&ee_hs);
                tr.update(&cert_hs);

                let signer = sk_clone
                    .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                    .expect("p256 signer");
                let sig = signer
                    .sign(&key_schedule::server_certificate_verify_message(
                        &tr.current_hash(),
                    ))
                    .expect("sign cv");
                let mut cv_body = Vec::with_capacity(4 + sig.len());
                cv_body.extend_from_slice(&u16::from(signer.scheme()).to_be_bytes());
                cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&sig);
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_hs);

                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .expect("sf vd");
                let server_fin_hs = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&server_fin_hs);

                let app_sec = hs_sec
                    .derive_application(&tr.current_hash())
                    .expect("app sec");

                let mut enc_flight = Vec::new();
                enc_flight.extend_from_slice(&ee_hs);
                enc_flight.extend_from_slice(&cert_hs);
                enc_flight.extend_from_slice(&cv_hs);
                enc_flight.extend_from_slice(&server_fin_hs);
                let sh_wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                let flight_wire = w_hs
                    .encrypt_record(record::CT_HANDSHAKE, &enc_flight, 0)
                    .expect("enc flight");
                let mut out_wire = Vec::with_capacity(sh_wire.len() + 6 + flight_wire.len());
                out_wire.extend_from_slice(&sh_wire);
                out_wire.extend_from_slice(&[
                    record::CT_CHANGE_CIPHER_SPEC,
                    0x03,
                    0x03,
                    0x00,
                    0x01,
                    1,
                ]);
                out_wire.extend_from_slice(&flight_wire);
                io.write_raw_all(&out_wire)
                    .await
                    .expect("write server flight");

                // Read and verify Client Finished.
                let mut hs_reader = handshake_client::HandshakeMessageReader::new();
                let (cf_type, cf_raw) = hs_reader
                    .read_message(&mut io)
                    .await
                    .expect("read Client Finished");
                assert_eq!(cf_type, 0x14);
                let expected_cf = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.client_hs_secret,
                    &tr.current_hash(),
                )
                .expect("expected cf");
                assert_eq!(&cf_raw[4..], expected_cf.as_slice());

                // Switch to application keys and inspect EVERY client record length directly
                // via `HandshakeIo::read_record()` so each TLS 1.3 record's decrypted
                // `inner_plaintext` length is verified individually against RFC 8449 limit=128.
                let mut w_app =
                    record::RecordCipher::from_secret(suite, app_sec.server_app_secret.clone())
                        .unwrap();
                let r_app =
                    record::RecordCipher::from_secret(suite, app_sec.client_app_secret.clone())
                        .unwrap();
                io.set_read_cipher(r_app);
                io.mark_handshake_complete();

                let mut app_record_lens = Vec::new();
                let mut app_payload = Vec::new();
                let mut sent_h2_response = false;
                loop {
                    match io.read_record().await {
                        Ok((record::CT_APPLICATION_DATA, pt)) => {
                            let inner_len = pt.len() + 1;
                            assert!(
                                inner_len <= 128,
                                "Firefox spider exceeded record_size_limit=128: inner_len={inner_len}"
                            );
                            app_record_lens.push(pt.len());
                            app_payload.extend_from_slice(&pt);
                            if !sent_h2_response && alpn_owned.as_slice() == b"h2" {
                                // Reply with minimal HTTP/2 SETTINGS + GOAWAY so spider exits fast
                                // and emits its own GOAWAY + close_notify without waiting on budget.
                                let srv_h2 = [
                                    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x08, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0,
                                    0, 0, 0,
                                ];
                                let rec = w_app
                                    .encrypt_record(record::CT_APPLICATION_DATA, &srv_h2, 0)
                                    .expect("enc h2 reply");
                                let _ = io.write_raw_all(&rec).await;
                                sent_h2_response = true;
                            } else if !sent_h2_response && alpn_owned.as_slice() == b"http/1.1" {
                                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                                let rec = w_app
                                    .encrypt_record(record::CT_APPLICATION_DATA, resp, 0)
                                    .expect("enc h1 reply");
                                let _ = io.write_raw_all(&rec).await;
                                sent_h2_response = true;
                            }
                        }
                        Err(StealthError::Protocol(msg))
                            if msg.contains("encrypted TLS alert (0)") =>
                        {
                            break;
                        }
                        other => panic!("unexpected record while reading spider: {other:?}"),
                    }
                }
                for ct_len in io.take_encrypted_record_lens() {
                    // Ciphertext = inner_plaintext (<= 128) + 16B AEAD tag <= 144.
                    assert!(
                        ct_len <= 128 + record::AEAD_TAG_LEN,
                        "wire TLS ciphertext {ct_len} exceeded record_size_limit=128 + 16B tag"
                    );
                }
                (app_record_lens, app_payload)
            });

            let mut rng = rand::rngs::OsRng;
            let dummy_pub = StealthPrivateKey::generate(&mut rng)
                .expect("k")
                .public_key()
                .expect("pk");
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Firefox,
                sni: "rsl.test".to_owned(),
                server_public_key: dummy_pub,
                short_id: ShortId::generate(&mut rng),
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(1_800_000_000),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("real CA Firefox fallback must return FallbackDetected");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "expected FallbackDetected, got {err:?}"
            );

            let (app_record_lens, app_payload) = srv.await.expect("rsl server join");
            assert!(
                app_record_lens.len() >= 3,
                "spider flight (~400B) under record_size_limit=128 must fragment across multiple records, got {app_record_lens:?}"
            );
            assert!(
                app_record_lens.iter().all(|&len| len <= 127),
                "every application record must carry <= 127B payload under limit=128, got {app_record_lens:?}"
            );
            assert!(
                app_payload.starts_with(expected_prefix),
                "reassembled spider payload mismatch for ALPN {:?}",
                String::from_utf8_lossy(alpn_proto)
            );
        }
    }

    #[tokio::test]
    async fn c14_01_t1_handshake_io_plaintext_16384_ok_and_16385_overflow_alert() {
        let exact_plaintext_len = u16::try_from(record::MAX_PLAINTEXT_LEN)
            .expect("16384 fits u16")
            .to_be_bytes();
        let over_plaintext_len = u16::try_from(record::MAX_PLAINTEXT_LEN + 1)
            .expect("16385 fits u16")
            .to_be_bytes();
        let plaintext_record_overflow_alert = [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 22];

        // Exact 16_384B plaintext CT_HANDSHAKE record succeeds.
        {
            let (mut rp, ro) = tokio::io::duplex(32 * 1024);
            let mut io = record::HandshakeIo::new(ro, bytes::BytesMut::new());
            let mut rec = Vec::with_capacity(5 + record::MAX_PLAINTEXT_LEN);
            rec.push(record::CT_HANDSHAKE);
            rec.extend_from_slice(&[0x03, 0x03]);
            rec.extend_from_slice(&exact_plaintext_len);
            rec.resize(5 + record::MAX_PLAINTEXT_LEN, 0xab);
            rp.write_all(&rec).await.expect("write 16384B handshake");
            let (ct, body) = io
                .read_record()
                .await
                .expect("16384B plaintext handshake must succeed");
            assert_eq!(ct, record::CT_HANDSHAKE);
            assert_eq!(body.len(), record::MAX_PLAINTEXT_LEN);
        }

        // Header-only 5B 16_385B plaintext CT_HANDSHAKE record (no body) fails
        // immediately with plaintext fatal RecordOverflow(22).
        {
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut io = record::HandshakeIo::new(ro, bytes::BytesMut::new());
            let hdr = [
                record::CT_HANDSHAKE,
                0x03,
                0x03,
                over_plaintext_len[0],
                over_plaintext_len[1],
            ];
            rp.write_all(&hdr).await.expect("write 5B 16385 header");
            let err = io
                .read_record()
                .await
                .expect_err("16385B plaintext handshake must fail");
            assert!(
                matches!(err, StealthError::Protocol(ref msg) if msg.contains("oversized")),
                "expected oversized Protocol error, got {err:?}"
            );
            let mut alert = [0_u8; 7];
            rp.read_exact(&mut alert)
                .await
                .expect("read plaintext RecordOverflow alert");
            assert_eq!(alert, plaintext_record_overflow_alert);
        }
    }

    #[tokio::test]
    async fn c14_01_t2_handshake_io_encrypted_rejects_16385_non_app_and_preserves_ct_bounds() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let key = Zeroizing::new(vec![0x5a_u8; 32]);
        let over_plaintext_len = u16::try_from(record::MAX_PLAINTEXT_LEN + 1)
            .expect("16385 fits u16")
            .to_be_bytes();
        let over_ciphertext_len = u16::try_from(record::MAX_CIPHERTEXT_LEN + 1)
            .expect("16641 fits u16")
            .to_be_bytes();

        for outer_type in [
            record::CT_CHANGE_CIPHER_SPEC,
            record::CT_ALERT,
            record::CT_HANDSHAKE,
        ] {
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut peer_read = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
            let mut io = record::HandshakeIo::new(ro, bytes::BytesMut::new());
            io.set_read_cipher(record::RecordCipher::from_secret(suite, key.clone()).unwrap());
            io.set_write_cipher(record::RecordCipher::from_secret(suite, key.clone()).unwrap());
            io.enable_encrypted_alerts();

            let hdr = [
                outer_type,
                0x03,
                0x03,
                over_plaintext_len[0],
                over_plaintext_len[1],
            ];
            rp.write_all(&hdr).await.expect("write 5B 16385 header");
            let err = io
                .read_record()
                .await
                .expect_err("16385B non-application_data record must fail");
            assert!(
                matches!(err, StealthError::Protocol(ref msg) if msg.contains("oversized")),
                "expected oversized Protocol error for outer_type={outer_type}, got {err:?}"
            );
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut peer_read).await,
                (record::CT_ALERT, vec![2, 22])
            );
        }

        // Valid 16_401B CT_APPLICATION_DATA ciphertext still decrypts; 16_641B emits encrypted RecordOverflow(22).
        let (mut rp, ro) = tokio::io::duplex(64 * 1024);
        let mut peer_write = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut peer_read = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut io = record::HandshakeIo::new(ro, bytes::BytesMut::new());
        io.set_read_cipher(record::RecordCipher::from_secret(suite, key.clone()).unwrap());
        io.set_write_cipher(record::RecordCipher::from_secret(suite, key.clone()).unwrap());
        io.enable_encrypted_alerts();

        let max_payload = vec![0xcd_u8; record::MAX_PLAINTEXT_LEN];
        let valid_ct = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, &max_payload, 0)
            .expect("encrypt 16384B payload");
        assert_eq!(valid_ct.len(), 5 + record::MAX_AEAD_CIPHERTEXT_LEN);
        rp.write_all(&valid_ct).await.expect("write 16401B ct");
        let (ct, pt) = io
            .read_record()
            .await
            .expect("valid 16401B CT_APPLICATION_DATA must decrypt");
        assert_eq!(ct, record::CT_APPLICATION_DATA);
        assert_eq!(pt, max_payload);

        let over_hdr = [
            record::CT_APPLICATION_DATA,
            0x03,
            0x03,
            over_ciphertext_len[0],
            over_ciphertext_len[1],
        ];
        rp.write_all(&over_hdr)
            .await
            .expect("write 16641B ct header");
        let err = io
            .read_record()
            .await
            .expect_err("16641B CT_APPLICATION_DATA must fail");
        assert!(
            matches!(err, StealthError::Protocol(ref msg) if msg.contains("oversized")),
            "expected oversized Protocol error, got {err:?}"
        );
        assert_eq!(
            read_and_decrypt_alert(&mut rp, &mut peer_read).await,
            (record::CT_ALERT, vec![2, 22])
        );
    }

    #[tokio::test]
    async fn c14_01_t3_stealth_stream_rejects_16385_non_app_and_accepts_16401_ct() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
        let key = Zeroizing::new(vec![0x5a_u8; 32]);
        let over_plaintext_len = u16::try_from(record::MAX_PLAINTEXT_LEN + 1)
            .expect("16385 fits u16")
            .to_be_bytes();

        for outer_type in [
            record::CT_CHANGE_CIPHER_SPEC,
            record::CT_ALERT,
            record::CT_HANDSHAKE,
        ] {
            let (mut rp, ro) = tokio::io::duplex(4096);
            let mut peer_read = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
            let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
                record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let hdr = [
                outer_type,
                0x03,
                0x03,
                over_plaintext_len[0],
                over_plaintext_len[1],
            ];
            rp.write_all(&hdr).await.expect("write 5B 16385 header");
            let mut buf = [0_u8; 16];
            let err = st
                .read(&mut buf)
                .await
                .expect_err("16385B non-application_data record must fail in StealthStream");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                read_and_decrypt_alert(&mut rp, &mut peer_read).await,
                (record::CT_ALERT, vec![2, 22])
            );
        }

        let (mut rp, ro) = tokio::io::duplex(64 * 1024);
        let mut peer_write = record::RecordCipher::from_secret(suite, key.clone()).unwrap();
        let mut st = record::HandshakeIo::new(ro, bytes::BytesMut::new()).into_stream(
            record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
            record::RecordCipher::from_secret(suite, key.clone()).unwrap(),
            b"h2".to_vec(),
            Zeroizing::new(vec![0_u8; 32]),
            suite,
        );
        let max_payload = vec![0xef_u8; record::MAX_PLAINTEXT_LEN];
        let valid_ct = peer_write
            .encrypt_record(record::CT_APPLICATION_DATA, &max_payload, 0)
            .expect("encrypt 16384B payload");
        assert_eq!(valid_ct.len(), 5 + record::MAX_AEAD_CIPHERTEXT_LEN);
        rp.write_all(&valid_ct).await.expect("write 16401B ct");
        let mut got = vec![0_u8; record::MAX_PLAINTEXT_LEN];
        st.read_exact(&mut got)
            .await
            .expect("valid 16401B CT_APPLICATION_DATA must read cleanly");
        assert_eq!(got, max_payload);
    }

    #[tokio::test]
    async fn c14_01_t4_connect_stealth_tls_aborts_16385_plaintext_hrr_with_record_overflow() {
        let over_plaintext_len = u16::try_from(record::MAX_PLAINTEXT_LEN + 1)
            .expect("16385 fits u16")
            .to_be_bytes();
        let plaintext_record_overflow_alert = [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, 22];
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let outcome = read_client_hello_from_stream(&mut server_io)
                .await
                .expect("read client hello");
            let parsed = outcome.parsed.expect("valid TLS 1.3 ClientHello");

            let hrr_random: [u8; 32] = [
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ];
            let cookie_len: usize = (record::MAX_PLAINTEXT_LEN + 1) - (4 + 72 + 12);
            let cookie_len_u16 = u16::try_from(cookie_len).expect("cookie len fits u16");
            let cookie_ext_len = u16::try_from(2 + cookie_len).expect("cookie ext fits u16");
            let ext_total_len = u16::try_from(6 + 4 + 2 + cookie_len).expect("exts fit u16");

            let mut hrr_body = Vec::with_capacity(record::MAX_PLAINTEXT_LEN);
            hrr_body.extend_from_slice(&[0x03, 0x03]);
            hrr_body.extend_from_slice(&hrr_random);
            hrr_body.push(32);
            hrr_body.extend_from_slice(&parsed.session_id);
            hrr_body.extend_from_slice(&0x1301_u16.to_be_bytes());
            hrr_body.push(0x00);
            hrr_body.extend_from_slice(&ext_total_len.to_be_bytes());
            hrr_body.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            hrr_body.extend_from_slice(&0x002c_u16.to_be_bytes());
            hrr_body.extend_from_slice(&cookie_ext_len.to_be_bytes());
            hrr_body.extend_from_slice(&cookie_len_u16.to_be_bytes());
            hrr_body.resize(hrr_body.len() + cookie_len, 0x41);

            let hs_len = hrr_body.len();
            let mut wire = Vec::with_capacity(5 + 4 + hs_len);
            wire.push(record::CT_HANDSHAKE);
            wire.extend_from_slice(&[0x03, 0x03]);
            wire.extend_from_slice(&over_plaintext_len);
            wire.push(0x02);
            wire.push(u8::try_from((hs_len >> 16) & 0xff).expect("hi"));
            wire.push(u8::try_from((hs_len >> 8) & 0xff).expect("mid"));
            wire.push(u8::try_from(hs_len & 0xff).expect("lo"));
            wire.extend_from_slice(&hrr_body);
            assert_eq!(wire.len(), 5 + record::MAX_PLAINTEXT_LEN + 1);

            server_io
                .write_all(&wire)
                .await
                .expect("write oversized plaintext HRR");
            server_io.flush().await.expect("flush oversized HRR");

            let mut alert = [0_u8; 7];
            server_io
                .read_exact(&mut alert)
                .await
                .expect("read client plaintext RecordOverflow alert");
            alert
        });

        let mut rng = rand::rngs::OsRng;
        let srv_pub = StealthPrivateKey::generate(&mut rng)
            .expect("sk")
            .public_key()
            .expect("pk");
        let cfg = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "hrr-overflow.test".to_owned(),
            server_public_key: srv_pub,
            short_id: ShortId::generate(&mut rng),
            verify_mode: CertVerifyMode::Reality {
                spider_path: "/".to_owned(),
                custom_roots: None,
            },
            unix_now: Some(1_800_000_000),
        };
        let err = connect_stealth_tls(client_io, &cfg)
            .await
            .err()
            .expect("oversized 16385B plaintext HRR must abort handshake");
        assert!(
            matches!(err, StealthError::Protocol(ref msg) if msg.contains("oversized")),
            "expected oversized Protocol error, got {err:?}"
        );
        let alert = srv.await.expect("mock server join");
        assert_eq!(alert, plaintext_record_overflow_alert);
    }

    fn build_certificate_body_with_raw_exts(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (cert, raw_exts) in entries {
            let cert_len = cert.len();
            list.push(((cert_len >> 16) & 0xff) as u8);
            list.push(((cert_len >> 8) & 0xff) as u8);
            list.push((cert_len & 0xff) as u8);
            list.extend_from_slice(cert);
            let ext_len = u16::try_from(raw_exts.len()).expect("ext block fits u16");
            list.extend_from_slice(&ext_len.to_be_bytes());
            list.extend_from_slice(raw_exts);
        }
        let mut body = Vec::with_capacity(4 + list.len());
        body.push(0x00); // empty server certificate_request_context
        body.push(((list.len() >> 16) & 0xff) as u8);
        body.push(((list.len() >> 8) & 0xff) as u8);
        body.push((list.len() & 0xff) as u8);
        body.extend_from_slice(&list);
        body
    }

    fn encode_tls_ext_tlv(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(
            &u16::try_from(data.len())
                .expect("ext fits u16")
                .to_be_bytes(),
        );
        out.extend_from_slice(data);
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c15_03_parse_certificate_body_validates_entry_extensions_strictly() {
        let cert_a = b"dummy-leaf-cert-der";
        let cert_b = b"dummy-interm-cert-der";

        // Valid OCSP status_request (status_type=1 + u24 len=3 + 3B OCSP bytes).
        let valid_ocsp = [0x01_u8, 0x00, 0x00, 0x03, 0x30, 0x01, 0x00];
        let ext_ocsp = encode_tls_ext_tlv(client_hello::EXT_STATUS_REQUEST, &valid_ocsp);

        // Valid SCT list with two SCT entries.
        let valid_sct = [
            0x00_u8, 0x08, // list_len = 8
            0x00, 0x02, 0xaa, 0xbb, // sct 1 (len 2)
            0x00, 0x02, 0xcc, 0xdd, // sct 2 (len 2)
        ];
        let ext_sct = encode_tls_ext_tlv(client_hello::EXT_SCT, &valid_sct);

        // Valid Firefox RFC 9345 delegated_credentials payload (>=14B wire format:
        // valid_time(u32) || expected_cv_alg(u16) || spki_len(u24>=1) || spki || alg(u16) || sig_len(u16) || sig).
        let valid_dc_payload = [
            0x00_u8, 0x09, 0x3a, 0x80, // valid_time = 604800s (7 days)
            0x04, 0x03, // expected_cert_verify_algorithm = ecdsa_secp256r1_sha256
            0x00, 0x00, 0x02, 0x30, 0x00, // spki_len = 2, spki = [0x30, 0x00]
            0x04, 0x03, // algorithm = ecdsa_secp256r1_sha256
            0x00, 0x02, 0xde, 0xad, // sig_len = 2, signature = [0xde, 0xad]
        ];
        let ext_dc = encode_tls_ext_tlv(client_hello::EXT_DELEGATED_CREDENTIALS, &valid_dc_payload);

        // 1. Valid extension combinations pass on Chrome and Firefox, and duplicate
        // checking is scoped per CertificateEntry (not across distinct entries).
        let mut leaf_exts = Vec::new();
        leaf_exts.extend_from_slice(&ext_ocsp);
        leaf_exts.extend_from_slice(&ext_sct);
        let multi_valid = build_certificate_body_with_raw_exts(&[
            (cert_a.as_slice(), &leaf_exts),
            (cert_b.as_slice(), &ext_ocsp),
        ]);
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let parsed = handshake_client::parse_certificate_body(&multi_valid, profile)
                .expect("valid OCSP + SCT extensions must pass");
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[0].as_ref(), cert_a);
            assert_eq!(parsed[1].as_ref(), cert_b);
        }

        // Firefox accepts RFC 9345 leaf delegated_credentials; Chrome rejects as UnsupportedExtension(110);
        // non-leaf delegated_credentials on Firefox rejects as IllegalParameter(47).
        let body_dc = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext_dc)]);
        let (parsed_certs, parsed_dc) =
            handshake_client::parse_certificate_body_with_dc(&body_dc, FingerprintProfile::Firefox)
                .expect("Firefox must accept valid leaf delegated_credentials");
        assert_eq!(parsed_certs.len(), 1);
        let dc = parsed_dc.expect("leaf delegated_credential must be returned");
        assert_eq!(dc.valid_time, 604_800);
        assert_eq!(dc.expected_cert_verify_algorithm, 0x0403);
        assert_eq!(dc.subject_public_key_info, vec![0x30, 0x00]);
        assert_eq!(dc.algorithm, 0x0403);
        assert_eq!(dc.signature, vec![0xde, 0xad]);
        assert_eq!(dc.raw_cred, valid_dc_payload[..11]);

        let (chrome_dc_alert, _) =
            handshake_client::parse_certificate_body(&body_dc, FingerprintProfile::Chrome)
                .expect_err("Chrome must reject unoffered delegated_credentials");
        assert_eq!(chrome_dc_alert, record::TlsAlert::UnsupportedExtension);

        let body_non_leaf_dc = build_certificate_body_with_raw_exts(&[
            (cert_a.as_slice(), &[]),
            (cert_b.as_slice(), &ext_dc),
        ]);
        let (non_leaf_ff_alert, _) = handshake_client::parse_certificate_body_with_dc(
            &body_non_leaf_dc,
            FingerprintProfile::Firefox,
        )
        .expect_err("Firefox must reject non-leaf delegated_credentials");
        assert_eq!(non_leaf_ff_alert, record::TlsAlert::IllegalParameter);
        let (non_leaf_chrome_alert, _) = handshake_client::parse_certificate_body_with_dc(
            &body_non_leaf_dc,
            FingerprintProfile::Chrome,
        )
        .expect_err("Chrome must reject non-leaf unoffered delegated_credentials");
        assert_eq!(
            non_leaf_chrome_alert,
            record::TlsAlert::UnsupportedExtension
        );

        // C4-ST-01: draft-ietf-tls-trust-anchor-ids leaf CertificateEntry empty trust_anchors (0xca34):
        // - Chrome accepts empty 0xca34 on leaf (standalone or alongside OCSP/SCT);
        // - Firefox rejects leaf and non-leaf 0xca34 as UnsupportedExtension(110);
        // - Chrome rejects non-leaf 0xca34 as IllegalParameter(47);
        // - Chrome rejects non-empty leaf 0xca34 as DecodeError(50);
        // - Chrome rejects duplicate leaf 0xca34 as IllegalParameter(47).
        let ext_ta_empty = encode_tls_ext_tlv(client_hello::EXT_TRUST_ANCHORS, &[]);
        let mut chrome_leaf_with_ta = leaf_exts.clone();
        chrome_leaf_with_ta.extend_from_slice(&ext_ta_empty);
        let body_leaf_ta = build_certificate_body_with_raw_exts(&[
            (cert_a.as_slice(), &chrome_leaf_with_ta),
            (cert_b.as_slice(), &ext_ocsp),
        ]);
        let parsed_ta =
            handshake_client::parse_certificate_body(&body_leaf_ta, FingerprintProfile::Chrome)
                .expect("Chrome must accept empty trust_anchors on leaf CertificateEntry");
        assert_eq!(parsed_ta.len(), 2);
        assert_eq!(parsed_ta[0].as_ref(), cert_a);
        assert_eq!(parsed_ta[1].as_ref(), cert_b);

        let body_only_leaf_ta =
            build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext_ta_empty)]);
        let (ff_leaf_ta_alert, _) = handshake_client::parse_certificate_body(
            &body_only_leaf_ta,
            FingerprintProfile::Firefox,
        )
        .expect_err("Firefox must reject unoffered leaf trust_anchors");
        assert_eq!(ff_leaf_ta_alert, record::TlsAlert::UnsupportedExtension);

        let body_non_leaf_ta = build_certificate_body_with_raw_exts(&[
            (cert_a.as_slice(), &[]),
            (cert_b.as_slice(), &ext_ta_empty),
        ]);
        let (chrome_non_leaf_ta_alert, _) =
            handshake_client::parse_certificate_body(&body_non_leaf_ta, FingerprintProfile::Chrome)
                .expect_err("Chrome must reject non-leaf trust_anchors");
        assert_eq!(chrome_non_leaf_ta_alert, record::TlsAlert::IllegalParameter);
        let (ff_non_leaf_ta_alert, _) = handshake_client::parse_certificate_body(
            &body_non_leaf_ta,
            FingerprintProfile::Firefox,
        )
        .expect_err("Firefox must reject non-leaf unoffered trust_anchors");
        assert_eq!(ff_non_leaf_ta_alert, record::TlsAlert::UnsupportedExtension);

        for non_empty_ta in [
            &[0x00_u8][..],
            &[0x00, 0x00][..],
            &[0x00, 0x03, 0x02, 0x01, 0x02][..],
        ] {
            let ext_ta_bad = encode_tls_ext_tlv(client_hello::EXT_TRUST_ANCHORS, non_empty_ta);
            let body_bad_ta =
                build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext_ta_bad)]);
            let (alert, _) =
                handshake_client::parse_certificate_body(&body_bad_ta, FingerprintProfile::Chrome)
                    .expect_err("Chrome must reject non-empty leaf trust_anchors");
            assert_eq!(
                alert,
                record::TlsAlert::DecodeError,
                "non-empty leaf trust_anchors {non_empty_ta:02x?} must yield DecodeError(50)"
            );
        }

        let mut dup_ta = Vec::new();
        dup_ta.extend_from_slice(&ext_ta_empty);
        dup_ta.extend_from_slice(&ext_ta_empty);
        let body_dup_ta = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &dup_ta)]);
        let (dup_ta_alert, _) =
            handshake_client::parse_certificate_body(&body_dup_ta, FingerprintProfile::Chrome)
                .expect_err("duplicate leaf trust_anchors must fail");
        assert_eq!(dup_ta_alert, record::TlsAlert::IllegalParameter);

        // 2. Truncated/malformed TLV framing -> DecodeError(50).
        let mut valid_plus_trailing = ext_ocsp.clone();
        valid_plus_trailing.push(0x99);
        for bad_tlv in [
            vec![0xff_u8],
            vec![0x00, 0x05, 0x00],
            vec![0x00, 0x05, 0x00, 0x05, 0x01],
            valid_plus_trailing,
        ] {
            let body = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &bad_tlv)]);
            let (alert, _) =
                handshake_client::parse_certificate_body(&body, FingerprintProfile::Chrome)
                    .expect_err("malformed TLV must fail");
            assert_eq!(alert, record::TlsAlert::DecodeError);
        }

        // 3. Malformed payloads for allowed extension types -> DecodeError(50).
        let malformed_allowed_payloads: Vec<(FingerprintProfile, u16, &[u8])> = vec![
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_STATUS_REQUEST,
                &[],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_STATUS_REQUEST,
                &[0x01, 0x00, 0x00, 0x00],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_STATUS_REQUEST,
                &[0x02, 0x00, 0x00, 0x01, 0xaa],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_STATUS_REQUEST,
                &[0x01, 0x00, 0x00, 0x02, 0xaa],
            ),
            (FingerprintProfile::Chrome, client_hello::EXT_SCT, &[]),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_SCT,
                &[0x00, 0x00],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_SCT,
                &[0x00, 0x05, 0x00, 0x01, 0xaa],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_SCT,
                &[0x00, 0x01, 0xaa],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_SCT,
                &[0x00, 0x02, 0x00, 0x00],
            ),
            (
                FingerprintProfile::Chrome,
                client_hello::EXT_SCT,
                &[0x00, 0x03, 0x00, 0x02, 0xaa],
            ),
            (
                FingerprintProfile::Firefox,
                client_hello::EXT_DELEGATED_CREDENTIALS,
                &[],
            ),
            (
                FingerprintProfile::Firefox,
                client_hello::EXT_DELEGATED_CREDENTIALS,
                &[0x01, 0x02],
            ),
            (
                FingerprintProfile::Firefox,
                client_hello::EXT_DELEGATED_CREDENTIALS,
                // spki_len == 0 (violates opaque ASN1_subjectPublicKeyInfo<1..2^24-1>)
                &[
                    0x00, 0x00, 0x00, 0x10, 0x04, 0x03, 0x00, 0x00, 0x00, 0x04, 0x03, 0x00, 0x00,
                ],
            ),
            (
                FingerprintProfile::Firefox,
                client_hello::EXT_DELEGATED_CREDENTIALS,
                // trailing extra byte past sig_len=1
                &[
                    0x00, 0x00, 0x00, 0x10, 0x04, 0x03, 0x00, 0x00, 0x01, 0x30, 0x04, 0x03, 0x00,
                    0x01, 0xaa, 0xbb,
                ],
            ),
        ];
        for (profile, ext_type, payload) in malformed_allowed_payloads {
            let ext = encode_tls_ext_tlv(ext_type, payload);
            let body = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext)]);
            let (alert, _) = handshake_client::parse_certificate_body(&body, profile)
                .expect_err("malformed allowed CertificateEntry extension payload must fail");
            assert_eq!(
                alert,
                record::TlsAlert::DecodeError,
                "ext 0x{ext_type:04x} payload {payload:?} must yield DecodeError(50)"
            );
        }

        // 4. Duplicate extension within the same CertificateEntry -> IllegalParameter(47).
        for dup_ext in [&ext_ocsp, &ext_sct] {
            let mut dup_block = Vec::new();
            dup_block.extend_from_slice(dup_ext);
            dup_block.extend_from_slice(dup_ext);
            let body = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &dup_block)]);
            let (alert, _) =
                handshake_client::parse_certificate_body(&body, FingerprintProfile::Chrome)
                    .expect_err("duplicate CertificateEntry extension must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }

        // 5. All 19 recognized extensions forbidden in CertificateEntry -> IllegalParameter(47).
        let forbidden_exts = [
            client_hello::EXT_SERVER_NAME,
            client_hello::EXT_SUPPORTED_GROUPS,
            client_hello::EXT_EC_POINT_FORMATS,
            client_hello::EXT_SIGNATURE_ALGORITHMS,
            client_hello::EXT_ALPN,
            client_hello::EXT_PADDING,
            client_hello::EXT_EXTENDED_MASTER_SECRET,
            client_hello::EXT_RECORD_SIZE_LIMIT,
            client_hello::EXT_COMPRESS_CERTIFICATE,
            client_hello::EXT_SESSION_TICKET,
            client_hello::EXT_PRE_SHARED_KEY,
            client_hello::EXT_SUPPORTED_VERSIONS,
            0x002c_u16, // cookie
            client_hello::EXT_PSK_KEY_EXCHANGE_MODES,
            client_hello::EXT_SIGNATURE_ALGORITHMS_CERT,
            client_hello::EXT_KEY_SHARE,
            client_hello::EXT_APPLICATION_SETTINGS,
            client_hello::EXT_ENCRYPTED_CLIENT_HELLO,
            client_hello::EXT_RENEGOTIATION_INFO,
        ];
        for ext_type in forbidden_exts {
            let ext = encode_tls_ext_tlv(ext_type, &[0x00, 0x00]);
            let body = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext)]);
            for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
                let (alert, _) = handshake_client::parse_certificate_body(&body, profile)
                    .expect_err("forbidden CertificateEntry extension must fail");
                assert_eq!(
                    alert,
                    record::TlsAlert::IllegalParameter,
                    "forbidden ext 0x{ext_type:04x} under {profile:?} must yield IllegalParameter(47)"
                );
            }
        }

        // 6. Unoffered / unknown / GREASE extensions -> UnsupportedExtension(110).
        for unknown_ext in [0x002a_u16, 0x0a0a_u16, 0xbeef_u16] {
            let ext = encode_tls_ext_tlv(unknown_ext, &[]);
            let body = build_certificate_body_with_raw_exts(&[(cert_a.as_slice(), &ext)]);
            for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
                let (alert, _) = handshake_client::parse_certificate_body(&body, profile)
                    .expect_err("unknown CertificateEntry extension must fail");
                assert_eq!(
                    alert,
                    record::TlsAlert::UnsupportedExtension,
                    "unknown ext 0x{unknown_ext:04x} under {profile:?} must yield UnsupportedExtension(110)"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c15_03_certless_mitm_cert_entry_ext_injection_emits_fatal_alerts_without_cv() {
        let valid_ocsp = [0x01_u8, 0x00, 0x00, 0x03, 0x30, 0x01, 0x00];
        let ext_ocsp = encode_tls_ext_tlv(client_hello::EXT_STATUS_REQUEST, &valid_ocsp);
        let mut dup_ocsp = Vec::new();
        dup_ocsp.extend_from_slice(&ext_ocsp);
        dup_ocsp.extend_from_slice(&ext_ocsp);

        let cases: &[(&str, Vec<u8>, u8)] = &[
            ("truncated_1b_tlv", vec![0xff], 50),
            (
                "forbidden_key_share",
                encode_tls_ext_tlv(client_hello::EXT_KEY_SHARE, &[0x00, 0x1d]),
                47,
            ),
            ("duplicate_status_request", dup_ocsp, 47),
            (
                "unoffered_chrome_dc",
                encode_tls_ext_tlv(client_hello::EXT_DELEGATED_CREDENTIALS, &[0x01, 0x02]),
                110,
            ),
            ("unknown_0xbeef", encode_tls_ext_tlv(0xbeef, &[]), 110),
        ];

        let cert = generate_self_signed_ed25519_cert("cert-ext-mitm.test").expect("cert");
        let pin = CertSha256(cert.cert_sha256);

        for compressed in [false, true] {
            for (label, injected_raw_exts, expected_alert) in cases {
                for use_probe_verifier in [false, true] {
                    let cert_der = cert.cert_der.clone();
                    let injected = injected_raw_exts.clone();
                    let (client_io, server_io) = tokio::io::duplex(65_536);

                    let srv = tokio::spawn(async move {
                        let mut stream = server_io;
                        let outcome = read_client_hello_from_stream(&mut stream)
                            .await
                            .expect("read ch");
                        let ch = outcome.parsed.expect("parse ch");
                        let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                        let (_, cli_x) = ch
                            .key_shares
                            .iter()
                            .find(|(g, _)| *g == client_hello::GROUP_X25519)
                            .expect("x25519");
                        let srv_k = aws_lc_rs::agreement::PrivateKey::generate(
                            &aws_lc_rs::agreement::X25519,
                        )
                        .unwrap();
                        let srv_p = srv_k.compute_public_key().unwrap();
                        let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap())
                            .unwrap();
                        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                        let mut sh_exts =
                            vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                        sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                        sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                        sh_exts.extend_from_slice(srv_p.as_ref());
                        let mut sh_body = vec![0x03, 0x03];
                        sh_body.extend_from_slice(&[0x66_u8; 32]);
                        sh_body.push(32);
                        sh_body.extend_from_slice(&ch.session_id);
                        sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                        sh_body.push(0x00);
                        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                        sh_body.extend_from_slice(&sh_exts);
                        let sh_hs = wrap_hs_msg(0x02, &sh_body);

                        let mut tr = key_schedule::Transcript::new(suite);
                        tr.update(&ch.handshake_msg);
                        tr.update(&sh_hs);
                        let hs_sec =
                            key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                                .unwrap();
                        io.set_write_cipher(
                            record::RecordCipher::from_secret(
                                suite,
                                hs_sec.server_hs_secret.clone(),
                            )
                            .unwrap(),
                        );
                        io.set_read_cipher(
                            record::RecordCipher::from_secret(
                                suite,
                                hs_sec.client_hs_secret.clone(),
                            )
                            .unwrap(),
                        );

                        let ee = vec![
                            0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h',
                            b'2',
                        ];
                        let cert_body =
                            build_certificate_body_with_raw_exts(&[(cert_der.as_ref(), &injected)]);
                        let cert_msg = if compressed {
                            let comp_payload = encode_brotli_uncompressed(&cert_body);
                            let mut comp_body = Vec::new();
                            comp_body.extend_from_slice(&0x0002_u16.to_be_bytes());
                            comp_body.push(((cert_body.len() >> 16) & 0xff) as u8);
                            comp_body.push(((cert_body.len() >> 8) & 0xff) as u8);
                            comp_body.push((cert_body.len() & 0xff) as u8);
                            comp_body.push(((comp_payload.len() >> 16) & 0xff) as u8);
                            comp_body.push(((comp_payload.len() >> 8) & 0xff) as u8);
                            comp_body.push((comp_payload.len() & 0xff) as u8);
                            comp_body.extend_from_slice(&comp_payload);
                            wrap_hs_msg(0x19, &comp_body)
                        } else {
                            wrap_hs_msg(0x0b, &cert_body)
                        };

                        // Intentionally omit CertificateVerify & Server Finished to prove the
                        // client aborts immediately upon Certificate parsing (no hang/oracle).
                        let mut flight = Vec::new();
                        flight.extend_from_slice(&ee);
                        flight.extend_from_slice(&cert_msg);
                        let enc = io
                            .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                            .unwrap();
                        let mut wire = record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                            record::CT_HANDSHAKE,
                            &sh_hs,
                        );
                        wire.extend_from_slice(&enc);
                        io.write_raw_all(&wire).await.unwrap();

                        io.read_record()
                            .await
                            .expect_err("client must immediately emit fatal alert")
                            .to_string()
                    });

                    if use_probe_verifier {
                        let policy = probe::FallbackAuthPolicy {
                            custom_roots: None,
                            pinned_cert_sha256: vec![pin],
                            unix_now: Some(1_750_000_000),
                        };
                        let (outcome, tail) = handshake_client::verify_server_handshake_identity(
                            client_io,
                            "cert-ext-mitm.test",
                            tokio::time::Instant::now(),
                            &policy,
                        )
                        .await;
                        assert!(tail.is_none());
                        assert!(
                            matches!(outcome, probe::FallbackIdentityOutcome::Unverified { .. }),
                            "probe verifier must reject {label} (compressed={compressed}), got {outcome:?}"
                        );
                    } else {
                        let mut rng = rand::rngs::OsRng;
                        let server_pub = StealthPrivateKey::generate(&mut rng)
                            .unwrap()
                            .public_key()
                            .unwrap();
                        let cfg = StealthClientConfig {
                            profile: FingerprintProfile::Chrome,
                            sni: "cert-ext-mitm.test".to_owned(),
                            server_public_key: server_pub,
                            short_id: ShortId::generate(&mut rng),
                            verify_mode: CertVerifyMode::PinnedSelfSigned {
                                pinned_cert_sha256: vec![pin],
                            },
                            unix_now: Some(1_750_000_000),
                        };
                        assert!(
                            connect_stealth_tls(client_io, &cfg).await.is_err(),
                            "connect_stealth_tls must reject {label} (compressed={compressed})"
                        );
                    }

                    let srv_err = srv.await.expect("mitm task join");
                    assert!(
                        srv_err.contains(&format!("({expected_alert})")),
                        "case={label} compressed={compressed} probe={use_probe_verifier}: expected alert ({expected_alert}), got {srv_err}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c15_04_compressed_certificate_rfc8879_alerts_unit_and_wire() {
        // 1. Direct unit tests for decompress_certificate_body alert mapping.
        // Outer framing truncation/mismatch -> DecodeError(50), even when algorithm is unoffered.
        let framing_cases: &[(&str, Vec<u8>)] = &[
            ("empty", vec![]),
            ("len_7", vec![0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00]),
            (
                "compressed_len_zero",
                vec![0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00],
            ),
            (
                "truncated_with_unoffered_alg",
                vec![0x00, 0x99, 0x00, 0x00, 0x10, 0x00, 0x00, 0x05, 0xaa],
            ),
            (
                "trailing_outer_bytes",
                vec![0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0xaa, 0xbb],
            ),
        ];
        for (label, body) in framing_cases {
            let (alert, _) =
                handshake_client::decompress_certificate_body(FingerprintProfile::Chrome, body)
                    .expect_err("malformed outer CompressedCertificate framing must fail");
            assert_eq!(
                alert,
                record::TlsAlert::DecodeError,
                "{label} must yield DecodeError(50)"
            );
        }

        // Unoffered/unsupported compression algorithm -> IllegalParameter(47).
        for (profile, alg) in [
            (FingerprintProfile::Chrome, 0x0001_u16),
            (FingerprintProfile::Chrome, 0x0003_u16),
            (FingerprintProfile::Firefox, 0x0099_u16),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&alg.to_be_bytes());
            body.extend_from_slice(&[0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0xaa]);
            let (alert, _) = handshake_client::decompress_certificate_body(profile, &body)
                .expect_err("unoffered algorithm must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }

        // uncompressed_length bounds (0 or > 256 KiB) and corrupt compressed streams -> BadCertificate(42).
        for (uncomp_len, payload) in [
            (0_usize, vec![0xaa_u8]),
            (256 * 1024 + 1, vec![0xaa_u8]),
            (16_usize, vec![0xff_u8, 0xff, 0xff, 0xff]),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&0x0002_u16.to_be_bytes());
            body.push(((uncomp_len >> 16) & 0xff) as u8);
            body.push(((uncomp_len >> 8) & 0xff) as u8);
            body.push((uncomp_len & 0xff) as u8);
            body.push(((payload.len() >> 16) & 0xff) as u8);
            body.push(((payload.len() >> 8) & 0xff) as u8);
            body.push((payload.len() & 0xff) as u8);
            body.extend_from_slice(&payload);
            let (alert, _) =
                handshake_client::decompress_certificate_body(FingerprintProfile::Chrome, &body)
                    .expect_err("out-of-bounds or corrupt CompressedCertificate must fail");
            assert_eq!(alert, record::TlsAlert::BadCertificate);
        }

        // 2. End-to-end wire verification on both connect_stealth_tls and
        // verify_server_handshake_identity_with_connect_rtt:
        // outer truncation -> DecodeError(50), unoffered alg -> IllegalParameter(47),
        // corrupt brotli -> BadCertificate(42).
        let wire_cases: &[(&str, Vec<u8>, u8)] = &[
            (
                "outer_truncated_7b",
                vec![0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00],
                50,
            ),
            (
                "unoffered_zlib_on_chrome",
                vec![0x00, 0x01, 0x00, 0x00, 0x10, 0x00, 0x00, 0x02, 0x78, 0x9c],
                47,
            ),
            (
                "corrupt_brotli_payload",
                vec![
                    0x00, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x04, 0xff, 0xff, 0xff, 0xff,
                ],
                42,
            ),
        ];

        let cert = generate_self_signed_ed25519_cert("comp-alert.test").expect("cert");
        let pin = CertSha256(cert.cert_sha256);

        for (label, comp_body_bytes, expected_alert) in wire_cases {
            for use_probe_verifier in [false, true] {
                let comp_body = comp_body_bytes.clone();
                let (client_io, server_io) = tokio::io::duplex(65_536);

                let srv = tokio::spawn(async move {
                    let mut stream = server_io;
                    let outcome = read_client_hello_from_stream(&mut stream)
                        .await
                        .expect("read ch");
                    let ch = outcome.parsed.expect("parse ch");
                    let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                    let (_, cli_x) = ch
                        .key_shares
                        .iter()
                        .find(|(g, _)| *g == client_hello::GROUP_X25519)
                        .expect("x25519");
                    let srv_k =
                        aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                            .unwrap();
                    let srv_p = srv_k.compute_public_key().unwrap();
                    let ss =
                        auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                    let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                    let mut sh_exts =
                        vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                    sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                    sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                    sh_exts.extend_from_slice(srv_p.as_ref());
                    let mut sh_body = vec![0x03, 0x03];
                    sh_body.extend_from_slice(&[0x77_u8; 32]);
                    sh_body.push(32);
                    sh_body.extend_from_slice(&ch.session_id);
                    sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                    sh_body.push(0x00);
                    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                    sh_body.extend_from_slice(&sh_exts);
                    let sh_hs = wrap_hs_msg(0x02, &sh_body);

                    let mut tr = key_schedule::Transcript::new(suite);
                    tr.update(&ch.handshake_msg);
                    tr.update(&sh_hs);
                    let hs_sec =
                        key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                            .unwrap();
                    io.set_write_cipher(
                        record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                            .unwrap(),
                    );
                    io.set_read_cipher(
                        record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                            .unwrap(),
                    );

                    let ee = vec![
                        0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                    ];
                    let comp_msg = wrap_hs_msg(0x19, &comp_body);
                    let mut flight = Vec::new();
                    flight.extend_from_slice(&ee);
                    flight.extend_from_slice(&comp_msg);
                    let enc = io
                        .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                        .unwrap();
                    let mut wire =
                        record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                            record::CT_HANDSHAKE,
                            &sh_hs,
                        );
                    wire.extend_from_slice(&enc);
                    io.write_raw_all(&wire).await.unwrap();

                    io.read_record()
                        .await
                        .expect_err("client must emit fatal TLS alert")
                        .to_string()
                });

                if use_probe_verifier {
                    let policy = probe::FallbackAuthPolicy {
                        custom_roots: None,
                        pinned_cert_sha256: vec![pin],
                        unix_now: Some(1_750_000_000),
                    };
                    let (outcome, tail) = handshake_client::verify_server_handshake_identity(
                        client_io,
                        "comp-alert.test",
                        tokio::time::Instant::now(),
                        &policy,
                    )
                    .await;
                    assert!(tail.is_none());
                    assert!(matches!(
                        outcome,
                        probe::FallbackIdentityOutcome::Unverified { .. }
                    ));
                } else {
                    let mut rng = rand::rngs::OsRng;
                    let server_pub = StealthPrivateKey::generate(&mut rng)
                        .unwrap()
                        .public_key()
                        .unwrap();
                    let cfg = StealthClientConfig {
                        profile: FingerprintProfile::Chrome,
                        sni: "comp-alert.test".to_owned(),
                        server_public_key: server_pub,
                        short_id: ShortId::generate(&mut rng),
                        verify_mode: CertVerifyMode::PinnedSelfSigned {
                            pinned_cert_sha256: vec![pin],
                        },
                        unix_now: Some(1_750_000_000),
                    };
                    assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
                }

                let srv_err = srv.await.expect("server join");
                assert!(
                    srv_err.contains(&format!("({expected_alert})")),
                    "case={label} probe={use_probe_verifier}: expected alert ({expected_alert}), got {srv_err}"
                );
            }
        }
    }

    const TEST_EC_P256_SPKI_ALG: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    const TEST_EC_P384_SPKI_ALG: &[u8] = &[
        0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81,
        0x04, 0x00, 0x22,
    ];
    const TEST_EC_SHA256_SIG_ALG: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    const TEST_OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    const TEST_OID_DELEGATION_USAGE: &[u8] =
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2c];

    fn test_spki_from_alg_and_pub(alg_der: &[u8], pub_bytes: &[u8]) -> Vec<u8> {
        let mut pub_bits = Vec::with_capacity(1 + pub_bytes.len());
        pub_bits.push(0x00);
        pub_bits.extend_from_slice(pub_bytes);
        let mut body = Vec::with_capacity(alg_der.len() + pub_bits.len() + 4);
        body.extend_from_slice(alg_der);
        body.extend_from_slice(&reality_cert::der_tlv(0x03, &pub_bits));
        reality_cert::der_tlv(0x30, &body)
    }

    fn test_encode_dc_wire(
        valid_time: u32,
        expected_cv_alg: u16,
        spki: &[u8],
        dc_alg: u16,
        signature: &[u8],
    ) -> Vec<u8> {
        let spki_len = spki.len();
        let sig_len = u16::try_from(signature.len()).expect("dc sig len fits u16");
        let mut out = Vec::with_capacity(9 + spki_len + 4 + signature.len());
        out.extend_from_slice(&valid_time.to_be_bytes());
        out.extend_from_slice(&expected_cv_alg.to_be_bytes());
        out.push(((spki_len >> 16) & 0xff) as u8);
        out.push(((spki_len >> 8) & 0xff) as u8);
        out.push((spki_len & 0xff) as u8);
        out.extend_from_slice(spki);
        out.extend_from_slice(&dc_alg.to_be_bytes());
        out.extend_from_slice(&sig_len.to_be_bytes());
        out.extend_from_slice(signature);
        out
    }

    fn test_sign_dc_with_ecdsa_p256(
        leaf_cert: &CertificateDer<'_>,
        leaf_kp: &aws_lc_rs::signature::EcdsaKeyPair,
        valid_time: u32,
        expected_cv_alg: u16,
        dc_spki: &[u8],
        dc_alg: u16,
    ) -> Vec<u8> {
        let mut raw_cred = Vec::with_capacity(9 + dc_spki.len());
        raw_cred.extend_from_slice(&valid_time.to_be_bytes());
        raw_cred.extend_from_slice(&expected_cv_alg.to_be_bytes());
        raw_cred.push(((dc_spki.len() >> 16) & 0xff) as u8);
        raw_cred.push(((dc_spki.len() >> 8) & 0xff) as u8);
        raw_cred.push((dc_spki.len() & 0xff) as u8);
        raw_cred.extend_from_slice(dc_spki);
        let msg =
            verifier::server_delegated_credential_message(leaf_cert.as_ref(), &raw_cred, dc_alg);
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let sig = leaf_kp.sign(&rng, &msg).expect("sign dc with p256 leaf");
        test_encode_dc_wire(valid_time, expected_cv_alg, dc_spki, dc_alg, sig.as_ref())
    }

    fn test_generate_dc_leaf_signed_by_ca(
        ca_cn: &str,
        ca_kp: &aws_lc_rs::signature::EcdsaKeyPair,
        san_dns: &str,
        not_before: &[u8],
        not_after: &[u8],
        extra_exts: &[Vec<u8>],
    ) -> (
        CertificateDer<'static>,
        aws_lc_rs::signature::EcdsaKeyPair,
        Vec<u8>,
    ) {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen dc leaf p256");
        let leaf_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
            .expect("load dc leaf p256");
        let spki = test_spki_from_alg_and_pub(TEST_EC_P256_SPKI_ALG, leaf_kp.public_key().as_ref());

        let bc = test_der_ext(&[0x55, 0x1d, 0x13], true, &[0x30, 0x00]);
        let san_seq = reality_cert::der_tlv(0x30, &reality_cert::der_tlv(0x82, san_dns.as_bytes()));
        let san = test_der_ext(&[0x55, 0x1d, 0x11], false, &san_seq);
        let eku_seq = reality_cert::der_tlv(
            0x30,
            &reality_cert::der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
        );
        let eku = test_der_ext(&[0x55, 0x1d, 0x25], false, &eku_seq);

        let mut extensions = vec![bc, san, eku];
        extensions.extend_from_slice(extra_exts);
        let cert = test_build_x509_with_spki(
            &TestX509Params {
                serial: &[0x42, 0x01],
                sig_alg_der: TEST_EC_SHA256_SIG_ALG,
                issuer_cn: ca_cn,
                not_before,
                not_after,
                subject_cn: san_dns,
                spki_der: &spki,
                extensions: &extensions,
            },
            |tbs| {
                ca_kp
                    .sign(&rng, tbs)
                    .expect("sign dc leaf")
                    .as_ref()
                    .to_vec()
            },
        );
        (cert, leaf_kp, spki)
    }

    fn test_build_raw_x509_with_version_and_times(
        version_field: Option<&[u8]>,
        not_before_tlv: &[u8],
        not_after_tlv: &[u8],
        extensions: &[Vec<u8>],
    ) -> Vec<u8> {
        let spki =
            test_spki_from_alg_and_pub(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70], &[0x11_u8; 32]);
        let mut tbs_body = Vec::new();
        if let Some(vf) = version_field {
            tbs_body.extend_from_slice(vf);
        }
        tbs_body.extend_from_slice(&reality_cert::der_tlv(0x02, &[0x01]));
        tbs_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        tbs_body.extend_from_slice(&test_der_cn("dc-elig.test"));
        let mut validity = Vec::new();
        validity.extend_from_slice(not_before_tlv);
        validity.extend_from_slice(not_after_tlv);
        tbs_body.extend_from_slice(&reality_cert::der_tlv(0x30, &validity));
        tbs_body.extend_from_slice(&test_der_cn("dc-elig.test"));
        tbs_body.extend_from_slice(&spki);
        if !extensions.is_empty() {
            let mut exts_body = Vec::new();
            for ext in extensions {
                exts_body.extend_from_slice(ext);
            }
            let exts_seq = reality_cert::der_tlv(0x30, &exts_body);
            tbs_body.extend_from_slice(&reality_cert::der_tlv(0xa3, &exts_seq));
        }
        let tbs_der = reality_cert::der_tlv(0x30, &tbs_body);
        let mut sig_bits = vec![0x00_u8];
        sig_bits.extend_from_slice(&[0x22_u8; 64]);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_der);
        cert_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
        cert_body.extend_from_slice(&reality_cert::der_tlv(0x03, &sig_bits));
        reality_cert::der_tlv(0x30, &cert_body)
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c16_01_delegated_credential_wire_parser_and_x509_eligibility_boundaries() {
        // 1. parse_delegated_credential minimal 14B valid payload and malformed rejections.
        let min_valid = test_encode_dc_wire(42, 0x0403, &[0x30], 0x0403, &[]);
        assert_eq!(min_valid.len(), 14);
        let parsed = handshake_client::parse_delegated_credential(&min_valid)
            .expect("14B minimal DC must parse");
        assert_eq!(parsed.valid_time, 42);
        assert_eq!(parsed.expected_cert_verify_algorithm, 0x0403);
        assert_eq!(parsed.subject_public_key_info, vec![0x30]);
        assert_eq!(parsed.algorithm, 0x0403);
        assert_eq!(parsed.signature, [] as [u8; 0]);
        assert_eq!(parsed.raw_cred, min_valid[..10]);

        for bad_len in 0..min_valid.len() {
            let (alert, _) = handshake_client::parse_delegated_credential(&min_valid[..bad_len])
                .expect_err("truncated DC must fail");
            assert_eq!(
                alert,
                record::TlsAlert::DecodeError,
                "truncated len={bad_len} must emit DecodeError(50)"
            );
        }
        let mut trailing = min_valid;
        trailing.push(0x00);
        assert_eq!(
            handshake_client::parse_delegated_credential(&trailing)
                .expect_err("trailing byte must fail")
                .0,
            record::TlsAlert::DecodeError
        );
        let zero_spki = [
            0x00, 0x00, 0x00, 0x01, 0x04, 0x03, 0x00, 0x00, 0x00, 0x04, 0x03, 0x00, 0x00,
        ];
        assert_eq!(
            handshake_client::parse_delegated_credential(&zero_spki)
                .expect_err("spki_len==0 must fail")
                .0,
            record::TlsAlert::DecodeError
        );

        // 2. extract_leaf_cert_dc_eligibility: UTCTime, GeneralizedTime, leap years, extensions.
        let ku_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let du_ok = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]);
        let v3 = Some(&[0xa0, 0x03, 0x02, 0x01, 0x02][..]);

        // UTCTime 2024-02-29 00:00:00Z (leap day -> 1709164800)
        let cert_utc_leap = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"240229000000Z"),
            &reality_cert::der_tlv(0x17, b"250228000000Z"),
            &[ku_ds.clone(), du_ok.clone()],
        );
        let elig = reality_cert::extract_leaf_cert_dc_eligibility(&cert_utc_leap)
            .expect("valid v3 leap-day UTCTime cert");
        assert_eq!(elig.not_before_unix, 1_709_164_800);
        assert!(elig.has_digital_signature_ku);
        assert!(elig.has_delegation_usage_ext);

        // GeneralizedTime 2050-03-01 00:00:00Z (2529705600)
        let cert_gen = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x18, b"20500301000000Z"),
            &reality_cert::der_tlv(0x18, b"20510301000000Z"),
            &[ku_ds.clone(), du_ok.clone()],
        );
        let elig_gen = reality_cert::extract_leaf_cert_dc_eligibility(&cert_gen)
            .expect("valid GeneralizedTime cert");
        assert_eq!(elig_gen.not_before_unix, 2_529_705_600);
        assert!(elig_gen.has_digital_signature_ku);
        assert!(elig_gen.has_delegation_usage_ext);

        // Non-v3 certs (v1 omitted, v2=1) -> None.
        let cert_v1 = test_build_raw_x509_with_version_and_times(
            None,
            &reality_cert::der_tlv(0x17, b"240101000000Z"),
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &[],
        );
        assert_eq!(
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_v1),
            None
        );
        let cert_v2 = test_build_raw_x509_with_version_and_times(
            Some(&[0xa0, 0x03, 0x02, 0x01, 0x01]),
            &reality_cert::der_tlv(0x17, b"240101000000Z"),
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &[],
        );
        assert_eq!(
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_v2),
            None
        );

        // Invalid dates (pre-1970, non-leap Feb 29 2025/2100, non-Z suffix) -> None.
        for bad_time in [
            reality_cert::der_tlv(0x17, b"691231235959Z"),
            reality_cert::der_tlv(0x18, b"19691231235959Z"),
            reality_cert::der_tlv(0x17, b"250229000000Z"),
            reality_cert::der_tlv(0x18, b"21000229000000Z"),
            reality_cert::der_tlv(0x17, b"240101000000X"),
        ] {
            let bad_cert = test_build_raw_x509_with_version_and_times(
                v3,
                &bad_time,
                &reality_cert::der_tlv(0x17, b"300101000000Z"),
                &[ku_ds.clone(), du_ok.clone()],
            );
            assert_eq!(
                reality_cert::extract_leaf_cert_dc_eligibility(&bad_cert),
                None,
                "invalid time {bad_time:?} must return None"
            );
        }

        // Duplicate extension OID -> None.
        let cert_dup = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &reality_cert::der_tlv(0x17, b"250401000000Z"),
            &[ku_ds.clone(), ku_ds.clone()],
        );
        assert_eq!(
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_dup),
            None
        );

        // Non-minimal BOOLEAN 0x00 (DEFAULT FALSE explicitly encoded) -> None.
        let mut non_minimal_du_body = Vec::new();
        non_minimal_du_body
            .extend_from_slice(&reality_cert::der_tlv(0x06, TEST_OID_DELEGATION_USAGE));
        non_minimal_du_body.extend_from_slice(&[0x01, 0x01, 0x00]); // illegal DER BOOLEAN FALSE
        non_minimal_du_body.extend_from_slice(&reality_cert::der_tlv(0x04, &[0x05, 0x00]));
        let non_minimal_du = reality_cert::der_tlv(0x30, &non_minimal_du_body);
        let cert_non_min_bool = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &reality_cert::der_tlv(0x17, b"250401000000Z"),
            &[ku_ds.clone(), non_minimal_du],
        );
        assert_eq!(
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_non_min_bool),
            None
        );

        // Invalid keyUsage BIT STRING (unused > 7 or trailing unused bit non-zero) -> None.
        for bad_ku_val in [&[0x03, 0x02, 0x08, 0x80][..], &[0x03, 0x02, 0x07, 0x81][..]] {
            let bad_ku = test_der_ext(TEST_OID_KEY_USAGE, true, bad_ku_val);
            let cert_bad_ku = test_build_raw_x509_with_version_and_times(
                v3,
                &reality_cert::der_tlv(0x17, b"250101000000Z"),
                &reality_cert::der_tlv(0x17, b"250401000000Z"),
                &[bad_ku, du_ok.clone()],
            );
            assert_eq!(
                reality_cert::extract_leaf_cert_dc_eligibility(&cert_bad_ku),
                None
            );
        }

        // keyUsage lacking digitalSignature (keyEncipherment only = 0x20, unused=5) -> has_digital_signature_ku == false.
        let ku_no_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x05, 0x20]);
        let cert_no_ds = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &reality_cert::der_tlv(0x17, b"250401000000Z"),
            &[ku_no_ds, du_ok],
        );
        let elig_no_ds =
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_no_ds).expect("parseable cert");
        assert!(!elig_no_ds.has_digital_signature_ku);
        assert!(elig_no_ds.has_delegation_usage_ext);

        // Critical delegationUsage or non-NULL delegationUsage -> has_delegation_usage_ext == false.
        let du_critical = test_der_ext(TEST_OID_DELEGATION_USAGE, true, &[0x05, 0x00]);
        let cert_du_crit = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &reality_cert::der_tlv(0x17, b"250401000000Z"),
            &[ku_ds.clone(), du_critical],
        );
        let elig_du_crit =
            reality_cert::extract_leaf_cert_dc_eligibility(&cert_du_crit).expect("parseable cert");
        assert!(elig_du_crit.has_digital_signature_ku);
        assert!(!elig_du_crit.has_delegation_usage_ext);

        let du_non_null = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x01, 0x00]);
        let cert_du_non_null = test_build_raw_x509_with_version_and_times(
            v3,
            &reality_cert::der_tlv(0x17, b"250101000000Z"),
            &reality_cert::der_tlv(0x17, b"250401000000Z"),
            &[ku_ds, du_non_null],
        );
        let elig_du_non_null = reality_cert::extract_leaf_cert_dc_eligibility(&cert_du_non_null)
            .expect("parseable cert");
        assert!(!elig_du_non_null.has_delegation_usage_ext);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn c16_01_verify_delegated_credential_rfc9345_positive_and_negative_matrix() {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        };

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let (_ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("DC Unit CA");

        // 90-day leaf cert: 2025-01-01T00:00:00Z (1735689600) .. 2025-04-01T00:00:00Z.
        let not_before_unix: u64 = 1_735_689_600;
        let now_day30: u64 = not_before_unix + 30 * 86_400;
        // 7-day DC issued on day 30 -> valid_time = 37 days (> 7 days!) while remaining TTL == 7 days.
        let valid_time_37d: u32 = 37 * 86_400;

        let ku_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let du_ok = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]);
        let (leaf_cert, leaf_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC Unit CA",
            &ca_kp,
            "dc-unit.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_ds.clone(), du_ok.clone()],
        );

        let dc_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen dc p256");
        let dc_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, dc_pkcs8.as_ref())
            .expect("load dc p256");
        let dc_spki =
            test_spki_from_alg_and_pub(TEST_EC_P256_SPKI_ALG, dc_kp.public_key().as_ref());

        // 1. Positive: valid_time = 37 days (> 604800s), remaining TTL at day 30 == exact 604800s.
        let wire_ok = test_sign_dc_with_ecdsa_p256(
            &leaf_cert,
            &leaf_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let parsed_ok =
            handshake_client::parse_delegated_credential(&wire_ok).expect("parse valid dc");
        let verified =
            verifier::verify_delegated_credential_with_alert(&leaf_cert, &parsed_ok, now_day30)
                .expect("37d valid_time with 7d remaining TTL MUST succeed per RFC 9345 §4.1.1");

        // Near leaf expiration, the seven-day check alone is insufficient.
        let eligibility =
            reality_cert::extract_leaf_cert_dc_eligibility(leaf_cert.as_ref()).unwrap();
        for delta in [-1_i64, 0, 1] {
            let expiry = eligibility
                .not_after_unix
                .checked_add_signed(delta)
                .unwrap();
            let valid_time = u32::try_from(expiry - eligibility.not_before_unix).unwrap();
            let wire = test_sign_dc_with_ecdsa_p256(
                &leaf_cert, &leaf_kp, valid_time, 0x0403, &dc_spki, 0x0403,
            );
            let dc = handshake_client::parse_delegated_credential(&wire).unwrap();
            assert_eq!(
                verifier::verify_delegated_credential_with_alert(
                    &leaf_cert,
                    &dc,
                    eligibility.not_after_unix - 100
                )
                .is_ok(),
                delta < 0
            );
        }

        // CertificateVerify with DC key succeeds.
        let transcript_hash = [0xab_u8; 32];
        let cv_msg = key_schedule::server_certificate_verify_message(&transcript_hash);
        let dc_cv_sig = dc_kp.sign(&rng, &cv_msg).expect("dc sign cv");
        verifier::verify_delegated_certificate_verify_with_alert(
            &verified,
            0x0403,
            dc_cv_sig.as_ref(),
            &transcript_hash,
        )
        .expect("CertificateVerify signed by DC key must verify");

        // CertificateVerify wrong scheme -> IllegalParameter(47).
        assert_eq!(
            verifier::verify_delegated_certificate_verify_with_alert(
                &verified,
                0x0503,
                dc_cv_sig.as_ref(),
                &transcript_hash,
            )
            .expect_err("mismatched CV scheme must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );

        // CertificateVerify signed by leaf key instead of DC key -> DecryptError(51).
        let leaf_cv_sig = leaf_kp.sign(&rng, &cv_msg).expect("leaf sign cv");
        assert_eq!(
            verifier::verify_delegated_certificate_verify_with_alert(
                &verified,
                0x0403,
                leaf_cv_sig.as_ref(),
                &transcript_hash,
            )
            .expect_err("CV signed by leaf key instead of DC key must fail")
            .0,
            record::TlsAlert::DecryptError
        );

        // 2. Negative time bounds (expired, remaining TTL > 7d, now < notBefore) -> IllegalParameter(47).
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(
                &leaf_cert,
                &parsed_ok,
                not_before_unix + u64::from(valid_time_37d), // exact expiry -> expired
            )
            .expect_err("dc_expires_at == now must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(
                &leaf_cert,
                &parsed_ok,
                now_day30 - 1, // remaining TTL = 604801 > 7d
            )
            .expect_err("remaining TTL > 7d must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(
                &leaf_cert,
                &parsed_ok,
                not_before_unix - 1,
            )
            .expect_err("now < notBefore must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );

        // 3. Negative X.509 eligibility: missing delegationUsage, critical delegationUsage, missing digitalSignature KU.
        let ku_no_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x05, 0x20]);
        let du_crit = test_der_ext(TEST_OID_DELEGATION_USAGE, true, &[0x05, 0x00]);
        for (label, exts) in [
            ("missing_delegation_usage", vec![ku_ds.clone()]),
            ("critical_delegation_usage", vec![ku_ds.clone(), du_crit]),
            ("missing_key_usage", vec![du_ok.clone()]),
            ("key_usage_no_digital_signature", vec![ku_no_ds, du_ok]),
        ] {
            let (bad_leaf, bad_kp, _) = test_generate_dc_leaf_signed_by_ca(
                "DC Unit CA",
                &ca_kp,
                "dc-unit.test",
                b"250101000000Z",
                b"250401000000Z",
                &exts,
            );
            let wire = test_sign_dc_with_ecdsa_p256(
                &bad_leaf,
                &bad_kp,
                valid_time_37d,
                0x0403,
                &dc_spki,
                0x0403,
            );
            let parsed = handshake_client::parse_delegated_credential(&wire).expect("parse");
            let (alert, _) =
                verifier::verify_delegated_credential_with_alert(&bad_leaf, &parsed, now_day30)
                    .expect_err("ineligible leaf cert must fail");
            assert_eq!(
                alert,
                record::TlsAlert::IllegalParameter,
                "{label} must yield IllegalParameter(47)"
            );
        }

        // 4. Negative cryptographic signature: bit-flipped DC sig & wrong signer.
        let mut flipped = parsed_ok.clone();
        flipped.signature[0] ^= 0xff;
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(&leaf_cert, &flipped, now_day30)
                .expect_err("corrupted DC signature must fail")
                .0,
            record::TlsAlert::IllegalParameter
        );
        let wrong_signer_wire = test_sign_dc_with_ecdsa_p256(
            &leaf_cert,
            &dc_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let wrong_signer_parsed =
            handshake_client::parse_delegated_credential(&wrong_signer_wire).expect("parse");
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(
                &leaf_cert,
                &wrong_signer_parsed,
                now_day30,
            )
            .expect_err("DC signed by wrong key must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );

        // 5. Disallowed expected_cert_verify_algorithm (SHA-1 0x0203, RSA-PSS 0x0804, Ed25519 0x0807) -> IllegalParameter(47).
        for bad_expected_alg in [0x0203_u16, 0x0804, 0x0807] {
            let wire = test_sign_dc_with_ecdsa_p256(
                &leaf_cert,
                &leaf_kp,
                valid_time_37d,
                bad_expected_alg,
                &dc_spki,
                0x0403,
            );
            let parsed = handshake_client::parse_delegated_credential(&wire).expect("parse");
            assert_eq!(
                verifier::verify_delegated_credential_with_alert(&leaf_cert, &parsed, now_day30)
                    .expect_err("disallowed expected_cert_verify_algorithm must fail")
                    .0,
                record::TlsAlert::IllegalParameter
            );
        }

        // 6. Disallowed dc.algorithm (RSA-PKCS1 0x0401, SHA-1 0x0203, Ed25519 0x0807) -> IllegalParameter(47).
        for bad_dc_alg in [0x0401_u16, 0x0203, 0x0807] {
            let wire = test_sign_dc_with_ecdsa_p256(
                &leaf_cert,
                &leaf_kp,
                valid_time_37d,
                0x0403,
                &dc_spki,
                bad_dc_alg,
            );
            let parsed = handshake_client::parse_delegated_credential(&wire).expect("parse");
            assert_eq!(
                verifier::verify_delegated_credential_with_alert(&leaf_cert, &parsed, now_day30)
                    .expect_err("disallowed dc.algorithm must fail")
                    .0,
                record::TlsAlert::IllegalParameter
            );
        }

        // 7. DC SPKI key curve mismatch vs expected_cert_verify_algorithm (P-384 SPKI with 0x0403 P-256) -> IllegalParameter(47).
        let p384_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
            .expect("gen p384 dc");
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, p384_pkcs8.as_ref())
                .expect("load p384 dc");
        let p384_spki =
            test_spki_from_alg_and_pub(TEST_EC_P384_SPKI_ALG, p384_kp.public_key().as_ref());
        let mismatched_spki_wire = test_sign_dc_with_ecdsa_p256(
            &leaf_cert,
            &leaf_kp,
            valid_time_37d,
            0x0403,
            &p384_spki,
            0x0403,
        );
        let mismatched_spki_parsed =
            handshake_client::parse_delegated_credential(&mismatched_spki_wire).expect("parse");
        assert_eq!(
            verifier::verify_delegated_credential_with_alert(
                &leaf_cert,
                &mismatched_spki_parsed,
                now_day30,
            )
            .expect_err("SPKI curve mismatch vs expected_cert_verify_algorithm must fail")
            .0,
            record::TlsAlert::IllegalParameter
        );

        // 8. Positive RSA-PSS-SHA256 (0x0804) leaf cert signing ECDSA P-256 DC (0x0403).
        {
            use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaKeyPair};
            const RSA_SPKI_ALG: &[u8] = &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                0x00,
            ];
            const RSA_SHA256_SIG_ALG: &[u8] = &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
                0x00,
            ];
            let (_, rsa_key_der, _) = test_rsa_cert_and_key();
            let rsa_kp = RsaKeyPair::from_pkcs8(rsa_key_der.secret_der()).expect("rsa kp");
            let rsa_spki = test_spki_from_alg_and_pub(RSA_SPKI_ALG, rsa_kp.public_key().as_ref());
            let rsa_leaf = test_build_x509_with_spki(
                &TestX509Params {
                    serial: &[0x77],
                    sig_alg_der: RSA_SHA256_SIG_ALG,
                    issuer_cn: "dc-rsa.test",
                    not_before: b"250101000000Z",
                    not_after: b"250401000000Z",
                    subject_cn: "dc-rsa.test",
                    spki_der: &rsa_spki,
                    extensions: &[
                        test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]),
                        test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]),
                    ],
                },
                |tbs| {
                    let mut sig = vec![0_u8; rsa_kp.public_modulus_len()];
                    rsa_kp
                        .sign(&RSA_PKCS1_SHA256, &rng, tbs, &mut sig)
                        .expect("rsa sign cert");
                    sig
                },
            );
            let mut raw_cred = Vec::with_capacity(9 + dc_spki.len());
            raw_cred.extend_from_slice(&valid_time_37d.to_be_bytes());
            raw_cred.extend_from_slice(&0x0403_u16.to_be_bytes());
            raw_cred.push(((dc_spki.len() >> 16) & 0xff) as u8);
            raw_cred.push(((dc_spki.len() >> 8) & 0xff) as u8);
            raw_cred.push((dc_spki.len() & 0xff) as u8);
            raw_cred.extend_from_slice(&dc_spki);
            let msg =
                verifier::server_delegated_credential_message(rsa_leaf.as_ref(), &raw_cred, 0x0804);
            let mut dc_sig = vec![0_u8; rsa_kp.public_modulus_len()];
            rsa_kp
                .sign(&RSA_PSS_SHA256, &rng, &msg, &mut dc_sig)
                .expect("rsa-pss sign dc");
            let rsa_dc_wire =
                test_encode_dc_wire(valid_time_37d, 0x0403, &dc_spki, 0x0804, &dc_sig);
            let rsa_dc_parsed =
                handshake_client::parse_delegated_credential(&rsa_dc_wire).expect("parse rsa dc");
            let rsa_verified = verifier::verify_delegated_credential_with_alert(
                &rsa_leaf,
                &rsa_dc_parsed,
                now_day30,
            )
            .expect("RSA-PSS-SHA256 leaf signing ECDSA P-256 DC must succeed");
            verifier::verify_delegated_certificate_verify_with_alert(
                &rsa_verified,
                0x0403,
                dc_cv_sig.as_ref(),
                &transcript_hash,
            )
            .expect("CertificateVerify with RSA-issued DC must verify");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_01_e2e_firefox_fallback_with_valid_dc_runs_benign_spider_and_zero_uk_bytes() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("DC E2E CA");
        let not_before_unix: u64 = 1_735_689_600; // 2025-01-01T00:00:00Z
        let now_day30: u64 = not_before_unix + 30 * 86_400;
        let valid_time_37d: u32 = 37 * 86_400; // > 7d total, == 7d remaining

        let ku_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let du_ok = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]);
        let (leaf_cert, leaf_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC E2E CA",
            &ca_kp,
            "dc-decoy.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_ds, du_ok],
        );

        let dc_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen dc p256");
        let dc_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, dc_pkcs8.as_ref())
            .expect("load dc p256");
        let dc_spki =
            test_spki_from_alg_and_pub(TEST_EC_P256_SPKI_ALG, dc_kp.public_key().as_ref());
        let dc_wire = test_sign_dc_with_ecdsa_p256(
            &leaf_cert,
            &leaf_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let dc_ext = encode_tls_ext_tlv(client_hello::EXT_DELEGATED_CREDENTIALS, &dc_wire);

        // Separate UK pinned leaf for OwnCert fallback test (so decoy triggers RealSiteFallback).
        let (uk_leaf, _, uk_pin, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("DC E2E CA", &ca_kp, "dc-decoy.test", 99);
        assert_ne!(CertSha256::from_cert_der(leaf_cert.as_ref()), uk_pin);
        let _ = uk_leaf;

        for (mode_label, compressed) in [
            ("reality_plain", false),
            ("reality_compressed", true),
            ("own_cert_fallback_plain", false),
        ] {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let leaf_c = leaf_cert.clone();
            let ca_c = ca_cert.clone();
            let dc_ext_c = dc_ext.clone();
            let dc_pkcs8_bytes = dc_pkcs8.as_ref().to_vec();

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x33_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                // EncryptedExtensions with ALPN "h2".
                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);

                // Certificate (or Brotli CompressedCertificate) carrying leaf + DC extension.
                let cert_body = build_certificate_body_with_raw_exts(&[
                    (leaf_c.as_ref(), &dc_ext_c),
                    (ca_c.as_ref(), &[]),
                ]);
                let cert_msg = if compressed {
                    let comp_payload = encode_brotli_uncompressed(&cert_body);
                    let mut comp_body = Vec::new();
                    comp_body.extend_from_slice(&0x0002_u16.to_be_bytes());
                    comp_body.push(((cert_body.len() >> 16) & 0xff) as u8);
                    comp_body.push(((cert_body.len() >> 8) & 0xff) as u8);
                    comp_body.push((cert_body.len() & 0xff) as u8);
                    comp_body.push(((comp_payload.len() >> 16) & 0xff) as u8);
                    comp_body.push(((comp_payload.len() >> 8) & 0xff) as u8);
                    comp_body.push((comp_payload.len() & 0xff) as u8);
                    comp_body.extend_from_slice(&comp_payload);
                    wrap_hs_msg(0x19, &comp_body)
                } else {
                    wrap_hs_msg(0x0b, &cert_body)
                };
                tr.update(&cert_msg);

                // CertificateVerify signed by the DELEGATED CREDENTIAL key (NOT the leaf key).
                let dc_signer =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &dc_pkcs8_bytes)
                        .unwrap();
                let cv_msg = key_schedule::server_certificate_verify_message(&tr.current_hash());
                let cv_sig = dc_signer
                    .sign(&aws_lc_rs::rand::SystemRandom::new(), &cv_msg)
                    .unwrap();
                let mut cv_body = Vec::with_capacity(4 + cv_sig.as_ref().len());
                cv_body.extend_from_slice(&0x0403_u16.to_be_bytes());
                cv_body.extend_from_slice(&(cv_sig.as_ref().len() as u16).to_be_bytes());
                cv_body.extend_from_slice(cv_sig.as_ref());
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_hs);

                // Server Finished.
                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&server_finished_hs);

                let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_hs);
                flight.extend_from_slice(&server_finished_hs);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                // Read Client Finished under client_hs_secret.
                let (cf_ct, cf_raw) = io.read_record().await.expect("client finished");
                assert_eq!(cf_ct, record::CT_HANDSHAKE);
                assert_eq!(cf_raw[0], 0x14);

                // Switch to application keys and read benign HTTP/2 spider + close_notify.
                let read_app =
                    record::RecordCipher::from_secret(suite, app_sec.client_app_secret.clone())
                        .unwrap();
                let write_app =
                    record::RecordCipher::from_secret(suite, app_sec.server_app_secret.clone())
                        .unwrap();
                let mut tls_srv = io.into_stream_with_role(
                    read_app,
                    write_app,
                    b"h2".to_vec(),
                    app_sec.exporter_master_secret,
                    suite,
                    true,
                    false,
                );
                let mut preface = [0_u8; 24];
                tls_srv
                    .read_exact(&mut preface)
                    .await
                    .expect("read h2 preface");
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

                let mut srv_frames = Vec::new();
                srv_frames.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
                srv_frames.extend_from_slice(&[0, 0, 1, 0x01, 0x04, 0, 0, 0, 1, 0x88]);
                srv_frames.extend_from_slice(&[0, 0, 2, 0x00, 0x01, 0, 0, 0, 1, b'o', b'k']);
                tls_srv
                    .write_all(&srv_frames)
                    .await
                    .expect("write h2 response");
                tls_srv.flush().await.expect("flush h2 response");

                let mut spider_frames = Vec::new();
                tls_srv
                    .read_to_end(&mut spider_frames)
                    .await
                    .expect("read spider frames until close_notify EOF");
                spider_frames
            });

            let mut os_rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut os_rng)
                .unwrap()
                .public_key()
                .unwrap();
            let verify_mode = if mode_label.starts_with("own_cert") {
                CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![uk_pin],
                    spider_path: "/dc-spider".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                }
            } else {
                CertVerifyMode::Reality {
                    spider_path: "/dc-spider".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                }
            };
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Firefox,
                sni: "dc-decoy.test".to_owned(),
                server_public_key: server_pub,
                short_id: ShortId::generate(&mut os_rng),
                verify_mode,
                unix_now: Some(now_day30),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("fallback with valid DC must return FallbackDetected");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "{mode_label}: expected FallbackDetected, got {err:?}"
            );
            let spider_frames = srv.await.expect("mock dc decoy join");
            let frames = parse_h2_frames(&spider_frames);
            assert!(
                frames.len() >= 4,
                "{mode_label}: expected HTTP/2 SETTINGS/WINDOW_UPDATE/HEADERS/GOAWAY, got {frames:?}"
            );
            assert_eq!(frames[0].0, 0x04, "{mode_label}: first frame SETTINGS");
            assert_eq!(
                frames[1].0, 0x08,
                "{mode_label}: second frame WINDOW_UPDATE"
            );
            assert_eq!(frames[2].0, 0x01, "{mode_label}: third frame HEADERS");
            let headers = decode_hpack_test_block(&frames[2].3);
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == ":path" && v == "/dc-spider"),
                "{mode_label}: HEADERS must request spider_path /dc-spider, got {headers:?}"
            );
            assert_eq!(
                frames.last().map(|f| f.0),
                Some(0x07),
                "{mode_label}: final HTTP/2 frame before close_notify must be GOAWAY"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_01_e2e_stealth_server_with_dc_aborts_illegal_parameter_across_modes() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("DC Isolation CA");
        let not_before_unix: u64 = 1_735_689_600;
        let now_day30: u64 = not_before_unix + 30 * 86_400;
        let valid_time_37d: u32 = 37 * 86_400;

        let ku_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let du_ok = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]);
        let (own_leaf, own_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC Isolation CA",
            &ca_kp,
            "uk-isolated.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_ds, du_ok],
        );
        let own_pin = CertSha256::from_cert_der(own_leaf.as_ref());

        let dc_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen dc p256");
        let dc_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, dc_pkcs8.as_ref())
            .expect("load dc p256");
        let dc_spki =
            test_spki_from_alg_and_pub(TEST_EC_P256_SPKI_ALG, dc_kp.public_key().as_ref());
        // Cryptographically valid DC signed by own_leaf! Must STILL be rejected because cert_outcome == StealthServer.
        let valid_dc_wire = test_sign_dc_with_ecdsa_p256(
            &own_leaf,
            &own_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let valid_dc_ext =
            encode_tls_ext_tlv(client_hello::EXT_DELEGATED_CREDENTIALS, &valid_dc_wire);

        let pinned_self = generate_self_signed_ed25519_cert("uk-isolated.test").expect("self");
        let pinned_self_pin = CertSha256(pinned_self.cert_sha256);

        for mode_label in ["reality", "pinned_self_signed", "own_cert"] {
            let mut os_rng = rand::rngs::OsRng;
            let stealth_priv = StealthPrivateKey::generate(&mut os_rng).expect("sk");
            let stealth_pub = stealth_priv.public_key().expect("pk");
            let short_id = ShortId::generate(&mut os_rng);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let own_leaf_c = own_leaf.clone();
            let ca_c = ca_cert.clone();
            let pinned_c = pinned_self.cert_der.clone();
            let dc_ext_c = valid_dc_ext.clone();

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let cli_x_arr: [u8; 32] = cli_x.as_slice().try_into().unwrap();
                let eph_x25519_priv =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = eph_x25519_priv.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&eph_x25519_priv, &cli_x_arr).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x44_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                let cert_body = match mode_label {
                    "reality" => {
                        let ecdhe = stealth_priv.agree(&cli_x_arr).unwrap();
                        let salt_20: [u8; 20] = ch.random[..20].try_into().unwrap();
                        let auth_key = derive_auth_key(&ecdhe, &salt_20).unwrap();
                        let (rcert, _) = reality_cert::generate_reality_cert(&auth_key).unwrap();
                        build_certificate_body_with_raw_exts(&[(rcert.as_ref(), &dc_ext_c)])
                    }
                    "pinned_self_signed" => {
                        build_certificate_body_with_raw_exts(&[(pinned_c.as_ref(), &dc_ext_c)])
                    }
                    "own_cert" => build_certificate_body_with_raw_exts(&[
                        (own_leaf_c.as_ref(), &dc_ext_c),
                        (ca_c.as_ref(), &[]),
                    ]),
                    _ => unreachable!(),
                };
                let cert_msg = wrap_hs_msg(0x0b, &cert_body);
                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                io.read_record()
                    .await
                    .expect_err("client must abort with IllegalParameter(47)")
                    .to_string()
            });

            let verify_mode = match mode_label {
                "reality" => CertVerifyMode::Reality {
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                "pinned_self_signed" => CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pinned_self_pin],
                },
                "own_cert" => CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![own_pin],
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                _ => unreachable!(),
            };
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Firefox,
                sni: "uk-isolated.test".to_owned(),
                server_public_key: stealth_pub,
                short_id,
                verify_mode,
                unix_now: Some(now_day30),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("stealth server presenting DC must be rejected");
            assert!(
                matches!(err, StealthError::Protocol(ref m) if m.contains("delegated_credentials")),
                "{mode_label}: expected Protocol delegated_credentials rejection, got {err:?}"
            );
            let srv_err = srv.await.expect("srv join");
            assert!(
                srv_err.contains("(47)"),
                "{mode_label}: expected IllegalParameter(47) on wire, got {srv_err}"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c16_01_e2e_firefox_fallback_dc_negative_alerts_on_wire() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

        enum CvMode {
            Omit,
            WrongScheme,
            BadSignature,
        }

        struct DcNegWireCase<'a> {
            label: &'a str,
            leaf: CertificateDer<'static>,
            dc_payload: Vec<u8>,
            put_on_non_leaf: bool,
            cv_mode: CvMode,
            expected_alert: u8,
        }

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("DC Neg E2E CA");
        let not_before_unix: u64 = 1_735_689_600;
        let now_day30: u64 = not_before_unix + 30 * 86_400;
        let valid_time_37d: u32 = 37 * 86_400;

        let ku_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]);
        let ku_no_ds = test_der_ext(TEST_OID_KEY_USAGE, true, &[0x03, 0x02, 0x05, 0x20]);
        let du_ok = test_der_ext(TEST_OID_DELEGATION_USAGE, false, &[0x05, 0x00]);

        let (leaf_ok, leaf_ok_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC Neg E2E CA",
            &ca_kp,
            "dc-neg.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_ds.clone(), du_ok.clone()],
        );
        let (leaf_no_du, leaf_no_du_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC Neg E2E CA",
            &ca_kp,
            "dc-neg.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_ds],
        );
        let (leaf_no_ds_ku, leaf_no_ds_ku_kp, _) = test_generate_dc_leaf_signed_by_ca(
            "DC Neg E2E CA",
            &ca_kp,
            "dc-neg.test",
            b"250101000000Z",
            b"250401000000Z",
            &[ku_no_ds, du_ok],
        );

        let dc_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("gen dc p256");
        let dc_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, dc_pkcs8.as_ref())
            .expect("load dc p256");
        let dc_spki =
            test_spki_from_alg_and_pub(TEST_EC_P256_SPKI_ALG, dc_kp.public_key().as_ref());

        let dc_valid = test_sign_dc_with_ecdsa_p256(
            &leaf_ok,
            &leaf_ok_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let dc_expired = test_sign_dc_with_ecdsa_p256(
            &leaf_ok,
            &leaf_ok_kp,
            30 * 86_400, // expires exactly at now_day30
            0x0403,
            &dc_spki,
            0x0403,
        );
        let dc_over_7d = test_sign_dc_with_ecdsa_p256(
            &leaf_ok,
            &leaf_ok_kp,
            37 * 86_400 + 1, // remaining TTL = 7d + 1s
            0x0403,
            &dc_spki,
            0x0403,
        );
        let mut dc_bad_sig = dc_valid.clone();
        let last_idx = dc_bad_sig.len() - 1;
        dc_bad_sig[last_idx] ^= 0xff;
        let dc_no_du = test_sign_dc_with_ecdsa_p256(
            &leaf_no_du,
            &leaf_no_du_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );
        let dc_no_ds_ku = test_sign_dc_with_ecdsa_p256(
            &leaf_no_ds_ku,
            &leaf_no_ds_ku_kp,
            valid_time_37d,
            0x0403,
            &dc_spki,
            0x0403,
        );

        let cases = vec![
            DcNegWireCase {
                label: "non_leaf_dc",
                leaf: leaf_ok.clone(),
                dc_payload: dc_valid.clone(),
                put_on_non_leaf: true,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "expired_dc",
                leaf: leaf_ok.clone(),
                dc_payload: dc_expired,
                put_on_non_leaf: false,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "over_7d_ttl_dc",
                leaf: leaf_ok.clone(),
                dc_payload: dc_over_7d,
                put_on_non_leaf: false,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "bad_dc_sig",
                leaf: leaf_ok.clone(),
                dc_payload: dc_bad_sig,
                put_on_non_leaf: false,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "missing_delegation_usage",
                leaf: leaf_no_du,
                dc_payload: dc_no_du,
                put_on_non_leaf: false,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "missing_digital_signature_ku",
                leaf: leaf_no_ds_ku,
                dc_payload: dc_no_ds_ku,
                put_on_non_leaf: false,
                cv_mode: CvMode::Omit,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "cv_wrong_scheme",
                leaf: leaf_ok.clone(),
                dc_payload: dc_valid.clone(),
                put_on_non_leaf: false,
                cv_mode: CvMode::WrongScheme,
                expected_alert: 47,
            },
            DcNegWireCase {
                label: "cv_bad_signature",
                leaf: leaf_ok,
                dc_payload: dc_valid,
                put_on_non_leaf: false,
                cv_mode: CvMode::BadSignature,
                expected_alert: 51,
            },
        ];

        for DcNegWireCase {
            label,
            leaf: leaf_c,
            dc_payload,
            put_on_non_leaf,
            cv_mode,
            expected_alert,
        } in cases
        {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let ca_c = ca_cert.clone();
            let dc_pkcs8_bytes = dc_pkcs8.as_ref().to_vec();

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);

                let dc_ext =
                    encode_tls_ext_tlv(client_hello::EXT_DELEGATED_CREDENTIALS, &dc_payload);
                let cert_body = if put_on_non_leaf {
                    build_certificate_body_with_raw_exts(&[
                        (leaf_c.as_ref(), &[]),
                        (ca_c.as_ref(), &dc_ext),
                    ])
                } else {
                    build_certificate_body_with_raw_exts(&[
                        (leaf_c.as_ref(), &dc_ext),
                        (ca_c.as_ref(), &[]),
                    ])
                };
                let cert_msg = wrap_hs_msg(0x0b, &cert_body);
                tr.update(&cert_msg);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);

                match cv_mode {
                    CvMode::Omit => {}
                    CvMode::WrongScheme | CvMode::BadSignature => {
                        let dc_signer = EcdsaKeyPair::from_pkcs8(
                            &ECDSA_P256_SHA256_ASN1_SIGNING,
                            &dc_pkcs8_bytes,
                        )
                        .unwrap();
                        let cv_msg =
                            key_schedule::server_certificate_verify_message(&tr.current_hash());
                        let mut sig = dc_signer
                            .sign(&aws_lc_rs::rand::SystemRandom::new(), &cv_msg)
                            .unwrap()
                            .as_ref()
                            .to_vec();
                        let scheme: u16 = match cv_mode {
                            CvMode::WrongScheme => 0x0503,
                            CvMode::BadSignature => {
                                let last = sig.len() - 1;
                                sig[last] ^= 0xff;
                                0x0403
                            }
                            CvMode::Omit => unreachable!(),
                        };
                        let mut cv_body = Vec::with_capacity(4 + sig.len());
                        cv_body.extend_from_slice(&scheme.to_be_bytes());
                        cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                        cv_body.extend_from_slice(&sig);
                        flight.extend_from_slice(&wrap_hs_msg(0x0f, &cv_body));
                    }
                }

                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                io.read_record()
                    .await
                    .expect_err("client must abort with fatal TLS alert")
                    .to_string()
            });

            let mut os_rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut os_rng)
                .unwrap()
                .public_key()
                .unwrap();
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Firefox,
                sni: "dc-neg.test".to_owned(),
                server_public_key: server_pub,
                short_id: ShortId::generate(&mut os_rng),
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(now_day30),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("invalid DC fallback must fail");
            assert!(
                !matches!(err, StealthError::FallbackDetected),
                "{label}: invalid DC must abort with fatal alert, not FallbackDetected"
            );
            let srv_err = srv.await.expect("mock neg srv join");
            assert!(
                srv_err.contains(&format!("({expected_alert})")),
                "{label}: expected alert ({expected_alert}), got {srv_err}"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn st01_hrr_rfc9849_ech_extension_wire_and_unit_boundaries() {
        let build_sh = |is_hrr: bool, sid: &[u8; 32], exts: &[(u16, &[u8])]| -> Vec<u8> {
            let mut ext_bytes = Vec::new();
            for &(t, data) in exts {
                ext_bytes.extend_from_slice(&t.to_be_bytes());
                ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext_bytes.extend_from_slice(data);
            }
            let mut body = vec![0x03, 0x03];
            if is_hrr {
                body.extend_from_slice(&[
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]);
            } else {
                body.extend_from_slice(&[0x33_u8; 32]);
            }
            body.push(32);
            body.extend_from_slice(sid);
            body.extend_from_slice(&0x1301_u16.to_be_bytes());
            body.push(0x00);
            body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext_bytes);
            body
        };

        let sid = [0x44_u8; 32];
        let ech_8 = [0xa1_u8, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        let mut ks_x25519 = vec![0x00, 0x1d, 0x00, 32];
        ks_x25519.extend_from_slice(&[0x55_u8; 32]);

        // 1. Unit checks on parse_server_hello:
        //    - Valid 8B 0xfe0d in HRR -> Ok
        assert!(
            handshake_client::parse_server_hello(&build_sh(
                true,
                &sid,
                &[
                    (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                    (client_hello::EXT_KEY_SHARE, &[0x00, 0x17]),
                    (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_8),
                ],
            ))
            .is_ok()
        );
        //    - Malformed length (0B, 7B, 9B) in HRR -> DecodeError(50)
        for bad_len_data in [&[][..], &[0xaa_u8; 7][..], &[0xbb_u8; 9][..]] {
            let (alert, _) = handshake_client::parse_server_hello(&build_sh(
                true,
                &sid,
                &[
                    (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                    (client_hello::EXT_KEY_SHARE, &[0x00, 0x17]),
                    (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, bad_len_data),
                ],
            ))
            .err()
            .expect("bad HRR ECH length must fail");
            assert_eq!(alert, record::TlsAlert::DecodeError);
        }
        //    - Non-HRR ServerHello containing 0xfe0d -> UnsupportedExtension(110)
        let (non_hrr_alert, _) = handshake_client::parse_server_hello(&build_sh(
            false,
            &sid,
            &[
                (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                (client_hello::EXT_KEY_SHARE, &ks_x25519),
                (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_8),
            ],
        ))
        .err()
        .expect("non-HRR ECH extension must fail");
        assert_eq!(non_hrr_alert, record::TlsAlert::UnsupportedExtension);
        //    - Duplicate 0xfe0d in HRR -> IllegalParameter(47)
        let (dup_alert, _) = handshake_client::parse_server_hello(&build_sh(
            true,
            &sid,
            &[
                (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                (client_hello::EXT_KEY_SHARE, &[0x00, 0x17]),
                (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_8),
                (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_8),
            ],
        ))
        .err()
        .expect("duplicate HRR ECH must fail");
        assert_eq!(dup_alert, record::TlsAlert::IllegalParameter);

        // 2. End-to-end wire handshakes for both Chrome and Firefox:
        //    HRR carrying cookie + 8B RFC 9849 0xfe0d succeeds completely through app data.
        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Firefox] {
            let mut rng = rand::rngs::OsRng;
            let server_priv = StealthPrivateKey::generate(&mut rng).expect("key");
            let server_pub = server_priv.public_key().expect("pub");
            let short_id = ShortId::generate(&mut rng);
            let cert = generate_self_signed_ed25519_cert("ech-hrr.test").expect("cert");
            let pin = CertSha256(cert.cert_sha256);
            let signing_key = test_signing_key(&cert.key_der);

            let (client_io, server_io) = tokio::io::duplex(65_536);
            let srv = tokio::spawn(async move {
                let mut s = server_io;
                let out1 = read_client_hello_from_stream(&mut s).await.expect("ch1");
                let ch1 = out1.parsed.expect("parsed ch1");

                let hrr_body = build_sh(
                    true,
                    &ch1.session_id,
                    &[
                        (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                        (0x002c, &[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]),
                        (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, &ech_8),
                    ],
                );
                let hrr_hs = wrap_hs_msg(0x02, &hrr_body);
                let hrr_rec =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &hrr_hs,
                    );
                s.write_all(&hrr_rec).await.expect("write hrr");
                s.flush().await.expect("flush hrr");

                let mut io = record::HandshakeIo::new(s, bytes::BytesMut::new());
                let (ct, ch2_raw) = io.read_record().await.expect("read ch2");
                assert_eq!(ct, record::CT_HANDSHAKE);
                let ch2 = parse_client_hello_handshake(&ch2_raw).expect("parse ch2");

                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch1.handshake_msg);
                tr.replace_with_message_hash();
                tr.update(&hrr_hs);
                tr.update(&ch2_raw);

                let cli_x25519 = ch2
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .map(|(_, k)| k.clone())
                    .expect("x25519 in ch2");
                let srv_eph =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_pub = srv_eph.compute_public_key().unwrap();
                let ss = aws_lc_rs::agreement::agree(
                    &srv_eph,
                    aws_lc_rs::agreement::UnparsedPublicKey::new(
                        &aws_lc_rs::agreement::X25519,
                        &cli_x25519,
                    ),
                    (),
                    |k| Ok(k.to_vec()),
                )
                .unwrap();

                let mut ks_srv = vec![0x00, 0x1d, 0x00, 32];
                ks_srv.extend_from_slice(srv_pub.as_ref());
                let sh2_body = build_sh(
                    false,
                    &ch1.session_id,
                    &[
                        (client_hello::EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]),
                        (client_hello::EXT_KEY_SHARE, &ks_srv),
                    ],
                );
                let sh2_hs = wrap_hs_msg(0x02, &sh2_body);
                tr.update(&sh2_hs);
                let hs_secrets =
                    key_schedule::HandshakeSecrets::derive(suite, &ss, &tr.current_hash()).unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())
                        .unwrap(),
                );

                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                tr.update(&ee);
                let cert_msg =
                    wrap_hs_msg(0x0b, &build_certificate_body(&[cert.cert_der.as_ref()]));
                tr.update(&cert_msg);
                let cv_input = key_schedule::server_certificate_verify_message(&tr.current_hash());
                let signer = signing_key
                    .choose_scheme(&[rustls::SignatureScheme::ED25519])
                    .unwrap();
                let cv_sig = signer.sign(&cv_input).unwrap();
                let mut cv_body = vec![0x08, 0x07];
                cv_body.extend_from_slice(&(cv_sig.len() as u16).to_be_bytes());
                cv_body.extend_from_slice(&cv_sig);
                let cv_msg = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_msg);
                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_secrets.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let sf_msg = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&sf_msg);
                let sf_hash = tr.current_hash();
                let app_secrets = hs_secrets.derive_application(&sf_hash).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                flight.extend_from_slice(&sf_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh2_hs,
                    );
                wire.extend_from_slice(&record::FAKE_CCS_RECORD);
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                let (cf_ct, cf_raw) = io.read_record().await.expect("read cf");
                assert_eq!(cf_ct, record::CT_HANDSHAKE);
                assert_eq!(cf_raw[0], 0x14);
                let mut srv_stream = io.into_stream(
                    record::RecordCipher::from_secret(suite, app_secrets.client_app_secret)
                        .unwrap(),
                    record::RecordCipher::from_secret(suite, app_secrets.server_app_secret)
                        .unwrap(),
                    b"h2".to_vec(),
                    app_secrets.exporter_master_secret,
                    suite,
                );
                let mut ping = [0_u8; 4];
                srv_stream.read_exact(&mut ping).await.expect("read ping");
                assert_eq!(&ping, b"PING");
                srv_stream.write_all(b"PONG").await.expect("write pong");
                srv_stream.flush().await.expect("flush pong");
            });

            let cfg = StealthClientConfig {
                profile,
                sni: "ech-hrr.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::PinnedSelfSigned {
                    pinned_cert_sha256: vec![pin],
                },
                unix_now: Some(1_750_000_000),
            };
            let mut cli = connect_stealth_tls(client_io, &cfg)
                .await
                .unwrap_or_else(|e| panic!("{profile:?} HRR+8B ECH must succeed: {e}"));
            cli.write_all(b"PING").await.expect("write ping");
            cli.flush().await.expect("flush ping");
            let mut pong = [0_u8; 4];
            cli.read_exact(&mut pong).await.expect("read pong");
            assert_eq!(&pong, b"PONG");
            srv.await.expect("srv join");
        }

        // 3. Wire negative alert assertions: bad HRR ECH len -> 50, empty ECH-only HRR -> 47,
        //    non-HRR ServerHello with 8B ECH -> 110.
        let neg_cases = [
            (
                "hrr_ech_bad_len_7",
                true,
                vec![
                    (client_hello::EXT_SUPPORTED_VERSIONS, vec![0x03, 0x04]),
                    (client_hello::EXT_KEY_SHARE, vec![0x00, 0x17]),
                    (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, vec![0xaa; 7]),
                ],
                record::TlsAlert::DecodeError as u8,
            ),
            (
                "hrr_ech_only_no_ks_or_cookie",
                true,
                vec![
                    (client_hello::EXT_SUPPORTED_VERSIONS, vec![0x03, 0x04]),
                    (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, ech_8.to_vec()),
                ],
                record::TlsAlert::IllegalParameter as u8,
            ),
            (
                "non_hrr_sh_with_8b_ech",
                false,
                vec![
                    (client_hello::EXT_SUPPORTED_VERSIONS, vec![0x03, 0x04]),
                    (client_hello::EXT_KEY_SHARE, ks_x25519.clone()),
                    (client_hello::EXT_ENCRYPTED_CLIENT_HELLO, ech_8.to_vec()),
                ],
                record::TlsAlert::UnsupportedExtension as u8,
            ),
        ];

        for (label, is_hrr, exts, expected_alert) in &neg_cases {
            let mut rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut rng)
                .unwrap()
                .public_key()
                .unwrap();
            let short_id = ShortId::generate(&mut rng);
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let exts_owned = exts.clone();
            let is_hrr = *is_hrr;

            let srv = tokio::spawn(async move {
                let mut s = server_io;
                let out = read_client_hello_from_stream(&mut s).await.expect("ch1");
                let ch1 = out.parsed.expect("parsed ch1");
                let ext_refs: Vec<(u16, &[u8])> =
                    exts_owned.iter().map(|(t, d)| (*t, d.as_slice())).collect();
                let sh_hs = wrap_hs_msg(0x02, &build_sh(is_hrr, &ch1.session_id, &ext_refs));
                let rec = record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                    record::CT_HANDSHAKE,
                    &sh_hs,
                );
                s.write_all(&rec).await.unwrap();
                s.flush().await.unwrap();
                let mut alert_rec = [0_u8; 7];
                s.read_exact(&mut alert_rec)
                    .await
                    .expect("client must emit plaintext fatal alert");
                alert_rec
            });

            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "ech-neg.test".to_owned(),
                server_public_key: server_pub,
                short_id,
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/".to_owned(),
                    custom_roots: None,
                },
                unix_now: Some(1_750_000_000),
            };
            assert!(
                connect_stealth_tls(client_io, &cfg).await.is_err(),
                "{label}: handshake must fail"
            );
            let alert_rec = srv.await.expect("srv join");
            assert_eq!(
                alert_rec,
                [record::CT_ALERT, 0x03, 0x03, 0x00, 0x02, 2, *expected_alert],
                "{label}: unexpected fatal alert record"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn st02_alpn_enforcement_deferred_until_after_cv_and_finished_across_modes() {
        #[derive(Clone, Copy)]
        enum AlpnScenario {
            ZeroPrivkeyMitmHttp11,
            ZeroPrivkeyMitmNoAlpn,
            ValidKeyWrongAlpnHttp11,
        }

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("ST02 OwnCert CA");
        let (leaf_cert, leaf_key, leaf_pin, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("ST02 OwnCert CA", &ca_kp, "st02.test", 77);
        let self_signed = generate_self_signed_ed25519_cert("st02-self.test").expect("self cert");
        let self_pin = CertSha256(self_signed.cert_sha256);

        for (mode_label, is_own_cert) in [("own_cert", true), ("pinned_self_signed", false)] {
            for scenario in [
                AlpnScenario::ZeroPrivkeyMitmHttp11,
                AlpnScenario::ZeroPrivkeyMitmNoAlpn,
                AlpnScenario::ValidKeyWrongAlpnHttp11,
            ] {
                let mut rng = rand::rngs::OsRng;
                let server_pub = StealthPrivateKey::generate(&mut rng)
                    .unwrap()
                    .public_key()
                    .unwrap();
                let short_id = ShortId::generate(&mut rng);
                let (client_io, server_io) = tokio::io::duplex(65_536);

                let srv_cert = if is_own_cert {
                    leaf_cert.clone()
                } else {
                    self_signed.cert_der.clone()
                };
                let srv_ca = ca_cert.clone();
                let srv_signing_key = if is_own_cert {
                    test_signing_key(&leaf_key)
                } else {
                    test_signing_key(&self_signed.key_der)
                };

                let srv = tokio::spawn(async move {
                    let mut s = server_io;
                    let out = read_client_hello_from_stream(&mut s).await.expect("ch");
                    let ch = out.parsed.expect("parsed ch");

                    let cli_x25519 = ch
                        .key_shares
                        .iter()
                        .find(|(g, _)| *g == client_hello::GROUP_X25519)
                        .map(|(_, k)| k.clone())
                        .expect("x25519");
                    let srv_eph =
                        aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                            .unwrap();
                    let srv_eph_pub = srv_eph.compute_public_key().unwrap();
                    let ss = aws_lc_rs::agreement::agree(
                        &srv_eph,
                        aws_lc_rs::agreement::UnparsedPublicKey::new(
                            &aws_lc_rs::agreement::X25519,
                            &cli_x25519,
                        ),
                        (),
                        |k| Ok(k.to_vec()),
                    )
                    .unwrap();

                    let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                    let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
                    sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 32]);
                    sh_exts.extend_from_slice(srv_eph_pub.as_ref());
                    let mut sh_body = vec![0x03, 0x03];
                    sh_body.extend_from_slice(&[0x66_u8; 32]);
                    sh_body.push(32);
                    sh_body.extend_from_slice(&ch.session_id);
                    sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                    sh_body.push(0x00);
                    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                    sh_body.extend_from_slice(&sh_exts);
                    let sh_hs = wrap_hs_msg(0x02, &sh_body);

                    let mut tr = key_schedule::Transcript::new(suite);
                    tr.update(&ch.handshake_msg);
                    tr.update(&sh_hs);
                    let hs_secrets =
                        key_schedule::HandshakeSecrets::derive(suite, &ss, &tr.current_hash())
                            .unwrap();

                    let mut io = record::HandshakeIo::new(s, out.trailing_wire);
                    io.set_write_cipher(
                        record::RecordCipher::from_secret(
                            suite,
                            hs_secrets.server_hs_secret.clone(),
                        )
                        .unwrap(),
                    );
                    io.set_read_cipher(
                        record::RecordCipher::from_secret(
                            suite,
                            hs_secrets.client_hs_secret.clone(),
                        )
                        .unwrap(),
                    );

                    // EncryptedExtensions with ALPN="http/1.1" or omitted ALPN
                    let ee = match scenario {
                        AlpnScenario::ZeroPrivkeyMitmNoAlpn => wrap_hs_msg(0x08, &[0x00, 0x00]),
                        AlpnScenario::ZeroPrivkeyMitmHttp11
                        | AlpnScenario::ValidKeyWrongAlpnHttp11 => {
                            let mut ee_ext = vec![0x00, 0x10, 0x00, 11, 0x00, 9, 8];
                            ee_ext.extend_from_slice(b"http/1.1");
                            let mut ee_body = (ee_ext.len() as u16).to_be_bytes().to_vec();
                            ee_body.extend_from_slice(&ee_ext);
                            wrap_hs_msg(0x08, &ee_body)
                        }
                    };
                    tr.update(&ee);

                    let cert_msg = if is_own_cert {
                        wrap_hs_msg(
                            0x0b,
                            &build_certificate_body(&[srv_cert.as_ref(), srv_ca.as_ref()]),
                        )
                    } else {
                        wrap_hs_msg(0x0b, &build_certificate_body(&[srv_cert.as_ref()]))
                    };
                    tr.update(&cert_msg);

                    let cv_input =
                        key_schedule::server_certificate_verify_message(&tr.current_hash());
                    let scheme = if is_own_cert {
                        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
                    } else {
                        rustls::SignatureScheme::ED25519
                    };
                    let mut sig = srv_signing_key
                        .choose_scheme(&[scheme])
                        .unwrap()
                        .sign(&cv_input)
                        .unwrap();
                    if !matches!(scenario, AlpnScenario::ValidKeyWrongAlpnHttp11) {
                        // Zero-private-key MITM cannot produce a valid CertificateVerify signature.
                        let last = sig.len() - 1;
                        sig[last] ^= 0xff;
                    }
                    let mut cv_body = u16::from(scheme).to_be_bytes().to_vec();
                    cv_body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
                    cv_body.extend_from_slice(&sig);
                    let cv_msg = wrap_hs_msg(0x0f, &cv_body);
                    tr.update(&cv_msg);

                    let sf_vd = key_schedule::compute_finished_verify_data(
                        suite,
                        &hs_secrets.server_hs_secret,
                        &tr.current_hash(),
                    )
                    .unwrap();
                    let sf_msg = wrap_hs_msg(0x14, &sf_vd);
                    tr.update(&sf_msg);

                    let mut flight = Vec::new();
                    flight.extend_from_slice(&ee);
                    flight.extend_from_slice(&cert_msg);
                    flight.extend_from_slice(&cv_msg);
                    flight.extend_from_slice(&sf_msg);
                    let enc = io
                        .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                        .unwrap();
                    let mut wire =
                        record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                            record::CT_HANDSHAKE,
                            &sh_hs,
                        );
                    wire.extend_from_slice(&enc);
                    io.write_raw_all(&wire).await.unwrap();

                    io.read_record()
                        .await
                        .expect_err("client must abort with encrypted fatal alert")
                        .to_string()
                });

                let cfg = StealthClientConfig {
                    profile: FingerprintProfile::Chrome,
                    sni: if is_own_cert {
                        "st02.test".to_owned()
                    } else {
                        "st02-self.test".to_owned()
                    },
                    server_public_key: server_pub,
                    short_id,
                    verify_mode: if is_own_cert {
                        CertVerifyMode::OwnCert {
                            pinned_cert_sha256: vec![leaf_pin],
                            spider_path: "/".to_owned(),
                            custom_roots: Some(vec![ca_cert.clone()]),
                        }
                    } else {
                        CertVerifyMode::PinnedSelfSigned {
                            pinned_cert_sha256: vec![self_pin],
                        }
                    },
                    unix_now: Some(1_800_000_000),
                };

                let err = connect_stealth_tls(client_io, &cfg)
                    .await
                    .err()
                    .expect("handshake must fail");
                let srv_alert = srv.await.expect("srv join");

                match scenario {
                    AlpnScenario::ZeroPrivkeyMitmHttp11 | AlpnScenario::ZeroPrivkeyMitmNoAlpn => {
                        assert!(
                            srv_alert.contains("(51)"),
                            "{mode_label}: zero-privkey MITM must hit DecryptError(51) BEFORE ALPN check, got {srv_alert} (client err={err})"
                        );
                        assert!(
                            !srv_alert.contains("(120)"),
                            "{mode_label}: zero-privkey MITM must NEVER observe NoApplicationProtocol(120)"
                        );
                    }
                    AlpnScenario::ValidKeyWrongAlpnHttp11 => {
                        assert!(
                            srv_alert.contains("(120)"),
                            "{mode_label}: valid-key non-h2 ALPN must still fail closed with NoApplicationProtocol(120) after CV+SF, got {srv_alert}"
                        );
                        assert!(matches!(err, StealthError::Protocol(_)));
                    }
                }
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn st03_certificate_verify_alert_mapping_and_offered_sig_algs_enforcement() {
        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("ST03 CA");
        let (p256_leaf, p256_key, p256_pin, _) =
            test_generate_ecdsa_p256_leaf_signed_by_ca("ST03 CA", &ca_kp, "st03.test", 31);
        let ed_cert = generate_self_signed_ed25519_cert("st03-ed.test").expect("ed cert");
        let transcript_hash = [0x2a_u8; 32];

        // 1. Direct verifier alert mapping:
        //    - Key/algorithm mismatch (P-256 cert + RSA_PSS_SHA256 / ECDSA_P384) -> IllegalParameter(47)
        for mismatched_scheme in [0x0804_u16, 0x0503_u16, 0x0807_u16] {
            let (alert, _) = verifier::verify_certificate_verify_with_alert(
                &p256_leaf,
                mismatched_scheme,
                &[0x01_u8; 64],
                &transcript_hash,
            )
            .expect_err("key/scheme mismatch must fail");
            assert_eq!(
                alert,
                record::TlsAlert::IllegalParameter,
                "scheme 0x{mismatched_scheme:04x} on P-256 leaf must emit IllegalParameter(47)"
            );
        }
        //    - Matching algorithm + forged signature -> DecryptError(51)
        let (bad_sig_alert, _) = verifier::verify_certificate_verify_with_alert(
            &p256_leaf,
            0x0403,
            &[0x01_u8; 64],
            &transcript_hash,
        )
        .expect_err("forged P-256 signature must fail");
        assert_eq!(bad_sig_alert, record::TlsAlert::DecryptError);

        // 2. Offered signature_algorithms enforcement (RFC 8446 §4.4.3):
        let mut rng = rand::rngs::OsRng;
        let chrome_ch = parse_client_hello_handshake(
            &build_client_hello(
                &mut rng,
                FingerprintProfile::Chrome,
                "st03.test",
                None,
                true,
            )
            .unwrap()
            .handshake_msg,
        )
        .unwrap();
        let firefox_ch = parse_client_hello_handshake(
            &build_client_hello(
                &mut rng,
                FingerprintProfile::Firefox,
                "st03.test",
                None,
                true,
            )
            .unwrap()
            .handshake_msg,
        )
        .unwrap();

        // Chrome omits P-521 (0x0603) and Ed25519 (0x0807) when override is false.
        for unoffered in [0x0603_u16, 0x0807_u16] {
            let (alert, _) = verifier::verify_certificate_verify_for_offered_with_alert(
                &ed_cert.cert_der,
                unoffered,
                &[0x00_u8; 64],
                &transcript_hash,
                &chrome_ch.signature_algorithms,
                false,
            )
            .expect_err("unoffered Chrome scheme must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }
        // Firefox omits ML-DSA (0x0904..=0x0906) and Ed25519 (0x0807) when override is false.
        for unoffered in [0x0904_u16, 0x0905_u16, 0x0906_u16, 0x0807_u16] {
            let (alert, _) = verifier::verify_certificate_verify_for_offered_with_alert(
                &ed_cert.cert_der,
                unoffered,
                &[0x00_u8; 64],
                &transcript_hash,
                &firefox_ch.signature_algorithms,
                false,
            )
            .expect_err("unoffered Firefox scheme must fail");
            assert_eq!(alert, record::TlsAlert::IllegalParameter);
        }
        // Ed25519 override (for Reality / PinnedSelfSigned StealthServer) still permits valid Ed25519.
        let ed_signer = test_signing_key(&ed_cert.key_der)
            .choose_scheme(&[rustls::SignatureScheme::ED25519])
            .unwrap();
        let ed_sig = ed_signer
            .sign(&key_schedule::server_certificate_verify_message(
                &transcript_hash,
            ))
            .unwrap();
        verifier::verify_certificate_verify_for_offered_with_alert(
            &ed_cert.cert_der,
            0x0807,
            &ed_sig,
            &transcript_hash,
            &chrome_ch.signature_algorithms,
            true,
        )
        .expect("Ed25519 override must accept valid signature for stealth server");

        // 3. End-to-end wire check: both connect_stealth_tls (OwnCert) and
        //    verify_server_handshake_identity emit IllegalParameter(47) when server
        //    presents a P-256 cert with RSA_PSS_SHA256 (0x0804) or unoffered P-521 (0x0603).
        for (scheme_u16, use_verifier_path) in
            [(0x0804_u16, false), (0x0804_u16, true), (0x0603_u16, true)]
        {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let leaf_c = p256_leaf.clone();
            let ca_c = ca_cert.clone();
            let _ = &p256_key;
            let srv = tokio::spawn(async move {
                let mut s = server_io;
                let out = read_client_hello_from_stream(&mut s).await.expect("ch");
                let ch = out.parsed.expect("parsed ch");
                let cli_x25519 = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .map(|(_, k)| k.clone())
                    .expect("x25519");
                let srv_eph =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_eph_pub = srv_eph.compute_public_key().unwrap();
                let ss = aws_lc_rs::agreement::agree(
                    &srv_eph,
                    aws_lc_rs::agreement::UnparsedPublicKey::new(
                        &aws_lc_rs::agreement::X25519,
                        &cli_x25519,
                    ),
                    (),
                    |k| Ok(k.to_vec()),
                )
                .unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
                sh_exts.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 32]);
                sh_exts.extend_from_slice(srv_eph_pub.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x77_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_secrets =
                    key_schedule::HandshakeSecrets::derive(suite, &ss, &tr.current_hash()).unwrap();
                let mut io = record::HandshakeIo::new(s, out.trailing_wire);
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())
                        .unwrap(),
                );
                let ee = vec![
                    0x08, 0, 0, 11, 0, 9, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
                ];
                let cert_msg = wrap_hs_msg(
                    0x0b,
                    &build_certificate_body(&[leaf_c.as_ref(), ca_c.as_ref()]),
                );
                let mut cv_body = scheme_u16.to_be_bytes().to_vec();
                cv_body.extend_from_slice(&64_u16.to_be_bytes());
                cv_body.extend_from_slice(&[0xaa_u8; 64]);
                let cv_msg = wrap_hs_msg(0x0f, &cv_body);

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();
                io.read_record()
                    .await
                    .expect_err("client must send fatal alert")
                    .to_string()
            });

            if use_verifier_path {
                let policy = FallbackAuthPolicy {
                    custom_roots: Some(vec![ca_cert.clone()]),
                    pinned_cert_sha256: vec![p256_pin],
                    unix_now: Some(1_800_000_000),
                };
                let (outcome, tail) = handshake_client::verify_server_handshake_identity(
                    client_io,
                    "st03.test",
                    tokio::time::Instant::now(),
                    &policy,
                )
                .await;
                assert!(matches!(
                    outcome,
                    FallbackIdentityOutcome::Unverified { .. }
                ));
                assert!(tail.is_none());
            } else {
                let server_pub = StealthPrivateKey::generate(&mut rng)
                    .unwrap()
                    .public_key()
                    .unwrap();
                let cfg = StealthClientConfig {
                    profile: FingerprintProfile::Chrome,
                    sni: "st03.test".to_owned(),
                    server_public_key: server_pub,
                    short_id: ShortId::generate(&mut rng),
                    verify_mode: CertVerifyMode::OwnCert {
                        pinned_cert_sha256: vec![p256_pin],
                        spider_path: "/".to_owned(),
                        custom_roots: Some(vec![ca_cert.clone()]),
                    },
                    unix_now: Some(1_800_000_000),
                };
                assert!(connect_stealth_tls(client_io, &cfg).await.is_err());
            }
            let srv_alert = srv.await.expect("srv join");
            assert!(
                srv_alert.contains("(47)"),
                "scheme=0x{scheme_u16:04x} verifier={use_verifier_path}: expected IllegalParameter(47), got {srv_alert}"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::too_many_lines)]
    async fn st04_cancelled_write_future_does_not_strand_key_update_or_fatal_alert() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        // Part A: Cancelling a pending flush future must NOT block subsequent
        // reciprocal KeyUpdate(0) replies from draining on the read path.
        {
            let peer_to_ours = Zeroizing::new(vec![0x91_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0x92_u8; 32]);
            let (ctrl, mock_io) = SingleWriteWakerController::new(0);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();

            let stealth = record::HandshakeIo::new(mock_io, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let (mut rd, mut wr) = tokio::io::split(stealth);

            // Queue one encrypted record into wire_write_buf (write_budget == 0), then park
            // a flush future and deterministically cancel/drop it while keeping the stream alive.
            wr.write_all(b"buffered-before-cancel").await.unwrap();
            let prev_writes = ctrl.write_pending_count();
            let flush_fut = wr.flush();
            tokio::pin!(flush_fut);
            let parked = tokio::select! {
                biased;
                res = &mut flush_fut => panic!("flush unexpectedly finished with budget 0: {res:?}"),
                () = ctrl.wait_write_pending_above(prev_writes) => true,
            };
            assert!(parked);
            // Dropping `flush_fut` here simulates an external timeout/select cancellation
            // leaving behind a stale `pending_write_waker`.

            // Socket becomes writable; write half is NEVER polled again.
            ctrl.set_write_budget(usize::MAX);

            // Send 6 consecutive KeyUpdate(1) + app data records (> MAX_PENDING_KEY_UPDATES = 4).
            let mut inbound = Vec::new();
            for idx in 0..6_u8 {
                let ku = peer_write
                    .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
                    .unwrap();
                peer_write.update_keys().unwrap();
                let data = peer_write
                    .encrypt_record(record::CT_APPLICATION_DATA, &[b'k', idx], 0)
                    .unwrap();
                inbound.extend_from_slice(&ku);
                inbound.extend_from_slice(&data);
            }
            ctrl.push_inbound(&inbound);

            let mut received = [0_u8; 12];
            tokio::time::timeout(Duration::from_secs(3), rd.read_exact(&mut received))
                .await
                .expect("read after cancelled write must not stall")
                .expect("6 KeyUpdates must drain cleanly without tripping backpressure cap");
            assert_eq!(&received, b"k\x00k\x01k\x02k\x03k\x04k\x05");

            let recs = decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read);
            assert_eq!(recs.len(), 7);
            assert_eq!(
                recs[0],
                (
                    record::CT_APPLICATION_DATA,
                    b"buffered-before-cancel".to_vec()
                )
            );
            for rec in &recs[1..] {
                assert_eq!(rec, &(record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0]));
            }
        }

        // Part B: Cancelling a pending write future must NOT prevent a subsequent
        // read-side fatal alert from draining non-blockingly onto the wire.
        {
            let peer_to_ours = Zeroizing::new(vec![0x93_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0x94_u8; 32]);
            let (ctrl, mock_io) = SingleWriteWakerController::new(0);
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();

            let stealth = record::HandshakeIo::new(mock_io, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let (mut rd, mut wr) = tokio::io::split(stealth);

            wr.write_all(b"pre-alert").await.unwrap();
            let prev_writes = ctrl.write_pending_count();
            let flush_fut = wr.flush();
            tokio::pin!(flush_fut);
            let parked = tokio::select! {
                biased;
                res = &mut flush_fut => panic!("flush unexpectedly finished: {res:?}"),
                () = ctrl.wait_write_pending_above(prev_writes) => true,
            };
            assert!(parked);
            // Cancelled flush leaves stale pending_write_waker; socket becomes writable.
            ctrl.set_write_budget(usize::MAX);

            // Push invalid legacy_record_version (0x0304) to trigger fatal ProtocolVersion(70).
            ctrl.push_inbound(&[record::CT_APPLICATION_DATA, 0x03, 0x04, 0x00, 0x10]);
            let mut buf = [0_u8; 16];
            let err = rd
                .read(&mut buf)
                .await
                .expect_err("bad record version must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);

            let recs = decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read);
            assert_eq!(
                recs,
                vec![
                    (record::CT_APPLICATION_DATA, b"pre-alert".to_vec()),
                    (
                        record::CT_ALERT,
                        vec![2, record::TlsAlert::ProtocolVersion as u8]
                    ),
                ],
                "fatal alert must drain immediately onto the wire even after a cancelled write future"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn st05_parse_client_hello_handshake_strict_version_compression_dups_and_sni() {
        let make_ch = |ver: [u8; 2], comp: &[u8], exts: &[u8]| -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&ver);
            b.extend_from_slice(&[0x11_u8; 32]);
            b.push(32);
            b.extend_from_slice(&[0x22_u8; 32]);
            b.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
            b.push(comp.len() as u8);
            b.extend_from_slice(comp);
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(exts);
            wrap_hs_msg(0x01, &b)
        };
        let wrap_tls_rec = |hs: &[u8]| -> Vec<u8> {
            let mut w = vec![0x16, 0x03, 0x01];
            w.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            w.extend_from_slice(hs);
            w
        };
        let encode_sni_ext_raw = |host: &[u8]| -> Vec<u8> {
            let mut entry = vec![0x00];
            entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
            entry.extend_from_slice(host);
            let mut body = (entry.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&entry);
            encode_tls_ext_tlv(client_hello::EXT_SERVER_NAME, &body)
        };

        let valid_sni = encode_sni_ext_raw(b"ok.example");
        let valid_sv =
            encode_tls_ext_tlv(client_hello::EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
        let mut base_exts = Vec::new();
        base_exts.extend_from_slice(&valid_sni);
        base_exts.extend_from_slice(&valid_sv);

        // Baseline valid TLS 1.3 ClientHello parses cleanly.
        let ok_ch = make_ch([0x03, 0x03], &[0x00], &base_exts);
        let parsed_ok = parse_client_hello_handshake(&ok_ch).expect("valid baseline");
        assert_eq!(parsed_ok.sni.as_deref(), Some("ok.example"));

        // 1. legacy_version != 0x0303 -> None (and FallbackNow on wire, while
        //    extract_tls_client_hello_sni still extracts SNI for TLS 1.0/1.1 probes).
        for bad_ver in [[0x03, 0x01], [0x03, 0x02], [0x03, 0x04]] {
            let ch = make_ch(bad_ver, &[0x00], &base_exts);
            assert!(parse_client_hello_handshake(&ch).is_none());
            let wire = wrap_tls_rec(&ch);
            assert!(matches!(
                try_parse_wire_client_hello(&wire),
                ClientHelloReadStatus::FallbackNow
            ));
            if bad_ver[1] <= 0x03 {
                assert_eq!(
                    extract_tls_client_hello_sni(&wire).as_deref(),
                    Some("ok.example")
                );
            }
        }

        // 2. compression_methods != [0x00] -> None / FallbackNow.
        for bad_comp in [&[0x01][..], &[0x00, 0x01][..], &[0x00, 0x00][..]] {
            let ch = make_ch([0x03, 0x03], bad_comp, &base_exts);
            assert!(parse_client_hello_handshake(&ch).is_none());
            assert!(matches!(
                try_parse_wire_client_hello(&wrap_tls_rec(&ch)),
                ClientHelloReadStatus::FallbackNow
            ));
        }

        // 3. Duplicate extension types (RFC 8446 §4.2) -> None / FallbackNow.
        let mut dup_sni = valid_sni.clone();
        dup_sni.extend_from_slice(&encode_sni_ext_raw(b"evil.example"));
        assert!(parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &dup_sni)).is_none());

        let mut dup_sv = valid_sv.clone();
        dup_sv.extend_from_slice(&valid_sv);
        assert!(parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &dup_sv)).is_none());

        let alpn_ext = encode_tls_ext_tlv(client_hello::EXT_ALPN, &[0x00, 0x03, 0x02, b'h', b'2']);
        let mut dup_alpn = alpn_ext.clone();
        dup_alpn.extend_from_slice(&alpn_ext);
        assert!(parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &dup_alpn)).is_none());

        // 4. Empty SNI list_len == 0 -> None.
        let empty_sni_list = encode_tls_ext_tlv(client_hello::EXT_SERVER_NAME, &[0x00, 0x00]);
        assert!(
            parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &empty_sni_list))
                .is_none()
        );

        // 5. Empty HostName (name_len == 0) -> None.
        let empty_hostname = encode_sni_ext_raw(b"");
        assert!(
            parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &empty_hostname))
                .is_none()
        );

        // 6. Malformed/truncated trailing SNI entry after a valid host_name -> None.
        let mut sni_bad_tail = vec![0x00, 12]; // list_len = 12 (9B valid entry + 3B truncated tail)
        sni_bad_tail.extend_from_slice(&[0x00, 0x00, 6]);
        sni_bad_tail.extend_from_slice(b"a.test");
        sni_bad_tail.extend_from_slice(&[0x01, 0x00, 0x05]); // claims 5 bytes, 0 present
        let ext_bad_tail = encode_tls_ext_tlv(client_hello::EXT_SERVER_NAME, &sni_bad_tail);
        assert!(
            parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &ext_bad_tail)).is_none()
        );

        // 7. Duplicate host_name (name_type == 0x00) inside same SNI extension -> None.
        let mut sni_dup_host = vec![0x00, 18];
        sni_dup_host.extend_from_slice(&[0x00, 0x00, 6]);
        sni_dup_host.extend_from_slice(b"a.test");
        sni_dup_host.extend_from_slice(&[0x00, 0x00, 6]);
        sni_dup_host.extend_from_slice(b"b.test");
        let ext_dup_host = encode_tls_ext_tlv(client_hello::EXT_SERVER_NAME, &sni_dup_host);
        assert!(
            parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &ext_dup_host)).is_none()
        );

        // 8. Valid host_name followed by well-formed distinct unknown name_type -> Ok.
        let mut sni_good_tail = vec![0x00, 13];
        sni_good_tail.extend_from_slice(&[0x00, 0x00, 6]);
        sni_good_tail.extend_from_slice(b"a.test");
        sni_good_tail.extend_from_slice(&[0x01, 0x00, 0x01, 0x42]);
        let ext_good_tail = encode_tls_ext_tlv(client_hello::EXT_SERVER_NAME, &sni_good_tail);
        let parsed_tail =
            parse_client_hello_handshake(&make_ch([0x03, 0x03], &[0x00], &ext_good_tail))
                .expect("valid distinct trailing SNI entry must parse");
        assert_eq!(parsed_tail.sni.as_deref(), Some("a.test"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn st07_handshake_reader_fragmentation_does_not_reset_useless_records_and_allows_legit_mss()
     {
        // Case 1: Interleaving 1-byte CT_HANDSHAKE fragments with CCS must NOT reset
        // useless_records; peer aborts with UnexpectedMessage(10) past MAX_USELESS_RECORDS (32).
        {
            let (mut peer, local) = tokio::io::duplex(65_536);
            let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
            let mut reader = handshake_client::HandshakeMessageReader::new();
            // Header declares 100-byte handshake message; trickle 1B fragments interleaved with CCS.
            let msg = wrap_hs_msg(0x0b, &[0x55_u8; 100]);
            for &byte in msg.iter().take(4) {
                peer.write_all(&[record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x01, byte])
                    .await
                    .unwrap();
                for _ in 0..10 {
                    peer.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
                }
            }
            peer.flush().await.unwrap();
            let err = reader
                .read_message(&mut io)
                .await
                .expect_err("interleaved 1B fragments + CCS must hit MAX_USELESS_RECORDS");
            assert!(matches!(err, StealthError::Protocol(_)));
            let mut alert = [0_u8; 7];
            peer.read_exact(&mut alert).await.unwrap();
            assert_eq!(
                alert,
                [
                    record::CT_ALERT,
                    0x03,
                    0x03,
                    0x00,
                    0x02,
                    2,
                    record::TlsAlert::UnexpectedMessage as u8
                ]
            );
        }

        // Case 2: Non-tiny (64-byte) incomplete CT_HANDSHAKE fragments ALSO must NOT reset
        // useless_records: 17 CCS + 64B incomplete fragment + 16 CCS = 33 useless -> abort(10).
        {
            let (mut peer, local) = tokio::io::duplex(65_536);
            let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
            let mut reader = handshake_client::HandshakeMessageReader::new();
            let msg = wrap_hs_msg(0x0b, &[0x66_u8; 200]);
            for _ in 0..17 {
                peer.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
            }
            let mut rec = vec![record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 64];
            rec.extend_from_slice(&msg[..64]);
            peer.write_all(&rec).await.unwrap();
            for _ in 0..16 {
                peer.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
            }
            peer.flush().await.unwrap();
            assert!(reader.read_message(&mut io).await.is_err());
            let mut alert = [0_u8; 7];
            peer.read_exact(&mut alert).await.unwrap();
            assert_eq!(alert[6], record::TlsAlert::UnexpectedMessage as u8);
        }

        // Case 3: Pure 1-byte CT_HANDSHAKE trickle (0 CCS) hits MAX_USELESS_RECORDS at 33rd record.
        {
            let (mut peer, local) = tokio::io::duplex(65_536);
            let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
            let mut reader = handshake_client::HandshakeMessageReader::new();
            let msg = wrap_hs_msg(0x0b, &[0x77_u8; 100]);
            for &byte in msg.iter().take(record::MAX_USELESS_RECORDS + 1) {
                peer.write_all(&[record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x01, byte])
                    .await
                    .unwrap();
            }
            peer.flush().await.unwrap();
            assert!(reader.read_message(&mut io).await.is_err());
            let mut alert = [0_u8; 7];
            peer.read_exact(&mut alert).await.unwrap();
            assert_eq!(alert[6], record::TlsAlert::UnexpectedMessage as u8);
        }

        // Case 4: Legitimate large handshake message split across ~55 MSS-sized (1300B)
        // records ending in a small 12B tail succeeds cleanly and resets useless_records.
        {
            let (mut peer, local) = tokio::io::duplex(256 * 1024);
            let mut io = record::HandshakeIo::new(local, bytes::BytesMut::new());
            let mut reader = handshake_client::HandshakeMessageReader::new();
            let body = vec![0x88_u8; 55 * 1300 + 8];
            let msg = wrap_hs_msg(0x0b, &body);
            // Leading 20 CCS + 56 MSS fragments (ending in a 12-byte tail) must succeed,
            // and completion resets useless_records so 20 more CCS before the next message also pass.
            let msg_clone = msg.clone();
            let writer = tokio::spawn(async move {
                for _ in 0..20 {
                    peer.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
                }
                for chunk in msg_clone.chunks(1300) {
                    let mut rec = vec![record::CT_HANDSHAKE, 0x03, 0x03];
                    rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    rec.extend_from_slice(chunk);
                    peer.write_all(&rec).await.unwrap();
                }
                for _ in 0..20 {
                    peer.write_all(&record::FAKE_CCS_RECORD).await.unwrap();
                }
                let next_msg = wrap_hs_msg(0x14, &[0x99_u8; 32]);
                let mut rec = vec![record::CT_HANDSHAKE, 0x03, 0x03];
                rec.extend_from_slice(&(next_msg.len() as u16).to_be_bytes());
                rec.extend_from_slice(&next_msg);
                peer.write_all(&rec).await.unwrap();
                peer.flush().await.unwrap();
            });
            let (ty1, raw1) = reader
                .read_message(&mut io)
                .await
                .expect("56 MSS fragments must assemble cleanly");
            assert_eq!(ty1, 0x0b);
            assert_eq!(raw1, msg);
            let (ty2, raw2) = reader
                .read_message(&mut io)
                .await
                .expect("completion must reset useless_records for next message");
            assert_eq!(ty2, 0x14);
            assert_eq!(raw2.len(), 36);
            writer.await.expect("writer join");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::too_many_lines)]
    async fn c2_st_01_cancelled_write_future_after_read_key_update_preserves_reader_write_waker() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        // Exercise all three AsyncWrite entrypoints (`write_all`, `flush`, `shutdown`)
        // cancelling AFTER `rd` already queued `KeyUpdate(0)` under backpressure and
        // parked its read-side write-readiness waker on a single-waker transport.
        for mode in ["write", "flush", "shutdown"] {
            let peer_to_ours = Zeroizing::new(vec![0xa1_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xa2_u8; 32]);
            let (ctrl, mock_io) = SingleWriteWakerController::new(0);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();

            let stealth = record::HandshakeIo::new(mock_io, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let (mut rd, mut wr) = tokio::io::split(stealth);

            // Peer sends KeyUpdate(1) and pauses sending further data until KeyUpdate(0) arrives.
            let ku1 = peer_write
                .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 1, 1], 0)
                .unwrap();
            peer_write.update_keys().unwrap();
            ctrl.push_inbound(&ku1);

            let rd_task = tokio::spawn(async move {
                let mut buf = [0_u8; 16];
                let n = rd.read(&mut buf).await.expect("rd read after key update");
                buf[..n].to_vec()
            });

            // Wait deterministically until `rd` processed KeyUpdate(1), queued KeyUpdate(0),
            // and hit Poll::Pending on `stream`'s single write-readiness waker.
            tokio::time::timeout(Duration::from_secs(3), ctrl.wait_write_pending_above(0))
                .await
                .expect("rd must park on write readiness for queued KeyUpdate(0)");

            // Now a concurrent writer task polls write/flush/shutdown under zero write budget
            // and is cancelled/dropped before the socket becomes writable.
            let prev_writes = ctrl.write_pending_count();
            match mode {
                "write" => {
                    let fut = wr.write_all(b"cancelled-write");
                    tokio::pin!(fut);
                    let parked = tokio::select! {
                        biased;
                        res = &mut fut => panic!("write unexpectedly completed with budget 0: {res:?}"),
                        () = ctrl.wait_write_pending_above(prev_writes) => true,
                    };
                    assert!(parked);
                }
                "flush" => {
                    let fut = wr.flush();
                    tokio::pin!(fut);
                    let parked = tokio::select! {
                        biased;
                        res = &mut fut => panic!("flush unexpectedly completed with budget 0: {res:?}"),
                        () = ctrl.wait_write_pending_above(prev_writes) => true,
                    };
                    assert!(parked);
                }
                "shutdown" => {
                    let fut = wr.shutdown();
                    tokio::pin!(fut);
                    let parked = tokio::select! {
                        biased;
                        res = &mut fut => panic!("shutdown unexpectedly completed with budget 0: {res:?}"),
                        () = ctrl.wait_write_pending_above(prev_writes) => true,
                    };
                    assert!(parked);
                }
                _ => unreachable!(),
            }
            // Write future was dropped above and `wr` is NEVER polled again.
            // Unblock ONLY the single write_waker slot (never read_waker).
            ctrl.unblock_writes_only(usize::MAX);

            // Reader's preserved DualWaker must wake `rd_task`, which drains KeyUpdate(0).
            tokio::time::timeout(Duration::from_secs(3), ctrl.wait_written_nonempty())
                .await
                .unwrap_or_else(|_| {
                    panic!("mode={mode}: cancelled writer stranded reader's queued KeyUpdate(0)")
                });

            let recs = decrypt_all_wire_records(&ctrl.take_written(), &mut peer_read);
            assert_eq!(
                recs,
                vec![(record::CT_HANDSHAKE, vec![24, 0, 0, 1, 0])],
                "mode={mode}: expected reciprocal KeyUpdate(0) to drain onto wire"
            );

            // Peer now sends application data under the rotated key; rd must receive it cleanly.
            let app = peer_write
                .encrypt_record(record::CT_APPLICATION_DATA, b"after-ku", 0)
                .unwrap();
            ctrl.push_inbound(&app);
            let got = tokio::time::timeout(Duration::from_secs(3), rd_task)
                .await
                .expect("rd_task join timeout")
                .expect("rd_task join");
            assert_eq!(got.as_slice(), b"after-ku", "mode={mode}");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c2_st_02_half_closed_stream_latches_fatal_read_errors_on_repoll() {
        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        for case in [
            "post_hs_ccs",
            "unexpected_outer_handshake",
            "malformed_key_update",
        ] {
            let peer_to_ours = Zeroizing::new(vec![0xb1_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xb2_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();

            let mut stream = record::HandshakeIo::new(raw_ours, bytes::BytesMut::new())
                .into_stream(
                    record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                    record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                    b"h2".to_vec(),
                    Zeroizing::new(vec![0_u8; 32]),
                    suite,
                );

            // Half-close local write side (RFC 8446 §6.1: sets close_notify_sent = true
            // while inbound read side remains open).
            stream.shutdown().await.expect("local half-close shutdown");

            // Consume the single close_notify alert from peer side.
            let mut hdr = [0_u8; 5];
            raw_peer
                .read_exact(&mut hdr)
                .await
                .expect("close_notify hdr");
            let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            let mut body = vec![0_u8; len];
            raw_peer
                .read_exact(&mut body)
                .await
                .expect("close_notify body");
            let (ct, pt) = peer_read
                .decrypt_record(hdr, &mut body)
                .expect("decrypt close_notify");
            assert_eq!(ct, record::CT_ALERT);
            assert_eq!(pt, vec![1, 0]);

            // Send an illegal record that `poll_read` consumes via `split_to` followed by
            // a valid encrypted application_data record with synchronized sequence numbers.
            match case {
                "post_hs_ccs" => {
                    raw_peer
                        .write_all(&record::FAKE_CCS_RECORD)
                        .await
                        .expect("write ccs");
                }
                "unexpected_outer_handshake" => {
                    raw_peer
                        .write_all(&[record::CT_HANDSHAKE, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4])
                        .await
                        .expect("write outer handshake");
                }
                "malformed_key_update" => {
                    // KeyUpdate with body length 2 (RFC 8446 requires length 1) -> DecodeError.
                    let bad_ku = peer_write
                        .encrypt_record(record::CT_HANDSHAKE, &[24, 0, 0, 2, 0, 0], 0)
                        .unwrap();
                    raw_peer.write_all(&bad_ku).await.expect("write bad ku");
                }
                _ => unreachable!(),
            }
            let valid_app = peer_write
                .encrypt_record(record::CT_APPLICATION_DATA, b"must-never-deliver", 0)
                .unwrap();
            raw_peer
                .write_all(&valid_app)
                .await
                .expect("write trailing valid app");
            raw_peer.flush().await.expect("flush peer");

            let mut buf = [0_u8; 64];
            let err1 = stream
                .read(&mut buf)
                .await
                .expect_err("first read must reject illegal record");
            assert_eq!(err1.kind(), io::ErrorKind::InvalidData, "case={case}");

            // Re-polling `poll_read` after the fatal error MUST stay latched in aborted
            // state rather than decrypting and returning `must-never-deliver`.
            let err2 = stream
                .read(&mut buf)
                .await
                .expect_err("re-poll after fatal error must stay aborted even when half-closed");
            assert_eq!(err2.kind(), io::ErrorKind::InvalidData, "case={case}");
            assert!(
                err2.to_string().contains("fatal alert"),
                "case={case}: expected latched fatal abort error, got {err2}"
            );

            // Drop stream and verify RFC 8446 §6.1: zero extra bytes sent after close_notify.
            drop(stream);
            let mut trailing = Vec::new();
            raw_peer
                .read_to_end(&mut trailing)
                .await
                .expect("read trailing peer EOF");
            assert!(
                trailing.is_empty(),
                "case={case}: no alert may be emitted after close_notify, got {} bytes",
                trailing.len()
            );
        }
    }

    #[tokio::test]
    async fn c2_st_03_verify_fallback_identity_with_deadline_aborts_before_expired_tcp_connect() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::watch;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind live");
        let live_addr = listener.local_addr().expect("live addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let srv = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        if res.is_ok() {
                            accepted_srv.fetch_add(1, Ordering::SeqCst);
                        } else {
                            break;
                        }
                    }
                }
            }
        });

        // Reserve and immediately release a closed loopback port for multi-addr test.
        let closed_addr = {
            let tmp = TcpListener::bind("127.0.0.1:0").await.expect("bind tmp");
            tmp.local_addr().expect("tmp addr")
        };

        let expired = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(5)).await;

        // 1. Direct multi-addr helper check: already-expired deadline must emit zero
        // TCP connect SYNs to either `[live_addr]` or `[closed_addr, live_addr]`.
        let (reason1, refused1) = probe::connect_first_tcp_before_deadline(&[live_addr], expired)
            .await
            .expect_err("expired single-addr connect must fail");
        assert!(
            reason1.contains("timed out"),
            "unexpected reason: {reason1}"
        );
        assert!(!refused1);

        let (reason2, refused2) =
            probe::connect_first_tcp_before_deadline(&[closed_addr, live_addr], expired)
                .await
                .expect_err("expired multi-addr connect must fail");
        assert!(
            reason2.contains("timed out"),
            "unexpected reason: {reason2}"
        );
        assert!(!refused2);

        // 2. Public `verify_fallback_identity_with_deadline` with expired `shared_deadline`
        // and `resolved_addr = None` must fail closed before initiating any TCP connect.
        let (outcome, shaping) = verify_fallback_identity_with_deadline(
            &live_addr.to_string(),
            None,
            "localhost",
            Duration::from_secs(5),
            FallbackProbeOptions::default(),
            &FallbackAuthPolicy::default(),
            Some(expired),
        )
        .await;
        assert!(matches!(
            outcome,
            FallbackIdentityOutcome::Unverified {
                connect_refused: false,
                ..
            }
        ));
        assert!(shaping.is_none());

        // Give the listener loop a tick to process any leaked SYN before stopping.
        tokio::task::yield_now().await;
        let _ = stop_tx.send(true);
        srv.await.expect("srv join");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "expired deadline must trigger zero TCP connect attempts to live listener"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c3_blind_st_01_split_stream_wakes_parked_writer_and_clears_read_waker_on_fatal_paths()
    {
        use std::{
            future::Future,
            sync::atomic::{AtomicBool, AtomicUsize, Ordering},
            task::{Context, Poll, Wake, Waker},
        };
        use tokio::sync::watch;

        struct CountingWake(Arc<AtomicUsize>);
        impl Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;

        // Part A: Peer encrypted fatal TLS alert while WriteHalf is parked under
        // persistent write backpressure (writable == false, TCP still open) must
        // wake WriteHalf immediately to BrokenPipe and clear pending_read_write_waker.
        {
            let peer_to_ours = Zeroizing::new(vec![0xa1_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xa2_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let writable = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let gated = GatedWriteStream {
                inner: raw_ours,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
            };
            let mut peer_write =
                record::RecordCipher::from_secret(suite, peer_to_ours.clone()).unwrap();
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let (mut reader, mut writer) = tokio::io::split(stream);

            writer.write_all(b"first").await.expect("first buffered");
            let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
            let writer_task = tokio::spawn(async move {
                let mut parked_tx = Some(parked_tx);
                let res = {
                    let mut second = std::pin::pin!(writer.write_all(b"second"));
                    std::future::poll_fn(|cx| {
                        let poll = second.as_mut().poll(cx);
                        if poll.is_pending() {
                            if let Some(tx) = parked_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        poll
                    })
                    .await
                };
                (writer, res)
            });
            parked_rx.await.expect("writer parked");

            // Keep writable == false and raw_peer open; inject encrypted peer fatal alert.
            let peer_alert = peer_write
                .encrypt_record(record::CT_ALERT, &[2, 10], 0)
                .unwrap();
            raw_peer.write_all(&peer_alert).await.unwrap();

            // Poll reader with a counting waker so drain_wire_write_from_read sets
            // pending_read_write_waker before the fatal alert is decoded.
            let reader_wake_count = Arc::new(AtomicUsize::new(0));
            let reader_waker = Waker::from(Arc::new(CountingWake(Arc::clone(&reader_wake_count))));
            let mut reader_cx = Context::from_waker(&reader_waker);
            let mut rbuf = [0_u8; 8];
            let read_err = {
                let mut read_fut = std::pin::pin!(reader.read(&mut rbuf));
                match read_fut.as_mut().poll(&mut reader_cx) {
                    Poll::Ready(Err(err)) => err,
                    other => panic!("expected immediate peer fatal alert error, got {other:?}"),
                }
            };
            assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);
            assert!(
                read_err.to_string().contains("received TLS alert (10)"),
                "unexpected read error: {read_err}"
            );

            // Parked WriteHalf must wake immediately with BrokenPipe while writable == false.
            let (writer, write_res) = tokio::time::timeout(Duration::from_secs(2), writer_task)
                .await
                .expect("peer fatal alert must wake parked split writer under backpressure")
                .expect("writer join");
            let write_err = write_res.expect_err("writer must observe BrokenPipe");
            assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);

            let mut stream = reader.unsplit(writer);
            assert!(!stream.has_pending_read_write_waker_for_test());
            assert!(!stream.has_pending_write_waker_for_test());

            // Unblocking writes later must not wake the dead reader waker and still
            // flushes record 0 cleanly.
            writable.store(true, Ordering::Release);
            if let Some(w) = write_waker.lock().expect("waker lock").take() {
                w.wake();
            }
            stream.flush().await.expect("flush buffered record 0");
            assert_eq!(
                reader_wake_count.load(Ordering::SeqCst),
                0,
                "cleared pending_read_write_waker must not wake dead reader"
            );

            let mut h0 = [0_u8; 5];
            raw_peer.read_exact(&mut h0).await.unwrap();
            let l0 = usize::from(u16::from_be_bytes([h0[3], h0[4]]));
            let mut b0 = vec![0_u8; l0];
            raw_peer.read_exact(&mut b0).await.unwrap();
            let (ct0, pt0) = peer_read.decrypt_record(h0, &mut b0).unwrap();
            assert_eq!((ct0, pt0), (record::CT_APPLICATION_DATA, b"first".to_vec()));
        }

        // Part B1: send_fatal_alert_nonblocking early-return on direct
        // max_control_write_bytes cap must still wake parked WriteHalf and clear
        // pending_read_write_waker without appending an alert past the cap.
        {
            let peer_to_ours = Zeroizing::new(vec![0xa3_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xa4_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let writable = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let gated = GatedWriteStream {
                inner: raw_ours,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
            };
            let mut stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            stream.set_max_control_write_bytes_for_test(16);
            let (mut reader, mut writer) = tokio::io::split(stream);

            writer.write_all(b"first").await.expect("first buffered");
            let expected_rec0_len = 5 + b"first".len() + 1 + 16;
            let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
            let writer_task = tokio::spawn(async move {
                let mut parked_tx = Some(parked_tx);
                let res = {
                    let mut second = std::pin::pin!(writer.write_all(b"second"));
                    std::future::poll_fn(|cx| {
                        let poll = second.as_mut().poll(cx);
                        if poll.is_pending() {
                            if let Some(tx) = parked_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        poll
                    })
                    .await
                };
                (writer, res)
            });
            parked_rx.await.expect("writer parked");

            // Keep writable == false; peer triggers send_fatal_alert_nonblocking.
            raw_peer
                .write_all(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
                .await
                .unwrap();
            let mut rbuf = [0_u8; 8];
            let read_err = reader
                .read(&mut rbuf)
                .await
                .expect_err("post-handshake CCS must fail");
            assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);

            let (writer, write_res) = tokio::time::timeout(Duration::from_secs(2), writer_task)
                .await
                .expect("control-cap early return must wake parked split writer")
                .expect("writer join");
            assert_eq!(
                write_res
                    .expect_err("writer must observe BrokenPipe")
                    .kind(),
                io::ErrorKind::BrokenPipe
            );

            let stream = reader.unsplit(writer);
            assert_eq!(stream.wire_write_buf_len(), expected_rec0_len);
            assert!(!stream.has_pending_read_write_waker_for_test());
            assert!(!stream.has_pending_write_waker_for_test());
        }

        // Part B2: send_fatal_alert_nonblocking early-return when alert alone fits
        // max_control_write_bytes but proactive KeyUpdate + alert exceeds the cap.
        {
            let peer_to_ours = Zeroizing::new(vec![0xa5_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xa6_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let writable = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let gated = GatedWriteStream {
                inner: raw_ours,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
            };
            let mut stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let expected_rec0_len = 5 + b"first".len() + 1 + 16;
            // After record 0, write key budget requires a 27B KeyUpdate before any
            // 24B alert: rec0 + 24 <= rec0 + 30 < rec0 + 27 + 24.
            stream.set_write_rekey_limits_for_test(1, u64::MAX);
            stream.set_max_control_write_bytes_for_test(expected_rec0_len + 30);
            let (mut reader, mut writer) = tokio::io::split(stream);

            writer.write_all(b"first").await.expect("first buffered");
            let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
            let writer_task = tokio::spawn(async move {
                let mut parked_tx = Some(parked_tx);
                let res = {
                    let mut second = std::pin::pin!(writer.write_all(b"second"));
                    std::future::poll_fn(|cx| {
                        let poll = second.as_mut().poll(cx);
                        if poll.is_pending() {
                            if let Some(tx) = parked_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        poll
                    })
                    .await
                };
                (writer, res)
            });
            parked_rx.await.expect("writer parked");

            raw_peer
                .write_all(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
                .await
                .unwrap();
            let mut rbuf = [0_u8; 8];
            let read_err = reader
                .read(&mut rbuf)
                .await
                .expect_err("post-handshake CCS must fail");
            assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);

            let (writer, write_res) = tokio::time::timeout(Duration::from_secs(2), writer_task)
                .await
                .expect("proactive-rekey cap early return must wake parked split writer")
                .expect("writer join");
            assert_eq!(
                write_res
                    .expect_err("writer must observe BrokenPipe")
                    .kind(),
                io::ErrorKind::BrokenPipe
            );

            let stream = reader.unsplit(writer);
            assert_eq!(stream.wire_write_buf_len(), expected_rec0_len);
            assert_eq!(stream.write_cipher_usage_for_test(), (1, 6));
            assert!(!stream.has_pending_read_write_waker_for_test());
            assert!(!stream.has_pending_write_waker_for_test());
        }

        // Part C: send_fatal_alert_nonblocking early-return when close_notify_sent
        // is already true (parked poll_shutdown) must still clear stale
        // pending_read_write_waker, wake parked shutdown task, and emit only
        // close_notify (no illegal post-close_notify fatal alert).
        {
            let peer_to_ours = Zeroizing::new(vec![0xa7_u8; 32]);
            let ours_to_peer = Zeroizing::new(vec![0xa8_u8; 32]);
            let (mut raw_peer, raw_ours) = tokio::io::duplex(65_536);
            let writable = Arc::new(AtomicBool::new(false));
            let write_waker = Arc::new(Mutex::new(None));
            let gated = GatedWriteStream {
                inner: raw_ours,
                writable: Arc::clone(&writable),
                write_waker: Arc::clone(&write_waker),
            };
            let mut peer_read =
                record::RecordCipher::from_secret(suite, ours_to_peer.clone()).unwrap();
            let stream = record::HandshakeIo::new(gated, bytes::BytesMut::new()).into_stream(
                record::RecordCipher::from_secret(suite, peer_to_ours).unwrap(),
                record::RecordCipher::from_secret(suite, ours_to_peer).unwrap(),
                b"h2".to_vec(),
                Zeroizing::new(vec![0_u8; 32]),
                suite,
            );
            let (mut reader, mut writer) = tokio::io::split(stream);

            let (polls_tx, mut polls_rx) = watch::channel(0_usize);
            let shutdown_task = tokio::spawn(async move {
                let mut polls = 0_usize;
                let res = {
                    let mut shut = std::pin::pin!(writer.shutdown());
                    std::future::poll_fn(|cx| {
                        let poll = shut.as_mut().poll(cx);
                        polls += 1;
                        let _ = polls_tx.send(polls);
                        poll
                    })
                    .await
                };
                (writer, res)
            });
            polls_rx
                .wait_for(|&n| n >= 1)
                .await
                .expect("shutdown parked with close_notify queued");

            raw_peer
                .write_all(&[record::CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
                .await
                .unwrap();
            let mut rbuf = [0_u8; 8];
            let read_err = reader
                .read(&mut rbuf)
                .await
                .expect_err("post-handshake CCS must fail");
            assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);

            // Even with close_notify_sent == true and writable == false, the early-exit
            // path must wake shutdown_task so it re-polls and replaces any DualWaker.
            tokio::time::timeout(Duration::from_secs(2), polls_rx.wait_for(|&n| n >= 2))
                .await
                .expect("close_notify_sent early return must wake parked shutdown task")
                .expect("polls watch alive");

            writable.store(true, Ordering::Release);
            if let Some(w) = write_waker.lock().expect("waker lock").take() {
                w.wake();
            }
            let (writer, shut_res) = tokio::time::timeout(Duration::from_secs(2), shutdown_task)
                .await
                .expect("shutdown finishes once writable")
                .expect("shutdown join");
            shut_res.expect("shutdown must succeed cleanly");

            let stream = reader.unsplit(writer);
            assert!(!stream.has_pending_read_write_waker_for_test());
            assert!(!stream.has_pending_write_waker_for_test());

            // Peer must receive ONLY close_notify followed by EOF (zero fatal alert).
            let alert = read_and_decrypt_alert(&mut raw_peer, &mut peer_read).await;
            assert_eq!(alert, (record::CT_ALERT, vec![1, 0]));
            let mut trailing = [0_u8; 1];
            assert_eq!(
                raw_peer.read(&mut trailing).await.unwrap(),
                0,
                "no fatal alert may follow close_notify"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn c4_st_01_02_e2e_chrome_trust_anchors_fallback_spider_stage1_and_alerts() {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        type TaiAlertCase<'a> = (
            &'a str,
            FingerprintProfile,
            &'a [u8],
            &'a [u8],
            &'a [u8],
            u8,
        );

        let (ca_cert, ca_kp, _) = test_generate_ecdsa_p256_ca("TAI Decoy CA");
        let (leaf_cert, leaf_key_der, _, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "TAI Decoy CA",
            &ca_kp,
            "tai-decoy.test",
            42,
        );
        let expected_leaf_pubkey =
            extract_cert_pubkey_fingerprint(leaf_cert.as_ref()).expect("leaf pubkey");
        let (uk_leaf, _, uk_pin, _) = test_generate_ecdsa_p256_leaf_signed_by_ca(
            "TAI Decoy CA",
            &ca_kp,
            "tai-decoy.test",
            43,
        );
        assert_ne!(CertSha256::from_cert_der(leaf_cert.as_ref()), uk_pin);
        let _ = uk_leaf;

        let now_unix: u64 = 1_750_000_000;
        let valid_ee_ta = [
            0x00_u8, 0x0b, // AvailableTrustAnchorList len = 11
            0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, // ISRG PEN 44947
            0x04, 0xd6, 0x79, 0x09, 0x01, // GTS PEN 11129
        ];
        let ext_leaf_ta_empty = encode_tls_ext_tlv(client_hello::EXT_TRUST_ANCHORS, &[]);
        let alpn_h2 = [0x00_u8, 0x03, 0x02, b'h', b'2'];

        let build_ee_hs = |exts: &[(u16, &[u8])]| -> Vec<u8> {
            let mut ext_bytes = Vec::new();
            for &(ext_type, payload) in exts {
                ext_bytes.extend_from_slice(&encode_tls_ext_tlv(ext_type, payload));
            }
            let mut body = Vec::with_capacity(2 + ext_bytes.len());
            body.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext_bytes);
            wrap_hs_msg(0x08, &body)
        };

        let encode_cert_msg = |cert_body: &[u8], compressed: bool| -> Vec<u8> {
            if compressed {
                let comp_payload = encode_brotli_uncompressed(cert_body);
                let mut comp_body = Vec::new();
                comp_body.extend_from_slice(&0x0002_u16.to_be_bytes());
                comp_body.push(((cert_body.len() >> 16) & 0xff) as u8);
                comp_body.push(((cert_body.len() >> 8) & 0xff) as u8);
                comp_body.push((cert_body.len() & 0xff) as u8);
                comp_body.push(((comp_payload.len() >> 16) & 0xff) as u8);
                comp_body.push(((comp_payload.len() >> 8) & 0xff) as u8);
                comp_body.push((comp_payload.len() & 0xff) as u8);
                comp_body.extend_from_slice(&comp_payload);
                wrap_hs_msg(0x19, &comp_body)
            } else {
                wrap_hs_msg(0x0b, cert_body)
            }
        };

        let leaf_pkcs8 = leaf_key_der.secret_der().to_vec();

        // Part A: Chrome REALITY (plain + compressed) and OwnCert fallback against a TAI-enabled
        // real-CA decoy server returning valid EE AvailableTrustAnchorList + empty leaf 0xca34.
        for (mode_label, compressed) in [
            ("reality_plain", false),
            ("reality_compressed", true),
            ("own_cert_fallback_plain", false),
        ] {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let leaf_c = leaf_cert.clone();
            let ca_c = ca_cert.clone();
            let leaf_pkcs8_c = leaf_pkcs8.clone();
            let ee_hs = build_ee_hs(&[
                (client_hello::EXT_ALPN, &alpn_h2),
                (client_hello::EXT_TRUST_ANCHORS, &valid_ee_ta),
            ]);
            let cert_body = build_certificate_body_with_raw_exts(&[
                (leaf_c.as_ref(), &ext_leaf_ta_empty),
                (ca_c.as_ref(), &[]),
            ]);
            let cert_msg = encode_cert_msg(&cert_body, compressed);

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x44_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                tr.update(&ee_hs);
                tr.update(&cert_msg);

                let signer =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8_c)
                        .unwrap();
                let cv_msg = key_schedule::server_certificate_verify_message(&tr.current_hash());
                let cv_sig = signer
                    .sign(&aws_lc_rs::rand::SystemRandom::new(), &cv_msg)
                    .unwrap();
                let mut cv_body = Vec::with_capacity(4 + cv_sig.as_ref().len());
                cv_body.extend_from_slice(&0x0403_u16.to_be_bytes());
                cv_body.extend_from_slice(&(cv_sig.as_ref().len() as u16).to_be_bytes());
                cv_body.extend_from_slice(cv_sig.as_ref());
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_hs);

                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
                tr.update(&server_finished_hs);
                let app_sec = hs_sec.derive_application(&tr.current_hash()).unwrap();

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee_hs);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_hs);
                flight.extend_from_slice(&server_finished_hs);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                let (cf_ct, cf_raw) = io.read_record().await.expect("client finished");
                assert_eq!(cf_ct, record::CT_HANDSHAKE);
                assert_eq!(cf_raw[0], 0x14);

                let read_app =
                    record::RecordCipher::from_secret(suite, app_sec.client_app_secret.clone())
                        .unwrap();
                let write_app =
                    record::RecordCipher::from_secret(suite, app_sec.server_app_secret.clone())
                        .unwrap();
                let mut tls_srv = io.into_stream_with_role(
                    read_app,
                    write_app,
                    b"h2".to_vec(),
                    app_sec.exporter_master_secret,
                    suite,
                    true,
                    false,
                );
                let mut preface = [0_u8; 24];
                tls_srv
                    .read_exact(&mut preface)
                    .await
                    .expect("read h2 preface");
                assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

                let mut srv_frames = Vec::new();
                srv_frames.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
                srv_frames.extend_from_slice(&[0, 0, 1, 0x01, 0x04, 0, 0, 0, 1, 0x88]);
                srv_frames.extend_from_slice(&[0, 0, 2, 0x00, 0x01, 0, 0, 0, 1, b'o', b'k']);
                tls_srv
                    .write_all(&srv_frames)
                    .await
                    .expect("write h2 response");
                tls_srv.flush().await.expect("flush h2 response");

                let mut spider_frames = Vec::new();
                tls_srv
                    .read_to_end(&mut spider_frames)
                    .await
                    .expect("read spider frames until close_notify EOF");
                spider_frames
            });

            let mut os_rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut os_rng)
                .unwrap()
                .public_key()
                .unwrap();
            let verify_mode = if mode_label.starts_with("own_cert") {
                CertVerifyMode::OwnCert {
                    pinned_cert_sha256: vec![uk_pin],
                    spider_path: "/tai-spider".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                }
            } else {
                CertVerifyMode::Reality {
                    spider_path: "/tai-spider".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                }
            };
            let cfg = StealthClientConfig {
                profile: FingerprintProfile::Chrome,
                sni: "tai-decoy.test".to_owned(),
                server_public_key: server_pub,
                short_id: ShortId::generate(&mut os_rng),
                verify_mode,
                unix_now: Some(now_unix),
            };
            let err = connect_stealth_tls(client_io, &cfg)
                .await
                .err()
                .expect("TAI decoy must trigger FallbackDetected");
            assert!(
                matches!(err, StealthError::FallbackDetected),
                "{mode_label}: expected FallbackDetected (not IllegalParameter), got {err:?}"
            );
            let spider_frames = srv.await.expect("tai decoy task join");
            let frames = parse_h2_frames(&spider_frames);
            assert!(
                frames.len() >= 4,
                "{mode_label}: expected Chrome H2 SETTINGS/WINDOW_UPDATE/HEADERS/GOAWAY, got {frames:?}"
            );
            assert_eq!(frames[0].0, 0x04, "{mode_label}: first frame SETTINGS");
            assert_eq!(
                frames[1].0, 0x08,
                "{mode_label}: second frame WINDOW_UPDATE"
            );
            assert_eq!(frames[2].0, 0x01, "{mode_label}: third frame HEADERS");
            assert!(
                frames.iter().any(|(ty, _, _, _)| *ty == 0x07),
                "{mode_label}: GOAWAY frame must be sent before close_notify"
            );
        }

        // Part B: own_cert Stage-1 `verify_server_handshake_identity` (hardcoded Chrome) must
        // authenticate a TAI-enabled fallback_dest (plain and Brotli compressed) instead of
        // failing closed to Unverified.
        for compressed in [false, true] {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let leaf_c = leaf_cert.clone();
            let ca_c = ca_cert.clone();
            let leaf_pkcs8_c = leaf_pkcs8.clone();
            let ee_hs = build_ee_hs(&[
                (client_hello::EXT_ALPN, &alpn_h2),
                (client_hello::EXT_TRUST_ANCHORS, &valid_ee_ta),
            ]);
            let cert_body = build_certificate_body_with_raw_exts(&[
                (leaf_c.as_ref(), &ext_leaf_ta_empty),
                (ca_c.as_ref(), &[]),
            ]);
            let cert_msg = encode_cert_msg(&cert_body, compressed);

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x55_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                tr.update(&ee_hs);
                tr.update(&cert_msg);

                let signer =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8_c)
                        .unwrap();
                let cv_msg = key_schedule::server_certificate_verify_message(&tr.current_hash());
                let cv_sig = signer
                    .sign(&aws_lc_rs::rand::SystemRandom::new(), &cv_msg)
                    .unwrap();
                let mut cv_body = Vec::with_capacity(4 + cv_sig.as_ref().len());
                cv_body.extend_from_slice(&0x0403_u16.to_be_bytes());
                cv_body.extend_from_slice(&(cv_sig.as_ref().len() as u16).to_be_bytes());
                cv_body.extend_from_slice(cv_sig.as_ref());
                let cv_hs = wrap_hs_msg(0x0f, &cv_body);
                tr.update(&cv_hs);

                let sf_vd = key_schedule::compute_finished_verify_data(
                    suite,
                    &hs_sec.server_hs_secret,
                    &tr.current_hash(),
                )
                .unwrap();
                let server_finished_hs = wrap_hs_msg(0x14, &sf_vd);
                let mut flight = Vec::new();
                flight.extend_from_slice(&ee_hs);
                flight.extend_from_slice(&cert_msg);
                flight.extend_from_slice(&cv_hs);
                flight.extend_from_slice(&server_finished_hs);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();
            });

            let policy = probe::FallbackAuthPolicy {
                custom_roots: Some(vec![ca_cert.clone()]),
                pinned_cert_sha256: Vec::new(),
                unix_now: Some(now_unix),
            };
            let (outcome, maybe_tail) = handshake_client::verify_server_handshake_identity(
                client_io,
                "tai-decoy.test",
                tokio::time::Instant::now(),
                &policy,
            )
            .await;
            srv.await.expect("stage1 tai mock join");
            assert!(
                maybe_tail.is_some(),
                "compressed={compressed}: Stage-1 tail session must be retained"
            );
            match outcome {
                probe::FallbackIdentityOutcome::Authenticated(id) => {
                    assert_eq!(id.pubkey, expected_leaf_pubkey);
                }
                other => {
                    panic!("compressed={compressed}: expected Authenticated, got {other:?}")
                }
            }
        }

        // Part C: Wire fatal-alert enforcement for malformed/disallowed 0xca34 across
        // EncryptedExtensions (C4-ST-02) and CertificateEntry (C4-ST-01) without CertificateVerify.
        let ext_leaf_ta_nonempty = encode_tls_ext_tlv(client_hello::EXT_TRUST_ANCHORS, &[0x00]);
        let wire_alert_cases: &[TaiAlertCase<'_>] = &[
            (
                "chrome_ee_empty_ta",
                FingerprintProfile::Chrome,
                &[0x00, 0x00],
                &[],
                &[],
                50,
            ),
            (
                "chrome_ee_zero_id_ta",
                FingerprintProfile::Chrome,
                &[0x00, 0x01, 0x00],
                &[],
                &[],
                50,
            ),
            (
                "chrome_ee_truncated_id_ta",
                FingerprintProfile::Chrome,
                &[0x00, 0x02, 0x05, 0xaa],
                &[],
                &[],
                50,
            ),
            (
                "chrome_leaf_nonempty_ta",
                FingerprintProfile::Chrome,
                &valid_ee_ta,
                &ext_leaf_ta_nonempty,
                &[],
                50,
            ),
            (
                "chrome_nonleaf_empty_ta",
                FingerprintProfile::Chrome,
                &valid_ee_ta,
                &[],
                &ext_leaf_ta_empty,
                47,
            ),
            (
                "firefox_ee_unoffered_ta",
                FingerprintProfile::Firefox,
                &valid_ee_ta,
                &[],
                &[],
                110,
            ),
            (
                "firefox_leaf_unoffered_ta",
                FingerprintProfile::Firefox,
                &[],
                &ext_leaf_ta_empty,
                &[],
                110,
            ),
        ];

        for &(label, profile, ee_ta, leaf_ext, ca_ext, expected_alert) in wire_alert_cases {
            let (client_io, server_io) = tokio::io::duplex(65_536);
            let mut ee_exts: Vec<(u16, &[u8])> = vec![(client_hello::EXT_ALPN, &alpn_h2)];
            if !ee_ta.is_empty() {
                ee_exts.push((client_hello::EXT_TRUST_ANCHORS, ee_ta));
            }
            let ee_hs = build_ee_hs(&ee_exts);
            let cert_body = build_certificate_body_with_raw_exts(&[
                (leaf_cert.as_ref(), leaf_ext),
                (ca_cert.as_ref(), ca_ext),
            ]);
            let cert_msg = wrap_hs_msg(0x0b, &cert_body);

            let srv = tokio::spawn(async move {
                let mut stream = server_io;
                let outcome = read_client_hello_from_stream(&mut stream)
                    .await
                    .expect("read ch");
                let ch = outcome.parsed.expect("parse ch");
                let mut io = record::HandshakeIo::new(stream, outcome.trailing_wire);
                let (_, cli_x) = ch
                    .key_shares
                    .iter()
                    .find(|(g, _)| *g == client_hello::GROUP_X25519)
                    .expect("x25519");
                let srv_k =
                    aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::X25519)
                        .unwrap();
                let srv_p = srv_k.compute_public_key().unwrap();
                let ss = auth::x25519_agree(&srv_k, cli_x.as_slice().try_into().unwrap()).unwrap();
                let suite = key_schedule::CipherSuite::TlsAes128GcmSha256;
                let mut sh_exts = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 36];
                sh_exts.extend_from_slice(&client_hello::GROUP_X25519.to_be_bytes());
                sh_exts.extend_from_slice(&32_u16.to_be_bytes());
                sh_exts.extend_from_slice(srv_p.as_ref());
                let mut sh_body = vec![0x03, 0x03];
                sh_body.extend_from_slice(&[0x77_u8; 32]);
                sh_body.push(32);
                sh_body.extend_from_slice(&ch.session_id);
                sh_body.extend_from_slice(&(suite as u16).to_be_bytes());
                sh_body.push(0x00);
                sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
                sh_body.extend_from_slice(&sh_exts);
                let sh_hs = wrap_hs_msg(0x02, &sh_body);

                let mut tr = key_schedule::Transcript::new(suite);
                tr.update(&ch.handshake_msg);
                tr.update(&sh_hs);
                let hs_sec =
                    key_schedule::HandshakeSecrets::derive(suite, &*ss, &tr.current_hash())
                        .unwrap();
                io.set_write_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.server_hs_secret.clone())
                        .unwrap(),
                );
                io.set_read_cipher(
                    record::RecordCipher::from_secret(suite, hs_sec.client_hs_secret.clone())
                        .unwrap(),
                );

                let mut flight = Vec::new();
                flight.extend_from_slice(&ee_hs);
                flight.extend_from_slice(&cert_msg);
                let enc = io
                    .encrypt_record_to_vec(record::CT_HANDSHAKE, &flight, 0)
                    .unwrap();
                let mut wire =
                    record::HandshakeIo::<tokio::io::DuplexStream>::encode_plaintext_records(
                        record::CT_HANDSHAKE,
                        &sh_hs,
                    );
                wire.extend_from_slice(&enc);
                io.write_raw_all(&wire).await.unwrap();

                io.read_record()
                    .await
                    .expect_err("client must immediately emit fatal alert")
                    .to_string()
            });

            let mut os_rng = rand::rngs::OsRng;
            let server_pub = StealthPrivateKey::generate(&mut os_rng)
                .unwrap()
                .public_key()
                .unwrap();
            let cfg = StealthClientConfig {
                profile,
                sni: "tai-decoy.test".to_owned(),
                server_public_key: server_pub,
                short_id: ShortId::generate(&mut os_rng),
                verify_mode: CertVerifyMode::Reality {
                    spider_path: "/tai-spider".to_owned(),
                    custom_roots: Some(vec![ca_cert.clone()]),
                },
                unix_now: Some(now_unix),
            };
            assert!(
                connect_stealth_tls(client_io, &cfg).await.is_err(),
                "{label}: connect_stealth_tls must fail"
            );
            let srv_err = srv.await.expect("mitm alert join");
            assert!(
                srv_err.contains(&format!("({expected_alert})")),
                "{label}: expected fatal alert ({expected_alert}), got {srv_err}"
            );
        }
    }
}
