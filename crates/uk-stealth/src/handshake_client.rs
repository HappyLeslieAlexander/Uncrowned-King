//! Pure-Rust TLS 1.3 1-RTT stealth client handshake state machine.
//!
//! Features:
//! - Browser-fingerprinted `ClientHello` (`Chrome` / `Firefox`) with hidden
//!   X25519 authentication in `legacy_session_id` (full-`ClientHello` AAD).
//! - Hybrid `X25519MLKEM768` (`0x11ec`) and classical `X25519` (`0x001d`) key
//!   exchange plus `HelloRetryRequest` support (including `secp256r1`).
//! - RFC 8879 `CompressedCertificate` (`zlib`, `brotli`, `zstd`) decompression
//!   with profile-gated algorithms, strict output bounds, and zero trailing
//!   bytes.
//! - Three-mode certificate verification (`OwnCert`, `PinnedSelfSigned`,
//!   `Reality`) with unconditional `CertificateVerify` signature verification
//!   and `h2` ALPN enforcement in encrypted `EncryptedExtensions`.
//! - REALITY real-site fallback detection: sends a benign HTTP request for
//!   `spider_path`, closes cleanly, and emits zero UK protocol bytes.

use std::{
    io::{self, Cursor, Read, Write},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{agreement, kem};
use bytes::BytesMut;
use rand::Rng;
use rustls_pki_types::CertificateDer;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{
    auth::{ShortId, StealthPublicKey, X25519_KEY_LEN, x25519_agree},
    client_hello::{
        BuiltClientHello, CERT_COMP_BROTLI, CERT_COMP_ZLIB, CERT_COMP_ZSTD, EXT_ALPN,
        EXT_APPLICATION_SETTINGS, EXT_COMPRESS_CERTIFICATE, EXT_DELEGATED_CREDENTIALS,
        EXT_EC_POINT_FORMATS, EXT_ENCRYPTED_CLIENT_HELLO, EXT_EXTENDED_MASTER_SECRET,
        EXT_KEY_SHARE, EXT_PADDING, EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_RECORD_SIZE_LIMIT, EXT_RENEGOTIATION_INFO, EXT_SCT, EXT_SERVER_NAME,
        EXT_SESSION_TICKET, EXT_SIGNATURE_ALGORITHMS, EXT_SIGNATURE_ALGORITHMS_CERT,
        EXT_STATUS_REQUEST, EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS, EXT_TRUST_ANCHORS,
        FingerprintProfile, GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1, GROUP_X25519,
        GROUP_X25519_MLKEM768, MLKEM768_CT_LEN, MLKEM768_ENCAP_LEN, StealthAuthInput,
        build_client_hello, normalize_sni_for_wire, parse_client_hello_handshake,
    },
    error::StealthError,
    key_schedule::{CipherSuite, HandshakeSecrets, Transcript, compute_finished_verify_data},
    probe::{
        FallbackAuthPolicy, FallbackIdentityOutcome, FallbackProfile, MAX_MIRRORED_POST_HS_RECORDS,
        SplitRttSample, VerifiedFallbackIdentity,
    },
    reality_cert::extract_cert_pubkey_fingerprint,
    record::{
        CT_HANDSHAKE, DeadlineWriter, FAKE_CCS_RECORD, HS_NEW_SESSION_TICKET, HandshakeIo,
        MAX_PLAINTEXT_LEN, RecordCipher, StealthStream, TlsAlert,
    },
    verifier::{
        CertCheckOutcome, CertSha256, CertVerifyMode, contains_pin_ct,
        verify_certificate_verify_for_offered_with_alert,
        verify_delegated_certificate_verify_with_alert, verify_delegated_credential_with_alert,
        verify_server_certificate_with_alert, verify_webpki_chain_with_alert,
    },
};

/// RFC 8446 §4.1.3 special `ServerHello.random` identifying `HelloRetryRequest`.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Handshake message type constants (RFC 8446 §4 / RFC 8879).
const HS_SERVER_HELLO: u8 = 0x02;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_CERTIFICATE_REQUEST: u8 = 0x0d;
const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
const HS_FINISHED: u8 = 0x14;
const HS_COMPRESSED_CERTIFICATE: u8 = 0x19;

/// Extension ID for RFC 8446 `cookie`.
const EXT_COOKIE: u16 = 0x002c;

/// Maximum decompressed `Certificate` message size (256 KiB).
const MAX_CERT_UNCOMPRESSED_LEN: usize = 256 * 1024;

/// Maximum individual handshake message size accepted during handshake (256 KiB).
const MAX_HANDSHAKE_MSG_LEN: usize = 256 * 1024;

/// Maximum number of certificates accepted in a server certificate chain.
const MAX_CERT_CHAIN_LEN: usize = 16;

/// Client configuration for establishing a stealth TLS 1.3 connection.
#[derive(Clone)]
pub struct StealthClientConfig {
    /// Browser `ClientHello` fingerprint profile (`Chrome` or `Firefox`).
    pub profile: FingerprintProfile,
    /// SNI hostname sent in `ClientHello` and checked in `OwnCert` / REALITY fallback.
    pub sni: String,
    /// Server long-term X25519 public key for hidden `ClientHello` auth.
    pub server_public_key: StealthPublicKey,
    /// Per-user 8-byte `short_id` sealed inside `ClientHello.legacy_session_id`.
    pub short_id: ShortId,
    /// Certificate authentication mode (`OwnCert`, `PinnedSelfSigned`, or `Reality`).
    pub verify_mode: CertVerifyMode,
    /// Optional Unix timestamp override for deterministic tests (`None` uses system clock).
    pub unix_now: Option<u64>,
}

impl std::fmt::Debug for StealthClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StealthClientConfig")
            .field("profile", &self.profile)
            .field("sni", &self.sni)
            .field("server_public_key", &self.server_public_key)
            .field("short_id", &self.short_id)
            .field("verify_mode", &self.verify_mode)
            .field("unix_now", &self.unix_now)
            .finish()
    }
}

/// Performs a complete TLS 1.3 1-RTT stealth client handshake over `stream`.
#[allow(clippy::too_many_lines)]
pub async fn connect_stealth_tls<S>(
    stream: S,
    config: &StealthClientConfig,
) -> Result<StealthStream<S>, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let now_unix = config.unix_now.unwrap_or_else(current_unix_secs);
    let sent_sni = normalize_sni_for_wire(&config.sni).is_some();
    let mut rng = rand::rngs::OsRng;
    let built = build_client_hello(
        &mut rng,
        config.profile,
        &config.sni,
        Some(StealthAuthInput {
            server_public_key: config.server_public_key,
            short_id: config.short_id.clone(),
            unix_now: now_unix,
        }),
        true,
    )?;

    let mut io = HandshakeIo::new(stream, BytesMut::new());
    let ch_sent_at = tokio::time::Instant::now();
    io.write_raw_all(&built.wire_record).await?;

    let CompletedServerHello {
        suite,
        selected_group: _,
        mut transcript,
        hs_secrets,
        auth_key,
        sent_ccs,
        sh_ext_order: _,
        offered_signature_algorithms,
        first_sh_rtt: _,
        ch_sh_rtt: _,
    } = complete_server_hello(&mut io, built, ch_sent_at, ch_sent_at).await?;

    let server_hs_cipher = RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())?;
    let client_hs_cipher = RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())?;
    io.set_read_cipher(server_hs_cipher);
    io.set_write_cipher(client_hs_cipher);
    io.enable_encrypted_alerts();

    let mut hs_reader = HandshakeMessageReader::new();

    // 1. EncryptedExtensions
    let (ee_type, ee_raw) = hs_reader.read_message(&mut io).await?;
    if ee_type != HS_ENCRYPTED_EXTENSIONS {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(format!(
            "expected EncryptedExtensions (8), got {ee_type}"
        )));
    }
    let parsed_ee = match parse_encrypted_extensions_strict(&ee_raw[4..], config.profile, sent_sni)
    {
        Ok(parsed) => parsed,
        Err((alert, err)) => {
            io.send_fatal_alert_best_effort(alert).await;
            return Err(err);
        }
    };
    let negotiated_alpn = parsed_ee.alpn;
    let alps_active = parsed_ee.negotiated_alps;
    let peer_record_size_limit = parsed_ee.peer_record_size_limit;
    transcript.update(&ee_raw);

    // 2. Certificate or CompressedCertificate
    let (cert_type, cert_raw) = hs_reader.read_message(&mut io).await?;
    let (cert_chain, delegated_credential) = match cert_type {
        HS_CERTIFICATE => match parse_certificate_body_with_dc(&cert_raw[4..], config.profile) {
            Ok(parsed) => parsed,
            Err((alert, err)) => {
                io.send_fatal_alert_best_effort(alert).await;
                return Err(err);
            }
        },
        HS_COMPRESSED_CERTIFICATE => {
            let uncompressed = match decompress_certificate_body(config.profile, &cert_raw[4..]) {
                Ok(u) => u,
                Err((alert, err)) => {
                    io.send_fatal_alert_best_effort(alert).await;
                    return Err(err);
                }
            };
            match parse_certificate_body_with_dc(&uncompressed, config.profile) {
                Ok(parsed) => parsed,
                Err((alert, err)) => {
                    io.send_fatal_alert_best_effort(alert).await;
                    return Err(err);
                }
            }
        }
        HS_CERTIFICATE_REQUEST => {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(
                "client certificates are not supported".to_owned(),
            ));
        }
        other => {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(format!(
                "expected Certificate (11) or CompressedCertificate (25), got {other}"
            )));
        }
    };
    // RFC 8879 §4: transcript hash uses the raw wire message (CompressedCertificate if compressed).
    transcript.update(&cert_raw);

    // Step 1 of server verification: Certificate check
    let cert_outcome = match verify_server_certificate_with_alert(
        &config.verify_mode,
        &cert_chain,
        &config.sni,
        auth_key.as_deref(),
        now_unix,
    ) {
        Ok(outcome) => outcome,
        Err((alert, err)) => {
            io.send_fatal_alert_best_effort(alert).await;
            return Err(err);
        }
    };

    // Strict isolation: RFC 9345 delegated credentials are permitted ONLY on
    // WebPKI-authenticated real-site fallbacks (`RealSiteFallback`), never on
    // stealth tunnel authentication paths (`Reality`, `PinnedSelfSigned`, or
    // pinned `OwnCert` leaf certificates).
    let verified_dc = if let Some(ref dc) = delegated_credential {
        if cert_outcome == CertCheckOutcome::StealthServer {
            io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                .await;
            return Err(StealthError::Protocol(
                "delegated_credentials extension is forbidden on stealth server certificates"
                    .to_owned(),
            ));
        }
        match verify_delegated_credential_with_alert(&cert_chain[0], dc, now_unix) {
            Ok(verified) => Some(verified),
            Err((alert, err)) => {
                io.send_fatal_alert_best_effort(alert).await;
                return Err(err);
            }
        }
    } else {
        None
    };

    // 3. CertificateVerify — Step 2 (UNCONDITIONAL in all modes)
    let (cv_type, cv_raw) = hs_reader.read_message(&mut io).await?;
    if cv_type != HS_CERTIFICATE_VERIFY {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(format!(
            "expected CertificateVerify (15), got {cv_type}"
        )));
    }
    let (sig_scheme, signature) = match parse_certificate_verify(&cv_raw[4..]) {
        Ok(v) => v,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::DecodeError).await;
            return Err(err);
        }
    };
    let pre_cv_hash = transcript.current_hash();
    let allow_ed25519_override = cert_outcome == CertCheckOutcome::StealthServer
        && matches!(
            config.verify_mode,
            CertVerifyMode::Reality { .. } | CertVerifyMode::PinnedSelfSigned { .. }
        );
    let cv_result = if let Some(ref dc) = verified_dc {
        verify_delegated_certificate_verify_with_alert(dc, sig_scheme, signature, &pre_cv_hash)
    } else {
        verify_certificate_verify_for_offered_with_alert(
            &cert_chain[0],
            sig_scheme,
            signature,
            &pre_cv_hash,
            &offered_signature_algorithms,
            allow_ed25519_override,
        )
    };
    if let Err((alert, err)) = cv_result {
        io.send_fatal_alert_best_effort(alert).await;
        return Err(err);
    }
    transcript.update(&cv_raw);

    // 4. Server Finished
    let (sf_type, sf_raw) = hs_reader.read_message(&mut io).await?;
    if sf_type != HS_FINISHED {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(format!(
            "expected Server Finished (20), got {sf_type}"
        )));
    }
    if !hs_reader.is_empty() {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(
            "trailing handshake bytes after Server Finished in same TLS record".to_owned(),
        ));
    }
    let expected_sf = compute_finished_verify_data(
        suite,
        &hs_secrets.server_hs_secret,
        &transcript.current_hash(),
    )?;
    let peer_sf = &sf_raw[4..];
    if peer_sf.len() != expected_sf.len() || !bool::from(peer_sf.ct_eq(&expected_sf)) {
        io.send_fatal_alert_best_effort(TlsAlert::DecryptError)
            .await;
        return Err(StealthError::Protocol(
            "Server Finished verify_data mismatch".to_owned(),
        ));
    }
    transcript.update(&sf_raw);

    // Enforce ALPN == "h2" for authenticated stealth servers only AFTER both
    // CertificateVerify and Server Finished have cryptographically proven
    // private-key possession. Doing this earlier would let a zero-private-key
    // MITM replay a public OwnCert/PinnedSelfSigned certificate with
    // ALPN="http/1.1" and observe a non-browser `no_application_protocol(120)`
    // client alert as a client/pin-identification oracle.
    if cert_outcome == CertCheckOutcome::StealthServer && negotiated_alpn.as_deref() != Some(b"h2")
    {
        io.send_fatal_alert_best_effort(TlsAlert::NoApplicationProtocol)
            .await;
        return Err(StealthError::Protocol(format!(
            "stealth server must negotiate ALPN 'h2', got {:?}",
            negotiated_alpn.as_deref().map(String::from_utf8_lossy)
        )));
    }

    // Derive application keys & exporter from transcript through Server Finished
    // (RFC 8446 §7.1: strictly before client EncryptedExtensions / Client Finished).
    let sf_hash = transcript.current_hash();
    let app_secrets = hs_secrets.derive_application(&sf_hash)?;

    // Coalesce fake ChangeCipherSpec (at most once per connection) + encrypted
    // [client EncryptedExtensions (ALPS) ||] Client Finished into one write.
    let client_flight = build_client_second_flight(
        &mut io,
        suite,
        &hs_secrets,
        &mut transcript,
        sent_ccs,
        alps_active,
    )?;
    io.write_raw_all(&client_flight).await?;

    let read_app = RecordCipher::from_secret(suite, app_secrets.server_app_secret.clone())?;
    let write_app = RecordCipher::from_secret(suite, app_secrets.client_app_secret.clone())?;
    let mut stealth_stream = io.into_stream_with_role(
        read_app,
        write_app,
        negotiated_alpn.unwrap_or_default(),
        app_secrets.exporter_master_secret,
        suite,
        false,
        false,
    );
    let max_write_plaintext_len = peer_record_size_limit.map_or(MAX_PLAINTEXT_LEN, |limit| {
        usize::from(limit)
            .saturating_sub(1)
            .clamp(63, MAX_PLAINTEXT_LEN)
    });
    stealth_stream.set_max_write_plaintext_len(max_write_plaintext_len);

    if cert_outcome == CertCheckOutcome::RealSiteFallback {
        let spider_path = match &config.verify_mode {
            CertVerifyMode::Reality { spider_path, .. }
            | CertVerifyMode::OwnCert { spider_path, .. } => spider_path.as_str(),
            CertVerifyMode::PinnedSelfSigned { .. } => "/",
        };
        perform_benign_fallback_spider(
            &mut stealth_stream,
            config.profile,
            &config.sni,
            spider_path,
        )
        .await;
        return Err(StealthError::FallbackDetected);
    }

    Ok(stealth_stream)
}

/// Performs an unauthenticated Chrome TLS 1.3 handshake against `fallback_dest`
/// through `Client Finished`, capturing `CipherSuite`, `key_share` group,
/// `ServerHello` extension order, CCS emission, encrypted Server Flight record
/// length distribution, initial-flight vs post-`Finished` `NewSessionTicket`
/// record lengths, and `ClientHello -> ServerHello` RTT.
#[allow(clippy::too_many_lines)]
pub(crate) async fn probe_server_handshake_profile<S>(
    stream: S,
    sni: &str,
    probe_started_at: tokio::time::Instant,
    connect_rtt: Duration,
    post_hs_window: Duration,
    overall_deadline: tokio::time::Instant,
) -> Result<FallbackProfile, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let sent_sni = normalize_sni_for_wire(sni).is_some();
    let mut rng = rand::rngs::OsRng;
    let built = build_client_hello(&mut rng, FingerprintProfile::Chrome, sni, None, true)?;

    let mut io = HandshakeIo::new(stream, BytesMut::new());
    let ch_sent_at = tokio::time::Instant::now();
    io.write_raw_all(&built.wire_record).await?;

    let CompletedServerHello {
        suite,
        selected_group,
        mut transcript,
        hs_secrets,
        auth_key: _,
        sent_ccs: client_sent_ccs,
        sh_ext_order,
        offered_signature_algorithms: _,
        first_sh_rtt,
        ch_sh_rtt,
    } = complete_server_hello(&mut io, built, probe_started_at, ch_sent_at).await?;

    let server_hs_cipher = RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone())?;
    let client_hs_cipher = RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone())?;
    io.set_read_cipher(server_hs_cipher);
    io.set_write_cipher(client_hs_cipher);
    io.enable_encrypted_alerts();

    let mut hs_reader = HandshakeMessageReader::new();
    let mut negotiated_alps = false;
    let mut seen_ee = false;
    // Read EncryptedExtensions, Certificate/CompressedCertificate, CertificateVerify, Finished.
    loop {
        let (msg_type, raw) = hs_reader.read_message(&mut io).await?;
        if msg_type == HS_ENCRYPTED_EXTENSIONS && !seen_ee {
            seen_ee = true;
            match parse_encrypted_extensions_strict(&raw[4..], FingerprintProfile::Chrome, sent_sni)
            {
                Ok(parsed_ee) => {
                    negotiated_alps = parsed_ee.negotiated_alps;
                }
                Err((alert, err)) => {
                    io.send_fatal_alert_best_effort(alert).await;
                    return Err(err);
                }
            }
        }
        transcript.update(&raw);
        if msg_type == HS_FINISHED {
            if !hs_reader.is_empty() {
                io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(
                    "trailing handshake bytes after Server Finished in same TLS record".to_owned(),
                ));
            }
            break;
        }
    }
    collect_fallback_profile_tail(
        io,
        suite,
        selected_group,
        sh_ext_order,
        client_sent_ccs,
        negotiated_alps,
        SplitRttSample {
            connect: connect_rtt,
            ch_sh: ch_sh_rtt,
            total: first_sh_rtt,
        },
        hs_secrets,
        transcript,
        post_hs_window,
        overall_deadline,
    )
    .await
}

/// Post-`Server Finished` TLS 1.3 handshake context handed off from Stage 1
/// identity authentication to optional Stage 2 shaping-profile collection.
pub(crate) struct VerifiedHandshakeTail<S> {
    io: HandshakeIo<S>,
    suite: CipherSuite,
    selected_group: u16,
    sh_ext_order: Vec<u16>,
    client_sent_ccs: bool,
    negotiated_alps: bool,
    rtt_sample: SplitRttSample,
    hs_secrets: HandshakeSecrets,
    transcript: Transcript,
}

/// Stage 1 of authenticated fallback probing over an already-connected stream
/// (treats `probe_started_at.elapsed()` at entry as `connect_rtt`).
#[cfg(test)]
pub(crate) async fn verify_server_handshake_identity<S>(
    stream: S,
    sni: &str,
    probe_started_at: tokio::time::Instant,
    auth_policy: &FallbackAuthPolicy,
) -> (FallbackIdentityOutcome, Option<VerifiedHandshakeTail<S>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connect_rtt = probe_started_at.elapsed();
    verify_server_handshake_identity_with_connect_rtt(
        stream,
        sni,
        probe_started_at,
        connect_rtt,
        auth_policy,
    )
    .await
}

/// Stage 1 of authenticated fallback probing: performs a strict RFC 8446
/// Chrome TLS 1.3 handshake through `Server Finished` (`EncryptedExtensions`,
/// `Certificate`/`CompressedCertificate`, unconditional `CertificateVerify`,
/// constant-time `Server Finished`), extracts canonical public-key
/// fingerprints, verifies WebPKI chain/expiry/SNI and optional leaf pins, and
/// returns the security verdict **immediately** without waiting for
/// post-handshake NSTs or additional RTT samples.
///
/// Returns `Some(VerifiedHandshakeTail)` only when the peer is fully
/// `Authenticated`; `KeyPossessionProven` and `Unverified` return `None`
/// immediately so conflict detection never blocks on shaping telemetry.
#[allow(clippy::too_many_lines)]
pub(crate) async fn verify_server_handshake_identity_with_connect_rtt<S>(
    stream: S,
    sni: &str,
    probe_started_at: tokio::time::Instant,
    connect_rtt: Duration,
    auth_policy: &FallbackAuthPolicy,
) -> (FallbackIdentityOutcome, Option<VerifiedHandshakeTail<S>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let unverified = |reason: String| {
        (
            FallbackIdentityOutcome::Unverified {
                reason,
                connect_refused: false,
            },
            None,
        )
    };

    let sent_sni = normalize_sni_for_wire(sni).is_some();
    let mut rng = rand::rngs::OsRng;
    let built = match build_client_hello(&mut rng, FingerprintProfile::Chrome, sni, None, true) {
        Ok(b) => b,
        Err(err) => return unverified(err.to_string()),
    };

    let mut io = HandshakeIo::new(stream, BytesMut::new());
    let ch_sent_at = tokio::time::Instant::now();
    if let Err(err) = io.write_raw_all(&built.wire_record).await {
        return unverified(err.to_string());
    }

    let CompletedServerHello {
        suite,
        selected_group,
        mut transcript,
        hs_secrets,
        auth_key: _,
        sent_ccs: client_sent_ccs,
        sh_ext_order,
        offered_signature_algorithms,
        first_sh_rtt,
        ch_sh_rtt,
    } = match complete_server_hello(&mut io, built, probe_started_at, ch_sent_at).await {
        Ok(sh) => sh,
        Err(err) => return unverified(err.to_string()),
    };

    let (server_hs_cipher, client_hs_cipher) = match (
        RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone()),
        RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone()),
    ) {
        (Ok(s), Ok(c)) => (s, c),
        (Err(err), _) | (_, Err(err)) => return unverified(err.to_string()),
    };
    io.set_read_cipher(server_hs_cipher);
    io.set_write_cipher(client_hs_cipher);
    io.enable_encrypted_alerts();

    let mut hs_reader = HandshakeMessageReader::new();

    // 1. EncryptedExtensions
    let (ee_type, ee_raw) = match hs_reader.read_message(&mut io).await {
        Ok(msg) => msg,
        Err(err) => return unverified(err.to_string()),
    };
    if ee_type != HS_ENCRYPTED_EXTENSIONS {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return unverified(format!("expected EncryptedExtensions (8), got {ee_type}"));
    }
    let negotiated_alps =
        match parse_encrypted_extensions_strict(&ee_raw[4..], FingerprintProfile::Chrome, sent_sni)
        {
            Ok(parsed_ee) => parsed_ee.negotiated_alps,
            Err((alert, err)) => {
                io.send_fatal_alert_best_effort(alert).await;
                return unverified(err.to_string());
            }
        };
    transcript.update(&ee_raw);

    // 2. Certificate or CompressedCertificate
    let (cert_type, cert_raw) = match hs_reader.read_message(&mut io).await {
        Ok(msg) => msg,
        Err(err) => return unverified(err.to_string()),
    };
    let cert_chain = match cert_type {
        HS_CERTIFICATE => {
            match parse_certificate_body(&cert_raw[4..], FingerprintProfile::Chrome) {
                Ok(c) => c,
                Err((alert, err)) => {
                    io.send_fatal_alert_best_effort(alert).await;
                    return unverified(err.to_string());
                }
            }
        }
        HS_COMPRESSED_CERTIFICATE => {
            let uncompressed =
                match decompress_certificate_body(FingerprintProfile::Chrome, &cert_raw[4..]) {
                    Ok(u) => u,
                    Err((alert, err)) => {
                        io.send_fatal_alert_best_effort(alert).await;
                        return unverified(err.to_string());
                    }
                };
            match parse_certificate_body(&uncompressed, FingerprintProfile::Chrome) {
                Ok(c) => c,
                Err((alert, err)) => {
                    io.send_fatal_alert_best_effort(alert).await;
                    return unverified(err.to_string());
                }
            }
        }
        other => {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return unverified(format!(
                "expected Certificate (11) or CompressedCertificate (25), got {other}"
            ));
        }
    };
    transcript.update(&cert_raw);

    // 3. CertificateVerify (unconditional)
    let (cv_type, cv_raw) = match hs_reader.read_message(&mut io).await {
        Ok(msg) => msg,
        Err(err) => return unverified(err.to_string()),
    };
    if cv_type != HS_CERTIFICATE_VERIFY {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return unverified(format!("expected CertificateVerify (15), got {cv_type}"));
    }
    let (sig_scheme, signature) = match parse_certificate_verify(&cv_raw[4..]) {
        Ok(v) => v,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::DecodeError).await;
            return unverified(err.to_string());
        }
    };
    let pre_cv_hash = transcript.current_hash();
    if let Err((alert, err)) = verify_certificate_verify_for_offered_with_alert(
        &cert_chain[0],
        sig_scheme,
        signature,
        &pre_cv_hash,
        &offered_signature_algorithms,
        false,
    ) {
        io.send_fatal_alert_best_effort(alert).await;
        return unverified(err.to_string());
    }
    transcript.update(&cv_raw);

    // 4. Server Finished (constant-time)
    let (sf_type, sf_raw) = match hs_reader.read_message(&mut io).await {
        Ok(msg) => msg,
        Err(err) => return unverified(err.to_string()),
    };
    if sf_type != HS_FINISHED {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return unverified(format!("expected Server Finished (20), got {sf_type}"));
    }
    if !hs_reader.is_empty() {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return unverified(
            "trailing handshake bytes after Server Finished in same TLS record".to_owned(),
        );
    }
    let expected_sf = match compute_finished_verify_data(
        suite,
        &hs_secrets.server_hs_secret,
        &transcript.current_hash(),
    ) {
        Ok(vd) => vd,
        Err(err) => return unverified(err.to_string()),
    };
    let peer_sf = &sf_raw[4..];
    if peer_sf.len() != expected_sf.len() || !bool::from(peer_sf.ct_eq(&expected_sf)) {
        io.send_fatal_alert_best_effort(TlsAlert::DecryptError)
            .await;
        return unverified("Server Finished verify_data mismatch".to_owned());
    }
    transcript.update(&sf_raw);

    // Key possession is cryptographically proven; extract canonical public key.
    let Some(pubkey) = extract_cert_pubkey_fingerprint(cert_chain[0].as_ref()) else {
        return unverified(
            "failed to extract canonical public key fingerprint from fallback leaf certificate"
                .to_owned(),
        );
    };

    let leaf_cert_sha256 = CertSha256::from_cert_der(cert_chain[0].as_ref());
    let now_unix = auth_policy.unix_now.unwrap_or_else(current_unix_secs);

    match verify_webpki_chain_with_alert(
        &cert_chain,
        sni,
        auth_policy.custom_roots.as_deref(),
        now_unix,
        false,
    ) {
        Err((_, err)) => (
            FallbackIdentityOutcome::KeyPossessionProven {
                pubkey,
                auth_failure: err.to_string(),
            },
            None,
        ),
        Ok(())
            if !auth_policy.pinned_cert_sha256.is_empty()
                && !contains_pin_ct(&auth_policy.pinned_cert_sha256, &leaf_cert_sha256) =>
        {
            (
                FallbackIdentityOutcome::KeyPossessionProven {
                    pubkey,
                    auth_failure:
                        "fallback leaf certificate SHA-256 did not match pinned_cert_sha256"
                            .to_owned(),
                },
                None,
            )
        }
        Ok(()) => {
            // Stamp per-target evidence time right at Server Finished + identity verification,
            // strictly before any shaping tail (NST wait or extra RTT probes).
            let verified_at = tokio::time::Instant::now();
            (
                FallbackIdentityOutcome::Authenticated(VerifiedFallbackIdentity {
                    sni: sni.to_owned(),
                    leaf_cert_sha256,
                    pubkey,
                    verified_at,
                }),
                Some(VerifiedHandshakeTail {
                    io,
                    suite,
                    selected_group,
                    sh_ext_order,
                    client_sent_ccs,
                    negotiated_alps,
                    rtt_sample: SplitRttSample {
                        connect: connect_rtt,
                        ch_sh: ch_sh_rtt,
                        total: first_sh_rtt,
                    },
                    hs_secrets,
                    transcript,
                }),
            )
        }
    }
}

/// Test-only helper combining Stage 1 identity verification and Stage 2
/// shaping profile collection over an already-connected stream.
#[cfg(test)]
pub(crate) async fn probe_server_handshake_and_verify<S>(
    stream: S,
    sni: &str,
    probe_started_at: tokio::time::Instant,
    post_hs_window: Duration,
    overall_deadline: tokio::time::Instant,
    auth_policy: &FallbackAuthPolicy,
) -> crate::probe::AuthenticatedFallbackProbeResult
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (identity, maybe_tail) =
        verify_server_handshake_identity(stream, sni, probe_started_at, auth_policy).await;
    let profile = match maybe_tail {
        Some(tail) => {
            collect_verified_handshake_profile_tail(tail, post_hs_window, overall_deadline).await
        }
        None => None,
    };
    crate::probe::AuthenticatedFallbackProbeResult { profile, identity }
}

/// Stage 2 of authenticated fallback probing: completes `Client Finished` and
/// captures shaping-only `FallbackProfile` telemetry (flight record lengths,
/// initial & post-`Finished` NSTs) on an already-verified TLS 1.3 connection.
pub(crate) async fn collect_verified_handshake_profile_tail<S>(
    tail: VerifiedHandshakeTail<S>,
    post_hs_window: Duration,
    overall_deadline: tokio::time::Instant,
) -> Option<FallbackProfile>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if tokio::time::Instant::now() >= overall_deadline {
        return None;
    }
    collect_fallback_profile_tail(
        tail.io,
        tail.suite,
        tail.selected_group,
        tail.sh_ext_order,
        tail.client_sent_ccs,
        tail.negotiated_alps,
        tail.rtt_sample,
        tail.hs_secrets,
        tail.transcript,
        post_hs_window,
        overall_deadline,
    )
    .await
    .ok()
}

/// Builds a TLS 1.3 client `EncryptedExtensions` (`0x08`) handshake message
/// carrying an empty `application_settings` (`0x44cd`) extension per
/// `draft-vvv-tls-alps` and BoringSSL/AWS-LC `do_send_client_encrypted_extensions`.
fn build_client_alps_encrypted_extensions() -> [u8; 10] {
    let ext_id = EXT_APPLICATION_SETTINGS.to_be_bytes();
    [
        HS_ENCRYPTED_EXTENSIONS,
        0x00,
        0x00,
        0x06,
        0x00,
        0x04,
        ext_id[0],
        ext_id[1],
        0x00,
        0x00,
    ]
}

/// Constructs the client's second TLS 1.3 flight: optional fake CCS (at most
/// once per connection) coalesced with an encrypted `CT_HANDSHAKE` record
/// containing optional ALPS client `EncryptedExtensions` (`0x08`) followed by
/// `Client Finished` (`0x14`).
///
/// Updates `transcript` with client `EncryptedExtensions` (when `negotiated_alps`
/// is `true`) before computing `Client Finished` `verify_data`; callers MUST
/// derive `ApplicationSecrets` from the transcript through `Server Finished`
/// before calling this helper (RFC 8446 §7.1).
fn build_client_second_flight<S>(
    io: &mut HandshakeIo<S>,
    suite: CipherSuite,
    hs_secrets: &HandshakeSecrets,
    transcript: &mut Transcript,
    client_sent_ccs: bool,
    negotiated_alps: bool,
) -> Result<Vec<u8>, StealthError> {
    let mut client_hs = Vec::with_capacity(if negotiated_alps { 64 } else { 52 });
    if negotiated_alps {
        let client_ee = build_client_alps_encrypted_extensions();
        transcript.update(&client_ee);
        client_hs.extend_from_slice(&client_ee);
    }

    let finished_hash = transcript.current_hash();
    let client_verify_data =
        compute_finished_verify_data(suite, &hs_secrets.client_hs_secret, &finished_hash)?;
    client_hs.push(HS_FINISHED);
    client_hs.push(0);
    client_hs.push(0);
    client_hs.push(client_verify_data.len() as u8);
    client_hs.extend_from_slice(&client_verify_data);

    let cf_record = io.encrypt_record_to_vec(CT_HANDSHAKE, &client_hs, 0)?;
    if client_sent_ccs {
        Ok(cf_record)
    } else {
        let mut buf = Vec::with_capacity(FAKE_CCS_RECORD.len() + cf_record.len());
        buf.extend_from_slice(&FAKE_CCS_RECORD);
        buf.extend_from_slice(&cf_record);
        Ok(buf)
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn collect_fallback_profile_tail<S>(
    io: HandshakeIo<S>,
    suite: CipherSuite,
    selected_group: u16,
    sh_ext_order: Vec<u16>,
    client_sent_ccs: bool,
    negotiated_alps: bool,
    rtt_sample: SplitRttSample,
    hs_secrets: HandshakeSecrets,
    mut transcript: Transcript,
    post_hs_window: Duration,
    overall_deadline: tokio::time::Instant,
) -> Result<FallbackProfile, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if tokio::time::Instant::now() >= overall_deadline {
        return Err(StealthError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "fallback profile tail deadline already expired",
        )));
    }

    // Enforce strict per-poll deadline checking before every write/flush/shutdown
    // so a previously `Pending` write resumed at or after `overall_deadline`
    // (including Tokio `Timeout::poll`'s initial inner poll) emits zero bytes.
    let mut io = io.map_stream(|s| DeadlineWriter::new(s, overall_deadline));

    let server_sent_ccs = io.observed_peer_ccs();
    let total_flight_bytes = io.encrypted_bytes_read();
    let flight_record_lens = io.take_encrypted_record_lens();

    let sf_hash = transcript.current_hash();
    let app_secrets = hs_secrets.derive_application(&sf_hash)?;

    // Install application read cipher and mark handshake complete right after
    // Server Finished so any buffered initial-flight NewSessionTicket records
    // (e.g. Go `crypto/tls`) are captured cleanly before `Client Finished` is
    // sent, and any post-handshake plaintext CCS is rejected per RFC 8446.
    let read_app_installed =
        if let Ok(read_app) = RecordCipher::from_secret(suite, app_secrets.server_app_secret) {
            io.set_read_cipher(read_app);
            io.mark_handshake_complete();
            true
        } else {
            io.mark_handshake_complete();
            false
        };

    let mut initial_flight_nst_lens = Vec::new();
    let mut hit_terminal_or_error = false;
    if read_app_installed {
        let mut used_partial_grace = false;
        while initial_flight_nst_lens.len() < MAX_MIRRORED_POST_HS_RECORDS {
            let now = tokio::time::Instant::now();
            if now >= overall_deadline {
                break;
            }
            let base_wait = if io.has_buffered_read_bytes() {
                Duration::from_millis(250)
            } else {
                rtt_sample
                    .total
                    .clamp(Duration::from_millis(50), Duration::from_millis(200))
            };
            let step_deadline = (now + base_wait).min(overall_deadline);
            match tokio::time::timeout_at(step_deadline, io.read_record()).await {
                Ok(Ok((inner_type, plaintext)))
                    if inner_type == CT_HANDSHAKE
                        && plaintext.first().copied() == Some(HS_NEW_SESSION_TICKET) =>
                {
                    initial_flight_nst_lens.extend(io.take_encrypted_record_lens());
                    used_partial_grace = false;
                }
                Ok(Ok(_) | Err(_)) => {
                    hit_terminal_or_error = true;
                    break;
                }
                Err(_) => {
                    if !used_partial_grace && io.has_buffered_read_bytes() {
                        used_partial_grace = true;
                        continue;
                    }
                    break;
                }
            }
        }
    }

    if tokio::time::Instant::now() >= overall_deadline {
        return Err(StealthError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "fallback profile tail deadline expired before Client Finished",
        )));
    }

    // Complete handshake with coalesced CCS (at most once) + [ALPS Client EE ||]
    // Client Finished so OpenSSL/Nginx/rustls/BoringSSL/Cloudflare servers emit
    // their post-handshake NewSessionTicket records.
    let client_flight = build_client_second_flight(
        &mut io,
        suite,
        &hs_secrets,
        &mut transcript,
        client_sent_ccs,
        negotiated_alps,
    )?;
    match io.write_raw_all(&client_flight).await {
        Ok(()) => {}
        Err(StealthError::Io(err)) if err.kind() == io::ErrorKind::TimedOut => {
            return Err(StealthError::Io(err));
        }
        Err(_) => {
            hit_terminal_or_error = true;
        }
    }
    if let Ok(write_app) = RecordCipher::from_secret(suite, app_secrets.client_app_secret) {
        io.set_write_cipher(write_app);
    }

    // Listen for post-Client-Finished NewSessionTicket records with early exit
    // on peer EOF, `close_notify`, non-NST data, or inter-record silence gap.
    let mut post_handshake_nst_lens = Vec::new();
    if !hit_terminal_or_error && !post_hs_window.is_zero() && read_app_installed {
        let inner_deadline = overall_deadline
            .checked_sub(Duration::from_millis(25))
            .unwrap_or(overall_deadline);
        let post_hs_deadline = (tokio::time::Instant::now() + post_hs_window).min(inner_deadline);
        while post_handshake_nst_lens.len() < MAX_MIRRORED_POST_HS_RECORDS {
            let remaining = post_hs_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let step = if post_handshake_nst_lens.is_empty() {
                remaining
            } else {
                remaining.min(Duration::from_millis(150))
            };
            match tokio::time::timeout(step, io.read_record()).await {
                Ok(Ok((inner_type, plaintext))) => {
                    let lens = io.take_encrypted_record_lens();
                    if inner_type == CT_HANDSHAKE
                        && plaintext.first().copied() == Some(HS_NEW_SESSION_TICKET)
                    {
                        post_handshake_nst_lens.extend(lens);
                    } else {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    }

    let mut profile = FallbackProfile {
        cipher_suite: Some(suite),
        key_share_group: Some(selected_group),
        sh_ext_order,
        sent_ccs: server_sent_ccs,
        flight_record_lens,
        total_flight_bytes,
        initial_flight_nst_lens,
        post_handshake_record_lens: post_handshake_nst_lens.clone(),
        post_handshake_nst_lens,
        ..FallbackProfile::default()
    };
    profile.record_split_rtt_sample(rtt_sample.connect, rtt_sample.ch_sh, rtt_sample.total);
    Ok(profile)
}

/// Performs a lightweight `ClientHello -> ServerHello` probe to measure wire
/// handshake RTT without completing the full TLS 1.3 flight.
pub(crate) async fn probe_server_handshake_rtt<S>(
    stream: S,
    sni: &str,
    probe_started_at: tokio::time::Instant,
    connect_rtt: Duration,
) -> Result<SplitRttSample, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut rng = rand::rngs::OsRng;
    let built = build_client_hello(&mut rng, FingerprintProfile::Chrome, sni, None, true)?;

    let mut io = HandshakeIo::new(stream, BytesMut::new());
    let ch_sent_at = tokio::time::Instant::now();
    io.write_raw_all(&built.wire_record).await?;

    let mut reader = HandshakeMessageReader::new();
    let (sh_type, sh_raw) = reader.read_message(&mut io).await?;
    let ch_sh_rtt = ch_sent_at.elapsed();
    let total_rtt = probe_started_at.elapsed();
    if sh_type != HS_SERVER_HELLO {
        return Err(StealthError::Protocol(format!(
            "expected ServerHello (2) during RTT probe, got {sh_type}"
        )));
    }
    if !reader.is_empty() {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(
            "trailing handshake bytes after ServerHello during RTT probe".to_owned(),
        ));
    }
    let sh = parse_server_hello(&sh_raw[4..]).map_err(|(_, e)| e)?;
    if sh.session_id != built.session_id {
        return Err(StealthError::Protocol(
            "ServerHello legacy_session_id_echo mismatch during RTT probe".to_owned(),
        ));
    }
    Ok(SplitRttSample {
        connect: connect_rtt,
        ch_sh: ch_sh_rtt,
        total: total_rtt,
    })
}

/// Maximum total end-to-end budget spent on REALITY fallback spidering
/// (initial request write/flush, response read & control ACKs, `GOAWAY`, and
/// `close_notify` shutdown; comfortably inside `uk-client`'s 5–10s connect
/// timeout).
const SPIDER_READ_BUDGET: Duration = Duration::from_millis(650);

/// Maximum HTTP/2 frame payload accepted by the fallback spider reader (64 KiB).
const MAX_SPIDER_FRAME_LEN: usize = 65_536;

/// Maximum buffered bytes retained by the fallback spider reader (128 KiB).
const MAX_SPIDER_BUF_LEN: usize = 128 * 1024;

/// Maximum total HTTP/2 control ACKs (`SETTINGS ACK` + `PING ACK`) emitted in a
/// single fallback spider interaction (prevents control-frame amplification).
const MAX_SPIDER_CONTROL_ACKS: usize = 8;

/// Maximum total HTTP/2 server frames processed in a single fallback spider
/// interaction.
const MAX_SPIDER_FRAMES: usize = 64;

pub(crate) const CHROME_SPIDER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
pub(crate) const CHROME_SEC_CH_UA: &str =
    "\"Chromium\";v=\"155\", \"Google Chrome\";v=\"155\", \"Not/A)Brand\";v=\"99\"";
const CHROME_SPIDER_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
const CHROME_SPIDER_ACCEPT_LANG: &str = "en-US,en;q=0.9";

pub(crate) const FIREFOX_SPIDER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0";
const FIREFOX_SPIDER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
const FIREFOX_SPIDER_ACCEPT_LANG: &str = "en-US,en;q=0.5";

const SPIDER_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

/// Sanitizes `spider_path` for HTTP/2 and HTTP/1.1 fallback spider requests,
/// falling back to `"/"` if the path does not begin with `'/'` or contains
/// control characters (including `\r`, `\n`, `\0`) or ASCII whitespace.
pub(crate) fn sanitize_spider_path(spider_path: &str) -> &str {
    if spider_path.starts_with('/')
        && !spider_path
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace())
    {
        spider_path
    } else {
        "/"
    }
}

/// Sends a realistic benign HTTP/2 (`PRI + SETTINGS + WINDOW_UPDATE + HPACK
/// Huffman HEADERS GET <spider_path> + SETTINGS ACK + GOAWAY`) or HTTP/1.1
/// (`GET <spider_path>`) request on a detected REALITY fallback stream and
/// closes cleanly via encrypted `close_notify` with zero UK protocol bytes.
pub(crate) async fn perform_benign_fallback_spider<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut StealthStream<S>,
    profile: FingerprintProfile,
    sni: &str,
    spider_path: &str,
) {
    perform_benign_fallback_spider_with_budget(
        stream,
        profile,
        sni,
        spider_path,
        SPIDER_READ_BUDGET,
    )
    .await;
}

/// Maximum close reserve carved out of the unified spider budget so a silent
/// peer that waits for EOF still receives `GOAWAY` + `close_notify` within the
/// single end-to-end deadline.
const MAX_SPIDER_CLOSE_RESERVE: Duration = Duration::from_millis(150);

pub(crate) async fn perform_benign_fallback_spider_with_budget<
    S: AsyncRead + AsyncWrite + Unpin,
>(
    stream: &mut StealthStream<S>,
    profile: FingerprintProfile,
    sni: &str,
    spider_path: &str,
    budget: Duration,
) {
    let start = tokio::time::Instant::now();
    let close_reserve = (budget / 4).min(MAX_SPIDER_CLOSE_RESERVE);
    let deadline = start
        .checked_add(budget)
        .unwrap_or_else(|| start + SPIDER_READ_BUDGET);
    let read_deadline = start
        .checked_add(budget.saturating_sub(close_reserve))
        .unwrap_or(deadline);
    let path = sanitize_spider_path(spider_path);
    let cookie_pad_len = rand::rngs::OsRng.gen_range(16_usize..=64_usize);
    let cookie_val = format!("padding={}", "0".repeat(cookie_pad_len));

    if stream.alpn_protocol() == b"h2" {
        let mut h2_flight = Vec::with_capacity(512);
        // 1. HTTP/2 client connection preface.
        h2_flight.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // 2. Profile-matched SETTINGS frame and connection-level WINDOW_UPDATE.
        let (settings_payload, window_update): ([u8; 24], u32) = match profile {
            FingerprintProfile::Chrome => (
                [
                    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // HEADER_TABLE_SIZE = 65536
                    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // ENABLE_PUSH = 0
                    0x00, 0x04, 0x00, 0x60, 0x00, 0x00, // INITIAL_WINDOW_SIZE = 6291456
                    0x00, 0x06, 0x00, 0x04, 0x00, 0x00, // MAX_HEADER_LIST_SIZE = 262144
                ],
                15_663_105,
            ),
            FingerprintProfile::Firefox => (
                [
                    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // HEADER_TABLE_SIZE = 65536
                    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // ENABLE_PUSH = 0
                    0x00, 0x04, 0x00, 0x02, 0x00, 0x00, // INITIAL_WINDOW_SIZE = 131072
                    0x00, 0x05, 0x00, 0x00, 0x40, 0x00, // MAX_FRAME_SIZE = 16384
                ],
                12_517_377,
            ),
        };
        append_h2_frame(&mut h2_flight, 0x04, 0x00, 0, &settings_payload);
        // 3. Connection-level WINDOW_UPDATE.
        append_h2_frame(&mut h2_flight, 0x08, 0x00, 0, &window_update.to_be_bytes());
        // 4. Stream 1 HEADERS (GET <path>, END_STREAM | END_HEADERS = 0x05).
        let header_block = encode_h2_get_headers(profile, sni, path, &cookie_val);
        append_h2_frame(&mut h2_flight, 0x01, 0x05, 1, &header_block);

        if spider_write_all_flushed(stream, &h2_flight, deadline).await != SpiderWriteStatus::Ok {
            return;
        }

        // Read server frames within `read_deadline` (reserving `close_reserve`
        // inside `deadline` for clean GOAWAY + close_notify), replying with
        // bounded SETTINGS ACK / PING ACK like a real HTTP/2 browser client.
        if !read_spider_h2_server_frames(stream, read_deadline).await {
            return;
        }

        // Clean GOAWAY (last_stream_id = 0, error_code = NO_ERROR).
        let mut goaway = Vec::with_capacity(17);
        append_h2_frame(&mut goaway, 0x07, 0x00, 0, &[0_u8; 8]);
        if spider_write_all_flushed(stream, &goaway, deadline).await != SpiderWriteStatus::Ok {
            return;
        }
    } else {
        let req = match profile {
            FingerprintProfile::Chrome => format!(
                "GET {path} HTTP/1.1\r\nHost: {sni}\r\nCache-Control: max-age=0\r\nSec-CH-UA: {CHROME_SEC_CH_UA}\r\nSec-CH-UA-Mobile: ?0\r\nSec-CH-UA-Platform: \"Windows\"\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: {CHROME_SPIDER_UA}\r\nAccept: {CHROME_SPIDER_ACCEPT}\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\nAccept-Encoding: {SPIDER_ACCEPT_ENCODING}\r\nAccept-Language: {CHROME_SPIDER_ACCEPT_LANG}\r\nCookie: {cookie_val}\r\nPriority: u=0, i\r\nConnection: close\r\n\r\n"
            ),
            FingerprintProfile::Firefox => format!(
                "GET {path} HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: {FIREFOX_SPIDER_UA}\r\nAccept: {FIREFOX_SPIDER_ACCEPT}\r\nAccept-Language: {FIREFOX_SPIDER_ACCEPT_LANG}\r\nAccept-Encoding: {SPIDER_ACCEPT_ENCODING}\r\nUpgrade-Insecure-Requests: 1\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: none\r\nSec-Fetch-User: ?1\r\nPriority: u=0, i\r\nCookie: {cookie_val}\r\nConnection: close\r\n\r\n"
            ),
        };
        if spider_write_all_flushed(stream, req.as_bytes(), deadline).await != SpiderWriteStatus::Ok
        {
            return;
        }
        let mut buf = [0_u8; 2048];
        if tokio::time::Instant::now() < read_deadline {
            let _ = tokio::time::timeout_at(read_deadline, stream.read(&mut buf)).await;
        }
    }
    spider_shutdown(stream, deadline).await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpiderWriteStatus {
    Ok,
    ExpiredBeforeWrite,
    FailedOrTimedOut,
}

async fn spider_write_all_flushed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut StealthStream<S>,
    data: &[u8],
    deadline: tokio::time::Instant,
) -> SpiderWriteStatus {
    if tokio::time::Instant::now() >= deadline {
        return SpiderWriteStatus::ExpiredBeforeWrite;
    }
    match tokio::time::timeout_at(deadline, async {
        stream.write_all(data).await?;
        stream.flush().await
    })
    .await
    {
        Ok(Ok(())) => SpiderWriteStatus::Ok,
        Ok(Err(_)) | Err(_) => SpiderWriteStatus::FailedOrTimedOut,
    }
}

async fn spider_shutdown<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut StealthStream<S>,
    deadline: tokio::time::Instant,
) {
    if tokio::time::Instant::now() >= deadline {
        return;
    }
    let _ = tokio::time::timeout_at(deadline, stream.shutdown()).await;
}

async fn spider_send_control_ack<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut StealthStream<S>,
    frame: &[u8],
    control_acks_sent: &mut usize,
    deadline: tokio::time::Instant,
) -> SpiderWriteStatus {
    if *control_acks_sent >= MAX_SPIDER_CONTROL_ACKS || tokio::time::Instant::now() >= deadline {
        return SpiderWriteStatus::ExpiredBeforeWrite;
    }
    let status = spider_write_all_flushed(stream, frame, deadline).await;
    if status == SpiderWriteStatus::Ok {
        *control_acks_sent += 1;
    }
    status
}

async fn read_spider_h2_server_frames<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut StealthStream<S>,
    deadline: tokio::time::Instant,
) -> bool {
    let mut buf = BytesMut::with_capacity(4096);
    let mut tmp = [0_u8; 4096];
    let mut seen_server_settings = false;
    let mut stream1_ended = false;
    let mut control_acks_sent = 0_usize;
    let mut frames_processed = 0_usize;

    loop {
        let mut should_exit = false;
        while buf.len() >= 9 {
            let frame_len =
                ((usize::from(buf[0])) << 16) | ((usize::from(buf[1])) << 8) | usize::from(buf[2]);
            if frame_len > MAX_SPIDER_FRAME_LEN {
                should_exit = true;
                break;
            }
            if buf.len() < 9 + frame_len {
                break;
            }
            frames_processed += 1;
            if frames_processed > MAX_SPIDER_FRAMES {
                should_exit = true;
                break;
            }
            let frame = buf.split_to(9 + frame_len);
            let ftype = frame[3];
            let flags = frame[4];
            let stream_id =
                u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]) & 0x7fff_ffff;
            let payload = &frame[9..];

            match ftype {
                0x04 if stream_id == 0 && (flags & 0x01 == 0) && payload.len() % 6 == 0 => {
                    // SETTINGS: RFC 9113 §6.5 requires stream_id == 0 and a payload
                    // multiple of 6 bytes; ACK non-ACK server SETTINGS within cap.
                    let ack = [0x00_u8, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00];
                    match spider_send_control_ack(stream, &ack, &mut control_acks_sent, deadline)
                        .await
                    {
                        SpiderWriteStatus::Ok => seen_server_settings = true,
                        SpiderWriteStatus::ExpiredBeforeWrite => {
                            should_exit = true;
                            break;
                        }
                        SpiderWriteStatus::FailedOrTimedOut => return false,
                    }
                }
                0x06 if stream_id == 0 && (flags & 0x01 == 0) && payload.len() == 8 => {
                    // PING: RFC 9113 §6.7 requires stream_id == 0 and 8-byte payload;
                    // echo with ACK flag within cap.
                    let mut pong = Vec::with_capacity(17);
                    append_h2_frame(&mut pong, 0x06, 0x01, 0, payload);
                    match spider_send_control_ack(stream, &pong, &mut control_acks_sent, deadline)
                        .await
                    {
                        SpiderWriteStatus::Ok => {}
                        SpiderWriteStatus::ExpiredBeforeWrite => {
                            should_exit = true;
                            break;
                        }
                        SpiderWriteStatus::FailedOrTimedOut => return false,
                    }
                }
                0x01 | 0x00 if stream_id == 1 && (flags & 0x01 != 0) => {
                    stream1_ended = true;
                }
                0x03 if stream_id == 1 => {
                    stream1_ended = true;
                }
                0x07 => {
                    should_exit = true;
                    break;
                }
                _ => {}
            }
        }
        if should_exit || (seen_server_settings && stream1_ended) || buf.len() >= MAX_SPIDER_BUF_LEN
        {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    true
}

fn append_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Encodes an RFC 7541 HPACK header block for a benign `GET <path>` request
/// matching `profile`'s pseudo-header ordering, modern browser navigation
/// headers, and RFC 7541 Appendix B Huffman string compression.
pub(crate) fn encode_h2_get_headers(
    profile: FingerprintProfile,
    sni: &str,
    path: &str,
    cookie: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let encode_path = |buf: &mut Vec<u8>| {
        if path == "/" {
            buf.push(0x84); // :path: / (static index 4)
        } else if path == "/index.html" {
            buf.push(0x85); // :path: /index.html (static index 5)
        } else {
            hpack_literal_indexed_name(buf, 4, path.as_bytes(), true);
        }
    };

    match profile {
        FingerprintProfile::Chrome => {
            // Chrome pseudo-header order: :method, :authority, :scheme, :path
            out.push(0x82); // :method: GET (static index 2)
            hpack_literal_indexed_name(&mut out, 1, sni.as_bytes(), true); // :authority
            out.push(0x87); // :scheme: https (static index 7)
            encode_path(&mut out);

            hpack_literal_indexed_name(&mut out, 24, b"max-age=0", true); // cache-control
            hpack_literal_new_name(&mut out, b"sec-ch-ua", CHROME_SEC_CH_UA.as_bytes(), true);
            hpack_literal_new_name(&mut out, b"sec-ch-ua-mobile", b"?0", true);
            hpack_literal_new_name(&mut out, b"sec-ch-ua-platform", b"\"Windows\"", true);
            hpack_literal_new_name(&mut out, b"upgrade-insecure-requests", b"1", true);
            hpack_literal_indexed_name(&mut out, 58, CHROME_SPIDER_UA.as_bytes(), true); // user-agent
            hpack_literal_indexed_name(&mut out, 19, CHROME_SPIDER_ACCEPT.as_bytes(), true); // accept
            hpack_literal_new_name(&mut out, b"sec-fetch-site", b"none", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-mode", b"navigate", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-user", b"?1", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-dest", b"document", true);
            hpack_literal_indexed_name(&mut out, 16, SPIDER_ACCEPT_ENCODING.as_bytes(), true); // accept-encoding
            hpack_literal_indexed_name(&mut out, 17, CHROME_SPIDER_ACCEPT_LANG.as_bytes(), true); // accept-language
            hpack_literal_indexed_name(&mut out, 32, cookie.as_bytes(), false); // cookie (no index)
            hpack_literal_new_name(&mut out, b"priority", b"u=0, i", true);
        }
        FingerprintProfile::Firefox => {
            // Firefox pseudo-header order: :method, :path, :authority, :scheme
            out.push(0x82); // :method: GET (static index 2)
            encode_path(&mut out);
            hpack_literal_indexed_name(&mut out, 1, sni.as_bytes(), true); // :authority
            out.push(0x87); // :scheme: https (static index 7)

            hpack_literal_indexed_name(&mut out, 58, FIREFOX_SPIDER_UA.as_bytes(), true); // user-agent
            hpack_literal_indexed_name(&mut out, 19, FIREFOX_SPIDER_ACCEPT.as_bytes(), true); // accept
            hpack_literal_indexed_name(&mut out, 17, FIREFOX_SPIDER_ACCEPT_LANG.as_bytes(), true); // accept-language
            hpack_literal_indexed_name(&mut out, 16, SPIDER_ACCEPT_ENCODING.as_bytes(), true); // accept-encoding
            hpack_literal_new_name(&mut out, b"upgrade-insecure-requests", b"1", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-dest", b"document", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-mode", b"navigate", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-site", b"none", true);
            hpack_literal_new_name(&mut out, b"sec-fetch-user", b"?1", true);
            hpack_literal_new_name(&mut out, b"priority", b"u=0, i", true);
            hpack_literal_indexed_name(&mut out, 32, cookie.as_bytes(), false); // cookie (no index)
        }
    }
    out
}

/// Encodes an RFC 7541 §6.2.1 / §6.2.2 literal header field using a
/// static-table name index and Huffman-compressed string value when shorter.
pub(crate) fn hpack_literal_indexed_name(
    out: &mut Vec<u8>,
    name_index: usize,
    value: &[u8],
    incremental: bool,
) {
    if incremental {
        hpack_encode_int(out, 0x40, 6, name_index);
    } else {
        hpack_encode_int(out, 0x00, 4, name_index);
    }
    hpack_encode_string(out, value);
}

/// Encodes an RFC 7541 §6.2.1 / §6.2.2 literal header field with a new name.
pub(crate) fn hpack_literal_new_name(
    out: &mut Vec<u8>,
    name: &[u8],
    value: &[u8],
    incremental: bool,
) {
    out.push(if incremental { 0x40 } else { 0x00 });
    hpack_encode_string(out, name);
    hpack_encode_string(out, value);
}

/// Encodes an RFC 7541 §5.2 string literal, selecting Huffman coding (`H=1`)
/// strictly when it produces a shorter representation than raw octets.
pub(crate) fn hpack_encode_string(out: &mut Vec<u8>, value: &[u8]) {
    let huff_len = hpack_huffman_len(value);
    if huff_len < value.len() {
        hpack_encode_int(out, 0x80, 7, huff_len);
        hpack_append_huffman(out, value);
    } else {
        hpack_encode_int(out, 0x00, 7, value.len());
        out.extend_from_slice(value);
    }
}

/// Computes the byte length of `bytes` encoded under RFC 7541 Appendix B
/// Huffman coding.
pub(crate) fn hpack_huffman_len(bytes: &[u8]) -> usize {
    let bits: usize = bytes
        .iter()
        .map(|&b| usize::from(HPACK_HUFFMAN_CODE_LENS[usize::from(b)]))
        .sum();
    bits.div_ceil(8)
}

/// Appends RFC 7541 Appendix B Huffman-encoded bytes with EOS-prefix `1`-bit
/// padding on the final partial byte.
pub(crate) fn hpack_append_huffman(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut cur: u64 = 0;
    let mut nbits: u8 = 0;
    for &b in bytes {
        let code = u64::from(HPACK_HUFFMAN_CODES[usize::from(b)]);
        let len = HPACK_HUFFMAN_CODE_LENS[usize::from(b)];
        cur = (cur << len) | code;
        nbits += len;
        while nbits >= 8 {
            nbits -= 8;
            out.push((cur >> nbits) as u8);
            cur &= (1_u64 << nbits) - 1;
        }
    }
    if nbits > 0 {
        let pad = 8 - nbits;
        let last = ((cur << pad) | ((1_u64 << pad) - 1)) as u8;
        out.push(last);
    }
}

/// RFC 7541 Appendix B Huffman codes (MSB-aligned integer values).
#[allow(clippy::unreadable_literal)]
pub(crate) const HPACK_HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

/// RFC 7541 Appendix B Huffman code bit lengths (5..=30 bits).
pub(crate) const HPACK_HUFFMAN_CODE_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// Encodes an RFC 7541 §5.1 integer with an `n`-bit prefix.
fn hpack_encode_int(out: &mut Vec<u8>, mask: u8, prefix_bits: u8, mut value: usize) {
    let max_prefix = (1_usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(mask | (value as u8));
        return;
    }
    out.push(mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

struct CompletedServerHello {
    suite: CipherSuite,
    selected_group: u16,
    transcript: Transcript,
    hs_secrets: HandshakeSecrets,
    auth_key: Option<Zeroizing<[u8; 32]>>,
    sent_ccs: bool,
    sh_ext_order: Vec<u16>,
    offered_signature_algorithms: Vec<u16>,
    first_sh_rtt: Duration,
    ch_sh_rtt: Duration,
}

pub(crate) struct HrrClientHello2 {
    pub(crate) wire_record: Vec<u8>,
    pub(crate) handshake_msg: Vec<u8>,
    pub(crate) x25519_priv: Option<agreement::PrivateKey>,
    pub(crate) pq_x25519_priv: Option<agreement::PrivateKey>,
    pub(crate) mlkem_dk: Option<kem::DecapsulationKey>,
    pub(crate) p256_priv: Option<agreement::PrivateKey>,
    pub(crate) p384_priv: Option<agreement::PrivateKey>,
    pub(crate) p521_priv: Option<agreement::PrivateKey>,
}

const fn is_grease_u16(val: u16) -> bool {
    let hi = (val >> 8) as u8;
    let lo = (val & 0xff) as u8;
    hi == lo && (lo & 0x0f) == 0x0a
}

/// Processes `ServerHello` (including at most one `HelloRetryRequest`), computes
/// the shared secret, updates the transcript, and derives `HandshakeSecrets`.
#[allow(clippy::too_many_lines)]
async fn complete_server_hello<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut HandshakeIo<S>,
    built: BuiltClientHello,
    probe_started_at: tokio::time::Instant,
    ch_sent_at: tokio::time::Instant,
) -> Result<CompletedServerHello, StealthError> {
    let ch1 = parse_client_hello_handshake(&built.handshake_msg).ok_or_else(|| {
        StealthError::Protocol("internal error parsing serialized ClientHello1".to_owned())
    })?;

    let mut reader = HandshakeMessageReader::new();
    let (sh_type, sh_raw) = reader.read_message(io).await?;
    let ch_sh_rtt = ch_sent_at.elapsed();
    let first_sh_rtt = probe_started_at.elapsed();
    if sh_type != HS_SERVER_HELLO {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(format!(
            "expected ServerHello (2), got {sh_type}"
        )));
    }
    if !reader.is_empty() {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(
            "trailing handshake bytes after ServerHello/HelloRetryRequest in same TLS record"
                .to_owned(),
        ));
    }
    let sh = match parse_server_hello(&sh_raw[4..]) {
        Ok(sh) => sh,
        Err((alert, err)) => {
            io.send_fatal_alert_best_effort(alert).await;
            return Err(err);
        }
    };
    if sh.session_id != built.session_id {
        io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
            .await;
        return Err(StealthError::Protocol(
            "ServerHello legacy_session_id_echo mismatch".to_owned(),
        ));
    }
    if !ch1.cipher_suites.contains(&(sh.cipher_suite as u16)) {
        io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
            .await;
        return Err(StealthError::Protocol(
            "ServerHello chose unoffered cipher suite".to_owned(),
        ));
    }

    let suite = sh.cipher_suite;
    let mut transcript = Transcript::new(suite);
    transcript.update(&built.handshake_msg);

    let auth_key = built.keys.auth_key;
    let mut x25519_priv = Some(built.keys.x25519_priv);
    let mut pq_x25519_priv = built.keys.pq_x25519_priv;
    let mut mlkem_dk = Some(built.keys.mlkem_dk);
    let mut p256_priv = built.keys.p256_priv;
    let mut p384_priv: Option<agreement::PrivateKey> = None;
    let mut p521_priv: Option<agreement::PrivateKey> = None;
    let mut sent_ccs = false;

    let final_sh = if sh.is_hrr {
        if sh.hrr_selected_group.is_none() && sh.hrr_cookie.is_none() {
            io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                .await;
            return Err(StealthError::Protocol(
                "empty HelloRetryRequest (neither key_share nor cookie)".to_owned(),
            ));
        }
        if let Some(req_group) = sh.hrr_selected_group {
            if !ch1.supported_groups.contains(&req_group) {
                io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "HelloRetryRequest requested unoffered group 0x{req_group:04x}"
                )));
            }
            if ch1.key_shares.iter().any(|(g, _)| *g == req_group) {
                io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "HelloRetryRequest requested group 0x{req_group:04x} already present in ClientHello1"
                )));
            }
        }

        transcript.replace_with_message_hash();
        transcript.update(&sh_raw);

        let retry = match build_hrr_client_hello2(
            &built.handshake_msg,
            sh.hrr_selected_group,
            sh.hrr_cookie.as_deref(),
        ) {
            Ok(r) => r,
            Err(err) => {
                io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                    .await;
                return Err(err);
            }
        };
        if sh.hrr_selected_group.is_some() {
            x25519_priv = retry.x25519_priv;
            pq_x25519_priv = retry.pq_x25519_priv;
            mlkem_dk = retry.mlkem_dk;
            p256_priv = retry.p256_priv;
            p384_priv = retry.p384_priv;
            p521_priv = retry.p521_priv;
        }

        let mut hrr_flight = Vec::with_capacity(FAKE_CCS_RECORD.len() + retry.wire_record.len());
        hrr_flight.extend_from_slice(&FAKE_CCS_RECORD);
        hrr_flight.extend_from_slice(&retry.wire_record);
        io.write_raw_all(&hrr_flight).await?;
        sent_ccs = true;
        transcript.update(&retry.handshake_msg);

        let (second_type, second_raw) = reader.read_message(io).await?;
        if second_type != HS_SERVER_HELLO {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(format!(
                "expected second ServerHello after HRR, got {second_type}"
            )));
        }
        if !reader.is_empty() {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(
                "trailing handshake bytes after second ServerHello in same TLS record".to_owned(),
            ));
        }
        let second_sh = match parse_server_hello(&second_raw[4..]) {
            Ok(sh2) => sh2,
            Err((alert, err)) => {
                io.send_fatal_alert_best_effort(alert).await;
                return Err(err);
            }
        };
        if second_sh.is_hrr {
            io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                .await;
            return Err(StealthError::Protocol(
                "received consecutive HelloRetryRequest".to_owned(),
            ));
        }
        if second_sh.cipher_suite != suite || second_sh.session_id != built.session_id {
            io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                .await;
            return Err(StealthError::Protocol(
                "second ServerHello changed suite or session_id".to_owned(),
            ));
        }
        if let Some(req_group) = sh.hrr_selected_group {
            if second_sh.server_key_share.as_ref().map(|(g, _)| *g) != Some(req_group) {
                io.send_fatal_alert_best_effort(TlsAlert::IllegalParameter)
                    .await;
                return Err(StealthError::Protocol(
                    "second ServerHello key_share group did not match HRR selection".to_owned(),
                ));
            }
        }
        transcript.update(&second_raw);
        second_sh
    } else {
        transcript.update(&sh_raw);
        sh
    };

    let sh_ext_order = final_sh.ext_order;
    let Some((server_group, server_share)) = final_sh.server_key_share else {
        io.send_fatal_alert_best_effort(TlsAlert::MissingExtension)
            .await;
        return Err(StealthError::Protocol(
            "ServerHello missing key_share extension".to_owned(),
        ));
    };

    let shared_secret_res: Result<Zeroizing<Vec<u8>>, (TlsAlert, StealthError)> = match server_group
    {
        GROUP_X25519 => {
            let pk_res: Result<[u8; X25519_KEY_LEN], _> = server_share.as_slice().try_into();
            match (pk_res, x25519_priv) {
                (Ok(pk), Some(priv_key)) => x25519_agree(&priv_key, &pk)
                    .map(|ss| Zeroizing::new(ss.to_vec()))
                    .map_err(|e| (TlsAlert::IllegalParameter, e)),
                (Err(_), _) => Err((
                    TlsAlert::IllegalParameter,
                    StealthError::Protocol("invalid X25519 server key_share length".to_owned()),
                )),
                (_, None) => Err((
                    TlsAlert::IllegalParameter,
                    StealthError::Protocol("server chose unoffered X25519 group".to_owned()),
                )),
            }
        }
        GROUP_X25519_MLKEM768 => {
            if server_share.len() == MLKEM768_CT_LEN + X25519_KEY_LEN {
                // Firefox shares `x25519_priv` across standalone X25519 and X25519MLKEM768.
                match (mlkem_dk, pq_x25519_priv.or(x25519_priv)) {
                    (Some(dk), Some(pq_x)) => {
                        let server_x25519_res: Result<[u8; X25519_KEY_LEN], _> =
                            server_share[MLKEM768_CT_LEN..].try_into();
                        match (
                            dk.decapsulate(kem::Ciphertext::from(&server_share[..MLKEM768_CT_LEN])),
                            server_x25519_res,
                        ) {
                            (Ok(mlkem_ss), Ok(server_x25519)) => {
                                match x25519_agree(&pq_x, &server_x25519) {
                                    Ok(x25519_ss) => {
                                        let mut combined = Zeroizing::new(Vec::with_capacity(64));
                                        combined.extend_from_slice(mlkem_ss.as_ref());
                                        combined.extend_from_slice(&*x25519_ss);
                                        Ok(combined)
                                    }
                                    Err(e) => Err((TlsAlert::IllegalParameter, e)),
                                }
                            }
                            _ => Err((
                                TlsAlert::IllegalParameter,
                                StealthError::Crypto("ml-kem-768 decapsulate"),
                            )),
                        }
                    }
                    _ => Err((
                        TlsAlert::IllegalParameter,
                        StealthError::Protocol(
                            "server chose unoffered X25519MLKEM768 group".to_owned(),
                        ),
                    )),
                }
            } else {
                Err((
                    TlsAlert::IllegalParameter,
                    StealthError::Protocol(format!(
                        "invalid X25519MLKEM768 server share length {}",
                        server_share.len()
                    )),
                ))
            }
        }
        GROUP_SECP256R1 => agree_ecdh(p256_priv, &agreement::ECDH_P256, &server_share, "secp256r1"),
        GROUP_SECP384R1 => agree_ecdh(p384_priv, &agreement::ECDH_P384, &server_share, "secp384r1"),
        GROUP_SECP521R1 => agree_ecdh(p521_priv, &agreement::ECDH_P521, &server_share, "secp521r1"),
        other => Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol(format!(
                "unsupported ServerHello key_share group 0x{other:04x}"
            )),
        )),
    };

    let shared_secret = match shared_secret_res {
        Ok(ss) => ss,
        Err((alert, err)) => {
            io.send_fatal_alert_best_effort(alert).await;
            return Err(err);
        }
    };

    let ch_sh_hash = transcript.current_hash();
    let hs_secrets = HandshakeSecrets::derive(suite, &shared_secret, &ch_sh_hash)?;
    Ok(CompletedServerHello {
        suite,
        selected_group: server_group,
        transcript,
        hs_secrets,
        auth_key,
        sent_ccs,
        sh_ext_order,
        offered_signature_algorithms: ch1.signature_algorithms,
        first_sh_rtt,
        ch_sh_rtt,
    })
}

fn agree_ecdh(
    priv_opt: Option<agreement::PrivateKey>,
    alg: &'static agreement::Algorithm,
    server_share: &[u8],
    group_name: &'static str,
) -> Result<Zeroizing<Vec<u8>>, (TlsAlert, StealthError)> {
    let priv_key = priv_opt.ok_or_else(|| {
        (
            TlsAlert::IllegalParameter,
            StealthError::Protocol(format!("server chose unoffered {group_name} group")),
        )
    })?;
    let peer = agreement::UnparsedPublicKey::new(alg, server_share);
    agreement::agree(
        &priv_key,
        peer,
        (
            TlsAlert::IllegalParameter,
            StealthError::Crypto("ecdh agree"),
        ),
        |ss| Ok(Zeroizing::new(ss.to_vec())),
    )
}

/// Builds an RFC 8446 §4.1.2 `ClientHello2` responding to a `HelloRetryRequest`
/// by preserving `ClientHello1` verbatim (`random`, `session_id`, `cipher_suites`,
/// `compression_methods`, and all non-HRR extensions in exact `CH1` wire order)
/// while updating `key_share` in-place (if `requested_group` is `Some`) and/or
/// adding/updating `cookie` (if `cookie` is `Some`).
#[allow(clippy::too_many_lines)]
pub(crate) fn build_hrr_client_hello2(
    ch1_handshake_msg: &[u8],
    requested_group: Option<u16>,
    cookie: Option<&[u8]>,
) -> Result<HrrClientHello2, StealthError> {
    if ch1_handshake_msg.len() < 4 || ch1_handshake_msg[0] != 0x01 {
        return Err(StealthError::Protocol(
            "invalid ClientHello1 handshake message".to_owned(),
        ));
    }
    let ch1_body_len = ((usize::from(ch1_handshake_msg[1])) << 16)
        | ((usize::from(ch1_handshake_msg[2])) << 8)
        | usize::from(ch1_handshake_msg[3]);
    if ch1_handshake_msg.len() != 4 + ch1_body_len {
        return Err(StealthError::Protocol(
            "ClientHello1 handshake length mismatch".to_owned(),
        ));
    }
    let body = &ch1_handshake_msg[4..];
    if body.len() < 35 {
        return Err(StealthError::Protocol("truncated ClientHello1".to_owned()));
    }
    let sid_len = usize::from(body[34]);
    let mut pos = 35 + sid_len;
    if body.len() < pos + 2 {
        return Err(StealthError::Protocol(
            "truncated ClientHello1 cipher_suites".to_owned(),
        ));
    }
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cs_len;
    if body.len() < pos + 1 {
        return Err(StealthError::Protocol(
            "truncated ClientHello1 compression_methods".to_owned(),
        ));
    }
    let comp_len = usize::from(body[pos]);
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return Err(StealthError::Protocol(
            "truncated ClientHello1 extensions".to_owned(),
        ));
    }
    let prefix_before_exts = &body[..pos];
    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() != pos + ext_total {
        return Err(StealthError::Protocol(
            "ClientHello1 extensions length mismatch".to_owned(),
        ));
    }

    let mut ch1_exts: Vec<(u16, &[u8])> = Vec::new();
    let mut ext_pos = pos;
    let ext_end = pos + ext_total;
    while ext_pos < ext_end {
        if ext_pos + 4 > ext_end {
            return Err(StealthError::Protocol(
                "truncated ClientHello1 extension header".to_owned(),
            ));
        }
        let ext_type = u16::from_be_bytes([body[ext_pos], body[ext_pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[ext_pos + 2], body[ext_pos + 3]]));
        ext_pos += 4;
        if ext_pos + ext_len > ext_end {
            return Err(StealthError::Protocol(
                "truncated ClientHello1 extension body".to_owned(),
            ));
        }
        ch1_exts.push((ext_type, &body[ext_pos..ext_pos + ext_len]));
        ext_pos += ext_len;
    }

    let mut x25519_priv = None;
    let mut pq_x25519_priv = None;
    let mut mlkem_dk = None;
    let mut p256_priv = None;
    let mut p384_priv = None;
    let mut p521_priv = None;

    let replacement_key_share: Option<(u16, Vec<u8>)> = match requested_group {
        Some(GROUP_X25519) => {
            let priv_k = agreement::PrivateKey::generate(&agreement::X25519)
                .map_err(|_| StealthError::Crypto("hrr x25519 keygen"))?;
            let pub_k = priv_k
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("hrr x25519 pubkey"))?;
            x25519_priv = Some(priv_k);
            Some((GROUP_X25519, pub_k.as_ref().to_vec()))
        }
        Some(GROUP_SECP256R1) => {
            let priv_k = agreement::PrivateKey::generate(&agreement::ECDH_P256)
                .map_err(|_| StealthError::Crypto("hrr p256 keygen"))?;
            let pub_k = priv_k
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("hrr p256 pubkey"))?;
            p256_priv = Some(priv_k);
            Some((GROUP_SECP256R1, pub_k.as_ref().to_vec()))
        }
        Some(GROUP_SECP384R1) => {
            let priv_k = agreement::PrivateKey::generate(&agreement::ECDH_P384)
                .map_err(|_| StealthError::Crypto("hrr p384 keygen"))?;
            let pub_k = priv_k
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("hrr p384 pubkey"))?;
            p384_priv = Some(priv_k);
            Some((GROUP_SECP384R1, pub_k.as_ref().to_vec()))
        }
        Some(GROUP_SECP521R1) => {
            let priv_k = agreement::PrivateKey::generate(&agreement::ECDH_P521)
                .map_err(|_| StealthError::Crypto("hrr p521 keygen"))?;
            let pub_k = priv_k
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("hrr p521 pubkey"))?;
            p521_priv = Some(priv_k);
            Some((GROUP_SECP521R1, pub_k.as_ref().to_vec()))
        }
        Some(GROUP_X25519_MLKEM768) => {
            let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
                .map_err(|_| StealthError::Crypto("hrr ml-kem-768 keygen"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| StealthError::Crypto("hrr ml-kem-768 encap"))?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| StealthError::Crypto("hrr ml-kem-768 encap bytes"))?;
            let priv_k = agreement::PrivateKey::generate(&agreement::X25519)
                .map_err(|_| StealthError::Crypto("hrr pq x25519 keygen"))?;
            let pub_k = priv_k
                .compute_public_key()
                .map_err(|_| StealthError::Crypto("hrr pq x25519 pubkey"))?;
            let mut hybrid = Vec::with_capacity(MLKEM768_ENCAP_LEN + X25519_KEY_LEN);
            hybrid.extend_from_slice(ek_bytes.as_ref());
            hybrid.extend_from_slice(pub_k.as_ref());
            pq_x25519_priv = Some(priv_k);
            mlkem_dk = Some(dk);
            Some((GROUP_X25519_MLKEM768, hybrid))
        }
        Some(other) => {
            return Err(StealthError::Protocol(format!(
                "HelloRetryRequest requested unsupported group 0x{other:04x}"
            )));
        }
        None => None,
    };

    let encoded_cookie: Option<Vec<u8>> = if let Some(cookie_bytes) = cookie {
        if cookie_bytes.is_empty() {
            return Err(StealthError::Protocol(
                "HRR cookie extension must be non-empty".to_owned(),
            ));
        }
        if cookie_bytes.len() > usize::from(u16::MAX) - 2 {
            return Err(StealthError::Protocol(
                "HRR cookie exceeds maximum 65533-byte extension payload".to_owned(),
            ));
        }
        let len_u16 = u16::try_from(cookie_bytes.len())
            .map_err(|_| StealthError::Protocol("HRR cookie exceeds 64 KiB".to_owned()))?;
        let mut buf = Vec::with_capacity(2 + cookie_bytes.len());
        buf.extend_from_slice(&len_u16.to_be_bytes());
        buf.extend_from_slice(cookie_bytes);
        Some(buf)
    } else {
        None
    };

    let mut out_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(ch1_exts.len() + 1);
    let mut cookie_inserted = false;
    for (ext_type, ext_data) in ch1_exts {
        if ext_type == EXT_KEY_SHARE {
            if let Some((group, share_bytes)) = &replacement_key_share {
                let share_len_u16 = u16::try_from(share_bytes.len()).map_err(|_| {
                    StealthError::Protocol("HRR ClientHello2 key_share exceeds 64 KiB".to_owned())
                })?;
                let entry_len = u16::try_from(4 + share_bytes.len()).map_err(|_| {
                    StealthError::Protocol(
                        "HRR ClientHello2 key_share list exceeds 64 KiB".to_owned(),
                    )
                })?;
                let mut buf = Vec::with_capacity(2 + usize::from(entry_len));
                buf.extend_from_slice(&entry_len.to_be_bytes());
                buf.extend_from_slice(&group.to_be_bytes());
                buf.extend_from_slice(&share_len_u16.to_be_bytes());
                buf.extend_from_slice(share_bytes);
                out_exts.push((EXT_KEY_SHARE, buf));
                continue;
            }
        } else if ext_type == EXT_COOKIE {
            if let Some(cookie_buf) = &encoded_cookie {
                out_exts.push((EXT_COOKIE, cookie_buf.clone()));
                cookie_inserted = true;
                continue;
            }
        }
        out_exts.push((ext_type, ext_data.to_vec()));
    }

    if let Some(cookie_buf) = encoded_cookie {
        if !cookie_inserted {
            if out_exts
                .last()
                .is_some_and(|(last_t, _)| is_grease_u16(*last_t))
            {
                let insert_idx = out_exts.len() - 1;
                out_exts.insert(insert_idx, (EXT_COOKIE, cookie_buf));
            } else {
                out_exts.push((EXT_COOKIE, cookie_buf));
            }
        }
    }

    let mut ext_bytes = Vec::with_capacity(ext_total + 64);
    for (t, b) in out_exts {
        let ext_len = u16::try_from(b.len()).map_err(|_| {
            StealthError::Protocol(format!(
                "HRR ClientHello2 extension 0x{t:04x} exceeds 64 KiB"
            ))
        })?;
        ext_bytes.extend_from_slice(&t.to_be_bytes());
        ext_bytes.extend_from_slice(&ext_len.to_be_bytes());
        ext_bytes.extend_from_slice(&b);
    }
    let ext_bytes_len = u16::try_from(ext_bytes.len()).map_err(|_| {
        StealthError::Protocol("HRR ClientHello2 extensions exceed 64 KiB".to_owned())
    })?;

    let mut ch2_body = Vec::with_capacity(prefix_before_exts.len() + 2 + ext_bytes.len());
    ch2_body.extend_from_slice(prefix_before_exts);
    ch2_body.extend_from_slice(&ext_bytes_len.to_be_bytes());
    ch2_body.extend_from_slice(&ext_bytes);

    let mut hs_msg = Vec::with_capacity(4 + ch2_body.len());
    hs_msg.push(0x01);
    hs_msg.push(((ch2_body.len() >> 16) & 0xff) as u8);
    hs_msg.push(((ch2_body.len() >> 8) & 0xff) as u8);
    hs_msg.push((ch2_body.len() & 0xff) as u8);
    hs_msg.extend_from_slice(&ch2_body);

    let wire =
        HandshakeIo::<tokio::net::TcpStream>::encode_plaintext_records(CT_HANDSHAKE, &hs_msg);

    Ok(HrrClientHello2 {
        wire_record: wire,
        handshake_msg: hs_msg,
        x25519_priv,
        pq_x25519_priv,
        mlkem_dk,
        p256_priv,
        p384_priv,
        p521_priv,
    })
}

pub(crate) struct ParsedServerHello {
    is_hrr: bool,
    session_id: [u8; 32],
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) server_key_share: Option<(u16, Vec<u8>)>,
    hrr_selected_group: Option<u16>,
    hrr_cookie: Option<Vec<u8>>,
    ext_order: Vec<u16>,
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_server_hello(
    body: &[u8],
) -> Result<ParsedServerHello, (TlsAlert, StealthError)> {
    if body.len() < 2 + 32 + 1 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated ServerHello".to_owned()),
        ));
    }
    if body[0..2] != [0x03, 0x03] {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol("ServerHello legacy_version must be 0x0303".to_owned()),
        ));
    }
    let random = &body[2..34];
    let is_hrr = random == HELLO_RETRY_REQUEST_RANDOM;
    let sid_len = usize::from(body[34]);
    let mut pos = 35;
    if sid_len != 32 {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol("ServerHello missing 32-byte session_id echo".to_owned()),
        ));
    }
    if body.len() < pos + sid_len + 2 + 1 + 2 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated ServerHello fields".to_owned()),
        ));
    }
    let session_id: [u8; 32] = body[pos..pos + 32].try_into().map_err(|_| {
        (
            TlsAlert::DecodeError,
            StealthError::Protocol("ServerHello session_id slice".to_owned()),
        )
    })?;
    pos += 32;

    let suite_raw = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let cipher_suite = CipherSuite::from_u16(suite_raw).ok_or_else(|| {
        (
            TlsAlert::IllegalParameter,
            StealthError::Protocol(format!(
                "unsupported ServerHello cipher suite 0x{suite_raw:04x}"
            )),
        )
    })?;
    pos += 2;

    if body[pos] != 0x00 {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol("ServerHello non-null compression method".to_owned()),
        ));
    }
    pos += 1;

    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len() != pos + ext_total {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("ServerHello extensions length mismatch".to_owned()),
        ));
    }

    let mut selected_tls13 = false;
    let mut server_key_share = None;
    let mut hrr_selected_group = None;
    let mut hrr_cookie = None;
    let mut ext_order = Vec::new();

    let end = pos + ext_total;
    while pos < end {
        if pos + 4 > end {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated ServerHello extension header".to_owned()),
            ));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        if ext_order.contains(&ext_type) {
            return Err((
                TlsAlert::IllegalParameter,
                StealthError::Protocol(format!(
                    "duplicate extension 0x{ext_type:04x} in ServerHello"
                )),
            ));
        }
        if ext_order.len() < 32 {
            ext_order.push(ext_type);
        }
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > end {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated ServerHello extension payload".to_owned()),
            ));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if ext_data.len() != 2 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed ServerHello supported_versions".to_owned(),
                        ),
                    ));
                }
                if ext_data != [0x03, 0x04] {
                    return Err((
                        TlsAlert::ProtocolVersion,
                        StealthError::Protocol(
                            "ServerHello did not negotiate TLS 1.3 (0x0304)".to_owned(),
                        ),
                    ));
                }
                selected_tls13 = true;
            }
            EXT_KEY_SHARE => {
                if is_hrr {
                    if ext_data.len() != 2 {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol("malformed HRR key_share extension".to_owned()),
                        ));
                    }
                    hrr_selected_group = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                } else {
                    if ext_data.len() < 4 {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol("malformed ServerHello key_share".to_owned()),
                        ));
                    }
                    let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                    let key_len = usize::from(u16::from_be_bytes([ext_data[2], ext_data[3]]));
                    if ext_data.len() != 4 + key_len || key_len == 0 {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol(
                                "ServerHello key_share length mismatch".to_owned(),
                            ),
                        ));
                    }
                    server_key_share = Some((group, ext_data[4..].to_vec()));
                }
            }
            EXT_COOKIE => {
                if !is_hrr {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "cookie extension forbidden in non-HRR ServerHello".to_owned(),
                        ),
                    ));
                }
                if ext_data.len() < 2 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol("malformed HRR cookie extension".to_owned()),
                    ));
                }
                let cookie_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                if ext_data.len() != 2 + cookie_len || cookie_len == 0 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol("HRR cookie length mismatch".to_owned()),
                    ));
                }
                hrr_cookie = Some(ext_data[2..].to_vec());
            }
            EXT_ENCRYPTED_CLIENT_HELLO => {
                if !is_hrr {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "encrypted_client_hello extension forbidden in non-HRR ServerHello"
                                .to_owned(),
                        ),
                    ));
                }
                // RFC 9849 §5.1 / §7.1: HelloRetryRequest carries an 8-byte
                // `ECHHelloRetryRequest` (`opaque confirmation[8]`) both on real
                // ECH acceptance and (MAY) as random 8 bytes in response to a
                // GREASE ECH ClientHello.
                if ext_data.len() != 8 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(format!(
                            "malformed HRR encrypted_client_hello extension length {}",
                            ext_data.len()
                        )),
                    ));
                }
            }
            _ => {
                return Err((
                    TlsAlert::UnsupportedExtension,
                    StealthError::Protocol(format!(
                        "unpermitted extension 0x{ext_type:04x} in ServerHello"
                    )),
                ));
            }
        }
    }

    if !selected_tls13 {
        return Err((
            TlsAlert::MissingExtension,
            StealthError::Protocol("ServerHello missing TLS 1.3 supported_versions".to_owned()),
        ));
    }

    Ok(ParsedServerHello {
        is_hrr,
        session_id,
        cipher_suite,
        server_key_share,
        hrr_selected_group,
        hrr_cookie,
        ext_order,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedEncryptedExtensions {
    pub(crate) alpn: Option<Vec<u8>>,
    pub(crate) negotiated_alps: bool,
    pub(crate) peer_record_size_limit: Option<u16>,
}

#[cfg(test)]
pub(crate) fn parse_encrypted_extensions_alpn(
    body: &[u8],
) -> Result<Option<Vec<u8>>, (TlsAlert, StealthError)> {
    parse_encrypted_extensions_strict(body, FingerprintProfile::Chrome, true).map(|ee| ee.alpn)
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_encrypted_extensions_strict(
    body: &[u8],
    profile: FingerprintProfile,
    sent_sni: bool,
) -> Result<ParsedEncryptedExtensions, (TlsAlert, StealthError)> {
    if body.len() < 2 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated EncryptedExtensions".to_owned()),
        ));
    }
    let ext_total = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() != 2 + ext_total {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("EncryptedExtensions length mismatch".to_owned()),
        ));
    }
    let mut pos = 2;
    let mut alpn = None;
    let mut negotiated_alps = false;
    let mut peer_record_size_limit = None;
    let mut seen_exts = Vec::new();
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated EncryptedExtensions entry".to_owned()),
            ));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        if seen_exts.contains(&ext_type) {
            return Err((
                TlsAlert::IllegalParameter,
                StealthError::Protocol(format!(
                    "duplicate extension 0x{ext_type:04x} in EncryptedExtensions"
                )),
            ));
        }
        seen_exts.push(ext_type);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > body.len() {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated EncryptedExtensions payload".to_owned()),
            ));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            EXT_SERVER_NAME => {
                if !sent_sni {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered server_name extension in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
                // RFC 6066 §3: server's server_name response MUST be empty.
                if !ext_data.is_empty() {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "non-empty server_name extension in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
            }
            EXT_SUPPORTED_GROUPS => {
                if ext_data.len() < 4 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed supported_groups extension in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                if list_len < 2 || list_len % 2 != 0 || ext_data.len() != 2 + list_len {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid supported_groups length in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
            }
            EXT_ALPN => {
                if ext_data.len() < 3 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol("malformed EncryptedExtensions ALPN".to_owned()),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                let proto_len = usize::from(ext_data[2]);
                if ext_data.len() != 2 + list_len || list_len != 1 + proto_len || proto_len == 0 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid ALPN selection in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
                let proto = &ext_data[3..3 + proto_len];
                // RFC 7301 §3.2: server MUST select one of the client's offered protocols.
                if proto != b"h2" && proto != b"http/1.1" {
                    return Err((
                        TlsAlert::IllegalParameter,
                        StealthError::Protocol(format!(
                            "server selected unoffered ALPN protocol {:?}",
                            String::from_utf8_lossy(proto)
                        )),
                    ));
                }
                alpn = Some(proto.to_vec());
            }
            EXT_ENCRYPTED_CLIENT_HELLO => {
                // Both Chrome and Firefox send GREASE ECH; compliant servers may
                // return non-empty ECHConfigList `retry_configs` in EE.
                if ext_data.len() < 2 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed encrypted_client_hello extension in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
                let cfg_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                if cfg_len == 0 || ext_data.len() != 2 + cfg_len {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid encrypted_client_hello retry_configs in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
            }
            EXT_APPLICATION_SETTINGS => {
                if profile != FingerprintProfile::Chrome {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered application_settings extension in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
                negotiated_alps = true;
            }
            EXT_TRUST_ANCHORS => {
                if profile != FingerprintProfile::Chrome {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered trust_anchors extension in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
                // draft-ietf-tls-trust-anchor-ids (§4.1 / §4.2):
                //   opaque TrustAnchorID<1..2^8-1>;
                //   TrustAnchorID AvailableTrustAnchorList<1..2^16-1>;
                // The server MUST omit the extension rather than send an empty list,
                // and every inner TrustAnchorID MUST be a non-empty u8-length-prefixed
                // entry (matching BoringSSL `CBS_get_u8_length_prefixed`; `aws-lc-sys 0.45.0`
                // does not implement `trust_anchors` and imposes no separate cap).
                if ext_data.len() < 2 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed trust_anchors extension in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                if list_len == 0 || ext_data.len() != 2 + list_len {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid trust_anchors length in EncryptedExtensions".to_owned(),
                        ),
                    ));
                }
                let mut ta_pos = 2_usize;
                while ta_pos < ext_data.len() {
                    let id_len = usize::from(ext_data[ta_pos]);
                    ta_pos += 1;
                    if id_len == 0 || ta_pos + id_len > ext_data.len() {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol(
                                "malformed TrustAnchorID entry in EncryptedExtensions".to_owned(),
                            ),
                        ));
                    }
                    ta_pos += id_len;
                }
            }
            EXT_RECORD_SIZE_LIMIT => {
                if profile != FingerprintProfile::Firefox {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered record_size_limit extension in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
                if ext_data.len() != 2 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed record_size_limit extension in EncryptedExtensions"
                                .to_owned(),
                        ),
                    ));
                }
                let limit = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                if limit < 64 {
                    return Err((
                        TlsAlert::IllegalParameter,
                        StealthError::Protocol(format!(
                            "record_size_limit {limit} below RFC 8449 minimum (64)"
                        )),
                    ));
                }
                peer_record_size_limit = Some(limit);
            }
            // RFC 8446 §4.2: recognized extensions forbidden in EncryptedExtensions
            // MUST abort the handshake with `illegal_parameter`.
            EXT_STATUS_REQUEST
            | EXT_EC_POINT_FORMATS
            | EXT_SIGNATURE_ALGORITHMS
            | EXT_SCT
            | EXT_PADDING
            | EXT_EXTENDED_MASTER_SECRET
            | EXT_COMPRESS_CERTIFICATE
            | EXT_DELEGATED_CREDENTIALS
            | EXT_SESSION_TICKET
            | EXT_PRE_SHARED_KEY
            | EXT_SUPPORTED_VERSIONS
            | EXT_COOKIE
            | EXT_PSK_KEY_EXCHANGE_MODES
            | EXT_SIGNATURE_ALGORITHMS_CERT
            | EXT_KEY_SHARE
            | EXT_RENEGOTIATION_INFO => {
                return Err((
                    TlsAlert::IllegalParameter,
                    StealthError::Protocol(format!(
                        "extension 0x{ext_type:04x} is forbidden in EncryptedExtensions"
                    )),
                ));
            }
            // Any other extension (including unoffered early_data 0x002a, GREASE,
            // or unknown extension IDs) MUST abort with `unsupported_extension`.
            _ => {
                return Err((
                    TlsAlert::UnsupportedExtension,
                    StealthError::Protocol(format!(
                        "unoffered extension 0x{ext_type:04x} in EncryptedExtensions"
                    )),
                ));
            }
        }
    }
    if negotiated_alps && alpn.as_deref() != Some(b"h2") {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol(
                "application_settings extension in EncryptedExtensions requires ALPN 'h2'"
                    .to_owned(),
            ),
        ));
    }
    Ok(ParsedEncryptedExtensions {
        alpn,
        negotiated_alps,
        peer_record_size_limit,
    })
}

/// Parsed RFC 9345 §4 `DelegatedCredential` wire extension from a server's
/// leaf `CertificateEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDelegatedCredential {
    /// Exact wire encoding of `DelegatedCredential.cred`
    /// (`valid_time || expected_cert_verify_algorithm || spki_len || subject_public_key_info`).
    pub(crate) raw_cred: Vec<u8>,
    /// Seconds past the leaf certificate's `notBefore` until credential expiry.
    pub(crate) valid_time: u32,
    /// TLS 1.3 `SignatureScheme` that MUST be used in `CertificateVerify`.
    pub(crate) expected_cert_verify_algorithm: u16,
    /// DER-encoded `SubjectPublicKeyInfo` of the delegated public key.
    pub(crate) subject_public_key_info: Vec<u8>,
    /// TLS 1.3 `SignatureScheme` used by the leaf certificate to sign `cred`.
    pub(crate) algorithm: u16,
    /// Signature bytes over the RFC 9345 §4.1 server credential transcript.
    pub(crate) signature: Vec<u8>,
}

/// Strictly parses an RFC 9345 §4 `DelegatedCredential` extension payload:
/// `valid_time(u32) || expected_cert_verify_algorithm(u16) || spki_len(u24, >=1) || spki || algorithm(u16) || sig_len(u16) || signature`.
pub(crate) fn parse_delegated_credential(
    ext_data: &[u8],
) -> Result<ParsedDelegatedCredential, (TlsAlert, StealthError)> {
    if ext_data.len() < 9 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated delegated_credentials header".to_owned()),
        ));
    }
    let valid_time = u32::from_be_bytes([ext_data[0], ext_data[1], ext_data[2], ext_data[3]]);
    let expected_cert_verify_algorithm = u16::from_be_bytes([ext_data[4], ext_data[5]]);
    let spki_len = ((usize::from(ext_data[6])) << 16)
        | ((usize::from(ext_data[7])) << 8)
        | usize::from(ext_data[8]);
    if spki_len == 0 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("empty SPKI in delegated_credentials extension".to_owned()),
        ));
    }
    let Some(cred_end) = 9_usize.checked_add(spki_len) else {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("delegated_credentials SPKI length overflow".to_owned()),
        ));
    };
    let Some(sig_header_end) = cred_end.checked_add(4) else {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("delegated_credentials signature header overflow".to_owned()),
        ));
    };
    if sig_header_end > ext_data.len() {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated delegated_credentials payload".to_owned()),
        ));
    }
    let algorithm = u16::from_be_bytes([ext_data[cred_end], ext_data[cred_end + 1]]);
    let sig_len = usize::from(u16::from_be_bytes([
        ext_data[cred_end + 2],
        ext_data[cred_end + 3],
    ]));
    if sig_header_end.checked_add(sig_len) != Some(ext_data.len()) {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol(
                "delegated_credentials signature length mismatch or trailing bytes".to_owned(),
            ),
        ));
    }
    Ok(ParsedDelegatedCredential {
        raw_cred: ext_data[..cred_end].to_vec(),
        valid_time,
        expected_cert_verify_algorithm,
        subject_public_key_info: ext_data[9..cred_end].to_vec(),
        algorithm,
        signature: ext_data[sig_header_end..].to_vec(),
    })
}

#[allow(clippy::too_many_lines)]
fn validate_certificate_entry_extensions(
    ext_block: &[u8],
    profile: FingerprintProfile,
    is_leaf: bool,
) -> Result<Option<ParsedDelegatedCredential>, (TlsAlert, StealthError)> {
    let mut pos = 0_usize;
    let mut seen_exts = Vec::new();
    let mut delegated_credential = None;
    while pos < ext_block.len() {
        if pos + 4 > ext_block.len() {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated CertificateEntry extension header".to_owned()),
            ));
        }
        let ext_type = u16::from_be_bytes([ext_block[pos], ext_block[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([ext_block[pos + 2], ext_block[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_block.len() {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated CertificateEntry extension payload".to_owned()),
            ));
        }
        let ext_data = &ext_block[pos..pos + ext_len];
        pos += ext_len;

        if seen_exts.contains(&ext_type) {
            return Err((
                TlsAlert::IllegalParameter,
                StealthError::Protocol(format!(
                    "duplicate extension 0x{ext_type:04x} in CertificateEntry"
                )),
            ));
        }
        seen_exts.push(ext_type);

        match ext_type {
            EXT_STATUS_REQUEST => {
                // RFC 6066 §8 / RFC 8446 §4.4.2.1: status_type=ocsp(1) + uint24 response<1..2^24-1>.
                if ext_data.len() <= 4 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed status_request extension in CertificateEntry".to_owned(),
                        ),
                    ));
                }
                let ocsp_len = ((usize::from(ext_data[1])) << 16)
                    | ((usize::from(ext_data[2])) << 8)
                    | usize::from(ext_data[3]);
                if ext_data[0] != 1 || ocsp_len != ext_data.len() - 4 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid status_request payload in CertificateEntry".to_owned(),
                        ),
                    ));
                }
            }
            EXT_SCT => {
                // RFC 6962 §3.3.1: SignedCertificateTimestampList
                // (`u16 list_len` + one or more `u16`-prefixed non-empty SCT entries).
                if ext_data.len() < 3 {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "malformed signed_certificate_timestamp extension in CertificateEntry"
                                .to_owned(),
                        ),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
                if list_len == 0 || ext_data.len() != 2 + list_len {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "invalid signed_certificate_timestamp list length in CertificateEntry"
                                .to_owned(),
                        ),
                    ));
                }
                let mut sct_pos = 2_usize;
                while sct_pos < ext_data.len() {
                    if sct_pos + 2 > ext_data.len() {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol(
                                "truncated SCT entry header in CertificateEntry".to_owned(),
                            ),
                        ));
                    }
                    let sct_len = usize::from(u16::from_be_bytes([
                        ext_data[sct_pos],
                        ext_data[sct_pos + 1],
                    ]));
                    sct_pos += 2;
                    if sct_len == 0 || sct_pos + sct_len > ext_data.len() {
                        return Err((
                            TlsAlert::DecodeError,
                            StealthError::Protocol(
                                "invalid SCT entry length in CertificateEntry".to_owned(),
                            ),
                        ));
                    }
                    sct_pos += sct_len;
                }
            }
            EXT_DELEGATED_CREDENTIALS => {
                if profile != FingerprintProfile::Firefox {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered delegated_credentials extension in CertificateEntry"
                                .to_owned(),
                        ),
                    ));
                }
                if !is_leaf {
                    return Err((
                        TlsAlert::IllegalParameter,
                        StealthError::Protocol(
                            "delegated_credentials extension is only permitted on the leaf certificate"
                                .to_owned(),
                        ),
                    ));
                }
                delegated_credential = Some(parse_delegated_credential(ext_data)?);
            }
            EXT_TRUST_ANCHORS => {
                // draft-ietf-tls-trust-anchor-ids (§4.1 / §4.2):
                // When the server selects a certificate matching a client-offered
                // Trust Anchor ID, it sends an empty `trust_anchors` (0xca34)
                // extension (`struct {} Empty;`) in the first (leaf)
                // CertificateEntry only.
                if profile != FingerprintProfile::Chrome {
                    return Err((
                        TlsAlert::UnsupportedExtension,
                        StealthError::Protocol(
                            "unoffered trust_anchors extension in CertificateEntry".to_owned(),
                        ),
                    ));
                }
                if !is_leaf {
                    return Err((
                        TlsAlert::IllegalParameter,
                        StealthError::Protocol(
                            "trust_anchors extension is only permitted on the leaf certificate"
                                .to_owned(),
                        ),
                    ));
                }
                if !ext_data.is_empty() {
                    return Err((
                        TlsAlert::DecodeError,
                        StealthError::Protocol(
                            "non-empty trust_anchors extension in CertificateEntry".to_owned(),
                        ),
                    ));
                }
            }
            // RFC 8446 §4.2: recognized extensions forbidden in CertificateEntry
            // MUST abort the handshake with `illegal_parameter`.
            EXT_SERVER_NAME
            | EXT_SUPPORTED_GROUPS
            | EXT_EC_POINT_FORMATS
            | EXT_SIGNATURE_ALGORITHMS
            | EXT_ALPN
            | EXT_PADDING
            | EXT_EXTENDED_MASTER_SECRET
            | EXT_RECORD_SIZE_LIMIT
            | EXT_COMPRESS_CERTIFICATE
            | EXT_SESSION_TICKET
            | EXT_PRE_SHARED_KEY
            | EXT_SUPPORTED_VERSIONS
            | EXT_COOKIE
            | EXT_PSK_KEY_EXCHANGE_MODES
            | EXT_SIGNATURE_ALGORITHMS_CERT
            | EXT_KEY_SHARE
            | EXT_APPLICATION_SETTINGS
            | EXT_ENCRYPTED_CLIENT_HELLO
            | EXT_RENEGOTIATION_INFO => {
                return Err((
                    TlsAlert::IllegalParameter,
                    StealthError::Protocol(format!(
                        "extension 0x{ext_type:04x} is forbidden in CertificateEntry"
                    )),
                ));
            }
            // Any other extension (unoffered, unknown, or GREASE) MUST abort with
            // `unsupported_extension`.
            _ => {
                return Err((
                    TlsAlert::UnsupportedExtension,
                    StealthError::Protocol(format!(
                        "unoffered extension 0x{ext_type:04x} in CertificateEntry"
                    )),
                ));
            }
        }
    }
    Ok(delegated_credential)
}

pub(crate) fn parse_certificate_body_with_dc(
    body: &[u8],
    profile: FingerprintProfile,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        Option<ParsedDelegatedCredential>,
    ),
    (TlsAlert, StealthError),
> {
    if body.len() < 4 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated Certificate message".to_owned()),
        ));
    }
    let ctx_len = usize::from(body[0]);
    if ctx_len != 0 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("non-empty server certificate_request_context".to_owned()),
        ));
    }
    let list_len =
        ((usize::from(body[1])) << 16) | ((usize::from(body[2])) << 8) | usize::from(body[3]);
    if body.len() != 4 + list_len {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("Certificate list length mismatch".to_owned()),
        ));
    }

    let mut pos = 4;
    let end = 4 + list_len;
    let mut certs = Vec::new();
    let mut delegated_credential = None;
    while pos < end {
        if certs.len() >= MAX_CERT_CHAIN_LEN {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("server certificate chain exceeds limit".to_owned()),
            ));
        }
        if pos + 3 > end {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated cert_data length".to_owned()),
            ));
        }
        let cert_len = ((usize::from(body[pos])) << 16)
            | ((usize::from(body[pos + 1])) << 8)
            | usize::from(body[pos + 2]);
        pos += 3;
        if cert_len == 0 || pos + cert_len + 2 > end {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("malformed cert_data entry".to_owned()),
            ));
        }
        certs.push(CertificateDer::from(body[pos..pos + cert_len].to_vec()));
        pos += cert_len;

        let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos + ext_len > end {
            return Err((
                TlsAlert::DecodeError,
                StealthError::Protocol("truncated certificate entry extensions".to_owned()),
            ));
        }
        let is_leaf = certs.len() == 1;
        if let Some(dc) =
            validate_certificate_entry_extensions(&body[pos..pos + ext_len], profile, is_leaf)?
        {
            delegated_credential = Some(dc);
        }
        pos += ext_len;
    }

    if certs.is_empty() {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("server sent empty Certificate list".to_owned()),
        ));
    }
    Ok((certs, delegated_credential))
}

pub(crate) fn parse_certificate_body(
    body: &[u8],
    profile: FingerprintProfile,
) -> Result<Vec<CertificateDer<'static>>, (TlsAlert, StealthError)> {
    parse_certificate_body_with_dc(body, profile).map(|(certs, _)| certs)
}

/// Bounded writer preventing decompression bombs in `CompressedCertificate`.
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_len: usize,
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed certificate exceeds bound",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn decompress_certificate_body(
    profile: FingerprintProfile,
    body: &[u8],
) -> Result<Vec<u8>, (TlsAlert, StealthError)> {
    if body.len() < 8 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("truncated CompressedCertificate".to_owned()),
        ));
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let uncompressed_len =
        ((usize::from(body[2])) << 16) | ((usize::from(body[3])) << 8) | usize::from(body[4]);
    let compressed_len =
        ((usize::from(body[5])) << 16) | ((usize::from(body[6])) << 8) | usize::from(body[7]);
    if body.len() != 8 + compressed_len || compressed_len == 0 {
        return Err((
            TlsAlert::DecodeError,
            StealthError::Protocol("CompressedCertificate compressed length mismatch".to_owned()),
        ));
    }
    let allowed = match profile {
        FingerprintProfile::Chrome => alg == CERT_COMP_BROTLI,
        FingerprintProfile::Firefox => {
            matches!(alg, CERT_COMP_ZLIB | CERT_COMP_BROTLI | CERT_COMP_ZSTD)
        }
    };
    if !allowed {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol(format!(
                "unsupported certificate compression algorithm 0x{alg:04x}"
            )),
        ));
    }
    if uncompressed_len == 0 || uncompressed_len > MAX_CERT_UNCOMPRESSED_LEN {
        return Err((
            TlsAlert::BadCertificate,
            StealthError::Protocol(format!(
                "CompressedCertificate uncompressed_length {uncompressed_len} out of bounds"
            )),
        ));
    }

    let compressed = &body[8..];
    match alg {
        CERT_COMP_BROTLI => decompress_cert_brotli(compressed, uncompressed_len)
            .map_err(|err| (TlsAlert::BadCertificate, err)),
        CERT_COMP_ZLIB => decompress_cert_zlib(compressed, uncompressed_len, compressed_len)
            .map_err(|err| (TlsAlert::BadCertificate, err)),
        CERT_COMP_ZSTD => decompress_cert_zstd(compressed, uncompressed_len, compressed_len)
            .map_err(|err| (TlsAlert::BadCertificate, err)),
        other => Err((
            TlsAlert::IllegalParameter,
            StealthError::Protocol(format!(
                "unsupported certificate compression algorithm 0x{other:04x}"
            )),
        )),
    }
}

/// Maximum live heap budget (`1 MiB`) granted to `brotli-decompressor`'s `u8`
/// allocator during RFC 8879 `CompressedCertificate` decompression.
///
/// Legitimate single-metablock (`ISLAST=1`) certificates encoded with standard
/// CDN window sizes (`lgwin = 22..24`) shrink their ringbuffer automatically
/// to `~2 × meta_block_len` (`<= 512 KiB + 66B` for any certificate within
/// `MAX_CERT_UNCOMPRESSED_LEN = 256 KiB`), whereas a crafted `ISLAST=0, WBITS=24`
/// stream attempting a 16 MiB ringbuffer allocation is rejected before allocation.
const MAX_BROTLI_ALLOC_U8_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct BoundedBrotliU8Slice {
    buf: Vec<u8>,
}

impl std::ops::Index<usize> for BoundedBrotliU8Slice {
    type Output = u8;

    fn index(&self, index: usize) -> &u8 {
        &self.buf[index]
    }
}

impl std::ops::IndexMut<usize> for BoundedBrotliU8Slice {
    fn index_mut(&mut self, index: usize) -> &mut u8 {
        &mut self.buf[index]
    }
}

impl brotli_decompressor::SliceWrapper<u8> for BoundedBrotliU8Slice {
    fn slice(&self) -> &[u8] {
        &self.buf
    }
}

impl brotli_decompressor::SliceWrapperMut<u8> for BoundedBrotliU8Slice {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

struct BoundedBrotliU8Alloc {
    live_bytes: usize,
    max_bytes: usize,
}

impl BoundedBrotliU8Alloc {
    const fn new(max_bytes: usize) -> Self {
        Self {
            live_bytes: 0,
            max_bytes,
        }
    }
}

impl brotli_decompressor::Allocator<u8> for BoundedBrotliU8Alloc {
    type AllocatedMemory = BoundedBrotliU8Slice;

    fn alloc_cell(&mut self, len: usize) -> BoundedBrotliU8Slice {
        let Some(next) = self.live_bytes.checked_add(len) else {
            return BoundedBrotliU8Slice::default();
        };
        if next > self.max_bytes {
            return BoundedBrotliU8Slice::default();
        }
        self.live_bytes = next;
        BoundedBrotliU8Slice {
            buf: vec![0_u8; len],
        }
    }

    fn free_cell(&mut self, data: BoundedBrotliU8Slice) {
        self.live_bytes = self.live_bytes.saturating_sub(data.buf.len());
    }
}

fn decompress_cert_brotli(
    compressed: &[u8],
    uncompressed_len: usize,
) -> Result<Vec<u8>, StealthError> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};
    let mut state = BrotliState::new(
        BoundedBrotliU8Alloc::new(MAX_BROTLI_ALLOC_U8_BYTES),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = compressed.len();
    let mut input_offset = 0_usize;
    let mut scratch = [0_u8; 4096];
    let mut writer = BoundedVecWriter {
        buf: Vec::with_capacity(uncompressed_len.min(65_536)),
        max_len: uncompressed_len,
    };
    loop {
        let mut available_out = scratch.len();
        let mut output_offset = 0_usize;
        let mut total_out = 0_usize;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            compressed,
            &mut available_out,
            &mut output_offset,
            &mut scratch,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            writer.write_all(&scratch[..output_offset]).map_err(|err| {
                StealthError::Protocol(format!("Brotli certificate decompression failed: {err}"))
            })?;
        }
        match result {
            BrotliResult::ResultSuccess => break,
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                return Err(StealthError::Protocol(
                    "Brotli certificate decompression failed".to_owned(),
                ));
            }
        }
    }
    if available_in != 0 || input_offset != compressed.len() {
        return Err(StealthError::Protocol(
            "Brotli CompressedCertificate contained trailing compressed bytes".to_owned(),
        ));
    }
    if writer.buf.len() != uncompressed_len {
        return Err(StealthError::Protocol(
            "Brotli decompressed length did not match uncompressed_length".to_owned(),
        ));
    }
    Ok(writer.buf)
}

fn decompress_cert_zlib(
    compressed: &[u8],
    uncompressed_len: usize,
    compressed_len: usize,
) -> Result<Vec<u8>, StealthError> {
    let mut dec = flate2::bufread::ZlibDecoder::new(Cursor::new(compressed));
    let mut writer = BoundedVecWriter {
        buf: Vec::with_capacity(uncompressed_len.min(65_536)),
        max_len: uncompressed_len,
    };
    io::copy(
        &mut dec.by_ref().take((uncompressed_len + 1) as u64),
        &mut writer,
    )
    .map_err(|err| {
        StealthError::Protocol(format!("zlib certificate decompression failed: {err}"))
    })?;
    let mut extra = [0_u8; 1];
    let extra_n = dec.read(&mut extra).map_err(|err| {
        StealthError::Protocol(format!("zlib certificate decompression failed: {err}"))
    })?;
    if extra_n != 0 || writer.buf.len() != uncompressed_len {
        return Err(StealthError::Protocol(
            "zlib decompressed length did not match uncompressed_length".to_owned(),
        ));
    }
    if dec.total_in() != compressed_len as u64
        || dec.into_inner().position() != compressed_len as u64
    {
        return Err(StealthError::Protocol(
            "zlib CompressedCertificate contained trailing compressed bytes".to_owned(),
        ));
    }
    Ok(writer.buf)
}

fn decompress_cert_zstd(
    compressed: &[u8],
    uncompressed_len: usize,
    compressed_len: usize,
) -> Result<Vec<u8>, StealthError> {
    let mut dctx = zstd::zstd_safe::DCtx::create();
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(18))
        .map_err(|code| StealthError::Protocol(format!("zstd WindowLogMax failed: {code}")))?;
    let mut dec = zstd::stream::read::Decoder::with_context(Cursor::new(compressed), &mut dctx)
        .single_frame();
    let mut writer = BoundedVecWriter {
        buf: Vec::with_capacity(uncompressed_len.min(65_536)),
        max_len: uncompressed_len,
    };
    io::copy(
        &mut dec.by_ref().take((uncompressed_len + 1) as u64),
        &mut writer,
    )
    .map_err(|err| {
        StealthError::Protocol(format!("zstd certificate decompression failed: {err}"))
    })?;
    let mut extra = [0_u8; 1];
    let extra_n = dec.read(&mut extra).map_err(|err| {
        StealthError::Protocol(format!("zstd certificate decompression failed: {err}"))
    })?;
    if extra_n != 0 || writer.buf.len() != uncompressed_len {
        return Err(StealthError::Protocol(
            "zstd decompressed length did not match uncompressed_length".to_owned(),
        ));
    }
    dec.finish_frame().map_err(|err| {
        StealthError::Protocol(format!("zstd certificate decompression failed: {err}"))
    })?;
    if dec.into_inner().position() != compressed_len as u64 {
        return Err(StealthError::Protocol(
            "zstd CompressedCertificate contained trailing compressed bytes".to_owned(),
        ));
    }
    Ok(writer.buf)
}

fn parse_certificate_verify(body: &[u8]) -> Result<(u16, &[u8]), StealthError> {
    if body.len() < 4 {
        return Err(StealthError::Protocol(
            "truncated CertificateVerify".to_owned(),
        ));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if body.len() != 4 + sig_len || sig_len == 0 {
        return Err(StealthError::Protocol(
            "CertificateVerify signature length mismatch".to_owned(),
        ));
    }
    Ok((scheme, &body[4..]))
}

/// Reassembles TLS handshake messages across record boundaries.
/// Maximum TLS records permitted to assemble a single handshake message.
///
/// Generously accommodates legitimate MSS-split (~1.3 KiB) or 1 KiB
/// `record_size_limit` certificates up to `MAX_HANDSHAKE_MSG_LEN` (256 KiB),
/// while preventing unbounded record-amplification floods.
const MAX_HANDSHAKE_RECORDS_PER_MSG: usize = 256;

/// Incomplete handshake fragments smaller than this threshold count toward
/// `MAX_USELESS_RECORDS` (matching `StealthStream::process_post_handshake`),
/// while normal MSS / 4 KiB / 16 KiB fragments of large `Certificate` chains do
/// not trip the 32-record cap.
const MIN_PROGRESS_HANDSHAKE_FRAGMENT_LEN: usize = 64;

pub(crate) struct HandshakeMessageReader {
    buf: BytesMut,
}

impl HandshakeMessageReader {
    pub(crate) fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(crate) async fn read_message<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        io: &mut HandshakeIo<S>,
    ) -> Result<(u8, Vec<u8>), StealthError> {
        let mut records_for_msg = 0_usize;
        loop {
            if self.buf.len() >= 4 {
                let msg_type = self.buf[0];
                let msg_len = ((usize::from(self.buf[1])) << 16)
                    | ((usize::from(self.buf[2])) << 8)
                    | usize::from(self.buf[3]);
                if msg_len > MAX_HANDSHAKE_MSG_LEN {
                    io.send_fatal_alert_best_effort(TlsAlert::DecodeError).await;
                    return Err(StealthError::Protocol(format!(
                        "oversized handshake message ({msg_len} bytes)"
                    )));
                }
                if self.buf.len() >= 4 + msg_len {
                    let raw = self.buf.split_to(4 + msg_len).to_vec();
                    io.reset_useless_records();
                    return Ok((msg_type, raw));
                }
            }
            let (rec_type, payload) = io.read_record().await?;
            if rec_type != CT_HANDSHAKE {
                io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(format!(
                    "expected handshake record (22), got {rec_type}"
                )));
            }
            if payload.is_empty() {
                io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(
                    "empty TLS 1.3 handshake record".to_owned(),
                ));
            }
            records_for_msg = records_for_msg.saturating_add(1);
            if records_for_msg > MAX_HANDSHAKE_RECORDS_PER_MSG {
                io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
                    .await;
                return Err(StealthError::Protocol(
                    "exceeded maximum TLS records for single handshake message".to_owned(),
                ));
            }
            if self.buf.len().saturating_add(payload.len()) > MAX_HANDSHAKE_MSG_LEN * 2 {
                io.send_fatal_alert_best_effort(TlsAlert::DecodeError).await;
                return Err(StealthError::Protocol(
                    "handshake reassembly buffer exceeded bound".to_owned(),
                ));
            }
            self.buf.extend_from_slice(&payload);

            let completed_or_oversized = if self.buf.len() >= 4 {
                let msg_len = ((usize::from(self.buf[1])) << 16)
                    | ((usize::from(self.buf[2])) << 8)
                    | usize::from(self.buf[3]);
                msg_len > MAX_HANDSHAKE_MSG_LEN || self.buf.len() >= 4 + msg_len
            } else {
                false
            };
            if !completed_or_oversized && payload.len() < MIN_PROGRESS_HANDSHAKE_FRAGMENT_LEN {
                io.bump_useless_record().await?;
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
