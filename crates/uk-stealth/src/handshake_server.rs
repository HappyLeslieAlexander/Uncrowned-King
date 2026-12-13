//! Pure-Rust TLS 1.3 1-RTT stealth server handshake state machine with native
//! RFC 8446 §5.4 encrypted handshake flight zero-padding.

use std::sync::Arc;

use aws_lc_rs::{agreement, kem};
use bytes::BytesMut;
use rand::RngCore;
use rustls::{SignatureScheme, sign::SigningKey};
use rustls_pki_types::CertificateDer;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use crate::{
    auth::{X25519_KEY_LEN, x25519_agree},
    client_hello::{
        EXT_ALPN, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS, GROUP_X25519, GROUP_X25519_MLKEM768,
        MLKEM768_ENCAP_LEN, ParsedClientHello,
    },
    error::StealthError,
    handshake_client::HandshakeMessageReader,
    key_schedule::{
        CipherSuite, HandshakeSecrets, Transcript, compute_finished_verify_data,
        server_certificate_verify_message,
    },
    probe::FallbackProfile,
    reality_cert::generate_reality_cert,
    record::{
        CT_HANDSHAKE, FAKE_CCS_RECORD, HS_NEW_SESSION_TICKET, HandshakeIo, RecordCipher,
        StealthStream, TlsAlert,
    },
};

const HS_SERVER_HELLO: u8 = 0x02;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
const HS_FINISHED: u8 = 0x14;

/// TLS 1.3 Ed25519 signature scheme codepoint.
const SIG_SCHEME_ED25519: u16 = 0x0807;

/// Maximum RFC 8446 §5.4 padding added to align a server handshake flight.
const MAX_FLIGHT_PADDING: usize = 16_000;

/// Server certificate strategy matching `[stealth].mode`.
#[derive(Clone)]
pub enum ServerCertProvider {
    /// Mode A: real CA-issued certificate chain + private signing key,
    /// optionally aligned to the probed `fallback_dest` TLS fingerprint
    /// (`FallbackProfile`).
    OwnCert {
        /// Leaf + intermediate certificate chain.
        certs: Vec<CertificateDer<'static>>,
        /// Private signing key corresponding to `certs[0]`.
        signing_key: Arc<dyn SigningKey>,
        /// Optional probed `fallback_dest` handshake & post-handshake
        /// fingerprint for wire-length alignment (decoupled from client
        /// identity authentication).
        profile: Option<FallbackProfile>,
    },
    /// Mode B: static self-signed certificate + private signing key, aligned to
    /// the probed `fallback_dest` TLS fingerprint (`FallbackProfile`).
    PinnedSelfSigned {
        /// Self-signed leaf certificate.
        certs: Vec<CertificateDer<'static>>,
        /// Private signing key corresponding to `certs[0]`.
        signing_key: Arc<dyn SigningKey>,
        /// Probed `fallback_dest` handshake & post-handshake fingerprint.
        profile: FallbackProfile,
    },
    /// Mode C: REALITY ephemeral Ed25519 certificate bound to per-connection
    /// `auth_key` via `HMAC-SHA512`, aligned to the probed `fallback_dest` TLS
    /// fingerprint (`FallbackProfile`).
    Reality {
        /// Probed `fallback_dest` handshake & post-handshake fingerprint.
        profile: FallbackProfile,
    },
}

impl ServerCertProvider {
    /// Returns the attached `fallback_dest` shaping profile, if any.
    pub const fn fallback_profile(&self) -> Option<&FallbackProfile> {
        match self {
            Self::OwnCert { profile, .. } => profile.as_ref(),
            Self::PinnedSelfSigned { profile, .. } | Self::Reality { profile } => Some(profile),
        }
    }

    /// Applies a single bounded 2nd-RTT compensation delay derived from the
    /// attached `FallbackProfile`'s `ch_sh_rtt_median` ± MAD jitter.
    ///
    /// Returns `true` iff a non-zero delay was applied. Callers should only
    /// invoke this before their first post-handshake application reply when
    /// [`StealthStream::second_rtt_compensated`] is `false`.
    pub async fn apply_second_rtt_delay(&self) -> bool {
        match self.fallback_profile() {
            Some(profile) => profile.apply_second_rtt_delay().await,
            None => false,
        }
    }
}

/// Completes a TLS 1.3 1-RTT server handshake for an already-authenticated
/// `ParsedClientHello`.
///
/// Mirrors `fallback_dest`'s `CipherSuite`, `key_share` group, multi-record
/// Server Flight ciphertext lengths, and post-handshake `NewSessionTicket`
/// records in `PinnedSelfSigned`, `Reality`, and `OwnCert` (when `profile` is
/// `Some`) modes, coalescing `ServerHello || CCS || EncryptedFlight` into a
/// single wire write.
#[allow(clippy::too_many_lines)]
pub async fn accept_stealth_tls<S>(
    stream: S,
    client_hello: &ParsedClientHello,
    trailing_wire: BytesMut,
    auth_key: &[u8; 32],
    provider: &ServerCertProvider,
) -> Result<StealthStream<S>, StealthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut io = HandshakeIo::new(stream, trailing_wire);

    if !client_hello.supports_tls13 {
        io.send_fatal_alert_best_effort(TlsAlert::ProtocolVersion)
            .await;
        return Err(StealthError::Protocol(
            "client does not advertise TLS 1.3".to_owned(),
        ));
    }
    if !client_hello.alpn.iter().any(|p| p.as_slice() == b"h2") {
        io.send_fatal_alert_best_effort(TlsAlert::NoApplicationProtocol)
            .await;
        return Err(StealthError::Protocol(
            "client ClientHello did not offer ALPN 'h2'".to_owned(),
        ));
    }

    let profile = provider.fallback_profile();
    let suite = match select_cipher_suite(
        &client_hello.cipher_suites,
        profile.and_then(|p| p.cipher_suite),
    ) {
        Ok(s) => s,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::HandshakeFailure)
                .await;
            return Err(err);
        }
    };

    let SelectedServerKeyShare {
        group: selected_group,
        server_share,
        shared_secret,
    } = match select_server_key_share(client_hello, profile.and_then(|p| p.key_share_group)) {
        Ok(ks) => ks,
        Err((alert, err)) => {
            io.send_fatal_alert_best_effort(alert).await;
            return Err(err);
        }
    };

    let server_hello_msg = build_server_hello(
        &client_hello.session_id,
        suite,
        selected_group,
        &server_share,
        profile.map_or(&[][..], |p| p.sh_ext_order.as_slice()),
    );

    let mut transcript = Transcript::new(suite);
    transcript.update(&client_hello.handshake_msg);
    transcript.update(&server_hello_msg);

    let ch_sh_hash = transcript.current_hash();
    let hs_secrets = match HandshakeSecrets::derive(suite, &shared_secret, &ch_sh_hash) {
        Ok(s) => s,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                .await;
            return Err(err);
        }
    };

    let server_hs_cipher =
        match RecordCipher::from_secret(suite, hs_secrets.server_hs_secret.clone()) {
            Ok(c) => c,
            Err(err) => {
                io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                    .await;
                return Err(err);
            }
        };
    let client_hs_cipher =
        match RecordCipher::from_secret(suite, hs_secrets.client_hs_secret.clone()) {
            Ok(c) => c,
            Err(err) => {
                io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                    .await;
                return Err(err);
            }
        };
    io.set_write_cipher(server_hs_cipher);
    io.set_read_cipher(client_hs_cipher);

    // 1. EncryptedExtensions (ALPN = "h2")
    let ee_msg = build_encrypted_extensions_h2();
    transcript.update(&ee_msg);

    // 2. Certificate + 3. CertificateVerify
    let cert_cv_res = match provider {
        ServerCertProvider::OwnCert {
            certs, signing_key, ..
        } => {
            let cert_msg = build_certificate_msg(certs);
            cert_msg.and_then(|cm| {
                transcript.update(&cm);
                let pre_cv_hash = transcript.current_hash();
                let cv_msg = build_certificate_verify_with_key(
                    signing_key.as_ref(),
                    &client_hello.signature_algorithms,
                    &pre_cv_hash,
                    false,
                )?;
                Ok((cm, cv_msg))
            })
        }
        ServerCertProvider::PinnedSelfSigned {
            certs, signing_key, ..
        } => {
            let cert_msg = build_certificate_msg(certs);
            cert_msg.and_then(|cm| {
                transcript.update(&cm);
                let pre_cv_hash = transcript.current_hash();
                // Real Chrome ClientHello omits 0x0807 (Ed25519), while pinned
                // self-signed certs generated by `uk-server keygen` use Ed25519
                // and are verified directly by the stealth client.
                let cv_msg = build_certificate_verify_with_key(
                    signing_key.as_ref(),
                    &client_hello.signature_algorithms,
                    &pre_cv_hash,
                    true,
                )?;
                Ok((cm, cv_msg))
            })
        }
        ServerCertProvider::Reality { .. } => {
            // Matching upstream XTLS/REALITY: real Chrome ClientHello omits
            // 0x0807 (Ed25519) in `signature_algorithms`, yet the REALITY
            // server signs its ephemeral Ed25519 cert unconditionally and the
            // REALITY client verifies it unconditionally.
            generate_reality_cert(auth_key).and_then(|(ephemeral_cert, ed25519_kp)| {
                let cert_msg = build_certificate_msg(&[ephemeral_cert])?;
                transcript.update(&cert_msg);
                let pre_cv_hash = transcript.current_hash();
                let signed_content = server_certificate_verify_message(&pre_cv_hash);
                let sig = ed25519_kp.sign(&signed_content);
                let cv_msg = build_certificate_verify_msg(SIG_SCHEME_ED25519, sig.as_ref());
                Ok((cert_msg, cv_msg))
            })
        }
    };
    let (cert_msg, cv_msg) = match cert_cv_res {
        Ok(pair) => pair,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::HandshakeFailure)
                .await;
            return Err(err);
        }
    };
    transcript.update(&cv_msg);

    // 4. Server Finished
    let server_verify_data = match compute_finished_verify_data(
        suite,
        &hs_secrets.server_hs_secret,
        &transcript.current_hash(),
    ) {
        Ok(v) => v,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                .await;
            return Err(err);
        }
    };
    let sf_msg = build_finished_msg(&server_verify_data);
    transcript.update(&sf_msg);

    let sf_hash = transcript.current_hash();
    let app_secrets = match hs_secrets.derive_application(&sf_hash) {
        Ok(s) => s,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                .await;
            return Err(err);
        }
    };
    let mut write_app =
        match RecordCipher::from_secret(suite, app_secrets.server_app_secret.clone()) {
            Ok(c) => c,
            Err(err) => {
                io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                    .await;
                return Err(err);
            }
        };

    // Build coalesced ServerHello || optional CCS || EncryptedServerFlight ||
    // optional initial-flight NSTs in a single TCP write so no isolated 6-byte
    // CCS segment appears on the wire.
    let mut flight =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
    flight.extend_from_slice(&ee_msg);
    flight.extend_from_slice(&cert_msg);
    flight.extend_from_slice(&cv_msg);
    flight.extend_from_slice(&sf_msg);

    let (target_record_lens, target_total_bytes) = match profile {
        Some(p) => (p.flight_record_lens.as_slice(), p.total_flight_bytes),
        None => (&[][..], 0),
    };
    let sh_wire = HandshakeIo::<S>::encode_plaintext_records(CT_HANDSHAKE, &server_hello_msg);
    let enc_flight_wire = match io.encrypt_flight_records(
        CT_HANDSHAKE,
        &flight,
        target_record_lens,
        target_total_bytes,
        MAX_FLIGHT_PADDING,
    ) {
        Ok(w) => w,
        Err(err) => {
            io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                .await;
            return Err(err);
        }
    };

    let emit_ccs = profile.is_none_or(|p| p.sent_ccs);
    let mut nst_nonce_seq = 0_u64;
    let mut initial_nst_wire = Vec::new();
    if let Some(p) = profile {
        for &target_ct_len in p
            .initial_flight_nst_lens
            .iter()
            .take(crate::probe::MAX_MIRRORED_POST_HS_RECORDS)
        {
            if let Some(nst_msg) = build_fake_new_session_ticket(target_ct_len, nst_nonce_seq) {
                let rec = match write_app.encrypt_record(CT_HANDSHAKE, &nst_msg, 0) {
                    Ok(r) => r,
                    Err(err) => {
                        io.send_fatal_alert_best_effort(TlsAlert::InternalError)
                            .await;
                        return Err(err);
                    }
                };
                initial_nst_wire.extend_from_slice(&rec);
                nst_nonce_seq += 1;
            }
        }
    }

    let mut coalesced = Vec::with_capacity(
        sh_wire.len()
            + usize::from(emit_ccs) * FAKE_CCS_RECORD.len()
            + enc_flight_wire.len()
            + initial_nst_wire.len(),
    );
    coalesced.extend_from_slice(&sh_wire);
    if emit_ccs {
        coalesced.extend_from_slice(&FAKE_CCS_RECORD);
    }
    coalesced.extend_from_slice(&enc_flight_wire);
    coalesced.extend_from_slice(&initial_nst_wire);
    io.write_raw_all(&coalesced).await?;
    // Per RFC 8446 §5.3/§7.3, once ServerFinished is on the wire, outbound
    // records (including fatal Alerts during ClientFinished verification and
    // post-handshake NewSessionTickets) must be encrypted under
    // `server_application_traffic_secret_0`.
    io.set_write_cipher(write_app);
    io.enable_encrypted_alerts();

    // 5. Read and verify Client Finished.
    let mut hs_reader = HandshakeMessageReader::new();
    let (cf_type, cf_raw) = hs_reader.read_message(&mut io).await?;
    if cf_type != HS_FINISHED {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(format!(
            "expected Client Finished (20), got {cf_type}"
        )));
    }
    if !hs_reader.is_empty() {
        io.send_fatal_alert_best_effort(TlsAlert::UnexpectedMessage)
            .await;
        return Err(StealthError::Protocol(
            "trailing handshake bytes after Client Finished in same TLS record".to_owned(),
        ));
    }
    let expected_cf = compute_finished_verify_data(suite, &hs_secrets.client_hs_secret, &sf_hash)?;
    let peer_cf = &cf_raw[4..];
    if peer_cf.len() != expected_cf.len() || !bool::from(peer_cf.ct_eq(&expected_cf)) {
        io.send_fatal_alert_best_effort(TlsAlert::DecryptError)
            .await;
        return Err(StealthError::Protocol(
            "Client Finished verify_data mismatch".to_owned(),
        ));
    }

    let read_app = RecordCipher::from_secret(suite, app_secrets.client_app_secret.clone())?;

    // 6. Post-handshake NewSessionTicket imitation (countering Aparecium-style
    //    post-handshake record length and 2nd-RTT timing fingerprinting).
    let mut second_rtt_compensated = false;
    if let Some(p) = profile {
        let post_lens = if p.post_handshake_nst_lens.is_empty() {
            p.post_handshake_record_lens.as_slice()
        } else {
            p.post_handshake_nst_lens.as_slice()
        };
        if !post_lens.is_empty() {
            let mut nst_wire = Vec::new();
            for &target_ct_len in post_lens
                .iter()
                .take(crate::probe::MAX_MIRRORED_POST_HS_RECORDS)
            {
                if let Some(nst_msg) = build_fake_new_session_ticket(target_ct_len, nst_nonce_seq) {
                    let rec = io.encrypt_record_to_vec(CT_HANDSHAKE, &nst_msg, 0)?;
                    nst_wire.extend_from_slice(&rec);
                    nst_nonce_seq += 1;
                }
            }
            if !nst_wire.is_empty() {
                second_rtt_compensated = p.apply_second_rtt_delay().await;
                io.write_raw_all(&nst_wire).await?;
            }
        }
    }

    let write_app = io.take_write_cipher().ok_or_else(|| {
        StealthError::Protocol("missing server application write cipher".to_owned())
    })?;
    Ok(io.into_stream_with_role(
        read_app,
        write_app,
        b"h2".to_vec(),
        app_secrets.exporter_master_secret,
        suite,
        true,
        second_rtt_compensated,
    ))
}

fn select_cipher_suite(
    offered: &[u16],
    preferred: Option<CipherSuite>,
) -> Result<CipherSuite, StealthError> {
    if let Some(pref) = preferred {
        if offered.contains(&(pref as u16)) {
            return Ok(pref);
        }
    }
    offered
        .iter()
        .copied()
        .find_map(CipherSuite::from_u16)
        .ok_or_else(|| {
            StealthError::Protocol("client offered no supported TLS 1.3 cipher suite".to_owned())
        })
}

/// Builds an RFC 8446 §4.6.1 `NewSessionTicket` handshake message whose
/// encrypted TLS 1.3 ciphertext length equals `target_ct_len` exactly.
pub(crate) fn build_fake_new_session_ticket(
    target_ct_len: usize,
    nonce_seq: u64,
) -> Option<Vec<u8>> {
    if target_ct_len > crate::record::MAX_AEAD_CIPHERTEXT_LEN {
        return None;
    }
    // Encrypted record overhead: 1B inner_type + 16B AEAD tag = 17B.
    let target_plaintext = target_ct_len.checked_sub(17)?;
    // Compact layout (1-byte nonce) needs 18B + >=1B ticket = 19B; standard
    // 8-byte nonce layout needs 25B + >=1B ticket = 26B.
    let (nonce_bytes, fixed_len): (Vec<u8>, usize) = if target_plaintext >= 26 {
        (nonce_seq.to_be_bytes().to_vec(), 25)
    } else if target_plaintext >= 19 {
        (vec![(nonce_seq & 0xff) as u8], 18)
    } else {
        return None;
    };
    let ticket_len = target_plaintext - fixed_len;
    let mut ticket = vec![0_u8; ticket_len];
    rand::rngs::OsRng.fill_bytes(&mut ticket);
    let age_add = rand::rngs::OsRng.next_u32();

    let mut body = Vec::with_capacity(target_plaintext - 4);
    body.extend_from_slice(&7200_u32.to_be_bytes()); // ticket_lifetime = 2h
    body.extend_from_slice(&age_add.to_be_bytes());
    body.push(nonce_bytes.len() as u8);
    body.extend_from_slice(&nonce_bytes);
    body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    body.extend_from_slice(&ticket);
    body.extend_from_slice(&0_u16.to_be_bytes()); // empty extensions

    let msg = wrap_handshake_message(HS_NEW_SESSION_TICKET, &body);
    debug_assert_eq!(msg.len() + 17, target_ct_len);
    Some(msg)
}

struct SelectedServerKeyShare {
    group: u16,
    server_share: Vec<u8>,
    shared_secret: Zeroizing<Vec<u8>>,
}

/// Selects `X25519MLKEM768` or `X25519` from the client's offered `key_share`
/// entries, preferring `preferred_group` when `fallback_dest` was observed to
/// select it (ensuring JA4S / key-share parity with the fallback site).
#[allow(clippy::too_many_lines)]
fn select_server_key_share(
    ch: &ParsedClientHello,
    preferred_group: Option<u16>,
) -> Result<SelectedServerKeyShare, (TlsAlert, StealthError)> {
    let try_x25519 = || -> Result<Option<SelectedServerKeyShare>, (TlsAlert, StealthError)> {
        let Some((_, client_share)) = ch
            .key_shares
            .iter()
            .find(|(g, bytes)| *g == GROUP_X25519 && bytes.len() == X25519_KEY_LEN)
        else {
            return Ok(None);
        };
        let srv_priv = agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| {
            (
                TlsAlert::InternalError,
                StealthError::Crypto("server x25519 keygen"),
            )
        })?;
        let srv_pub = srv_priv.compute_public_key().map_err(|_| {
            (
                TlsAlert::InternalError,
                StealthError::Crypto("server x25519 pubkey"),
            )
        })?;
        let peer_pub: [u8; X25519_KEY_LEN] = client_share.as_slice().try_into().map_err(|_| {
            (
                TlsAlert::IllegalParameter,
                StealthError::Crypto("client x25519 slice"),
            )
        })?;
        let ss = x25519_agree(&srv_priv, &peer_pub).map_err(|e| (TlsAlert::IllegalParameter, e))?;
        Ok(Some(SelectedServerKeyShare {
            group: GROUP_X25519,
            server_share: srv_pub.as_ref().to_vec(),
            shared_secret: Zeroizing::new(ss.to_vec()),
        }))
    };

    let try_mlkem = || -> Result<Option<SelectedServerKeyShare>, (TlsAlert, StealthError)> {
        let Some((_, client_share)) = ch.key_shares.iter().find(|(g, bytes)| {
            *g == GROUP_X25519_MLKEM768 && bytes.len() == MLKEM768_ENCAP_LEN + X25519_KEY_LEN
        }) else {
            return Ok(None);
        };
        let ek = kem::EncapsulationKey::new(&kem::ML_KEM_768, &client_share[..MLKEM768_ENCAP_LEN])
            .map_err(|_| {
                (
                    TlsAlert::IllegalParameter,
                    StealthError::Crypto("invalid client ml-kem-768 encap key"),
                )
            })?;
        let (ct, mlkem_ss) = ek.encapsulate().map_err(|_| {
            (
                TlsAlert::InternalError,
                StealthError::Crypto("ml-kem-768 encapsulate"),
            )
        })?;

        let srv_x25519_priv =
            agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| {
                (
                    TlsAlert::InternalError,
                    StealthError::Crypto("server hybrid x25519 keygen"),
                )
            })?;
        let srv_x25519_pub = srv_x25519_priv.compute_public_key().map_err(|_| {
            (
                TlsAlert::InternalError,
                StealthError::Crypto("server hybrid x25519 pubkey"),
            )
        })?;
        let peer_x25519: [u8; X25519_KEY_LEN] =
            client_share[MLKEM768_ENCAP_LEN..].try_into().map_err(|_| {
                (
                    TlsAlert::IllegalParameter,
                    StealthError::Crypto("client hybrid x25519 slice"),
                )
            })?;
        let x25519_ss = x25519_agree(&srv_x25519_priv, &peer_x25519)
            .map_err(|e| (TlsAlert::IllegalParameter, e))?;

        let mut server_share = Vec::with_capacity(ct.as_ref().len() + X25519_KEY_LEN);
        server_share.extend_from_slice(ct.as_ref());
        server_share.extend_from_slice(srv_x25519_pub.as_ref());

        let mut combined_ss = Zeroizing::new(Vec::with_capacity(64));
        combined_ss.extend_from_slice(mlkem_ss.as_ref());
        combined_ss.extend_from_slice(&*x25519_ss);
        Ok(Some(SelectedServerKeyShare {
            group: GROUP_X25519_MLKEM768,
            server_share,
            shared_secret: combined_ss,
        }))
    };

    if preferred_group == Some(GROUP_X25519) {
        if let Some(selected) = try_x25519()? {
            return Ok(selected);
        }
        if let Some(selected) = try_mlkem()? {
            return Ok(selected);
        }
    } else {
        if let Some(selected) = try_mlkem()? {
            return Ok(selected);
        }
        if let Some(selected) = try_x25519()? {
            return Ok(selected);
        }
    }

    Err((
        TlsAlert::HandshakeFailure,
        StealthError::Protocol(
            "client did not offer an X25519MLKEM768 or X25519 key_share".to_owned(),
        ),
    ))
}

fn build_server_hello(
    session_id_echo: &[u8; 32],
    suite: CipherSuite,
    selected_group: u16,
    server_share: &[u8],
    sh_ext_order: &[u16],
) -> Vec<u8> {
    let mut random = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);

    // Extensions: supported_versions (0x0304) and key_share emitted in the
    // exact relative wire order observed on `fallback_dest` (defaulting to
    // [supported_versions, key_share]).
    let mut exts = Vec::with_capacity(16 + server_share.len());
    let mut emitted_sv = false;
    let mut emitted_ks = false;

    let append_sv = |buf: &mut Vec<u8>| {
        buf.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        buf.extend_from_slice(&2_u16.to_be_bytes());
        buf.extend_from_slice(&[0x03, 0x04]);
    };
    let append_ks = |buf: &mut Vec<u8>| {
        let ks_len = 4 + server_share.len();
        buf.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        buf.extend_from_slice(&(ks_len as u16).to_be_bytes());
        buf.extend_from_slice(&selected_group.to_be_bytes());
        buf.extend_from_slice(&(server_share.len() as u16).to_be_bytes());
        buf.extend_from_slice(server_share);
    };

    for &ext_id in sh_ext_order {
        if ext_id == EXT_SUPPORTED_VERSIONS && !emitted_sv {
            append_sv(&mut exts);
            emitted_sv = true;
        } else if ext_id == EXT_KEY_SHARE && !emitted_ks {
            append_ks(&mut exts);
            emitted_ks = true;
        }
    }
    if !emitted_sv {
        append_sv(&mut exts);
    }
    if !emitted_ks {
        append_ks(&mut exts);
    }

    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random);
    body.push(32);
    body.extend_from_slice(session_id_echo);
    body.extend_from_slice(&(suite as u16).to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_message(HS_SERVER_HELLO, &body)
}

fn build_encrypted_extensions_h2() -> Vec<u8> {
    // ALPN extension body: list_len=3, proto_len=2, "h2"
    let alpn_body = [0x00_u8, 0x03, 0x02, b'h', b'2'];
    let mut exts = Vec::with_capacity(4 + alpn_body.len());
    exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
    exts.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_body);

    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_message(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn build_certificate_msg(certs: &[CertificateDer<'_>]) -> Result<Vec<u8>, StealthError> {
    if certs.is_empty() {
        return Err(StealthError::Protocol(
            "server certificate chain is empty".to_owned(),
        ));
    }
    let mut list = Vec::new();
    for cert in certs {
        let len = cert.as_ref().len();
        list.push(((len >> 16) & 0xff) as u8);
        list.push(((len >> 8) & 0xff) as u8);
        list.push((len & 0xff) as u8);
        list.extend_from_slice(cert.as_ref());
        // empty extensions per cert entry
        list.extend_from_slice(&[0x00, 0x00]);
    }
    let mut body = Vec::with_capacity(4 + list.len());
    body.push(0x00); // empty certificate_request_context
    body.push(((list.len() >> 16) & 0xff) as u8);
    body.push(((list.len() >> 8) & 0xff) as u8);
    body.push((list.len() & 0xff) as u8);
    body.extend_from_slice(&list);
    Ok(wrap_handshake_message(HS_CERTIFICATE, &body))
}

fn build_certificate_verify_with_key(
    signing_key: &dyn SigningKey,
    client_sig_algs: &[u16],
    pre_cv_hash: &[u8],
    allow_ed25519_override: bool,
) -> Result<Vec<u8>, StealthError> {
    let offered: Vec<SignatureScheme> = client_sig_algs
        .iter()
        .copied()
        .map(SignatureScheme::from)
        .filter(|scheme| crate::verifier::is_tls13_signature_scheme(*scheme))
        .collect();
    let signer = signing_key
        .choose_scheme(&offered)
        .or_else(|| {
            allow_ed25519_override
                .then(|| signing_key.choose_scheme(&[SignatureScheme::ED25519]))
                .flatten()
        })
        .ok_or_else(|| {
            StealthError::Protocol(
                "no mutually supported TLS 1.3 signature scheme for server certificate".to_owned(),
            )
        })?;
    let msg = server_certificate_verify_message(pre_cv_hash);
    let signature = signer
        .sign(&msg)
        .map_err(|_| StealthError::Crypto("CertificateVerify sign failed"))?;
    Ok(build_certificate_verify_msg(
        u16::from(signer.scheme()),
        &signature,
    ))
}

fn build_certificate_verify_msg(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + signature.len());
    body.extend_from_slice(&scheme.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    wrap_handshake_message(HS_CERTIFICATE_VERIFY, &body)
}

fn build_finished_msg(verify_data: &[u8]) -> Vec<u8> {
    wrap_handshake_message(HS_FINISHED, verify_data)
}

fn wrap_handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}
