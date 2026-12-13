//! Certificate trust, leaf SHA-256 pinning, REALITY HMAC verification, and
//! mandatory TLS 1.3 `CertificateVerify` signature verification.

use std::time::Duration;

use aws_lc_rs::digest;
use rustls::SignatureScheme;
use rustls_pki_types::{
    CertificateDer, ServerName, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer,
    TrustAnchor, UnixTime,
};
use subtle::ConstantTimeEq;
use webpki::{EndEntityCert, KeyUsage, RawPublicKeyEntity, anchor_from_trusted_cert};

use crate::{
    auth::{encode_hex, parse_fixed_hex},
    error::StealthError,
    handshake_client::ParsedDelegatedCredential,
    key_schedule::server_certificate_verify_message,
    reality_cert::{
        OID_EC_P256, OID_EC_P384, OID_EC_P521, OID_EC_PUBLIC_KEY, OID_ED448, OID_ED25519,
        OID_ML_DSA_44, OID_ML_DSA_65, OID_ML_DSA_87, OID_RSA_ENCRYPTION, OID_RSASSA_PSS,
        compute_reality_cert_hmac, extract_cert_pubkey_fingerprint,
        extract_ed25519_cert_pubkey_and_signature, extract_leaf_cert_dc_eligibility, read_der_tlv,
    },
    record::TlsAlert,
};

/// Leaf certificate DER `SHA-256` digest matching
/// `openssl x509 -noout -fingerprint -sha256 -in cert.crt`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CertSha256(pub [u8; 32]);

impl std::fmt::Debug for CertSha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertSha256({})", self.to_colon_hex())
    }
}

impl CertSha256 {
    /// Computes the SHA-256 fingerprint of raw DER certificate bytes.
    pub fn from_cert_der(cert_der: &[u8]) -> Self {
        let d = digest::digest(&digest::SHA256, cert_der);
        let mut out = [0_u8; 32];
        out.copy_from_slice(d.as_ref());
        Self(out)
    }

    /// Parses a SHA-256 certificate fingerprint string.
    ///
    /// Accepts:
    /// - Raw 64-character hex (`aabbcc...`, case-insensitive)
    /// - Colon-separated hex (`AA:BB:CC:...`)
    /// - Direct `openssl x509 -noout -fingerprint -sha256` output
    ///   (`SHA256 Fingerprint=AA:BB:CC:...` or `sha256 Fingerprint=...`)
    /// - `sha256:...` prefix
    pub fn parse(input: &str) -> Result<Self, StealthError> {
        let trimmed = input.trim();
        let stripped = if let Some(rest) = trimmed.strip_prefix("SHA256 Fingerprint=") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("sha256 Fingerprint=") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("sha256 fingerprint=") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("SHA256:") {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("sha256:") {
            rest
        } else {
            trimmed
        };

        let compact: String = stripped.trim().chars().filter(|c| *c != ':').collect();
        let bytes = parse_fixed_hex::<32>(&compact).ok_or_else(|| {
            StealthError::InvalidFingerprint(format!(
                "expected 32-byte SHA-256 hex fingerprint (got {} hex chars)",
                compact.len()
            ))
        })?;
        Ok(Self(bytes))
    }

    /// Returns lowercase 64-char hex without colons.
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Returns uppercase colon-separated hex identical to OpenSSL's output.
    pub fn to_colon_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(32 * 3 - 1);
        for (idx, &b) in self.0.iter().enumerate() {
            if idx > 0 {
                out.push(':');
            }
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    /// Constant-time equality comparison against another fingerprint.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

/// Client-side certificate verification mode corresponding to server
/// `[stealth].mode`.
#[derive(Clone, Debug)]
pub enum CertVerifyMode {
    /// Mode A: real CA-issued certificate validated via WebPKI + SNI,
    /// mandatory non-empty UK-dedicated leaf DER SHA-256 pin(s), benign
    /// fallback `spider_path`, and optional custom root CA override.
    OwnCert {
        /// Mandatory non-empty pinned UK leaf DER SHA-256 fingerprints
        /// (OR-matched in constant time).
        pinned_cert_sha256: Vec<CertSha256>,
        /// Benign HTTP path requested if valid-CA fallback is detected
        /// (default `"/"`).
        spider_path: String,
        /// Optional custom trust roots (defaults to bundled `webpki-roots`).
        custom_roots: Option<Vec<CertificateDer<'static>>>,
    },
    /// Mode B: static self-signed certificate verified strictly via leaf DER
    /// SHA-256 pin(s) (non-empty) + mandatory `CertificateVerify`.
    PinnedSelfSigned {
        /// Mandatory non-empty pinned leaf DER SHA-256 fingerprints (supports
        /// multiple entries for zero-downtime rotation).
        pinned_cert_sha256: Vec<CertSha256>,
    },
    /// Mode C: REALITY ephemeral Ed25519 certificate authenticated via
    /// `HMAC-SHA512(auth_key, tmp_pub)` + mandatory `CertificateVerify`.
    /// Falls back gracefully if the peer serves a valid real CA certificate
    /// for `sni`.
    Reality {
        /// Benign HTTP path requested if real-site fallback is detected.
        spider_path: String,
        /// Optional custom trust roots for real-site fallback detection
        /// (appended to bundled `webpki-roots`).
        custom_roots: Option<Vec<CertificateDer<'static>>>,
    },
}

/// Outcome of Step 1 (`Certificate` message verification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertCheckOutcome {
    /// Peer presented a trusted stealth server certificate.
    StealthServer,
    /// In `Reality` or `OwnCert` mode, peer did not present the stealth
    /// server's expected certificate (`HMAC`-bound in `Reality` or pinned leaf
    /// in `OwnCert`), but did present a valid CA-trusted certificate for the
    /// target SNI (fallback).
    RealSiteFallback,
}

/// Step 1 of server authentication: verifies the `Certificate` chain according
/// to `mode`.
///
/// Regardless of the returned [`CertCheckOutcome`], the caller MUST still
/// invoke [`verify_certificate_verify`] on the subsequent `CertificateVerify`
/// handshake message before trusting the connection.
pub fn verify_server_certificate(
    mode: &CertVerifyMode,
    cert_chain: &[CertificateDer<'_>],
    sni: &str,
    auth_key: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<CertCheckOutcome, StealthError> {
    verify_server_certificate_with_alert(mode, cert_chain, sni, auth_key, now_unix)
        .map_err(|(_, err)| err)
}

pub(crate) fn verify_server_certificate_with_alert(
    mode: &CertVerifyMode,
    cert_chain: &[CertificateDer<'_>],
    sni: &str,
    auth_key: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<CertCheckOutcome, (TlsAlert, StealthError)> {
    if let CertVerifyMode::OwnCert {
        pinned_cert_sha256, ..
    } = mode
    {
        if pinned_cert_sha256.is_empty() {
            return Err((
                TlsAlert::InternalError,
                StealthError::Config("own_cert requires non-empty pinned_cert_sha256".to_owned()),
            ));
        }
    }

    let leaf = cert_chain.first().ok_or_else(|| {
        (
            TlsAlert::BadCertificate,
            StealthError::UntrustedCertificate("empty certificate chain".to_owned()),
        )
    })?;

    match mode {
        CertVerifyMode::OwnCert {
            pinned_cert_sha256,
            custom_roots,
            ..
        } => {
            verify_webpki_chain_with_alert(
                cert_chain,
                sni,
                custom_roots.as_deref(),
                now_unix,
                false,
            )?;
            let actual = CertSha256::from_cert_der(leaf.as_ref());
            if contains_pin_ct(pinned_cert_sha256, &actual) {
                Ok(CertCheckOutcome::StealthServer)
            } else {
                Ok(CertCheckOutcome::RealSiteFallback)
            }
        }
        CertVerifyMode::PinnedSelfSigned { pinned_cert_sha256 } => {
            if pinned_cert_sha256.is_empty() {
                return Err((
                    TlsAlert::CertificateUnknown,
                    StealthError::UntrustedCertificate(
                        "pinned_self_signed requires non-empty pinned_cert_sha256".to_owned(),
                    ),
                ));
            }
            // Ensure leaf DER is structurally parseable as an X.509 end-entity cert.
            let _ = EndEntityCert::try_from(leaf).map_err(|err| {
                (
                    TlsAlert::BadCertificate,
                    StealthError::UntrustedCertificate(format!("invalid X.509 leaf cert: {err}")),
                )
            })?;
            let actual = CertSha256::from_cert_der(leaf.as_ref());
            if !contains_pin_ct(pinned_cert_sha256, &actual) {
                return Err((
                    TlsAlert::BadCertificate,
                    StealthError::UntrustedCertificate(
                        "self-signed leaf SHA-256 does not match pinned_cert_sha256".to_owned(),
                    ),
                ));
            }
            Ok(CertCheckOutcome::StealthServer)
        }
        CertVerifyMode::Reality { custom_roots, .. } => {
            let key = auth_key.ok_or_else(|| {
                (
                    TlsAlert::CertificateUnknown,
                    StealthError::UntrustedCertificate(
                        "missing ClientHello auth_key for REALITY certificate check".to_owned(),
                    ),
                )
            })?;
            if let Some((tmp_pub, sig)) = extract_ed25519_cert_pubkey_and_signature(leaf.as_ref()) {
                let expected = compute_reality_cert_hmac(key, &tmp_pub);
                if bool::from(sig.ct_eq(&expected)) {
                    return Ok(CertCheckOutcome::StealthServer);
                }
            }
            // Did not match REALITY HMAC: check whether this is a genuine
            // fallback destination serving a valid CA-trusted certificate for SNI.
            // Custom roots are appended to bundled `webpki-roots` so private/test
            // CAs can be recognized without disabling public WebPKI detection.
            if verify_webpki_chain_with_alert(
                cert_chain,
                sni,
                custom_roots.as_deref(),
                now_unix,
                true,
            )
            .is_ok()
            {
                return Ok(CertCheckOutcome::RealSiteFallback);
            }
            Err((
                TlsAlert::CertificateUnknown,
                StealthError::UntrustedCertificate(
                    "certificate failed both REALITY HMAC-SHA512 and WebPKI CA verification"
                        .to_owned(),
                ),
            ))
        }
    }
}

/// Step 2 of server authentication: unconditionally verifies the TLS 1.3
/// `CertificateVerify` signature against the leaf certificate's public key and
/// handshake transcript hash.
///
/// Never skipped in any certificate mode — prevents MITM certificate replay.
pub fn verify_certificate_verify(
    leaf_cert: &CertificateDer<'_>,
    scheme_u16: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<(), StealthError> {
    verify_certificate_verify_with_alert(leaf_cert, scheme_u16, signature, transcript_hash)
        .map_err(|(_, err)| err)
}

/// Maximum permitted remaining TTL for an RFC 9345 §4.1.1 delegated credential
/// (`7 days = 604,800 seconds` from `now_unix`).
pub(crate) const MAX_DELEGATED_CREDENTIAL_TTL_SECS: u64 = 7 * 24 * 60 * 60;

/// RFC 9345 §4.1 server delegated credential signature context string.
const SERVER_DELEGATED_CREDENTIAL_CONTEXT: &[u8] = b"TLS, server delegated credentials";

/// Cryptographically verified RFC 9345 delegated credential ready to verify the
/// server's TLS 1.3 `CertificateVerify` message.
#[derive(Debug, Clone)]
pub(crate) struct VerifiedDelegatedCredential {
    pub(crate) expected_cert_verify_algorithm: u16,
    pub(crate) spki: SubjectPublicKeyInfoDer<'static>,
}

/// Builds the RFC 9345 §4.1 message signed by the leaf certificate's key:
/// `[0x20; 64] || "TLS, server delegated credentials" || 0x00 || leaf_cert_der || raw_cred || dc_algorithm(u16 BE)`.
pub(crate) fn server_delegated_credential_message(
    leaf_cert_der: &[u8],
    raw_cred: &[u8],
    dc_algorithm: u16,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        64 + SERVER_DELEGATED_CREDENTIAL_CONTEXT.len()
            + 1
            + leaf_cert_der.len()
            + raw_cred.len()
            + 2,
    );
    msg.extend_from_slice(&[0x20_u8; 64]);
    msg.extend_from_slice(SERVER_DELEGATED_CREDENTIAL_CONTEXT);
    msg.push(0x00);
    msg.extend_from_slice(leaf_cert_der);
    msg.extend_from_slice(raw_cred);
    msg.extend_from_slice(&dc_algorithm.to_be_bytes());
    msg
}

const fn is_allowed_firefox_dc_expected_cert_verify_scheme(scheme_u16: u16) -> bool {
    matches!(scheme_u16, 0x0403 | 0x0503 | 0x0603)
}

const fn is_allowed_firefox_dc_signing_scheme(scheme_u16: u16) -> bool {
    matches!(
        scheme_u16,
        0x0403 | 0x0503 | 0x0603 | 0x0804 | 0x0805 | 0x0806
    )
}

fn lookup_tls13_verification_alg(
    scheme_u16: u16,
) -> Result<&'static dyn SignatureVerificationAlgorithm, (TlsAlert, StealthError)> {
    let scheme = SignatureScheme::from(scheme_u16);
    if !is_tls13_signature_scheme(scheme) {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(format!(
                "unsupported TLS 1.3 signature scheme 0x{scheme_u16:04x}"
            )),
        ));
    }
    let supported = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
    supported
        .mapping
        .iter()
        .find_map(|(s, algs)| (*s == scheme).then(|| algs.first().copied()).flatten())
        .ok_or_else(|| {
            (
                TlsAlert::IllegalParameter,
                StealthError::UntrustedCertificate(format!(
                    "no verification algorithm for signature scheme 0x{scheme_u16:04x}"
                )),
            )
        })
}

fn dc_illegal_parameter(msg: impl Into<String>) -> (TlsAlert, StealthError) {
    (
        TlsAlert::IllegalParameter,
        StealthError::UntrustedCertificate(msg.into()),
    )
}

/// Validates an RFC 9345 §4.1.1 / §4.2 server delegated credential bound to a
/// WebPKI-verified fallback leaf certificate.
///
/// All validation failures abort with `TlsAlert::IllegalParameter(47)`.
pub(crate) fn verify_delegated_credential_with_alert(
    leaf_cert: &CertificateDer<'_>,
    dc: &ParsedDelegatedCredential,
    now_unix: u64,
) -> Result<VerifiedDelegatedCredential, (TlsAlert, StealthError)> {
    let eligibility = extract_leaf_cert_dc_eligibility(leaf_cert.as_ref()).ok_or_else(|| {
        dc_illegal_parameter("leaf certificate failed RFC 9345 X.509 v3 eligibility parsing")
    })?;
    if !eligibility.has_digital_signature_ku {
        return Err(dc_illegal_parameter(
            "leaf certificate lacks digitalSignature KeyUsage required for RFC 9345 delegated credentials",
        ));
    }
    if !eligibility.has_delegation_usage_ext {
        return Err(dc_illegal_parameter(
            "leaf certificate lacks valid non-critical RFC 9345 delegationUsage extension",
        ));
    }
    if now_unix < eligibility.not_before_unix {
        return Err(dc_illegal_parameter(
            "current time precedes leaf certificate notBefore for RFC 9345 delegated credential",
        ));
    }
    let dc_expires_at = eligibility
        .not_before_unix
        .checked_add(u64::from(dc.valid_time))
        .ok_or_else(|| {
            dc_illegal_parameter("RFC 9345 delegated credential expiration timestamp overflow")
        })?;
    if dc_expires_at >= eligibility.not_after_unix {
        return Err(dc_illegal_parameter(
            "delegated credential must expire before its leaf certificate",
        ));
    }
    if dc_expires_at <= now_unix {
        return Err(dc_illegal_parameter(
            "RFC 9345 delegated credential has expired",
        ));
    }
    if dc_expires_at - now_unix > MAX_DELEGATED_CREDENTIAL_TTL_SECS {
        return Err(dc_illegal_parameter(
            "RFC 9345 delegated credential remaining TTL exceeds 7 days",
        ));
    }
    if !is_allowed_firefox_dc_expected_cert_verify_scheme(dc.expected_cert_verify_algorithm) {
        return Err(dc_illegal_parameter(format!(
            "unsupported RFC 9345 expected_cert_verify_algorithm 0x{:04x}",
            dc.expected_cert_verify_algorithm
        )));
    }
    if !is_allowed_firefox_dc_signing_scheme(dc.algorithm) {
        return Err(dc_illegal_parameter(format!(
            "unsupported RFC 9345 delegated credential signing algorithm 0x{:04x}",
            dc.algorithm
        )));
    }

    let dc_sig_alg = lookup_tls13_verification_alg(dc.algorithm)?;
    let expected_cv_alg = lookup_tls13_verification_alg(dc.expected_cert_verify_algorithm)?;

    let end_entity = EndEntityCert::try_from(leaf_cert).map_err(|err| {
        dc_illegal_parameter(format!(
            "malformed leaf certificate for RFC 9345 delegated credential: {err}"
        ))
    })?;
    let message =
        server_delegated_credential_message(leaf_cert.as_ref(), &dc.raw_cred, dc.algorithm);
    end_entity
        .verify_signature(dc_sig_alg, &message, &dc.signature)
        .map_err(|err| {
            dc_illegal_parameter(format!(
                "RFC 9345 delegated credential signature invalid: {err}"
            ))
        })?;

    let spki = validate_dc_spki_for_scheme(&dc.subject_public_key_info, expected_cv_alg)?;

    Ok(VerifiedDelegatedCredential {
        expected_cert_verify_algorithm: dc.expected_cert_verify_algorithm,
        spki,
    })
}

fn validate_dc_spki_for_scheme(
    raw_spki: &[u8],
    expected_cv_alg: &dyn SignatureVerificationAlgorithm,
) -> Result<SubjectPublicKeyInfoDer<'static>, (TlsAlert, StealthError)> {
    let spki = SubjectPublicKeyInfoDer::from(raw_spki.to_vec());
    let _rpk = RawPublicKeyEntity::try_from(&spki).map_err(|err| {
        (
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(format!(
                "invalid RFC 9345 delegated credential SubjectPublicKeyInfo: {err}"
            )),
        )
    })?;
    let (spki_body, spki_tail) = read_der_tlv(spki.as_ref(), 0x30).ok_or_else(|| {
        (
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(
                "malformed RFC 9345 delegated credential SPKI SEQUENCE".to_owned(),
            ),
        )
    })?;
    let (spki_alg_body, _) = read_der_tlv(spki_body, 0x30).ok_or_else(|| {
        (
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(
                "malformed RFC 9345 delegated credential SPKI AlgorithmIdentifier".to_owned(),
            ),
        )
    })?;
    if !spki_tail.is_empty() || spki_alg_body != expected_cv_alg.public_key_alg_id().as_ref() {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(
                "RFC 9345 delegated credential SPKI algorithm does not match expected_cert_verify_algorithm"
                    .to_owned(),
            ),
        ));
    }
    Ok(spki)
}

/// Verifies a TLS 1.3 `CertificateVerify` message using a validated RFC 9345
/// delegated credential's raw public key.
///
/// Enforces `scheme_u16 == dc.expected_cert_verify_algorithm` (`IllegalParameter(47)`),
/// maps algorithm/key mismatches to `IllegalParameter(47)`, and maps invalid
/// cryptographic signatures to `DecryptError(51)`.
pub(crate) fn verify_delegated_certificate_verify_with_alert(
    dc: &VerifiedDelegatedCredential,
    scheme_u16: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<(), (TlsAlert, StealthError)> {
    if scheme_u16 != dc.expected_cert_verify_algorithm {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(format!(
                "TLS 1.3 CertificateVerify scheme 0x{scheme_u16:04x} does not match delegated credential expected_cert_verify_algorithm 0x{:04x}",
                dc.expected_cert_verify_algorithm
            )),
        ));
    }
    let alg = lookup_tls13_verification_alg(scheme_u16)?;
    let rpk = RawPublicKeyEntity::try_from(&dc.spki).map_err(|err| {
        (
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(format!(
                "invalid delegated credential SPKI during CertificateVerify: {err}"
            )),
        )
    })?;
    let message = server_certificate_verify_message(transcript_hash);
    rpk.verify_signature(alg, &message, signature)
        .map_err(|err| {
            let alert = match err {
                webpki::Error::InvalidSignatureForPublicKey => TlsAlert::DecryptError,
                _ => TlsAlert::IllegalParameter,
            };
            (
                alert,
                StealthError::UntrustedCertificate(format!(
                    "TLS 1.3 delegated credential CertificateVerify signature invalid: {err}"
                )),
            )
        })?;
    Ok(())
}

pub(crate) fn verify_certificate_verify_with_alert(
    leaf_cert: &CertificateDer<'_>,
    scheme_u16: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<(), (TlsAlert, StealthError)> {
    let alg = lookup_tls13_verification_alg(scheme_u16)?;
    let end_entity = EndEntityCert::try_from(leaf_cert).map_err(|err| {
        (
            TlsAlert::BadCertificate,
            StealthError::UntrustedCertificate(format!("malformed leaf certificate: {err}")),
        )
    })?;
    let message = server_certificate_verify_message(transcript_hash);
    end_entity
        .verify_signature(alg, &message, signature)
        .map_err(|err| {
            let alert = match err {
                webpki::Error::InvalidSignatureForPublicKey => TlsAlert::DecryptError,
                _ => TlsAlert::IllegalParameter,
            };
            (
                alert,
                StealthError::UntrustedCertificate(format!(
                    "TLS 1.3 CertificateVerify signature invalid: {err}"
                )),
            )
        })?;
    Ok(())
}

/// Verifies `CertificateVerify` while enforcing RFC 8446 §4.4.3 that the
/// server's chosen signature scheme was offered in the client's
/// `ClientHello.signature_algorithms` extension (or is `Ed25519` (`0x0807`) when
/// `allow_ed25519_override` is explicitly enabled for authenticated `Reality`
/// / `PinnedSelfSigned` stealth servers).
pub(crate) fn verify_certificate_verify_for_offered_with_alert(
    leaf_cert: &CertificateDer<'_>,
    scheme_u16: u16,
    signature: &[u8],
    transcript_hash: &[u8],
    offered_signature_algorithms: &[u16],
    allow_ed25519_override: bool,
) -> Result<(), (TlsAlert, StealthError)> {
    let offered = offered_signature_algorithms.contains(&scheme_u16)
        || (allow_ed25519_override && scheme_u16 == u16::from(SignatureScheme::ED25519));
    if !offered {
        return Err((
            TlsAlert::IllegalParameter,
            StealthError::UntrustedCertificate(format!(
                "TLS 1.3 CertificateVerify signature scheme 0x{scheme_u16:04x} was not offered in ClientHello"
            )),
        ));
    }
    verify_certificate_verify_with_alert(leaf_cert, scheme_u16, signature, transcript_hash)
}

/// Stealth server certificate mode used to validate leaf certificate SPKI
/// compatibility against built-in stealth client `signature_algorithms` lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StealthLeafCertMode {
    /// `own_cert`: leaf certificate must be negotiable by both Chrome 155 and
    /// Firefox 148 (`rsaEncryption`, ECDSA P-256, ECDSA P-384).
    OwnCert,
    /// `pinned_self_signed`: accepts `rsaEncryption`, ECDSA P-256, ECDSA P-384,
    /// and Ed25519 (signed via `allow_ed25519_override` for `uk-client`).
    PinnedSelfSigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafSpkiAlgorithm {
    Rsa,
    EcP256,
    EcP384,
    EcP521,
    Ed25519,
    MlDsa,
}

fn parse_leaf_cert_tls13_spki(cert_der: &[u8]) -> Result<LeafSpkiAlgorithm, StealthError> {
    let cert_der_typed = CertificateDer::from(cert_der);
    let end_entity = EndEntityCert::try_from(&cert_der_typed).map_err(|err| {
        StealthError::UntrustedCertificate(format!("malformed leaf certificate: {err}"))
    })?;
    let spki = end_entity.subject_public_key_info();
    let (spki_body, outer_tail) = read_der_tlv(spki.as_ref(), 0x30).ok_or_else(|| {
        StealthError::Config("malformed leaf certificate SubjectPublicKeyInfo".to_owned())
    })?;
    if !outer_tail.is_empty() {
        return Err(StealthError::Config(
            "trailing bytes in leaf certificate SubjectPublicKeyInfo".to_owned(),
        ));
    }
    let (alg_body, after_alg) = read_der_tlv(spki_body, 0x30).ok_or_else(|| {
        StealthError::Config("malformed leaf certificate SPKI AlgorithmIdentifier".to_owned())
    })?;
    let (pub_bitstring, spki_tail) = read_der_tlv(after_alg, 0x03).ok_or_else(|| {
        StealthError::Config("malformed leaf certificate SPKI subjectPublicKey".to_owned())
    })?;
    if !spki_tail.is_empty() || pub_bitstring.len() < 2 || pub_bitstring[0] != 0x00 {
        return Err(StealthError::Config(
            "invalid leaf certificate SPKI BIT STRING".to_owned(),
        ));
    }
    let (oid, after_oid) = read_der_tlv(alg_body, 0x06).ok_or_else(|| {
        StealthError::Config("missing leaf certificate SPKI algorithm OID".to_owned())
    })?;
    if oid.is_empty() {
        return Err(StealthError::Config(
            "empty leaf certificate SPKI algorithm OID".to_owned(),
        ));
    }

    let alg = classify_leaf_spki_oid(oid, after_oid)?;
    if extract_cert_pubkey_fingerprint(cert_der).is_none() {
        return Err(StealthError::Config(
            "leaf certificate public key failed canonical parameter validation".to_owned(),
        ));
    }
    Ok(alg)
}

fn classify_leaf_spki_oid(oid: &[u8], after_oid: &[u8]) -> Result<LeafSpkiAlgorithm, StealthError> {
    match oid {
        OID_RSA_ENCRYPTION => {
            if !after_oid.is_empty() && after_oid != [0x05, 0x00] {
                return Err(StealthError::Config(
                    "invalid rsaEncryption SPKI parameters in leaf certificate".to_owned(),
                ));
            }
            Ok(LeafSpkiAlgorithm::Rsa)
        }
        OID_RSASSA_PSS => Err(StealthError::Config(
            "leaf certificate uses id-RSASSA-PSS (1.2.840.113549.1.1.10) SPKI, which is \
             unsupported for TLS 1.3 CertificateVerify by rustls-webpki; use standard \
             rsaEncryption (1.2.840.113549.1.1.1), ECDSA (P-256/P-384/P-521), Ed25519, \
             or ML-DSA"
                .to_owned(),
        )),
        OID_EC_PUBLIC_KEY => {
            let (curve_oid, curve_tail) = read_der_tlv(after_oid, 0x06).ok_or_else(|| {
                StealthError::Config(
                    "leaf EC certificate must specify a named curve OID".to_owned(),
                )
            })?;
            if !curve_tail.is_empty() {
                return Err(StealthError::Config(
                    "trailing bytes after EC named curve OID in leaf certificate".to_owned(),
                ));
            }
            match curve_oid {
                OID_EC_P256 => Ok(LeafSpkiAlgorithm::EcP256),
                OID_EC_P384 => Ok(LeafSpkiAlgorithm::EcP384),
                OID_EC_P521 => Ok(LeafSpkiAlgorithm::EcP521),
                _ => Err(StealthError::Config(
                    "leaf certificate uses an unsupported EC curve for TLS 1.3 CertificateVerify; \
                     supported curves are P-256, P-384, and P-521"
                        .to_owned(),
                )),
            }
        }
        OID_ED25519 => {
            if !after_oid.is_empty() {
                return Err(StealthError::Config(
                    "unexpected SPKI parameters for Ed25519/ML-DSA leaf certificate".to_owned(),
                ));
            }
            Ok(LeafSpkiAlgorithm::Ed25519)
        }
        OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 => {
            if !after_oid.is_empty() {
                return Err(StealthError::Config(
                    "unexpected SPKI parameters for Ed25519/ML-DSA leaf certificate".to_owned(),
                ));
            }
            Ok(LeafSpkiAlgorithm::MlDsa)
        }
        OID_ED448 => Err(StealthError::Config(
            "leaf certificate uses Ed448 (1.3.101.113) SPKI, which is unsupported for \
             TLS 1.3 CertificateVerify by rustls-webpki"
                .to_owned(),
        )),
        _ => Err(StealthError::Config(
            "leaf certificate uses an unsupported SubjectPublicKeyInfo algorithm for \
             TLS 1.3 CertificateVerify"
                .to_owned(),
        )),
    }
}

/// Validates that an X.509 leaf certificate's `SubjectPublicKeyInfo` algorithm
/// is supported for TLS 1.3 `CertificateVerify` verification by `rustls-webpki`
/// (`aws-lc-rs`).
///
/// Explicitly rejects `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`) leaf keys
/// (which `rustls-webpki` does not support for TLS 1.3 `CertificateVerify`,
/// unlike standard `rsaEncryption` `1.2.840.113549.1.1.1` keys that sign with
/// `rsa_pss_rsae_*`), `id-Ed448`, unsupported EC curves, and malformed SPKI
/// encodings.
pub fn validate_leaf_cert_tls13_pubkey_algorithm(cert_der: &[u8]) -> Result<(), StealthError> {
    parse_leaf_cert_tls13_spki(cert_der).map(|_| ())
}

/// Validates that an X.509 leaf certificate's `SubjectPublicKeyInfo` algorithm
/// is both TLS 1.3 compatible and negotiable by all built-in stealth client
/// fingerprint profiles (`Chrome` 155 and `Firefox` 148) under `mode`.
///
/// - [`StealthLeafCertMode::OwnCert`]: accepts only `rsaEncryption`, ECDSA
///   P-256, and ECDSA P-384; rejects Ed25519 (omitted by both Chrome and
///   Firefox `signature_algorithms`, with `allow_ed25519_override = false`),
///   ECDSA P-521 (omitted by Chrome 155), and ML-DSA (omitted by Firefox 148).
/// - [`StealthLeafCertMode::PinnedSelfSigned`]: accepts `rsaEncryption`, ECDSA
///   P-256, ECDSA P-384, and Ed25519 (signed via `allow_ed25519_override`);
///   rejects ECDSA P-521 and ML-DSA.
pub fn validate_stealth_leaf_cert_for_mode(
    cert_der: &[u8],
    mode: StealthLeafCertMode,
) -> Result<(), StealthError> {
    let alg = parse_leaf_cert_tls13_spki(cert_der)?;
    match (mode, alg) {
        (_, LeafSpkiAlgorithm::Rsa | LeafSpkiAlgorithm::EcP256 | LeafSpkiAlgorithm::EcP384)
        | (StealthLeafCertMode::PinnedSelfSigned, LeafSpkiAlgorithm::Ed25519) => Ok(()),
        (StealthLeafCertMode::OwnCert, LeafSpkiAlgorithm::Ed25519) => Err(StealthError::Config(
            "leaf certificate uses Ed25519, which is not advertised by Chrome 155 or Firefox 148 \
             TLS 1.3 signature_algorithms and cannot negotiate in stealth own_cert mode; use \
             rsaEncryption, ECDSA P-256, or ECDSA P-384"
                .to_owned(),
        )),
        (_, LeafSpkiAlgorithm::EcP521) => Err(StealthError::Config(
            "leaf certificate uses ECDSA P-521, which is not advertised by Chrome 155 TLS 1.3 \
             signature_algorithms and fails default stealth client handshakes; use rsaEncryption, \
             ECDSA P-256, or ECDSA P-384"
                .to_owned(),
        )),
        (_, LeafSpkiAlgorithm::MlDsa) => Err(StealthError::Config(
            "leaf certificate uses ML-DSA, which is not advertised by Firefox 148 TLS 1.3 \
             signature_algorithms and is incompatible with universal stealth client negotiation; \
             use rsaEncryption, ECDSA P-256, or ECDSA P-384"
                .to_owned(),
        )),
    }
}

/// Returns `true` iff `scheme` is permitted for TLS 1.3 `CertificateVerify`
/// (RFC 8446 §4.2.3 plus NIST FIPS 204 ML-DSA schemes).
pub(crate) const fn is_tls13_signature_scheme(scheme: SignatureScheme) -> bool {
    matches!(
        scheme,
        SignatureScheme::ECDSA_NISTP256_SHA256
            | SignatureScheme::ECDSA_NISTP384_SHA384
            | SignatureScheme::ECDSA_NISTP521_SHA512
            | SignatureScheme::RSA_PSS_SHA256
            | SignatureScheme::RSA_PSS_SHA384
            | SignatureScheme::RSA_PSS_SHA512
            | SignatureScheme::ED25519
            | SignatureScheme::ML_DSA_44
            | SignatureScheme::ML_DSA_65
            | SignatureScheme::ML_DSA_87
    )
}

/// Constant-time scan over pinned fingerprints without early exit.
pub(crate) fn contains_pin_ct(pins: &[CertSha256], candidate: &CertSha256) -> bool {
    let mut matched = false;
    for pin in pins {
        if pin.ct_eq(candidate) {
            matched = true;
        }
    }
    matched
}

fn webpki_err_to_alert(err: &webpki::Error) -> TlsAlert {
    match err {
        webpki::Error::UnknownIssuer => TlsAlert::UnknownCa,
        _ => TlsAlert::BadCertificate,
    }
}

fn build_trust_anchors<'a>(
    custom_roots: Option<&'a [CertificateDer<'static>]>,
    append_webpki_roots: bool,
) -> Result<Vec<TrustAnchor<'a>>, (TlsAlert, StealthError)> {
    match (custom_roots, append_webpki_roots) {
        (Some(roots), false) => {
            let mut anchors = Vec::with_capacity(roots.len());
            for r in roots {
                anchors.push(anchor_from_trusted_cert(r).map_err(|err| {
                    (
                        TlsAlert::BadCertificate,
                        StealthError::UntrustedCertificate(format!(
                            "invalid custom root CA: {err}"
                        )),
                    )
                })?);
            }
            Ok(anchors)
        }
        (Some(roots), true) => {
            let mut anchors =
                Vec::with_capacity(webpki_roots::TLS_SERVER_ROOTS.len() + roots.len());
            anchors.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for r in roots {
                anchors.push(anchor_from_trusted_cert(r).map_err(|err| {
                    (
                        TlsAlert::BadCertificate,
                        StealthError::UntrustedCertificate(format!(
                            "invalid custom root CA: {err}"
                        )),
                    )
                })?);
            }
            Ok(anchors)
        }
        (None, _) => Ok(webpki_roots::TLS_SERVER_ROOTS.to_vec()),
    }
}

pub(crate) fn verify_webpki_chain_with_alert(
    cert_chain: &[CertificateDer<'_>],
    sni: &str,
    custom_roots: Option<&[CertificateDer<'static>]>,
    now_unix: u64,
    append_webpki_roots: bool,
) -> Result<(), (TlsAlert, StealthError)> {
    let leaf = cert_chain.first().ok_or_else(|| {
        (
            TlsAlert::BadCertificate,
            StealthError::UntrustedCertificate("empty cert chain".to_owned()),
        )
    })?;
    let end_entity = EndEntityCert::try_from(leaf).map_err(|err| {
        (
            TlsAlert::BadCertificate,
            StealthError::UntrustedCertificate(format!("malformed leaf certificate: {err}")),
        )
    })?;
    let intermediates = &cert_chain[1..];
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_unix));
    let sig_algs = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;

    let server_name = ServerName::try_from(sni).map_err(|_| {
        (
            TlsAlert::BadCertificate,
            StealthError::UntrustedCertificate(format!("invalid SNI hostname '{sni}'")),
        )
    })?;

    if let Some(roots) = custom_roots {
        let anchors = build_trust_anchors(Some(roots), append_webpki_roots)?;
        end_entity
            .verify_for_usage(
                sig_algs,
                &anchors,
                intermediates,
                now,
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|err| {
                (
                    webpki_err_to_alert(&err),
                    StealthError::UntrustedCertificate(format!(
                        "WebPKI verification failed: {err}"
                    )),
                )
            })?;
    } else {
        end_entity
            .verify_for_usage(
                sig_algs,
                webpki_roots::TLS_SERVER_ROOTS,
                intermediates,
                now,
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|err| {
                (
                    webpki_err_to_alert(&err),
                    StealthError::UntrustedCertificate(format!(
                        "WebPKI verification failed: {err}"
                    )),
                )
            })?;
    }

    end_entity
        .verify_is_valid_for_subject_name(&server_name)
        .map_err(|err| {
            (
                TlsAlert::BadCertificate,
                StealthError::UntrustedCertificate(format!("SNI '{sni}' mismatch: {err}")),
            )
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reality_cert::generate_self_signed_ed25519_cert;

    #[test]
    fn trust_anchor_policy_appends_for_reality_and_isolates_for_own_cert() {
        let custom = generate_self_signed_ed25519_cert("custom-root.invalid").expect("cert");
        let roots = vec![custom.cert_der];

        let isolated = build_trust_anchors(Some(&roots), false).expect("isolated anchors");
        assert_eq!(isolated.len(), 1);

        let appended = build_trust_anchors(Some(&roots), true).expect("appended anchors");
        assert_eq!(appended.len(), webpki_roots::TLS_SERVER_ROOTS.len() + 1);
    }
}
