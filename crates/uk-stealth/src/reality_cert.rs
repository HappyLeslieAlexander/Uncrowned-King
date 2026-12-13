//! Pure-Rust X.509 v3 Ed25519 certificate builder and parser for REALITY
//! dynamic HMAC-bound temporary certificates and `uk-server keygen` static
//! self-signed certificates.
//!
//! - In `reality` mode, the server generates an ephemeral Ed25519 key pair
//!   `(tmp_priv, tmp_pub)` and builds a valid minimal X.509 v3 DER certificate
//!   whose 64-byte `signatureValue` BIT STRING is replaced with
//!   `HMAC-SHA512(key = auth_key, data = tmp_pub)`.
//! - In `pinned_self_signed` mode, `generate_self_signed_ed25519_cert` produces
//!   a standard self-signed Ed25519 X.509 v3 certificate PEM, PKCS#8 private key
//!   PEM, and its leaf DER `SHA-256` fingerprint (identical to
//!   `openssl x509 -noout -fingerprint -sha256 -in cert.crt`).

use std::cmp::Ordering;

use aws_lc_rs::{
    digest,
    hmac::{self, HMAC_SHA512},
    signature::{Ed25519KeyPair, KeyPair},
};
use rand::RngCore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use subtle::ConstantTimeEq;
use webpki::EndEntityCert;
use zeroize::Zeroizing;

use crate::error::StealthError;

/// DER-encoded `AlgorithmIdentifier` for Ed25519 (`OID 1.3.101.112`).
const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// Computes the 64-byte REALITY temporary certificate signature:
/// `HMAC-SHA512(key = auth_key, data = tmp_ed25519_pub)`.
pub fn compute_reality_cert_hmac(auth_key: &[u8; 32], tmp_ed25519_pub: &[u8; 32]) -> [u8; 64] {
    let key = hmac::Key::new(HMAC_SHA512, auth_key);
    let tag = hmac::sign(&key, tmp_ed25519_pub);
    let mut out = [0_u8; 64];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Generates an ephemeral Ed25519 key pair and a REALITY temporary X.509 v3
/// DER certificate whose 64-byte `signatureValue` is `HMAC-SHA512(auth_key, tmp_pub)`.
pub fn generate_reality_cert(
    auth_key: &[u8; 32],
) -> Result<(CertificateDer<'static>, Ed25519KeyPair), StealthError> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| StealthError::Crypto("generate ephemeral ed25519"))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| StealthError::Crypto("load ephemeral ed25519"))?;
    let tmp_pub: [u8; 32] = key_pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| StealthError::Crypto("ed25519 pubkey len"))?;

    let mut serial = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;

    let tbs = build_tbs_certificate(&serial, "cloud-edge.invalid", &tmp_pub);
    let hmac_sig = compute_reality_cert_hmac(auth_key, &tmp_pub);
    let cert_der = wrap_x509_certificate(&tbs, &hmac_sig);
    Ok((CertificateDer::from(cert_der), key_pair))
}

/// Generated static self-signed Ed25519 identity (PEM cert, PEM private key,
/// DER bytes, and leaf DER SHA-256 fingerprint).
pub struct GeneratedSelfSignedCert {
    /// PEM-encoded X.509 v3 certificate.
    pub cert_pem: String,
    /// PEM-encoded PKCS#8 private key (scrubbed on drop).
    pub key_pem: Zeroizing<String>,
    /// Raw DER certificate bytes.
    pub cert_der: CertificateDer<'static>,
    /// Raw PKCS#8 private key DER bytes (scrubbed on drop).
    pub key_der: Zeroizing<PrivateKeyDer<'static>>,
    /// Leaf certificate DER `SHA-256` fingerprint (matches
    /// `openssl x509 -noout -fingerprint -sha256`).
    pub cert_sha256: [u8; 32],
}

/// RFC 5280 Appendix A.1 `ub-common-name` upper bound on X.509 `commonName`.
const MAX_SELF_SIGNED_CN_LEN: usize = 64;

/// Generates a valid self-signed Ed25519 X.509 v3 certificate + PKCS#8 private
/// key with a clean benign Common Name.
pub fn generate_self_signed_ed25519_cert(
    common_name: &str,
) -> Result<GeneratedSelfSignedCert, StealthError> {
    if common_name.is_empty() {
        return Err(StealthError::Config(
            "self-signed certificate common name must be non-empty".to_owned(),
        ));
    }
    if common_name.len() > MAX_SELF_SIGNED_CN_LEN {
        return Err(StealthError::Config(format!(
            "self-signed certificate common name exceeds {MAX_SELF_SIGNED_CN_LEN} bytes"
        )));
    }
    if common_name.chars().any(char::is_control) {
        return Err(StealthError::Config(
            "self-signed certificate common name must not contain control characters".to_owned(),
        ));
    }
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| StealthError::Crypto("generate self-signed ed25519"))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| StealthError::Crypto("load self-signed ed25519"))?;
    let pub_bytes: [u8; 32] = key_pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| StealthError::Crypto("ed25519 pubkey len"))?;

    let mut serial = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;

    let tbs = build_tbs_certificate(&serial, common_name, &pub_bytes);
    let sig = key_pair.sign(&tbs);
    let sig_bytes: [u8; 64] = sig
        .as_ref()
        .try_into()
        .map_err(|_| StealthError::Crypto("ed25519 sig len"))?;
    let cert_der_vec = wrap_x509_certificate(&tbs, &sig_bytes);

    let sha = digest::digest(&digest::SHA256, &cert_der_vec);
    let mut cert_sha256 = [0_u8; 32];
    cert_sha256.copy_from_slice(sha.as_ref());

    let cert_pem = encode_pem("CERTIFICATE", &cert_der_vec);
    let key_pem = Zeroizing::new(encode_pem("PRIVATE KEY", pkcs8.as_ref()));

    Ok(GeneratedSelfSignedCert {
        cert_pem,
        key_pem,
        cert_der: CertificateDer::from(cert_der_vec),
        key_der: Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.as_ref().to_vec(),
        ))),
        cert_sha256,
    })
}

/// Extracts the SHA-256 digest of the normalized DER `SubjectPublicKeyInfo`
/// (SPKI) from an X.509 DER certificate, independent of the public key
/// algorithm (RSA, ECDSA P-256/P-384/P-521, Ed25519, etc.).
///
/// The returned digest matches
/// `openssl x509 -inform DER -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256`.
/// Returns `None` for malformed, truncated, or non-minimal DER certificates.
pub fn extract_cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, rest) = read_der_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (tbs_body, after_tbs) = read_der_tlv(cert_body, 0x30)?;

    // Walk TBSCertificate in strict RFC 5280 §4.1.2 order:
    // [0] version (optional), serialNumber, signature, issuer, validity,
    // subject, subjectPublicKeyInfo, optional [1]/[2]/[3] trailing fields.
    let mut cursor = tbs_body;
    if cursor.first() == Some(&0xa0) {
        let (ver_body, next) = read_der_tlv(cursor, 0xa0)?;
        let (ver_int, ver_tail) = read_der_tlv(ver_body, 0x02)?;
        if ver_int.is_empty() || !ver_tail.is_empty() {
            return None;
        }
        cursor = next;
    }
    let (serial, cursor) = read_der_tlv(cursor, 0x02)?; // serialNumber
    if serial.is_empty() {
        return None;
    }
    let (tbs_sig_alg_body, cursor) = read_der_tlv(cursor, 0x30)?; // signature
    let (tbs_sig_oid, _) = read_der_tlv(tbs_sig_alg_body, 0x06)?;
    if tbs_sig_oid.is_empty() {
        return None;
    }
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // issuer
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // validity
    let (_, spki_start) = read_der_tlv(cursor, 0x30)?; // subject

    let (spki_body, after_spki) = read_der_tlv(spki_start, 0x30)?;
    let spki_len = spki_start.len().checked_sub(after_spki.len())?;
    let spki_der = &spki_start[..spki_len];

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_alg_body, after_spki_alg) = read_der_tlv(spki_body, 0x30)?;
    let (spki_oid, _) = read_der_tlv(spki_alg_body, 0x06)?;
    if spki_oid.is_empty() {
        return None;
    }
    let (pub_bitstring, spki_tail) = read_der_tlv(after_spki_alg, 0x03)?;
    if !spki_tail.is_empty() || pub_bitstring.len() < 2 || pub_bitstring[0] != 0x00 {
        return None;
    }

    // Optional trailing TBSCertificate fields: [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions.
    let mut tbs_tail = after_spki;
    if tbs_tail.first() == Some(&0x81) {
        let (_, next) = read_der_tlv(tbs_tail, 0x81)?;
        tbs_tail = next;
    }
    if tbs_tail.first() == Some(&0x82) {
        let (_, next) = read_der_tlv(tbs_tail, 0x82)?;
        tbs_tail = next;
    }
    if tbs_tail.first() == Some(&0xa3) {
        let (_, next) = read_der_tlv(tbs_tail, 0xa3)?;
        tbs_tail = next;
    }
    if !tbs_tail.is_empty() {
        return None;
    }

    // Validate outer signatureAlgorithm + signatureValue.
    let (sig_alg_body, after_sig_alg) = read_der_tlv(after_tbs, 0x30)?;
    let (sig_oid, _) = read_der_tlv(sig_alg_body, 0x06)?;
    if sig_oid.is_empty() {
        return None;
    }
    let (sig_bitstring, trailing) = read_der_tlv(after_sig_alg, 0x03)?;
    if !trailing.is_empty() || sig_bitstring.len() < 2 || sig_bitstring[0] != 0x00 {
        return None;
    }

    let sha = digest::digest(&digest::SHA256, spki_der);
    let mut out = [0_u8; 32];
    out.copy_from_slice(sha.as_ref());
    Some(out)
}

/// Canonical algorithm-level and raw SPKI SHA-256 fingerprints of an X.509
/// end-entity certificate's public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertPublicKeyFingerprint {
    /// Domain-separated SHA-256 over algorithm-level canonical public key parameters.
    pub canonical_pubkey_sha256: [u8; 32],
    /// SHA-256 over the raw validated DER `SubjectPublicKeyInfo` TLV.
    pub spki_sha256: [u8; 32],
}

impl CertPublicKeyFingerprint {
    /// Constant-time equivalence check: returns `true` if either the
    /// algorithm-level canonical public key OR the raw SPKI matches.
    pub fn is_equivalent_ct(&self, other: &Self) -> bool {
        bool::from(
            self.canonical_pubkey_sha256
                .ct_eq(&other.canonical_pubkey_sha256)
                | self.spki_sha256.ct_eq(&other.spki_sha256),
        )
    }
}

/// Validates an X.509 v3 DER end-entity certificate via `rustls-webpki` and
/// extracts both its raw SPKI SHA-256 digest and its algorithm-level canonical
/// public key SHA-256 digest.
///
/// Fails closed (`None`) for malformed certificates, invalid SPKI encodings,
/// explicit EC curve parameters, off-curve/invalid EC points, invalid RSA
/// integers, or unsupported public key algorithms/curves.
pub fn extract_cert_pubkey_fingerprint(cert_der: &[u8]) -> Option<CertPublicKeyFingerprint> {
    let cert_der_typed = CertificateDer::from(cert_der);
    let end_entity = EndEntityCert::try_from(&cert_der_typed).ok()?;
    let spki = end_entity.subject_public_key_info();
    let spki_bytes = spki.as_ref();

    let (spki_body, spki_outer_tail) = read_der_tlv(spki_bytes, 0x30)?;
    if !spki_outer_tail.is_empty() {
        return None;
    }
    let (alg_body, after_alg) = read_der_tlv(spki_body, 0x30)?;
    let (pub_bitstring, spki_tail) = read_der_tlv(after_alg, 0x03)?;
    if !spki_tail.is_empty() || pub_bitstring.len() < 2 || pub_bitstring[0] != 0x00 {
        return None;
    }
    let pub_bytes = &pub_bitstring[1..];
    let canonical_pubkey_sha256 = canonicalize_spki_pubkey(alg_body, pub_bytes)?;

    let spki_digest = digest::digest(&digest::SHA256, spki_bytes);
    let mut spki_sha256 = [0_u8; 32];
    spki_sha256.copy_from_slice(spki_digest.as_ref());

    Some(CertPublicKeyFingerprint {
        canonical_pubkey_sha256,
        spki_sha256,
    })
}

/// Extracts only the algorithm-level canonical public key SHA-256 digest from
/// a validated X.509 v3 DER end-entity certificate.
pub fn extract_cert_canonical_pubkey_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    extract_cert_pubkey_fingerprint(cert_der).map(|fp| fp.canonical_pubkey_sha256)
}

/// `rsaEncryption` (`1.2.840.113549.1.1.1`)
pub(crate) const OID_RSA_ENCRYPTION: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`)
pub(crate) const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// `id-ecPublicKey` (`1.2.840.10045.2.1`)
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1` / `prime256v1` (`1.2.840.10045.3.1.7`)
pub(crate) const OID_EC_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1` (`1.3.132.0.34`)
pub(crate) const OID_EC_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `secp521r1` (`1.3.132.0.35`)
pub(crate) const OID_EC_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
/// `id-Ed25519` (`1.3.101.112`)
pub(crate) const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// `id-Ed448` (`1.3.101.113`)
pub(crate) const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
/// `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`, NIST FIPS 204)
pub(crate) const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
/// `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`, NIST FIPS 204)
pub(crate) const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`, NIST FIPS 204)
pub(crate) const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// `id-ce-keyUsage` (`2.5.29.15`, RFC 5280 §4.2.1.3)
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `id-pe-delegationUsage` (`1.3.6.1.4.1.44363.44`, RFC 9345 §4.2)
const OID_EXT_DELEGATION_USAGE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2c];

/// X.509 v3 leaf certificate metadata required for RFC 9345 §4.1.1 / §4.2
/// Delegated Credentials validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeafCertDcEligibility {
    /// Leaf certificate `validity.notBefore` as seconds since the Unix epoch.
    pub(crate) not_before_unix: u64,
    /// Leaf certificate expiration, the exclusive upper bound for DC expiry.
    pub(crate) not_after_unix: u64,
    /// `true` iff `keyUsage` (`2.5.29.15`) is present with a valid DER BIT STRING
    /// and the `digitalSignature` bit (bit 0, `0x80`) set.
    pub(crate) has_digital_signature_ku: bool,
    /// `true` iff `delegationUsage` (`1.3.6.1.4.1.44363.44`) is present,
    /// marked **non-critical** (`!critical`), and has DER `NULL` (`[0x05, 0x00]`)
    /// as its `extnValue`.
    pub(crate) has_delegation_usage_ext: bool,
}

/// Strictly parses an X.509 v3 DER leaf certificate to extract its
/// `validity.notBefore` timestamp and RFC 9345 §4.1.1/§4.2 extension
/// eligibility (`keyUsage.digitalSignature` and non-critical `delegationUsage`).
///
/// Returns `None` for non-v3 certificates, malformed or non-minimal DER,
/// invalid `UTCTime`/`GeneralizedTime` dates (including years `< 1970`),
/// duplicate extension OIDs, non-minimal `BOOLEAN 0x00`, or invalid `keyUsage`
/// `BIT STRING` encodings.
pub(crate) fn extract_leaf_cert_dc_eligibility(cert_der: &[u8]) -> Option<LeafCertDcEligibility> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, rest) = read_der_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (tbs_body, after_tbs) = read_der_tlv(cert_body, 0x30)?;

    // Validate outer signatureAlgorithm + signatureValue.
    let (sig_alg_body, after_sig_alg) = read_der_tlv(after_tbs, 0x30)?;
    let (sig_oid, _) = read_der_tlv(sig_alg_body, 0x06)?;
    if sig_oid.is_empty() {
        return None;
    }
    let (sig_bitstring, trailing) = read_der_tlv(after_sig_alg, 0x03)?;
    if !trailing.is_empty() || sig_bitstring.len() < 2 || sig_bitstring[0] != 0x00 {
        return None;
    }

    // Walk TBSCertificate in strict RFC 5280 §4.1.2 order.
    // X.509 v3 requires explicit [0] version == INTEGER 2.
    let (ver_body, cursor) = read_der_tlv(tbs_body, 0xa0)?;
    let (ver_int, ver_tail) = read_der_tlv(ver_body, 0x02)?;
    if ver_int != [0x02] || !ver_tail.is_empty() {
        return None;
    }

    let (serial, cursor) = read_der_tlv(cursor, 0x02)?; // serialNumber
    if serial.is_empty() {
        return None;
    }
    let (tbs_sig_alg_body, cursor) = read_der_tlv(cursor, 0x30)?; // signature
    let (tbs_sig_oid, _) = read_der_tlv(tbs_sig_alg_body, 0x06)?;
    if tbs_sig_oid.is_empty() {
        return None;
    }
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // issuer
    let (validity_body, cursor) = read_der_tlv(cursor, 0x30)?; // validity
    let (not_before_unix, after_not_before) = read_der_time_unix(validity_body)?;
    let (not_after_unix, validity_tail) = read_der_time_unix(after_not_before)?;
    if !validity_tail.is_empty() {
        return None;
    }
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // subject
    let (_, mut tbs_tail) = read_der_tlv(cursor, 0x30)?; // subjectPublicKeyInfo

    // Optional [1] issuerUniqueID and [2] subjectUniqueID.
    if tbs_tail.first() == Some(&0x81) {
        let (_, next) = read_der_tlv(tbs_tail, 0x81)?;
        tbs_tail = next;
    }
    if tbs_tail.first() == Some(&0x82) {
        let (_, next) = read_der_tlv(tbs_tail, 0x82)?;
        tbs_tail = next;
    }

    let mut has_digital_signature_ku = false;
    let mut has_delegation_usage_ext = false;

    if tbs_tail.first() == Some(&0xa3) {
        let (exts_explicit, after_exts) = read_der_tlv(tbs_tail, 0xa3)?;
        tbs_tail = after_exts;
        let (mut exts_seq, exts_outer_tail) = read_der_tlv(exts_explicit, 0x30)?;
        if !exts_outer_tail.is_empty() || exts_seq.is_empty() {
            return None;
        }
        let mut seen_oids: Vec<&[u8]> = Vec::new();
        while !exts_seq.is_empty() {
            let (ext_body, next_exts) = read_der_tlv(exts_seq, 0x30)?;
            exts_seq = next_exts;

            let (oid, mut ext_cursor) = read_der_tlv(ext_body, 0x06)?;
            if oid.is_empty() || seen_oids.contains(&oid) {
                return None;
            }
            seen_oids.push(oid);

            // Extension.critical ::= BOOLEAN DEFAULT FALSE.
            // DER (X.690 §11.5) forbids encoding DEFAULT FALSE (`0x00`) and
            // requires TRUE to be encoded as `0xff`.
            let critical = if ext_cursor.first() == Some(&0x01) {
                let (bool_bytes, next) = read_der_tlv(ext_cursor, 0x01)?;
                if bool_bytes != [0xff] {
                    return None;
                }
                ext_cursor = next;
                true
            } else {
                false
            };

            let (extn_value, ext_tail) = read_der_tlv(ext_cursor, 0x04)?;
            if !ext_tail.is_empty() {
                return None;
            }

            if oid == OID_EXT_KEY_USAGE {
                has_digital_signature_ku = parse_key_usage_has_digital_signature(extn_value)?;
            } else if oid == OID_EXT_DELEGATION_USAGE {
                // RFC 9345 §4.2: delegationUsage MUST be non-critical and
                // carry ASN.1 DER NULL (`[0x05, 0x00]`).
                has_delegation_usage_ext = !critical && extn_value == [0x05, 0x00];
            }
        }
    }

    if !tbs_tail.is_empty() {
        return None;
    }

    Some(LeafCertDcEligibility {
        not_before_unix,
        not_after_unix,
        has_digital_signature_ku,
        has_delegation_usage_ext,
    })
}

fn parse_key_usage_has_digital_signature(extn_value: &[u8]) -> Option<bool> {
    let (bits, tail) = read_der_tlv(extn_value, 0x03)?;
    if !tail.is_empty() || bits.is_empty() {
        return None;
    }
    let unused = bits[0];
    if unused > 7 {
        return None;
    }
    let bit_octets = &bits[1..];
    if bit_octets.is_empty() {
        return (unused == 0).then_some(false);
    }
    let last = *bit_octets.last()?;
    let unused_mask = (1_u8 << unused) - 1;
    if (last & unused_mask) != 0 {
        return None;
    }
    Some((bit_octets[0] & 0x80) != 0)
}

fn read_der_time_unix(input: &[u8]) -> Option<(u64, &[u8])> {
    let tag = *input.first()?;
    match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (13 bytes), RFC 5280 §4.1.2.5.1.
            let (body, rest) = read_der_tlv(input, 0x17)?;
            if body.len() != 13 || body[12] != b'Z' {
                return None;
            }
            let yy = parse_two_ascii_digits(body[0], body[1], 0, 99)?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_two_ascii_digits(body[2], body[3], 1, 12)?;
            let day =
                parse_two_ascii_digits(body[4], body[5], 1, days_in_month_gregorian(year, month))?;
            let hour = parse_two_ascii_digits(body[6], body[7], 0, 23)?;
            let minute = parse_two_ascii_digits(body[8], body[9], 0, 59)?;
            let second = parse_two_ascii_digits(body[10], body[11], 0, 59)?;
            let unix = ymdhms_utc_to_unix_secs(year, month, day, hour, minute, second)?;
            Some((unix, rest))
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes), RFC 5280 §4.1.2.5.2.
            let (body, rest) = read_der_tlv(input, 0x18)?;
            if body.len() != 15 || body[14] != b'Z' {
                return None;
            }
            let year_hi = parse_two_ascii_digits(body[0], body[1], 0, 99)?;
            let year_lo = parse_two_ascii_digits(body[2], body[3], 0, 99)?;
            let year = year_hi * 100 + year_lo;
            let month = parse_two_ascii_digits(body[4], body[5], 1, 12)?;
            let day =
                parse_two_ascii_digits(body[6], body[7], 1, days_in_month_gregorian(year, month))?;
            let hour = parse_two_ascii_digits(body[8], body[9], 0, 23)?;
            let minute = parse_two_ascii_digits(body[10], body[11], 0, 59)?;
            let second = parse_two_ascii_digits(body[12], body[13], 0, 59)?;
            let unix = ymdhms_utc_to_unix_secs(year, month, day, hour, minute, second)?;
            Some((unix, rest))
        }
        _ => None,
    }
}

fn parse_two_ascii_digits(hi: u8, lo: u8, min: u64, max: u64) -> Option<u64> {
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    let val = u64::from(hi - b'0') * 10 + u64::from(lo - b'0');
    (val >= min && val <= max).then_some(val)
}

const fn days_in_feb_gregorian(year: u64) -> u64 {
    if (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0)) {
        29
    } else {
        28
    }
}

const fn days_in_month_gregorian(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => days_in_feb_gregorian(year),
        _ => 0,
    }
}

const fn ymdhms_utc_to_unix_secs(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> Option<u64> {
    const UNIX_EPOCH_YEAR: u64 = 1970;
    const DAYS_BEFORE_UNIX_EPOCH_AD: u64 = 1969 * 365 + 477;

    if year < UNIX_EPOCH_YEAR {
        return None;
    }
    let y = year - 1;
    let days_before_year_ad = y * 365 + (y / 4) - (y / 100) + (y / 400);
    let days_before_year = days_before_year_ad - DAYS_BEFORE_UNIX_EPOCH_AD;

    let feb = days_in_feb_gregorian(year);
    let days_before_month = match month {
        1 => 0,
        2 => 31,
        3 => 31 + feb,
        4 => 62 + feb,
        5 => 92 + feb,
        6 => 123 + feb,
        7 => 153 + feb,
        8 => 184 + feb,
        9 => 215 + feb,
        10 => 245 + feb,
        11 => 276 + feb,
        12 => 306 + feb,
        _ => return None,
    };

    let days_before = days_before_year + days_before_month + (day - 1);
    Some(days_before * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn canonicalize_spki_pubkey(alg_body: &[u8], pub_bytes: &[u8]) -> Option<[u8; 32]> {
    let (oid, after_oid) = read_der_tlv(alg_body, 0x06)?;
    if oid.is_empty() {
        return None;
    }
    match oid {
        OID_RSA_ENCRYPTION => canonicalize_rsa_pubkey(after_oid, pub_bytes, false),
        OID_RSASSA_PSS => canonicalize_rsa_pubkey(after_oid, pub_bytes, true),
        OID_EC_PUBLIC_KEY => canonicalize_ec_pubkey(after_oid, pub_bytes),
        OID_ED25519 => canonicalize_fixed_raw_pubkey(
            b"UK-CANON-PUBKEY-V1\0ED25519\0",
            after_oid,
            pub_bytes,
            32,
        ),
        OID_ED448 => {
            canonicalize_fixed_raw_pubkey(b"UK-CANON-PUBKEY-V1\0ED448\0", after_oid, pub_bytes, 57)
        }
        OID_ML_DSA_44 => canonicalize_fixed_raw_pubkey(
            b"UK-CANON-PUBKEY-V1\0ML-DSA-44\0",
            after_oid,
            pub_bytes,
            1312,
        ),
        OID_ML_DSA_65 => canonicalize_fixed_raw_pubkey(
            b"UK-CANON-PUBKEY-V1\0ML-DSA-65\0",
            after_oid,
            pub_bytes,
            1952,
        ),
        OID_ML_DSA_87 => canonicalize_fixed_raw_pubkey(
            b"UK-CANON-PUBKEY-V1\0ML-DSA-87\0",
            after_oid,
            pub_bytes,
            2592,
        ),
        _ => None,
    }
}

fn canonicalize_rsa_pubkey(after_oid: &[u8], pub_bytes: &[u8], is_pss: bool) -> Option<[u8; 32]> {
    if is_pss {
        if !after_oid.is_empty() {
            let (_, tail) = read_der_tlv(after_oid, 0x30)?;
            if !tail.is_empty() {
                return None;
            }
        }
    } else if !after_oid.is_empty() && after_oid != [0x05, 0x00] {
        return None;
    }

    let (rsa_seq, rsa_tail) = read_der_tlv(pub_bytes, 0x30)?;
    if !rsa_tail.is_empty() {
        return None;
    }
    let (n_raw, after_n) = read_der_tlv(rsa_seq, 0x02)?;
    let (e_raw, after_e) = read_der_tlv(after_n, 0x02)?;
    if !after_e.is_empty() {
        return None;
    }
    let n = parse_positive_der_uint(n_raw)?;
    let e = parse_positive_der_uint(e_raw)?;
    let n_len = u32::try_from(n.len()).ok()?;
    let e_len = u32::try_from(e.len()).ok()?;

    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"UK-CANON-PUBKEY-V1\0RSA\0");
    ctx.update(&n_len.to_be_bytes());
    ctx.update(n);
    ctx.update(&e_len.to_be_bytes());
    ctx.update(e);
    let d = ctx.finish();
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.as_ref());
    Some(out)
}

fn parse_positive_der_uint(raw: &[u8]) -> Option<&[u8]> {
    if raw.is_empty() || (raw[0] & 0x80) != 0 || raw == [0x00] {
        return None;
    }
    if raw[0] == 0x00 {
        if (raw[1] & 0x80) == 0 {
            return None;
        }
        Some(&raw[1..])
    } else {
        Some(raw)
    }
}

fn canonicalize_fixed_raw_pubkey(
    domain: &[u8],
    after_oid: &[u8],
    pub_bytes: &[u8],
    expected_len: usize,
) -> Option<[u8; 32]> {
    if !after_oid.is_empty() || pub_bytes.len() != expected_len {
        return None;
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(domain);
    ctx.update(pub_bytes);
    let d = ctx.finish();
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.as_ref());
    Some(out)
}

struct EcCurveParams {
    oid: &'static [u8],
    coord_len: usize,
    bits: usize,
    p: U576,
    b: U576,
    p_plus_1_div_4: U576,
}

const EC_P256_PARAMS: EcCurveParams = EcCurveParams {
    oid: OID_EC_P256,
    coord_len: 32,
    bits: 256,
    p: U576::from_be_bytes_const(&[
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ]),
    b: U576::from_be_bytes_const(&[
        0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86,
        0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2,
        0x60, 0x4b,
    ]),
    p_plus_1_div_4: U576::from_be_bytes_const(&[
        0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]),
};

const EC_P384_PARAMS: EcCurveParams = EcCurveParams {
    oid: OID_EC_P384,
    coord_len: 48,
    bits: 384,
    p: U576::from_be_bytes_const(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
        0xff, 0xff, 0xff,
    ]),
    b: U576::from_be_bytes_const(&[
        0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d,
        0x19, 0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13,
        0x87, 0x5a, 0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3,
        0xec, 0x2a, 0xef,
    ]),
    p_plus_1_div_4: U576::from_be_bytes_const(&[
        0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xbf, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
        0x00, 0x00, 0x00,
    ]),
};

const EC_P521_PARAMS: EcCurveParams = EcCurveParams {
    oid: OID_EC_P521,
    coord_len: 66,
    bits: 521,
    p: U576::from_be_bytes_const(&[
        0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ]),
    b: U576::from_be_bytes_const(&[
        0x00, 0x51, 0x95, 0x3e, 0xb9, 0x61, 0x8e, 0x1c, 0x9a, 0x1f, 0x92, 0x9a, 0x21, 0xa0, 0xb6,
        0x85, 0x40, 0xee, 0xa2, 0xda, 0x72, 0x5b, 0x99, 0xb3, 0x15, 0xf3, 0xb8, 0xb4, 0x89, 0x91,
        0x8e, 0xf1, 0x09, 0xe1, 0x56, 0x19, 0x39, 0x51, 0xec, 0x7e, 0x93, 0x7b, 0x16, 0x52, 0xc0,
        0xbd, 0x3b, 0xb1, 0xbf, 0x07, 0x35, 0x73, 0xdf, 0x88, 0x3d, 0x2c, 0x34, 0xf1, 0xef, 0x45,
        0x1f, 0xd4, 0x6b, 0x50, 0x3f, 0x00,
    ]),
    p_plus_1_div_4: U576::from_be_bytes_const(&[
        0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]),
};

fn canonicalize_ec_pubkey(after_oid: &[u8], pub_bytes: &[u8]) -> Option<[u8; 32]> {
    let (curve_oid, param_tail) = read_der_tlv(after_oid, 0x06)?;
    if !param_tail.is_empty() {
        return None;
    }
    let curve = match curve_oid {
        OID_EC_P256 => &EC_P256_PARAMS,
        OID_EC_P384 => &EC_P384_PARAMS,
        OID_EC_P521 => &EC_P521_PARAMS,
        _ => return None,
    };

    let coord_len = curve.coord_len;
    let mut uncompressed = Vec::with_capacity(1 + 2 * coord_len);
    if pub_bytes.len() == 1 + 2 * coord_len && pub_bytes[0] == 0x04 {
        let x = U576::from_be_bytes(&pub_bytes[1..=coord_len])?;
        let y = U576::from_be_bytes(&pub_bytes[1 + coord_len..])?;
        if x.is_zero()
            || x.cmp(&curve.p) != Ordering::Less
            || y.is_zero()
            || y.cmp(&curve.p) != Ordering::Less
        {
            return None;
        }
        let lhs = y.mul_mod(&y, &curve.p, curve.bits);
        let rhs = ec_curve_rhs(&x, &curve.b, &curve.p, curve.bits);
        if lhs != rhs {
            return None;
        }
        uncompressed.extend_from_slice(pub_bytes);
    } else if pub_bytes.len() == 1 + coord_len && (pub_bytes[0] == 0x02 || pub_bytes[0] == 0x03) {
        let x_bytes = &pub_bytes[1..];
        let x = U576::from_be_bytes(x_bytes)?;
        if x.is_zero() || x.cmp(&curve.p) != Ordering::Less {
            return None;
        }
        let rhs = ec_curve_rhs(&x, &curve.b, &curve.p, curve.bits);
        let y_cand = rhs.pow_mod(&curve.p_plus_1_div_4, &curve.p, curve.bits);
        if y_cand.is_zero() || y_cand.mul_mod(&y_cand, &curve.p, curve.bits) != rhs {
            return None;
        }
        let want_odd = pub_bytes[0] == 0x03;
        let y = if y_cand.is_odd() == want_odd {
            y_cand
        } else {
            curve.p.sub_raw(&y_cand)
        };
        let mut y_bytes = vec![0_u8; coord_len];
        y.to_be_bytes(&mut y_bytes);
        uncompressed.push(0x04);
        uncompressed.extend_from_slice(x_bytes);
        uncompressed.extend_from_slice(&y_bytes);
    } else {
        return None;
    }

    let oid_len = u32::try_from(curve.oid.len()).ok()?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"UK-CANON-PUBKEY-V1\0EC\0");
    ctx.update(&oid_len.to_be_bytes());
    ctx.update(curve.oid);
    ctx.update(&uncompressed);
    let d = ctx.finish();
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.as_ref());
    Some(out)
}

fn ec_curve_rhs(x: &U576, b: &U576, p: &U576, bits: usize) -> U576 {
    let x2 = x.mul_mod(x, p, bits);
    let x3 = x2.mul_mod(x, p, bits);
    let two_x = x.add_mod(x, p);
    let three_x = two_x.add_mod(x, p);
    x3.sub_mod(&three_x, p).add_mod(b, p)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct U576 {
    limbs: [u64; 9],
}

impl U576 {
    const ZERO: Self = Self { limbs: [0; 9] };
    const ONE: Self = Self {
        limbs: [1, 0, 0, 0, 0, 0, 0, 0, 0],
    };

    const fn from_be_bytes_const(bytes: &[u8]) -> Self {
        let mut limbs = [0_u64; 9];
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[bytes.len() - 1 - i] as u64;
            limbs[i / 8] |= b << ((i % 8) * 8);
            i += 1;
        }
        Self { limbs }
    }

    fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 72 {
            return None;
        }
        let mut limbs = [0_u64; 9];
        for (i, &b) in bytes.iter().rev().enumerate() {
            limbs[i / 8] |= u64::from(b) << ((i % 8) * 8);
        }
        Some(Self { limbs })
    }

    fn to_be_bytes(self, out: &mut [u8]) {
        for (i, slot) in out.iter_mut().rev().enumerate() {
            *slot = ((self.limbs[i / 8] >> ((i % 8) * 8)) & 0xff) as u8;
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&l| l == 0)
    }

    const fn is_odd(&self) -> bool {
        (self.limbs[0] & 1) == 1
    }

    const fn bit(&self, idx: usize) -> bool {
        ((self.limbs[idx / 64] >> (idx % 64)) & 1) == 1
    }

    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..9).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    fn add_raw(&self, rhs: &Self) -> Self {
        let mut out = [0_u64; 9];
        let mut carry = 0_u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = u128::from(self.limbs[i]) + u128::from(rhs.limbs[i]) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        Self { limbs: out }
    }

    fn sub_raw(&self, rhs: &Self) -> Self {
        let mut out = [0_u64; 9];
        let mut borrow = false;
        for (i, slot) in out.iter_mut().enumerate() {
            let (d1, b1) = self.limbs[i].overflowing_sub(rhs.limbs[i]);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            *slot = d2;
            borrow = b1 || b2;
        }
        Self { limbs: out }
    }

    fn add_mod(&self, rhs: &Self, p: &Self) -> Self {
        let s = self.add_raw(rhs);
        if s.cmp(p) == Ordering::Less {
            s
        } else {
            s.sub_raw(p)
        }
    }

    fn sub_mod(&self, rhs: &Self, p: &Self) -> Self {
        if self.cmp(rhs) == Ordering::Less {
            self.add_raw(p).sub_raw(rhs)
        } else {
            self.sub_raw(rhs)
        }
    }

    fn mul_mod(&self, rhs: &Self, p: &Self, bits: usize) -> Self {
        let mut acc = Self::ZERO;
        for bit_idx in (0..bits).rev() {
            acc = acc.add_mod(&acc, p);
            if rhs.bit(bit_idx) {
                acc = acc.add_mod(self, p);
            }
        }
        acc
    }

    fn pow_mod(&self, exp: &Self, p: &Self, bits: usize) -> Self {
        let mut res = Self::ONE;
        for bit_idx in (0..bits).rev() {
            res = res.mul_mod(&res, p, bits);
            if exp.bit(bit_idx) {
                res = res.mul_mod(self, p, bits);
            }
        }
        res
    }
}

/// Extracts the 32-byte Ed25519 public key (`SubjectPublicKeyInfo`) and 64-byte
/// `signatureValue` from an X.509 DER certificate.
///
/// Returns `None` for non-Ed25519 or malformed DER certificates.
pub fn extract_ed25519_cert_pubkey_and_signature(cert_der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, rest) = read_der_tlv(cert_der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (tbs_body, after_tbs) = read_der_tlv(cert_body, 0x30)?;
    let (sig_alg_body, after_sig_alg) = read_der_tlv(after_tbs, 0x30)?;
    if sig_alg_body != &ED25519_ALG_ID[2..] {
        return None;
    }
    let (sig_bitstring, trailing) = read_der_tlv(after_sig_alg, 0x03)?;
    if !trailing.is_empty() || sig_bitstring.len() != 65 || sig_bitstring[0] != 0x00 {
        return None;
    }
    let mut sig = [0_u8; 64];
    sig.copy_from_slice(&sig_bitstring[1..]);

    // Walk TBSCertificate: [0] version (optional), serialNumber, signature,
    // issuer, validity, subject, subjectPublicKeyInfo.
    let mut cursor = tbs_body;
    if cursor.first() == Some(&0xa0) {
        let (_, next) = read_der_tlv(cursor, 0xa0)?;
        cursor = next;
    }
    let (_, cursor) = read_der_tlv(cursor, 0x02)?; // serialNumber
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // signature
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // issuer
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // validity
    let (_, cursor) = read_der_tlv(cursor, 0x30)?; // subject
    let (spki_body, _) = read_der_tlv(cursor, 0x30)?; // subjectPublicKeyInfo

    let (spki_alg_body, after_spki_alg) = read_der_tlv(spki_body, 0x30)?;
    if spki_alg_body != &ED25519_ALG_ID[2..] {
        return None;
    }
    let (pub_bitstring, spki_tail) = read_der_tlv(after_spki_alg, 0x03)?;
    if !spki_tail.is_empty() || pub_bitstring.len() != 33 || pub_bitstring[0] != 0x00 {
        return None;
    }
    let mut pub_key = [0_u8; 32];
    pub_key.copy_from_slice(&pub_bitstring[1..]);

    Some((pub_key, sig))
}

fn build_tbs_certificate(serial: &[u8; 16], common_name: &str, ed25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut tbs = Vec::with_capacity(256);
    // [0] EXPLICIT Version (v3 = INTEGER 2)
    tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    // serialNumber
    tbs.extend_from_slice(&der_tlv(0x02, serial));
    // signature AlgorithmIdentifier (Ed25519)
    tbs.extend_from_slice(ED25519_ALG_ID);
    // issuer Name: CN=<common_name>
    let name = der_cn_name(common_name);
    tbs.extend_from_slice(&name);
    // validity: UTCTime (RFC 5280 §4.1.2.5) 2024-01-01 .. 2036-01-01
    let mut validity = Vec::new();
    validity.extend_from_slice(&der_tlv(0x17, b"240101000000Z"));
    validity.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    // subject Name
    tbs.extend_from_slice(&name);
    // subjectPublicKeyInfo
    let mut spki = Vec::with_capacity(ED25519_ALG_ID.len() + 35);
    spki.extend_from_slice(ED25519_ALG_ID);
    let mut pub_bits = Vec::with_capacity(33);
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(ed25519_pub);
    spki.extend_from_slice(&der_tlv(0x03, &pub_bits));
    tbs.extend_from_slice(&der_tlv(0x30, &spki));

    der_tlv(0x30, &tbs)
}

fn wrap_x509_certificate(tbs_der: &[u8], sig_64: &[u8; 64]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(tbs_der.len() + ED25519_ALG_ID.len() + 68);
    cert.extend_from_slice(tbs_der);
    cert.extend_from_slice(ED25519_ALG_ID);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig_64);
    cert.extend_from_slice(&der_tlv(0x03, &sig_bits));
    der_tlv(0x30, &cert)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let mut atv = Vec::new();
    atv.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
    atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes())); // UTF8String
    let seq = der_tlv(0x30, &atv);
    let attributes = der_tlv(0x31, &seq);
    der_tlv(0x30, &attributes)
}

pub(crate) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 1 + std::mem::size_of::<usize>() + len);
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        let be = len.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let len_bytes = &be[first_nonzero..];
        out.push(0x80 | u8::try_from(len_bytes.len()).unwrap_or(0));
        out.extend_from_slice(len_bytes);
    }
    out.extend_from_slice(body);
    out
}

pub(crate) fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return None;
    }
    let first_len = input[1];
    let (len, header_len) = if first_len < 0x80 {
        (usize::from(first_len), 2)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || input.len() < 2 + num_bytes
        {
            return None;
        }
        let mut len = 0_usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | usize::from(b);
        }
        // Reject non-minimal DER lengths.
        if len < 0x80 || (num_bytes > 1 && input[2] == 0) {
            return None;
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((&input[header_len..end], &input[end..]))
}

pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            b64.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
    }
    let mut pem = String::new();
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}
