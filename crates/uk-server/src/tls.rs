//! TLS helpers for the server carrier.

use std::{fs, io::Read as _, path::Path};

use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{
        CertificateDer, PrivateKeyDer,
        pem::{Error as PemError, PemObject},
    },
};
use tokio_rustls::server::TlsStream;
use uk_auth::EXPORTER_LABEL;
use uk_proto::ALPN_PROTOCOL;
use zeroize::{Zeroize, Zeroizing};

type TlsError = Box<dyn std::error::Error + Send + Sync>;

/// Maximum accepted PEM certificate chain file size (4 MiB).
pub(crate) const MAX_CERT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Builds a TLS 1.3-only server config.
pub fn server_config(cert_path: &str, key_path: &str) -> Result<ServerConfig, TlsError> {
    let (certs, key) = load_identity(cert_path, key_path)?;
    server_config_from_memory(certs, &key)
}

/// Loads certificates and private key from disk once into memory, validating
/// that the leaf certificate's `SubjectPublicKeyInfo` algorithm is TLS 1.3
/// compatible and wrapping private key material in [`Zeroizing`].
pub fn load_identity(
    cert_path: &str,
    key_path: &str,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        Zeroizing<PrivateKeyDer<'static>>,
    ),
    TlsError,
> {
    let certs = load_certs(cert_path)?;
    validate_leaf_cert_algorithm(&certs, cert_path)?;
    let key = load_private_key(key_path)?;
    Ok((certs, key))
}

/// Loads certificates and private key from disk for a stealth TLS 1.3 mode
/// (`own_cert` or `pinned_self_signed`), validating that the leaf certificate's
/// `SubjectPublicKeyInfo` algorithm is negotiable by all built-in stealth
/// client fingerprint profiles under `mode`.
pub(crate) fn load_stealth_identity(
    cert_path: &str,
    key_path: &str,
    mode: uk_stealth::StealthLeafCertMode,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        Zeroizing<PrivateKeyDer<'static>>,
    ),
    TlsError,
> {
    let certs = load_certs(cert_path)?;
    validate_stealth_leaf_cert_algorithm(&certs, cert_path, mode)?;
    let key = load_private_key(key_path)?;
    Ok((certs, key))
}

/// Builds a TLS 1.3-only server config from in-memory DER certificates and
/// private key reference, rejecting leaf certificates whose SPKI algorithm is
/// unsupported by TLS 1.3 peers (e.g. `id-RSASSA-PSS`).
pub fn server_config_from_memory(
    certs: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsError> {
    validate_leaf_cert_algorithm(&certs, "<in-memory>")?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key.clone_key())?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.max_early_data_size = 0;
    Ok(config)
}

fn validate_leaf_cert_algorithm(
    certs: &[CertificateDer<'static>],
    source: &str,
) -> Result<(), TlsError> {
    let Some(leaf) = certs.first() else {
        return Err(format!("missing certificate in {source}").into());
    };
    uk_stealth::validate_leaf_cert_tls13_pubkey_algorithm(leaf.as_ref())
        .map_err(|err| format!("unsupported TLS 1.3 leaf certificate SPKI {source}: {err}").into())
}

fn validate_stealth_leaf_cert_algorithm(
    certs: &[CertificateDer<'static>],
    source: &str,
    mode: uk_stealth::StealthLeafCertMode,
) -> Result<(), TlsError> {
    let Some(leaf) = certs.first() else {
        return Err(format!("missing certificate in {source}").into());
    };
    uk_stealth::validate_stealth_leaf_cert_for_mode(leaf.as_ref(), mode)
        .map_err(|err| format!("incompatible stealth leaf certificate SPKI {source}: {err}").into())
}

/// Verifies that the TLS handshake negotiated the UK ALPN protocol.
pub fn verify_alpn<IO>(stream: &TlsStream<IO>) -> Result<(), TlsError> {
    verify_alpn_connection(stream.get_ref().1)
}

/// Verifies that a [`rustls::ServerConnection`] negotiated the UK ALPN protocol.
pub(crate) fn verify_alpn_connection(conn: &ServerConnection) -> Result<(), TlsError> {
    ensure_alpn(conn.alpn_protocol())
}

/// Exports the UK auth channel binding.
pub fn exporter<IO>(stream: &TlsStream<IO>) -> Result<[u8; 32], TlsError> {
    exporter_connection(stream.get_ref().1)
}

/// Exports the UK auth channel binding from a [`rustls::ServerConnection`].
pub(crate) fn exporter_connection(conn: &ServerConnection) -> Result<[u8; 32], TlsError> {
    let mut out = [0_u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_LABEL, None)?;
    Ok(out)
}

fn ensure_alpn(protocol: Option<&[u8]>) -> Result<(), TlsError> {
    if protocol == Some(ALPN_PROTOCOL) {
        Ok(())
    } else {
        Err("UK ALPN protocol was not negotiated".into())
    }
}

pub(crate) fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    // Follow symlinks (`fs::metadata`, not `symlink_metadata`) so Kubernetes
    // Secret mounts (`..data/...`) and Let's Encrypt `live/` symlinks remain
    // supported, while still rejecting FIFOs, devices, sockets, and
    // directories before `File::open` can block indefinitely.
    let pre_meta = fs::metadata(path)
        .map_err(|err| format!("failed to open certificate chain {path}: {err}"))?;
    if !pre_meta.is_file() {
        return Err(format!(
            "certificate chain {path} must be a regular file (not a FIFO, device, socket, or directory)"
        )
        .into());
    }
    let file = uk_proto::local_file::open_read(path)
        .map_err(|err| format!("failed to open certificate chain {path}: {err}"))?;
    let fmeta = file
        .metadata()
        .map_err(|err| format!("failed to open certificate chain {path}: {err}"))?;
    if !fmeta.is_file() {
        return Err(format!(
            "certificate chain {path} must be a regular file (not a FIFO, device, socket, or directory)"
        )
        .into());
    }
    if fmeta.len() > MAX_CERT_FILE_BYTES {
        return Err(format!(
            "certificate chain {path} exceeds maximum allowed size of {MAX_CERT_FILE_BYTES} bytes"
        )
        .into());
    }
    let mut pem = Zeroizing::new(Vec::new());
    file.take(MAX_CERT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut pem)
        .map_err(|err| format!("failed to open certificate chain {path}: {err}"))?;
    if u64::try_from(pem.len()).unwrap_or(u64::MAX) > MAX_CERT_FILE_BYTES {
        return Err(format!(
            "certificate chain {path} exceeds maximum allowed size of {MAX_CERT_FILE_BYTES} bytes"
        )
        .into());
    }
    parse_certs_pem(path, &pem)
}

pub(crate) fn load_owner_only_writable_certs(
    path: &str,
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pem =
        crate::config::read_owner_only_writable_bytes(Path::new(path), label, MAX_CERT_FILE_BYTES)?;
    let certs = parse_certs_pem(path, &pem)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in &certs {
        roots
            .add(cert.clone())
            .map_err(|err| format!("invalid {label} {path}: {err}"))?;
    }
    Ok(certs)
}

fn parse_certs_pem(path: &str, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            let reason = redact_pem_error(err, PemKind::Certificate);
            format!("invalid certificate chain {path}: {reason}")
        })?;
    if certs.is_empty() {
        Err(format!("missing certificate in {path}").into())
    } else {
        Ok(certs)
    }
}

#[derive(Clone, Copy)]
enum PemKind {
    Certificate,
    PrivateKey,
}

fn redact_pem_error(err: PemError, kind: PemKind) -> &'static str {
    match err {
        PemError::MissingSectionEnd { mut end_marker } => {
            end_marker.zeroize();
            "missing PEM section end marker (details redacted)"
        }
        PemError::IllegalSectionStart { mut line } => {
            line.zeroize();
            "malformed PEM section header (details redacted)"
        }
        PemError::Base64Decode(mut detail) => {
            detail.zeroize();
            "invalid PEM base64 encoding (details redacted)"
        }
        PemError::NoItemsFound => match kind {
            PemKind::Certificate => "no certificate PEM block found",
            PemKind::PrivateKey => "no private key PEM block found",
        },
        PemError::Io(_) => match kind {
            PemKind::Certificate => "I/O error while reading PEM certificate",
            PemKind::PrivateKey => "I/O error while reading PEM private key",
        },
        PemError::SectionTooLarge => "PEM section exceeds maximum allowed size",
        _ => "invalid PEM encoding (details redacted)",
    }
}

fn load_private_key(path: &str) -> Result<Zeroizing<PrivateKeyDer<'static>>, TlsError> {
    let pem = crate::config::read_sensitive_bytes(Path::new(path), "private key")?;
    PrivateKeyDer::from_pem_slice(&pem)
        .map(Zeroizing::new)
        .map_err(|err| {
            let reason = redact_pem_error(err, PemKind::PrivateKey);
            format!("invalid private key {path}: {reason}").into()
        })
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    #[test]
    fn accepts_uk_alpn() {
        assert!(ensure_alpn(Some(ALPN_PROTOCOL)).is_ok());
    }

    #[test]
    fn rejects_missing_alpn() {
        assert!(ensure_alpn(None).is_err());
    }

    #[test]
    fn rejects_wrong_alpn() {
        assert!(ensure_alpn(Some(b"h2")).is_err());
    }

    #[test]
    fn rejects_empty_cert_chain() {
        let path = temp_file("empty-cert", b"");

        assert!(load_certs(&path).is_err());

        let _ = fs::remove_file(path);
    }

    #[test]
    fn rejects_empty_private_key_file() {
        let path = temp_private_file("empty-key", b"");

        let err = load_private_key(&path).unwrap_err().to_string();
        assert!(err.contains("invalid private key"), "{err}");

        let _ = fs::remove_file(path);
    }

    #[test]
    fn c8_01_load_private_key_redacts_malformed_pem_without_echoing_secret_bytes() {
        fn assert_redacted(
            path: &str,
            err: &TlsError,
            expected_reason: &str,
            canary: &str,
            forbidden_fragments: &[&str],
        ) {
            let display = err.to_string();
            let debug = format!("{err:?}");
            let expected_display = format!("invalid private key {path}: {expected_reason}");
            assert_eq!(
                display, expected_display,
                "Display must match exact redacted format"
            );
            // Decimal ASCII encoding that `Vec<u8>` Debug emits (e.g. `83, 85, 80, 69, 82`).
            let canary_decimal_bytes = canary.as_bytes()[..8]
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            for rendered in [&display, &debug] {
                assert!(
                    rendered.contains("invalid private key"),
                    "missing prefix: {rendered}"
                );
                assert!(
                    rendered.contains(expected_reason),
                    "expected reason `{expected_reason}`, got: {rendered}"
                );
                assert!(
                    !rendered.contains(canary),
                    "error leaked raw private key canary: {rendered}"
                );
                assert!(
                    !rendered.contains(&canary_decimal_bytes),
                    "error leaked private key canary byte array `{canary_decimal_bytes}`: {rendered}"
                );
                for fragment in forbidden_fragments {
                    assert!(
                        !rendered.contains(fragment),
                        "error leaked forbidden fragment `{fragment}`: {rendered}"
                    );
                }
            }
        }

        const CANARY: &str = "SUPERSECRETPRIVATEKEYCANARY99887766";

        // 1. Single-line flattened PEM (`Error::MissingSectionEnd { end_marker }` vector).
        let single_line = format!("-----BEGIN PRIVATE KEY-----{CANARY}-----END PRIVATE KEY-----");
        let single_line_path = temp_private_file("c8-01-single-line-key", single_line.as_bytes());
        let single_line_err = load_private_key(&single_line_path).unwrap_err();
        let _ = fs::remove_file(&single_line_path);
        assert_redacted(
            &single_line_path,
            &single_line_err,
            "missing PEM section end marker (details redacted)",
            CANARY,
            &["PRIVATE KEY", "80, 82, 73, 86", "45, 45, 45"],
        );

        // 2. Missing newline after BEGIN header (`Error::IllegalSectionStart { line }` vector).
        let missing_newline = format!(
            "-----BEGIN PRIVATE KEY-----{CANARY}\nMIIEvgIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n"
        );
        let missing_newline_path =
            temp_private_file("c8-01-missing-newline-key", missing_newline.as_bytes());
        let missing_newline_err = load_private_key(&missing_newline_path).unwrap_err();
        let _ = fs::remove_file(&missing_newline_path);
        assert_redacted(
            &missing_newline_path,
            &missing_newline_err,
            "malformed PEM section header (details redacted)",
            CANARY,
            &["-----BEGIN", "45, 45, 45", "MIIEvgIB"],
        );

        // 3. Invalid Base64 byte inside PEM body (`Error::Base64Decode(String)` vector).
        // ASCII 0x21 ('!', decimal 33) would otherwise appear in `InvalidCharacter(33)`.
        let bad_base64 =
            format!("-----BEGIN PRIVATE KEY-----\n{CANARY}!@#$\n-----END PRIVATE KEY-----\n");
        let bad_base64_path = temp_private_file("c8-01-bad-base64-key", bad_base64.as_bytes());
        let bad_base64_err = load_private_key(&bad_base64_path).unwrap_err();
        let _ = fs::remove_file(&bad_base64_path);
        assert_redacted(
            &bad_base64_path,
            &bad_base64_err,
            "invalid PEM base64 encoding (details redacted)",
            CANARY,
            &["InvalidCharacter", "(33)", "!@#$"],
        );
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn c9_04_parse_certs_pem_redacts_malformed_pem_without_echoing_secret_bytes() {
        fn assert_cert_err_redacted(
            path: &str,
            err: &TlsError,
            expected_reason: &str,
            canary: &str,
            forbidden_fragments: &[&str],
        ) {
            let display = err.to_string();
            let debug = format!("{err:?}");
            let expected_display = format!("invalid certificate chain {path}: {expected_reason}");
            assert_eq!(
                display, expected_display,
                "Display must match exact redacted certificate format"
            );
            let canary_decimal_bytes = canary.as_bytes()[..8]
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            for rendered in [&display, &debug] {
                assert!(
                    rendered.contains("invalid certificate chain"),
                    "missing prefix: {rendered}"
                );
                assert!(
                    rendered.contains(expected_reason),
                    "expected reason `{expected_reason}`, got: {rendered}"
                );
                assert!(
                    !rendered.contains(canary),
                    "certificate error leaked raw private key canary: {rendered}"
                );
                assert!(
                    !rendered.contains(&canary_decimal_bytes),
                    "certificate error leaked canary byte array `{canary_decimal_bytes}`: {rendered}"
                );
                for fragment in forbidden_fragments {
                    assert!(
                        !rendered.contains(fragment),
                        "certificate error leaked forbidden fragment `{fragment}`: {rendered}"
                    );
                }
            }
        }

        const CANARY: &str = "SUPERSECRETMIXEDINTOCERTCANARY776655";

        // 1. Single-line flattened private key accidentally placed in cert_path / fallback_ca_cert_path.
        let single_line = format!("-----BEGIN PRIVATE KEY-----{CANARY}-----END PRIVATE KEY-----");
        let single_line_path = temp_private_file("c9-04-single-line-cert", single_line.as_bytes());
        let single_line_err = load_certs(&single_line_path).unwrap_err();
        let single_line_ca_err =
            load_owner_only_writable_certs(&single_line_path, "fallback CA").unwrap_err();
        let _ = fs::remove_file(&single_line_path);
        for err in [&single_line_err, &single_line_ca_err] {
            assert_cert_err_redacted(
                &single_line_path,
                err,
                "missing PEM section end marker (details redacted)",
                CANARY,
                &["PRIVATE KEY", "80, 82, 73, 86", "45, 45, 45"],
            );
        }

        // 2. Missing newline after BEGIN header (`Error::IllegalSectionStart { line }`).
        let missing_newline = format!(
            "-----BEGIN PRIVATE KEY-----{CANARY}\nMIIEvgIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----\n"
        );
        let missing_newline_path =
            temp_private_file("c9-04-missing-newline-cert", missing_newline.as_bytes());
        let missing_newline_err = load_certs(&missing_newline_path).unwrap_err();
        let missing_newline_ca_err =
            load_owner_only_writable_certs(&missing_newline_path, "fallback CA").unwrap_err();
        let _ = fs::remove_file(&missing_newline_path);
        for err in [&missing_newline_err, &missing_newline_ca_err] {
            assert_cert_err_redacted(
                &missing_newline_path,
                err,
                "malformed PEM section header (details redacted)",
                CANARY,
                &["-----BEGIN", "45, 45, 45", "MIIEvgIB"],
            );
        }

        // 3. Invalid Base64 byte inside PEM body (`Error::Base64Decode(String)`).
        let bad_base64 =
            format!("-----BEGIN CERTIFICATE-----\n{CANARY}!@#$\n-----END CERTIFICATE-----\n");
        let bad_base64_path = temp_private_file("c9-04-bad-base64-cert", bad_base64.as_bytes());
        let bad_base64_err = load_certs(&bad_base64_path).unwrap_err();
        let bad_base64_ca_err =
            load_owner_only_writable_certs(&bad_base64_path, "fallback CA").unwrap_err();
        let _ = fs::remove_file(&bad_base64_path);
        for err in [&bad_base64_err, &bad_base64_ca_err] {
            assert_cert_err_redacted(
                &bad_base64_path,
                err,
                "invalid PEM base64 encoding (details redacted)",
                CANARY,
                &["InvalidCharacter", "(33)", "!@#$"],
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_private_key_rejects_permissive_and_symlink_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let permissive = temp_file("permissive-key", b"");
        fs::set_permissions(&permissive, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_private_key(&permissive).unwrap_err().to_string();
        assert!(
            err.contains("must not be accessible by group or other users"),
            "{err}"
        );

        let restricted = temp_private_file("restricted-key-target", b"");
        let link = temp_missing_file("symlink-key");
        symlink(&restricted, &link).unwrap();
        let link_err = load_private_key(&link).unwrap_err().to_string();
        assert!(
            link_err.contains("must be a regular file, not a symlink or directory"),
            "{link_err}"
        );

        let _ = fs::remove_file(permissive);
        let _ = fs::remove_file(restricted);
        let _ = fs::remove_file(link);
    }

    #[cfg(unix)]
    #[test]
    fn load_owner_only_writable_certs_rejects_group_world_writable_and_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let group_writable = temp_file("ca-0664", b"");
        fs::set_permissions(&group_writable, fs::Permissions::from_mode(0o664)).unwrap();
        let err_664 = load_owner_only_writable_certs(&group_writable, "fallback CA")
            .unwrap_err()
            .to_string();
        assert!(
            err_664.contains("must not be writable by group or other users"),
            "{err_664}"
        );

        let world_writable = temp_file("ca-0666", b"");
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o666)).unwrap();
        let err_666 = load_owner_only_writable_certs(&world_writable, "fallback CA")
            .unwrap_err()
            .to_string();
        assert!(
            err_666.contains("must not be writable by group or other users"),
            "{err_666}"
        );

        let ro_file = temp_file("ca-0644", b"");
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o644)).unwrap();
        let link = temp_missing_file("ca-symlink");
        symlink(&ro_file, &link).unwrap();
        let err_link = load_owner_only_writable_certs(&link, "fallback CA")
            .unwrap_err()
            .to_string();
        assert!(
            err_link.contains("must be a regular file, not a symlink or directory"),
            "{err_link}"
        );

        // 0644 passes the permission check and proceeds to PEM parsing.
        let err_parse = load_owner_only_writable_certs(&ro_file, "fallback CA")
            .unwrap_err()
            .to_string();
        assert!(err_parse.contains("missing certificate"), "{err_parse}");

        let _ = fs::remove_file(group_writable);
        let _ = fs::remove_file(world_writable);
        let _ = fs::remove_file(ro_file);
        let _ = fs::remove_file(link);
    }

    #[test]
    fn missing_cert_error_includes_path() {
        let path = temp_missing_file("missing-cert");

        let error = load_certs(&path).unwrap_err().to_string();

        assert!(error.contains(&path));
    }

    #[test]
    fn missing_private_key_error_includes_path() {
        let path = temp_missing_file("missing-key");

        let error = load_private_key(&path).unwrap_err().to_string();

        assert!(error.contains(&path));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn load_identity_and_server_config_reject_rsassa_pss_leaf_cert_and_zeroize_key() {
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(body.len() + 6);
            out.push(tag);
            if body.len() < 128 {
                out.push(u8::try_from(body.len()).unwrap());
            } else if body.len() <= 0xff {
                out.push(0x81);
                out.push(u8::try_from(body.len()).unwrap());
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        }

        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let valid_cert_path = temp_file("ed25519-cert", generated.cert_pem.as_bytes());
        let valid_key_path = temp_private_file("ed25519-key", generated.key_pem.as_bytes());
        let (loaded_certs, loaded_key) = load_identity(&valid_cert_path, &valid_key_path).unwrap();
        assert_eq!(loaded_certs.len(), 1);
        let cfg = server_config_from_memory(loaded_certs, &loaded_key).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![ALPN_PROTOCOL.to_vec()]);

        // Synthesize a valid DER cert carrying id-RSASSA-PSS OID (1.2.840.113549.1.1.10).
        let version = [0xa0, 0x03, 0x02, 0x01, 0x02];
        let serial = [0x02, 0x01, 0x01];
        let alg = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let name = [
            0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'k',
        ];
        let validity = [
            0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
            b'0', b'0', b'Z', 0x17, 0x0d, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
            b'0', b'0', b'0', b'Z',
        ];
        // id-RSASSA-PSS AlgorithmIdentifier: SEQUENCE { OID 1.2.840.113549.1.1.10 }
        let pss_alg = [
            0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
        ];
        let rsa_pub_body = [
            0x30, 0x09, 0x02, 0x02, 0x00, 0x81, 0x02, 0x03, 0x01, 0x00, 0x01,
        ];
        let mut spki_bits = vec![0x00];
        spki_bits.extend_from_slice(&rsa_pub_body);
        let spki_bitstring = der_tlv(0x03, &spki_bits);
        let mut spki_body = Vec::new();
        spki_body.extend_from_slice(&pss_alg);
        spki_body.extend_from_slice(&spki_bitstring);
        let spki = der_tlv(0x30, &spki_body);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&alg);
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&name);
        tbs_body.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_body);
        let mut sig_bits = vec![0x00; 65];
        sig_bits[1..].fill(0x42);
        let sig = der_tlv(0x03, &sig_bits);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&alg);
        cert_body.extend_from_slice(&sig);
        let pss_cert_der = CertificateDer::from(der_tlv(0x30, &cert_body));

        let mem_err = server_config_from_memory(vec![pss_cert_der.clone()], &generated.key_der)
            .unwrap_err()
            .to_string();
        assert!(
            mem_err.contains("id-RSASSA-PSS") || mem_err.contains("unsupported TLS 1.3 leaf"),
            "server_config_from_memory must reject id-RSASSA-PSS leaf cert, got: {mem_err}"
        );

        // PEM-encode the synthetic id-RSASSA-PSS cert and verify load_identity rejects it fail-closed.
        let pss_pem = {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::new();
            for chunk in pss_cert_der.as_ref().chunks(3) {
                let b0 = u32::from(chunk[0]);
                let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
                let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
                let n = (b0 << 16) | (b1 << 8) | b2;
                b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
                b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
                b64.push(if chunk.len() > 1 {
                    TABLE[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                b64.push(if chunk.len() > 2 {
                    TABLE[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
        };
        let pss_cert_path = temp_file("rsassa-pss-cert", pss_pem.as_bytes());
        let disk_err = load_identity(&pss_cert_path, &valid_key_path)
            .unwrap_err()
            .to_string();
        assert!(
            disk_err.contains("id-RSASSA-PSS") || disk_err.contains("unsupported TLS 1.3 leaf"),
            "load_identity must reject id-RSASSA-PSS leaf cert, got: {disk_err}"
        );

        let _ = fs::remove_file(valid_cert_path);
        let _ = fs::remove_file(valid_key_path);
        let _ = fs::remove_file(pss_cert_path);
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn c1_st_02_load_stealth_identity_enforces_mode_browser_compatibility() {
        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(u8::try_from(body.len()).unwrap());
            } else if body.len() <= 0xff {
                out.push(0x81);
                out.push(u8::try_from(body.len()).unwrap());
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        }
        fn pem_encode_cert(der: &[u8]) -> String {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::new();
            for chunk in der.chunks(3) {
                let b0 = u32::from(chunk[0]);
                let b1 = if chunk.len() > 1 {
                    u32::from(chunk[1])
                } else {
                    0
                };
                let b2 = if chunk.len() > 2 {
                    u32::from(chunk[2])
                } else {
                    0
                };
                let n = (b0 << 16) | (b1 << 8) | b2;
                b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
                b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
                b64.push(if chunk.len() > 1 {
                    TABLE[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                b64.push(if chunk.len() > 2 {
                    TABLE[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
        }

        let ed25519 = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let ed_cert_path = temp_file("c1-st-02-ed25519-cert", ed25519.cert_pem.as_bytes());
        let ed_key_path = temp_private_file("c1-st-02-ed25519-key", ed25519.key_pem.as_bytes());

        // Standard TLS and stealth `pinned_self_signed` accept Ed25519.
        assert!(load_identity(&ed_cert_path, &ed_key_path).is_ok());
        assert!(
            load_stealth_identity(
                &ed_cert_path,
                &ed_key_path,
                uk_stealth::StealthLeafCertMode::PinnedSelfSigned,
            )
            .is_ok()
        );

        // Stealth `own_cert` must reject Ed25519 fail-closed.
        let own_err = load_stealth_identity(
            &ed_cert_path,
            &ed_key_path,
            uk_stealth::StealthLeafCertMode::OwnCert,
        )
        .unwrap_err()
        .to_string();
        assert!(
            own_err.contains("Ed25519"),
            "own_cert must reject Ed25519 leaf cert, got: {own_err}"
        );

        // Synthetic ECDSA P-521 (id-ecPublicKey + secp521r1 1.3.132.0.35) leaf cert:
        // accepted by generic TLS 1.3 `validate_leaf_cert_tls13_pubkey_algorithm`,
        // but rejected by BOTH `OwnCert` and `PinnedSelfSigned` stealth modes.
        let p521_alg = der_tlv(
            0x30,
            &[
                0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
                0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23, // secp521r1
            ],
        );
        // Official NIST FIPS 186-4 / SEC 2 secp521r1 base generator point G (0x04 || Gx || Gy)
        // so canonical EC curve-point validation succeeds under generic TLS 1.3.
        let mut p521_pub = vec![0x00, 0x04];
        p521_pub.extend_from_slice(&[
            // Gx (66 bytes)
            0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66,
            0x23, 0x95, 0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28,
            0xaf, 0x60, 0x6b, 0x4d, 0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28,
            0xfe, 0x1d, 0xc1, 0x27, 0xa2, 0xff, 0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a,
            0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2, 0xe5, 0xbd, 0x66, // Gy (66 bytes)
            0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f, 0xb4,
            0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf,
            0xbd, 0x17, 0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40,
            0xc5, 0x50, 0xb9, 0x01, 0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72,
            0xc2, 0x40, 0x88, 0xbe, 0x94, 0x76, 0x9f, 0xd1, 0x66, 0x50,
        ]);
        let mut p521_spki_body = p521_alg;
        p521_spki_body.extend_from_slice(&der_tlv(0x03, &p521_pub));
        let p521_spki = der_tlv(0x30, &p521_spki_body);
        let ed_alg: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let name: &[u8] = &[
            0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'k',
        ];
        let validity: &[u8] = &[
            0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
            b'0', b'0', b'Z', 0x17, 0x0d, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0',
            b'0', b'0', b'0', b'Z',
        ];
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs_body.extend_from_slice(ed_alg);
        tbs_body.extend_from_slice(name);
        tbs_body.extend_from_slice(validity);
        tbs_body.extend_from_slice(name);
        tbs_body.extend_from_slice(&p521_spki);
        let tbs = der_tlv(0x30, &tbs_body);
        let mut cert_body = tbs;
        cert_body.extend_from_slice(ed_alg);
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
        let p521_der = der_tlv(0x30, &cert_body);
        let p521_cert_path = temp_file("c1-st-02-p521-cert", pem_encode_cert(&p521_der).as_bytes());

        assert!(load_identity(&p521_cert_path, &ed_key_path).is_ok());
        for mode in [
            uk_stealth::StealthLeafCertMode::OwnCert,
            uk_stealth::StealthLeafCertMode::PinnedSelfSigned,
        ] {
            let err = load_stealth_identity(&p521_cert_path, &ed_key_path, mode)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("P-521"),
                "{mode:?} must reject ECDSA P-521 leaf cert, got: {err}"
            );
        }

        let _ = fs::remove_file(ed_cert_path);
        let _ = fs::remove_file(ed_key_path);
        let _ = fs::remove_file(p521_cert_path);
    }

    #[test]
    fn c10_03_load_certs_enforces_size_limit_regular_file_and_preserves_symlinks() {
        // 1. Oversized file (> MAX_CERT_FILE_BYTES) rejected by both `load_certs`
        //    and `load_owner_only_writable_certs` with the path included.
        let oversized_path = temp_missing_file("c10-03-oversized");
        {
            let file = fs::File::create(&oversized_path).unwrap();
            file.set_len(MAX_CERT_FILE_BYTES + 1).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&oversized_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err_cert = load_certs(&oversized_path).unwrap_err().to_string();
        let err_ca = load_owner_only_writable_certs(&oversized_path, "fallback CA")
            .unwrap_err()
            .to_string();
        let _ = fs::remove_file(&oversized_path);
        assert!(
            err_cert.contains(&oversized_path) && err_cert.contains("exceeds maximum allowed size"),
            "load_certs must reject >4 MiB file with path: {err_cert}"
        );
        assert!(
            err_ca.contains(&oversized_path) && err_ca.contains("exceeds maximum allowed size"),
            "load_owner_only_writable_certs must reject >4 MiB file with path: {err_ca}"
        );

        // 2. Directory rejected by `load_certs`.
        let dir_path = temp_missing_file("c10-03-dir");
        fs::create_dir(&dir_path).unwrap();
        let dir_err = load_certs(&dir_path).unwrap_err().to_string();
        let _ = fs::remove_dir(&dir_path);
        assert!(
            dir_err.contains(&dir_path) && dir_err.contains("must be a regular file"),
            "load_certs must reject directory with path: {dir_err}"
        );

        // 3. Unix: real FIFO rejected without blocking; symlink pointing to valid
        //    0644 and 0664 cert files continues to be accepted.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            use std::process::Command;

            let fifo_path = temp_missing_file("c10-03-fifo");
            let status = Command::new("mkfifo")
                .arg(&fifo_path)
                .status()
                .expect("mkfifo must execute on Unix");
            assert!(status.success(), "mkfifo failed for {fifo_path}");
            let fifo_err = load_certs(&fifo_path).unwrap_err().to_string();
            let _ = fs::remove_file(&fifo_path);
            assert!(
                fifo_err.contains(&fifo_path) && fifo_err.contains("must be a regular file"),
                "load_certs must reject FIFO without blocking: {fifo_err}"
            );

            let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
            let cert_target = temp_file("c10-03-symlink-target", generated.cert_pem.as_bytes());
            let cert_link = temp_missing_file("c10-03-symlink");
            symlink(&cert_target, &cert_link).unwrap();

            for mode in [0o644_u32, 0o664_u32] {
                fs::set_permissions(&cert_target, fs::Permissions::from_mode(mode)).unwrap();
                let certs = load_certs(&cert_link).unwrap_or_else(|err| {
                    panic!("load_certs must accept symlink to {mode:#o} certificate chain: {err}")
                });
                assert_eq!(certs.len(), 1);
            }

            let _ = fs::remove_file(&cert_link);
            let _ = fs::remove_file(&cert_target);
        }
    }

    #[test]
    fn c13_04_load_owner_only_writable_certs_rejects_malformed_der_in_valid_pem() {
        const MALFORMED_DER_PEM: &[u8] =
            b"-----BEGIN CERTIFICATE-----\nMAYBAgM=\n-----END CERTIFICATE-----\n";

        let set_0644 = |path: &str| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            #[cfg(not(unix))]
            let _ = path;
        };

        // 1. Valid PEM framing wrapping truncated/corrupt DER MUST be rejected fail-closed.
        let malformed_path = temp_file("c13-04-malformed-ca-der", MALFORMED_DER_PEM);
        set_0644(&malformed_path);
        let err =
            load_owner_only_writable_certs(&malformed_path, "stealth fallback CA certificate")
                .unwrap_err()
                .to_string();
        let _ = fs::remove_file(&malformed_path);
        assert!(
            err.contains("invalid stealth fallback CA certificate")
                && err.contains(&malformed_path),
            "expected label and path in trust-anchor DER rejection error, got: {err}"
        );

        // 2. Mixed bundle (one valid CA cert + one malformed DER entry) MUST fail closed.
        let generated = uk_stealth::generate_self_signed_ed25519_cert("localhost").unwrap();
        let mut mixed = generated.cert_pem.as_bytes().to_vec();
        mixed.extend_from_slice(MALFORMED_DER_PEM);
        let mixed_path = temp_file("c13-04-mixed-ca-der", &mixed);
        set_0644(&mixed_path);
        let mixed_err =
            load_owner_only_writable_certs(&mixed_path, "stealth fallback CA certificate")
                .unwrap_err()
                .to_string();
        let _ = fs::remove_file(&mixed_path);
        assert!(
            mixed_err.contains("invalid stealth fallback CA certificate")
                && mixed_err.contains(&mixed_path),
            "mixed CA bundle with malformed DER must fail closed, got: {mixed_err}"
        );

        // 3. Positive control: valid 0644 CA certificate is accepted.
        let valid_path = temp_file("c13-04-valid-ca", generated.cert_pem.as_bytes());
        set_0644(&valid_path);
        let certs = load_owner_only_writable_certs(&valid_path, "stealth fallback CA certificate")
            .expect("valid owner-only-writable CA certificate must be accepted");
        let _ = fs::remove_file(&valid_path);
        assert_eq!(certs.len(), 1);
    }

    fn temp_file(name: &str, contents: &[u8]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("uk-server-tls-{name}-{now}.pem"));
        fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn temp_private_file(name: &str, contents: &[u8]) -> String {
        let path = temp_file(name, contents);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    fn temp_missing_file(name: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("uk-server-tls-{name}-{now}.pem"))
            .to_string_lossy()
            .into_owned()
    }
}
