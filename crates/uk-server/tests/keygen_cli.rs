//! CLI integration tests for `uk-server keygen`.

use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rustls::pki_types::pem::PemObject;
use uk_stealth::{CertSha256, ShortId, StealthPrivateKey, StealthPublicKey};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "uk-server-keygen-{label}-{}-{now}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn keygen_bundle_refuses_to_replace_a_published_identity() {
    let root = temp_dir("bundle");
    let path = root.join("v1");
    let generate = || {
        Command::new(env!("CARGO_BIN_EXE_uk-server"))
            .args(["keygen", "--bundle-dir"])
            .arg(&path)
            .output()
            .unwrap()
    };
    assert!(generate().status.success());
    let files = ["stealth.key", "tls.key", "tls.crt", "client-material.toml"];
    let read = || files.map(|name| fs::read(path.join(name)).unwrap());
    let old = read();
    assert!(old.iter().all(|file| !file.is_empty()));

    #[cfg(unix)]
    {
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700,
            "identity bundle directory must be 0700"
        );
        for (name, expected_mode) in [
            ("stealth.key", 0o600),
            ("tls.key", 0o600),
            ("tls.crt", 0o644),
            ("client-material.toml", 0o600),
        ] {
            let mode = fs::symlink_metadata(path.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, expected_mode,
                "bundle file {name} expected mode {expected_mode:04o}, got {mode:04o}"
            );
        }
    }

    let stealth_key_text = String::from_utf8(old[0].clone()).unwrap();
    assert!(
        stealth_key_text.ends_with('\n'),
        "bundle stealth.key must match --out-key trailing newline format"
    );
    let priv_key = StealthPrivateKey::from_hex(&stealth_key_text).unwrap();
    let expected_pub = priv_key.public_key().unwrap().to_hex();
    let cert_der = rustls::pki_types::CertificateDer::pem_slice_iter(&old[2])
        .next()
        .unwrap()
        .unwrap();
    let expected_pin = CertSha256::from_cert_der(cert_der.as_ref());
    let client_material = String::from_utf8(old[3].clone()).unwrap();
    let pub_val = client_material
        .lines()
        .find(|l| l.starts_with("server_public_key = "))
        .and_then(|l| l.split('"').nth(1))
        .expect("server_public_key in client-material.toml");
    assert_eq!(pub_val, expected_pub);
    let sid_val = client_material
        .lines()
        .find(|l| l.starts_with("short_id = "))
        .and_then(|l| l.split('"').nth(1))
        .expect("short_id in client-material.toml");
    assert!(ShortId::from_hex(sid_val).is_ok());
    let pin_val = client_material
        .lines()
        .find(|l| l.starts_with("pinned_cert_sha256 = "))
        .and_then(|l| l.split('"').nth(1))
        .expect("pinned_cert_sha256 in client-material.toml");
    assert_eq!(CertSha256::parse(pin_val).unwrap(), expected_pin);

    assert!(!generate().status.success());
    assert_eq!(read(), old);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn keygen_writes_0600_stealth_key_and_self_signed_cert_with_valid_pin() {
    let dir = temp_dir("full");
    let out_key = dir.join("stealth.key");
    let out_cert = dir.join("self-signed.crt");
    let out_cert_key = dir.join("self-signed.key");

    let output = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            out_key.to_str().unwrap(),
            "--self-signed-cert",
            out_cert.to_str().unwrap(),
            "--self-signed-key",
            out_cert_key.to_str().unwrap(),
            "--cn",
            "decoy.example",
        ])
        .output()
        .expect("run uk-server keygen");

    assert!(
        output.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);

    // Validate 0600 permissions on private key files.
    #[cfg(unix)]
    {
        let key_mode = fs::metadata(&out_key).unwrap().permissions().mode() & 0o777;
        let cert_key_mode = fs::metadata(&out_cert_key).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600, "stealth private key must be 0600");
        assert_eq!(cert_key_mode, 0o600, "self-signed private key must be 0600");
    }

    // Validate X25519 private/public key consistency.
    let priv_hex = fs::read_to_string(&out_key).unwrap();
    let priv_key = StealthPrivateKey::from_hex(&priv_hex).expect("valid X25519 private key");
    let expected_pub = priv_key.public_key().unwrap().to_hex();

    let pub_line = stdout
        .lines()
        .find(|l| l.starts_with("server_public_key = "))
        .expect("server_public_key line");
    let pub_val = pub_line
        .split('"')
        .nth(1)
        .expect("quoted server_public_key");
    assert_eq!(pub_val, expected_pub);
    assert!(StealthPublicKey::from_hex(pub_val).is_ok());

    let sid_line = stdout
        .lines()
        .find(|l| l.starts_with("short_id = "))
        .expect("short_id line");
    let sid_val = sid_line.split('"').nth(1).expect("quoted short_id");
    assert!(ShortId::from_hex(sid_val).is_ok());

    let pin_line = stdout
        .lines()
        .find(|l| l.starts_with("pinned_cert_sha256 = "))
        .expect("pinned_cert_sha256 line");
    let pin_val = pin_line
        .split('"')
        .nth(1)
        .expect("quoted pinned_cert_sha256");
    let parsed_pin = CertSha256::parse(pin_val).expect("parse printed pin");

    // Cross-check the printed SHA-256 fingerprint against the actual cert DER
    // (and OpenSSL's `x509 -noout -fingerprint -sha256` if installed).
    let cert_pem = fs::read(&out_cert).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem)
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(parsed_pin, CertSha256::from_cert_der(cert_der.as_ref()));

    if let Ok(openssl_out) = Command::new("openssl")
        .args([
            "x509",
            "-noout",
            "-fingerprint",
            "-sha256",
            "-in",
            out_cert.to_str().unwrap(),
        ])
        .output()
    {
        if openssl_out.status.success() {
            let openssl_str = String::from_utf8_lossy(&openssl_out.stdout);
            let openssl_pin = CertSha256::parse(&openssl_str)
                .expect("CertSha256::parse must accept openssl x509 fingerprint output");
            assert_eq!(parsed_pin, openssl_pin);
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn keygen_in_key_derives_public_key_from_hex_and_file_without_overwriting() {
    let dir = temp_dir("in-key");
    let key_file = dir.join("stealth.key");

    // Generate a keypair via `keygen --out-key`.
    let gen_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--out-key", key_file.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen --out-key");
    assert!(gen_out.status.success());
    let gen_stdout = String::from_utf8_lossy(&gen_out.stdout);
    let expected_pub = gen_stdout
        .lines()
        .find(|l| l.starts_with("server_public_key = "))
        .and_then(|l| l.split('"').nth(1))
        .expect("server_public_key in keygen output")
        .to_owned();
    let raw_key_contents = fs::read_to_string(&key_file).unwrap();

    // 1. Derive from 64-hex string (with surrounding whitespace).
    let hex_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", &format!("  {}  ", raw_key_contents.trim())])
        .output()
        .expect("run uk-server keygen -i <hex>");
    assert!(
        hex_out.status.success(),
        "keygen -i <hex> failed: {}",
        String::from_utf8_lossy(&hex_out.stderr)
    );
    let hex_stdout = String::from_utf8_lossy(&hex_out.stdout);
    assert_eq!(
        hex_stdout.trim(),
        format!("server_public_key = \"{expected_pub}\"")
    );
    assert!(!hex_stdout.contains("private_key"));
    assert!(!hex_stdout.contains(raw_key_contents.trim()));

    // 2. Derive from existing 0600 file and verify file contents remain untouched.
    let file_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--in-key", key_file.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen --in-key <path>");
    assert!(
        file_out.status.success(),
        "keygen --in-key <path> failed: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let file_stdout = String::from_utf8_lossy(&file_out.stdout);
    assert_eq!(
        file_stdout.trim(),
        format!("server_public_key = \"{expected_pub}\"")
    );
    assert_eq!(fs::read_to_string(&key_file).unwrap(), raw_key_contents);

    // 3. Reject invalid hex, missing file, directory, and conflicting --out-key without leaking/clobbering.
    let bad_hex = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", "deadbeef"])
        .output()
        .unwrap();
    assert!(!bad_hex.status.success());
    assert!(!String::from_utf8_lossy(&bad_hex.stderr).contains("deadbeef"));

    let missing_file = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", dir.join("missing.key").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!missing_file.status.success());

    let dir_input = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!dir_input.status.success());

    let conflict = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "-i",
            key_file.to_str().unwrap(),
            "--out-key",
            key_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert_eq!(fs::read_to_string(&key_file).unwrap(), raw_key_contents);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn keygen_in_key_rejects_symlinks_and_warns_on_insecure_regular_file_permissions() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("in-key-symlink");
    let key_file = dir.join("stealth.key");
    let gen_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--out-key", key_file.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen --out-key");
    assert!(gen_out.status.success());
    let raw_key_contents = fs::read_to_string(&key_file).unwrap();
    let trimmed_priv = raw_key_contents.trim();

    // 1. Symlink to a 0600 key file must be rejected without leaking key material.
    let sym_0600 = dir.join("sym_0600.key");
    symlink(&key_file, &sym_0600).unwrap();
    let sym_0600_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", sym_0600.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen -i <sym_0600>");
    assert!(
        !sym_0600_out.status.success(),
        "symlink to 0600 key file must be rejected, stdout={}, stderr={}",
        String::from_utf8_lossy(&sym_0600_out.stdout),
        String::from_utf8_lossy(&sym_0600_out.stderr)
    );
    let sym_0600_err = String::from_utf8_lossy(&sym_0600_out.stderr);
    assert!(
        sym_0600_err.contains("symlink"),
        "expected symlink rejection error, got: {sym_0600_err}"
    );
    assert!(!sym_0600_err.contains(trimmed_priv));
    assert!(!String::from_utf8_lossy(&sym_0600_out.stdout).contains(trimmed_priv));

    // 2. Symlink to a 0644 key file must also be rejected (never bypassing permission checks).
    let key_0644 = dir.join("stealth_0644.key");
    fs::write(&key_0644, &raw_key_contents).unwrap();
    fs::set_permissions(&key_0644, fs::Permissions::from_mode(0o644)).unwrap();
    let sym_to_0644 = dir.join("sym_to_0644.key");
    symlink(&key_0644, &sym_to_0644).unwrap();
    // On platforms supporting `chmod -h` (e.g., macOS), also verify a 0700 symlink
    // pointing to a 0644 regular file is rejected instead of bypassing permission checks.
    let _ = Command::new("chmod")
        .args(["-h", "0700", sym_to_0644.to_str().unwrap()])
        .status();
    let sym_0644_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", sym_to_0644.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen -i <sym_to_0644>");
    assert!(
        !sym_0644_out.status.success(),
        "symlink to 0644 key file must be rejected"
    );
    let sym_0644_err = String::from_utf8_lossy(&sym_0644_out.stderr);
    assert!(
        sym_0644_err.contains("symlink"),
        "expected symlink rejection error, got: {sym_0644_err}"
    );
    assert!(!sym_0644_err.contains(trimmed_priv));

    // 3. Broken symlink must be rejected as a symlink rather than treated as missing/hex.
    let broken_sym = dir.join("broken.key");
    symlink(dir.join("nonexistent.key"), &broken_sym).unwrap();
    let broken_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", broken_sym.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen -i <broken_sym>");
    assert!(
        !broken_out.status.success(),
        "broken symlink must be rejected"
    );
    let broken_err = String::from_utf8_lossy(&broken_out.stderr);
    assert!(
        broken_err.contains("symlink"),
        "expected symlink rejection error for broken symlink, got: {broken_err}"
    );

    // 4. Regular 0644 key file still emits the insecure permissions warning.
    let warn_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "-i", key_0644.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen -i <0644_file>");
    assert!(warn_out.status.success());
    let warn_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&warn_out.stdout),
        String::from_utf8_lossy(&warn_out.stderr)
    );
    assert!(
        warn_combined.contains("server.keygen.insecure_key_permissions"),
        "expected insecure permissions warning on 0644 regular file, got: {warn_combined}"
    );
    assert!(!warn_combined.contains(trimmed_priv));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
#[test]
fn keygen_out_key_atomically_replaces_permissive_file_with_0600_and_rejects_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("out-key-hardening");
    let out_key = dir.join("stealth.key");
    let out_cert = dir.join("self-signed.crt");
    let out_cert_key = dir.join("self-signed.key");

    // Multi-file overwrite must not start a partial live rotation.
    fs::write(&out_key, "stale-old-key\n").unwrap();
    fs::set_permissions(&out_key, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&out_cert_key, "stale-old-tls-key\n").unwrap();
    fs::set_permissions(&out_cert_key, fs::Permissions::from_mode(0o644)).unwrap();

    let replace_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            out_key.to_str().unwrap(),
            "--self-signed-cert",
            out_cert.to_str().unwrap(),
            "--self-signed-key",
            out_cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run uk-server keygen over pre-existing 0644 files");
    assert!(!replace_out.status.success());
    assert!(String::from_utf8_lossy(&replace_out.stderr).contains("--bundle-dir"));
    assert_eq!(fs::read_to_string(&out_key).unwrap(), "stale-old-key\n");
    assert_eq!(
        fs::read_to_string(&out_cert_key).unwrap(),
        "stale-old-tls-key\n"
    );
    assert!(!out_cert.exists());
    let single = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--out-key"])
        .arg(&out_key)
        .output()
        .unwrap();
    assert!(single.status.success());
    assert_eq!(
        fs::symlink_metadata(&out_key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let new_priv = fs::read_to_string(&out_key).unwrap();
    assert!(StealthPrivateKey::from_hex(&new_priv).is_ok());

    // 2. Symlink targets (both valid and dangling) must be rejected for
    //    --out-key and --self-signed-key without modifying target contents or
    //    permissions.
    let sentinel = dir.join("sentinel.txt");
    fs::write(&sentinel, "DO-NOT-CLOBBER\n").unwrap();
    fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o644)).unwrap();

    let sym_out_key = dir.join("sym-stealth.key");
    symlink(&sentinel, &sym_out_key).unwrap();
    let sym_key_res = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--out-key", sym_out_key.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen --out-key <symlink>");
    assert!(!sym_key_res.status.success());
    let sym_key_err = String::from_utf8_lossy(&sym_key_res.stderr);
    assert!(sym_key_err.contains("symlink"), "{sym_key_err}");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "DO-NOT-CLOBBER\n");
    assert_eq!(
        fs::metadata(&sentinel).unwrap().permissions().mode() & 0o777,
        0o644
    );

    let broken_out_key = dir.join("broken-stealth.key");
    let nonexistent_target = dir.join("never-created.key");
    symlink(&nonexistent_target, &broken_out_key).unwrap();
    let broken_res = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["keygen", "--out-key", broken_out_key.to_str().unwrap()])
        .output()
        .expect("run uk-server keygen --out-key <broken-symlink>");
    assert!(!broken_res.status.success());
    let broken_err = String::from_utf8_lossy(&broken_res.stderr);
    assert!(broken_err.contains("symlink"), "{broken_err}");
    assert!(!nonexistent_target.exists());

    let sym_cert = dir.join("sym-cert.crt");
    let sym_cert_key = dir.join("sym-tls.key");
    symlink(&sentinel, &sym_cert_key).unwrap();
    let sym_tls_res = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--self-signed-cert",
            sym_cert.to_str().unwrap(),
            "--self-signed-key",
            sym_cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run uk-server keygen --self-signed-key <symlink>");
    assert!(!sym_tls_res.status.success());
    let sym_tls_err = String::from_utf8_lossy(&sym_tls_res.stderr);
    assert!(sym_tls_err.contains("symlink"), "{sym_tls_err}");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "DO-NOT-CLOBBER\n");
    assert!(
        !sym_cert.exists(),
        "rejecting symlink --self-signed-key must not leave orphan cert file"
    );

    // Confirm no `.uk-tmp-` temporary files remain in the directory.
    let leftover_temps: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".uk-tmp-"))
        .collect();
    assert!(
        leftover_temps.is_empty(),
        "leftover temporary files found: {leftover_temps:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
#[test]
fn keygen_rejects_duplicate_alias_paths_symlink_cert_and_preserves_identity_on_staging_failure() {
    use std::os::unix::fs::symlink;

    let dir = temp_dir("r6-06-atomic-staging");
    let alias_dir = dir.join("alias-link");
    let real_dir = dir.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    symlink(&real_dir, &alias_dir).unwrap();

    let out_key = real_dir.join("stealth.key");
    let cert_file = real_dir.join("self.crt");
    let cert_key = real_dir.join("self.key");

    // Seed an existing valid identity to verify failed keygen calls leave it 100% intact.
    fs::write(&out_key, "EXISTING-STEALTH-KEY\n").unwrap();
    fs::set_permissions(&out_key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&cert_file, "EXISTING-CERT-PEM\n").unwrap();
    fs::set_permissions(&cert_file, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&cert_key, "EXISTING-TLS-KEY\n").unwrap();
    fs::set_permissions(&cert_key, fs::Permissions::from_mode(0o600)).unwrap();

    let hardlink_key = real_dir.join("hardlink-stealth.key");
    fs::hard_link(&out_key, &hardlink_key).unwrap();

    // 1. Duplicate output paths (direct match, symlinked-parent / `./` alias,
    //    and real hard link sharing the same inode) must be rejected before
    //    touching any file.
    let dup_cases = [
        (
            out_key.clone(),
            cert_file.clone(),
            out_key.clone(),
            "out_key == self_signed_key",
        ),
        (
            out_key.clone(),
            cert_key.clone(),
            cert_key.clone(),
            "self_signed_cert == self_signed_key",
        ),
        (
            real_dir.join("./stealth.key"),
            cert_file.clone(),
            alias_dir.join("stealth.key"),
            "alias dir + ./ resolving to same stealth.key",
        ),
        (
            out_key.clone(),
            alias_dir.join("self.key"),
            real_dir.join("./self.key"),
            "alias dir cert == self_signed_key",
        ),
        (
            out_key.clone(),
            cert_file.clone(),
            hardlink_key.clone(),
            "hardlink sharing inode with out_key",
        ),
    ];
    for (k, c, ck, label) in dup_cases {
        let out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
            .args([
                "keygen",
                "--out-key",
                k.to_str().unwrap(),
                "--self-signed-cert",
                c.to_str().unwrap(),
                "--self-signed-key",
                ck.to_str().unwrap(),
            ])
            .output()
            .expect("run keygen duplicate path case");
        assert!(
            !out.status.success(),
            "{label}: duplicate target must be rejected"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("same file"),
            "{label}: expected duplicate rejection message, got: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(&out_key).unwrap(),
            "EXISTING-STEALTH-KEY\n"
        );
        assert_eq!(
            fs::read_to_string(&cert_file).unwrap(),
            "EXISTING-CERT-PEM\n"
        );
        assert_eq!(fs::read_to_string(&cert_key).unwrap(), "EXISTING-TLS-KEY\n");
    }

    // 2. Symlink at --self-signed-cert (valid and dangling) must be rejected
    //    before writing --out-key or --self-signed-key.
    let sentinel = real_dir.join("cert-sentinel.txt");
    fs::write(&sentinel, "CERT-SENTINEL\n").unwrap();
    let sym_cert = real_dir.join("sym-cert.crt");
    symlink(&sentinel, &sym_cert).unwrap();
    let sym_cert_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            out_key.to_str().unwrap(),
            "--self-signed-cert",
            sym_cert.to_str().unwrap(),
            "--self-signed-key",
            cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen with symlink --self-signed-cert");
    assert!(!sym_cert_out.status.success());
    let sym_cert_err = String::from_utf8_lossy(&sym_cert_out.stderr);
    assert!(sym_cert_err.contains("symlink"), "{sym_cert_err}");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "CERT-SENTINEL\n");
    assert_eq!(
        fs::read_to_string(&out_key).unwrap(),
        "EXISTING-STEALTH-KEY\n"
    );
    assert_eq!(fs::read_to_string(&cert_key).unwrap(), "EXISTING-TLS-KEY\n");

    let dangling_target = real_dir.join("never-created.crt");
    let dangling_sym_cert = real_dir.join("dangling-cert.crt");
    symlink(&dangling_target, &dangling_sym_cert).unwrap();
    let dangling_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            out_key.to_str().unwrap(),
            "--self-signed-cert",
            dangling_sym_cert.to_str().unwrap(),
            "--self-signed-key",
            cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen with dangling symlink --self-signed-cert");
    assert!(!dangling_out.status.success());
    assert!(String::from_utf8_lossy(&dangling_out.stderr).contains("symlink"));
    assert!(!dangling_target.exists());
    assert_eq!(
        fs::read_to_string(&out_key).unwrap(),
        "EXISTING-STEALTH-KEY\n"
    );
    assert_eq!(fs::read_to_string(&cert_key).unwrap(), "EXISTING-TLS-KEY\n");

    // 3a. Multi-file invocation targeting existing files must fail closed at
    //     Step 1 with an explicit overwrite-refusal error and leave the seeded
    //     identity untouched.
    let existing_overwrite_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            out_key.to_str().unwrap(),
            "--self-signed-cert",
            real_dir.join("new-self.crt").to_str().unwrap(),
            "--self-signed-key",
            cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen against existing multi-file targets");
    assert!(!existing_overwrite_out.status.success());
    let existing_overwrite_err = String::from_utf8_lossy(&existing_overwrite_out.stderr);
    assert!(
        existing_overwrite_err.contains("refusing multi-file overwrite"),
        "expected multi-file overwrite refusal, got: {existing_overwrite_err}"
    );
    assert_eq!(
        fs::read_to_string(&out_key).unwrap(),
        "EXISTING-STEALTH-KEY\n"
    );
    assert_eq!(fs::read_to_string(&cert_key).unwrap(), "EXISTING-TLS-KEY\n");

    // 3b. Genuine Step 3 staging failure on the final output (`--self-signed-cert`):
    //     use fresh, non-existent `--out-key` and `--self-signed-key` so Step 1
    //     passes and the first two outputs actually stage `.uk-tmp-*` files
    //     before the final `stage_output_file` fails, proving `StagedOutputFile::drop`
    //     cleans up every temporary file and publishes zero partial outputs.
    let fresh_dir = dir.join("fresh-staging");
    fs::create_dir_all(&fresh_dir).unwrap();
    let fresh_out_key = fresh_dir.join("stealth.key");
    let fresh_cert_key = fresh_dir.join("self.key");

    // Unconditional root-safe Step 3 staging failure: a 250-byte basename passes
    // Step 1 `symlink_metadata` (<= NAME_MAX 255 -> NotFound) and fails inside
    // Step 3 `stage_output_file` when `.{base}.uk-tmp-{32-hex}` exceeds NAME_MAX.
    let long_cert_name = format!("{}.crt", "c".repeat(246));
    assert_eq!(long_cert_name.len(), 250);
    let long_cert = fresh_dir.join(long_cert_name);
    let long_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            fresh_out_key.to_str().unwrap(),
            "--self-signed-cert",
            long_cert.to_str().unwrap(),
            "--self-signed-key",
            fresh_cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen with Step 3 staging name-too-long failure");
    assert!(!long_out.status.success());
    let long_err = String::from_utf8_lossy(&long_out.stderr);
    assert!(
        !long_err.contains("refusing multi-file overwrite"),
        "Step 3 staging test must not exit early at Step 1 overwrite check: {long_err}"
    );
    assert!(!fresh_out_key.exists());
    assert!(!fresh_cert_key.exists());
    assert!(!long_cert.exists());

    // Read-only `0500` parent for the final cert output (non-root): passes
    // Step 1 (`0500` allows `lstat` -> NotFound), stages both fresh keys in
    // `fresh_dir`, then fails inside Step 3 `stage_output_file` on `ro_dir`.
    let ro_dir = dir.join("readonly-dir");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let ro_cert = ro_dir.join("self.crt");
    let ro_out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args([
            "keygen",
            "--out-key",
            fresh_out_key.to_str().unwrap(),
            "--self-signed-cert",
            ro_cert.to_str().unwrap(),
            "--self-signed-key",
            fresh_cert_key.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen with fresh keys and read-only cert parent");
    // Only assert read-only failure if not running as uid 0 (root bypasses 0500).
    if !ro_out.status.success() {
        let ro_err = String::from_utf8_lossy(&ro_out.stderr);
        assert!(
            !ro_err.contains("refusing multi-file overwrite"),
            "Step 3 read-only staging test must reach stage_output_file: {ro_err}"
        );
        assert!(!fresh_out_key.exists());
        assert!(!fresh_cert_key.exists());
        assert!(!ro_cert.exists());
    }
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Verify no `.uk-tmp-` temporary files leaked in either directory.
    for check_dir in [&real_dir, &fresh_dir, &ro_dir] {
        let leftover_temps: Vec<String> = fs::read_dir(check_dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".uk-tmp-"))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "leftover temporary files in {} after staging failures: {leftover_temps:?}",
            check_dir.display()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn config_check_stderr_redacts_toml_credential_sentinels() {
    let dir = temp_dir("r6-02-config-check-redact");
    let bad_cfg = dir.join("bad-server.toml");
    fs::write(
        &bad_cfg,
        r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"
credentials = "SUPER_SECRET_CLI_CRED"
"#,
    )
    .unwrap();
    fs::set_permissions(&bad_cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_uk-server"))
        .args(["config-check", "--config", bad_cfg.to_str().unwrap()])
        .output()
        .expect("run uk-server config-check");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stderr.contains("invalid server config"),
        "expected invalid server config error, got: {stderr}"
    );
    assert!(
        !stderr.contains("SUPER_SECRET_CLI_CRED") && !stdout.contains("SUPER_SECRET_CLI_CRED"),
        "config-check leaked credential sentinel: stdout={stdout} stderr={stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}
