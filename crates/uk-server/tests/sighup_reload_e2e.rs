//! Real SIGHUP end-to-end test: spawns the actual `uk-server` binary as a child
//! process, delivers SIGHUP via the `kill` CLI, and verifies that the config
//! reload takes effect for new connections (rotated TLS identity is served)
//! while a pre-existing connection survives the reload.
//!
//! This exercises the true signal path (`tokio::signal` -> `queue_config_reload`
//! -> `ServerReloadHandle::reload` -> listener-loop `handle_reload_request`),
//! not just the in-process reload channel.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CERT1_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIUXmIluOxd2BJQUtdcW7NeCvqISpowDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQdWstdGVzdC1zZXJ2ZXItMTAeFw0yNjEwMTUxNzMwMjVa
Fw0zNjEwMTIxNzMwMjVaMBsxGTAXBgNVBAMMEHVrLXRlc3Qtc2VydmVyLTEwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCwUWiURQqTVXVTx8QOVyuTDhjX
JH1H1SuiZ1+x5fwFuNuFQseIRmlKjuf9xFfHneckA0SWG5ApnqjeuOA6LNXaq4kA
YYHlm/KDI0thcuF3Payp2ljRklcxEas2DmPzn7Zu6NdNYebFw9QurpQ6+N/wddJ0
n3f66SmZY1xnQzTA+NmeaYGcKWY9PXwGH1veNZJaIMgZevRpD0qUpDH/75yxH+pJ
ldNFus1SEWHyPA18GRbrKKl7qrTXLQKuNrQteA21Ff73uQLps/Rvy+onEZ7e6qrj
wrj9jp8Iqn1A42k0MJW0LYYFU7ygZrp5YDtdX1aScsNOiWQiaOi5Lx01M2qxAgMB
AAGjUzBRMB0GA1UdDgQWBBSjblbvKo5LcMSgZ2E3VheFwp2SiTAfBgNVHSMEGDAW
gBSjblbvKo5LcMSgZ2E3VheFwp2SiTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
DQEBCwUAA4IBAQCP8lkSKqWK/U6Hzo/+OPd4NyAQJCP7gLUY3t8pTmzoiPIVWWmX
ub5n3EqIlyc1RoXgjs7cO7y8SooP2QcHsmc3MdRyYeRNwEN33XjgPEE9DYKtT1fj
7nZ/n59BleD74F6gPlsW/ZmfhL10CSHCsb0mgRB8ngFm1joKYYJ6ENKqy8k+Wm1h
Y22v4EUc+CUJawhBs4cU/NIDZ8VHcQIywaaYupeQSn7hq1RGmwRs7efSbqM8TLbU
qoMtc99+IW2HuewF6IaxsJ4lKY9IiiMTcT8gdH2ZJy8M1O3G2HwPKSQG6wc4oJDw
fFDi4p5s8Sv51rlh6QMFwMDPFmCz+lyJjXqR
-----END CERTIFICATE-----
";
const KEY1_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQCwUWiURQqTVXVT
x8QOVyuTDhjXJH1H1SuiZ1+x5fwFuNuFQseIRmlKjuf9xFfHneckA0SWG5Apnqje
uOA6LNXaq4kAYYHlm/KDI0thcuF3Payp2ljRklcxEas2DmPzn7Zu6NdNYebFw9Qu
rpQ6+N/wddJ0n3f66SmZY1xnQzTA+NmeaYGcKWY9PXwGH1veNZJaIMgZevRpD0qU
pDH/75yxH+pJldNFus1SEWHyPA18GRbrKKl7qrTXLQKuNrQteA21Ff73uQLps/Rv
y+onEZ7e6qrjwrj9jp8Iqn1A42k0MJW0LYYFU7ygZrp5YDtdX1aScsNOiWQiaOi5
Lx01M2qxAgMBAAECggEAJ7HkRAE5LMtgE0EVtA7O+hgB4qnN5Laq0LDKPBBliVpB
XcKXjmgfu0/qDdk+0+uKRrLPpaXF8oDMTvw7Sw2eBdF5khLhvjI6SmjPRzyoYwKJ
FWJZfbEfHSZ3r79UpFwQI+8azcqdPGfmpK3cJFy0efvkqinexqfonCZg/sSEI29i
OlZiyjX9TG0w2d6fJSpdTeeG+YU2fDncob0wYVXgdx+0xxq7qsX6+oQOA8JRKy0z
0AxLQr2UwOi72YCdY//XI/6pSpybHKNdGecPoM8JoPRFc5N6NEs1rcxZgzbvVfsL
pxZjBOT1RnmiRFVyN5MPbxIxoM0BH9wxNDL3cPaqWQKBgQD3CdZCnyDJs7N9goCS
EUitPT0WX4G4nvv1giKa5vdYrtYxT3rv7+CMk/g9BZgiXgOOgUU4bKHcuhXH1Tyk
Xrkvk9CBPdDOIjD/TSikeh47l+8GWi1HIhG7WDd/NBDdv2B1f/eJdGDOOoA/j3hl
NaKQWCs0Vx+2zXgyJVa5UzsdfQKBgQC2ttCPnXqUOBYuuwM9UyHknRraoTg5lj4+
L19Cie05thktXBNB+WxS1KdJ77+9znJpOLTKAZT1melVO9mb9s3fojdWMltibu2k
eerX0EhNi7XpgkWOu5lPa1LhL6nW2t8bExRDhoNPx5g7tLRxbPzXZwq9s1ObvZgG
OAXSBF/YRQKBgQDhLexKCfa/JLhlnYFIo8yVbQ6zyBbcjL6qSRb2D7ZC9gt0Iziy
YPtT6MUMCn9kREIFsbvA9PSN2GlmH+8I/PbccWZLiGc+nlf/PvvfARlxxMoyBhzj
jCCRnpXnszP0jS+Fq0Gd36EmGpkwVryttLgbzuKC8S+NV7lKLFLi1wU5mQKBgQCu
CnGbeyv553rpxGWPkpJkS2n6+zqtT/m2DjW1EeCP6m8ND/mgDFAsjjdTbDW+PNoq
dENxcBRN5e+mqr3bnDn6XXBMgOcfWf6vfxo9vD5C72O2K8rJ7NRaHCb0LQyghhei
mIfi0kxeQAc4SCbhLCmjnJlUnW50mSIoOlEA/f216QKBgQCo7t3BJscwJyzrtbix
Rzmf4hFIC/HUcSoa30xwymN2nOGs8enVbkANGe8fuwcOH1SnO1atXGaoPK2/5DFE
9QncJZ8VKk0Rb7nh29cj8wnp1qGkBv5UB0Hzr7tklAhw1zvZFfrXbV1Im7p0K3do
04LbBQOnLlg0XVEXEJzY+1HmbQ==
-----END PRIVATE KEY-----
";
const CERT2_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIUOw62/sVz/oJQPv5bcEQkPzj+F1gwDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQdWstdGVzdC1zZXJ2ZXItMjAeFw0yNjEwMTUxNzMwMjZa
Fw0zNjEwMTIxNzMwMjZaMBsxGTAXBgNVBAMMEHVrLXRlc3Qtc2VydmVyLTIwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDNHcfvR44oZB+Tz3RA5vBIw+C0
wdZ6jusd6JtdmtyyXaU0CX5WqCaIpEXJ18nOmA2IxampeMf3zD6wIly+dur2FfIW
w/4PBPkycO20t81IWuWuhIYKqbH1tTJs86q3kDpJeKbBMh7bUjLgOoEPUG/hbXHG
7ExaM8SGDWGSQhP2j/xFpFZ4srHAlA5HyKlnKsoeJLHfU1Bhg1v+gAJe0twxRkqg
bSLOnOshyagQd/4WyvptaFICgMjuNFstmSq8nQsVlnKxHm/JEaLFOVLfddthtwMl
uTlFhI5MLU7JsYlZjdN5zDXEMDScQxaiAmQb9V6dtYbDUM7J2UdtGt/V/xA1AgMB
AAGjUzBRMB0GA1UdDgQWBBSK/BozdCWHgCGJtdavmYDJIQJ50TAfBgNVHSMEGDAW
gBSK/BozdCWHgCGJtdavmYDJIQJ50TAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
DQEBCwUAA4IBAQC4atsuRt7mvBJEHl57B9Bl/QVyse0vEgbC6rasjjyqTA8gGVq9
4herAqruCpoxKmSsN3ld+Glo2L3/jxJNWsxr/EEEAKQXhPyfXS2+39g7bkI8s6zT
/9xbVNauhyvDDAhJ9xJ11LhIZj9lum7CYtuB3vZivsvm41Ijyyk11MVd+zn4up44
3jc97ImhcSabvaawMAjGuLRnRpaGR7PxH635WUCCXbVp3FOgfRehRrOTvkfpW/pZ
TJU0GgcnYhq7L0DP/GZrpnJGWmPB3SiAzEkGMQWhWsXLMbxEJ5H+ZAJkT9jDJowo
9nSg4BtrLw9H/suEhouV9hw2w7Km1Qhh5GF/
-----END CERTIFICATE-----
";
const KEY2_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDNHcfvR44oZB+T
z3RA5vBIw+C0wdZ6jusd6JtdmtyyXaU0CX5WqCaIpEXJ18nOmA2IxampeMf3zD6w
Ily+dur2FfIWw/4PBPkycO20t81IWuWuhIYKqbH1tTJs86q3kDpJeKbBMh7bUjLg
OoEPUG/hbXHG7ExaM8SGDWGSQhP2j/xFpFZ4srHAlA5HyKlnKsoeJLHfU1Bhg1v+
gAJe0twxRkqgbSLOnOshyagQd/4WyvptaFICgMjuNFstmSq8nQsVlnKxHm/JEaLF
OVLfddthtwMluTlFhI5MLU7JsYlZjdN5zDXEMDScQxaiAmQb9V6dtYbDUM7J2Udt
Gt/V/xA1AgMBAAECggEAUGsJLLyatSZQJRT0aM/CTF0Tt/q5WtK2xsKgS0pAlePW
Nfk04cfKV89EF1c1pXyC7elFVA7pI7OdrlPCleAsza+b+yX7cSsLgqW45J4da21L
2KjXns2aWpGghAvillaDK7QUePFsHKP1E2mMmRL50mGk9o9FfiYGumH7q6qhhgyI
zH3oV+5sn7VWKNqErWaQqTuO1ws9eZX6AIycZGT6p11mMs52o9fQ4lpJTmYSsvO8
LddRntwgqZZNOkhLINUbGsYlc9F95orCEOuHEN8wkhX/GFW9couDu5N9THlbQ4Bj
6PB2PDc+mE2gM571fur5KBv40TwosLIAOLdixFRebwKBgQDvGt9zSZJi97TkQRo6
cmoZ6/WPRcFcXGsU1dwD7HuT8LuskyvGOHTUHLnkc8eUa0uBPaG9Ei8/VuaUwi3s
nfpTMtDiQAxh1zQst/GVLSnaAWZnWihJ8dYSEMeRg2jCSSbs1fyCtoY1xHVBMyfe
RjGjw7OVoGIy3M1VDJ1sCk8QdwKBgQDbnBf8wZzfVGrBVKbbKE9YliIK8jjaF6RQ
raiQCgW2feJuvo3hNsJaa1ZbX//VaC6dlN4YaqeI6AqHuF/nyDjmSSa7t6AppvR8
LW+Dqqwn8OzmW0wXV2DZXghH1VwN1tfHtzsdvN9a+313IPCKVGR3Ps3hPji4pDQi
X2DJzlYbswKBgH0BSKdGZJD3PgxDeQnrfUsWEKiZ6HB4JMec00z92tHKfuPHgZA9
Pd8TMaCdY09WFQB5j1CA7FCqBxzotAfLw+6xV4GhyJdyYmWquVOrbAD80GPiP8QA
+lExkpSh5igFBKO3cC+Ka3o6vq6apxJPEm6yxvXIBu7efz8ivD6a2SEbAoGBAKO2
gctTKnbyn4LwcFMAgeYwRcCTQf6TkVLzoq1+SzP4NE0KkQpLoCd3zTDhJ/8XY2jm
CYt6NtrA4Ni8ggJwKLrD3bQi96sVYz0PQgqNuTktSe2QMfFUmkZw6wth6vYGK2Yf
GlrY6kkRIj8ktyzoLN0YXLKFiBNdld/p6mWHBHoxAoGAPQB6ggmE90/BuN3Tk0jK
RPtkza7xhBAlJ/eLnhftn2V73meawEa5+IJeW5xv6ix6rCnQobALlj2lfCieEPHY
ANEf7ihzp0odb4pxebcwvDn9zFkjnIAB2DhgOVLfrlyQ3JuVSIjk9gnhJTvmOSkG
Cl5aqngt+UYmktrsXtcFSZ4=
-----END PRIVATE KEY-----
";

/// rustls verifier that accepts any certificate but records the presented
/// end-entity DER, so the test can assert which identity the server served.
#[derive(Debug)]
struct CapturingVerifier {
    captured: Mutex<Option<Vec<u8>>>,
}

impl CapturingVerifier {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            captured: Mutex::new(None),
        })
    }

    fn presented_der(&self) -> Option<Vec<u8>> {
        self.captured.lock().unwrap().clone()
    }
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        *self.captured.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // TLS 1.3 uses RSA-PSS for RSA certificates.
        vec![
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn write_restricted(path: &std::path::Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn server_config_toml_with_skew(
    listen: &str,
    observability_listen: &str,
    cert_path: &str,
    key_path: &str,
    auth_skew_seconds: u64,
) -> String {
    format!(
        r#"listen = "{listen}"
observability_listen = "{observability_listen}"
cert_path = "{cert_path}"
key_path = "{key_path}"
auth_skew_seconds = {auth_skew_seconds}

[limits]
handshake_timeout_seconds = 60

[[credentials]]
key_id = "sighup-test-key"
secret = "sighup-test-secret-0123456789abcdef"
status = "active"
"#
    )
}

async fn fetch_metrics(addr: std::net::SocketAddr) -> Result<String, TestError> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

/// Performs a TLS handshake against `addr` offering the UK ALPN and returns
/// the open TLS stream plus the DER of the certificate the server presented.
async fn tls_handshake_capture_cert(
    addr: std::net::SocketAddr,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>), TestError> {
    let verifier = CapturingVerifier::new();
    let mut rustls_config =
        RustlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
    rustls_config.alpn_protocols = vec![b"uk/1".to_vec()];
    let connector = TlsConnector::from(Arc::new(rustls_config));
    let tcp = TcpStream::connect(addr).await?;
    let server_name = ServerName::try_from("localhost")?;
    let tls = connector.connect(server_name, tcp).await?;
    let der = verifier
        .presented_der()
        .ok_or_else(|| TestError("server presented no certificate".to_owned()))?;
    Ok((tls, der))
}

/// Spawns a thread that forwards the child stderr lines into a channel.
fn spawn_stderr_forwarder(stderr: std::process::ChildStderr) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stderr);
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    rx
}

/// Simple error type so `?` works without type-annotation churn.
#[derive(Debug)]
struct TestError(String);

impl std::fmt::Display for TestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestError {}

impl From<std::io::Error> for TestError {
    fn from(e: std::io::Error) -> Self {
        TestError(e.to_string())
    }
}

impl From<rustls::Error> for TestError {
    fn from(e: rustls::Error) -> Self {
        TestError(e.to_string())
    }
}

impl From<rustls::pki_types::InvalidDnsNameError> for TestError {
    fn from(e: rustls::pki_types::InvalidDnsNameError) -> Self {
        TestError(e.to_string())
    }
}

impl From<tokio::time::error::Elapsed> for TestError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        TestError("operation timed out".to_owned())
    }
}

/// Spawns the real server binary, SIGHUPs it after rotating the TLS identity
/// on disk, and verifies new connections serve the new certificate while a
/// pre-existing connection is not dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn sighup_reloads_tls_identity_without_dropping_connections() -> Result<(), TestError> {
    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-test-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    let cert_path = temp_dir.join("server-cert.pem");
    let key_path = temp_dir.join("server-key.pem");
    let config_path = temp_dir.join("server.toml");
    write_restricted(&cert_path, CERT1_PEM);
    write_restricted(&key_path, KEY1_PEM);

    // Pick free loopback ports for the child server and its observability listener.
    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;

    write_restricted(
        &config_path,
        &server_config_toml_with_skew(
            &listen_addr.to_string(),
            &obs_addr.to_string(),
            &cert_path.to_string_lossy(),
            &key_path.to_string_lossy(),
            30,
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let pid = child.id();
    let _guard = ChildGuard { child, temp_dir };

    // Wait until the listener accepts TCP connections.
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect(listen_addr).await.is_ok() {
            break;
        }
        if tokio::time::Instant::now() > ready_deadline {
            return Err(TestError(
                "server did not start listening in time".to_owned(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Pre-reload connection: complete the TLS handshake now and keep the
    // stream open across SIGHUP. The server must not kill it when the
    // acceptor is swapped; only new connections use the reloaded identity.
    // (A full UK auth handshake is unnecessary: the point is the listener
    // loop keeps accepted connections while swapping the TLS acceptor.)
    let (mut pre_reload_tls, first_cert_der) = tls_handshake_capture_cert(listen_addr).await?;

    // Rotate the identity on disk and deliver SIGHUP to the real process
    // via the `kill` CLI (avoids unsafe libc::kill; the pid comes from the
    // child we just spawned).
    write_restricted(&cert_path, CERT2_PEM);
    write_restricted(&key_path, KEY2_PEM);
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(
        kill_status.success(),
        "failed to deliver SIGHUP to the server process"
    );

    // Wait until new connections serve the rotated certificate (proves the
    // SIGHUP reload took effect). Poll instead of parsing logs: this verifies
    // the observable behavior, not log formatting.
    let reload_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let second_cert_der = loop {
        if tokio::time::Instant::now() > reload_deadline {
            return Err(TestError(
                "server did not serve the rotated certificate after SIGHUP".to_owned(),
            ));
        }
        // Drain any pending log lines to keep the forwarder from blocking.
        while log_rx.try_recv().is_ok() {}
        match tokio::time::timeout_at(reload_deadline, tls_handshake_capture_cert(listen_addr))
            .await?
        {
            Ok((_, der)) if der != first_cert_der => break der,
            Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(_) => {
                // Handshake may fail transiently during the reload swap; retry.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    };

    // The loop above only breaks once a different certificate is served.
    assert_ne!(
        first_cert_der, second_cert_der,
        "server still serves the pre-reload certificate after SIGHUP"
    );

    // The pre-existing TLS connection must not have been dropped by the
    // reload: a read must time out (idle, still open), not return EOF or an
    // error. The server sends nothing until the UK handshake, so a timeout
    // proves the connection survived.
    // The pre-existing TLS connection must not have been dropped by the
    // reload. Note: the server sends an AuthChallenge frame (starting with
    // 0x01) right after the TLS handshake, so the connection is not idle.
    // A dropped connection would read EOF (Ok(0)) or an error; an open one
    // either returns the challenge bytes or times out waiting for more.
    let mut probe_buf = [0_u8; 16];
    let read_result =
        tokio::time::timeout(Duration::from_secs(3), pre_reload_tls.read(&mut probe_buf)).await;
    match read_result {
        Ok(Ok(0)) => {
            panic!("pre-reload connection was dropped by SIGHUP reload (EOF)");
        }
        Err(_) | Ok(Ok(_)) => {
            // Timeout (connection open but idle) or data (e.g. the
            // AuthChallenge): the pre-reload connection survived. Fine.
        }
        Ok(Err(e)) => {
            panic!("pre-reload connection errored after SIGHUP reload: {e}");
        }
    }

    // Next, test SIGHUP reload with an invalid auth_skew_seconds (200s > half of 300s replay cache window)
    // and rotated cert back to CERT1. The reload must be rejected, the reload_failures metric must increment,
    // and CERT2 must remain active.
    write_restricted(&cert_path, CERT1_PEM);
    write_restricted(&key_path, KEY1_PEM);
    write_restricted(
        &config_path,
        &server_config_toml_with_skew(
            &listen_addr.to_string(),
            &obs_addr.to_string(),
            &cert_path.to_string_lossy(),
            &key_path.to_string_lossy(),
            200,
        ),
    );
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(
        kill_status.success(),
        "failed to deliver second SIGHUP to the server process"
    );

    let fail_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if tokio::time::Instant::now() > fail_deadline {
            return Err(TestError(
                "server did not record reload failure metric after invalid SIGHUP".to_owned(),
            ));
        }
        while log_rx.try_recv().is_ok() {}
        if let Ok(metrics_body) =
            tokio::time::timeout_at(fail_deadline, fetch_metrics(obs_addr)).await?
        {
            if metrics_body.contains("uncrowned_king_server_config_reload_failures_total 1") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (_, after_failed_reload_der) = tls_handshake_capture_cert(listen_addr).await?;
    assert_eq!(
        after_failed_reload_der, second_cert_der,
        "failed reload must preserve the active CERT2 configuration"
    );

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn sighup_reloads_stealth_server_names_and_syncs_auth_skew_replay_window()
-> Result<(), TestError> {
    // Mock TLS 1.3 fallback server presenting an RSA-2048 cert for `localhost` (matching browser sigalgs).
    const FB_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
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
    const FB_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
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
    use rustls::pki_types::pem::PemObject as _;
    use uk_stealth::{
        CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig, StealthPrivateKey,
        client_hello::{StealthAuthInput, build_client_hello},
        connect_stealth_tls,
    };

    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-stealth-test-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    let fb_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(FB_CERT_PEM.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let fb_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(FB_KEY_PEM.as_bytes()).unwrap();
    let mut fb_tls_cfg =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(fb_certs.clone(), fb_key)
            .unwrap();
    fb_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let fb_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(fb_tls_cfg));
    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let fb_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = fb_listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let acceptor = fb_acceptor.clone();
                    conns.spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let _ = tls.flush().await;
                            let mut buf = [0_u8; 512];
                            let _ = tokio::time::timeout(Duration::from_millis(400), tls.read(&mut buf)).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
                _ = &mut fb_stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let stealth_key_path = temp_dir.join("stealth.key");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key = priv_key.public_key().unwrap();
    let short_id = ShortId([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let priv_hex = priv_key.to_hex();
    write_restricted(&stealth_key_path, &priv_hex);

    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;

    let make_stealth_toml = |skew: u64, server_name: &str, dl_bps: Option<u64>| {
        let dl_section = dl_bps.map_or_else(String::new, |bps| {
            format!(
                "\n[stealth.limit_fallback_download]\nafter_bytes = 1024\nbytes_per_sec = {bps}\nburst_bytes = 16384\n"
            )
        });
        format!(
            r#"listen = "{listen_addr}"
observability_listen = "{obs_addr}"
auth_skew_seconds = {skew}

[limits]
handshake_timeout_seconds = 5

[stealth]
mode = "reality"
private_key_path = "{}"
fallback_dest = "{fb_addr}"
fallback_sni = "localhost"
server_names = ["{server_name}"]
{dl_section}
[[credentials]]
key_id = "sighup-stealth-key"
secret = "sighup-test-secret-0123456789abcdef"
short_id = "{}"
status = "active"
"#,
            stealth_key_path.display(),
            short_id.to_hex(),
        )
    };

    write_restricted(&config_path, &make_stealth_toml(30, "localhost", None));

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let _child_guard = ChildGuard { child, temp_dir };

    // Wait for observability /readyz 200 OK (strictly bounded by ready_deadline across
    // connect, write, and read; collects stderr on timeout for diagnostics).
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut ready_logs = Vec::new();
    loop {
        while let Ok(line) = log_rx.try_recv() {
            ready_logs.push(line);
        }
        let remaining = ready_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "stealth server did not become ready within 30s; stderr:\n{}",
            ready_logs.join("\n")
        );
        let probe_attempt = tokio::time::timeout(remaining, async {
            let mut conn = TcpStream::connect(obs_addr).await?;
            conn.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            let mut resp = String::new();
            conn.read_to_string(&mut resp).await?;
            Ok::<String, std::io::Error>(resp)
        })
        .await;
        if let Ok(Ok(resp)) = probe_attempt {
            if resp.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        let sleep_rem = ready_deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !sleep_rem.is_zero(),
            "stealth server did not become ready within 30s; stderr:\n{}",
            ready_logs.join("\n")
        );
        tokio::time::sleep(sleep_rem.min(Duration::from_millis(50))).await;
    }

    // 1. Before SIGHUP: `allowed-one.example` succeeds; `now - 90` falls back (skew=30).
    let tcp_ok = TcpStream::connect(listen_addr).await?;
    let verify_mode = CertVerifyMode::Reality {
        custom_roots: Some(fb_certs),
        spider_path: "/".to_owned(),
    };
    let stealth_stream = connect_stealth_tls(
        tcp_ok,
        &StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id: short_id.clone(),
            verify_mode: verify_mode.clone(),
            unix_now: None,
        },
    )
    .await
    .map_err(|e| TestError(format!("pre-reload localhost failed: {e}")))?;
    drop(stealth_stream);

    // 2. Write reloaded config: server_names = ["reloaded.example"], auth_skew_seconds = 120,
    //    limit_fallback_download enabled, and deliver SIGHUP.
    write_restricted(
        &config_path,
        &make_stealth_toml(120, "reloaded.example", Some(64_000)),
    );
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(kill_status.success());

    let reload_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        while log_rx.try_recv().is_ok() {}
        if let Ok(body) = tokio::time::timeout_at(reload_deadline, fetch_metrics(obs_addr)).await? {
            if body.contains("uncrowned_king_server_config_reload_successes_total 1") {
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < reload_deadline,
            "stealth SIGHUP reload did not succeed in time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. After SIGHUP: `localhost` is unlisted -> falls back to fb_addr (FallbackDetected).
    let tcp_old_sni = TcpStream::connect(listen_addr).await?;
    let err_old = connect_stealth_tls(
        tcp_old_sni,
        &StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id: short_id.clone(),
            verify_mode: verify_mode.clone(),
            unix_now: None,
        },
    )
    .await
    .err()
    .expect("old server_name must fall back after SIGHUP");
    assert!(
        matches!(err_old, uk_stealth::StealthError::FallbackDetected),
        "expected FallbackDetected for old SNI, got: {err_old}"
    );

    // 4. After SIGHUP: `reloaded.example` succeeds even at `now - 90` (proving auth_skew = 120),
    //    and replaying the identical raw ClientHello hits StealthReplayCache (proving retention >= 240s).
    let now = uk_auth::unix_now();
    let skewed_ts = now.saturating_sub(90);
    let tcp_new_sni = TcpStream::connect(listen_addr).await?;
    let stream_new = connect_stealth_tls(
        tcp_new_sni,
        &StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "reloaded.example".to_owned(),
            server_public_key: pub_key,
            short_id: short_id.clone(),
            verify_mode,
            unix_now: Some(skewed_ts),
        },
    )
    .await
    .map_err(|e| {
        TestError(format!(
            "post-reload reloaded.example with 90s skew failed: {e}"
        ))
    })?;
    drop(stream_new);

    // Build and replay raw ClientHello at `now - 90` for `reloaded.example`.
    let ch = build_client_hello(
        &mut rand::rngs::OsRng,
        FingerprintProfile::Chrome,
        "reloaded.example",
        Some(StealthAuthInput {
            server_public_key: pub_key,
            short_id,
            unix_now: skewed_ts,
        }),
        true,
    )
    .map_err(|e| TestError(e.to_string()))?;
    let mut tcp_first = TcpStream::connect(listen_addr).await?;
    tcp_first.write_all(&ch.wire_record).await?;
    let mut sh_buf = [0_u8; 5];
    tokio::time::timeout(Duration::from_secs(3), tcp_first.read_exact(&mut sh_buf)).await??;
    assert_eq!(sh_buf[0], 0x16);
    drop(tcp_first);

    let mut tcp_replay = TcpStream::connect(listen_addr).await?;
    tcp_replay.write_all(&ch.wire_record).await?;
    let mut replay_buf = [0_u8; 5];
    let _ = tokio::time::timeout(Duration::from_secs(3), tcp_replay.read(&mut replay_buf)).await;
    drop(tcp_replay);

    let final_metrics = fetch_metrics(obs_addr).await?;
    assert!(
        final_metrics.contains("uncrowned_king_server_stealth_replay_rejects_total 1"),
        "replayed ClientHello after SIGHUP skew increase must increment replay reject metric:\n{final_metrics}"
    );

    let _ = fb_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

const OWN_CERT_TEST_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUT3Als1qpg8vCBzYCDS8MUNCxlGcwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoX
DTQ2MTExOTEwNDM1OFowGjEYMBYGA1UEAwwPVUsgVGVzdCBSb290IENBMIIBIjAN
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9S8L024w38N3UMtRb/H+GoWtc0k1
eGK1AlqPiNge8DWEeX8Y88bmSGHF1ihdV0VEJKAFWtA9uc9t/x0c15ZRmBOqwrrr
uZAevYoTJ+0ZwMGsCzdHPUXDHMiVoowdfU7ESFSmn2+MnGXo0O9gDgPgP1h2dE+f
MTSTEqQ4hdUvmDZ5f3dUKwA2LaD8UKZrh6sljxtPtZb3fPXDV/vh/hKLraBDCTB5
WvgzZZ63vex4zzlIcqH8JEv68O8lhfX2ENUVmAhKQ5XLjoybqJpELLbjKctRVM7r
IcPk86up0hbXBco4ZgzFXsu6ezqbplSA5zZOIddidl9FbYlm7ehTwWrntwIDAQAB
o0IwQDAdBgNVHQ4EFgQUbzOCQfohdUuFI+Tq2fODPg9C9wowDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBACPKcjaXWphS
vvRkV7jXZZmhscQut6G/VDX1seO3wqBLGxe5nUXS6S0HHgxiwI3scR9uS7rJSozL
Bjhq4+61A40wsuxicsYIBAAUvQMkPfgF2uhzhAeT86k/gvNWmbPKatxVOJTpNzWR
rrr4x4g/fkB9gYc8LzrprYbas74AscWxzBW4kO/9NUnIVlNuyx13SBwBnxzYLUgX
KKDiVbnWOa8TRix5m4TEtv5xERJ2JwJIO1KXtHistaxOGE8sKY3Qj3c1PZo4bmR9
pa/sO/bdCkAydm6aSYCTcHRKpkE4rOigRxBbvD67ALUN3Y3bHAmar9Mxhb1se3mR
5OUh9nAYxCw=
-----END CERTIFICATE-----
";

const OWN_CERT_A1_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICEQEwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MDEyMzEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAHlZEpwSws4A9i4tnzLuTf+78fcIbocupK9h
e8SaTrJwcB2bo4ixkJ5bZr7Ltu1fjVHq9wmnZ5lgJD9lu2JM7TyveJHDtT+TDJb/
s5QZ1zBZnAhgBJnaRX5LaTBZrTJHs7jMdZoMf97UzzqJav/Z6FK4JAszrRs0u5m8
cfbxP0itJg0i6Dw5bUdV0o4RIPTeqhzFq9k7QyoVwfSNFTwxkccShZmmsWE7NeL/
bEqn2TN75Sqgg1lUfd9VuijMY9hR6K9dPbLerYYk3nxmPwayo1QXhMoOVVEIBVZa
nfKm9qr/Fd3FnXh5SQDrCpErCoLsd1zN7WaOS13Q6erWxMDAx+o=
-----END CERTIFICATE-----
";

const OWN_CERT_A2_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICIgIwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAqpMF2l0qU3StILACU1OefZh4BJobde8Y6Xv59mtca6ajJlBvh0U3G3ofqt5E
/c6o1aQbWYigRZcnSdKKiOnSIL8fpejMXNOs9nSRJP/ScAEbBxbTdQrQn5YlMPuZ
K5EUBJaWii1nSme9hqq4s1cBsqjR5aq5NIPuiJHzKn+y3lPTLyuyBhWaukuFh2UH
LBDj8tNnouk2lGCTJ1dKDtb9WvrlatVENnuFiSsp5zK8oJoEdb1dHP+zTdPQTIqy
3dkBtjEufxB6Fvh9IBWdNy9P7b244Tt5Droy3SOvdnNp2a+mem6BGP98rIPjgeQS
+H0MkfUwK0EZ8UvTvJqf4PJ88wIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAErVdeTTb8c4gglg0b1YkHDy53tWgE8bQsP5
ttnBzucbwwIakmDwmpyxpV0YFPAkn3OVQ3+eHO3WaG+Dy7qOsoiEOm6HXGrwrXYm
/9wAX4ZJrMYVqCtqk3m6SvqxDn2n2bIQfnvpfNKI5L8PfkeiTmNAO9Z+ExXuvJbg
qQmaSdBDM926Cof36gIishG9KdyTu9fSR49/+3FA70hp5Mjeft0EUBBCO35T0GcB
gxJ4tvLPTk3uDt2qtFkBRWaLB1GGoRyfwpyhZa8viBfXBro+VlGmKdUbhsrmVNlG
R0t37qghQxU1xMQCGbhDHpOwLUokqKRltutJ6EIlarHubRwke+k=
-----END CERTIFICATE-----
";

const OWN_CERT_KEY_A_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCqkwXaXSpTdK0g
sAJTU559mHgEmht17xjpe/n2a1xrpqMmUG+HRTcbeh+q3kT9zqjVpBtZiKBFlydJ
0oqI6dIgvx+l6Mxc06z2dJEk/9JwARsHFtN1CtCfliUw+5krkRQElpaKLWdKZ72G
qrizVwGyqNHlqrk0g+6IkfMqf7LeU9MvK7IGFZq6S4WHZQcsEOPy02ei6TaUYJMn
V0oO1v1a+uVq1UQ2e4WJKynnMrygmgR1vV0c/7NN09BMirLd2QG2MS5/EHoW+H0g
FZ03L0/tvbjhO3kOujLdI692c2nZr6Z6boEY/3ysg+OB5BL4fQyR9TArQRnxS9O8
mp/g8nzzAgMBAAECggEAVItItGHHD9Rd1zzF+k0Q2kmO+yDzCXI308o6K7Qs+8J9
TQlDLjXVSY4vUf6XDYG31yRe1fLNFZEEzSdIuPHDz61LX21SlZPpP8KpCkCuKguy
PMJIjtOMcfz2dB/QXHKtDFUjSluUvaFLpArMPz+ZvNbGKmKDJ49Y1GIat27R1jW/
YmDBYA1EwXnsioQq89ihWPsMdXCyyt6aGv2zQHoYu4Qochl0PJDfdxy9VTfNxCCN
MUtt8qa54LDQv2biVzvOD1siynYKcNH7RzmDVgTHkUJ32B1Ggu1y+CJNZnuVdcLG
DGUinyDM3UpYKal2+03eu5Gl9EGF9eJ6BVUilRzS0QKBgQDr782e75pa3G/yhN+Q
vSand3misZoeMN9ncjbjv4cQUN4KD2E1h0iJoLvw9GPxCwzC8PcI8NSG9CVRP1gG
/kGCelmPJBYa+9LZ13+wXi42iibWig5gGTxotL7WQVTzJhBSETrSp86XsvtZxgfB
k8O1A/qUW5Z4cylgAdAQO/VKmQKBgQC5FFHylHyFFHnTVNtexjVvh8qtdgxVRe6J
REF5d5z2JSlNJEltF1ywtQZYiz3tDjdJdsXowNTVDHcvBJAumGq6+IdaVhvd4bLh
kt27nE+7TAJPUqrRokaVcdvhK0aUIneqen/T9C+4YAxgX8H9fFxEPhn+pey8PuLA
FS2AG+cnawKBgFX8vtbXAk1tG4uqq4Qnu8e6/mSyD7ZDH5inAqQ8cHAc2N+XvVjx
5hjqsLRfjXETEuKVSaNDimFo55TV3jImRh/UkYFeqIPLFYx5Qrs3h+YusXrtM9II
QID0pryVcO1xCO+wAd02dU/KVlrgloERZnk5awDY5F0fs4ue/YJ9J6e5AoGAAwKr
mpCDvf5pROC6eL4snFXPHCcxaCmtCZqMnhct/Gr6UwDmGNoqbc1j/wi0xyhWCeHe
sjyAub5sKd2fIsLj6YqlWPjRlzhWmoizBpwyR8+isfucP7CuCTxC4VS83yf4XlOD
xMTSCeO2D9M+6oqdTZbdAWFdimpTceBmTxElH2UCgYEAj52zdwxpTS0lcxVU09QO
Jwh2cXv2x2tXbZ9g1qwd30yiaAV2/FA51AzVC/NOBWlJbyEL0/51ybNwEY0ipGGb
KHgOt+Whb+06TcupXQxn3nE18Pwd1qYMvSC4pULHlQAfzsYkPifrVBNbwTTS4VW8
39YB2eZ31jOit5/0S405a2o=
-----END PRIVATE KEY-----
";

const OWN_CERT_B_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICMwMwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAuKBNs9+IoCoWOzEtIxchltvGQ8oCFNCIhXtlQG/v9OvS68QKicm4M+mbrA5H
qHsK6IvD3CAu74+x86jY9b7y0ZdZNElXaBWTkzQuaXlUL8lBJULXJF9zWlnJqN1m
aLtX8dMiBC2hYrqwtMB+yBqDhCP8RpRnJrk1fTRajGVGgDpujGtEWlK+bfkiNZ0a
DrBhFKXvCx0Rn3W+9LJsiryzlSMNQQuJrQCaDvnrUTee87taEpvz9qoMtNxveMdg
RivSFJwY96mn9JfSwt8v87ACaAbAvEyIbSD0sb91UHQHv3/gkn1lh1ZokAZhM0gC
KGxSGPK4BJ4fn02HCURg49h1wwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAJIkPFZzDu4KoIFR1rj8KunOu52JYtSvwr81
uk8PRkTDIfyAyTdbtzwBSsjVclhh9l5jZJhHcZcAZMbyivPXBJ9RPjx7SfLqenUH
8n8OsAXpuwbwBGKSdq6YmwmZigOWEWyC/56cSVg2ue5xOZVHchnPa6l0YH7EF84G
61Xz2/8hSknQ+9XCw2ILt6kO97BZkPtAb+gycGAYEnKBzOrDFUJzMizIB0Hy/wUU
m2r9pq+0lgqXLwiHtrmVhmbbKLENsKnNo19AMe/9xuNSNJ9jpProyTw6oNJ4rPw8
rFZ3E7YizlDU+EfhVrh2tQNGXvz+wai/IeRmDKpWYDxQjdi02TQ=
-----END CERTIFICATE-----
";

const OWN_CERT_KEY_B_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC4oE2z34igKhY7
MS0jFyGW28ZDygIU0IiFe2VAb+/069LrxAqJybgz6ZusDkeoewroi8PcIC7vj7Hz
qNj1vvLRl1k0SVdoFZOTNC5peVQvyUElQtckX3NaWcmo3WZou1fx0yIELaFiurC0
wH7IGoOEI/xGlGcmuTV9NFqMZUaAOm6Ma0RaUr5t+SI1nRoOsGEUpe8LHRGfdb70
smyKvLOVIw1BC4mtAJoO+etRN57zu1oSm/P2qgy03G94x2BGK9IUnBj3qaf0l9LC
3y/zsAJoBsC8TIhtIPSxv3VQdAe/f+CSfWWHVmiQBmEzSAIobFIY8rgEnh+fTYcJ
RGDj2HXDAgMBAAECggEAFjS9s81GhxEY1GzBQ4+0LAtqCNxCrNM6IGfrkTkFcP1u
RIozREhdXe0Smrqq9sI52Sd6Wr8KNikf27Eqyz/4v6nHAmlx2GSD9/gWPvxnWkoI
Cl3EN609WBglj6h1eVJTLRRaaos8dn4C4/KlLRc3S0zyumB+GaO8Ib+Kxokl1iU8
uv2Jlul1LjWf5zkik/OYmV6RmCXO7PBFoHyH54lTMV0dYeZ5rgdEJ0JC3tCkrSfG
+rrXesOVdGn4kiE1wywvdpVtjBKhcLcS6+QfuV4qiT/CBF78BI4LXpCX/6bIgCjS
Rz8lH0wInUGT+wcPvppHcBXiJOtuUS5qUkfqqfZ/9QKBgQDbVIsdw1Nctxq2I7v7
QNYeZ3K2JYJVeitr/HtmZhE9XWXbIEd/rFYn1FHafkNtg8MrX5o3SUe69kdW8MYI
aKxZ9Pg8+787X8Bwv9tgHCYZQwtqcCQZlYYhwPfHYdsj6c5FkpOkzAyEXpoaPIMD
uIIx8sv3N8ovuilcK8bGOb9EHQKBgQDXfmgtlxwWnz+GVRsEXXGqpx8WcrANwJru
Dh2U8UR4QfWViiRc/1osYvJvEeCsugS/I/e2CETW3icIIIpmUkEkNePupF5Awjo9
Ca/8KDcUy9r3EhrxQJnV/WYE3XCx2r/uCokbBQGiByoENDsamwsSewks49Xcncgg
pRICdwG7XwKBgQCA2mxYcfY5lAEHXHsFoxOoDRJhXCvz17BG4rAEepZKPOKoF5Cp
uy9qetwTxvYKEszIYIQTUuPnPOSweQd+zS/kMXzdJvE0Co7eLnjNP/xJ/w9n2rX6
qdOBZQKsihraQHPEf9ZpjM8VvRY/r6kwuGcUvRWDCa2o2G+QDM/ciPSLKQKBgGPl
gIvp6iZ+imdOmqiqXOAceyff4MdvSyMiPgpm0jPhd+Rr1rGZ2oaLFBHzOrE3xq2J
EfM74BWvhG6bDy2h4frUVKazYdIpd/AFxqRhTC+C1S4GIaFHLklqH9oPgYehfanv
DmINLxWatpqeT+vkhfx6NuWtdN3B8x1XCINGAfKHAoGAA/MXd33AqPfyRB9K/9Jn
Rf4+Ypn6Auxh5a7e927SKBZGVdtuMd3yzxgaU3HFBGKZdWAYbu6KMPPLk38SLSLd
5xRbr7QDtgEOBkulXlf++Mvv9FFZuTazhGMCMVBaFRR7bn3zomNqd7csctZ0CtAv
WSId85PMfyMOUHAhveYiR80=
-----END PRIVATE KEY-----
";

const OWN_CERT_C_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIC8jCCAdqgAwIBAgICRAQwDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPVUsg
VGVzdCBSb290IENBMB4XDTI2MTEyNDEwNDM1OFoXDTQ2MTExOTEwNDM1OFowFDES
MBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC
AQEAu3ipC5/F3Io5U9rfQQVL2ZAvzEZFKx8d5zjvLzSxIJ7VOMwXy264s7z/psbd
CUWLyzXO5HuuZL/QjTrlO/4fNqo2Ohpy88cO9XKLuh+ktz/jXpAH5oUfSSqTAKrz
hMH53TWEqRL2SSDybN55j2+Kvhq/E1OgFOGW8a1lGuCVDvWPB/EJl9ebgFLQz401
AvCiSU4Fr3Zx0Ec9dcoewyLazNFoFFOPW4Z/psXhkh79JQT354tRUxIfPIpjfMBC
323jyFP86RjjO54XRDaIgECqcKauP2dHEH7R/26xKfWty3K7LcFei930jUC88tzD
v1zNVgRyEmML57LQ+L9NS+UnLwIDAQABo0gwRjAJBgNVHRMEAjAAMA4GA1UdDwEB
/wQEAwIFoDATBgNVHSUEDDAKBggrBgEFBQcDATAUBgNVHREEDTALgglsb2NhbGhv
c3QwDQYJKoZIhvcNAQELBQADggEBAIVsmto0WxZO7zieH7KTK7M5b4uD8xJpCQta
cVjw6B3S6ypT/cBl7Vp87SA6+Ybp4FWN23xQ5H9ncOIou7B+qWfzRbo5nof50miB
oHALMe1Ld6CNySU5gTfzb8hK046Ic9kZB9xa90dcaFKDXVYib9N3+3bcvTFX5v8V
16PpsO/ZeRwtaQZQ/HbzY/nrO4h1Pv7HwHNkIBEFKc2JsHg0dD6if/Rwyy0/CZ/6
xa4K/1Hu+sgg+hxZNw2U7oXSjrUGPinbxqRYIiG2rcQZ4hFByxwF9s1Cqe3ZFD+v
vgpqm99mK5k6IhcciaAnzimkZ9Q48ZhRGntdkaX+34CfVgV0flE=
-----END CERTIFICATE-----
";

const OWN_CERT_KEY_C_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7eKkLn8XcijlT
2t9BBUvZkC/MRkUrHx3nOO8vNLEgntU4zBfLbrizvP+mxt0JRYvLNc7ke65kv9CN
OuU7/h82qjY6GnLzxw71cou6H6S3P+NekAfmhR9JKpMAqvOEwfndNYSpEvZJIPJs
3nmPb4q+Gr8TU6AU4ZbxrWUa4JUO9Y8H8QmX15uAUtDPjTUC8KJJTgWvdnHQRz11
yh7DItrM0WgUU49bhn+mxeGSHv0lBPfni1FTEh88imN8wELfbePIU/zpGOM7nhdE
NoiAQKpwpq4/Z0cQftH/brEp9a3LcrstwV6L3fSNQLzy3MO/XM1WBHISYwvnstD4
v01L5ScvAgMBAAECggEAB81YP7cZDXolM6O2yeZ2Byp0isxb4ZUMcgyRC8ZmHsTt
e80mql1Dy5swipjZJyMhU8Y8A49QLTo8bDxIwQvs8aH42scyBIpCyZ1ISmk5ujSq
+ksFQSdGK43di1gSBXLrOrUY/c5fuKBp5nUF2x3ZyNqlHCFNVsEivpEoVYuGOJaW
ai/vVSvmVzFeIzIW8Y0SjOymkGP1+WeyJqsVo0c5qJvKMOBgAQpf9IjYlPlF2+Vr
fi/7nNmwF/bFQ+vyjxMSJfBvLaZWeX+aW+p4WWHpbkS1VYJZJTn0mWQesNGr0ba/
zbbGPKP+QBs2IZvLYquWOOCPGT29KIcDIOYLXemJNQKBgQDk5yCd4OxW60CCs/J2
FeAhU6k675aZWwVdIEpiunfmtFmlwsu/XR1GiUgmeHRPYPd/f2PPPyuUTIcXy1od
MGdLIXlaLYuaNaIUr76+VFV1MWY8ZALzpHB10Zpzgmhs6X6oSW6T6SbPVaN8dUlt
+fCLodkWmcREW0evVNUyV2Q5PQKBgQDRqfS+BMzPQAQN8wlAZB929sBLMQTWr/M3
oqz+H5ULG0nVfzvMS1b3zEZj4BkSjeq0v34EjqPEdXIrGxxsQ3OLpsCgMMezYX1Q
Yx087YZrzx/RtqEJvGPJugibPMzgdBXQfX5kwoMQXwnfCPZ/Wp020c1oKS8YziaN
ihZJs2vw2wKBgQDQe/8GLTW1mQGhyhodGaGRWSy65DtrpC6HeoCl2aaZd0xroLeI
rVubwi/38iAlqHDkLHgQ7D1aDjXBI1MJYOvDz1JDI1aSdyUP6F435oILgpnWiVTy
6qQPe4BMkstf32+gAXn4uBPEJgEIu57MzygbVadvYVAU3nq1I/QmrNg5FQKBgQCY
cY2c99p+uln4VoSch/AEzIamZT7SZl5eTm6f2xDAYZf+nqM4+HKEe8eWaONyBTPp
Ne6Hm7rhZk+bnfu9kBGcMaOPFcit2a2G3HnuyflZu+Cz16khbhPUIeqODNgePul5
jTVwR6mKJsADpf2sPZNfv44tNPykeYe4k/V+ovFRzwKBgD4/DQEiRAwKi8zrAJk3
lZiPavn80Q3P2tX4SwUM5d7HkQ4H/OZuAV2axTGK/dF9/F9AaE+IlsDX6kRMWh9R
7T8fJTV8BqLRyv9e+FSVhQKu5Yl1M3yt8ToXyJNMxIUpEr+/dhW86LQ5ZKDJR7yV
6X4lp621nFoLqzNEB9kNaZYB
-----END PRIVATE KEY-----
";

#[cfg(unix)]
struct ChildGuard {
    child: std::process::Child,
    temp_dir: PathBuf,
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

#[cfg(unix)]
fn parse_certified_key_from_pem(cert_pem: &str, key_pem: &str) -> Arc<rustls::sign::CertifiedKey> {
    use rustls::pki_types::pem::PemObject as _;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    Arc::new(rustls::sign::CertifiedKey::new(certs, signing))
}

#[cfg(unix)]
#[derive(Debug)]
struct DynamicSniResolver(Arc<std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>>);

#[cfg(unix)]
impl rustls::server::ResolvesServerCert for DynamicSniResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(
            &self
                .0
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ))
    }
}

#[cfg(unix)]
async fn spawn_dynamic_fallback_server(
    cert_pem: &str,
    key_pem: &str,
    initial_enabled: bool,
) -> Result<
    (
        std::net::SocketAddr,
        tokio::sync::watch::Sender<bool>,
        Arc<std::sync::RwLock<Arc<rustls::sign::CertifiedKey>>>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ),
    TestError,
> {
    let active_key = Arc::new(std::sync::RwLock::new(parse_certified_key_from_pem(
        cert_pem, key_pem,
    )));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DynamicSniResolver(Arc::clone(&active_key))));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (enabled_tx, enabled_rx) = tokio::sync::watch::channel(initial_enabled);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    if !*enabled_rx.borrow() {
                        drop(tcp);
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    conns.spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let _ = tls.flush().await;
                            let mut buf = [0_u8; 512];
                            let _ = tokio::time::timeout(
                                Duration::from_millis(400),
                                tls.read(&mut buf),
                            )
                            .await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    Ok((addr, enabled_tx, active_key, stop_tx, task))
}

#[cfg(unix)]
fn alloc_free_loopback_addr() -> Result<std::net::SocketAddr, TestError> {
    // Child processes bind their own sockets. Prevent parallel tests in this
    // binary (including the two ports of the same child) picking the same
    // released address before the child gets scheduled.
    static ASSIGNED: std::sync::LazyLock<Mutex<std::collections::HashSet<std::net::SocketAddr>>> =
        std::sync::LazyLock::new(Mutex::default);
    // Do not hand off an ephemeral port: an unrelated outbound TCP connect
    // (or a mock listener binding :0) can consume it after the probe closes.
    // Use the unprivileged range below the ephemeral pool on our CI hosts.
    use rand::Rng as _;
    for _ in 0..128 {
        let port = rand::thread_rng().gen_range(12_000..30_000);
        let probe = match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
            Ok(probe) => probe,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        };
        let addr = probe.local_addr()?;
        if ASSIGNED.lock().unwrap().insert(addr) {
            return Ok(addr);
        }
    }
    Err(TestError(
        "could not allocate distinct child listener ports".into(),
    ))
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn own_cert_server_toml(
    listen_addr: std::net::SocketAddr,
    obs_addr: std::net::SocketAddr,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    stealth_key_path: &std::path::Path,
    fallback_ca_path: &std::path::Path,
    fb_addr: std::net::SocketAddr,
    short_id_hex: &str,
    auth_skew_seconds: u64,
    ttl_seconds: Option<u64>,
) -> String {
    let ttl_line = ttl_seconds
        .map(|s| format!("fallback_verification_ttl_seconds = {s}\n"))
        .unwrap_or_default();
    format!(
        r#"listen = "{listen_addr}"
observability_listen = "{obs_addr}"
cert_path = "{}"
key_path = "{}"
auth_skew_seconds = {auth_skew_seconds}

[limits]
handshake_timeout_seconds = 5

[stealth]
mode = "own_cert"
private_key_path = "{}"
fallback_dest = "{fb_addr}"
fallback_sni = "localhost"
server_names = ["localhost"]
fallback_ca_cert_path = "{}"
{ttl_line}
[[credentials]]
key_id = "sighup-own-cert-key"
secret = "sighup-test-secret-0123456789abcdef"
short_id = "{short_id_hex}"
status = "active"
"#,
        cert_path.display(),
        key_path.display(),
        stealth_key_path.display(),
        fallback_ca_path.display(),
    )
}

#[cfg(unix)]
async fn fetch_obs_status(addr: std::net::SocketAddr, path: &str) -> Result<String, TestError> {
    let mut conn = TcpStream::connect(addr).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    conn.write_all(req.as_bytes()).await?;
    let mut resp = String::new();
    conn.read_to_string(&mut resp).await?;
    Ok(resp)
}

#[cfg(unix)]
async fn wait_obs_ready_status(
    obs_addr: std::net::SocketAddr,
    expected_prefix: &str,
    log_rx: &std::sync::mpsc::Receiver<String>,
    timeout: Duration,
) -> Result<(), TestError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_event = None;
    let mut last_status = None;
    loop {
        loop {
            match log_rx.try_recv() {
                Ok(line) => last_event = Some(line),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err(TestError(format!(
                        "server stderr closed before /readyz {expected_prefix} on {obs_addr}; last status={last_status:?}, server event={last_event:?}"
                    )));
                }
            }
        }
        if let Ok(Ok(resp)) =
            tokio::time::timeout_at(deadline, fetch_obs_status(obs_addr, "/readyz")).await
        {
            if resp.starts_with(expected_prefix) {
                return Ok(());
            }
            last_status = resp.lines().next().map(str::to_owned);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(TestError(format!(
                "timed out waiting for /readyz {expected_prefix} on {obs_addr}; last status={last_status:?}, server event={last_event:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(unix)]
async fn wait_metrics_contains(
    obs_addr: std::net::SocketAddr,
    needle: &str,
    log_rx: &std::sync::mpsc::Receiver<String>,
    timeout: Duration,
) -> Result<String, TestError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        while log_rx.try_recv().is_ok() {}
        if let Ok(body) = tokio::time::timeout_at(deadline, fetch_metrics(obs_addr)).await? {
            if body.contains(needle) {
                return Ok(body);
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(TestError(format!(
                "timed out waiting for metric substring {needle:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_rejects_different_cert_der_with_same_spki_on_startup_and_sighup()
-> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use uk_stealth::{
        CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
        StealthPrivateKey, connect_stealth_tls, extract_cert_spki_sha256,
    };

    let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
    let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
    let a2_der = CertificateDer::from_pem_slice(OWN_CERT_A2_PEM.as_bytes()).unwrap();
    let b_der = CertificateDer::from_pem_slice(OWN_CERT_B_PEM.as_bytes()).unwrap();

    assert_ne!(
        CertSha256::from_cert_der(a1_der.as_ref()),
        CertSha256::from_cert_der(a2_der.as_ref())
    );
    assert_eq!(
        extract_cert_spki_sha256(a1_der.as_ref()),
        extract_cert_spki_sha256(a2_der.as_ref())
    );
    assert_ne!(
        extract_cert_spki_sha256(b_der.as_ref()),
        extract_cert_spki_sha256(a1_der.as_ref())
    );

    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-own-cert-2a-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    let (fb_addr, _fb_en_tx, _fb_key, fb_stop_tx, fb_task) =
        spawn_dynamic_fallback_server(OWN_CERT_A1_PEM, OWN_CERT_KEY_A_PEM, true).await?;

    let stealth_key_path = temp_dir.join("stealth.key");
    let cert_path = temp_dir.join("uk.crt");
    let key_path = temp_dir.join("uk.key");
    let ca_path = temp_dir.join("ca.crt");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key = priv_key.public_key().unwrap();
    let short_id = ShortId([0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    write_restricted(&stealth_key_path, &priv_key.to_hex());
    write_restricted(&ca_path, OWN_CERT_TEST_CA_PEM);

    // 1. Startup with A2/KEY_A against fallback A1/KEY_A must exit non-zero.
    write_restricted(&cert_path, OWN_CERT_A2_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    let listen_fail = alloc_free_loopback_addr()?;
    let obs_fail = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_fail,
            obs_fail,
            &cert_path,
            &key_path,
            &stealth_key_path,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            None,
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut fail_child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let fail_logs = spawn_stderr_forwarder(fail_child.stderr.take().expect("stderr piped"));
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = fail_child.try_wait()? {
            break status;
        }
        if tokio::time::Instant::now() >= wait_deadline {
            let _ = fail_child.kill();
            let _ = fail_child.wait();
            return Err(TestError(
                "conflicting own_cert server did not exit on startup".to_owned(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        !status.success(),
        "own_cert startup with same-SPKI A2 must exit non-zero"
    );
    assert!(
        fail_logs
            .into_iter()
            .any(|line| line.contains("shares public key")),
        "startup must reject the conflicting identity, not fail for an unrelated reason"
    );

    // 2. Startup with distinct B/KEY_B succeeds; SIGHUP into A2/KEY_A is rejected.
    write_restricted(&cert_path, OWN_CERT_B_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_B_PEM);
    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_addr,
            obs_addr,
            &cert_path,
            &key_path,
            &stealth_key_path,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            None,
        ),
    );

    let mut child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let _guard = ChildGuard {
        child,
        temp_dir: temp_dir.clone(),
    };

    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 200 OK",
        &log_rx,
        Duration::from_secs(15),
    )
    .await?;

    let pin_b = CertSha256::from_cert_der(b_der.as_ref());
    let client_cfg = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_b],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der]),
        },
        unix_now: None,
    };

    let s1 = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_cfg)
        .await
        .map_err(|e| TestError(format!("pre-reload own_cert B failed: {e}")))?;
    drop(s1);

    write_restricted(&cert_path, OWN_CERT_A2_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(kill_status.success());

    let body = wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_failures_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    assert!(
        body.contains("uncrowned_king_server_stealth_own_cert_spki_conflicts_total 0"),
        "{body}"
    );
    let ready_resp = fetch_obs_status(obs_addr, "/readyz").await?;
    assert!(ready_resp.starts_with("HTTP/1.1 200 OK"), "{ready_resp}");

    let s2 = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_cfg)
        .await
        .map_err(|e| TestError(format!("post-rejected-reload own_cert B failed: {e}")))?;
    drop(s2);

    let _ = fb_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_live_spki_conflict_on_sighup_and_reprobe_revokes_readiness_and_admission()
-> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use uk_stealth::{
        CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig, StealthError,
        StealthPrivateKey, connect_stealth_tls,
    };

    let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
    let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
    let cert_c_der = CertificateDer::from_pem_slice(OWN_CERT_C_PEM.as_bytes()).unwrap();
    let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());
    let pin_c = CertSha256::from_cert_der(cert_c_der.as_ref());

    // Part A: Live VerifiedDistinct -> SIGHUP detects out-of-band fallback collision ->
    // immediately revokes /readyz (503) & admission -> recovers via SIGHUP to distinct C/KEY_C.
    let temp_dir_a: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-own-cert-2c-a-{}", std::process::id()));
    if temp_dir_a.exists() {
        fs::remove_dir_all(&temp_dir_a).unwrap();
    }
    fs::create_dir_all(&temp_dir_a).unwrap();

    let (fb_addr_a, _fb_en_a, fb_key_a, fb_stop_a, fb_task_a) =
        spawn_dynamic_fallback_server(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await?;

    let stealth_key_a = temp_dir_a.join("stealth.key");
    let cert_path_a = temp_dir_a.join("uk.crt");
    let key_path_a = temp_dir_a.join("uk.key");
    let ca_path_a = temp_dir_a.join("ca.crt");
    let config_path_a = temp_dir_a.join("server.toml");
    let priv_key_a = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key_a = priv_key_a.public_key().unwrap();
    let short_id_a = ShortId([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38]);
    write_restricted(&stealth_key_a, &priv_key_a.to_hex());
    write_restricted(&cert_path_a, OWN_CERT_A1_PEM);
    write_restricted(&key_path_a, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path_a, OWN_CERT_TEST_CA_PEM);

    let listen_a = alloc_free_loopback_addr()?;
    let obs_a = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path_a,
        &own_cert_server_toml(
            listen_a,
            obs_a,
            &cert_path_a,
            &key_path_a,
            &stealth_key_a,
            &ca_path_a,
            fb_addr_a,
            &short_id_a.to_hex(),
            30,
            None,
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child_a = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path_a)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid_a = child_a.id();
    let stderr_a = child_a.stderr.take().expect("stderr piped");
    let log_rx_a = spawn_stderr_forwarder(stderr_a);
    let guard_a = ChildGuard {
        child: child_a,
        temp_dir: temp_dir_a,
    };

    wait_obs_ready_status(obs_a, "HTTP/1.1 200 OK", &log_rx_a, Duration::from_secs(15)).await?;

    let client_a1 = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key_a,
        short_id: short_id_a.clone(),
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der.clone()]),
        },
        unix_now: None,
    };
    let s_ok = connect_stealth_tls(TcpStream::connect(listen_a).await?, &client_a1)
        .await
        .map_err(|e| TestError(format!("pre-conflict own_cert A1 failed: {e}")))?;
    drop(s_ok);

    // Out-of-band fallback rotation to A2/KEY_A (shares SPKI with active UK A1).
    *fb_key_a
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_A2_PEM, OWN_CERT_KEY_A_PEM);

    write_restricted(
        &config_path_a,
        &own_cert_server_toml(
            listen_a,
            obs_a,
            &cert_path_a,
            &key_path_a,
            &stealth_key_a,
            &ca_path_a,
            fb_addr_a,
            &short_id_a.to_hex(),
            45,
            None,
        ),
    );
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid_a.to_string())
        .status()?;
    assert!(kill_status.success());

    let conflict_metrics = wait_metrics_contains(
        obs_a,
        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1",
        &log_rx_a,
        Duration::from_secs(10),
    )
    .await?;
    assert!(
        conflict_metrics.contains("uncrowned_king_server_config_reload_failures_total 1"),
        "{conflict_metrics}"
    );
    let ready_503 = fetch_obs_status(obs_a, "/readyz").await?;
    assert!(
        ready_503.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{ready_503}"
    );

    // Live stealth admission must be blocked with zero bytes forwarded to fallback_dest.
    let blocked_err = connect_stealth_tls(TcpStream::connect(listen_a).await?, &client_a1)
        .await
        .err()
        .expect("conflicted live own_cert server must block admission");
    assert!(
        !matches!(blocked_err, StealthError::FallbackDetected),
        "conflicted own_cert must fail closed with 0 bytes forwarded, NOT FallbackDetected: {blocked_err}"
    );
    let after_blocked_metrics = wait_metrics_contains(
        obs_a,
        "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1",
        &log_rx_a,
        Duration::from_secs(5),
    )
    .await?;
    assert!(
        after_blocked_metrics.contains("uncrowned_king_server_stealth_fallback_total 0"),
        "{after_blocked_metrics}"
    );
    assert!(
        after_blocked_metrics.contains("uncrowned_king_server_authenticated_sessions_total 0"),
        "{after_blocked_metrics}"
    );

    // Attempting SIGHUP recovery to C/KEY_C while fallback_dest STILL holds
    // quarantined prior UK key A2/KEY_A must be REJECTED so overlapping [A1, C]
    // rotation clients cannot be diverted to A2.
    write_restricted(&cert_path_a, OWN_CERT_C_PEM);
    write_restricted(&key_path_a, OWN_CERT_KEY_C_PEM);
    let kill_blocked = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid_a.to_string())
        .status()?;
    assert!(kill_blocked.success());
    wait_metrics_contains(
        obs_a,
        "uncrowned_king_server_config_reload_failures_total 2",
        &log_rx_a,
        Duration::from_secs(10),
    )
    .await?;
    let ready_still_503 = fetch_obs_status(obs_a, "/readyz").await?;
    assert!(
        ready_still_503.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{ready_still_503}"
    );

    // Replace fallback_dest off quarantined key A onto independent B/KEY_B,
    // then retry SIGHUP to C/KEY_C -> /readyz = 200 OK & admission resumes.
    *fb_key_a
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM);
    let kill_status = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid_a.to_string())
        .status()?;
    assert!(kill_status.success());

    wait_metrics_contains(
        obs_a,
        "uncrowned_king_server_config_reload_successes_total 1",
        &log_rx_a,
        Duration::from_secs(10),
    )
    .await?;
    wait_obs_ready_status(obs_a, "HTTP/1.1 200 OK", &log_rx_a, Duration::from_secs(5)).await?;

    let client_c = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key_a,
        short_id: short_id_a,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_c],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der.clone()]),
        },
        unix_now: None,
    };
    let s_recovered = connect_stealth_tls(TcpStream::connect(listen_a).await?, &client_c)
        .await
        .map_err(|e| TestError(format!("post-recovery own_cert C failed: {e}")))?;
    drop(s_recovered);

    drop(guard_a);
    let _ = fb_stop_a.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task_a).await;

    // Part B: Unknown -> Conflicted via real binary background reprobe (5s retry backoff).
    let temp_dir_b: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-own-cert-2c-b-{}", std::process::id()));
    if temp_dir_b.exists() {
        fs::remove_dir_all(&temp_dir_b).unwrap();
    }
    fs::create_dir_all(&temp_dir_b).unwrap();

    let (fb_addr_b, fb_en_b, _fb_key_b, fb_stop_b, fb_task_b) =
        spawn_dynamic_fallback_server(OWN_CERT_A2_PEM, OWN_CERT_KEY_A_PEM, false).await?;

    let stealth_key_b = temp_dir_b.join("stealth.key");
    let cert_path_b = temp_dir_b.join("uk.crt");
    let key_path_b = temp_dir_b.join("uk.key");
    let ca_path_b = temp_dir_b.join("ca.crt");
    let config_path_b = temp_dir_b.join("server.toml");
    let priv_key_b = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key_b = priv_key_b.public_key().unwrap();
    let short_id_b = ShortId([0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48]);
    write_restricted(&stealth_key_b, &priv_key_b.to_hex());
    write_restricted(&cert_path_b, OWN_CERT_A1_PEM);
    write_restricted(&key_path_b, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path_b, OWN_CERT_TEST_CA_PEM);

    let listen_b = alloc_free_loopback_addr()?;
    let obs_b = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path_b,
        &own_cert_server_toml(
            listen_b,
            obs_b,
            &cert_path_b,
            &key_path_b,
            &stealth_key_b,
            &ca_path_b,
            fb_addr_b,
            &short_id_b.to_hex(),
            30,
            None,
        ),
    );

    let mut child_b = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path_b)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let stderr_b = child_b.stderr.take().expect("stderr piped");
    let log_rx_b = spawn_stderr_forwarder(stderr_b);
    let _guard_b = ChildGuard {
        child: child_b,
        temp_dir: temp_dir_b,
    };

    wait_obs_ready_status(
        obs_b,
        "HTTP/1.1 503 Service Unavailable",
        &log_rx_b,
        Duration::from_secs(10),
    )
    .await?;

    // Activate colliding fallback A2 -> 5s background reprobe detects conflict.
    fb_en_b.send(true).unwrap();
    wait_metrics_contains(
        obs_b,
        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1",
        &log_rx_b,
        Duration::from_secs(12),
    )
    .await?;
    let ready_b = fetch_obs_status(obs_b, "/readyz").await?;
    assert!(
        ready_b.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{ready_b}"
    );

    let client_b = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key_b,
        short_id: short_id_b,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der]),
        },
        unix_now: None,
    };
    let err_b = connect_stealth_tls(TcpStream::connect(listen_b).await?, &client_b)
        .await
        .err()
        .expect("background-reprobe-conflicted own_cert server must block admission");
    assert!(
        !matches!(err_b, StealthError::FallbackDetected),
        "conflicted own_cert must close with 0 bytes forwarded, got {err_b}"
    );
    let metrics_b = wait_metrics_contains(
        obs_b,
        "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1",
        &log_rx_b,
        Duration::from_secs(5),
    )
    .await?;
    assert!(
        metrics_b.contains("uncrowned_king_server_stealth_fallback_total 0"),
        "{metrics_b}"
    );

    let _ = fb_stop_b.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task_b).await;
    Ok(())
}

#[cfg(unix)]
struct PidTempGuard {
    pid: Option<u32>,
    temp_dir: PathBuf,
}

#[cfg(unix)]
impl Drop for PidTempGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_sighup_stalled_probe_exits_promptly_on_sigterm() -> Result<(), TestError> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use uk_stealth::{ShortId, StealthPrivateKey};

    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-sigterm-e2e-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    let certified = parse_certified_key_from_pem(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DynamicSniResolver(Arc::new(
            std::sync::RwLock::new(certified),
        ))));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));

    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let hold_probe = Arc::new(AtomicBool::new(false));
    let (probe_held_tx, mut probe_held_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    let fb_task = tokio::spawn({
        let hold_probe = Arc::clone(&hold_probe);
        let mut stop_rx_loop = stop_rx.clone();
        async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    res = fb_listener.accept() => {
                        let Ok((mut tcp, _)) = res else { break };
                        if hold_probe.load(Ordering::SeqCst) {
                            let probe_held_tx = probe_held_tx.clone();
                            let mut conn_stop_rx = stop_rx.clone();
                            conns.spawn(async move {
                                let mut hdr = [0_u8; 5];
                                if tokio::time::timeout(
                                    Duration::from_secs(5),
                                    tcp.read_exact(&mut hdr),
                                )
                                .await
                                .is_ok_and(|r| r.is_ok())
                                {
                                    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                                    let mut body = vec![0_u8; len];
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        tcp.read_exact(&mut body),
                                    )
                                    .await;
                                    let _ = probe_held_tx.send(());
                                }
                                while !*conn_stop_rx.borrow() {
                                    if conn_stop_rx.changed().await.is_err() {
                                        break;
                                    }
                                }
                            });
                        } else {
                            let acceptor = acceptor.clone();
                            conns.spawn(async move {
                                if let Ok(mut tls) = acceptor.accept(tcp).await {
                                    let _ = tls.flush().await;
                                    let mut buf = [0_u8; 512];
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(400),
                                        tls.read(&mut buf),
                                    )
                                    .await;
                                    let _ = tls.shutdown().await;
                                }
                            });
                        }
                    }
                    _ = stop_rx_loop.changed() => {
                        if *stop_rx_loop.borrow() {
                            break;
                        }
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        }
    });

    let stealth_key_path = temp_dir.join("stealth.key");
    let cert_path = temp_dir.join("uk.crt");
    let key_path = temp_dir.join("uk.key");
    let ca_path = temp_dir.join("ca.crt");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let short_id = ShortId([0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58]);
    write_restricted(&stealth_key_path, &priv_key.to_hex());
    write_restricted(&cert_path, OWN_CERT_A1_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path, OWN_CERT_TEST_CA_PEM);

    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_addr,
            obs_addr,
            &cert_path,
            &key_path,
            &stealth_key_path,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            None,
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    let mut guard = PidTempGuard {
        pid: Some(pid),
        temp_dir,
    };
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);

    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 200 OK",
        &log_rx,
        Duration::from_secs(15),
    )
    .await?;

    // Switch decoy to hold SIGHUP probe sockets open after reading ClientHello.
    hold_probe.store(true, Ordering::SeqCst);

    let hup_status = std::process::Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()?;
    assert!(hup_status.success(), "failed to send SIGHUP to uk-server");

    // Deterministically wait until the decoy receives the SIGHUP probe ClientHello.
    let held = tokio::time::timeout(Duration::from_secs(5), probe_held_rx.recv())
        .await
        .map_err(|_| TestError("timed out waiting for SIGHUP probe to reach decoy".to_owned()))?;
    assert!(held.is_some(), "decoy probe channel closed unexpectedly");

    // Send SIGTERM while the decoy is still holding the probe socket open.
    let term_started = tokio::time::Instant::now();
    let term_status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    assert!(term_status.success(), "failed to send SIGTERM to uk-server");

    let mut wait_handle = tokio::task::spawn_blocking(move || child.wait());
    let wait_outcome = tokio::time::timeout(Duration::from_secs(2), &mut wait_handle).await;
    let status = if let Ok(join_res) = wait_outcome {
        guard.pid = None;
        join_res.map_err(|e| TestError(format!("wait task failed: {e}")))??
    } else {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
        let _ = wait_handle.await;
        guard.pid = None;
        return Err(TestError(format!(
            "uk-server did not exit within 2s on mid-probe SIGTERM (elapsed={:?})",
            term_started.elapsed()
        )));
    };
    let elapsed = term_started.elapsed();
    assert!(
        status.success(),
        "uk-server exited with non-zero status on mid-probe SIGTERM: {status:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "mid-probe SIGTERM took {elapsed:?} (expected < 2s)"
    );

    // Release the held decoy only after uk-server has already exited cleanly.
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_true_conflict_zero_leak_and_intra_gen_latch_until_sighup_rotation()
-> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use uk_stealth::{
        CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
        StealthPrivateKey, connect_stealth_tls,
    };

    let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
    let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
    let cert_c_der = CertificateDer::from_pem_slice(OWN_CERT_C_PEM.as_bytes()).unwrap();
    let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());
    let pin_c = CertSha256::from_cert_der(cert_c_der.as_ref());

    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-own-cert-r1-r4-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    // Custom fallback server tracking forwarded connection/byte count once armed.
    let fb_key = Arc::new(std::sync::RwLock::new(parse_certified_key_from_pem(
        OWN_CERT_B_PEM,
        OWN_CERT_KEY_B_PEM,
    )));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut fb_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DynamicSniResolver(Arc::clone(&fb_key))));
    fb_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let fb_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(fb_tls));
    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let armed_for_recovery_check = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (recovery_handshakes_tx, mut recovery_handshakes_rx) = tokio::sync::watch::channel(0_usize);
    let recovery_handshakes = Arc::new(AtomicUsize::new(0));
    let leaked_app_bytes = Arc::new(AtomicUsize::new(0));
    let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();

    let fb_task = tokio::spawn({
        let armed = Arc::clone(&armed_for_recovery_check);
        let recovery_handshakes = Arc::clone(&recovery_handshakes);
        let recovery_handshakes_tx = recovery_handshakes_tx.clone();
        let leaked_app_bytes = Arc::clone(&leaked_app_bytes);
        async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    res = fb_listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let acc = fb_acceptor.clone();
                        let armed = Arc::clone(&armed);
                        let recovery_handshakes = Arc::clone(&recovery_handshakes);
                        let recovery_handshakes_tx = recovery_handshakes_tx.clone();
                        let leaked_app_bytes = Arc::clone(&leaked_app_bytes);
                        conns.spawn(async move {
                            let is_armed = armed.load(Ordering::Acquire);
                            if let Ok(mut tls) = acc.accept(tcp).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 512];
                                if let Ok(Ok(n)) = tokio::time::timeout(
                                    Duration::from_millis(300),
                                    tls.read(&mut buf),
                                )
                                .await
                                {
                                    if is_armed {
                                        leaked_app_bytes.fetch_add(n, Ordering::SeqCst);
                                    }
                                }
                                let _ = tls.shutdown().await;
                                if is_armed {
                                    let count =
                                        recovery_handshakes.fetch_add(1, Ordering::SeqCst) + 1;
                                    let _ = recovery_handshakes_tx.send(count);
                                }
                            }
                        });
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        }
    });

    let stealth_key = temp_dir.join("stealth.key");
    let cert_path = temp_dir.join("uk.crt");
    let key_path = temp_dir.join("uk.key");
    let ca_path = temp_dir.join("ca.crt");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key = priv_key.public_key().unwrap();
    let short_id = ShortId([0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68]);
    write_restricted(&stealth_key, &priv_key.to_hex());
    write_restricted(&cert_path, OWN_CERT_A1_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path, OWN_CERT_TEST_CA_PEM);

    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_addr,
            obs_addr,
            &cert_path,
            &key_path,
            &stealth_key,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            Some(5),
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let _guard = ChildGuard { child, temp_dir };

    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 200 OK",
        &log_rx,
        Duration::from_secs(15),
    )
    .await?;

    // Rotate fallback to exact same leaf cert A1 + KEY_A (true conflict matching client's pin_a1!).
    *fb_key
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_A1_PEM, OWN_CERT_KEY_A_PEM);

    // Wait for TTL=5s background reprobe (runs at ~(5/3)=1.67s) to detect live conflict.
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    let ready_503 = fetch_obs_status(obs_addr, "/readyz").await?;
    assert!(
        ready_503.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{ready_503}"
    );

    // Rotate fallback BACK to distinct B/KEY_B, wait deterministically for an
    // actual background recovery probe (5s FLIGHT_PROBE_RETRY_BASE backoff on
    // Conflicted) to complete a full TLS 1.3 handshake against B/KEY_B, and
    // assert that the intra-generation Conflicted latch stays 503 with zero
    // client fallback forwarding / application bytes leaked.
    *fb_key
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM);
    let handshakes_before_recovery = *recovery_handshakes_rx.borrow();
    armed_for_recovery_check.store(true, Ordering::Release);

    tokio::time::timeout(
        Duration::from_secs(12),
        recovery_handshakes_rx.wait_for(|&count| count > handshakes_before_recovery),
    )
    .await
    .map_err(|_| {
        TestError(
            "expected Conflicted background recovery probe (5s backoff) to complete TLS 1.3 handshake against recovered B/KEY_B"
                .to_owned(),
        )
    })?
    .map_err(|_| TestError("recovery handshake watch channel closed".to_owned()))?;

    let ready_latched = fetch_obs_status(obs_addr, "/readyz").await?;
    assert!(
        ready_latched.starts_with("HTTP/1.1 503 Service Unavailable"),
        "intra-generation Conflicted latch must survive background recovery probe: {ready_latched}"
    );

    let client_a1 = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id: short_id.clone(),
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der.clone()]),
        },
        unix_now: None,
    };
    for idx in 1..=2 {
        let err = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_a1)
            .await
            .err()
            .expect("latched Conflicted own_cert must block client");
        assert!(
            !matches!(err, uk_stealth::StealthError::FallbackDetected),
            "attempt {idx} leaked to fallback: {err}"
        );
        let expected =
            format!("uncrowned_king_server_stealth_own_cert_blocked_connections_total {idx}");
        let body =
            wait_metrics_contains(obs_addr, &expected, &log_rx, Duration::from_secs(5)).await?;
        assert!(
            body.contains("uncrowned_king_server_stealth_fallback_total 0"),
            "{body}"
        );
        let ready_still_503 = fetch_obs_status(obs_addr, "/readyz").await?;
        assert!(
            ready_still_503.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{ready_still_503}"
        );
    }
    assert!(
        recovery_handshakes.load(Ordering::SeqCst) > handshakes_before_recovery,
        "at least one background recovery probe must have completed against recovered B/KEY_B"
    );
    assert_eq!(
        leaked_app_bytes.load(Ordering::SeqCst),
        0,
        "zero client application bytes may reach fallback while Conflicted latch is active"
    );

    // Same-key SIGHUP reload on conflicted generation must be rejected.
    let kill_same = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(kill_same.success());
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_failures_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;

    // Key rotation SIGHUP to distinct C/KEY_C installs new generation and restores /readyz = 200 OK.
    armed_for_recovery_check.store(false, Ordering::Release);
    write_restricted(&cert_path, OWN_CERT_C_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_C_PEM);
    let kill_rot = std::process::Command::new("kill")
        .arg("-HUP")
        .arg(pid.to_string())
        .status()?;
    assert!(kill_rot.success());
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_successes_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    wait_obs_ready_status(obs_addr, "HTTP/1.1 200 OK", &log_rx, Duration::from_secs(5)).await?;

    let client_c = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_c],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der]),
        },
        unix_now: None,
    };
    let s_ok = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_c)
        .await
        .map_err(|e| TestError(format!("post-rotation own_cert C failed: {e}")))?;
    drop(s_ok);

    let _ = fb_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_ttl_expiry_downgrades_to_unknown_readyz_503_and_zero_forwarding()
-> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use uk_stealth::{
        CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig,
        StealthPrivateKey, connect_stealth_tls,
    };

    let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
    let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
    let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());

    let temp_dir: PathBuf =
        std::env::temp_dir().join(format!("uk-sighup-own-cert-ttl-{}", std::process::id()));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    let (fb_addr, fb_en, _fb_key, fb_stop_tx, fb_task) =
        spawn_dynamic_fallback_server(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM, true).await?;

    let stealth_key = temp_dir.join("stealth.key");
    let cert_path = temp_dir.join("uk.crt");
    let key_path = temp_dir.join("uk.key");
    let ca_path = temp_dir.join("ca.crt");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key = priv_key.public_key().unwrap();
    let short_id = ShortId([0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78]);
    write_restricted(&stealth_key, &priv_key.to_hex());
    write_restricted(&cert_path, OWN_CERT_A1_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path, OWN_CERT_TEST_CA_PEM);

    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_addr,
            obs_addr,
            &cert_path,
            &key_path,
            &stealth_key,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            Some(5),
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let _guard = ChildGuard { child, temp_dir };

    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 200 OK",
        &log_rx,
        Duration::from_secs(15),
    )
    .await?;

    // Disable fallback server: evidence stays valid until 5s TTL expires, then background
    // loop clamps sleep to remaining TTL and downgrades to Unknown -> /readyz = 503.
    fb_en.send(false).unwrap();
    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 503 Service Unavailable",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;

    let client_a1 = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id: short_id.clone(),
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der]),
        },
        unix_now: None,
    };
    let err = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_a1)
        .await
        .err()
        .expect("expired own_cert must block admission");
    assert!(!matches!(err, uk_stealth::StealthError::FallbackDetected));
    let body = wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_stealth_own_cert_blocked_connections_total 1",
        &log_rx,
        Duration::from_secs(5),
    )
    .await?;
    assert!(
        body.contains("uncrowned_king_server_stealth_fallback_total 0"),
        "{body}"
    );

    let _ = fb_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
async fn own_cert_quarantined_prior_uk_key_prevents_overlapping_pin_recovery_until_fallback_replaced()
-> Result<(), TestError> {
    use rustls::pki_types::pem::PemObject as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use uk_stealth::{
        CertSha256, CertVerifyMode, FingerprintProfile, ShortId, StealthClientConfig, StealthError,
        StealthPrivateKey, connect_stealth_tls,
    };

    struct WireCountingStream {
        inner: TcpStream,
        armed: Arc<AtomicBool>,
        wire_bytes: Arc<AtomicUsize>,
    }

    impl tokio::io::AsyncRead for WireCountingStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(res, std::task::Poll::Ready(Ok(()))) && self.armed.load(Ordering::Acquire) {
                let delta = buf.filled().len().saturating_sub(before);
                if delta > 0 {
                    self.wire_bytes.fetch_add(delta, Ordering::SeqCst);
                }
            }
            res
        }
    }

    impl tokio::io::AsyncWrite for WireCountingStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    let ca_der = CertificateDer::from_pem_slice(OWN_CERT_TEST_CA_PEM.as_bytes()).unwrap();
    let a1_der = CertificateDer::from_pem_slice(OWN_CERT_A1_PEM.as_bytes()).unwrap();
    let cert_c_der = CertificateDer::from_pem_slice(OWN_CERT_C_PEM.as_bytes()).unwrap();
    let pin_a1 = CertSha256::from_cert_der(a1_der.as_ref());
    let pin_c = CertSha256::from_cert_der(cert_c_der.as_ref());

    let temp_dir: PathBuf = std::env::temp_dir().join(format!(
        "uk-sighup-own-cert-quarantine-pin-{}",
        std::process::id()
    ));
    if temp_dir.exists() {
        fs::remove_dir_all(&temp_dir).unwrap();
    }
    fs::create_dir_all(&temp_dir).unwrap();

    // Dynamic fallback server that records TCP accepts, raw TLS wire bytes,
    // and decrypted application bytes whenever armed.
    let fb_key = Arc::new(std::sync::RwLock::new(parse_certified_key_from_pem(
        OWN_CERT_B_PEM,
        OWN_CERT_KEY_B_PEM,
    )));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut fb_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DynamicSniResolver(Arc::clone(&fb_key))));
    fb_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let fb_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(fb_tls));
    let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let fb_addr = fb_listener.local_addr()?;
    let armed = Arc::new(AtomicBool::new(false));
    let leaked_tcp_accepts = Arc::new(AtomicUsize::new(0));
    let leaked_raw_wire_bytes = Arc::new(AtomicUsize::new(0));
    let leaked_app_bytes = Arc::new(AtomicUsize::new(0));
    let (fb_stop_tx, mut fb_stop_rx) = tokio::sync::oneshot::channel::<()>();

    let fb_task = tokio::spawn({
        let armed = Arc::clone(&armed);
        let leaked_tcp_accepts = Arc::clone(&leaked_tcp_accepts);
        let leaked_raw_wire_bytes = Arc::clone(&leaked_raw_wire_bytes);
        let leaked_app_bytes = Arc::clone(&leaked_app_bytes);
        async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    res = fb_listener.accept() => {
                        let Ok((tcp, _)) = res else { break };
                        let is_armed = armed.load(Ordering::Acquire);
                        if is_armed {
                            leaked_tcp_accepts.fetch_add(1, Ordering::SeqCst);
                        }
                        let acc = fb_acceptor.clone();
                        let armed = Arc::clone(&armed);
                        let leaked_raw_wire_bytes = Arc::clone(&leaked_raw_wire_bytes);
                        let leaked_app_bytes = Arc::clone(&leaked_app_bytes);
                        conns.spawn(async move {
                            let counting = WireCountingStream {
                                inner: tcp,
                                armed,
                                wire_bytes: leaked_raw_wire_bytes,
                            };
                            if let Ok(mut tls) = acc.accept(counting).await {
                                let _ = tls.flush().await;
                                let mut buf = [0_u8; 512];
                                if let Ok(Ok(n)) = tokio::time::timeout(
                                    Duration::from_millis(300),
                                    tls.read(&mut buf),
                                )
                                .await
                                {
                                    if is_armed {
                                        leaked_app_bytes.fetch_add(n, Ordering::SeqCst);
                                    }
                                }
                                let _ = tls.shutdown().await;
                            }
                        });
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        }
    });

    let stealth_key = temp_dir.join("stealth.key");
    let cert_path = temp_dir.join("uk.crt");
    let key_path = temp_dir.join("uk.key");
    let ca_path = temp_dir.join("ca.crt");
    let config_path = temp_dir.join("server.toml");
    let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
    let pub_key = priv_key.public_key().unwrap();
    let short_id = ShortId([0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88]);
    let wrong_short_id = ShortId([0x99; 8]);
    write_restricted(&stealth_key, &priv_key.to_hex());
    write_restricted(&cert_path, OWN_CERT_A1_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_A_PEM);
    write_restricted(&ca_path, OWN_CERT_TEST_CA_PEM);

    let listen_addr = alloc_free_loopback_addr()?;
    let obs_addr = alloc_free_loopback_addr()?;
    // Use 60s TTL (20s background refresh) and trigger Step 1 via SIGHUP so no
    // background probe ticks race with the armed zero-TCP-accept / zero-wire-byte window.
    write_restricted(
        &config_path,
        &own_cert_server_toml(
            listen_addr,
            obs_addr,
            &cert_path,
            &key_path,
            &stealth_key,
            &ca_path,
            fb_addr,
            &short_id.to_hex(),
            30,
            Some(60),
        ),
    );

    let binary = env!("CARGO_BIN_EXE_uk-server");
    let mut child = std::process::Command::new(binary)
        .arg("--require-stealth")
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let pid = child.id();
    let stderr = child.stderr.take().expect("stderr piped");
    let log_rx = spawn_stderr_forwarder(stderr);
    let _guard = ChildGuard { child, temp_dir };

    wait_obs_ready_status(
        obs_addr,
        "HTTP/1.1 200 OK",
        &log_rx,
        Duration::from_secs(15),
    )
    .await?;

    // 1. Trigger conflict: fallback switches to A1/KEY_A (exact UK Gen 1 cert),
    //    and SIGHUP immediately latches Conflicted on Gen 1.
    *fb_key
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_A1_PEM, OWN_CERT_KEY_A_PEM);
    assert!(
        std::process::Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()?
            .success()
    );
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_failures_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    assert!(
        fetch_obs_status(obs_addr, "/readyz")
            .await?
            .starts_with("HTTP/1.1 503 Service Unavailable")
    );

    // 2. Client holds overlapping rotation pins [A1, C]. Operator attempts SIGHUP to C
    //    WITHOUT moving fallback off quarantined prior UK key A1 -> MUST be rejected!
    write_restricted(&cert_path, OWN_CERT_C_PEM);
    write_restricted(&key_path, OWN_CERT_KEY_C_PEM);
    assert!(
        std::process::Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()?
            .success()
    );
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_failures_total 2",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    assert!(
        fetch_obs_status(obs_addr, "/readyz")
            .await?
            .starts_with("HTTP/1.1 503 Service Unavailable")
    );

    // Arm zero-TCP-accept / zero-wire-byte / zero-app-byte detector on fallback A1
    // and attempt connections with overlapping [A1, C] pins (both authenticated and
    // wrong short_id fallback probe): both MUST be blocked with 0 TCP accepts and 0 wire bytes!
    armed.store(true, Ordering::Release);
    for sid in [short_id.clone(), wrong_short_id.clone()] {
        let client_overlap = StealthClientConfig {
            profile: FingerprintProfile::Chrome,
            sni: "localhost".to_owned(),
            server_public_key: pub_key,
            short_id: sid,
            verify_mode: CertVerifyMode::OwnCert {
                pinned_cert_sha256: vec![pin_a1, pin_c],
                spider_path: "/".to_owned(),
                custom_roots: Some(vec![ca_der.clone()]),
            },
            unix_now: None,
        };
        let err = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_overlap)
            .await
            .err()
            .expect("quarantined conflict must block overlapping [A1, C] client");
        assert!(
            !matches!(err, StealthError::FallbackDetected),
            "must NOT forward to collided fallback A1: {err}"
        );
    }
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_stealth_own_cert_blocked_connections_total 2",
        &log_rx,
        Duration::from_secs(5),
    )
    .await?;
    let blocked_metrics = fetch_metrics(obs_addr).await?;
    assert!(
        blocked_metrics.contains("uncrowned_king_server_stealth_fallback_total 0\n"),
        "{blocked_metrics}"
    );
    assert_eq!(
        leaked_tcp_accepts.load(Ordering::SeqCst),
        0,
        "zero TCP connections may reach collided fallback A1 while quarantined"
    );
    assert_eq!(
        leaked_raw_wire_bytes.load(Ordering::SeqCst),
        0,
        "zero raw TLS wire bytes may reach collided fallback A1 while quarantined"
    );
    assert_eq!(leaked_app_bytes.load(Ordering::SeqCst), 0);

    // 3. Replace fallback off quarantined key A1 onto truly independent B/KEY_B,
    //    then retry SIGHUP to C -> succeeds cleanly!
    armed.store(false, Ordering::Release);
    *fb_key
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        parse_certified_key_from_pem(OWN_CERT_B_PEM, OWN_CERT_KEY_B_PEM);
    assert!(
        std::process::Command::new("kill")
            .args(["-HUP", &pid.to_string()])
            .status()?
            .success()
    );
    wait_metrics_contains(
        obs_addr,
        "uncrowned_king_server_config_reload_successes_total 1",
        &log_rx,
        Duration::from_secs(10),
    )
    .await?;
    wait_obs_ready_status(obs_addr, "HTTP/1.1 200 OK", &log_rx, Duration::from_secs(5)).await?;

    // Valid client with [A1, C] connects to UK C; wrong short_id falls back cleanly to B (FallbackDetected).
    let client_ok = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1, pin_c],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der.clone()]),
        },
        unix_now: None,
    };
    let s_ok = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_ok)
        .await
        .map_err(|e| TestError(format!("recovered [A1, C] client against C failed: {e}")))?;
    drop(s_ok);

    let client_fb = StealthClientConfig {
        profile: FingerprintProfile::Chrome,
        sni: "localhost".to_owned(),
        server_public_key: pub_key,
        short_id: wrong_short_id,
        verify_mode: CertVerifyMode::OwnCert {
            pinned_cert_sha256: vec![pin_a1, pin_c],
            spider_path: "/".to_owned(),
            custom_roots: Some(vec![ca_der]),
        },
        unix_now: None,
    };
    let fb_err = connect_stealth_tls(TcpStream::connect(listen_addr).await?, &client_fb)
        .await
        .err()
        .expect("wrong short_id must fall back to B");
    assert!(
        matches!(fb_err, StealthError::FallbackDetected),
        "expected clean FallbackDetected against independent B, got {fb_err}"
    );

    let _ = fb_stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}
