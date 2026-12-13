//! End-to-end integration tests for Uncrowned King v3 stealth TLS 1.3 modes
//! (`own_cert`, `pinned_self_signed`, `reality`), transparent `fallback_dest`
//! probing defense, REALITY real-site fallback detection, wire-level
//! fingerprint / padding / client-speaks-first invariants, and flow-start
//! traffic shaping.

use std::{
    error::Error,
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustls::{
    ClientConfig as RustlsClientConfig, RootCertStore, ServerConfig as RustlsServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{oneshot, watch},
    task::JoinHandle,
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uk_auth::unix_now;
use uk_client::{
    check_config,
    config::{ClientConfig, ClientStealthConfig},
    connect_authenticated_carrier, run_socks5_listener_on_until_shutdown,
};
use uk_proto::{PROTOCOL_REVISION_V3_0, SettingKey};
use uk_server::{
    config::{CredentialConfig, LimitConfig, ServerConfig, StealthConfig},
    run_on_listener_until_shutdown,
};
use uk_stealth::{
    CertSha256, FingerprintProfile, ShortId, StealthPrivateKey, StealthPublicKey,
    client_hello::{
        CHROME_PROFILE_MAJOR_VERSION, FIREFOX_PROFILE_MAJOR_VERSION, StealthAuthInput,
        build_client_hello, parse_client_hello_handshake,
    },
    extract_cert_spki_sha256, generate_self_signed_ed25519_cert,
};

type TestError = Box<dyn Error + Send + Sync>;

const KEY_ID: &str = "stealth-client";
const SECRET: &str = "0123456789abcdef0123456789abcdef";

const CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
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

const KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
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

const OWN_CERT_CA_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDIzCCAgugAwIBAgIULHDm21YbLeBosYGF0q1R+gmR5TEwDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOVUsgRTJFIFRlc3QgQ0EwHhcNMjYxMTI0MTI1MzQ5WhcN
NDYxMTE5MTI1MzQ5WjAZMRcwFQYDVQQDDA5VSyBFMkUgVGVzdCBDQTCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAKAeV4nArX/aTXbzyDwtd1EXw8EuErW5
7e7dd4PTE88/7a9icL0drjyzbzFiEtT6ne0lQbkbFzqSQU/7DXyPYdxFz2gVmXeM
ZCDo5cT+QHidgra3dpWLt/gFWsf8Nm1UEtovxoW3iGclLpAuujGLp12mNGSTUyca
QTo7VTX82FA0de1J7BgYD59rTwiQm4kIjsuIGxAIkkn6CU3FwDj4iHuMyJShZC+A
yRL9psnsilDTf3U9bnJVPTAauPAMx4e4HQciMP1ezrbYOKa6eNZpjGtOZXsZKAQA
dcAIBGJ8cneNeF51Nuh6x1tMVv8ulJyjrRY2wiBCnqokGEnRZScbyEMCAwEAAaNj
MGEwHQYDVR0OBBYEFHM9wO7A7l/PmHO5+QVddFeqxs5jMB8GA1UdIwQYMBaAFHM9
wO7A7l/PmHO5+QVddFeqxs5jMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
AgEGMA0GCSqGSIb3DQEBCwUAA4IBAQAUkAIoJ02YHsHFLhkBQfb/fGnaLyzNL2h9
L1GhphN2DvuBMmAvQPU32BVUBz+LmULPMp0KBDtO1ZjBqBLXxAcWHVj7yapMI1Xz
bjrd4GTQnI1ZgTS+IkoUQ9kB40Gz7IQ+xGCLfQGChzzFBi6RQrCeBPkmcTlXNm9l
oJGqQhO7FovurE2mBxG+F68/BWwjDa2t3i69HrRUe9OpKKusA1DkfOu51zIkFbjC
OP7sQmIWY578Td/eagvXj/3PEIzsGq30EWh1gXW9fBLfVw3J+HYpucdJRNz53huP
9bxy3HVDe2dERfxfRUy84VrH70K9IjmrWabkfQJJh+dtuT+LHXUU
-----END CERTIFICATE-----
";

const OWN_CERT_A_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDTjCCAjagAwIBAgIUdkRxXcK5D30ngy2qNR0Fx8yviTEwDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOVUsgRTJFIFRlc3QgQ0EwHhcNMjYxMTI0MTI1MzQ5WhcN
NDYxMTE5MTI1MzQ5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQCTlQ3NCzTASRGoC+pGqbyCidnt0qTNvzOBLe7a
NYR0N95sxhhbUc9aYVQDK/W0kIoqUMTkoWId7P5/4xSuqtP+i/FIBakmQcxnJDyN
VnFeajXa5r0Lc2lcZr4G2C9/2U972gfiZ/KzPs0uHHZOWRkSA6WGZ14AWdp6gXfQ
0z2ymj48DY9DpT99Epcpk/q/OIYiM44/Q2+LkMOecc3k0BVNfufxSwC6GMyyWtM2
75Z1CE8yL/fsw+om1I2kaemWRwqXmhQDJTbefyiW9uSuDBHxTtb1zEQkk3VSAbqR
rjQ2j9pWuBAly/ZI2AsRBDDPsDBTTItI670H84inXnNMQJGrAgMBAAGjgZIwgY8w
HQYDVR0OBBYEFNWOtvgOLwne8/lwEJOHaV5XgBYrMB8GA1UdIwQYMBaAFHM9wO7A
7l/PmHO5+QVddFeqxs5jMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMG
A1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAN
BgkqhkiG9w0BAQsFAAOCAQEAfsUHwKqz1moCuPr5+MO+imTOiwzvgiILa1d9utQ5
BomTuYlI/k/ThQ19nizlcEMbNoONftkpFTEXSZeL7E5pObe60TMXn9xjUmZi5RT0
aD0g/YqkuQ9OxXHNpcmLqDJkRg0YyLDCc2mWxglojoCgrR7vXYdYQ6w777SWPPTS
0mt8pOHli2yiy+icNg0MmLGFssK632sjO+kFXmpmg0sHSD3Anp4D9qvFkPhXRPxC
nnedxmBaYslmJgefoPGHgLY9Jnt0BPMyBzcqdWP4u2p93G5Fj5rUbDRZ53opZONb
sqSx70YG3ZXG93r303HvSb8KTNHnSqAD6mouplyqAFG9ag==
-----END CERTIFICATE-----
";

const OWN_CERT_A_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCTlQ3NCzTASRGo
C+pGqbyCidnt0qTNvzOBLe7aNYR0N95sxhhbUc9aYVQDK/W0kIoqUMTkoWId7P5/
4xSuqtP+i/FIBakmQcxnJDyNVnFeajXa5r0Lc2lcZr4G2C9/2U972gfiZ/KzPs0u
HHZOWRkSA6WGZ14AWdp6gXfQ0z2ymj48DY9DpT99Epcpk/q/OIYiM44/Q2+LkMOe
cc3k0BVNfufxSwC6GMyyWtM275Z1CE8yL/fsw+om1I2kaemWRwqXmhQDJTbefyiW
9uSuDBHxTtb1zEQkk3VSAbqRrjQ2j9pWuBAly/ZI2AsRBDDPsDBTTItI670H84in
XnNMQJGrAgMBAAECggEAQ4dS8s0bXJaynQ2iq6W0C5kPHlqhrUE9THEblz4gttrv
jB8SewqSkfzx56egPHhcuCMQDLtpfV75TsQ1rPyelx0qkLWCYe5+nH1Atb1lj3mS
3fBxdQFgpvaeIdye02W4kGfB7s94hpsIYH6GhbAQICWKAlde9FMo/KAsFmHqG8P0
28AwgRpjK/+jvh+FkOfEgZVlR1aN6QYunhog6QJsx5mrP7uXru92pjVXdge61mhM
LIu/X6Q86wfcxkkhzRgNfkcBiL1/qjO6qna2dptYBDGQwpy2QtlOLjlFOv4QFmv4
tgbxLMRyj5w7B6/ICXwn3ob/nN8ZsqTVqxFUpy20FQKBgQDOjGPEwZ45ZWWdWbGr
xDJEbo05A86gBLtL/gvvfDt6ZxISxL3RA9dO5nB/52pt2vQidEL39yQ7CDdWWMQO
O1fruVCliwHOrw+s7fFr8gVTYI5+YM+V37XXxrpg8AWMBrflPtdMfAuPGYDVmn1I
BZQDvVgaU01HxQllwmygOZkL9QKBgQC26o34rnRPi3wHCr91lcLiXx9f2aNEK3m8
uMKWfQGj2c7b3Q/FidQey+twJAteQUtDO9HpuMjfwZgBge9MiiYJo3WJ+jF7GNkH
r1gO4Op4GxuoMPTNYZVNrUtbzC/l0JjUibDEp+Xk7+Vx7jUPW10U1aZT11qX7GA4
XYyvottDHwKBgEcxMo414lCMN4sVyFyZAm594GVff4++McSOqxR/sIyPDDa142sw
tLy4Rtx/Kjr1NiLOCesoHy/NtC0p6WGyaKqSNE7q69OOmYuUdBstz1IevN6ohcR1
2FqoX8Nb172c7zOwBkuRkfZf5v05A6eYbJ0hXUWtorxzGLsfWYucbrklAoGAD61g
x6ykGWE6GxxntntEfcRrWvq7TI9xWqR3QRCrwFBds2hp/qNGg/E0V6MvOj/cZIHP
BvoodU0Rayeoy+WXRwI0g8Pm08cYatkzcesDDZI9N5gikyvG8SZmLBL/E/Jh9u1q
MiC1yn5pKu+gqpVJEA0TuWHeyOCgipQyB6espT8CgYBuGFNLVKDbyooHf4CSjWCp
imFDP+MOdAuwaduydato7sR/hsX+xi8YvcOBFMtLD99WPzM5JzizidNSjJWor0SY
73LepLO4fxAPm+P0MVoUwNVOInjVmiUGXRTKDHTqZHbf5dkSB5jl2HKv+Br6BtkT
z6q/2J0z+Pm2wqXu8UjMYg==
-----END PRIVATE KEY-----
";

const OWN_CERT_B_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDTjCCAjagAwIBAgIUdkRxXcK5D30ngy2qNR0Fx8yviTIwDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOVUsgRTJFIFRlc3QgQ0EwHhcNMjYxMTI0MTI1MzQ5WhcN
NDYxMTE5MTI1MzQ5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3
DQEBAQUAA4IBDwAwggEKAoIBAQDPlYFt8R3tUzG0cqs1x1Fb7VnaJJsA0UYI1rA9
MWRgL7F+BZ6ayKTBboyXjonl1QszIHITZ8SroddMyhYBbGt17w1jdFZ/TUM6wXwv
nhcSjZJUoPa9w8EakGKyKQIylRwUkjX8HvdRfBg5BzxGjNtoCpq1cxIlMaY2sZao
bDfGCmAaJGFoTYGHDYdCcFhuxQVk2X2x6SrViokdoB+U1DVPmbtWTHZNGiF/xH3E
6ohKDYaN380oBsWqpy1Yk3QONg0Sn/dXJBD4Pa7bjn6DRSlqHgwD2mLRqZQ2PXjO
jdISJi/AOOT9U6ab8ASQ0jIeREG/AtN9ETZonIfm/Qzc2gfVAgMBAAGjgZIwgY8w
HQYDVR0OBBYEFEc3Lx1PthiIExjSxmdSyL1BNtpEMB8GA1UdIwQYMBaAFHM9wO7A
7l/PmHO5+QVddFeqxs5jMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMG
A1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAN
BgkqhkiG9w0BAQsFAAOCAQEAdsgtbuDlYJguwmJ3WFyaHSWq78sgNu6X2KLqK+vK
SSdhxgOh/mEx2jLmTdwr5IscDTcHRSzIsMiOS9owwn69fNtove+a7EXX0cLo4MhE
bRLu8QOVgi3XLPI3RoNRRMLGzXrV9rmLkllCpj/27a8WtjkvjOZ312bPQ4s2G5ms
Y3sqeigz7R+4iEQahu5GPCqf7ngtTXKJqdQ9PecSte8gVc+ZuJyJPYbHqAzSctFX
ql+XatkLb/Ha1x/6V9jW1Oc3i7bWYgmWjd1ISssBdrlAr4HfIqsPKzQml7Fr+0hF
JSXHNGJZwzhncs+nNfWUYc8iD4vTQs/bjHo7VwbQF6h0YA==
-----END CERTIFICATE-----
";

const OWN_CERT_B_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDPlYFt8R3tUzG0
cqs1x1Fb7VnaJJsA0UYI1rA9MWRgL7F+BZ6ayKTBboyXjonl1QszIHITZ8SroddM
yhYBbGt17w1jdFZ/TUM6wXwvnhcSjZJUoPa9w8EakGKyKQIylRwUkjX8HvdRfBg5
BzxGjNtoCpq1cxIlMaY2sZaobDfGCmAaJGFoTYGHDYdCcFhuxQVk2X2x6SrViokd
oB+U1DVPmbtWTHZNGiF/xH3E6ohKDYaN380oBsWqpy1Yk3QONg0Sn/dXJBD4Pa7b
jn6DRSlqHgwD2mLRqZQ2PXjOjdISJi/AOOT9U6ab8ASQ0jIeREG/AtN9ETZonIfm
/Qzc2gfVAgMBAAECggEAF14jo040yb4HRuJvro6g9IG8Dyf2wPlN8nnEfib8vy0v
RFn6mD8E+PdqYTc9A7/fUmKRJOkWBSIjW/QV1RQw5qZB8hOrFwqKCme0hKG9xCtm
sRsrm4IZT1W4noiqRCpv7krlQ9vyiFw5V9YeLWz21/f1oX5yKPi1VsvYA16nSqY1
ZxAa44NfBuuqLtQjZgBXDXTFIbP6ruyoC/M6IKnp3w0dZPxmN7NvuHBn+5TMrKlE
Lhx5T7hjqhlx3OZYwslVRaRmLNQ9u2ROL31lID0QsE9WdkJI39cAxfGhYRqA/Jbg
q8futlTGg25LXPFlVmA41uxtpgg+gMzdpYJAx/yN8wKBgQDwxPn5hFbgA68Iykne
I3QRJuHR0OJyv3wQVUPa9shQCTJsQA9B2YSoeYpvLRrALQmoD21grz/Q3ZUAAA3K
BE8QVMZKciTLMI8q+JGNgjwwzWnU41I6+Sqvhejrb4AxRts4CEX//ClemU3S8SLG
zcXTSGRr8Ljl2Z3g/9j6BmV0lwKBgQDctx+vZz4B87Q8AGOchWDqDBwNKWOzsy8k
mLUqwJJXBe5l99TjqosihXNHuierDamRTsxi7CpXYmqclRV5JED2bVKhAHcXBFqA
6Nl9wqessVCd2na7SDeHVHuCXP4dMNR+EmQalvdHDIMt2b8ysRjOBbrkCUTho15F
GuHbEPuYcwKBgQDlByqWjKmrHDXzEaIkmer9qdPjp2TRLI8SZllOv7OaVrVNPb6F
sCk9rafey7QHnI/z+wDbmLkGsNDcmDCFu4WODmY1SNDxK7b0dFDYoEsrTSrf5IFD
MePF5YbD9mOl/DXp3gzgTXj40LGz98dR/0mwCsvj1a+8jT5eWmGGrHDz7wKBgBDB
Of+Ht9ZQGLuBUA5+tYeu2aZKIQ5wKMD/cqlHKxS+F4XYFWoe9SbuuHyWbhJ3HAsy
zyMnSGOPzgYK7zFeBixuyhn8vg2aQACPLIt2bmIWp8cD4YWACu8UA7g2tPekUE0t
ujmmgij7ky203OXNOdPR7YkIBxmV3D8ktkZ5+I9vAoGBAJH025SEo6n311OV05LD
nTKGAVIqRcAI8cK4gHEAXZVhhhCErIsEm8aHcN0S+XPt9+uKaAmLotHJXpgROp9Z
mrSDpBuiuhHVTWTNhUas9ZvRcJFIWGmL8v0HXSTCQkp1QXZ/tZaPKGHnst9BqXsk
6Ak31Is8BkNUjOCszHsqcuXK
-----END PRIVATE KEY-----
";

const OWN_CERT_WRONG_SNI_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDUDCCAjigAwIBAgIUdkRxXcK5D30ngy2qNR0Fx8yviTMwDQYJKoZIhvcNAQEL
BQAwGTEXMBUGA1UEAwwOVUsgRTJFIFRlc3QgQ0EwHhcNMjYxMTI0MTI1MzQ5WhcN
NDYxMTE5MTI1MzQ5WjAYMRYwFAYDVQQDDA13cm9uZy5pbnZhbGlkMIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArP0zbk7ki9BkUCVJfzNr9l6UGEG1gNjK
LEv7gYx39XDZdwKcRhQNeIDRCkOgGfe5Q1EhxevGkJeRuHpO36/G7QYejwpHihJy
nh3EATGyeXobbL8vX2Kl6PuLbzE4qpnTFzufadtfUyYDmWeXaQ9BfHH5icFWd/Jc
4463nHnMZQjcem4I9nYnble7K2O718pv3fvR5XcPgRIqDr77S0AZ2wQS5YSnk01N
SeSeqjQtUS5B4wMnKv/NGsQzZuvPNplFixJrdvnZBA1ckLsGrmnsqjT6xdXk9FIj
tk6YPpzYKegn/Yy+MMKkEx7ygeNQyshijE7xVMl0ufdEVag66CiNeQIDAQABo4GQ
MIGNMB0GA1UdDgQWBBQEnyQB+YXiR3E8hpuBmphPQejTWDAfBgNVHSMEGDAWgBRz
PcDuwO5fz5hzufkFXXRXqsbOYzAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIF
oDATBgNVHSUEDDAKBggrBgEFBQcDATAYBgNVHREEETAPgg13cm9uZy5pbnZhbGlk
MA0GCSqGSIb3DQEBCwUAA4IBAQAIkj0iD3Iq6PiJDG4j75if8aK2ZfYuVNok0sG6
cVogf2KwFLLTy+clLKu7SUoJ8JSMZ/c1iHz6RmpcWU2fARlcA+KCiplbvW+R2PiK
YUBVdUYQvYk8Q83V+AONggVbPd4D3vafl0hT3JPANU6a801Y0iBpFrzgw7xIhMpt
5qU6lcGakEmcF7ObeXCWc+3awMryThvHeykpcTOHzYfmGHPyXwRz1EAc5+9Hqk0A
3PAixbsIW1BhMyqlD9XtDemkVGbOQMeYQkIwV999M/lyezEKfza2s7va2+cDcl7L
pVNscg362wTuupK7ScqaHYmivSzoylw701sH4iw2eS3yawVo
-----END CERTIFICATE-----
";

const OWN_CERT_WRONG_SNI_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCs/TNuTuSL0GRQ
JUl/M2v2XpQYQbWA2MosS/uBjHf1cNl3ApxGFA14gNEKQ6AZ97lDUSHF68aQl5G4
ek7fr8btBh6PCkeKEnKeHcQBMbJ5ehtsvy9fYqXo+4tvMTiqmdMXO59p219TJgOZ
Z5dpD0F8cfmJwVZ38lzjjrececxlCNx6bgj2diduV7srY7vXym/d+9Hldw+BEioO
vvtLQBnbBBLlhKeTTU1J5J6qNC1RLkHjAycq/80axDNm6882mUWLEmt2+dkEDVyQ
uwauaeyqNPrF1eT0UiO2Tpg+nNgp6Cf9jL4wwqQTHvKB41DKyGKMTvFUyXS590RV
qDroKI15AgMBAAECggEAFQRflvD6LsvEdEGjeqh/tHDB42nlqGAuZ/qvSt+1xK8k
7KL3jkK/buWPqtnpKLPX4V2JEefXDxgrJH5Po45SnSzXfPTNw5usK0OzMvCbyMsq
Fn3qk9cuEG6x/nISJWqyTSn5mz3Y3gb0pv2r//VSNSa6dPR1Z0tIjSkja7JslSsE
Pu8Zf4lZLCQKoGz4RP04Avp8ctgaj4nesLfp3h03iDqDKYYor0oBWfHdr8D3OUqa
JnRUOtmqRpaYqlk2mvkn5/0q8DCJk+y3tE/VCDuSnfcFSnfXNlbS1Lr14XVhcvdd
/RYVI6PaHEqKNvcr5PkYlR5Z7pe32VZT7vYTXrdNNQKBgQDc+UshoA0V6w2SVngr
NTEp3VkDb130NxSVJG1mhYHkogOu3u2HQMf6nJ7e58gINPDwkeqWYw4tyVSxIK3j
mQKv2J5hvREBpWJnSWsZQHwuhlpVyw0/xFZi9Gfm8+Ia1/CsC8wkekKNUM9uY0SK
wm3vEvXXUca3auMu7uhpHaBGkwKBgQDIaMajAZFfySXTQEwdWjMV60r6BAzSjXvg
LGnIcxQ+4sqhu9l4IoHfdWhmDwHq4vkJDKQXXGad/eOT8t3VBJOm8m6g0MO8QFbt
JLB6SxFfDReCbu6HpS9L/3pNIzp63ONWYIA3JUtWJW8Pz9OBnt1tu8OjkWCmco6i
zfc0pxG3QwKBgAO6qUvt+YqPJvF7SBfik+vS8neeX4WJkG1b6gS66BBFs6410Ohh
bX6LOhsk6jlJO2+z5rOXBFw9c5JxrL2UjXkOPM4FdM4ETn7TvFz2u6HFXqzn+ldD
JvoQidhZ8UzmrAcbQ9yxu4HLBVUlk7iLw3MvbLqvhJz/zsmx+nYbq+LFAoGAPBOc
qDTKHYqw+hjmOE5XzhRQz43zQhMDtXna5CoLQaa+06j6UhcWE6SgfSe2jXEo8luF
vTMH2AjJ9gnyEe9jS8KVA0RRyNcIt+ItvRtPw8yq5YDXpHYSLZgSU5lh6H7a74PS
K7XUVai3GGhWoR68hi6pQRlNfdgNhiR0HKaQmv0CgYAuxRKUbwiLZ9YPm7YXBN5C
rMMabvFvX/nbOmJqKuDryutAlXLtKs043nJN+mayT9D57FeWY4lf+c9lqCOPDUkl
hUJTv5l0Do8sROdwarcfM3nmawQ1VJxViji0GAT4SmyEZ+G6XX3nZtqc6YpKXC5F
nN+1GlK4a4QvxzB5Xrmbiw==
-----END PRIVATE KEY-----
";

const OWN_CERT_UNTRUSTED_LEAF_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDUzCCAjugAwIBAgIUAkmvdV7BjKDJaQb0y+sJqUSQicIwDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTVUsgRTJFIFVudHJ1c3RlZCBDQTAeFw0yNjExMjQxMjUz
NDlaFw00NjExMTkxMjUzNDlaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAKYN1MCiEQJSqWL6zcSu1QSKnA21bjB2
KLfniEMQbN9XJC0r/f7Ja31zu5QGJ4FeOM72HLIx36dlwpFQGjQMkZOhc5Rs7Jfn
JLhDeleMuTkVOL96KCY1ZJ7Wy1xI7JAzwoTYjRh8N0opo4ipTWgRlhw2a+rwWHt6
kmQUxNzAKui1Iy7Pup3wnkYj4dkdwgfWUiDstOVZaC7kmfoqVZx6sNaNH1aZITdC
/sSjbnLCnSiRGOaXKOkbmM2rYgw5lqkjOoG0qOfjowbywxyDJnyz42PRPqBO1geF
qyxyamcx83mFO3r6YwIDXcGBbzD4DPCs5GPvIsGYVi9gioTfZxwO+90CAwEAAaOB
kjCBjzAdBgNVHQ4EFgQU/llhjI2mn+w4/yJADsRzemwGtWYwHwYDVR0jBBgwFoAU
rsZQut16rWeMA13pyNUfE4XCzD4wDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMC
BaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/
AAABMA0GCSqGSIb3DQEBCwUAA4IBAQBLFqZUKfSLwL8RaCdRrzDmDRnvdu8gTxXP
WF/0LDEp8O1t521hLE+JQIEe363exVEzO1nNurCWuUDqYyS7nPRyiVLbIxxDWdu+
lyS6etskAL0qlRnyl+8UDsx1hBsgPZ7F++nSQPVAUc40in2he5jwSW8QtmYYVaix
u22G9LJUhQRmPz8dLTb36giC/eyhvh0C6dzz/Hr4RPx0GvATqSnb75Mt7HRinOpH
WsG0sNdMvMcMA7iTH/QrhMv4agIpBH07+cIu9lVYsjTUQQ6rXb+Jk8L7Q+zEYYkA
uG0qmOSVotmsMcrVxWolHctaXTiCNs9FoE76pja+IZivd/RO4lSg
-----END CERTIFICATE-----
";

const OWN_CERT_UNTRUSTED_LEAF_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCmDdTAohECUqli
+s3ErtUEipwNtW4wdii354hDEGzfVyQtK/3+yWt9c7uUBieBXjjO9hyyMd+nZcKR
UBo0DJGToXOUbOyX5yS4Q3pXjLk5FTi/eigmNWSe1stcSOyQM8KE2I0YfDdKKaOI
qU1oEZYcNmvq8Fh7epJkFMTcwCrotSMuz7qd8J5GI+HZHcIH1lIg7LTlWWgu5Jn6
KlWcerDWjR9WmSE3Qv7Eo25ywp0okRjmlyjpG5jNq2IMOZapIzqBtKjn46MG8sMc
gyZ8s+Nj0T6gTtYHhasscmpnMfN5hTt6+mMCA13BgW8w+AzwrORj7yLBmFYvYIqE
32ccDvvdAgMBAAECggEAB6NSOmwZ+S/hL7bWmSnrjXJsvCqwv1ToCZGCUIdkYp+I
//TqkXolUhdtNOFVlttFJKvoZP/rSDFjkjiLhAJh/dbq0JR0C4arxzf/XCCScoA5
5IDTcPJ6xt2dbAjErNtcoqytTMeF6Yjhx0r2TwekDncoXp2gjEl2i1jzNy41qw96
4itnuAFRFi7/tSaoCOCc7OS5c1FtaFjJO1HcQYgCdt5N9cmtUgGAqUXpl0u7F4Y+
qTwgXAQTl02wB5lvg3V4fuzz+U4PmFTCIixwSu2vuWeS4QT5MoWd+M3MKGxJeE2n
IIwlG/+Hsg3kWP1Ms4/s6Sxd4ERA9vPLxGUWsTL5NwKBgQDeHWJ910n7b4Bo7WpL
ibvR4MX564XEgDoi5hs148kU76CvdiaNm8qsr5t0HGO1tYOD/itOZW0HBKR576eO
98759Sj7mNsM2hjNlSOVzL6b4M/Q/3hCnjAUAXgDYyxP1XjU0Z+e4ErpbMk4u6Wl
nutlWJBsDyp/MBeIZukrDZifCwKBgQC/YwNZGvnwCIYDasy2Lo+KnFKFeIrBowPW
/WB5PUc+U9B4MPw6Nd/0bmf+pphy6d/AAgspLu8vy2GTdirBFpnZrHsgJR8Dxv+1
16lokpOa5fU3vJ7ZF1CJwbxelvF6qGla4fmZ3tT42I4Ojfq/OeyYz2QPQp34sa+e
cZ+FXOrBtwKBgQDEN+FSmmZZIV+nUlWc9che2NsMtewuc7joK6/OI7T4MdkaKJ5W
a1LYyynhoVLUq83LRTaswx1WHdvPfM/hlTnbx6C044xgBivzMdWF+KJKwofUcluj
PmvqwIFtPKdgv41HNQh2Kl8DZ388B0mGzqXVmi+7xoocYjfn4EIMLq6tkQKBgD7h
7G6xg1+PnWCwDZTqVXVoiWCbS5P12MQhujn7nVXoOf3Tsnv5yZzJTdgIqtxO5Zpz
0XD1n9cnTuchk0igAWrY1heourkGAGyh8GKQjnj9h4WJrvOLSoYIpri5hZwUi5E1
4EnjQjyFAp/bnICKKqfGtIyjCb51u0sm8A/kiKmfAoGBAI6lIIOG/GgcY110CG9R
DZJcGE14fxKt4wKqCL9a+6jHlBSkSoiUtUCinisaEwBnOZGZib86ikpNY/a7O/dO
wr0ggvjPVncgrjiLeosxrHyRFZ3PuUdDzYFnIfgKaU0LSM6JFdXmMYaV5rzzPCPy
3uyraHgKPC7IsTKfSqkngyvo
-----END PRIVATE KEY-----
";

fn cert_pin_and_spki_from_pem(pem: &str) -> Result<(CertSha256, [u8; 32]), TestError> {
    let cert = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .ok_or("missing certificate in PEM")??;
    let pin = CertSha256::from_cert_der(cert.as_ref());
    let spki = extract_cert_spki_sha256(cert.as_ref())
        .ok_or("failed to extract SPKI SHA-256 from PEM certificate")?;
    Ok((pin, spki))
}

const FALLBACK_BODY: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nFALLBACK-OK-BODY";

static NEXT_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, TestError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let id = NEXT_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "uk-stealth-e2e-{label}-{}-{now}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_owner_only(path: &Path, content: &[u8]) -> Result<(), TestError> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn allow_loopback_policy() -> &'static str {
    r#"
[[rules]]
action = "allow"
cidr = "127.0.0.1/32"
port_start = 1
port_end = 65535
private = true
"#
}

/// Spawns a loopback TCP echo target that echoes every received byte until EOF.
async fn spawn_echo_target() -> Result<(SocketAddr, oneshot::Sender<()>, JoinHandle<()>), TestError>
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    tasks.spawn(async move {
                        let mut buf = [0_u8; 8192];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.shutdown().await;
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while tasks.join_next().await.is_some() {}
    });
    Ok((addr, stop_tx, task))
}

struct FallbackServerHandle {
    addr: SocketAddr,
    received_tls_requests: Arc<Mutex<Vec<Vec<u8>>>>,
    received_raw_probes: Arc<Mutex<Vec<Vec<u8>>>>,
    first_tls_done_rx: watch::Receiver<bool>,
    stop_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl FallbackServerHandle {
    async fn wait_first_tls_done(&self, timeout: Duration) -> Result<(), TestError> {
        let mut rx = self.first_tls_done_rx.clone();
        time::timeout(timeout, rx.wait_for(|&done| done)).await??;
        Ok(())
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(5), self.task).await;
    }
}

/// Spawns a local mock HTTPS + raw-TCP fallback server (simulating a real
/// website/nginx behind `fallback_dest`).
async fn spawn_mock_fallback_server() -> Result<FallbackServerHandle, TestError> {
    spawn_mock_fallback_server_with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]).await
}

async fn spawn_mock_fallback_server_with_alpn(
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<FallbackServerHandle, TestError> {
    spawn_mock_fallback_server_with_cert_and_alpn(CERT_PEM, KEY_PEM, alpn_protocols).await
}

async fn spawn_mock_fallback_server_with_cert_and_alpn(
    cert_pem: &str,
    key_pem: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<FallbackServerHandle, TestError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut tls_cfg =
        RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = alpn_protocols;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let received_tls_requests = Arc::new(Mutex::new(Vec::new()));
    let received_raw_probes = Arc::new(Mutex::new(Vec::new()));
    let (first_tls_done_tx, first_tls_done_rx) = watch::channel(false);
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let tls_log = Arc::clone(&received_tls_requests);
    let raw_log = Arc::clone(&received_raw_probes);
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let acceptor = acceptor.clone();
                    let tls_log = Arc::clone(&tls_log);
                    let raw_log = Arc::clone(&raw_log);
                    let tls_done_tx = first_tls_done_tx.clone();
                    conns.spawn(async move {
                        let mut peek = [0_u8; 1];
                        match tcp.peek(&mut peek).await {
                            Ok(1) if peek[0] == 0x16 => {
                                if let Ok(mut tls) = acceptor.accept(tcp).await {
                                    let _ = tls.flush().await;
                                    let mut request = vec![0_u8; 2048];
                                    if let Ok(Ok(n)) = time::timeout(
                                        Duration::from_secs(2),
                                        tls.read(&mut request),
                                    )
                                    .await
                                    {
                                        if n > 0 {
                                            request.truncate(n);
                                            tls_log.lock().unwrap().push(request);
                                        }
                                    }
                                    let _ = tls.write_all(FALLBACK_BODY).await;
                                    let _ = tls.shutdown().await;
                                }
                                let _ = tls_done_tx.send(true);
                            }
                            Ok(_) => {
                                let mut raw = vec![0_u8; 2048];
                                if let Ok(Ok(n)) = time::timeout(
                                    Duration::from_secs(2),
                                    tcp.read(&mut raw),
                                )
                                .await
                                {
                                    raw.truncate(n);
                                    raw_log.lock().unwrap().push(raw);
                                }
                                let _ = tcp.write_all(FALLBACK_BODY).await;
                                let _ = tcp.shutdown().await;
                            }
                            Err(_) => {}
                        }
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    Ok(FallbackServerHandle {
        addr,
        received_tls_requests,
        received_raw_probes,
        first_tls_done_rx,
        stop_tx,
        task,
    })
}

fn generate_stealth_keypair(
    dir: &TempDirGuard,
) -> Result<(PathBuf, StealthPublicKey, ShortId), TestError> {
    let mut rng = rand::rngs::OsRng;
    let priv_key = StealthPrivateKey::generate(&mut rng)?;
    let pub_key = priv_key.public_key()?;
    let short_id = ShortId::generate(&mut rng);
    let priv_path = dir.join("stealth.key");
    write_owner_only(&priv_path, priv_key.to_hex().as_bytes())?;
    Ok((priv_path, pub_key, short_id))
}

#[allow(clippy::too_many_arguments)]
fn build_stealth_server_config(
    listen: SocketAddr,
    mode: &str,
    cert_path: Option<&Path>,
    key_path: Option<&Path>,
    stealth_key_path: &Path,
    fallback_dest: SocketAddr,
    policy_path: &Path,
    short_id: &ShortId,
    observability_listen: Option<SocketAddr>,
) -> ServerConfig {
    ServerConfig {
        listen: listen.to_string(),
        quic_listen: None,
        observability_listen: observability_listen.map(|a| a.to_string()),
        cert_path: cert_path.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
        key_path: key_path.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
        auth_skew_seconds: Some(30),
        limits: Some(LimitConfig {
            auth_rate_limit_failures: Some(2),
            auth_rate_limit_window_seconds: Some(60),
            auth_rate_limit_ban_seconds: Some(60),
            shutdown_timeout_seconds: Some(2),
            ..LimitConfig::default()
        }),
        policy_path: Some(policy_path.to_string_lossy().into_owned()),
        credentials: vec![CredentialConfig {
            key_id: KEY_ID.to_owned(),
            secret: SECRET.to_owned(),
            status: Some("active".to_owned()),
            not_before: None,
            not_after: None,
            policy_group: Some("default".to_owned()),
            short_id: Some(short_id.to_hex()),
        }],
        stealth: Some(StealthConfig {
            mode: mode.to_owned(),
            private_key_path: stealth_key_path.to_string_lossy().into_owned(),
            fallback_dest: fallback_dest.to_string(),
            fallback_sni: Some("localhost".to_owned()),
            fallback_connect_timeout_seconds: Some(5),
            replay_capacity: Some(1024),
            server_names: (mode == "own_cert").then(|| vec!["localhost".to_owned()]),
            fallback_idle_timeout_seconds: None,
            limit_fallback_upload: None,
            limit_fallback_download: None,
            xver: 0,
            max_fallback_connections: None,
            fallback_ca_cert_path: None,
            fallback_pinned_cert_sha256: None,
            fallback_verification_ttl_seconds: None,
        }),
        privacy_log: Some(true),
    }
}

fn set_own_cert_server_fields(
    cfg: &mut ServerConfig,
    fallback_ca_path: Option<&Path>,
    server_names: &[&str],
    ttl_secs: Option<u64>,
) {
    let stealth = cfg
        .stealth
        .as_mut()
        .expect("server config must have [stealth]");
    stealth.server_names = Some(server_names.iter().map(|s| (*s).to_owned()).collect());
    stealth.fallback_ca_cert_path = fallback_ca_path.map(|p| p.to_string_lossy().into_owned());
    stealth.fallback_verification_ttl_seconds = ttl_secs;
}

fn build_stealth_client_config(
    server_addr: SocketAddr,
    server_name: &str,
    ca_cert_path: Option<&Path>,
    stealth: ClientStealthConfig,
) -> ClientConfig {
    ClientConfig {
        server_addr: server_addr.to_string(),
        server_addrs: None,
        server_name: server_name.to_owned(),
        observability_listen: None,
        ca_cert_path: ca_cert_path.map_or_else(String::new, |p| p.to_string_lossy().into_owned()),
        key_id: KEY_ID.to_owned(),
        secret: SECRET.to_owned(),
        handshake_timeout_seconds: Some(5),
        server_connect_retry_delay_millis: Some(50),
        socks_handshake_timeout_seconds: Some(5),
        tcp_open_timeout_seconds: Some(5),
        udp_flow_idle_timeout_seconds: None,
        shutdown_timeout_seconds: Some(2),
        max_pending_open_bytes: None,
        max_socks_connections: None,
        max_buffered_bytes_per_session: None,
        max_buffered_bytes_per_flow: None,
        max_carrier_sessions: Some(1),
        relay_buffer_size: None,
        stealth: Some(stealth),
        socks_auth: None,
        keep_health_session: Some(false),
        max_session_lifetime_seconds: Some(0),
    }
}

/// Drives a SOCKS5 CONNECT flow through `socks_addr` to `target_addr` and
/// asserts exact echo of `payload`.
async fn socks5_tcp_echo(
    socks_addr: SocketAddr,
    target_addr: SocketAddr,
    payload: &[u8],
) -> Result<(), TestError> {
    let mut stream = TcpStream::connect(socks_addr).await?;
    // Greeting: SOCKS5, 1 method (no-auth).
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting_reply = [0_u8; 2];
    stream.read_exact(&mut greeting_reply).await?;
    assert_eq!(greeting_reply, [0x05, 0x00]);

    // CONNECT IPv4 target.
    let SocketAddr::V4(v4) = target_addr else {
        return Err("expected IPv4 target".into());
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    stream.write_all(&req).await?;

    let mut reply_head = [0_u8; 10];
    stream.read_exact(&mut reply_head).await?;
    assert_eq!(reply_head[0], 0x05);
    assert_eq!(reply_head[1], 0x00, "SOCKS5 CONNECT must succeed");

    stream.write_all(payload).await?;
    stream.shutdown().await?;

    let mut echoed = Vec::with_capacity(payload.len());
    stream.read_to_end(&mut echoed).await?;
    assert_eq!(echoed.len(), payload.len(), "echo length mismatch");
    assert_eq!(echoed.as_slice(), payload, "echo payload mismatch");
    Ok(())
}

async fn start_stealth_server(
    config: ServerConfig,
) -> Result<
    (
        SocketAddr,
        oneshot::Sender<()>,
        JoinHandle<Result<(), TestError>>,
    ),
    TestError,
> {
    let listener = TcpListener::bind(&config.listen).await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        run_on_listener_until_shutdown(config, listener, async move {
            let _ = rx.await;
        })
        .await
    });
    Ok((addr, tx, task))
}

async fn start_socks5_client(
    config: ClientConfig,
) -> Result<
    (
        SocketAddr,
        oneshot::Sender<()>,
        JoinHandle<Result<(), TestError>>,
    ),
    TestError,
> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        run_socks5_listener_on_until_shutdown(config, listener, async move {
            let _ = rx.await;
        })
        .await
    });
    Ok((addr, tx, task))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_relays_socks5_pinned_and_rejects_missing_or_wrong_pin()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, spki_a) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (pin_b, spki_b) = cert_pin_and_spki_from_pem(OWN_CERT_B_PEM)?;
    assert_ne!(spki_a, spki_b, "UK and fallback must use distinct SPKIs");
    assert_ne!(pin_a, pin_b, "UK and fallback must use distinct cert DERs");

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server_with_cert_and_alpn(
        OWN_CERT_B_PEM,
        OWN_CERT_B_KEY_PEM,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .await?;
    let (echo_addr, echo_stop, echo_task) = spawn_echo_target().await?;

    let mut server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        None,
    );
    set_own_cert_server_fields(&mut server_cfg, Some(&ca_path), &["localhost"], None);
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    let openssl_pin_a = format!("SHA256 Fingerprint={}", pin_a.to_colon_hex());
    let wrong_pin = CertSha256([0xEE; 32]).to_hex();

    // 1. Missing or empty pinned_cert_sha256 MUST fail closed in own_cert mode.
    for bad_pins in [None, Some(Vec::new())] {
        let client_cfg_missing_pin = build_stealth_client_config(
            server_addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: short_id.to_hex(),
                pinned_cert_sha256: bad_pins,
                spider_path: None,
            },
        );
        assert!(
            check_config(&client_cfg_missing_pin).is_err(),
            "own_cert without non-empty pinned_cert_sha256 must fail check_config"
        );
        assert!(
            connect_authenticated_carrier(client_cfg_missing_pin)
                .await
                .is_err(),
            "own_cert without non-empty pinned_cert_sha256 must fail connect"
        );
    }

    // 2. Valid OpenSSL-format leaf DER pin succeeds (Chrome & Firefox) + multi-pin rotation succeeds.
    let payload: Vec<u8> = (0..24_576_u32).map(|i| (i % 251) as u8).collect();
    for (fingerprint, pins, slice_len) in [
        ("chrome", vec![openssl_pin_a.clone()], payload.len()),
        ("firefox", vec![openssl_pin_a.clone()], 4096),
        ("chrome", vec![wrong_pin.clone(), openssl_pin_a], 2048),
    ] {
        let client_cfg_pinned = build_stealth_client_config(
            server_addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some(fingerprint.to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: short_id.to_hex(),
                pinned_cert_sha256: Some(pins),
                spider_path: None,
            },
        );
        let (socks_addr, socks_stop, socks_task) = start_socks5_client(client_cfg_pinned).await?;
        time::timeout(
            Duration::from_secs(10),
            socks5_tcp_echo(socks_addr, echo_addr, &payload[..slice_len]),
        )
        .await??;
        let _ = socks_stop.send(());
        time::timeout(Duration::from_secs(5), socks_task).await???;
    }

    // 3. Wrong pin or fallback-only pin MUST fail closed even when CA matches.
    for rejected_pin in [wrong_pin, pin_b.to_hex()] {
        let client_cfg_wrong_pin = build_stealth_client_config(
            server_addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: short_id.to_hex(),
                pinned_cert_sha256: Some(vec![rejected_pin]),
                spider_path: None,
            },
        );
        assert!(
            connect_authenticated_carrier(client_cfg_wrong_pin)
                .await
                .is_err(),
            "own_cert with mismatched or fallback-only pin must fail closed"
        );
    }

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    let _ = echo_stop.send(());
    let _ = time::timeout(Duration::from_secs(5), echo_task).await;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
async fn stealth_pinned_self_signed_relays_socks5_and_supports_pin_rotation()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("pinned-self-signed")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let generated_a = generate_self_signed_ed25519_cert("decoy.example")?;
    let generated_b = generate_self_signed_ed25519_cert("decoy.example")?;
    let cert_path = dir.join("self-signed.crt");
    let key_path = dir.join("self-signed.key");
    fs::write(&cert_path, &generated_a.cert_pem)?;
    write_owner_only(&key_path, generated_a.key_pem.as_bytes())?;

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server().await?;
    let (echo_addr, echo_stop, echo_task) = spawn_echo_target().await?;

    let server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "pinned_self_signed",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        None,
    );
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    let pin_a = format!(
        "SHA256 Fingerprint={}",
        CertSha256(generated_a.cert_sha256).to_colon_hex()
    );
    let pin_b = CertSha256(generated_b.cert_sha256).to_hex();

    // Rotation array [old/next pin_b, active pin_a] with NO ca_cert_path.
    let client_cfg = build_stealth_client_config(
        server_addr,
        "decoy.example",
        None,
        ClientStealthConfig {
            mode: "pinned_self_signed".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_b.clone(), pin_a]),
            spider_path: None,
        },
    );
    let (socks_addr, socks_stop, socks_task) = start_socks5_client(client_cfg).await?;
    let payload: Vec<u8> = (0..18_000_u32).map(|i| ((i * 7) % 256) as u8).collect();
    time::timeout(
        Duration::from_secs(10),
        socks5_tcp_echo(socks_addr, echo_addr, &payload),
    )
    .await??;
    let _ = socks_stop.send(());
    time::timeout(Duration::from_secs(5), socks_task).await???;

    // Wrong pin only MUST fail closed.
    let wrong_cfg = build_stealth_client_config(
        server_addr,
        "decoy.example",
        None,
        ClientStealthConfig {
            mode: "pinned_self_signed".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_b]),
            spider_path: None,
        },
    );
    assert!(
        connect_authenticated_carrier(wrong_cfg).await.is_err(),
        "pinned_self_signed with wrong pin must fail closed"
    );

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    let _ = echo_stop.send(());
    let _ = time::timeout(Duration::from_secs(5), echo_task).await;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
async fn stealth_reality_relays_socks5_without_server_cert_chrome_and_firefox()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("reality")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server().await?;
    let (echo_addr, echo_stop, echo_task) = spawn_echo_target().await?;

    // Notice: cert_path and key_path are both None (omitted) in REALITY mode!
    let server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        None,
    );
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    // Verify v3 Settings negotiation directly.
    let carrier_cfg = build_stealth_client_config(
        server_addr,
        "localhost",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        },
    );
    let (_carrier, server_settings) = connect_authenticated_carrier(carrier_cfg).await?;
    assert_eq!(
        server_settings.get(SettingKey::ProtocolRevision),
        Some(PROTOCOL_REVISION_V3_0)
    );
    assert_eq!(server_settings.get(SettingKey::SupportsPadding), Some(1));

    // Exercise SOCKS5 full relay with both Chrome and Firefox profiles.
    for profile in ["chrome", "firefox"] {
        let client_cfg = build_stealth_client_config(
            server_addr,
            "localhost",
            None,
            ClientStealthConfig {
                mode: "reality".to_owned(),
                fingerprint: Some(profile.to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: short_id.to_hex(),
                pinned_cert_sha256: None,
                spider_path: Some("/".to_owned()),
            },
        );
        let (socks_addr, socks_stop, socks_task) = start_socks5_client(client_cfg).await?;
        let payload: Vec<u8> = (0..32_768_u32).map(|i| ((i * 13) % 251) as u8).collect();
        time::timeout(
            Duration::from_secs(10),
            socks5_tcp_echo(socks_addr, echo_addr, &payload),
        )
        .await??;
        let _ = socks_stop.send(());
        time::timeout(Duration::from_secs(5), socks_task).await???;
    }

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    let _ = echo_stop.send(());
    let _ = time::timeout(Duration::from_secs(5), echo_task).await;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_active_probes_and_replay_get_transparent_fallback_without_ip_ban()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("active-probes")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server().await?;

    // Allocate an observability port so we can scrape Prometheus metrics.
    let obs_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    // Helper: standard rustls TLS 1.3 probe (simulates browser / DPI prober).
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(CERT_PEM.as_bytes()) {
        roots.add(cert?)?;
    }
    let mut rustls_cfg =
        RustlsClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(rustls_cfg));

    // (a) 6 consecutive standard TLS probes from the same IP (exceeds
    //     auth_rate_limit_failures = 2) MUST ALL get transparent fallback.
    for _ in 0..6 {
        let tcp = TcpStream::connect(server_addr).await?;
        let mut tls = connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        tls.write_all(b"GET /probe HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await?;
        assert!(
            resp.ends_with(b"FALLBACK-OK-BODY"),
            "browser TLS probe must reach fallback server transparently"
        );
    }

    let mut rng = rand::rngs::OsRng;
    let now = unix_now();

    // (b) 1-byte tampered stealth ClientHello (full-ClientHello AAD test) -> fallback!
    let mut tampered = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "localhost",
        Some(StealthAuthInput {
            server_public_key: server_pub,
            short_id: short_id.clone(),
            unix_now: now,
        }),
        true,
    )?;
    // Flip 1 byte in the middle of the ClientHello record (after 5B TLS record header
    // + 4B handshake header + 2B version + 32B random + 1B sid_len + 32B sid = offset 76).
    let flip_idx = tampered.wire_record.len() - 4;
    tampered.wire_record[flip_idx] ^= 0x01;
    let mut tcp = TcpStream::connect(server_addr).await?;
    tcp.write_all(&tampered.wire_record).await?;
    let mut server_reply = [0_u8; 5];
    time::timeout(Duration::from_secs(3), tcp.read_exact(&mut server_reply)).await??;
    // Fallback rustls server answers with TLS ServerHello (0x16) or TLS Alert (0x15),
    // never hangs or RSTs silently without bytes.
    assert!(
        server_reply[0] == 0x16 || server_reply[0] == 0x15,
        "tampered stealth ClientHello must transparently fall back to fallback_dest"
    );
    drop(tcp);

    // (c) Expired timestamp (now - 60s) -> fallback!
    let expired = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "localhost",
        Some(StealthAuthInput {
            server_public_key: server_pub,
            short_id: short_id.clone(),
            unix_now: now.saturating_sub(60),
        }),
        true,
    )?;
    let mut tcp = TcpStream::connect(server_addr).await?;
    tcp.write_all(&expired.wire_record).await?;
    let mut reply = [0_u8; 5];
    time::timeout(Duration::from_secs(3), tcp.read_exact(&mut reply)).await??;
    assert_eq!(
        reply[0], 0x16,
        "expired stealth ClientHello must fall back to TLS fallback server"
    );
    drop(tcp);

    // (d) Unknown short_id -> fallback!
    let wrong_short_id = ShortId([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    let unknown_sid = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "localhost",
        Some(StealthAuthInput {
            server_public_key: server_pub,
            short_id: wrong_short_id,
            unix_now: now,
        }),
        true,
    )?;
    let mut tcp = TcpStream::connect(server_addr).await?;
    tcp.write_all(&unknown_sid.wire_record).await?;
    let mut reply = [0_u8; 5];
    time::timeout(Duration::from_secs(3), tcp.read_exact(&mut reply)).await??;
    assert_eq!(reply[0], 0x16, "unknown short_id must fall back");
    drop(tcp);

    // (e) Replay identical valid stealth ClientHello bytes:
    //     1st connection admits & gets stealth ServerHello;
    //     2nd connection with identical bytes hits replay cache -> fallback + counter!
    let valid_ch = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "localhost",
        Some(StealthAuthInput {
            server_public_key: server_pub,
            short_id: short_id.clone(),
            unix_now: now,
        }),
        true,
    )?;
    let mut tcp1 = TcpStream::connect(server_addr).await?;
    tcp1.write_all(&valid_ch.wire_record).await?;
    let mut sh1 = [0_u8; 5];
    time::timeout(Duration::from_secs(3), tcp1.read_exact(&mut sh1)).await??;
    assert_eq!(sh1[0], 0x16);
    drop(tcp1);

    let mut tcp2 = TcpStream::connect(server_addr).await?;
    tcp2.write_all(&valid_ch.wire_record).await?;
    let mut sh2 = [0_u8; 5];
    time::timeout(Duration::from_secs(3), tcp2.read_exact(&mut sh2)).await??;
    assert_eq!(
        sh2[0], 0x16,
        "replayed ClientHello must transparently fall back to fallback_dest"
    );
    drop(tcp2);

    // (f) Plaintext HTTP probe -> forwarded verbatim to fallback server!
    let mut tcp_http = TcpStream::connect(server_addr).await?;
    tcp_http
        .write_all(b"GET /plain-http-probe HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut http_resp = Vec::new();
    time::timeout(Duration::from_secs(3), tcp_http.read_to_end(&mut http_resp)).await??;
    assert_eq!(http_resp, FALLBACK_BODY);
    assert!(
        fallback
            .received_raw_probes
            .lock()
            .unwrap()
            .iter()
            .any(|buf| buf.starts_with(b"GET /plain-http-probe")),
        "plaintext HTTP probe must be forwarded byte-for-byte to fallback_dest"
    );

    // (g) Truncated 10-byte probe + FIN -> forwarded to fallback server cleanly (F2-server).
    let truncated_probe = [
        0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x03,
    ];
    let mut tcp_trunc = TcpStream::connect(server_addr).await?;
    tcp_trunc.write_all(&truncated_probe).await?;
    tcp_trunc.shutdown().await?;
    let mut trunc_resp = Vec::new();
    let _ = time::timeout(
        Duration::from_secs(3),
        tcp_trunc.read_to_end(&mut trunc_resp),
    )
    .await;

    // (h) Scrape Prometheus /metrics and verify stealth counters incremented.
    let mut obs_conn = TcpStream::connect(obs_addr).await?;
    obs_conn
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut metrics_raw = String::new();
    obs_conn.read_to_string(&mut metrics_raw).await?;
    assert!(
        metrics_raw.contains("uncrowned_king_server_stealth_replay_rejects_total 1"),
        "expected replay counter == 1 in metrics:\n{metrics_raw}"
    );
    assert!(
        metrics_raw.contains("uncrowned_king_server_rate_limited_connections_total 0"),
        "stealth probes must never trigger IP-ban rate limiting:\n{metrics_raw}"
    );
    let fallback_line = metrics_raw
        .lines()
        .find(|l| l.starts_with("uncrowned_king_server_stealth_fallback_total "))
        .expect("stealth_fallback_total metric present");
    let fallback_count: u64 = fallback_line.split_whitespace().nth(1).unwrap().parse()?;
    assert!(
        fallback_count >= 11,
        "expected >= 11 fallback counts (including truncated EOF probe), got {fallback_count}"
    );

    // (i) After 10+ failed probes from 127.0.0.1, legitimate stealth client from
    //     the SAME IP MUST still succeed (no IP-ban DoS in stealth mode!).
    let legit_cfg = build_stealth_client_config(
        server_addr,
        "localhost",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        },
    );
    let (_carrier, _settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(legit_cfg),
    )
    .await??;

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_reality_detects_real_site_fallback_sends_spider_path_and_zero_uk_bytes()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("reality-spider")?;
    let cert_path = dir.join("fallback-ca.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&cert_path, CERT_PEM)?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (stealth_key_path, server_pub, server_short_id) = generate_stealth_keypair(&dir)?;

    // Part 1: Fallback server negotiates `h2` -> REALITY client sends valid HTTP/2
    // connection preface + SETTINGS + GOAWAY and ZERO UK bytes.
    let fallback_h2 =
        spawn_mock_fallback_server_with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]).await?;
    let server_cfg_h2 = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback_h2.addr,
        &policy_path,
        &server_short_id,
        None,
    );
    let (server_addr_h2, server_stop_h2, server_task_h2) =
        start_stealth_server(server_cfg_h2).await?;

    let mismatched_short_id = ShortId([0xAA; 8]);
    let client_cfg_h2 = build_stealth_client_config(
        server_addr_h2,
        "localhost",
        Some(&cert_path),
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: mismatched_short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/health-spider-probe".to_owned()),
        },
    );

    let err = connect_authenticated_carrier(client_cfg_h2)
        .await
        .err()
        .expect("REALITY fallback must fail closed instead of opening a UK session");
    let err_msg = err.to_string().to_lowercase();
    assert!(
        err_msg.contains("fell back") || err_msg.contains("fallback"),
        "expected fallback detection error, got: {err_msg}"
    );

    let h2_requests = fallback_h2.received_tls_requests.lock().unwrap().clone();
    assert!(
        h2_requests.iter().any(|req| {
            extract_h2_get_headers(req).is_ok_and(|headers| {
                headers.iter().any(|(k, v)| k == ":method" && v == "GET")
                    && headers.iter().any(|(k, v)| k == ":scheme" && v == "https")
                    && headers
                        .iter()
                        .any(|(k, v)| k == ":authority" && v == "localhost")
                    && headers
                        .iter()
                        .any(|(k, v)| k == ":path" && v == "/health-spider-probe")
            })
        }),
        "h2 fallback server must receive HTTP/2 preface + HPACK HEADERS for spider_path with zero trailing UK bytes, got: {h2_requests:?}"
    );
    let _ = server_stop_h2.send(());
    time::timeout(Duration::from_secs(5), server_task_h2).await???;
    fallback_h2.stop().await;

    // Part 2: Fallback server negotiates `http/1.1` -> REALITY client sends
    // `GET <spider_path> HTTP/1.1` and ZERO UK bytes.
    let fallback_h1 = spawn_mock_fallback_server_with_alpn(vec![b"http/1.1".to_vec()]).await?;
    let server_cfg_h1 = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback_h1.addr,
        &policy_path,
        &server_short_id,
        None,
    );
    let (server_addr_h1, server_stop_h1, server_task_h1) =
        start_stealth_server(server_cfg_h1).await?;

    let client_cfg_h1 = build_stealth_client_config(
        server_addr_h1,
        "localhost",
        Some(&cert_path),
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: mismatched_short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/health-spider-probe".to_owned()),
        },
    );

    let err_h1 = connect_authenticated_carrier(client_cfg_h1)
        .await
        .err()
        .expect("REALITY fallback must fail closed on http/1.1 fallback too");
    assert!(
        err_h1.to_string().to_lowercase().contains("fell back"),
        "expected fallback detection error, got: {err_h1}"
    );

    let h1_requests = fallback_h1.received_tls_requests.lock().unwrap().clone();
    assert!(
        h1_requests.iter().any(
            |req| req.starts_with(b"GET /health-spider-probe HTTP/1.1\r\n")
                && req.ends_with(b"\r\n\r\n")
        ),
        "http/1.1 fallback server must receive benign spider_path request with zero trailing UK bytes, got: {h1_requests:?}"
    );

    let _ = server_stop_h1.send(());
    time::timeout(Duration::from_secs(5), server_task_h1).await???;
    fallback_h1.stop().await;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    C2S,
    S2C,
}

type WireLog = Arc<Mutex<Vec<(Direction, Vec<u8>)>>>;

/// Spawns a transparent TCP recording proxy in front of `upstream` that logs
/// every chunk `(Direction, Vec<u8>)` in causal order.
async fn spawn_wire_recorder(
    upstream: SocketAddr,
) -> Result<(SocketAddr, WireLog, JoinHandle<()>), TestError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let log: WireLog = Arc::new(Mutex::new(Vec::new()));
    let log_clone = Arc::clone(&log);

    let task = tokio::spawn(async move {
        let Ok((client, _)) = listener.accept().await else {
            return;
        };
        let Ok(server) = TcpStream::connect(upstream).await else {
            return;
        };
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        let (mut c_read, mut c_write) = client.into_split();
        let (mut s_read, mut s_write) = server.into_split();

        let log_c2s = Arc::clone(&log_clone);
        let c2s = tokio::spawn(async move {
            let mut buf = [0_u8; 16_384];
            while let Ok(n) = c_read.read(&mut buf).await {
                if n == 0 {
                    let _ = s_write.shutdown().await;
                    break;
                }
                log_c2s
                    .lock()
                    .unwrap()
                    .push((Direction::C2S, buf[..n].to_vec()));
                if s_write.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let log_s2c = Arc::clone(&log_clone);
        let s2c = tokio::spawn(async move {
            let mut buf = [0_u8; 16_384];
            while let Ok(n) = s_read.read(&mut buf).await {
                if n == 0 {
                    let _ = c_write.shutdown().await;
                    break;
                }
                log_s2c
                    .lock()
                    .unwrap()
                    .push((Direction::S2C, buf[..n].to_vec()));
                if c_write.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let _ = tokio::join!(c2s, s2c);
    });

    Ok((listen_addr, log, task))
}

fn contains_grease_u16(bytes: &[u8]) -> bool {
    bytes.windows(2).any(|w| {
        let v = u16::from_be_bytes([w[0], w[1]]);
        (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
    })
}

fn parse_tls_records(stream: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 5 <= stream.len() {
        let ct = stream[pos];
        let len = usize::from(u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]));
        if pos + 5 + len > stream.len() {
            break;
        }
        out.push((ct, len));
        pos += 5 + len;
    }
    out
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_wire_capture_verifies_grease_alpn_flight_padding_and_client_speaks_first()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("wire-capture")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server().await?;

    let server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        None,
    );
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    // Deterministically wait for the server's startup fallback flight probe to hit
    // our mock fallback server so target_flight_bytes is already calibrated.
    fallback.wait_first_tls_done(Duration::from_secs(5)).await?;

    let (proxy_addr, wire_log, proxy_task) = spawn_wire_recorder(server_addr).await?;
    let client_cfg = build_stealth_client_config(
        proxy_addr,
        "localhost",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        },
    );

    let (carrier, _settings) = connect_authenticated_carrier(client_cfg).await?;
    drop(carrier);
    time::timeout(Duration::from_secs(5), proxy_task).await??;

    let events = wire_log.lock().unwrap().clone();
    assert_ne!(events, [] as [(Direction, Vec<u8>); 0]);

    // Flatten C2S and S2C streams and also verify no raw "uk/1" bytes appear anywhere.
    let mut c2s_all = Vec::new();
    let mut s2c_all = Vec::new();
    for (dir, chunk) in &events {
        assert!(
            !chunk.windows(4).any(|w| w == b"uk/1"),
            "raw wire capture must NEVER contain uk/1 ALPN string"
        );
        match dir {
            Direction::C2S => c2s_all.extend_from_slice(chunk),
            Direction::S2C => s2c_all.extend_from_slice(chunk),
        }
    }

    // 1. Parse plaintext ClientHello: verify GREASE, GREASE ECH (0xfe0d),
    //    Chrome BoringSSL signature_algorithms (no 0x0807), & ALPN ["h2", "http/1.1"].
    assert_eq!(c2s_all[0], 0x16, "first C2S byte must be TLS Handshake");
    let ch_record_len = usize::from(u16::from_be_bytes([c2s_all[3], c2s_all[4]]));
    let ch_handshake = &c2s_all[5..5 + ch_record_len];
    assert!(
        contains_grease_u16(ch_handshake),
        "Chrome stealth ClientHello must contain GREASE codepoints"
    );
    assert!(
        ch_handshake.windows(2).any(|w| w == [0xfe, 0x0d]),
        "Chrome stealth ClientHello must include GREASE ECH extension (0xfe0d)"
    );
    let parsed = parse_client_hello_handshake(ch_handshake)
        .ok_or("failed to parse ClientHello handshake message")?;
    assert!(
        !parsed.signature_algorithms.contains(&0x0807),
        "Chrome ClientHello must omit 0x0807 (Ed25519) to match real Chrome JA4"
    );
    assert_eq!(parsed.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(parsed.sni.as_deref(), Some("localhost"));

    // 2. Server handshake flight: ServerHello (0x16) || CCS (0x14) ||
    //    encrypted handshake record(s) (0x17) MUST be coalesced (no isolated
    //    6-byte CCS TCP segment) and aligned to fallback_dest's flight size
    //    (mock RSA-2048 cert flight is > 1000B, vs ~600B unpadded Ed25519).
    for (dir, chunk) in &events {
        if *dir == Direction::S2C {
            assert_ne!(
                chunk.as_slice(),
                &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                "server must coalesce CCS with ServerHello + EncryptedFlight (no isolated 6B CCS chunk)"
            );
        }
    }
    let s2c_records = parse_tls_records(&s2c_all);
    assert!(
        s2c_records.len() >= 4,
        "expected ServerHello + CCS + mirrored encrypted flight + NST/v3 records, got {s2c_records:?}"
    );
    assert_eq!(
        s2c_records[0].0, 0x16,
        "first S2C record must be ServerHello"
    );
    let first_s2c_idx = events
        .iter()
        .position(|(d, _)| *d == Direction::S2C)
        .expect("S2C flight");
    let post_sh_c2s_idx = events
        .iter()
        .enumerate()
        .skip(first_s2c_idx + 1)
        .find_map(|(idx, (d, _))| (*d == Direction::C2S).then_some(idx))
        .expect("client Finished after ServerHello");
    let mut server_flight_wire = Vec::new();
    for (dir, chunk) in &events[first_s2c_idx..post_sh_c2s_idx] {
        if *dir == Direction::S2C {
            server_flight_wire.extend_from_slice(chunk);
        }
    }
    let server_flight_records = parse_tls_records(&server_flight_wire);
    let server_hs_encrypted_len: usize = server_flight_records
        .iter()
        .filter(|(ct, _)| *ct == 0x17)
        .map(|(_, len)| *len)
        .sum();
    assert!(
        server_hs_encrypted_len >= 1000,
        "REALITY server encrypted handshake flight must mirror fallback_dest (got {server_hs_encrypted_len}B across {server_flight_records:?})"
    );

    // 3. Client-speaks-first: after the initial C2S ClientHello and S2C ServerHello
    //    flight, the NEXT C2S flight carries client Finished + v3 AUTH_RESPONSE +
    //    SETTINGS + PADDING BEFORE the server sends its v3 AUTH_ACK + SETTINGS!
    let c2s_records = parse_tls_records(&c2s_all);
    // Client sends: [0]=ClientHello(0x16), [1]=CCS(0x14), [2]=Finished(0x17),
    // [3]=v3 AuthResponse+Settings+Padding(0x17).
    let c2s_app_records: Vec<_> = c2s_records.iter().filter(|(ct, _)| *ct == 0x17).collect();
    assert!(
        c2s_app_records.len() >= 2,
        "expected client Finished + v3 auth flight in C2S records: {c2s_records:?}"
    );
    // Verify causal ordering in the event log: after the server's handshake flight
    // completes, a C2S chunk precedes the server's final S2C application record.
    let last_s2c_idx = events
        .iter()
        .rposition(|(d, _)| *d == Direction::S2C)
        .expect("final S2C reply");
    let client_spoke_between = events[first_s2c_idx + 1..last_s2c_idx]
        .iter()
        .any(|(d, _)| *d == Direction::C2S);
    assert!(
        client_spoke_between,
        "client must speak first (Finished + v3 AUTH_RESPONSE) before server emits v3 AUTH_ACK + SETTINGS"
    );

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
async fn stealth_server_names_allowlist_falls_back_on_unlisted_sni() -> Result<(), TestError> {
    let dir = TempDirGuard::new("server-names")?;
    let cert_path = dir.join("fallback-ca.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&cert_path, CERT_PEM)?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server().await?;

    let mut server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        None,
    );
    server_cfg.stealth.as_mut().unwrap().server_names = Some(vec!["allowed.example".to_owned()]);
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    // 1. Listed SNI (case-insensitive) succeeds with REALITY admission.
    let allowed_cfg = build_stealth_client_config(
        server_addr,
        "ALLOWED.example",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        },
    );
    let (_carrier, settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(allowed_cfg),
    )
    .await??;
    assert_eq!(
        settings.get(SettingKey::ProtocolRevision),
        Some(PROTOCOL_REVISION_V3_0)
    );

    // 2. Unlisted SNI ("localhost") with valid credentials falls back to fallback_dest.
    let unlisted_cfg = build_stealth_client_config(
        server_addr,
        "localhost",
        Some(&cert_path),
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/sni-fallback".to_owned()),
        },
    );
    let err = connect_authenticated_carrier(unlisted_cfg)
        .await
        .err()
        .expect("unlisted SNI must fall back to fallback_dest");
    assert!(
        err.to_string().to_lowercase().contains("fell back"),
        "expected REALITY fallback detection on unlisted SNI, got: {err}"
    );
    let fallback_reqs = fallback.received_tls_requests.lock().unwrap().clone();
    assert!(
        fallback_reqs.iter().any(|req| {
            extract_h2_get_headers(req).is_ok_and(|headers| {
                headers.iter().any(|(k, v)| k == ":method" && v == "GET")
                    && headers
                        .iter()
                        .any(|(k, v)| k == ":path" && v == "/sni-fallback")
            })
        }),
        "unlisted SNI must reach fallback_dest and send benign HTTP/2 spider request with zero trailing UK bytes, got: {fallback_reqs:?}"
    );

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    fallback.stop().await;
    Ok(())
}

#[allow(clippy::unreadable_literal)]
const HPACK_HUFFMAN_CODES: [u32; 256] = [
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

const HPACK_HUFFMAN_CODE_LENS: [u8; 256] = [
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

fn decode_huff(raw: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut nbits: u8 = 0;
    for &b in raw {
        acc = (acc << 8) | u64::from(b);
        nbits += 8;
        loop {
            let mut matched = false;
            for sym in 0..=255_u8 {
                let len = HPACK_HUFFMAN_CODE_LENS[usize::from(sym)];
                if nbits >= len {
                    let shift = nbits - len;
                    let code = HPACK_HUFFMAN_CODES[usize::from(sym)];
                    if u32::try_from(acc >> shift).ok() == Some(code) {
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
        if nbits >= 30 {
            return Err("invalid HPACK Huffman code or EOS symbol".to_owned());
        }
    }
    if nbits > 7 || (nbits > 0 && acc != (1_u64 << nbits) - 1) {
        return Err("invalid HPACK Huffman EOS padding".to_owned());
    }
    String::from_utf8(out).map_err(|e| format!("invalid UTF-8 in Huffman string: {e}"))
}

#[allow(clippy::too_many_lines)]
fn extract_h2_get_headers(req: &[u8]) -> Result<Vec<(String, String)>, String> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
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

    fn decode_int(buf: &mut &[u8], prefix: u8) -> Result<usize, String> {
        let (&first, rest) = buf
            .split_first()
            .ok_or_else(|| "unexpected EOF in HPACK int".to_owned())?;
        *buf = rest;
        let mask = (1_u8 << prefix) - 1;
        let mut val = usize::from(first & mask);
        if val < usize::from(mask) {
            return Ok(val);
        }
        let mut shift = 0_u32;
        loop {
            let (&b, rest) = buf
                .split_first()
                .ok_or_else(|| "truncated HPACK varint".to_owned())?;
            *buf = rest;
            val = val
                .checked_add(usize::from(b & 0x7f) << shift)
                .ok_or_else(|| "HPACK int overflow".to_owned())?;
            if b & 0x80 == 0 {
                return Ok(val);
            }
            shift = shift.saturating_add(7);
            if shift > 28 {
                return Err("HPACK varint too large".to_owned());
            }
        }
    }

    fn decode_str(buf: &mut &[u8]) -> Result<String, String> {
        let &first = buf
            .first()
            .ok_or_else(|| "unexpected EOF in HPACK string".to_owned())?;
        let huff = (first & 0x80) != 0;
        let len = decode_int(buf, 7)?;
        if buf.len() < len {
            return Err("truncated HPACK string".to_owned());
        }
        let (slice, rest) = buf.split_at(len);
        *buf = rest;
        if huff {
            decode_huff(slice)
        } else {
            String::from_utf8(slice.to_vec()).map_err(|e| format!("invalid UTF-8 string: {e}"))
        }
    }

    fn lookup_index(
        idx: usize,
        dyn_table: &[(String, String)],
    ) -> Result<(String, String), String> {
        if idx == 0 {
            return Err("HPACK index 0 is invalid".to_owned());
        }
        if idx <= STATIC.len() {
            let (k, v) = STATIC[idx - 1];
            return Ok((k.to_owned(), v.to_owned()));
        }
        dyn_table
            .get(idx - STATIC.len() - 1)
            .cloned()
            .ok_or_else(|| format!("HPACK index {idx} out of range"))
    }

    let mut cursor = req
        .strip_prefix(H2_PREFACE)
        .ok_or_else(|| "missing HTTP/2 client connection preface".to_owned())?;
    let mut header_block = Vec::new();
    while !cursor.is_empty() {
        if cursor.len() < 9 {
            return Err(format!(
                "trailing non-HTTP/2 bytes ({} bytes)",
                cursor.len()
            ));
        }
        let frame_len =
            (usize::from(cursor[0]) << 16) | (usize::from(cursor[1]) << 8) | usize::from(cursor[2]);
        let frame_type = cursor[3];
        let flags = cursor[4];
        let stream_id =
            u32::from_be_bytes([cursor[5], cursor[6], cursor[7], cursor[8]]) & 0x7fff_ffff;
        cursor = &cursor[9..];
        if cursor.len() < frame_len {
            return Err("truncated HTTP/2 frame payload".to_owned());
        }
        let (payload, rest) = cursor.split_at(frame_len);
        cursor = rest;
        if frame_type == 0x01 && stream_id == 1 {
            let mut block = payload;
            if flags & 0x08 != 0 {
                let (&pad_len, inner) = block
                    .split_first()
                    .ok_or_else(|| "missing H2 PADDED length".to_owned())?;
                if inner.len() < usize::from(pad_len) {
                    return Err("invalid H2 PADDED length".to_owned());
                }
                block = &inner[..inner.len() - usize::from(pad_len)];
            }
            if flags & 0x20 != 0 {
                if block.len() < 5 {
                    return Err("truncated H2 PRIORITY fields".to_owned());
                }
                block = &block[5..];
            }
            header_block.extend_from_slice(block);
        }
    }
    if header_block.is_empty() {
        return Err("missing HTTP/2 HEADERS frame on stream 1".to_owned());
    }

    let mut data = header_block.as_slice();
    let mut dyn_table: Vec<(String, String)> = Vec::new();
    let mut out = Vec::new();
    while !data.is_empty() {
        let first = data[0];
        if first & 0x80 != 0 {
            let idx = decode_int(&mut data, 7)?;
            out.push(lookup_index(idx, &dyn_table)?);
        } else if first & 0x40 != 0 {
            let idx = decode_int(&mut data, 6)?;
            let name = if idx == 0 {
                decode_str(&mut data)?
            } else {
                lookup_index(idx, &dyn_table)?.0
            };
            let val = decode_str(&mut data)?;
            dyn_table.insert(0, (name.clone(), val.clone()));
            out.push((name, val));
        } else if first & 0xe0 == 0x20 {
            let _ = decode_int(&mut data, 5)?;
        } else {
            let idx = decode_int(&mut data, 4)?;
            let name = if idx == 0 {
                decode_str(&mut data)?
            } else {
                lookup_index(idx, &dyn_table)?.0
            };
            let val = decode_str(&mut data)?;
            out.push((name, val));
        }
    }
    Ok(out)
}

#[test]
fn hpack_huffman_and_h2_decoder_rejects_malformed_inputs_without_panicking() {
    // RFC 7541 Appendix C.4.1 ("www.example.com").
    let c41_authority = [
        0xf1_u8, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    assert_eq!(decode_huff(&c41_authority).unwrap(), "www.example.com");

    // Repeated 0xff bytes (>= 9 bytes) must return Err cleanly without shift-overflow panic.
    assert_eq!(
        decode_huff(&[0xff; 32]).unwrap_err(),
        "invalid HPACK Huffman code or EOS symbol"
    );
    assert_eq!(
        decode_huff(&[0xff; 9]).unwrap_err(),
        "invalid HPACK Huffman code or EOS symbol"
    );
    assert!(decode_huff(&[0xff; 4]).is_err());

    // Valid HTTP/2 preface + HEADERS frame carrying RFC 7541 C.4.1 literal :authority.
    let mut valid_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let mut hpack_block = vec![0x82_u8, 0x87, 0x84, 0x01, 0x8c];
    hpack_block.extend_from_slice(&c41_authority);
    let len_bytes = u32::try_from(hpack_block.len()).unwrap().to_be_bytes();
    valid_h2.extend_from_slice(&[len_bytes[1], len_bytes[2], len_bytes[3], 0x01, 0x05]);
    valid_h2.extend_from_slice(&1_u32.to_be_bytes());
    valid_h2.extend_from_slice(&hpack_block);

    let decoded = extract_h2_get_headers(&valid_h2).unwrap();
    assert!(decoded.contains(&(String::from(":method"), String::from("GET"))));
    assert!(decoded.contains(&(String::from(":scheme"), String::from("https"))));
    assert!(decoded.contains(&(String::from(":path"), String::from("/"))));
    assert!(decoded.contains(&(String::from(":authority"), String::from("www.example.com"))));

    // Trailing non-HTTP/2 bytes must be rejected.
    let mut with_trailing = valid_h2;
    with_trailing.extend_from_slice(b"UK01");
    assert!(
        extract_h2_get_headers(&with_trailing)
            .unwrap_err()
            .contains("trailing non-HTTP/2 bytes")
    );

    // HEADERS frame containing [0xff; 32] Huffman string must return Err without panicking.
    let mut malformed_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let mut bad_block = vec![0x01_u8, 0x80 | 32];
    bad_block.extend_from_slice(&[0xff; 32]);
    let bad_len = u32::try_from(bad_block.len()).unwrap().to_be_bytes();
    malformed_h2.extend_from_slice(&[bad_len[1], bad_len[2], bad_len[3], 0x01, 0x05]);
    malformed_h2.extend_from_slice(&1_u32.to_be_bytes());
    malformed_h2.extend_from_slice(&bad_block);
    assert!(extract_h2_get_headers(&malformed_h2).is_err());
}

async fn scrape_http_endpoint(addr: SocketAddr, path: &str) -> Result<String, TestError> {
    let mut conn = TcpStream::connect(addr).await?;
    conn.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let mut out = String::new();
    conn.read_to_string(&mut out).await?;
    Ok(out)
}

fn parse_metric_u64(metrics_body: &str, metric_prefix: &str) -> Option<u64> {
    metrics_body
        .lines()
        .find(|line| line.starts_with(metric_prefix))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|val| val.parse().ok())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_f2_forwards_partial_client_hello_on_timeout_and_eof() -> Result<(), TestError> {
    let dir = TempDirGuard::new("f2-raw-wire")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, _pub, short_id) = generate_stealth_keypair(&dir)?;

    let fb_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let fb_addr = fb_listener.local_addr()?;
    let recorded_probes: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let accept_test_probes = Arc::new(AtomicBool::new(false));
    let (fb_stop_tx, mut fb_stop_rx) = oneshot::channel::<()>();
    let recorded_clone = Arc::clone(&recorded_probes);
    let accept_clone = Arc::clone(&accept_test_probes);
    let fb_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = fb_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let recorded = Arc::clone(&recorded_clone);
                    let accept_probes = Arc::clone(&accept_clone);
                    conns.spawn(async move {
                        let mut buf = vec![0_u8; 4096];
                        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(3), tcp.read(&mut buf)).await {
                            buf.truncate(n);
                            if !accept_probes.load(Ordering::Acquire) && n > 64 && buf[0] == 0x16 {
                                // Ignore uk-server's startup TLS probe before /readyz == 200.
                                return;
                            }
                            recorded.lock().unwrap().push(buf);
                        }
                        let _ = tcp.write_all(FALLBACK_BODY).await;
                        let _ = tcp.shutdown().await;
                    });
                }
                _ = &mut fb_stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fb_addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    server_cfg
        .limits
        .as_mut()
        .unwrap()
        .handshake_timeout_seconds = Some(1);
    let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

    let ready_dl = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(time::Instant::now() < ready_dl, "server never became ready");
        tokio::task::yield_now().await;
    }
    accept_test_probes.store(true, Ordering::Release);

    // 1. Partial TLS ClientHello header that stalls until handshake_timeout_seconds = 1s.
    let partial_timeout = [0x16_u8, 0x03, 0x01, 0x02, 0x00];
    let mut client1 = TcpStream::connect(server_addr).await?;
    client1.write_all(&partial_timeout).await?;
    let mut resp1 = Vec::new();
    time::timeout(Duration::from_secs(5), client1.read_to_end(&mut resp1)).await??;
    assert_eq!(
        resp1, FALLBACK_BODY,
        "timed-out partial ClientHello must forward buffered bytes to fallback_dest"
    );
    let _ = client1.shutdown().await;
    drop(client1);

    // 2. Partial ClientHello followed immediately by EOF (FIN).
    let partial_eof = [0x16_u8, 0x03, 0x01, 0x00, 0x42];
    let mut client2 = TcpStream::connect(server_addr).await?;
    client2.write_all(&partial_eof).await?;
    client2.shutdown().await?;
    let mut resp2 = Vec::new();
    time::timeout(Duration::from_secs(3), client2.read_to_end(&mut resp2)).await??;
    assert_eq!(
        resp2, FALLBACK_BODY,
        "EOF after partial ClientHello must forward buffered bytes to fallback_dest"
    );

    // 3. Zero-byte immediate FIN -> closes cleanly without dialing fallback_dest.
    let client3 = TcpStream::connect(server_addr).await?;
    drop(client3);

    // Verify exact buffered bytes arrived at fallback_dest (only the 2 non-empty connections).
    {
        let probes = recorded_probes.lock().unwrap();
        assert_eq!(
            probes.len(),
            2,
            "0-byte disconnect must not dial fallback_dest: {probes:?}"
        );
        assert!(probes.iter().any(|p| p.as_slice() == partial_timeout));
        assert!(probes.iter().any(|p| p.as_slice() == partial_eof));
    }

    // Verify fallback byte metrics cover both directions (poll until relay_fallback records stats).
    let expected_c2u = (partial_timeout.len() + partial_eof.len()) as u64;
    let expected_u2c = (FALLBACK_BODY.len() * 2) as u64;
    let metrics_deadline = time::Instant::now() + Duration::from_secs(3);
    loop {
        let metrics_body = scrape_http_endpoint(obs_addr, "/metrics").await?;
        let c2u = parse_metric_u64(
            &metrics_body,
            "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"client_to_upstream\"}",
        )
        .expect("c2u fallback bytes metric");
        let u2c = parse_metric_u64(
            &metrics_body,
            "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"upstream_to_client\"}",
        )
        .expect("u2c fallback bytes metric");
        if c2u == expected_c2u && u2c == expected_u2c {
            break;
        }
        assert!(
            time::Instant::now() < metrics_deadline,
            "expected c2u={expected_c2u} u2c={expected_u2c}, got c2u={c2u} u2c={u2c}:\n{metrics_body}"
        );
        tokio::task::yield_now().await;
    }

    let _ = server_stop.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    let _ = fb_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(5), fb_task).await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_f3_fallback_decoupled_from_pre_auth_and_enforces_cap() -> Result<(), TestError> {
    let dir = TempDirGuard::new("f3-fallback-cap")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;

    let fb_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let fb_addr = fb_listener.local_addr()?;
    let (active_fb_tx, active_fb_rx) = watch::channel(0_usize);
    let (release_gen_tx, release_gen_rx) = watch::channel(0_u64);
    let (fb_stop_tx, mut fb_stop_rx) = oneshot::channel::<()>();

    let fb_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = fb_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let active_fb_tx = active_fb_tx.clone();
                    let mut release_rx = release_gen_rx.clone();
                    conns.spawn(async move {
                        let mut buf = [0_u8; 512];
                        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(2), tcp.read(&mut buf)).await {
                            if n > 0 && buf[0] == 0x16 {
                                // Ignore uk-server's startup TLS probe.
                                return;
                            }
                        }
                        let release_epoch = *release_rx.borrow();
                        active_fb_tx.send_modify(|n| *n += 1);
                        let _ = release_rx.wait_for(|&epoch| epoch > release_epoch).await;
                        let _ = tcp.write_all(FALLBACK_BODY).await;
                        let _ = tcp.shutdown().await;
                        active_fb_tx.send_modify(|n| *n -= 1);
                    });
                }
                _ = &mut fb_stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    // Part A: 40 concurrent slow fallback connections (> default max_pre_auth_per_source = 32)
    // must NOT block a 41st legitimate stealth client from the same IP.
    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);
    let mut cfg_a = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fb_addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    cfg_a.stealth.as_mut().unwrap().max_fallback_connections = Some(64);
    let (server_addr_a, stop_a, task_a) = start_stealth_server(cfg_a).await?;

    let ready_dl_a = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl_a,
            "server_a never became ready"
        );
        tokio::task::yield_now().await;
    }

    let mut hold_conns = Vec::with_capacity(40);
    for _ in 0..40 {
        let mut conn = TcpStream::connect(server_addr_a).await?;
        conn.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        hold_conns.push(conn);
    }

    let mut active_wait_a = active_fb_rx.clone();
    time::timeout(Duration::from_secs(5), active_wait_a.wait_for(|&n| n == 40))
        .await
        .map_err(|_| "all 40 fallback connections should be active simultaneously")??;

    let metrics_a = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_a,
            "uncrowned_king_server_stealth_active_fallbacks "
        ),
        Some(40),
        "active_fallbacks gauge should report 40:\n{metrics_a}"
    );

    // 41st connection from 127.0.0.1 is a legitimate stealth client -> must succeed!
    let legit_cfg = build_stealth_client_config(
        server_addr_a,
        "localhost",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: None,
        },
    );
    let (_carrier, _settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(legit_cfg),
    )
    .await??;

    // Release all 40 held fallback connections and verify gauge drops to 0.
    release_gen_tx.send_modify(|g| *g += 1);
    for mut conn in hold_conns {
        let mut resp = Vec::new();
        time::timeout(Duration::from_secs(5), conn.read_to_end(&mut resp)).await??;
        assert_eq!(resp, FALLBACK_BODY);
    }
    let mut active_zero_a = active_fb_rx.clone();
    time::timeout(Duration::from_secs(5), active_zero_a.wait_for(|&n| n == 0)).await??;
    let drain_deadline = time::Instant::now() + Duration::from_secs(5);
    loop {
        let m = scrape_http_endpoint(obs_addr, "/metrics").await?;
        if parse_metric_u64(&m, "uncrowned_king_server_stealth_active_fallbacks ") == Some(0) {
            break;
        }
        assert!(
            time::Instant::now() < drain_deadline,
            "active_fallbacks did not return to 0:\n{m}"
        );
        tokio::task::yield_now().await;
    }
    let _ = stop_a.send(());
    time::timeout(Duration::from_secs(5), task_a).await???;

    // Part B: max_fallback_connections = 2 fails closed cleanly on the 3rd fallback.
    let obs_probe_b = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr_b = obs_probe_b.local_addr()?;
    drop(obs_probe_b);
    let mut cfg_b = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fb_addr,
        &policy_path,
        &short_id,
        Some(obs_addr_b),
    );
    cfg_b.stealth.as_mut().unwrap().max_fallback_connections = Some(2);
    let (server_addr_b, stop_b, task_b) = start_stealth_server(cfg_b).await?;

    let ready_dl_b = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr_b, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl_b,
            "server_b never became ready"
        );
        tokio::task::yield_now().await;
    }

    let mut two_conns = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(server_addr_b).await?;
        c.write_all(b"GET /cap HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        two_conns.push(c);
    }
    let mut active_wait_b = active_fb_rx.clone();
    time::timeout(Duration::from_secs(5), active_wait_b.wait_for(|&n| n == 2)).await??;

    // 3rd fallback connection must fail closed cleanly (EOF, 0 bytes, no UK bytes).
    let mut third = TcpStream::connect(server_addr_b).await?;
    third
        .write_all(b"GET /over-cap HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut third_resp = Vec::new();
    time::timeout(Duration::from_secs(3), third.read_to_end(&mut third_resp)).await??;
    assert!(
        third_resp.is_empty(),
        "3rd fallback above cap must close cleanly without bytes"
    );

    release_gen_tx.send_modify(|g| *g += 1);
    for mut c in two_conns {
        let mut resp = Vec::new();
        time::timeout(Duration::from_secs(3), c.read_to_end(&mut resp)).await??;
        assert_eq!(resp, FALLBACK_BODY);
    }
    let _ = stop_b.send(());
    time::timeout(Duration::from_secs(5), task_b).await???;
    let _ = fb_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(5), fb_task).await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_f7b_startup_probe_wait_shutdown_and_probe_failure_metric() -> Result<(), TestError>
{
    let dir = TempDirGuard::new("f7b-startup-probe")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;

    // Part A: Hang initial fallback probe, verify shutdown aborts promptly (< 1.5s, NOT 5s probe timeout)
    // and /readyz remains 503 while probing.
    let hang_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let hang_addr = hang_listener.local_addr()?;
    let (probe_accepted_tx, mut probe_accepted_rx) = watch::channel(false);
    let (hang_stop_tx, mut hang_stop_rx) = oneshot::channel::<()>();
    let hang_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                res = hang_listener.accept() => {
                    if let Ok((tcp, _)) = res {
                        held.push(tcp);
                        let _ = probe_accepted_tx.send(true);
                    } else {
                        break;
                    }
                }
                _ = &mut hang_stop_rx => break,
            }
        }
    });

    let obs_probe_a = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr_a = obs_probe_a.local_addr()?;
    drop(obs_probe_a);
    let cfg_a = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        hang_addr,
        &policy_path,
        &short_id,
        Some(obs_addr_a),
    );
    let (_server_addr_a, stop_a, task_a) = start_stealth_server(cfg_a).await?;

    // Wait until the startup probe connects to hang_listener.
    time::timeout(
        Duration::from_secs(3),
        probe_accepted_rx.wait_for(|&accepted| accepted),
    )
    .await??;
    let readyz = scrape_http_endpoint(obs_addr_a, "/readyz").await?;
    assert!(
        readyz.starts_with("HTTP/1.1 503 Service Unavailable"),
        "/readyz must return 503 while startup probe is still running, got: {readyz}"
    );

    // Send shutdown while startup probe is blocked -> must exit in well under 5s!
    let _ = stop_a.send(());
    time::timeout(Duration::from_millis(1500), task_a).await???;
    let _ = hang_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(3), hang_task).await;

    // Part B: Closed fallback_dest fails initial probe immediately, increments
    // `stealth_probe_failures_total`, marks /readyz 200, and still serves stealth clients.
    let closed_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);

    let obs_probe_b = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr_b = obs_probe_b.local_addr()?;
    drop(obs_probe_b);
    let cfg_b = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        closed_addr,
        &policy_path,
        &short_id,
        Some(obs_addr_b),
    );
    let (server_addr_b, stop_b, task_b) = start_stealth_server(cfg_b).await?;

    // Wait until /readyz flips to 200 (after failed startup probe completes).
    let ready_deadline = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(resp) = scrape_http_endpoint(obs_addr_b, "/readyz").await {
            if resp.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_deadline,
            "server never became ready"
        );
        tokio::task::yield_now().await;
    }

    let metrics_b = scrape_http_endpoint(obs_addr_b, "/metrics").await?;
    let failures = parse_metric_u64(
        &metrics_b,
        "uncrowned_king_server_stealth_probe_failures_total ",
    )
    .expect("stealth_probe_failures_total metric");
    assert!(
        failures >= 1,
        "failed startup probe must increment stealth_probe_failures_total, got:\n{metrics_b}"
    );

    let client_cfg = build_stealth_client_config(
        server_addr_b,
        "localhost",
        None,
        ClientStealthConfig {
            mode: "reality".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: None,
            spider_path: Some("/".to_owned()),
        },
    );
    let (_carrier, _settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(client_cfg),
    )
    .await??;

    let _ = stop_b.send(());
    time::timeout(Duration::from_secs(5), task_b).await???;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_f13_xver_and_uds_fallback_probe_and_relay() -> Result<(), TestError> {
    let dir = TempDirGuard::new("f13-xver-uds")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;

    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(CERT_PEM.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(KEY_PEM.as_bytes())?;
    let mut tls_cfg =
        RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    for xver in [1_u8, 2_u8] {
        // Keep UDS path under macOS 104-byte SUN_LEN limit.
        let uds_path = PathBuf::from(format!(
            "/tmp/uk-fb-{}-x{xver}-{}.sock",
            std::process::id(),
            NEXT_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&uds_path);
        let uds_listener = tokio::net::UnixListener::bind(&uds_path)?;
        let seen_proxy_headers: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let (fb_stop_tx, mut fb_stop_rx) = oneshot::channel::<()>();
        let headers_clone = Arc::clone(&seen_proxy_headers);
        let acceptor_clone = acceptor.clone();

        let fb_task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    res = uds_listener.accept() => {
                        let Ok((mut unix, _)) = res else { break };
                        let headers = Arc::clone(&headers_clone);
                        let acceptor = acceptor_clone.clone();
                        conns.spawn(async move {
                            const V2_SIG: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
                            let mut buf = Vec::with_capacity(1024);
                            let mut tmp = [0_u8; 512];
                            // Read until complete PROXY v1 or v2 header is buffered.
                            let payload_offset = loop {
                                let n = match time::timeout(Duration::from_secs(3), unix.read(&mut tmp)).await {
                                    Ok(Ok(n)) if n > 0 => n,
                                    _ => return,
                                };
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.starts_with(b"PROXY ") {
                                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                                        let end = pos + 2;
                                        headers.lock().unwrap().push(buf[..end].to_vec());
                                        break end;
                                    }
                                } else if buf.starts_with(V2_SIG) && buf.len() >= 16 {
                                    let addr_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
                                    let end = 16 + addr_len;
                                    if buf.len() >= end {
                                        headers.lock().unwrap().push(buf[..end].to_vec());
                                        break end;
                                    }
                                } else if buf.len() >= 16 && !buf.starts_with(b"PROXY ") && !buf.starts_with(V2_SIG) {
                                    return;
                                }
                            };
                            let mut remaining = buf[payload_offset..].to_vec();
                            if remaining.is_empty() {
                                if let Ok(Ok(n)) = time::timeout(Duration::from_secs(3), unix.read(&mut tmp)).await {
                                    remaining.extend_from_slice(&tmp[..n]);
                                }
                            }
                            if remaining.first() == Some(&0x16) {
                                // Replay initial bytes + stream to rustls acceptor for probe handshake.
                                let (mut client_side, server_side) = tokio::io::duplex(16 * 1024);
                                let relay = tokio::spawn(async move {
                                    let _ = client_side.write_all(&remaining).await;
                                    let _ = tokio::io::copy_bidirectional(&mut unix, &mut client_side).await;
                                });
                                if let Ok(mut tls) = acceptor.accept(server_side).await {
                                    let _ = tls.flush().await;
                                    let _ = tls.write_all(FALLBACK_BODY).await;
                                    let _ = tls.shutdown().await;
                                }
                                let _ = relay.await;
                            } else {
                                let _ = unix.write_all(FALLBACK_BODY).await;
                                let _ = unix.shutdown().await;
                            }
                        });
                    }
                    _ = &mut fb_stop_rx => break,
                }
            }
            while conns.join_next().await.is_some() {}
        });

        let mut server_cfg = build_stealth_server_config(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            "reality",
            None,
            None,
            &stealth_key_path,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            &policy_path,
            &short_id,
            None,
        );
        let st = server_cfg.stealth.as_mut().unwrap();
        st.fallback_dest = format!("unix://{}", uds_path.display());
        st.xver = xver;

        let (server_addr, server_stop, server_task) = start_stealth_server(server_cfg).await?;

        // Plaintext HTTP probe relayed over UDS with PROXY header v1/v2.
        let mut probe_tcp = TcpStream::connect(server_addr).await?;
        let local_client_addr = probe_tcp.local_addr()?;
        probe_tcp
            .write_all(b"GET /uds-xver HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        time::timeout(Duration::from_secs(3), probe_tcp.read_to_end(&mut resp)).await??;
        assert_eq!(resp, FALLBACK_BODY);

        // Legitimate stealth client still works with UDS + xver.
        let legit_cfg = build_stealth_client_config(
            server_addr,
            "localhost",
            None,
            ClientStealthConfig {
                mode: "reality".to_owned(),
                fingerprint: Some("firefox".to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: short_id.to_hex(),
                pinned_cert_sha256: None,
                spider_path: Some("/".to_owned()),
            },
        );
        let (_carrier, _settings) = time::timeout(
            Duration::from_secs(5),
            connect_authenticated_carrier(legit_cfg),
        )
        .await??;

        let headers = seen_proxy_headers.lock().unwrap().clone();
        assert!(
            headers.len() >= 2,
            "expected PROXY headers for both startup probe and fallback relay (xver={xver}), got {headers:?}"
        );
        if xver == 1 {
            let expected_client_port = local_client_addr.port().to_string();
            let expected_server_port = server_addr.port().to_string();
            assert!(
                headers.iter().any(|h| {
                    let s = String::from_utf8_lossy(h);
                    s.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 ")
                        && s.contains(&expected_client_port)
                        && s.contains(&expected_server_port)
                }),
                "expected PROXY v1 TCP4 header with client/server ports, got {headers:?}"
            );
        } else {
            assert!(
                headers
                    .iter()
                    .all(|h| { h.starts_with(b"\r\n\r\n\0\r\nQUIT\n") && h.len() >= 16 }),
                "expected PROXY v2 binary headers, got {headers:?}"
            );
        }

        let _ = server_stop.send(());
        time::timeout(Duration::from_secs(5), server_task).await???;
        let _ = fb_stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(3), fb_task).await;
        let _ = fs::remove_file(&uds_path);
    }
    Ok(())
}

const ROTATED_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUbKiGvhPFpGKNHR7j/6IXUhFdHiswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MDcxMzA5MTEzMloXDTM2MDcx
MDA5MTEzMlowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAkFhamPCkNJ11kWw3cFy+/8mokhXfr21B6uD5uCXYru+2
RxnV0ALFBzfA42ZcRuesSmlwauQKBnwYD6VfYNJWL0n+UibPI57cNW5yDQg04PY9
hMoexD9Ls9e2DSpP7Xa2ROx5kbI+1epR1Couu7vFcIVHahz7y8O/QH97xqrMBzmP
4EEEQKYi61YvUbHRYdFLOJZA2qe2T9CMJVQkwGI2vGHlUpNdP7BYFqj787Y/d+DI
2nnS/UFm7Hr1S3oBdwkcoqdPC4wqSq4akyYppKuWS9/fpyC+Oo2XCAFQ47YsPguV
2UjmoBG4hIycdi9ffAKUH9O3lzp7FYT5uIhwG4PwywIDAQABo4GSMIGPMB0GA1Ud
DgQWBBQgGGr6Btii4e151B3kGUK0enNy9DAfBgNVHSMEGDAWgBQgGGr6Btii4e15
1B3kGUK0enNy9DAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZI
hvcNAQELBQADggEBABhyQN2prI40OBsUAMkNtwIGP1ApVuTMKHd7KyA/NB+WIW1Q
W5tBG2g375X5BX8H9+FlVV57Y5lLf0ypUI7Dp6Kwx3Opd77r1IUGT4/SltUxAa04
0epEQiIKXl/m7dV+XqKMzftn/q92ZXib3/Cy+3SdYoUoD/p4sXcvJ27Dt6pZFHru
Eyk0ziHhZXvMWYm8k5HUx4/KJrJ14v50Y3ySU7B9FnqwMztL4voIQpA7GeSfsQZY
a2QH+2MZeMVBaZQ8jAjq24WcpAM1Hx26UOmIy85/NvPFZBbT8ggH2r8CKYjiDqcL
C2n4SLoR1xpiEaImSSin581IyIJ4vFLJYsUfPJ8=
-----END CERTIFICATE-----
";

const ROTATED_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCQWFqY8KQ0nXWR
bDdwXL7/yaiSFd+vbUHq4Pm4Jdiu77ZHGdXQAsUHN8DjZlxG56xKaXBq5AoGfBgP
pV9g0lYvSf5SJs8jntw1bnINCDTg9j2Eyh7EP0uz17YNKk/tdrZE7HmRsj7V6lHU
Ki67u8VwhUdqHPvLw79Af3vGqswHOY/gQQRApiLrVi9RsdFh0Us4lkDap7ZP0Iwl
VCTAYja8YeVSk10/sFgWqPvztj934MjaedL9QWbsevVLegF3CRyip08LjCpKrhqT
Jimkq5ZL39+nIL46jZcIAVDjtiw+C5XZSOagEbiEjJx2L198ApQf07eXOnsVhPm4
iHAbg/DLAgMBAAECggEARtPz8KP0DxVMgUUWlv4LgrvTCYvOLOhxte0a2+9GOeDK
Em1s6xrQz0/eSDcMBIbdlc3TKcAn4zK1I8hD2uCbBa1LK8h7T8E90MIXGKn0OIbb
fPMo0ac1YFPystcWTTE5EuzuYj2Sc6j86hygveHPaf0cI8eBDmVIzT9A3yUj5E7v
zKesn/CDhLvbaWwbGAEAX20MLJmZ4LYzIDsBj/hTFBGYPgH56Ri3MnQjFHod4Wel
8H0+W8OkVwhFe8NS65W4reWCCFF+yyEWk1x5C7gXCAwlGr/3+r2cEXkDo9AAS1CC
MDBkU3aQcG1XR9+l/jFhhIGkeViqB/cuq5qk7ozbYQKBgQDC/18ZShjY5r+hnfrf
WU/NayJFY0ZjNE2uFMKztgVu/d4QRPOBqJSIHDIGLr7Si8Lkmz6pKHvqlluRhfds
I2zD7HLGsyDLQvrVMedOb3DOoMtgZ2PtQJNIEH3Ln9ePm+trK2TvOV3fIu8V76Jy
McKFtQscTw2e1vEmvNa2LWhCaQKBgQC9gGtC7ozhJlSbISVrew84ejh8vCFpke8S
C2yqMMQFqMr3bj/mdL7MHbhOHL9dCV48MhYnxO39Jqf1lE57q4YFy9MwloxmNKW1
VeKe1R57TubbcU7nuPVFV3qw9nZv9p0zirtAVpU/v3lCRt+blS5m3IA4Wr8WWj05
AE0NE/iLEwKBgQCmGQDYedVQbL0u3XKkbV8civVWRYnfVt4UOnreuV1Hfdd55EHH
X+GlTt8NhSPmFEaek958GI/08r5s5sAqzMII4Y+i0VJN0W/3ydpNZX+hgjW6mFb1
8NuDtwhwOmdTXGzbjMsdOrBLMWaWONkWjGw1mFEue+gONOiVJqV96I+2gQKBgG7Y
smVJYrDEmhLP9bKEHigcHfSgmy7EhUJZ2mtG8TKaRHctT0V/nqeI7ukKGcnTFANE
DP+gStGcjfyxjqL6dv/m9RbjySZzv0ZuAYyE/zqDsbhE9DHJV/cCr6rZz/e4GsYu
bU+6Fb1fRA/Hoz6/qY/ThVDxi/sIN+2ixm9S8jxvAoGAEJsnJ2UltVmxABZ7SI5l
1DAVywgdd2a0KD2tAJ/2xtWwLUDSXcEdjV6OmVFP+a1NmdJy8c8464LhVi1zuklQ
ynyYvuWbr7hzVILrpTzcxdlFzLwlD9SUIu7xUP9k3Xg8CjTZfakgwNWRUo5L/BcT
w/AVoMNYXILLNFPO133rNMo=
-----END PRIVATE KEY-----
";

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_client_reload_rotates_short_id_and_ca_without_dropping_active_flow()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("stealth-client-reload")?;
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    let client_ca_path = dir.join("client-ca.pem");
    let fallback_ca_path = dir.join("fallback-ca.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    fs::write(&client_ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&fallback_ca_path, OWN_CERT_CA_PEM)?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, spki_a) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (_, spki_b) = cert_pin_and_spki_from_pem(OWN_CERT_B_PEM)?;
    let (pin_rotated, spki_rotated) = cert_pin_and_spki_from_pem(ROTATED_CERT_PEM)?;
    assert_ne!(spki_a, spki_b);
    assert_ne!(spki_rotated, spki_b);

    let mut rng = rand::rngs::OsRng;
    let stealth_priv = StealthPrivateKey::generate(&mut rng)?;
    let stealth_pub = stealth_priv.public_key()?;
    let sid1 = ShortId::generate(&mut rng);
    let sid2 = ShortId::generate(&mut rng);
    let stealth_key_path = dir.join("stealth.key");
    write_owner_only(&stealth_key_path, stealth_priv.to_hex().as_bytes())?;

    let fallback = spawn_mock_fallback_server_with_cert_and_alpn(
        OWN_CERT_B_PEM,
        OWN_CERT_B_KEY_PEM,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .await?;
    let (echo_addr, echo_stop, echo_task) = spawn_echo_target().await?;

    let mut server_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &sid1,
        None,
    );
    set_own_cert_server_fields(
        &mut server_cfg,
        Some(&fallback_ca_path),
        &["localhost"],
        None,
    );
    let k2_secret = "fedcba9876543210fedcba9876543210".to_owned();
    server_cfg.credentials.push(CredentialConfig {
        key_id: "k2".to_owned(),
        secret: k2_secret.clone(),
        status: Some("active".to_owned()),
        not_before: None,
        not_after: None,
        policy_group: Some("default".to_owned()),
        short_id: Some(sid2.to_hex()),
    });

    let server_listener = TcpListener::bind(&server_cfg.listen).await?;
    let server_addr = server_listener.local_addr()?;
    let (server_reload_handle, server_reload_rx) = uk_server::server_reload_channel();
    let (server_stop_tx, server_stop_rx) = oneshot::channel();
    let mut rotated_server_cfg = server_cfg.clone();
    rotated_server_cfg.listen = server_addr.to_string();
    // Retire k1/sid1 after reload so any new connection MUST authenticate via k2/sid2.
    rotated_server_cfg.credentials[0].status = Some("retired".to_owned());

    let server_task = tokio::spawn(async move {
        uk_server::run_on_listener_until_shutdown_with_reload(
            server_cfg,
            server_listener,
            server_reload_rx,
            async move {
                let _ = server_stop_rx.await;
            },
        )
        .await
    });

    let client_obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client_obs_addr = client_obs_probe.local_addr()?;
    drop(client_obs_probe);

    let mut initial_client_cfg = build_stealth_client_config(
        server_addr,
        "localhost",
        Some(&client_ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: stealth_pub.to_hex(),
            short_id: sid1.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: None,
        },
    );
    initial_client_cfg.observability_listen = Some(client_obs_addr.to_string());

    let socks_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let socks_addr = socks_listener.local_addr()?;
    let (client_reload_handle, client_reload_rx) = uk_client::client_reload_channel();
    let (client_stop_tx, client_stop_rx) = oneshot::channel();
    let initial_for_spawn = initial_client_cfg.clone();
    let client_task = tokio::spawn(async move {
        uk_client::run_socks5_listener_on_until_shutdown_with_reload(
            initial_for_spawn,
            socks_listener,
            client_reload_rx,
            async move {
                let _ = client_stop_rx.await;
            },
        )
        .await
    });

    // Open a persistent SOCKS5 TCP echo stream over k1/sid1 and keep it open across reload.
    let mut old_socks = TcpStream::connect(socks_addr).await?;
    old_socks.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0_u8; 2];
    old_socks.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [0x05, 0x00]);
    let SocketAddr::V4(v4) = echo_addr else {
        return Err("expected IPv4 echo addr".into());
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    old_socks.write_all(&req).await?;
    let mut reply_head = [0_u8; 10];
    old_socks.read_exact(&mut reply_head).await?;
    assert_eq!(reply_head[1], 0x00);

    old_socks.write_all(b"before-reload-").await?;
    let mut part1 = [0_u8; 14];
    old_socks.read_exact(&mut part1).await?;
    assert_eq!(&part1, b"before-reload-");

    // 1. Incompatible stealth client reload (keep_health_session = true) must be rejected and increment metric.
    let mut bad_reload = initial_client_cfg.clone();
    bad_reload.keep_health_session = Some(true);
    let rejection = client_reload_handle
        .reload(bad_reload)
        .await
        .expect_err("keep_health_session reload must fail");
    assert!(
        rejection.to_string().contains("requires a restart"),
        "unexpected rejection error: {rejection}"
    );
    let m_client = scrape_http_endpoint(client_obs_addr, "/metrics").await?;
    assert_eq!(
        parse_metric_u64(
            &m_client,
            "uncrowned_king_client_config_reload_failures_total "
        ),
        Some(1),
        "expected reload failure counter == 1:\n{m_client}"
    );

    // 2. Rotate server cert + revoke sid1, rotate client ca_cert_path + pin in place + switch to k2/sid2.
    fs::write(&cert_path, ROTATED_CERT_PEM)?;
    write_owner_only(&key_path, ROTATED_KEY_PEM.as_bytes())?;
    assert_eq!(server_reload_handle.reload(rotated_server_cfg).await?, 2);

    fs::write(&client_ca_path, ROTATED_CERT_PEM)?;
    let mut rotated_client_cfg = initial_client_cfg.clone();
    rotated_client_cfg.key_id = "k2".to_owned();
    rotated_client_cfg.secret = k2_secret;
    let rotated_stealth = rotated_client_cfg.stealth.as_mut().unwrap();
    rotated_stealth.short_id = sid2.to_hex();
    rotated_stealth.pinned_cert_sha256 = Some(vec![pin_rotated.to_colon_hex()]);
    assert_eq!(client_reload_handle.reload(rotated_client_cfg).await?, 2);

    // 3. New SOCKS5 request completes using k2/sid2 and refreshed CA_CERT_BUNDLES.
    time::timeout(
        Duration::from_secs(10),
        socks5_tcp_echo(socks_addr, echo_addr, b"new-flow-over-sid2"),
    )
    .await??;

    // 4. Existing sid1 SOCKS5 stream finishes cleanly with full byte integrity.
    old_socks.write_all(b"after-reload").await?;
    old_socks.shutdown().await?;
    let mut rest = Vec::new();
    old_socks.read_to_end(&mut rest).await?;
    assert_eq!(&rest, b"after-reload");

    let _ = client_stop_tx.send(());
    time::timeout(Duration::from_secs(5), client_task).await???;
    let _ = server_stop_tx.send(());
    time::timeout(Duration::from_secs(5), server_task).await???;
    let _ = echo_stop.send(());
    let _ = time::timeout(Duration::from_secs(5), echo_task).await;
    fallback.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_active_fallbacks_decrements_cleanly_on_unreachable_fallback_dest_and_shutdown()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("active-fallbacks-err-shutdown")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, _server_pub, short_id) = generate_stealth_keypair(&dir)?;

    // 1. Unreachable fallback_dest (ConnectionRefused) -> active_fallbacks == 0, fallback_bytes == 0.
    let dead_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let dead_addr = dead_probe.local_addr()?;
    drop(dead_probe);

    let obs_probe1 = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr1 = obs_probe1.local_addr()?;
    drop(obs_probe1);

    let mut cfg1 = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        dead_addr,
        &policy_path,
        &short_id,
        Some(obs_addr1),
    );
    cfg1.limits.as_mut().unwrap().shutdown_timeout_seconds = Some(1);
    let (srv_addr1, stop1, task1) = start_stealth_server(cfg1).await?;

    // Generous readiness budgets: loaded CI runners can take seconds to
    // schedule the freshly spawned server task and its observability
    // listener; the assertions below are unchanged.
    let ready_dl = time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr1, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl,
            "server1 never became ready"
        );
        tokio::task::yield_now().await;
    }

    let mut probe_tcp = TcpStream::connect(srv_addr1).await?;
    probe_tcp
        .write_all(b"GET /dead HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut resp = Vec::new();
    time::timeout(Duration::from_secs(3), probe_tcp.read_to_end(&mut resp)).await??;
    assert!(
        resp.is_empty(),
        "unreachable fallback_dest must close with 0 bytes, got {resp:?}"
    );

    let m_dl = time::Instant::now() + Duration::from_secs(30);
    loop {
        let m = scrape_http_endpoint(obs_addr1, "/metrics").await?;
        if parse_metric_u64(&m, "uncrowned_king_server_stealth_fallback_total ") == Some(1) {
            assert_eq!(
                parse_metric_u64(&m, "uncrowned_king_server_stealth_active_fallbacks "),
                Some(0),
                "active_fallbacks must drop to 0 after ConnectionRefused:\n{m}"
            );
            assert_eq!(
                parse_metric_u64(
                    &m,
                    "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"client_to_upstream\"}"
                ),
                Some(0),
                "client_to_upstream fallback bytes must stay 0 on connect failure:\n{m}"
            );
            assert_eq!(
                parse_metric_u64(
                    &m,
                    "uncrowned_king_server_stealth_fallback_bytes_total{direction=\"upstream_to_client\"}"
                ),
                Some(0),
                "upstream_to_client fallback bytes must stay 0 on connect failure:\n{m}"
            );
            break;
        }
        assert!(
            time::Instant::now() < m_dl,
            "stealth_fallback_total never reached 1:\n{m}"
        );
        tokio::task::yield_now().await;
    }
    let _ = stop1.send(());
    time::timeout(Duration::from_secs(3), task1).await???;

    // 2. Active fallback held open across server shutdown -> exits cleanly within bounded timeout.
    let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let hold_addr = hold_listener.local_addr()?;
    let (fb_accepted_tx, fb_accepted_rx) = oneshot::channel::<()>();
    let mut fb_accepted_tx = Some(fb_accepted_tx);
    let (hold_stop_tx, mut hold_stop_rx) = oneshot::channel::<()>();
    let hold_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                res = hold_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let mut prefix = [0_u8; 64];
                    if let Ok(Ok(n)) = time::timeout(Duration::from_secs(2), tcp.read(&mut prefix)).await {
                        if n > 0 && prefix[0] == 0x16 {
                            // Reject startup TLS probe immediately so /readyz flips to 200 without blocking.
                            drop(tcp);
                            continue;
                        }
                    }
                    held.push(tcp);
                    if let Some(tx) = fb_accepted_tx.take() {
                        let _ = tx.send(());
                    }
                }
                _ = &mut hold_stop_rx => break,
            }
        }
    });

    let obs_probe2 = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr2 = obs_probe2.local_addr()?;
    drop(obs_probe2);
    let mut cfg2 = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        hold_addr,
        &policy_path,
        &short_id,
        Some(obs_addr2),
    );
    cfg2.limits.as_mut().unwrap().shutdown_timeout_seconds = Some(1);
    let (srv_addr2, stop2, task2) = start_stealth_server(cfg2).await?;

    let ready_dl2 = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr2, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl2,
            "server2 never became ready"
        );
        tokio::task::yield_now().await;
    }

    let mut held_client = TcpStream::connect(srv_addr2).await?;
    held_client
        .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    time::timeout(Duration::from_secs(3), fb_accepted_rx).await??;

    let active_dl = time::Instant::now() + Duration::from_secs(3);
    loop {
        let m = scrape_http_endpoint(obs_addr2, "/metrics").await?;
        if parse_metric_u64(&m, "uncrowned_king_server_stealth_active_fallbacks ") == Some(1) {
            break;
        }
        assert!(
            time::Instant::now() < active_dl,
            "active_fallbacks never reached 1:\n{m}"
        );
        tokio::task::yield_now().await;
    }

    let _ = stop2.send(());
    time::timeout(Duration::from_secs(5), task2).await???;
    drop(held_client);
    let _ = hold_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(3), hold_task).await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_pre_auth_partial_client_hello_cancels_promptly_on_shutdown_without_fallback_dial()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("preauth-partial-ch-shutdown")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, _server_pub, short_id) = generate_stealth_keypair(&dir)?;

    let fallback_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let fallback_addr = fallback_listener.local_addr()?;
    let fallback_conns = Arc::new(AtomicUsize::new(0));
    let accept_post_ready = Arc::new(AtomicBool::new(false));
    let fallback_conns_srv = Arc::clone(&fallback_conns);
    let post_ready_srv = Arc::clone(&accept_post_ready);
    let (fb_stop_tx, mut fb_stop_rx) = oneshot::channel::<()>();
    let fb_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                res = fallback_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    if !post_ready_srv.load(Ordering::Acquire) {
                        let mut prefix = [0_u8; 128];
                        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(2), tcp.read(&mut prefix)).await {
                            if n > 64 && prefix[0] == 0x16 {
                                // Drop uk-server's startup TLS probe immediately so /readyz flips to 200.
                                drop(tcp);
                                continue;
                            }
                        }
                    }
                    fallback_conns_srv.fetch_add(1, Ordering::AcqRel);
                    held.push(tcp);
                }
                _ = &mut fb_stop_rx => break,
            }
        }
    });

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        fallback_addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    {
        let limits = cfg.limits.as_mut().unwrap();
        limits.handshake_timeout_seconds = Some(10);
        limits.shutdown_timeout_seconds = Some(10);
    }
    cfg.stealth.as_mut().unwrap().fallback_idle_timeout_seconds = Some(60);

    let (srv_addr, stop_tx, srv_task) = start_stealth_server(cfg).await?;

    let ready_dl = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl,
            "stealth server never became ready"
        );
        tokio::task::yield_now().await;
    }
    accept_post_ready.store(true, Ordering::Release);

    // Hold open a socket with 5 partial TLS ClientHello header bytes (advertising 512B body).
    let mut probe_tcp = TcpStream::connect(srv_addr).await?;
    probe_tcp.write_all(b"\x16\x03\x01\x02\x00").await?;
    probe_tcp.flush().await?;

    // Wait deterministically until server has accepted the connection and observe 0 fallbacks.
    let accept_dl = time::Instant::now() + Duration::from_secs(3);
    loop {
        let m = scrape_http_endpoint(obs_addr, "/metrics").await?;
        if parse_metric_u64(&m, "uncrowned_king_server_accepted_connections_total ") == Some(1) {
            assert_eq!(
                parse_metric_u64(&m, "uncrowned_king_server_stealth_fallback_total "),
                Some(0),
                "partial ClientHello must not enter fallback before handshake timeout:\n{m}"
            );
            assert_eq!(
                parse_metric_u64(&m, "uncrowned_king_server_stealth_active_fallbacks "),
                Some(0),
                "stealth_active_fallbacks must remain 0:\n{m}"
            );
            break;
        }
        assert!(
            time::Instant::now() < accept_dl,
            "server never recorded accepted connection:\n{m}"
        );
        tokio::task::yield_now().await;
    }

    // Trigger shutdown: admit_or_fallback must cancel promptly (< 2s, well under 10s timeouts)
    // and must NEVER dial fallback_dest post-shutdown.
    let _ = stop_tx.send(());
    time::timeout(Duration::from_secs(2), srv_task).await???;

    let mut eof_buf = Vec::new();
    let read_res =
        time::timeout(Duration::from_secs(2), probe_tcp.read_to_end(&mut eof_buf)).await?;
    assert!(
        matches!(read_res, Ok(0))
            || matches!(
                read_res,
                Err(ref err) if err.kind() == std::io::ErrorKind::ConnectionReset
            ),
        "server must close pre-auth socket with 0 bytes, got {read_res:?}"
    );
    assert_eq!(eof_buf, [] as [u8; 0]);
    assert_eq!(
        fallback_conns.load(Ordering::Acquire),
        0,
        "fallback_dest must receive zero connections on pre-auth shutdown"
    );

    let _ = fb_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(3), fb_task).await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_active_fallback_relay_cancels_promptly_on_shutdown_and_decrements_active_gauge()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("active-fallback-prompt-shutdown")?;
    let policy_path = dir.join("policy.toml");
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;
    let (stealth_key_path, _server_pub, short_id) = generate_stealth_keypair(&dir)?;

    let hold_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let hold_addr = hold_listener.local_addr()?;
    let (fb_ready_tx, fb_ready_rx) = oneshot::channel::<()>();
    let mut fb_ready_tx = Some(fb_ready_tx);
    let (hold_stop_tx, mut hold_stop_rx) = oneshot::channel::<()>();
    let hold_task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                res = hold_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let mut buf = [0_u8; 64];
                    if let Ok(Ok(n)) = time::timeout(Duration::from_secs(2), tcp.read(&mut buf)).await {
                        if n > 0 && buf[0] == 0x16 {
                            // Drop uk-server's startup TLS probe immediately so /readyz flips to 200.
                            drop(tcp);
                            continue;
                        }
                        if n > 0 {
                            if let Some(tx) = fb_ready_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                    held.push(tcp);
                }
                _ = &mut hold_stop_rx => break,
            }
        }
    });

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "reality",
        None,
        None,
        &stealth_key_path,
        hold_addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    cfg.limits.as_mut().unwrap().shutdown_timeout_seconds = Some(15);
    cfg.stealth.as_mut().unwrap().fallback_idle_timeout_seconds = Some(60);

    let (srv_addr, stop_tx, srv_task) = start_stealth_server(cfg).await?;

    let ready_dl = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                break;
            }
        }
        assert!(
            time::Instant::now() < ready_dl,
            "stealth server never became ready"
        );
        tokio::task::yield_now().await;
    }

    let mut held_client = TcpStream::connect(srv_addr).await?;
    held_client
        .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    held_client.flush().await?;
    time::timeout(Duration::from_secs(3), fb_ready_rx).await??;

    let active_dl = time::Instant::now() + Duration::from_secs(3);
    loop {
        let m = scrape_http_endpoint(obs_addr, "/metrics").await?;
        if parse_metric_u64(&m, "uncrowned_king_server_stealth_active_fallbacks ") == Some(1) {
            assert_eq!(
                parse_metric_u64(&m, "uncrowned_king_server_stealth_fallback_total "),
                Some(1)
            );
            break;
        }
        assert!(
            time::Instant::now() < active_dl,
            "active_fallbacks never reached 1:\n{m}"
        );
        tokio::task::yield_now().await;
    }

    // Shutdown must cancel the active fallback relay promptly (< 2s, NOT 15s+2s or 60s).
    let _ = stop_tx.send(());
    time::timeout(Duration::from_secs(2), srv_task).await???;

    let mut eof_buf = Vec::new();
    let read_n = time::timeout(
        Duration::from_secs(2),
        held_client.read_to_end(&mut eof_buf),
    )
    .await??;
    assert_eq!(read_n, 0);

    let _ = hold_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(3), hold_task).await;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadCloseOutcome {
    CleanEof,
    TimedOut,
    IoError(String),
}

type AppStreamsLog = Arc<Mutex<Vec<(Option<Vec<u8>>, Vec<u8>, ReadCloseOutcome)>>>;

struct WaitForEofFallbackServer {
    addr: SocketAddr,
    received_app_streams: AppStreamsLog,
    recorded_count_rx: watch::Receiver<usize>,
    stop_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl WaitForEofFallbackServer {
    async fn wait_for_recorded_total(
        &self,
        min_total: usize,
        timeout: Duration,
    ) -> Result<(), TestError> {
        let mut rx = self.recorded_count_rx.clone();
        time::timeout(timeout, rx.wait_for(|&count| count >= min_total)).await??;
        Ok(())
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(5), self.task).await;
    }
}

async fn spawn_wait_for_eof_fallback_server(
    cert_pem: &str,
    key_pem: &str,
    alpn_protocols: Vec<Vec<u8>>,
    send_server_settings_ping: bool,
) -> Result<WaitForEofFallbackServer, TestError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut tls_cfg =
        RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = alpn_protocols;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let received_app_streams: AppStreamsLog = Arc::new(Mutex::new(Vec::new()));
    let (recorded_count_tx, recorded_count_rx) = watch::channel(0_usize);
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let log_srv = Arc::clone(&received_app_streams);
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let acceptor = acceptor.clone();
                    let log = Arc::clone(&log_srv);
                    let count_tx = recorded_count_tx.clone();
                    conns.spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                            let _ = tls.flush().await;
                            if send_server_settings_ping && alpn.as_deref() == Some(b"h2") {
                                // Send empty HTTP/2 SETTINGS + 8B PING so client emits SETTINGS ACK + PING ACK.
                                let server_frames = [
                                    0x00_u8, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                ];
                                let _ = tls.write_all(&server_frames).await;
                                let _ = tls.flush().await;
                            }
                            let mut app = Vec::new();
                            // Read continuously until client encrypted close_notify EOF; never close early.
                            let close_outcome =
                                match time::timeout(Duration::from_secs(5), tls.read_to_end(&mut app)).await {
                                    Ok(Ok(_)) => ReadCloseOutcome::CleanEof,
                                    Ok(Err(err)) => ReadCloseOutcome::IoError(err.to_string()),
                                    Err(_) => ReadCloseOutcome::TimedOut,
                                };
                            log.lock().unwrap().push((alpn, app, close_outcome));
                            count_tx.send_modify(|n| *n += 1);
                        }
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    Ok(WaitForEofFallbackServer {
        addr,
        received_app_streams,
        recorded_count_rx,
        stop_tx,
        task,
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[allow(clippy::too_many_lines)]
fn verify_strict_h2_spider_stream(
    app: &[u8],
    expected_authority: &str,
    expected_path: &str,
    expected_profile: FingerprintProfile,
    expect_acks: bool,
) -> Result<(), String> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if contains_subslice(app, KEY_ID.as_bytes()) || contains_subslice(app, b"uk/1") {
        return Err("fallback stream unexpectedly contains UK credential or protocol bytes".into());
    }
    let mut cursor = app
        .strip_prefix(H2_PREFACE)
        .ok_or_else(|| "missing HTTP/2 client connection preface".to_owned())?;

    let mut seen_settings = false;
    let mut seen_settings_ack = false;
    let mut seen_window_update = false;
    let mut seen_headers = false;
    let mut seen_ping_ack = false;
    let mut seen_goaway = false;

    while !cursor.is_empty() {
        if cursor.len() < 9 {
            return Err(format!(
                "trailing non-HTTP/2 bytes after frame sequence: {} bytes",
                cursor.len()
            ));
        }
        let frame_len =
            (usize::from(cursor[0]) << 16) | (usize::from(cursor[1]) << 8) | usize::from(cursor[2]);
        let frame_type = cursor[3];
        let flags = cursor[4];
        let stream_id =
            u32::from_be_bytes([cursor[5], cursor[6], cursor[7], cursor[8]]) & 0x7fff_ffff;
        cursor = &cursor[9..];
        if cursor.len() < frame_len {
            return Err(format!(
                "truncated HTTP/2 frame (type={frame_type}, need={frame_len}, have={})",
                cursor.len()
            ));
        }
        let (payload, rest) = cursor.split_at(frame_len);
        cursor = rest;

        match frame_type {
            0x04 => {
                if stream_id != 0 {
                    return Err(format!("SETTINGS frame must use stream 0, got {stream_id}"));
                }
                if flags == 0x01 {
                    if !payload.is_empty() {
                        return Err(format!(
                            "SETTINGS ACK must have empty payload, got {} bytes",
                            payload.len()
                        ));
                    }
                    seen_settings_ack = true;
                } else if flags == 0x00 {
                    if payload.is_empty() || payload.len() % 6 != 0 {
                        return Err(format!(
                            "SETTINGS payload length {} is not a positive multiple of 6",
                            payload.len()
                        ));
                    }
                    seen_settings = true;
                } else {
                    return Err(format!("unexpected SETTINGS flags {flags:#x}"));
                }
            }
            0x08 => {
                if stream_id != 0 || flags != 0x00 || payload.len() != 4 {
                    return Err(format!(
                        "invalid WINDOW_UPDATE frame (stream={stream_id}, flags={flags:#x}, len={})",
                        payload.len()
                    ));
                }
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7fff_ffff;
                if inc == 0 {
                    return Err("WINDOW_UPDATE increment must be > 0".into());
                }
                seen_window_update = true;
            }
            0x06 => {
                if stream_id != 0 || flags != 0x01 || payload.len() != 8 {
                    return Err(format!(
                        "invalid client PING frame (stream={stream_id}, flags={flags:#x}, len={})",
                        payload.len()
                    ));
                }
                seen_ping_ack = true;
            }
            0x01 => {
                if stream_id != 1 || (flags & 0x05) != 0x05 {
                    return Err(format!(
                        "HEADERS frame must target stream 1 with END_STREAM|END_HEADERS, got stream={stream_id} flags={flags:#x}"
                    ));
                }
                seen_headers = true;
            }
            0x07 => {
                if stream_id != 0 || flags != 0x00 || payload.len() < 8 {
                    return Err(format!(
                        "invalid GOAWAY frame (stream={stream_id}, flags={flags:#x}, len={})",
                        payload.len()
                    ));
                }
                let err_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                if err_code != 0 {
                    return Err(format!("GOAWAY expected NO_ERROR (0), got {err_code}"));
                }
                seen_goaway = true;
            }
            other => {
                return Err(format!("unexpected HTTP/2 frame type {other:#x}"));
            }
        }
    }

    if !(seen_settings && seen_window_update && seen_headers && seen_goaway) {
        return Err(format!(
            "missing required H2 spider frames: settings={seen_settings} window_update={seen_window_update} headers={seen_headers} goaway={seen_goaway}"
        ));
    }
    if expect_acks && !(seen_settings_ack && seen_ping_ack) {
        return Err(format!(
            "missing expected H2 ACK frames: settings_ack={seen_settings_ack} ping_ack={seen_ping_ack}"
        ));
    }

    let headers = extract_h2_get_headers(app)?;
    let has_header = |name: &str, val: &str| headers.iter().any(|(k, v)| k == name && v == val);
    if !has_header(":method", "GET")
        || !has_header(":scheme", "https")
        || !has_header(":authority", expected_authority)
        || !has_header(":path", expected_path)
    {
        return Err(format!("missing expected H2 pseudo-headers: {headers:?}"));
    }

    let ua = headers
        .iter()
        .find(|(k, _)| k == "user-agent")
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| "missing user-agent header in H2 spider request".to_owned())?;
    match expected_profile {
        FingerprintProfile::Chrome => {
            let expected_ua = format!("Chrome/{CHROME_PROFILE_MAJOR_VERSION}.0.0.0");
            if !ua.contains(&expected_ua) {
                return Err(format!(
                    "expected Chrome UA containing {expected_ua}, got {ua}"
                ));
            }
            let expected_ch = format!("\"{CHROME_PROFILE_MAJOR_VERSION}\"");
            let has_sec_ch_ua = headers
                .iter()
                .any(|(k, v)| k == "sec-ch-ua" && v.contains(&expected_ch));
            if !has_sec_ch_ua {
                return Err(format!(
                    "expected sec-ch-ua containing {expected_ch}: {headers:?}"
                ));
            }
        }
        FingerprintProfile::Firefox => {
            let expected_ua = format!("Firefox/{FIREFOX_PROFILE_MAJOR_VERSION}.0");
            if !ua.contains(&expected_ua) {
                return Err(format!(
                    "expected Firefox UA containing {expected_ua}, got {ua}"
                ));
            }
        }
    }

    Ok(())
}

async fn wait_for_readyz(obs_addr: SocketAddr) -> Result<(), TestError> {
    let deadline = time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(r) = scrape_http_endpoint(obs_addr, "/readyz").await {
            if r.starts_with("HTTP/1.1 200 OK") {
                return Ok(());
            }
        }
        if time::Instant::now() >= deadline {
            return Err("stealth server /readyz never returned 200 OK".into());
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_fallback_wait_for_data_emits_only_valid_h2_spider_zero_uk_bytes()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert-b1a-wait-for-eof")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("uk-cert.pem");
    let key_path = dir.join("uk-key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, spki_a) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (pin_b, spki_b) = cert_pin_and_spki_from_pem(OWN_CERT_B_PEM)?;
    assert_ne!(spki_a, spki_b);
    assert_ne!(pin_a, pin_b);

    let (stealth_key_path, server_pub, server_short_id) = generate_stealth_keypair(&dir)?;
    let mismatched_short_id = ShortId([0xAA; 8]);
    let spider_path = "/astra-own-cert-spider";

    // Part 1 & 2: HTTP/2 fallback wait-for-EOF (Chrome passive & Firefox with server SETTINGS+PING).
    for (fp_name, fp_profile, send_server_ping) in [
        ("chrome", FingerprintProfile::Chrome, false),
        ("firefox", FingerprintProfile::Firefox, true),
    ] {
        let fb = spawn_wait_for_eof_fallback_server(
            OWN_CERT_B_PEM,
            OWN_CERT_B_KEY_PEM,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            send_server_ping,
        )
        .await?;
        let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let obs_addr = obs_probe.local_addr()?;
        drop(obs_probe);

        let mut srv_cfg = build_stealth_server_config(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            "own_cert",
            Some(&cert_path),
            Some(&key_path),
            &stealth_key_path,
            fb.addr,
            &policy_path,
            &server_short_id,
            Some(obs_addr),
        );
        set_own_cert_server_fields(&mut srv_cfg, Some(&ca_path), &["localhost"], None);
        let (srv_addr, srv_stop, srv_task) = start_stealth_server(srv_cfg).await?;
        wait_for_readyz(obs_addr).await?;
        // Drain the single startup `probe_and_verify_fallback_identity` TLS handshake (0 app bytes)
        // before running the client spider fallback test so every post-readyz connection is checked.
        fb.wait_for_recorded_total(1, Duration::from_secs(5))
            .await?;
        {
            let mut startup = fb.received_app_streams.lock().unwrap();
            assert_eq!(startup.len(), 1);
            assert_eq!(startup[0].1, [] as [u8; 0]);
            startup.clear();
        }

        let client_cfg = build_stealth_client_config(
            srv_addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some(fp_name.to_owned()),
                server_public_key: server_pub.to_hex(),
                short_id: mismatched_short_id.to_hex(),
                pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
                spider_path: Some(spider_path.to_owned()),
            },
        );
        let err = connect_authenticated_carrier(client_cfg)
            .await
            .err()
            .expect("own_cert fallback to Cert B must fail closed with FallbackDetected");
        let err_lower = err.to_string().to_lowercase();
        assert!(
            err_lower.contains("fell back") || err_lower.contains("fallback"),
            "expected FallbackDetected error, got: {err}"
        );

        fb.wait_for_recorded_total(2, Duration::from_secs(5))
            .await?;

        let recorded = fb.received_app_streams.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1, "expected single fallback stream");
        for (idx, (alpn, app, close_outcome)) in recorded.iter().enumerate() {
            let h2_check = verify_strict_h2_spider_stream(
                app,
                "localhost",
                spider_path,
                fp_profile,
                send_server_ping,
            );
            assert_eq!(
                *close_outcome,
                ReadCloseOutcome::CleanEof,
                "H2 fallback stream[{idx}] ({fp_name}) must end with clean TLS close_notify EOF, got {close_outcome:?}; app_len={}, h2_check={h2_check:?}",
                app.len()
            );
            assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
            h2_check.unwrap_or_else(|e| {
                panic!("strict H2 validation failed for {fp_name} conn {idx}: {e}")
            });
        }

        let _ = srv_stop.send(());
        time::timeout(Duration::from_secs(5), srv_task).await???;
        fb.stop().await;
    }

    // Part 3: HTTP/1.1 fallback wait-for-EOF (zero trailing bytes, zero UK bytes).
    let fb_h1 = spawn_wait_for_eof_fallback_server(
        OWN_CERT_B_PEM,
        OWN_CERT_B_KEY_PEM,
        vec![b"http/1.1".to_vec()],
        false,
    )
    .await?;
    let obs_probe_h1 = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr_h1 = obs_probe_h1.local_addr()?;
    drop(obs_probe_h1);

    let mut srv_cfg_h1 = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fb_h1.addr,
        &policy_path,
        &server_short_id,
        Some(obs_addr_h1),
    );
    set_own_cert_server_fields(&mut srv_cfg_h1, Some(&ca_path), &["localhost"], None);
    let (srv_addr_h1, srv_stop_h1, srv_task_h1) = start_stealth_server(srv_cfg_h1).await?;
    wait_for_readyz(obs_addr_h1).await?;
    fb_h1
        .wait_for_recorded_total(1, Duration::from_secs(5))
        .await?;
    {
        let mut startup_h1 = fb_h1.received_app_streams.lock().unwrap();
        assert_eq!(startup_h1.len(), 1);
        assert_eq!(startup_h1[0].1, [] as [u8; 0]);
        startup_h1.clear();
    }

    let client_cfg_h1 = build_stealth_client_config(
        srv_addr_h1,
        "localhost",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: mismatched_short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: Some(spider_path.to_owned()),
        },
    );
    let err_h1 = connect_authenticated_carrier(client_cfg_h1)
        .await
        .err()
        .expect("own_cert http/1.1 fallback must fail closed with FallbackDetected");
    assert!(
        err_h1.to_string().to_lowercase().contains("fell back"),
        "expected FallbackDetected error on http/1.1, got: {err_h1}"
    );

    fb_h1
        .wait_for_recorded_total(2, Duration::from_secs(5))
        .await?;

    let recorded_h1 = fb_h1.received_app_streams.lock().unwrap().clone();
    assert_eq!(recorded_h1.len(), 1);
    for (idx, (alpn_h1, app_h1, close_outcome)) in recorded_h1.iter().enumerate() {
        assert_eq!(
            *close_outcome,
            ReadCloseOutcome::CleanEof,
            "H1.1 fallback stream[{idx}] must end with clean TLS close_notify EOF, got {close_outcome:?}"
        );
        assert_eq!(alpn_h1.as_deref(), Some(b"http/1.1".as_slice()));
        assert!(!contains_subslice(app_h1, KEY_ID.as_bytes()));
        assert!(!contains_subslice(app_h1, b"uk/1"));
        let req_text = std::str::from_utf8(app_h1)?;
        let expected_start = format!("GET {spider_path} HTTP/1.1\r\nHost: localhost\r\n");
        assert!(req_text.starts_with(&expected_start), "{req_text}");
        assert!(
            req_text.contains(&format!("Chrome/{CHROME_PROFILE_MAJOR_VERSION}.0.0.0")),
            "{req_text}"
        );
        let header_end = req_text
            .find("\r\n\r\n")
            .expect("HTTP/1.1 request must end with CRLFCRLF");
        assert_eq!(
            header_end + 4,
            app_h1.len(),
            "http/1.1 fallback stream[{idx}] must have strictly 0 trailing bytes after headers: {app_h1:?}"
        );
    }

    let _ = srv_stop_h1.send(());
    time::timeout(Duration::from_secs(5), srv_task_h1).await???;
    fb_h1.stop().await;
    Ok(())
}

type AbortObservations = Arc<Mutex<Vec<(bool, Vec<u8>, Option<String>)>>>;

struct ZeroByteAbortTlsServer {
    addr: SocketAddr,
    observations: AbortObservations,
    observed_count_rx: watch::Receiver<usize>,
    stop_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl ZeroByteAbortTlsServer {
    async fn wait_for_observations(
        &self,
        min_count: usize,
        timeout: Duration,
    ) -> Result<(), TestError> {
        let mut rx = self.observed_count_rx.clone();
        time::timeout(timeout, rx.wait_for(|&count| count >= min_count)).await??;
        Ok(())
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(5), self.task).await;
    }
}

async fn spawn_zero_byte_abort_tls_server(
    cert_pem: &str,
    key_pem: &str,
) -> Result<ZeroByteAbortTlsServer, TestError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut tls_cfg =
        RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let observations: AbortObservations = Arc::new(Mutex::new(Vec::new()));
    let (observed_count_tx, observed_count_rx) = watch::channel(0_usize);
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let obs_srv = Arc::clone(&observations);
    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let acceptor = acceptor.clone();
                    let obs = Arc::clone(&obs_srv);
                    let count_tx = observed_count_tx.clone();
                    conns.spawn(async move {
                        match acceptor.accept(tcp).await {
                            Ok(mut tls) => {
                                let mut app = Vec::new();
                                let _ = time::timeout(Duration::from_millis(500), tls.read_to_end(&mut app)).await;
                                obs.lock().unwrap().push((true, app, None));
                            }
                            Err(err) => {
                                obs.lock().unwrap().push((false, Vec::new(), Some(err.to_string())));
                            }
                        }
                        count_tx.send_modify(|n| *n += 1);
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    Ok(ZeroByteAbortTlsServer {
        addr,
        observations,
        observed_count_rx,
        stop_tx,
        task,
    })
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_invalid_ca_or_wrong_sni_aborts_with_zero_http_and_zero_uk_bytes()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert-b1b-abort")?;
    let ca_path = dir.join("trusted-ca.pem");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;

    let (pin_a, _) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (pin_untrusted, _) = cert_pin_and_spki_from_pem(OWN_CERT_UNTRUSTED_LEAF_PEM)?;
    let (pin_wrong_sni, _) = cert_pin_and_spki_from_pem(OWN_CERT_WRONG_SNI_PEM)?;
    let dummy_pub = StealthPublicKey([0x11; 32]).to_hex();
    let dummy_sid = ShortId([0x22; 8]).to_hex();

    // Case 1: Untrusted CA leaf for `localhost` -> fatal TLS alert even if leaf SHA-256 is pinned!
    let untrusted_srv = spawn_zero_byte_abort_tls_server(
        OWN_CERT_UNTRUSTED_LEAF_PEM,
        OWN_CERT_UNTRUSTED_LEAF_KEY_PEM,
    )
    .await?;
    for (idx, pin) in [pin_a, pin_untrusted].into_iter().enumerate() {
        let cfg = build_stealth_client_config(
            untrusted_srv.addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some("chrome".to_owned()),
                server_public_key: dummy_pub.clone(),
                short_id: dummy_sid.clone(),
                pinned_cert_sha256: Some(vec![pin.to_colon_hex()]),
                spider_path: Some("/".to_owned()),
            },
        );
        let err = connect_authenticated_carrier(cfg)
            .await
            .err()
            .expect("untrusted CA must abort immediately");
        let err_lower = err.to_string().to_lowercase();
        assert!(
            !err_lower.contains("fell back") && !err_lower.contains("fallback"),
            "untrusted CA must NOT enter fallback spider: {err}"
        );
        untrusted_srv
            .wait_for_observations(idx + 1, Duration::from_secs(3))
            .await?;
    }
    {
        let obs = untrusted_srv.observations.lock().unwrap();
        assert_eq!(obs.len(), 2);
        for (accepted, app, accept_err) in obs.iter() {
            assert!(!accepted, "expected fatal TLS alert on accept, got ok");
            assert!(
                app.is_empty(),
                "expected 0 app bytes, got {} bytes",
                app.len()
            );
            assert!(accept_err.is_some());
        }
    }
    untrusted_srv.stop().await;

    // Case 2: Trusted CA cert for `wrong.invalid` while client connects for `localhost`.
    let wrong_sni_srv =
        spawn_zero_byte_abort_tls_server(OWN_CERT_WRONG_SNI_PEM, OWN_CERT_WRONG_SNI_KEY_PEM)
            .await?;
    for (idx, pin) in [pin_wrong_sni, pin_a].into_iter().enumerate() {
        let cfg = build_stealth_client_config(
            wrong_sni_srv.addr,
            "localhost",
            Some(&ca_path),
            ClientStealthConfig {
                mode: "own_cert".to_owned(),
                fingerprint: Some("firefox".to_owned()),
                server_public_key: dummy_pub.clone(),
                short_id: dummy_sid.clone(),
                pinned_cert_sha256: Some(vec![pin.to_colon_hex()]),
                spider_path: Some("/".to_owned()),
            },
        );
        let err = connect_authenticated_carrier(cfg)
            .await
            .err()
            .expect("wrong SAN/SNI must abort immediately");
        let err_lower = err.to_string().to_lowercase();
        assert!(
            !err_lower.contains("fell back") && !err_lower.contains("fallback"),
            "wrong SNI must NOT enter fallback spider: {err}"
        );
        wrong_sni_srv
            .wait_for_observations(idx + 1, Duration::from_secs(3))
            .await?;
    }
    {
        let obs = wrong_sni_srv.observations.lock().unwrap();
        assert_eq!(obs.len(), 2);
        for (accepted, app, accept_err) in obs.iter() {
            assert!(!accepted, "expected fatal TLS alert on accept, got ok");
            assert!(
                app.is_empty(),
                "expected 0 app bytes, got {} bytes",
                app.len()
            );
            assert!(accept_err.is_some());
        }
    }
    wrong_sni_srv.stop().await;

    // Case 3: Trusted CA cert for `localhost` while client connects with `server_name = "wrong.invalid"`.
    let localhost_srv =
        spawn_zero_byte_abort_tls_server(OWN_CERT_A_PEM, OWN_CERT_A_KEY_PEM).await?;
    let cfg_mismatch = build_stealth_client_config(
        localhost_srv.addr,
        "wrong.invalid",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: dummy_pub,
            short_id: dummy_sid,
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: Some("/".to_owned()),
        },
    );
    let err = connect_authenticated_carrier(cfg_mismatch)
        .await
        .err()
        .expect("mismatched SNI must abort immediately");
    let err_lower = err.to_string().to_lowercase();
    assert!(
        !err_lower.contains("fell back") && !err_lower.contains("fallback"),
        "mismatched SNI must NOT enter fallback spider: {err}"
    );
    localhost_srv
        .wait_for_observations(1, Duration::from_secs(3))
        .await?;
    {
        let obs = localhost_srv.observations.lock().unwrap();
        assert_eq!(obs.len(), 1);
        assert!(!obs[0].0);
        assert_eq!(obs[0].1, [] as [u8; 0]);
        assert!(obs[0].2.is_some());
    }
    localhost_srv.stop().await;
    Ok(())
}

async fn socks5_udp_echo(socks_addr: SocketAddr, payload: &[u8]) -> Result<(), TestError> {
    let udp_target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = udp_target.local_addr()?;
    let target_task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let (n, peer) = udp_target.recv_from(&mut buf).await?;
        udp_target.send_to(&buf[..n], peer).await?;
        Ok::<(), std::io::Error>(())
    });

    let mut ctrl = TcpStream::connect(socks_addr).await?;
    ctrl.write_all(&[0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut method = [0_u8; 2];
    ctrl.read_exact(&mut method).await?;
    assert_eq!(method, [0x05, 0x00]);
    let mut head = [0_u8; 10];
    ctrl.read_exact(&mut head).await?;
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "SOCKS5 UDP ASSOCIATE must succeed");
    assert_eq!(head[3], 0x01, "expected IPv4 relay bind address");
    let relay_ip = Ipv4Addr::new(head[4], head[5], head[6], head[7]);
    let relay_port = u16::from_be_bytes([head[8], head[9]]);
    let relay_addr = SocketAddr::from((relay_ip, relay_port));

    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let SocketAddr::V4(v4_target) = target_addr else {
        return Err("expected IPv4 UDP target".into());
    };
    let mut dgram = vec![0x00, 0x00, 0x00, 0x01];
    dgram.extend_from_slice(&v4_target.ip().octets());
    dgram.extend_from_slice(&v4_target.port().to_be_bytes());
    dgram.extend_from_slice(payload);
    udp_client.send_to(&dgram, relay_addr).await?;

    let mut resp = [0_u8; 2048];
    let (n, peer) =
        time::timeout(Duration::from_secs(5), udp_client.recv_from(&mut resp)).await??;
    assert_eq!(peer, relay_addr);
    assert!(n >= 10);
    assert_eq!(&resp[..4], &[0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&resp[10..n], payload);

    target_task.await??;
    drop(ctrl);
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_distinct_keypair_pinned_completes_v3_and_relays() -> Result<(), TestError>
{
    let dir = TempDirGuard::new("own-cert-b1c-positive")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("uk-cert.pem");
    let key_path = dir.join("uk-key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, spki_a) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (pin_b, spki_b) = cert_pin_and_spki_from_pem(OWN_CERT_B_PEM)?;
    assert_ne!(spki_a, spki_b);
    assert_ne!(pin_a, pin_b);

    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fallback = spawn_mock_fallback_server_with_cert_and_alpn(
        OWN_CERT_B_PEM,
        OWN_CERT_B_KEY_PEM,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .await?;
    let (echo_addr, echo_stop, echo_task) = spawn_echo_target().await?;

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut srv_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fallback.addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    set_own_cert_server_fields(&mut srv_cfg, Some(&ca_path), &["localhost"], None);
    let (srv_addr, srv_stop, srv_task) = start_stealth_server(srv_cfg).await?;
    wait_for_readyz(obs_addr).await?;

    let client_cfg = build_stealth_client_config(
        srv_addr,
        "localhost",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: Some("/decoy".to_owned()),
        },
    );

    // 1. Direct authenticated carrier establishes UK v3 with SupportsPadding=1.
    let (_carrier, settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(client_cfg.clone()),
    )
    .await??;
    assert_eq!(
        settings.get(SettingKey::ProtocolRevision),
        Some(PROTOCOL_REVISION_V3_0)
    );
    assert_eq!(settings.get(SettingKey::SupportsPadding), Some(1));

    // 2. Full SOCKS5 TCP + UDP ASSOCIATE relay succeeds end-to-end.
    let (socks_addr, socks_stop, socks_task) = start_socks5_client(client_cfg).await?;
    let tcp_payload: Vec<u8> = (0..16_384_u32).map(|i| (i % 251) as u8).collect();
    time::timeout(
        Duration::from_secs(10),
        socks5_tcp_echo(socks_addr, echo_addr, &tcp_payload),
    )
    .await??;
    time::timeout(
        Duration::from_secs(10),
        socks5_udp_echo(socks_addr, b"own-cert-boundary-1c-udp-echo"),
    )
    .await??;

    let _ = socks_stop.send(());
    time::timeout(Duration::from_secs(5), socks_task).await???;
    let _ = srv_stop.send(());
    time::timeout(Duration::from_secs(5), srv_task).await???;
    let _ = echo_stop.send(());
    let _ = time::timeout(Duration::from_secs(5), echo_task).await;
    fallback.stop().await;
    Ok(())
}

#[derive(Debug)]
struct DynamicSniResolver {
    cert_lock: Arc<std::sync::RwLock<(u64, Arc<rustls::sign::CertifiedKey>)>>,
    last_resolved_gen: Arc<AtomicU64>,
}

impl rustls::server::ResolvesServerCert for DynamicSniResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let guard = self
            .cert_lock
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.last_resolved_gen.fetch_max(guard.0, Ordering::AcqRel);
        Some(Arc::clone(&guard.1))
    }
}

fn parse_certified_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::sign::CertifiedKey>, TestError> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(certs, signing)))
}

struct DynamicFallbackServer {
    addr: SocketAddr,
    cert_lock: Arc<std::sync::RwLock<(u64, Arc<rustls::sign::CertifiedKey>)>>,
    enabled: Arc<AtomicBool>,
    armed: Arc<AtomicBool>,
    unexpected_armed_conns: Arc<AtomicUsize>,
    decrypted_app_bytes: Arc<AtomicUsize>,
    captured_app_bytes: Arc<Mutex<Vec<u8>>>,
    completed_cert_gen_rx: watch::Receiver<u64>,
    stop_tx: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl DynamicFallbackServer {
    fn swap_cert(&self, cert_pem: &str, key_pem: &str) -> Result<u64, TestError> {
        let next = parse_certified_key(cert_pem, key_pem)?;
        let mut guard = self
            .cert_lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.0 += 1;
        guard.1 = next;
        Ok(guard.0)
    }

    async fn wait_for_completed_cert_gen(
        &self,
        min_gen: u64,
        timeout: Duration,
    ) -> Result<(), TestError> {
        let mut rx = self.completed_cert_gen_rx.clone();
        time::timeout(timeout, rx.wait_for(|&cert_gen| cert_gen >= min_gen)).await??;
        Ok(())
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(());
        let _ = time::timeout(Duration::from_secs(5), self.task).await;
    }
}

async fn spawn_dynamic_fallback_server(
    initial_cert_pem: &str,
    initial_key_pem: &str,
) -> Result<DynamicFallbackServer, TestError> {
    let cert_lock = Arc::new(std::sync::RwLock::new((
        0_u64,
        parse_certified_key(initial_cert_pem, initial_key_pem)?,
    )));
    let last_resolved_gen = Arc::new(AtomicU64::new(0));
    let mut tls_cfg =
        RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DynamicSniResolver {
                cert_lock: Arc::clone(&cert_lock),
                last_resolved_gen: Arc::clone(&last_resolved_gen),
            }));
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let enabled = Arc::new(AtomicBool::new(true));
    let armed = Arc::new(AtomicBool::new(false));
    let unexpected_armed_conns = Arc::new(AtomicUsize::new(0));
    let decrypted_app_bytes = Arc::new(AtomicUsize::new(0));
    let captured_app_bytes = Arc::new(Mutex::new(Vec::new()));
    let (completed_cert_gen_tx, completed_cert_gen_rx) = watch::channel(0_u64);
    let (stop_tx, mut stop_rx) = oneshot::channel();

    let enabled_srv = Arc::clone(&enabled);
    let armed_srv = Arc::clone(&armed);
    let unexpected_srv = Arc::clone(&unexpected_armed_conns);
    let app_bytes_srv = Arc::clone(&decrypted_app_bytes);
    let captured_srv = Arc::clone(&captured_app_bytes);
    let resolved_gen_srv = Arc::clone(&last_resolved_gen);

    let task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    if !enabled_srv.load(Ordering::Acquire) {
                        drop(tcp);
                        continue;
                    }
                    let is_armed = armed_srv.load(Ordering::Acquire);
                    let acceptor = acceptor.clone();
                    let unexpected = Arc::clone(&unexpected_srv);
                    let app_bytes = Arc::clone(&app_bytes_srv);
                    let captured = Arc::clone(&captured_srv);
                    let resolved_gen = Arc::clone(&resolved_gen_srv);
                    let completed_gen_tx = completed_cert_gen_tx.clone();
                    conns.spawn(async move {
                        let mut first_byte = [0_u8; 1];
                        let is_tls_client_hello = matches!(
                            time::timeout(Duration::from_secs(2), tcp.peek(&mut first_byte)).await,
                            Ok(Ok(1)) if first_byte[0] == 0x16
                        );
                        if !is_tls_client_hello {
                            if is_armed {
                                unexpected.fetch_add(1, Ordering::Relaxed);
                            }
                            return;
                        }
                        if let Ok(mut tls) = acceptor.accept(tcp).await {
                            let served_gen = resolved_gen.load(Ordering::Acquire);
                            let sni_is_localhost = tls.get_ref().1.server_name() == Some("localhost");
                            let _ = tls.flush().await;
                            let mut buf = Vec::new();
                            let _ = time::timeout(Duration::from_secs(2), tls.read_to_end(&mut buf)).await;
                            if is_armed && (!sni_is_localhost || !buf.is_empty()) {
                                unexpected.fetch_add(1, Ordering::Relaxed);
                            }
                            if is_armed && !buf.is_empty() {
                                app_bytes.fetch_add(buf.len(), Ordering::Relaxed);
                                captured.lock().unwrap().extend_from_slice(&buf);
                            }
                            completed_gen_tx.send_modify(|g| *g = (*g).max(served_gen));
                        }
                    });
                }
                _ = &mut stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    Ok(DynamicFallbackServer {
        addr,
        cert_lock,
        enabled,
        armed,
        unexpected_armed_conns,
        decrypted_app_bytes,
        captured_app_bytes,
        completed_cert_gen_rx,
        stop_tx,
        task,
    })
}

async fn wait_for_readyz_503_and_metric(
    obs_addr: SocketAddr,
    metric_prefix: &str,
    min_value: u64,
    timeout: Duration,
) -> Result<String, TestError> {
    let deadline = time::Instant::now() + timeout;
    loop {
        let ready = scrape_http_endpoint(obs_addr, "/readyz").await;
        let metrics = scrape_http_endpoint(obs_addr, "/metrics").await;
        if let (Ok(r), Ok(m)) = (ready, metrics) {
            if r.starts_with("HTTP/1.1 503")
                && parse_metric_u64(&m, metric_prefix).is_some_and(|v| v >= min_value)
            {
                return Ok(m);
            }
        }
        if time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for /readyz 503 and {metric_prefix}>={min_value}"
            )
            .into());
        }
        time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_true_conflict_zero_leak_and_intra_gen_latch() -> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert-true-conflict")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("uk-cert.pem");
    let key_path = dir.join("uk-key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, _spki_a) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fb = spawn_dynamic_fallback_server(OWN_CERT_B_PEM, OWN_CERT_B_KEY_PEM).await?;

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut srv_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fb.addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    set_own_cert_server_fields(&mut srv_cfg, Some(&ca_path), &["localhost"], Some(5));
    let (srv_addr, srv_stop, srv_task) = start_stealth_server(srv_cfg).await?;
    wait_for_readyz(obs_addr).await?;

    let client_cfg = build_stealth_client_config(
        srv_addr,
        "localhost",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: Some("/decoy".to_owned()),
        },
    );

    // 1. Baseline authenticated UK v3 session succeeds while fallback holds distinct B.
    let (_carrier, settings) = time::timeout(
        Duration::from_secs(5),
        connect_authenticated_carrier(client_cfg.clone()),
    )
    .await??;
    assert_eq!(
        settings.get(SettingKey::ProtocolRevision),
        Some(PROTOCOL_REVISION_V3_0)
    );

    // 2. Swap fallback to exact A1 + K1 and wait for conflict + /readyz == 503.
    fb.swap_cert(OWN_CERT_A_PEM, OWN_CERT_A_KEY_PEM)?;
    let metrics_conflict = wait_for_readyz_503_and_metric(
        obs_addr,
        "uncrowned_king_server_stealth_own_cert_spki_conflicts_total ",
        1,
        Duration::from_secs(10),
    )
    .await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_conflict,
            "uncrowned_king_server_authenticated_sessions_total "
        ),
        Some(1)
    );

    // 3. Arm fallback and connect uk-client (pinning A1) multiple times -> all fail closed with 0 leaks.
    fb.armed.store(true, Ordering::Release);
    for attempt in 0..3 {
        let err = connect_authenticated_carrier(client_cfg.clone())
            .await
            .err()
            .unwrap_or_else(|| panic!("attempt {attempt}: conflicted own_cert must fail"));
        let err_lower = err.to_string().to_lowercase();
        assert!(
            !err_lower.contains("fell back") && !err_lower.contains("fallback"),
            "attempt {attempt}: conflicted server must block without falling back, got: {err}"
        );
    }

    let metrics_after = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_after,
            "uncrowned_king_server_stealth_own_cert_blocked_connections_total "
        ),
        Some(3),
        "expected 3 blocked connections:\n{metrics_after}"
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_after,
            "uncrowned_king_server_stealth_fallback_total "
        ),
        Some(0),
        "expected 0 stealth fallbacks:\n{metrics_after}"
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_after,
            "uncrowned_king_server_authenticated_sessions_total "
        ),
        Some(1)
    );
    assert_eq!(fb.unexpected_armed_conns.load(Ordering::Acquire), 0);
    assert_eq!(fb.decrypted_app_bytes.load(Ordering::Acquire), 0);
    assert!(fb.captured_app_bytes.lock().unwrap().is_empty());

    // 4. Intra-generation latch: switch fallback back to distinct B and wait
    //    deterministically for the server's 5s backoff background reprobe to
    //    complete a TLS 1.3 handshake serving B (`restored_b_gen`). Even after
    //    observing distinct B on the wire, `Conflicted` must remain latched for
    //    this generation (`/readyz` stays 503, `uk-client` remains blocked with
    //    zero fallback leaks).
    fb.armed.store(false, Ordering::Release);
    let restored_b_gen = fb.swap_cert(OWN_CERT_B_PEM, OWN_CERT_B_KEY_PEM)?;
    fb.wait_for_completed_cert_gen(restored_b_gen, Duration::from_secs(10))
        .await?;

    fb.armed.store(true, Ordering::Release);
    let ready_latched = scrape_http_endpoint(obs_addr, "/readyz").await?;
    assert!(
        ready_latched.starts_with("HTTP/1.1 503"),
        "/readyz must remain 503 after background reprobe saw distinct B, got: {ready_latched}"
    );
    let err_latched = connect_authenticated_carrier(client_cfg)
        .await
        .err()
        .expect("conflicted generation must remain latched after background reprobe");
    let err_latched_lower = err_latched.to_string().to_lowercase();
    assert!(
        !err_latched_lower.contains("fell back") && !err_latched_lower.contains("fallback"),
        "latched conflicted server must block without falling back, got: {err_latched}"
    );
    let ready_after_attempt = scrape_http_endpoint(obs_addr, "/readyz").await?;
    assert!(
        ready_after_attempt.starts_with("HTTP/1.1 503"),
        "/readyz must stay 503 after blocked client attempt, got: {ready_after_attempt}"
    );
    let metrics_latched = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_latched,
            "uncrowned_king_server_stealth_own_cert_spki_conflicts_total "
        ),
        Some(1)
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_latched,
            "uncrowned_king_server_stealth_own_cert_blocked_connections_total "
        ),
        Some(4)
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_latched,
            "uncrowned_king_server_stealth_fallback_total "
        ),
        Some(0)
    );
    assert_eq!(fb.unexpected_armed_conns.load(Ordering::Acquire), 0);
    assert_eq!(fb.decrypted_app_bytes.load(Ordering::Acquire), 0);
    assert!(fb.captured_app_bytes.lock().unwrap().is_empty());

    let _ = srv_stop.send(());
    time::timeout(Duration::from_secs(5), srv_task).await???;
    fb.stop().await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_startup_unknown_forwards_zero_bytes() -> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert-startup-unknown")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("uk-cert.pem");
    let key_path = dir.join("uk-key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, _) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;

    // Non-TLS listener rejects startup probes immediately (Unknown) and tracks any post-startup traffic.
    let fb_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let fb_addr = fb_listener.local_addr()?;
    let armed = Arc::new(AtomicBool::new(false));
    let post_startup_conns = Arc::new(AtomicUsize::new(0));
    let post_startup_bytes = Arc::new(AtomicUsize::new(0));
    let post_startup_payloads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let (fb_stop_tx, mut fb_stop_rx) = oneshot::channel::<()>();

    let armed_srv = Arc::clone(&armed);
    let conns_srv = Arc::clone(&post_startup_conns);
    let bytes_srv = Arc::clone(&post_startup_bytes);
    let payloads_srv = Arc::clone(&post_startup_payloads);
    let fb_task = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                res = fb_listener.accept() => {
                    let Ok((mut tcp, _)) = res else { break };
                    let is_armed = armed_srv.load(Ordering::Acquire);
                    let conns_cnt = Arc::clone(&conns_srv);
                    let bytes_cnt = Arc::clone(&bytes_srv);
                    let payloads = Arc::clone(&payloads_srv);
                    conns.spawn(async move {
                        if is_armed {
                            conns_cnt.fetch_add(1, Ordering::Relaxed);
                            let mut chunk = vec![0_u8; 4096];
                            if let Ok(Ok(n)) = time::timeout(
                                Duration::from_millis(200),
                                tcp.read(&mut chunk),
                            )
                            .await
                            {
                                chunk.truncate(n);
                                bytes_cnt.fetch_add(n, Ordering::Relaxed);
                                payloads.lock().unwrap().push(chunk);
                            }
                        }
                        let _ = tcp.write_all(b"NOT_TLS\r\n").await;
                        let _ = tcp.shutdown().await;
                    });
                }
                _ = &mut fb_stop_rx => break,
            }
        }
        while conns.join_next().await.is_some() {}
    });

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut srv_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fb_addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    set_own_cert_server_fields(&mut srv_cfg, Some(&ca_path), &["localhost"], Some(30));
    let (srv_addr, srv_stop, srv_task) = start_stealth_server(srv_cfg).await?;

    let metrics_init = wait_for_readyz_503_and_metric(
        obs_addr,
        "uncrowned_king_server_stealth_probe_failures_total ",
        1,
        Duration::from_secs(5),
    )
    .await?;
    let failures_before = parse_metric_u64(
        &metrics_init,
        "uncrowned_king_server_stealth_probe_failures_total ",
    )
    .unwrap_or(0);

    armed.store(true, Ordering::Release);

    // 1. uk-client attempt -> blocked.
    let client_cfg = build_stealth_client_config(
        srv_addr,
        "localhost",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: None,
        },
    );
    assert!(connect_authenticated_carrier(client_cfg).await.is_err());

    // 2. Raw localhost TLS ClientHello -> blocked with 0 bytes returned.
    let mut rng = rand::rngs::OsRng;
    let raw_ch = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "localhost",
        None,
        true,
    )?;
    let mut tls_probe = TcpStream::connect(srv_addr).await?;
    tls_probe.write_all(&raw_ch.wire_record).await?;
    let mut buf = Vec::new();
    let _ = time::timeout(Duration::from_secs(2), tls_probe.read_to_end(&mut buf)).await?;
    assert!(
        buf.is_empty(),
        "expected 0 bytes from blocked server, got {buf:?}"
    );

    // 3. Plaintext HTTP probe -> blocked with 0 bytes returned.
    let mut http_probe = TcpStream::connect(srv_addr).await?;
    http_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut http_buf = Vec::new();
    let _ = time::timeout(
        Duration::from_secs(2),
        http_probe.read_to_end(&mut http_buf),
    )
    .await?;
    assert_eq!(http_buf, [] as [u8; 0]);

    let metrics_after = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert!(
        parse_metric_u64(
            &metrics_after,
            "uncrowned_king_server_stealth_own_cert_blocked_connections_total "
        )
        .is_some_and(|v| v >= 3),
        "expected >= 3 blocked connections:\n{metrics_after}"
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_after,
            "uncrowned_king_server_stealth_fallback_total "
        ),
        Some(0)
    );
    let failures_after = parse_metric_u64(
        &metrics_after,
        "uncrowned_king_server_stealth_probe_failures_total ",
    )
    .unwrap_or(0);
    let retry_probes =
        usize::try_from(failures_after.saturating_sub(failures_before)).unwrap_or(usize::MAX);
    let observed_conns = post_startup_conns.load(Ordering::Acquire);
    let observed_bytes = post_startup_bytes.load(Ordering::Acquire);
    let captured_payloads = post_startup_payloads.lock().unwrap().clone();
    // Unconditionally verify that none of the 3 blocked client probes were ever
    // forwarded to fallback_dest (even if a slow runner triggered a background
    // server TLS retry probe).
    for payload in &captured_payloads {
        assert_ne!(
            payload.as_slice(),
            raw_ch.wire_record.as_slice(),
            "blocked client TLS ClientHello must never be forwarded to fallback_dest"
        );
        assert!(
            !payload.starts_with(b"GET / HTTP/1.1"),
            "blocked plaintext HTTP probe must never be forwarded to fallback_dest"
        );
        assert!(
            !contains_subslice(payload, KEY_ID.as_bytes()),
            "client credentials must never reach fallback_dest"
        );
        assert_eq!(
            payload.first().copied(),
            Some(0x16),
            "only server TLS background retry probes may contact fallback_dest"
        );
    }
    if retry_probes == 0 {
        assert_eq!(observed_conns, 0);
        assert_eq!(observed_bytes, 0);
    } else {
        assert!(
            observed_conns <= retry_probes,
            "observed {observed_conns} post-startup fallback connections, exceeding {retry_probes} background retry probes"
        );
    }

    let _ = srv_stop.send(());
    time::timeout(Duration::from_secs(5), srv_task).await???;
    let _ = fb_stop_tx.send(());
    let _ = time::timeout(Duration::from_secs(5), fb_task).await;
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn stealth_own_cert_blocks_unlisted_missing_sni_and_ttl_expiry_zero_forward()
-> Result<(), TestError> {
    let dir = TempDirGuard::new("own-cert-sni-ttl")?;
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("uk-cert.pem");
    let key_path = dir.join("uk-key.pem");
    let policy_path = dir.join("policy.toml");
    fs::write(&ca_path, OWN_CERT_CA_PEM)?;
    fs::write(&cert_path, OWN_CERT_A_PEM)?;
    write_owner_only(&key_path, OWN_CERT_A_KEY_PEM.as_bytes())?;
    write_owner_only(&policy_path, allow_loopback_policy().as_bytes())?;

    let (pin_a, _) = cert_pin_and_spki_from_pem(OWN_CERT_A_PEM)?;
    let (stealth_key_path, server_pub, short_id) = generate_stealth_keypair(&dir)?;
    let fb = spawn_dynamic_fallback_server(OWN_CERT_B_PEM, OWN_CERT_B_KEY_PEM).await?;

    let obs_probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let obs_addr = obs_probe.local_addr()?;
    drop(obs_probe);

    let mut srv_cfg = build_stealth_server_config(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        "own_cert",
        Some(&cert_path),
        Some(&key_path),
        &stealth_key_path,
        fb.addr,
        &policy_path,
        &short_id,
        Some(obs_addr),
    );
    set_own_cert_server_fields(&mut srv_cfg, Some(&ca_path), &["localhost"], Some(5));
    let (srv_addr, srv_stop, srv_task) = start_stealth_server(srv_cfg).await?;
    wait_for_readyz(obs_addr).await?;

    fb.armed.store(true, Ordering::Release);
    let mut rng = rand::rngs::OsRng;

    // 1. Unlisted SNI
    let unlisted = build_client_hello(
        &mut rng,
        FingerprintProfile::Chrome,
        "unlisted.example",
        None,
        true,
    )?;
    let mut s1 = TcpStream::connect(srv_addr).await?;
    s1.write_all(&unlisted.wire_record).await?;
    let mut b1 = Vec::new();
    let _ = time::timeout(Duration::from_secs(2), s1.read_to_end(&mut b1)).await?;
    assert_eq!(b1, [] as [u8; 0]);

    // 2. Missing SNI
    let no_sni = build_client_hello(&mut rng, FingerprintProfile::Chrome, "", None, true)?;
    let mut s2 = TcpStream::connect(srv_addr).await?;
    s2.write_all(&no_sni.wire_record).await?;
    let mut b2 = Vec::new();
    let _ = time::timeout(Duration::from_secs(2), s2.read_to_end(&mut b2)).await?;
    assert_eq!(b2, [] as [u8; 0]);

    // 3. Truncated prefix + EOF
    let mut s3 = TcpStream::connect(srv_addr).await?;
    s3.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]).await?;
    s3.shutdown().await?;
    let mut b3 = Vec::new();
    let _ = time::timeout(Duration::from_secs(2), s3.read_to_end(&mut b3)).await?;
    assert_eq!(b3, [] as [u8; 0]);

    // 4. Plaintext non-TLS HTTP
    let mut s4 = TcpStream::connect(srv_addr).await?;
    s4.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    s4.shutdown().await?;
    let mut b4 = Vec::new();
    let _ = time::timeout(Duration::from_secs(2), s4.read_to_end(&mut b4)).await?;
    assert_eq!(b4, [] as [u8; 0]);

    let metrics_sni = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_sni,
            "uncrowned_king_server_stealth_own_cert_blocked_connections_total "
        ),
        Some(4),
        "all 4 invalid/unlisted probes must be blocked:\n{metrics_sni}"
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_sni,
            "uncrowned_king_server_stealth_fallback_total "
        ),
        Some(0)
    );
    assert_eq!(fb.unexpected_armed_conns.load(Ordering::Acquire), 0);
    assert_eq!(fb.decrypted_app_bytes.load(Ordering::Acquire), 0);

    // 5. Disable fallback responses and verify TTL=5s expiry downgrades to Unknown (/readyz=503).
    fb.enabled.store(false, Ordering::Release);
    let metrics_expired = wait_for_readyz_503_and_metric(
        obs_addr,
        "uncrowned_king_server_stealth_probe_failures_total ",
        1,
        Duration::from_secs(9),
    )
    .await?;
    assert_eq!(
        parse_metric_u64(
            &metrics_expired,
            "uncrowned_king_server_stealth_own_cert_spki_conflicts_total "
        ),
        Some(0)
    );

    let client_cfg = build_stealth_client_config(
        srv_addr,
        "localhost",
        Some(&ca_path),
        ClientStealthConfig {
            mode: "own_cert".to_owned(),
            fingerprint: Some("chrome".to_owned()),
            server_public_key: server_pub.to_hex(),
            short_id: short_id.to_hex(),
            pinned_cert_sha256: Some(vec![pin_a.to_colon_hex()]),
            spider_path: None,
        },
    );
    assert!(connect_authenticated_carrier(client_cfg).await.is_err());

    let metrics_final = scrape_http_endpoint(obs_addr, "/metrics").await?;
    assert!(
        parse_metric_u64(
            &metrics_final,
            "uncrowned_king_server_stealth_own_cert_blocked_connections_total "
        )
        .is_some_and(|v| v >= 5)
    );
    assert_eq!(
        parse_metric_u64(
            &metrics_final,
            "uncrowned_king_server_stealth_fallback_total "
        ),
        Some(0)
    );
    assert_eq!(fb.unexpected_armed_conns.load(Ordering::Acquire), 0);
    assert_eq!(fb.decrypted_app_bytes.load(Ordering::Acquire), 0);

    let _ = srv_stop.send(());
    time::timeout(Duration::from_secs(5), srv_task).await???;
    fb.stop().await;
    Ok(())
}
