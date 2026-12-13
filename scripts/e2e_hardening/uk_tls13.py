"""Pure-Python stdlib TLS 1.3 (1-RTT + HRR), crypto primitives (X25519, P-256,
P-384, Ed25519, RSA-PSS/PKCS1, AES-128/256-GCM, ChaCha20-Poly1305, HKDF),
stealth ClientHello/auth codec, UK v3 framing, UkStealthWireClient, and
MockTls13DecoyServer for Uncrowned King opaque-box E2E hardening tests.

Zero external dependencies: Python >= 3.9 standard library only (+ uk_http2).
Compatible with macOS LibreSSL 2.8.3 (does not rely on ssl TLS 1.3).
"""

import base64
from dataclasses import dataclass, field
import errno
import hashlib
import hmac
import ipaddress
import logging
import os
from pathlib import Path
import random
import selectors
import socket
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

try:
    from . import uk_http2
except ImportError:  # pragma: no cover
    import uk_http2


# ---------------------------------------------------------------------------
# Exceptions & Wire Constants
# ---------------------------------------------------------------------------

class Tls13Error(Exception):
    """Base error for pure-Python TLS 1.3 and UK stealth wire operations."""


_logger = logging.getLogger(__name__)

_TRANSIENT_ACCEPT_ERRNOS = frozenset(
    code
    for code in (
        getattr(errno, "EINTR", None),
        getattr(errno, "EAGAIN", None),
        getattr(errno, "EWOULDBLOCK", None),
        getattr(errno, "ECONNABORTED", None),
        getattr(errno, "ECONNRESET", None),
        getattr(errno, "EPROTO", None),
    )
    if code is not None
)


def _is_transient_accept_error(exc: OSError) -> bool:
    return (
        isinstance(
            exc,
            (BlockingIOError, ConnectionAbortedError, ConnectionResetError, InterruptedError),
        )
        or exc.errno in _TRANSIENT_ACCEPT_ERRNOS
    )


class TlsAlertError(Tls13Error):
    """Raised when a peer sends or triggers a TLS Alert."""

    def __init__(self, level: int, description: int, encrypted: bool = False) -> None:
        self.level = level
        self.description = description
        self.encrypted = encrypted
        super().__init__(
            f"TLS {'encrypted ' if encrypted else ''}alert(level={level}, desc={description})"
        )


class StealthAuthError(Tls13Error):
    """Raised on stealth ClientHello or UK v3 authentication failure."""


class CryptoError(Tls13Error):
    """Raised on AEAD tag failure, invalid curve point, or signature error."""


class UkProtocolError(Tls13Error):
    """Raised on malformed UK v3 frame/varint/settings payload."""


class UkTruncatedVarintError(UkProtocolError):
    """Raised when a UK varint is truncated at the end of the current buffer."""


CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23

HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02
HS_NEW_SESSION_TICKET = 0x04
HS_ENCRYPTED_EXTENSIONS = 0x08
HS_CERTIFICATE = 0x0B
HS_CERTIFICATE_REQUEST = 0x0D
HS_CERTIFICATE_VERIFY = 0x0F
HS_FINISHED = 0x14
HS_KEY_UPDATE = 0x18
HS_COMPRESSED_CERTIFICATE = 0x19
HS_MESSAGE_HASH = 0xFE

EXT_SERVER_NAME = 0x0000
EXT_STATUS_REQUEST = 0x0005
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SCT = 0x0012
EXT_PADDING = 0x0015
EXT_EXTENDED_MASTER_SECRET = 0x0017
EXT_COMPRESS_CERTIFICATE = 0x001B
EXT_RECORD_SIZE_LIMIT = 0x001C
EXT_DELEGATED_CREDENTIALS = 0x0022
EXT_SESSION_TICKET = 0x0023
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_COOKIE = 0x002C
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033
EXT_APPLICATION_SETTINGS = 0x44CD
EXT_ENCRYPTED_CLIENT_HELLO = 0xFE0D
EXT_RENEGOTIATION_INFO = 0xFF01

GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_SECP521R1 = 0x0019
GROUP_X25519 = 0x001D
GROUP_FFDHE2048 = 0x0100
GROUP_FFDHE3072 = 0x0101
GROUP_X25519_MLKEM768 = 0x11EC

SIG_ECDSA_SECP256R1_SHA256 = 0x0403
SIG_ECDSA_SECP384R1_SHA384 = 0x0503
SIG_ECDSA_SECP521R1_SHA512 = 0x0603
SIG_RSA_PSS_RSAE_SHA256 = 0x0804
SIG_RSA_PSS_RSAE_SHA384 = 0x0805
SIG_RSA_PSS_RSAE_SHA512 = 0x0806
SIG_ED25519 = 0x0807
SIG_RSA_PKCS1_SHA256 = 0x0401
SIG_RSA_PKCS1_SHA384 = 0x0501
SIG_RSA_PKCS1_SHA512 = 0x0601

MAX_PLAINTEXT_LEN = 16384
MAX_CIPHERTEXT_LEN = 16384 + 256
FAKE_CCS_RECORD = b"\x14\x03\x03\x00\x01\x01"
HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

STEALTH_AUTH_VERSION = 1
AUTH_HKDF_INFO = b"uk/stealth/v1/auth"

TLS_AES_128_GCM_SHA256 = 0x1301
TLS_AES_256_GCM_SHA384 = 0x1302
TLS_CHACHA20_POLY1305_SHA256 = 0x1303

CIPHER_SUITES: Dict[int, Tuple[str, int, int, str]] = {
    TLS_AES_128_GCM_SHA256: ("sha256", 32, 16, "aes-128-gcm"),
    TLS_AES_256_GCM_SHA384: ("sha384", 48, 32, "aes-256-gcm"),
    TLS_CHACHA20_POLY1305_SHA256: ("sha256", 32, 32, "chacha20-poly1305"),
}

CHROME_SIG_ALGS: Tuple[int, ...] = (
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
)
FIREFOX_SIG_ALGS: Tuple[int, ...] = (
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201
)


# ---------------------------------------------------------------------------
# ASN.1 DER & PEM Utilities
# ---------------------------------------------------------------------------

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return bytes([0x81, n])
    if n <= 0xFFFF:
        return bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    if n <= 0xFFFFFF:
        return bytes([0x83, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])
    raise CryptoError(f"DER length too large: {n}")


def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def read_der_tlv(
    buf: bytes, offset: int = 0, expected_tag: Optional[int] = None
) -> Tuple[int, bytes, int]:
    if offset >= len(buf):
        raise CryptoError("truncated DER tag")
    tag = buf[offset]
    if expected_tag is not None and tag != expected_tag:
        raise CryptoError(f"unexpected DER tag 0x{tag:02x}, expected 0x{expected_tag:02x}")
    if offset + 1 >= len(buf):
        raise CryptoError("truncated DER length")
    first = buf[offset + 1]
    if first < 0x80:
        length = first
        hdr_len = 2
    elif first == 0x80:
        raise CryptoError("indefinite DER length rejected")
    else:
        num = first & 0x7F
        if offset + 2 + num > len(buf):
            raise CryptoError("truncated DER multi-byte length")
        length = int.from_bytes(buf[offset + 2 : offset + 2 + num], "big")
        if length < 0x80 or buf[offset + 2] == 0:
            raise CryptoError("non-minimal DER length")
        hdr_len = 2 + num
    start = offset + hdr_len
    end = start + length
    if end > len(buf):
        raise CryptoError("truncated DER body")
    return tag, buf[start:end], end


def der_int(val: int) -> bytes:
    if val < 0:
        raise ValueError("negative DER integer unsupported")
    if val == 0:
        return der_tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def decode_der_int(body: bytes) -> int:
    if not body:
        raise CryptoError("empty DER INTEGER")
    return int.from_bytes(body, "big", signed=True)


def decode_oid(body: bytes) -> str:
    if not body:
        raise CryptoError("empty DER OID")
    first = body[0]
    arcs = [first // 40, first % 40] if first < 80 else [2, first - 80]
    val = 0
    for b in body[1:]:
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def pem_to_ders(pem_bytes: Union[bytes, str], label: Optional[str] = None) -> List[bytes]:
    text = pem_bytes.decode("utf-8") if isinstance(pem_bytes, (bytes, bytearray)) else str(pem_bytes)
    out: List[bytes] = []
    cur_label: Optional[str] = None
    chunks: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("-----BEGIN ") and s.endswith("-----"):
            cur_label = s[11:-5].strip()
            chunks = []
        elif s.startswith("-----END ") and s.endswith("-----"):
            end_label = s[9:-5].strip()
            if cur_label == end_label and (label is None or cur_label == label):
                out.append(base64.b64decode("".join(chunks)))
            cur_label = None
            chunks = []
        elif cur_label is not None:
            chunks.append(s)
    return out


def encode_pem(label: str, der_bytes: bytes) -> str:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN {label}-----\n{wrapped}\n-----END {label}-----\n"


def _load_pem_or_der_certs(source: Union[str, Path, bytes]) -> List[bytes]:
    if isinstance(source, Path):
        data = source.read_bytes()
    elif isinstance(source, str):
        p = Path(source)
        if "\n" not in source and "BEGIN " not in source and p.exists():
            data = p.read_bytes()
        else:
            data = source.encode("utf-8")
    else:
        data = bytes(source)
    if b"-----BEGIN " in data:
        ders = pem_to_ders(data, label="CERTIFICATE")
        if not ders:
            raise CryptoError("no CERTIFICATE block in PEM")
        return ders
    return [data]


# ---------------------------------------------------------------------------
# X25519 (RFC 7748)
# ---------------------------------------------------------------------------

P25519 = (1 << 255) - 19
A24 = 121665
X25519_BASEPOINT = b"\x09" + b"\x00" * 31


def x25519_clamp_scalar(sk: bytes) -> int:
    if len(sk) != 32:
        raise CryptoError(f"X25519 private key must be 32 bytes, got {len(sk)}")
    k = bytearray(sk)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519_decode_u(u_bytes: bytes) -> int:
    if len(u_bytes) != 32:
        raise CryptoError(f"X25519 public key must be 32 bytes, got {len(u_bytes)}")
    u = bytearray(u_bytes)
    u[31] &= 0x7F
    return int.from_bytes(u, "little") % P25519


def x25519_scalarmult(sk: bytes, pk: bytes) -> bytes:
    k = x25519_clamp_scalar(sk)
    u = x25519_decode_u(pk)
    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0
    p = P25519
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        A = (x_2 + z_2) % p
        AA = (A * A) % p
        B = (x_2 - z_2) % p
        BB = (B * B) % p
        E = (AA - BB) % p
        C = (x_3 + z_3) % p
        D = (x_3 - z_3) % p
        DA = (D * A) % p
        CB = (C * B) % p
        x_3 = pow((DA + CB) % p, 2, p)
        z_3 = (x_1 * pow((DA - CB) % p, 2, p)) % p
        x_2 = (AA * BB) % p
        z_2 = (E * (AA + A24 * E)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, p - 2, p)) % p
    out = res.to_bytes(32, "little")
    if out == b"\x00" * 32:
        raise CryptoError("X25519 all-zero shared secret")
    return out


def x25519_pubkey(sk: bytes) -> bytes:
    return x25519_scalarmult(sk, X25519_BASEPOINT)


def x25519_keygen() -> Tuple[bytes, bytes]:
    sk = os.urandom(32)
    return sk, x25519_pubkey(sk)


def is_valid_x25519_grease_enc(enc: bytes) -> bool:
    return len(enc) == 32 and (enc[31] & 0x80) == 0 and enc != b"\x00" * 32


# ---------------------------------------------------------------------------
# NIST P-256 & P-384 (Jacobian ECDH + ECDSA)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _CurveParams:
    name: str
    oid: str
    coord_len: int
    p: int
    a: int
    b: int
    n: int
    gx: int
    gy: int
    hash_name: str


P256_CURVE = _CurveParams(
    name="secp256r1",
    oid="1.2.840.10045.3.1.7",
    coord_len=32,
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    hash_name="sha256",
)

P384_CURVE = _CurveParams(
    name="secp384r1",
    oid="1.3.132.0.34",
    coord_len=48,
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    hash_name="sha384",
)


def _jac_double(pt: Tuple[int, int, int], curve: _CurveParams) -> Tuple[int, int, int]:
    X1, Y1, Z1 = pt
    if Z1 == 0 or Y1 == 0:
        return (1, 1, 0)
    p = curve.p
    # a = p - 3 optimization: M = 3*(X1 - Z1^2)*(X1 + Z1^2)
    Z1_2 = (Z1 * Z1) % p
    M = (3 * ((X1 - Z1_2) % p) * ((X1 + Z1_2) % p)) % p
    Y1_2 = (Y1 * Y1) % p
    S = (4 * X1 * Y1_2) % p
    X3 = (M * M - 2 * S) % p
    Y1_4 = (Y1_2 * Y1_2) % p
    Y3 = (M * (S - X3) - 8 * Y1_4) % p
    Z3 = (2 * Y1 * Z1) % p
    return (X3, Y3, Z3)


def _jac_add(
    p1: Tuple[int, int, int], p2: Tuple[int, int, int], curve: _CurveParams
) -> Tuple[int, int, int]:
    X1, Y1, Z1 = p1
    X2, Y2, Z2 = p2
    if Z1 == 0:
        return p2
    if Z2 == 0:
        return p1
    p = curve.p
    Z1_2 = (Z1 * Z1) % p
    Z2_2 = (Z2 * Z2) % p
    U1 = (X1 * Z2_2) % p
    U2 = (X2 * Z1_2) % p
    S1 = (Y1 * Z2 * Z2_2) % p
    S2 = (Y2 * Z1 * Z1_2) % p
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return _jac_double(p1, curve)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    H2 = (H * H) % p
    H3 = (H * H2) % p
    U1H2 = (U1 * H2) % p
    X3 = (R * R - H3 - 2 * U1H2) % p
    Y3 = (R * (U1H2 - X3) - S1 * H3) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _jac_mul(k: int, pt: Tuple[int, int, int], curve: _CurveParams) -> Tuple[int, int, int]:
    res = (1, 1, 0)
    addend = pt
    while k > 0:
        if k & 1:
            res = _jac_add(res, addend, curve)
        addend = _jac_double(addend, curve)
        k >>= 1
    return res


def _jac_to_affine(pt: Tuple[int, int, int], curve: _CurveParams) -> Optional[Tuple[int, int]]:
    X, Y, Z = pt
    if Z == 0:
        return None
    p = curve.p
    zinv = pow(Z, p - 2, p)
    zinv2 = (zinv * zinv) % p
    zinv3 = (zinv2 * zinv) % p
    return ((X * zinv2) % p, (Y * zinv3) % p)


def _ec_decode_point(curve: _CurveParams, pub: bytes) -> Tuple[int, int]:
    L = curve.coord_len
    if len(pub) != 1 + 2 * L or pub[0] != 0x04:
        raise CryptoError(f"invalid {curve.name} uncompressed point")
    x = int.from_bytes(pub[1 : 1 + L], "big")
    y = int.from_bytes(pub[1 + L :], "big")
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        raise CryptoError(f"{curve.name} point out of field")
    if (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p != 0:
        raise CryptoError(f"{curve.name} point not on curve")
    return x, y


def ec_keygen(curve: _CurveParams) -> Tuple[int, bytes]:
    while True:
        d = int.from_bytes(os.urandom(curve.coord_len + 16), "big") % curve.n
        if 1 <= d < curve.n:
            aff = _jac_to_affine(_jac_mul(d, (curve.gx, curve.gy, 1), curve), curve)
            if aff is not None:
                x, y = aff
                L = curve.coord_len
                return d, b"\x04" + x.to_bytes(L, "big") + y.to_bytes(L, "big")


def ecdh_agree(curve: _CurveParams, d: int, peer_uncompressed: bytes) -> bytes:
    px, py = _ec_decode_point(curve, peer_uncompressed)
    aff = _jac_to_affine(_jac_mul(d, (px, py, 1), curve), curve)
    if aff is None:
        raise CryptoError("ECDH point at infinity")
    return aff[0].to_bytes(curve.coord_len, "big")


def ecdsa_sign(
    curve: _CurveParams, d: int, msg: bytes, hash_name: Optional[str] = None
) -> bytes:
    h_name = hash_name or curve.hash_name
    digest = hashlib.new(h_name, msg).digest()
    e = int.from_bytes(digest[: curve.coord_len], "big") % curve.n
    while True:
        k = int.from_bytes(os.urandom(curve.coord_len + 16), "big") % curve.n
        if k == 0:
            continue
        aff = _jac_to_affine(_jac_mul(k, (curve.gx, curve.gy, 1), curve), curve)
        if aff is None:
            continue
        r = aff[0] % curve.n
        if r == 0:
            continue
        s = (pow(k, -1, curve.n) * (e + r * d)) % curve.n
        if s == 0:
            continue
        return der_tlv(0x30, der_int(r) + der_int(s))


def ecdsa_verify(
    curve: _CurveParams,
    pub_uncompressed: bytes,
    msg: bytes,
    der_sig: bytes,
    hash_name: Optional[str] = None,
) -> bool:
    try:
        qx, qy = _ec_decode_point(curve, pub_uncompressed)
        _t, seq_body, end = read_der_tlv(der_sig, 0, 0x30)
        if end != len(der_sig):
            return False
        _tr, r_body, off = read_der_tlv(seq_body, 0, 0x02)
        _ts, s_body, off = read_der_tlv(seq_body, off, 0x02)
        if off != len(seq_body):
            return False
        r = decode_der_int(r_body)
        s = decode_der_int(s_body)
        if not (1 <= r < curve.n and 1 <= s < curve.n):
            return False
        h_name = hash_name or curve.hash_name
        digest = hashlib.new(h_name, msg).digest()
        e = int.from_bytes(digest[: curve.coord_len], "big") % curve.n
        w = pow(s, -1, curve.n)
        u1 = (e * w) % curve.n
        u2 = (r * w) % curve.n
        pt = _jac_add(
            _jac_mul(u1, (curve.gx, curve.gy, 1), curve),
            _jac_mul(u2, (qx, qy, 1), curve),
            curve,
        )
        aff = _jac_to_affine(pt, curve)
        if aff is None:
            return False
        return (aff[0] % curve.n) == r
    except CryptoError:
        return False


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032)
# ---------------------------------------------------------------------------

ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, ED_P - 2, ED_P)) % ED_P
ED_I = pow(2, (ED_P - 1) // 4, ED_P)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= ED_P:
        return None
    y2 = (y * y) % ED_P
    u = (y2 - 1) % ED_P
    v = (ED_D * y2 + 1) % ED_P
    # x^2 = u / v mod p; RFC 8032 §5.1.3: x = u * v^3 * (u * v^7)^((p-5)/8)
    v3 = (v * v * v) % ED_P
    v7 = (v3 * v3 * v) % ED_P
    x = (u * v3 * pow((u * v7) % ED_P, (ED_P - 5) // 8, ED_P)) % ED_P
    vx2 = (v * x * x) % ED_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % ED_P:
        x = (x * ED_I) % ED_P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x


_ED_GY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
_ED_GX = _ed_recover_x(_ED_GY, 0)
assert _ED_GX is not None
_ED_BASE: Tuple[int, int, int, int] = (_ED_GX, _ED_GY, 1, (_ED_GX * _ED_GY) % ED_P)
_ED_NEUTRAL: Tuple[int, int, int, int] = (0, 1, 1, 0)


def _ed_add(
    p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    p = ED_P
    A = ((Y1 - X1) * (Y2 - X2)) % p
    B = ((Y1 + X1) * (Y2 + X2)) % p
    C = (2 * ED_D * T1 * T2) % p
    D = (2 * Z1 * Z2) % p
    E = (B - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B + A) % p
    return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)


def _ed_mul(k: int, pt: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    res = _ED_NEUTRAL
    cur = pt
    while k > 0:
        if k & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        k >>= 1
    return res


def _ed_encode(pt: Tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _T = pt
    zinv = pow(Z, ED_P - 2, ED_P)
    x = (X * zinv) % ED_P
    y = (Y * zinv) % ED_P
    b = bytearray(y.to_bytes(32, "little"))
    b[31] |= (x & 1) << 7
    return bytes(b)


def _ed_decode(enc: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(enc) != 32:
        return None
    y_int = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    sign = (enc[31] >> 7) & 1
    x = _ed_recover_x(y_int, sign)
    if x is None:
        return None
    return (x, y_int, 1, (x * y_int) % ED_P)


def _ed_clamp_secret(seed32: bytes) -> Tuple[int, bytes]:
    if len(seed32) != 32:
        raise CryptoError(f"Ed25519 seed must be 32 bytes, got {len(seed32)}")
    h = hashlib.sha512(seed32).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), h[32:64]


def ed25519_pubkey(seed32: bytes) -> bytes:
    a, _ = _ed_clamp_secret(seed32)
    return _ed_encode(_ed_mul(a, _ED_BASE))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    a, prefix = _ed_clamp_secret(seed32)
    pub32 = _ed_encode(_ed_mul(a, _ED_BASE))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_L
    R_enc = _ed_encode(_ed_mul(r, _ED_BASE))
    k = int.from_bytes(hashlib.sha512(R_enc + pub32 + msg).digest(), "little") % ED_L
    S = (r + k * a) % ED_L
    return R_enc + S.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    A = _ed_decode(pub32)
    R = _ed_decode(sig64[:32])
    S = int.from_bytes(sig64[32:], "little")
    if A is None or R is None or S >= ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % ED_L
    lhs = _ed_mul(8, _ed_mul(S, _ED_BASE))
    rhs = _ed_mul(8, _ed_add(R, _ed_mul(k, A)))
    return _ed_encode(lhs) == _ed_encode(rhs)


# ---------------------------------------------------------------------------
# RSA-PSS (0x0804/0x0805/0x0806) & RSA-PKCS1 (0x0401/0x0501/0x0601)
# ---------------------------------------------------------------------------

def _mgf1(seed: bytes, mask_len: int, hash_name: str) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < mask_len:
        out += hashlib.new(hash_name, seed + struct.pack(">I", counter)).digest()
        counter += 1
    return bytes(out[:mask_len])


def _emsa_pss_encode(msg: bytes, em_bits: int, hash_name: str) -> bytes:
    h_len = hashlib.new(hash_name).digest_size
    s_len = h_len
    em_len = (em_bits + 7) // 8
    if em_len < h_len + s_len + 2:
        raise CryptoError("RSA modulus too small for PSS")
    m_hash = hashlib.new(hash_name, msg).digest()
    salt = os.urandom(s_len)
    m_prime = b"\x00" * 8 + m_hash + salt
    h = hashlib.new(hash_name, m_prime).digest()
    ps = b"\x00" * (em_len - s_len - h_len - 2)
    db = ps + b"\x01" + salt
    db_mask = _mgf1(h, em_len - h_len - 1, hash_name)
    masked_db = bytearray(db[i] ^ db_mask[i] for i in range(len(db)))
    top_unused = 8 * em_len - em_bits
    if top_unused > 0:
        masked_db[0] &= (0xFF >> top_unused)
    return bytes(masked_db) + h + b"\xBC"


def _emsa_pss_verify(msg: bytes, em: bytes, em_bits: int, hash_name: str) -> bool:
    h_len = hashlib.new(hash_name).digest_size
    s_len = h_len
    em_len = (em_bits + 7) // 8
    if len(em) != em_len or em_len < h_len + s_len + 2 or em[-1] != 0xBC:
        return False
    m_hash = hashlib.new(hash_name, msg).digest()
    masked_db = em[: em_len - h_len - 1]
    h = em[em_len - h_len - 1 : em_len - 1]
    top_unused = 8 * em_len - em_bits
    if top_unused > 0 and (masked_db[0] & (0xFF << (8 - top_unused))) != 0:
        return False
    db_mask = _mgf1(h, len(masked_db), hash_name)
    db = bytes(masked_db[i] ^ db_mask[i] for i in range(len(masked_db)))
    if top_unused > 0:
        db = bytes([db[0] & (0xFF >> top_unused)]) + db[1:]
    zero_prefix = em_len - h_len - s_len - 2
    if any(b != 0 for b in db[:zero_prefix]) or db[zero_prefix] != 0x01:
        return False
    salt = db[zero_prefix + 1 :]
    m_prime = b"\x00" * 8 + m_hash + salt
    return hmac.compare_digest(hashlib.new(hash_name, m_prime).digest(), h)


_DIGEST_INFO_PREFIX: Dict[str, bytes] = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def rsa_pss_sign(priv: "LoadedPrivateKey", msg: bytes, hash_name: str = "sha256") -> bytes:
    assert priv.n is not None and priv.p is not None and priv.q is not None
    assert priv.dp is not None and priv.dq is not None and priv.qinv is not None
    em_bits = priv.n.bit_length() - 1
    k_bytes = (priv.n.bit_length() + 7) // 8
    em = _emsa_pss_encode(msg, em_bits, hash_name)
    m = int.from_bytes(em, "big")
    m1 = pow(m, priv.dp, priv.p)
    m2 = pow(m, priv.dq, priv.q)
    h = (priv.qinv * (m1 - m2)) % priv.p
    s = (m2 + h * priv.q) % priv.n
    return s.to_bytes(k_bytes, "big")


def rsa_pss_verify(
    n: int, e: int, msg: bytes, sig: bytes, hash_name: str = "sha256"
) -> bool:
    k_bytes = (n.bit_length() + 7) // 8
    if len(sig) != k_bytes:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    m = pow(s, e, n)
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    em = m.to_bytes(k_bytes, "big")
    if len(em) > em_len:
        if em[0] != 0:
            return False
        em = em[-em_len:]
    elif len(em) < em_len:
        em = b"\x00" * (em_len - len(em)) + em
    return _emsa_pss_verify(msg, em, em_bits, hash_name)


def rsa_pkcs1_verify(
    n: int, e: int, msg: bytes, sig: bytes, hash_name: str = "sha256"
) -> bool:
    k_bytes = (n.bit_length() + 7) // 8
    if len(sig) != k_bytes or hash_name not in _DIGEST_INFO_PREFIX:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k_bytes, "big")
    t = _DIGEST_INFO_PREFIX[hash_name] + hashlib.new(hash_name, msg).digest()
    if k_bytes < len(t) + 11:
        return False
    ps_len = k_bytes - len(t) - 3
    expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return hmac.compare_digest(em, expected)


# ---------------------------------------------------------------------------
# Private Key Loader & X.509 v3 Certificate Parser / Builder
# ---------------------------------------------------------------------------

@dataclass
class LoadedPrivateKey:
    kind: str  # "ed25519" | "ec" | "rsa"
    seed: Optional[bytes] = None
    d: Optional[int] = None
    curve: Optional[_CurveParams] = None
    n: Optional[int] = None
    e: Optional[int] = None
    p: Optional[int] = None
    q: Optional[int] = None
    dp: Optional[int] = None
    dq: Optional[int] = None
    qinv: Optional[int] = None

    def sign_tls13_cv(
        self, content: bytes, offered_sig_algs: Optional[Sequence[int]] = None
    ) -> Tuple[int, bytes]:
        offered = set(offered_sig_algs) if offered_sig_algs else set()
        if self.kind == "ed25519":
            assert self.seed is not None
            return SIG_ED25519, ed25519_sign(self.seed, content)
        if self.kind == "ec":
            assert self.d is not None and self.curve is not None
            scheme = (
                SIG_ECDSA_SECP384R1_SHA384
                if self.curve.name == "secp384r1"
                else SIG_ECDSA_SECP256R1_SHA256
            )
            return scheme, ecdsa_sign(self.curve, self.d, content)
        if self.kind == "rsa":
            for scheme, hname in (
                (SIG_RSA_PSS_RSAE_SHA256, "sha256"),
                (SIG_RSA_PSS_RSAE_SHA384, "sha384"),
                (SIG_RSA_PSS_RSAE_SHA512, "sha512"),
            ):
                if not offered or scheme in offered:
                    return scheme, rsa_pss_sign(self, content, hname)
            return SIG_RSA_PSS_RSAE_SHA256, rsa_pss_sign(self, content, "sha256")
        raise CryptoError(f"unsupported key kind: {self.kind}")


def _parse_rsa_pkcs1(der: bytes) -> LoadedPrivateKey:
    _, body, end = read_der_tlv(der, 0, 0x30)
    if end != len(der):
        raise CryptoError("trailing bytes in RSAPrivateKey")
    vals: List[int] = []
    off = 0
    for _ in range(9):
        _, ibody, off = read_der_tlv(body, off, 0x02)
        vals.append(decode_der_int(ibody))
    _ver, n, e, d, p, q, dp, dq, qinv = vals
    return LoadedPrivateKey(kind="rsa", n=n, e=e, d=d, p=p, q=q, dp=dp, dq=dq, qinv=qinv)


def _parse_ec_sec1(der: bytes, curve_hint: Optional[str] = None) -> LoadedPrivateKey:
    _, body, _ = read_der_tlv(der, 0, 0x30)
    _, _ver, off = read_der_tlv(body, 0, 0x02)
    _, priv_oct, off = read_der_tlv(body, off, 0x04)
    curve_oid = curve_hint
    while off < len(body):
        tag, sub, off = read_der_tlv(body, off)
        if tag == 0xA0:
            _, oid_b, _ = read_der_tlv(sub, 0, 0x06)
            curve_oid = decode_oid(oid_b)
    if curve_oid == P384_CURVE.oid:
        curve = P384_CURVE
    else:
        curve = P256_CURVE
    return LoadedPrivateKey(kind="ec", d=int.from_bytes(priv_oct, "big"), curve=curve)


def load_private_key_pem(source: Union[bytes, str, Path]) -> LoadedPrivateKey:
    if isinstance(source, Path):
        raw = source.read_bytes()
    elif isinstance(source, str):
        p = Path(source)
        if "\n" not in source and "BEGIN " not in source and p.exists():
            raw = p.read_bytes()
        else:
            raw = source.encode("utf-8")
    else:
        raw = bytes(source)

    pkcs8_ders = pem_to_ders(raw, label="PRIVATE KEY")
    if pkcs8_ders:
        der = pkcs8_ders[0]
        _, body, _ = read_der_tlv(der, 0, 0x30)
        _, _ver, off = read_der_tlv(body, 0, 0x02)
        _, alg_body, off = read_der_tlv(body, off, 0x30)
        _, alg_oid_b, aoff = read_der_tlv(alg_body, 0, 0x06)
        alg_oid = decode_oid(alg_oid_b)
        param_oid: Optional[str] = None
        if aoff < len(alg_body):
            ptag, pbody, _ = read_der_tlv(alg_body, aoff)
            if ptag == 0x06:
                param_oid = decode_oid(pbody)
        _, inner_oct, _ = read_der_tlv(body, off, 0x04)
        if alg_oid == "1.3.101.112":
            _, seed, _ = read_der_tlv(inner_oct, 0, 0x04)
            return LoadedPrivateKey(kind="ed25519", seed=seed)
        if alg_oid == "1.2.840.113549.1.1.1":
            return _parse_rsa_pkcs1(inner_oct)
        if alg_oid == "1.2.840.10045.2.1":
            return _parse_ec_sec1(inner_oct, curve_hint=param_oid)
        raise CryptoError(f"unsupported PKCS#8 key OID {alg_oid}")

    rsa_ders = pem_to_ders(raw, label="RSA PRIVATE KEY")
    if rsa_ders:
        return _parse_rsa_pkcs1(rsa_ders[0])

    ec_ders = pem_to_ders(raw, label="EC PRIVATE KEY")
    if ec_ders:
        return _parse_ec_sec1(ec_ders[0])

    raise CryptoError("unable to parse private key PEM")


@dataclass
class X509Cert:
    raw_der: bytes
    tbs_der: bytes
    serial: bytes
    sig_alg_oid: str
    issuer_der: bytes
    not_before: str
    not_after: str
    subject_der: bytes
    subject_cn: Optional[str]
    spki_alg_oid: str
    spki_param_oid: Optional[str]
    spki_pub_bytes: bytes
    san_dns: List[str]
    san_ips: List[str]
    is_ca: bool
    signature_bytes: bytes
    sha256: bytes


def _extract_cn(name_der: bytes) -> Optional[str]:
    _, body, _ = read_der_tlv(name_der, 0, 0x30)
    off = 0
    while off < len(body):
        _, set_b, off = read_der_tlv(body, off, 0x31)
        soff = 0
        while soff < len(set_b):
            _, atv_b, soff = read_der_tlv(set_b, soff, 0x30)
            _, oid_b, aoff = read_der_tlv(atv_b, 0, 0x06)
            if decode_oid(oid_b) == "2.5.4.3":
                _, val_b, _ = read_der_tlv(atv_b, aoff)
                return val_b.decode("utf-8", errors="replace")
    return None


def parse_x509_cert(cert_der: bytes) -> X509Cert:
    _, cert_body, end = read_der_tlv(cert_der, 0, 0x30)
    if end != len(cert_der):
        raise CryptoError("trailing bytes in X.509 Certificate")
    # Capture exact TBS TLV slice
    tbs_start = 0
    _, _, tbs_end = read_der_tlv(cert_body, tbs_start, 0x30)
    tbs_der = cert_body[tbs_start:tbs_end]
    _, tbs_body, _ = read_der_tlv(tbs_der, 0, 0x30)

    _, sig_alg_b, off = read_der_tlv(cert_body, tbs_end, 0x30)
    _, sig_oid_b, _ = read_der_tlv(sig_alg_b, 0, 0x06)
    sig_alg_oid = decode_oid(sig_oid_b)

    _, sig_bits, off = read_der_tlv(cert_body, off, 0x03)
    if off != len(cert_body) or not sig_bits or sig_bits[0] != 0:
        raise CryptoError("invalid X.509 signatureValue BIT STRING")
    signature_bytes = sig_bits[1:]

    cur = 0
    if cur < len(tbs_body) and tbs_body[cur] == 0xA0:
        _, _, cur = read_der_tlv(tbs_body, cur, 0xA0)
    _, serial, cur = read_der_tlv(tbs_body, cur, 0x02)
    _, _, cur = read_der_tlv(tbs_body, cur, 0x30)  # tbs signature alg
    issuer_start = cur
    _, _, cur = read_der_tlv(tbs_body, cur, 0x30)
    issuer_der = tbs_body[issuer_start:cur]

    _, val_b, cur = read_der_tlv(tbs_body, cur, 0x30)
    _, nb_b, voff = read_der_tlv(val_b, 0)
    _, na_b, _ = read_der_tlv(val_b, voff)
    not_before = nb_b.decode("ascii", errors="replace")
    not_after = na_b.decode("ascii", errors="replace")

    subj_start = cur
    _, _, cur = read_der_tlv(tbs_body, cur, 0x30)
    subject_der = tbs_body[subj_start:cur]
    subject_cn = _extract_cn(subject_der)

    _, spki_b, cur = read_der_tlv(tbs_body, cur, 0x30)
    _, spki_alg_b, sp_off = read_der_tlv(spki_b, 0, 0x30)
    _, spki_oid_b, sp_aoff = read_der_tlv(spki_alg_b, 0, 0x06)
    spki_alg_oid = decode_oid(spki_oid_b)
    spki_param_oid: Optional[str] = None
    if sp_aoff < len(spki_alg_b):
        ptag, pbody, _ = read_der_tlv(spki_alg_b, sp_aoff)
        if ptag == 0x06:
            spki_param_oid = decode_oid(pbody)
    _, spki_bits, _ = read_der_tlv(spki_b, sp_off, 0x03)
    if not spki_bits or spki_bits[0] != 0:
        raise CryptoError("invalid SPKI BIT STRING")
    spki_pub_bytes = spki_bits[1:]

    san_dns: List[str] = []
    san_ips: List[str] = []
    is_ca = False
    while cur < len(tbs_body):
        tag, ext_outer, cur = read_der_tlv(tbs_body, cur)
        if tag == 0xA3:
            _, exts_seq, _ = read_der_tlv(ext_outer, 0, 0x30)
            eoff = 0
            while eoff < len(exts_seq):
                _, ext_b, eoff = read_der_tlv(exts_seq, eoff, 0x30)
                _, eoid_b, eo = read_der_tlv(ext_b, 0, 0x06)
                eoid = decode_oid(eoid_b)
                if eo < len(ext_b) and ext_b[eo] == 0x01:
                    _, _, eo = read_der_tlv(ext_b, eo, 0x01)
                _, eval_b, _ = read_der_tlv(ext_b, eo, 0x04)
                if eoid == "2.5.29.17":
                    _, san_seq, _ = read_der_tlv(eval_b, 0, 0x30)
                    soff = 0
                    while soff < len(san_seq):
                        gtag, gval, soff = read_der_tlv(san_seq, soff)
                        if gtag == 0x82:
                            san_dns.append(gval.decode("ascii", errors="replace"))
                        elif gtag == 0x87 and len(gval) in (4, 16):
                            san_ips.append(str(ipaddress.ip_address(gval)))
                elif eoid == "2.5.29.19":
                    _, bc_seq, _ = read_der_tlv(eval_b, 0, 0x30)
                    if bc_seq:
                        btag, bval, _ = read_der_tlv(bc_seq, 0)
                        if btag == 0x01 and bval and bval[0] != 0:
                            is_ca = True

    return X509Cert(
        raw_der=cert_der,
        tbs_der=tbs_der,
        serial=serial,
        sig_alg_oid=sig_alg_oid,
        issuer_der=issuer_der,
        not_before=not_before,
        not_after=not_after,
        subject_der=subject_der,
        subject_cn=subject_cn,
        spki_alg_oid=spki_alg_oid,
        spki_param_oid=spki_param_oid,
        spki_pub_bytes=spki_pub_bytes,
        san_dns=san_dns,
        san_ips=san_ips,
        is_ca=is_ca,
        signature_bytes=signature_bytes,
        sha256=hashlib.sha256(cert_der).digest(),
    )


ED25519_ALG_ID_DER = b"\x30\x05\x06\x03\x2b\x65\x70"


def generate_ed25519_self_signed_cert(
    common_name: str = "decoy.invalid",
    san_dns: Sequence[str] = (),
) -> Tuple[bytes, bytes, bytes]:
    """Build a self-signed Ed25519 X.509 v3 DER cert -> `(cert_der, seed32, cert_sha256)`."""
    seed32 = os.urandom(32)
    pub32 = ed25519_pubkey(seed32)
    serial = bytearray(os.urandom(16))
    serial[0] = (serial[0] & 0x7F) | 0x01

    atv = b"\x06\x03\x55\x04\x03" + der_tlv(0x0C, common_name.encode("utf-8"))
    name_der = der_tlv(0x30, der_tlv(0x31, der_tlv(0x30, atv)))
    validity = der_tlv(
        0x30, der_tlv(0x17, b"240101000000Z") + der_tlv(0x17, b"360101000000Z")
    )
    spki = der_tlv(0x30, ED25519_ALG_ID_DER + der_tlv(0x03, b"\x00" + pub32))

    tbs_body = (
        b"\xa0\x03\x02\x01\x02"
        + der_tlv(0x02, bytes(serial))
        + ED25519_ALG_ID_DER
        + name_der
        + validity
        + name_der
        + spki
    )
    if san_dns:
        san_entries = b"".join(der_tlv(0x82, d.encode("ascii")) for d in san_dns)
        san_ext = der_tlv(
            0x30,
            b"\x06\x03\x55\x1d\x11" + der_tlv(0x04, der_tlv(0x30, san_entries)),
        )
        tbs_body += der_tlv(0xA3, der_tlv(0x30, san_ext))

    tbs_der = der_tlv(0x30, tbs_body)
    sig64 = ed25519_sign(seed32, tbs_der)
    cert_der = der_tlv(
        0x30, tbs_der + ED25519_ALG_ID_DER + der_tlv(0x03, b"\x00" + sig64)
    )
    return cert_der, seed32, hashlib.sha256(cert_der).digest()


def verify_reality_cert_hmac(cert: X509Cert, auth_key_32: bytes) -> bool:
    if (
        cert.spki_alg_oid != "1.3.101.112"
        or cert.sig_alg_oid != "1.3.101.112"
        or len(cert.spki_pub_bytes) != 32
        or len(cert.signature_bytes) != 64
    ):
        return False
    expected = hmac.new(auth_key_32, cert.spki_pub_bytes, hashlib.sha512).digest()
    return hmac.compare_digest(cert.signature_bytes, expected)


def verify_tls13_certificate_verify(
    cert: X509Cert, sig_scheme: int, sig: bytes, pre_cv_hash: bytes
) -> bool:
    content = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + pre_cv_hash
    if sig_scheme == SIG_ED25519:
        if cert.spki_alg_oid != "1.3.101.112" or len(cert.spki_pub_bytes) != 32:
            return False
        return ed25519_verify(cert.spki_pub_bytes, content, sig)
    if sig_scheme == SIG_ECDSA_SECP256R1_SHA256:
        if cert.spki_alg_oid != "1.2.840.10045.2.1":
            return False
        return ecdsa_verify(P256_CURVE, cert.spki_pub_bytes, content, sig, "sha256")
    if sig_scheme == SIG_ECDSA_SECP384R1_SHA384:
        if cert.spki_alg_oid != "1.2.840.10045.2.1":
            return False
        return ecdsa_verify(P384_CURVE, cert.spki_pub_bytes, content, sig, "sha384")
    if sig_scheme in (
        SIG_RSA_PSS_RSAE_SHA256,
        SIG_RSA_PSS_RSAE_SHA384,
        SIG_RSA_PSS_RSAE_SHA512,
    ):
        if cert.spki_alg_oid != "1.2.840.113549.1.1.1":
            return False
        _, seq, _ = read_der_tlv(cert.spki_pub_bytes, 0, 0x30)
        _, n_b, off = read_der_tlv(seq, 0, 0x02)
        _, e_b, _ = read_der_tlv(seq, off, 0x02)
        n = decode_der_int(n_b)
        e = decode_der_int(e_b)
        hname = {
            SIG_RSA_PSS_RSAE_SHA256: "sha256",
            SIG_RSA_PSS_RSAE_SHA384: "sha384",
            SIG_RSA_PSS_RSAE_SHA512: "sha512",
        }[sig_scheme]
        return rsa_pss_verify(n, e, content, sig, hname)
    return False


def verify_x509_signature(cert: X509Cert, issuer: X509Cert) -> bool:
    if cert.issuer_der != issuer.subject_der:
        return False
    oid = cert.sig_alg_oid
    if oid == "1.3.101.112" and issuer.spki_alg_oid == "1.3.101.112":
        return ed25519_verify(issuer.spki_pub_bytes, cert.tbs_der, cert.signature_bytes)
    ecdsa_hash_map = {
        "1.2.840.10045.4.3.2": "sha256",
        "1.2.840.10045.4.3.3": "sha384",
        "1.2.840.10045.4.3.4": "sha512",
    }
    ecdsa_curve_map = {
        P256_CURVE.oid: P256_CURVE,
        P384_CURVE.oid: P384_CURVE,
    }
    if oid in ecdsa_hash_map and issuer.spki_alg_oid == "1.2.840.10045.2.1":
        curve = ecdsa_curve_map.get(issuer.spki_param_oid or "")
        if curve is None:
            return False
        return ecdsa_verify(
            curve,
            issuer.spki_pub_bytes,
            cert.tbs_der,
            cert.signature_bytes,
            ecdsa_hash_map[oid],
        )
    if issuer.spki_alg_oid == "1.2.840.113549.1.1.1":
        _, seq, _ = read_der_tlv(issuer.spki_pub_bytes, 0, 0x30)
        _, n_b, off = read_der_tlv(seq, 0, 0x02)
        _, e_b, _ = read_der_tlv(seq, off, 0x02)
        n = decode_der_int(n_b)
        e = decode_der_int(e_b)
        pkcs1_map = {
            "1.2.840.113549.1.1.11": "sha256",
            "1.2.840.113549.1.1.12": "sha384",
            "1.2.840.113549.1.1.13": "sha512",
        }
        if oid in pkcs1_map:
            return rsa_pkcs1_verify(n, e, cert.tbs_der, cert.signature_bytes, pkcs1_map[oid])
    return False


# ---------------------------------------------------------------------------
# Pure-Python AES-128 / AES-256 + GHASH (NIST SP 800-38D)
# ---------------------------------------------------------------------------

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(x: int) -> int:
    return ((x << 1) ^ 0x1B) & 0xFF if (x & 0x80) else (x << 1)


def _build_aes_tables() -> Tuple[Tuple[int, ...], Tuple[int, ...], Tuple[int, ...], Tuple[int, ...]]:
    t0, t1, t2, t3 = [], [], [], []
    for i in range(256):
        s = _AES_SBOX[i]
        s2 = _xtime(s)
        s3 = s2 ^ s
        w0 = (s2 << 24) | (s << 16) | (s << 8) | s3
        t0.append(w0)
        t1.append(((w0 >> 8) | (w0 << 24)) & 0xFFFFFFFF)
        t2.append(((w0 >> 16) | (w0 << 16)) & 0xFFFFFFFF)
        t3.append(((w0 >> 24) | (w0 << 8)) & 0xFFFFFFFF)
    return tuple(t0), tuple(t1), tuple(t2), tuple(t3)


_TE0, _TE1, _TE2, _TE3 = _build_aes_tables()


def _aes_expand_key(key: bytes) -> Tuple[int, Tuple[int, ...]]:
    if len(key) not in (16, 32):
        raise CryptoError(f"AES key must be 16 or 32 bytes, got {len(key)}")
    nk = len(key) // 4
    nr = 10 if nk == 4 else 14
    w = list(struct.unpack(f">{nk}I", key))
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1]
        if i % nk == 0:
            temp = (
                (_AES_SBOX[(temp >> 16) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 16)
                | (_AES_SBOX[temp & 0xFF] << 8)
                | _AES_SBOX[(temp >> 24) & 0xFF]
            ) ^ (_AES_RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            temp = (
                (_AES_SBOX[(temp >> 24) & 0xFF] << 24)
                | (_AES_SBOX[(temp >> 16) & 0xFF] << 16)
                | (_AES_SBOX[(temp >> 8) & 0xFF] << 8)
                | _AES_SBOX[temp & 0xFF]
            )
        w.append(w[i - nk] ^ temp)
    return nr, tuple(w)


def _aes_encrypt_block(nr: int, rk: Tuple[int, ...], block: bytes) -> bytes:
    s0, s1, s2, s3 = struct.unpack(">4I", block)
    s0 ^= rk[0]
    s1 ^= rk[1]
    s2 ^= rk[2]
    s3 ^= rk[3]
    te0, te1, te2, te3 = _TE0, _TE1, _TE2, _TE3
    idx = 4
    for _ in range(1, nr):
        t0 = te0[(s0 >> 24) & 0xFF] ^ te1[(s1 >> 16) & 0xFF] ^ te2[(s2 >> 8) & 0xFF] ^ te3[s3 & 0xFF] ^ rk[idx]
        t1 = te0[(s1 >> 24) & 0xFF] ^ te1[(s2 >> 16) & 0xFF] ^ te2[(s3 >> 8) & 0xFF] ^ te3[s0 & 0xFF] ^ rk[idx + 1]
        t2 = te0[(s2 >> 24) & 0xFF] ^ te1[(s3 >> 16) & 0xFF] ^ te2[(s0 >> 8) & 0xFF] ^ te3[s1 & 0xFF] ^ rk[idx + 2]
        t3 = te0[(s3 >> 24) & 0xFF] ^ te1[(s0 >> 16) & 0xFF] ^ te2[(s1 >> 8) & 0xFF] ^ te3[s2 & 0xFF] ^ rk[idx + 3]
        s0, s1, s2, s3 = t0, t1, t2, t3
        idx += 4
    sb = _AES_SBOX
    r0 = ((sb[(s0 >> 24) & 0xFF] << 24) | (sb[(s1 >> 16) & 0xFF] << 16) | (sb[(s2 >> 8) & 0xFF] << 8) | sb[s3 & 0xFF]) ^ rk[idx]
    r1 = ((sb[(s1 >> 24) & 0xFF] << 24) | (sb[(s2 >> 16) & 0xFF] << 16) | (sb[(s3 >> 8) & 0xFF] << 8) | sb[s0 & 0xFF]) ^ rk[idx + 1]
    r2 = ((sb[(s2 >> 24) & 0xFF] << 24) | (sb[(s3 >> 16) & 0xFF] << 16) | (sb[(s0 >> 8) & 0xFF] << 8) | sb[s1 & 0xFF]) ^ rk[idx + 2]
    r3 = ((sb[(s3 >> 24) & 0xFF] << 24) | (sb[(s0 >> 16) & 0xFF] << 16) | (sb[(s1 >> 8) & 0xFF] << 8) | sb[s2 & 0xFF]) ^ rk[idx + 3]
    return struct.pack(">4I", r0, r1, r2, r3)


_GHASH_R = 0xE1000000000000000000000000000000


def _ghash_mul_int(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GHASH_R
    return z


def _ghash_build_table4(h_int: int) -> Tuple[int, ...]:
    # Shoup 4-bit table for fast GF(2^128) multiplication
    tbl = [0] * 16
    tbl[8] = h_int
    for bit_val in (4, 2, 1):
        prev = tbl[bit_val << 1]
        lsb = prev & 1
        tbl[bit_val] = (prev >> 1) ^ (_GHASH_R if lsb else 0)
    for i in range(2, 16):
        if i not in (1, 2, 4, 8):
            low = i & -i
            tbl[i] = tbl[low] ^ tbl[i ^ low]
    return tuple(tbl)


_GHASH_REDUCE4 = tuple(
    (
        (0xE100 if (n & 8) else 0)
        ^ (0x7080 if (n & 4) else 0)
        ^ (0x3840 if (n & 2) else 0)
        ^ (0x1C20 if (n & 1) else 0)
    )
    << 112
    for n in range(16)
)


def _ghash_mul4(x: int, tbl4: Tuple[int, ...]) -> int:
    z = 0
    for shift in range(0, 128, 4):
        nib = (x >> shift) & 0xF
        rem = z & 0xF
        z = (z >> 4) ^ _GHASH_REDUCE4[rem] ^ tbl4[nib]
    return z


def _ghash(h_tbl4: Tuple[int, ...], aad: bytes, ct: bytes) -> int:
    y = 0
    for data in (aad, ct):
        off = 0
        n = len(data)
        while off + 16 <= n:
            blk = int.from_bytes(data[off : off + 16], "big")
            y = _ghash_mul4(y ^ blk, h_tbl4)
            off += 16
        if off < n:
            rem = data[off:] + b"\x00" * (16 - (n - off))
            y = _ghash_mul4(y ^ int.from_bytes(rem, "big"), h_tbl4)
    lens = ((len(aad) * 8) << 64) | (len(ct) * 8)
    return _ghash_mul4(y ^ lens, h_tbl4)


def _aes_gcm_crypt(
    nr: int, rk: Tuple[int, ...], j0: bytes, data: bytes
) -> bytes:
    out = bytearray(len(data))
    ctr = int.from_bytes(j0[12:16], "big")
    prefix = j0[:12]
    off = 0
    n = len(data)
    while off < n:
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = _aes_encrypt_block(nr, rk, prefix + struct.pack(">I", ctr))
        take = min(16, n - off)
        for i in range(take):
            out[off + i] = data[off + i] ^ ks[i]
        off += take
    return bytes(out)


def aes_gcm_seal(
    key: bytes, nonce12: bytes, plaintext: bytes, aad: bytes
) -> Tuple[bytes, bytes]:
    if len(nonce12) != 12:
        raise CryptoError("AES-GCM nonce must be 12 bytes")
    nr, rk = _aes_expand_key(key)
    h_int = int.from_bytes(_aes_encrypt_block(nr, rk, b"\x00" * 16), "big")
    tbl4 = _ghash_build_table4(h_int)
    j0 = nonce12 + b"\x00\x00\x00\x01"
    ct = _aes_gcm_crypt(nr, rk, j0, plaintext)
    s_mask = int.from_bytes(_aes_encrypt_block(nr, rk, j0), "big")
    tag = (_ghash(tbl4, aad, ct) ^ s_mask).to_bytes(16, "big")
    return ct, tag


def aes_gcm_open(
    key: bytes, nonce12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes
) -> bytes:
    if len(nonce12) != 12 or len(tag16) != 16:
        raise CryptoError("invalid AES-GCM nonce or tag length")
    nr, rk = _aes_expand_key(key)
    h_int = int.from_bytes(_aes_encrypt_block(nr, rk, b"\x00" * 16), "big")
    tbl4 = _ghash_build_table4(h_int)
    j0 = nonce12 + b"\x00\x00\x00\x01"
    s_mask = int.from_bytes(_aes_encrypt_block(nr, rk, j0), "big")
    expected_tag = (_ghash(tbl4, aad, ciphertext) ^ s_mask).to_bytes(16, "big")
    if not hmac.compare_digest(tag16, expected_tag):
        raise CryptoError("AES-GCM tag mismatch")
    return _aes_gcm_crypt(nr, rk, j0, ciphertext)


# ---------------------------------------------------------------------------
# ChaCha20-Poly1305 (RFC 8439)
# ---------------------------------------------------------------------------

def _rotl32(v: int, n: int) -> int:
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise CryptoError("ChaCha20 requires 32B key and 12B nonce")
    state = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    w = state.copy()
    for _ in range(10):
        for a, b, c, d in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 16)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 12)
            w[a] = (w[a] + w[b]) & 0xFFFFFFFF; w[d] = _rotl32(w[d] ^ w[a], 8)
            w[c] = (w[c] + w[d]) & 0xFFFFFFFF; w[b] = _rotl32(w[b] ^ w[c], 7)
    return struct.pack("<16I", *(((w[i] + state[i]) & 0xFFFFFFFF) for i in range(16)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    ctr = counter
    while off < len(data):
        blk = chacha20_block(key, ctr, nonce)
        take = min(64, len(data) - off)
        for i in range(take):
            out[off + i] = data[off + i] ^ blk[i]
        off += take
        ctr += 1
    return bytes(out)


def poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off : off + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    rem = len(b) % 16
    return b"\x00" * (16 - rem) if rem else b""


def chacha20_poly1305_seal(
    key32: bytes, nonce12: bytes, plaintext: bytes, aad: bytes
) -> Tuple[bytes, bytes]:
    otk = chacha20_block(key32, 0, nonce12)[:32]
    ct = _chacha20_xor(key32, 1, nonce12, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = poly1305_mac(otk, mac_data)
    return ct, tag


def chacha20_poly1305_open(
    key32: bytes, nonce12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes
) -> bytes:
    if len(tag16) != 16:
        raise CryptoError("invalid Poly1305 tag length")
    otk = chacha20_block(key32, 0, nonce12)[:32]
    mac_data = (
        aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
        + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    expected = poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(tag16, expected):
        raise CryptoError("ChaCha20-Poly1305 tag mismatch")
    return _chacha20_xor(key32, 1, nonce12, ciphertext)


# ---------------------------------------------------------------------------
# HKDF & TLS 1.3 Key Schedule + Record Layer (RFC 8446)
# ---------------------------------------------------------------------------

def hkdf_extract(hash_name: str, salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * hashlib.new(hash_name).digest_size
    return hmac.new(salt, ikm, hash_name).digest()


def hkdf_expand(hash_name: str, prk: bytes, info: bytes, length: int) -> bytes:
    h_len = hashlib.new(hash_name).digest_size
    if length > 255 * h_len:
        raise CryptoError("HKDF expand length too large")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hash_name).digest()
        out += t
        counter += 1
    return bytes(out[:length])


def hkdf_expand_label(
    hash_name: str, secret: bytes, label: bytes, context: bytes, length: int
) -> bytes:
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack(">HB", length, len(full_label))
        + full_label
        + struct.pack(">B", len(context))
        + context
    )
    return hkdf_expand(hash_name, secret, hkdf_label, length)


def derive_secret(
    hash_name: str, secret: bytes, label: bytes, transcript_hash: bytes
) -> bytes:
    h_len = hashlib.new(hash_name).digest_size
    return hkdf_expand_label(hash_name, secret, label, transcript_hash, h_len)


def tls_exporter(
    hash_name: str,
    exporter_master_secret: bytes,
    label: bytes,
    context: Optional[bytes],
    out_len: int,
) -> bytes:
    empty_h = hashlib.new(hash_name, b"").digest()
    derived = derive_secret(hash_name, exporter_master_secret, label, empty_h)
    ctx_h = hashlib.new(hash_name, context).digest() if context is not None else empty_h
    return hkdf_expand_label(hash_name, derived, b"exporter", ctx_h, out_len)


class Transcript:
    """Running TLS 1.3 handshake transcript with HRR synthetic message_hash."""

    def __init__(self, suite: int) -> None:
        hash_name, hash_len, _, _ = CIPHER_SUITES[suite]
        self.suite = suite
        self.hash_name = hash_name
        self.hash_len = hash_len
        self._ctx = hashlib.new(hash_name)

    def update(self, msg: bytes) -> None:
        self._ctx.update(msg)

    def current_hash(self) -> bytes:
        return self._ctx.copy().digest()

    def replace_with_message_hash(self) -> None:
        ch1_hash = self.current_hash()
        new_ctx = hashlib.new(self.hash_name)
        new_ctx.update(bytes([HS_MESSAGE_HASH, 0, 0, len(ch1_hash)]) + ch1_hash)
        self._ctx = new_ctx


class RecordCipher:
    """One-directional TLS 1.3 AEAD record cipher (RFC 8446 §5.2/§5.4)."""

    def __init__(self, suite: int, secret: bytes) -> None:
        hash_name, hash_len, key_len, aead_kind = CIPHER_SUITES[suite]
        self.suite = suite
        self.hash_name = hash_name
        self.hash_len = hash_len
        self.aead_kind = aead_kind
        self.secret = bytes(secret)
        self.key = hkdf_expand_label(hash_name, self.secret, b"key", b"", key_len)
        self.iv = hkdf_expand_label(hash_name, self.secret, b"iv", b"", 12)
        self.seq = 0

    def update_keys(self) -> None:
        self.secret = hkdf_expand_label(
            self.hash_name, self.secret, b"traffic upd", b"", self.hash_len
        )
        key_len = len(self.key)
        self.key = hkdf_expand_label(self.hash_name, self.secret, b"key", b"", key_len)
        self.iv = hkdf_expand_label(self.hash_name, self.secret, b"iv", b"", 12)
        self.seq = 0

    def _next_nonce(self) -> bytes:
        seq_b = self.seq.to_bytes(8, "big")
        self.seq += 1
        n = bytearray(self.iv)
        for i in range(8):
            n[4 + i] ^= seq_b[i]
        return bytes(n)

    def encrypt_record(
        self, inner_type: int, payload: bytes, pad_len: int = 0
    ) -> bytes:
        inner = payload + bytes([inner_type]) + (b"\x00" * pad_len)
        if len(inner) > MAX_PLAINTEXT_LEN + 1:
            raise Tls13Error("TLS 1.3 plaintext exceeds 16384 + 1")
        ct_len = len(inner) + 16
        hdr = struct.pack(">BHH", CT_APPLICATION_DATA, 0x0303, ct_len)
        nonce = self._next_nonce()
        if self.aead_kind == "chacha20-poly1305":
            ct, tag = chacha20_poly1305_seal(self.key, nonce, inner, hdr)
        else:
            ct, tag = aes_gcm_seal(self.key, nonce, inner, hdr)
        return hdr + ct + tag

    def decrypt_record(self, hdr5: bytes, ciphertext: bytes) -> Tuple[int, bytes]:
        if len(ciphertext) > MAX_CIPHERTEXT_LEN:
            raise TlsAlertError(2, 22, encrypted=True)  # record_overflow
        if len(ciphertext) < 17:
            raise TlsAlertError(2, 20, encrypted=True)  # bad_record_mac
        nonce = self._next_nonce()
        ct_body = ciphertext[:-16]
        tag = ciphertext[-16:]
        try:
            if self.aead_kind == "chacha20-poly1305":
                pt = chacha20_poly1305_open(self.key, nonce, ct_body, tag, hdr5)
            else:
                pt = aes_gcm_open(self.key, nonce, ct_body, tag, hdr5)
        except CryptoError as exc:
            raise TlsAlertError(2, 20, encrypted=True) from exc
        if len(pt) > MAX_PLAINTEXT_LEN + 1:
            raise TlsAlertError(2, 22, encrypted=True)
        end = len(pt)
        while end > 0 and pt[end - 1] == 0:
            end -= 1
        if end == 0:
            raise TlsAlertError(2, 10, encrypted=True)
        return pt[end - 1], pt[: end - 1]


def compute_finished_verify_data(
    suite: int, base_key: bytes, transcript_hash: bytes
) -> bytes:
    hash_name, hash_len, _, _ = CIPHER_SUITES[suite]
    finished_key = hkdf_expand_label(hash_name, base_key, b"finished", b"", hash_len)
    return hmac.new(finished_key, transcript_hash, hash_name).digest()


def derive_handshake_secrets(
    suite: int, shared_secret: bytes, ch_sh_hash: bytes
) -> Tuple[bytes, bytes, bytes]:
    hash_name, hash_len, _, _ = CIPHER_SUITES[suite]
    zeros = b"\x00" * hash_len
    early = hkdf_extract(hash_name, zeros, zeros)
    empty_h = hashlib.new(hash_name, b"").digest()
    derived_early = derive_secret(hash_name, early, b"derived", empty_h)
    hs_secret = hkdf_extract(hash_name, derived_early, shared_secret)
    c_hs = derive_secret(hash_name, hs_secret, b"c hs traffic", ch_sh_hash)
    s_hs = derive_secret(hash_name, hs_secret, b"s hs traffic", ch_sh_hash)
    return hs_secret, c_hs, s_hs


def derive_application_secrets(
    suite: int, hs_secret: bytes, ch_sf_hash: bytes
) -> Tuple[bytes, bytes, bytes]:
    hash_name, hash_len, _, _ = CIPHER_SUITES[suite]
    zeros = b"\x00" * hash_len
    empty_h = hashlib.new(hash_name, b"").digest()
    derived_hs = derive_secret(hash_name, hs_secret, b"derived", empty_h)
    master = hkdf_extract(hash_name, derived_hs, zeros)
    c_app = derive_secret(hash_name, master, b"c ap traffic", ch_sf_hash)
    s_app = derive_secret(hash_name, master, b"s ap traffic", ch_sf_hash)
    exp_master = derive_secret(hash_name, master, b"exp master", ch_sf_hash)
    return c_app, s_app, exp_master


# ---------------------------------------------------------------------------
# Stealth Auth Sealer/Opener & Chrome/Firefox ClientHello Codec
# ---------------------------------------------------------------------------

def derive_stealth_auth_key(ecdhe_32: bytes, random_salt_20: bytes) -> bytes:
    if len(ecdhe_32) != 32 or len(random_salt_20) != 20:
        raise StealthAuthError("derive_stealth_auth_key requires 32B ECDHE and 20B salt")
    prk = hkdf_extract("sha256", random_salt_20, ecdhe_32)
    return hkdf_expand("sha256", prk, AUTH_HKDF_INFO, 32)


def seal_stealth_session_id(
    auth_key_32: bytes,
    nonce_12: bytes,
    short_id_8: bytes,
    unix_now: int,
    client_hello_aad_zeroed_sid: bytes,
    *,
    version: int = STEALTH_AUTH_VERSION,
    flags: int = 0,
    reserved: bytes = b"\x00\x00",
) -> bytes:
    if len(short_id_8) != 8 or len(reserved) != 2:
        raise StealthAuthError("short_id must be 8 bytes and reserved must be 2 bytes")
    plaintext = (
        struct.pack(">BBI", version & 0xFF, flags & 0xFF, unix_now & 0xFFFFFFFF)
        + short_id_8
        + reserved
    )
    ct, tag = aes_gcm_seal(auth_key_32[:16], nonce_12, plaintext, client_hello_aad_zeroed_sid)
    return ct + tag


def open_stealth_session_id(
    auth_key_32: bytes,
    nonce_12: bytes,
    session_id_32: bytes,
    client_hello_aad_zeroed_sid: bytes,
) -> Dict[str, Any]:
    if len(session_id_32) != 32:
        raise StealthAuthError("session_id must be 32 bytes")
    try:
        pt = aes_gcm_open(
            auth_key_32[:16],
            nonce_12,
            session_id_32[:16],
            session_id_32[16:32],
            client_hello_aad_zeroed_sid,
        )
    except CryptoError as exc:
        raise StealthAuthError("AES-GCM session_id authentication failed") from exc
    version, flags, ts = struct.unpack(">BBI", pt[:6])
    short_id = pt[6:14]
    reserved = pt[14:16]
    if version != STEALTH_AUTH_VERSION or flags != 0 or reserved != b"\x00\x00":
        raise StealthAuthError(
            f"invalid AuthPayload fields: version={version}, flags={flags}, reserved={reserved!r}"
        )
    return {"version": version, "flags": flags, "timestamp": ts, "short_id": short_id}


@dataclass
class ParsedClientHello:
    handshake_msg: bytes
    aad_zeroed_sid: bytes
    legacy_version: int
    random: bytes
    legacy_session_id: bytes
    cipher_suites: List[int]
    compression_methods: List[int]
    extensions: List[Tuple[int, bytes]]
    ext_order: List[int]
    sni: Optional[str]
    alpn: List[bytes]
    supported_groups: List[int]
    signature_algorithms: List[int]
    supported_versions: List[int]
    supports_tls13: bool
    key_shares: List[Tuple[int, bytes]]
    auth_x25519_pub: Optional[bytes]
    grease_ech: Optional[Dict[str, Any]]
    record_size_limit: Optional[int]
    delegated_credentials: Optional[List[int]]
    compress_certificate: Optional[List[int]]
    cookie: Optional[bytes]
    has_sct: bool


def parse_client_hello_handshake(handshake_msg: bytes) -> ParsedClientHello:
    if len(handshake_msg) < 42 or handshake_msg[0] != HS_CLIENT_HELLO:
        raise Tls13Error("not a valid ClientHello handshake message")
    body_len = (handshake_msg[1] << 16) | (handshake_msg[2] << 8) | handshake_msg[3]
    if 4 + body_len != len(handshake_msg):
        raise Tls13Error("ClientHello handshake length mismatch")
    off = 4
    legacy_version = struct.unpack(">H", handshake_msg[off : off + 2])[0]
    off += 2
    random_bytes = handshake_msg[off : off + 32]
    off += 32
    sid_len = handshake_msg[off]
    off += 1
    if sid_len > 32 or off + sid_len > len(handshake_msg):
        raise Tls13Error("invalid ClientHello session_id length")
    sid_start = off
    legacy_session_id = handshake_msg[off : off + sid_len]
    off += sid_len

    aad_buf = bytearray(handshake_msg)
    if sid_len == 32:
        aad_buf[sid_start : sid_start + 32] = b"\x00" * 32

    if off + 2 > len(handshake_msg):
        raise Tls13Error("truncated cipher_suites")
    cs_len = struct.unpack(">H", handshake_msg[off : off + 2])[0]
    off += 2
    if cs_len % 2 != 0 or off + cs_len > len(handshake_msg):
        raise Tls13Error("invalid cipher_suites length")
    cipher_suites = [
        struct.unpack(">H", handshake_msg[off + i : off + i + 2])[0]
        for i in range(0, cs_len, 2)
    ]
    off += cs_len

    if off + 1 > len(handshake_msg):
        raise Tls13Error("truncated compression_methods")
    comp_len = handshake_msg[off]
    off += 1
    if off + comp_len > len(handshake_msg):
        raise Tls13Error("invalid compression_methods")
    compression_methods = list(handshake_msg[off : off + comp_len])
    off += comp_len

    if off + 2 > len(handshake_msg):
        raise Tls13Error("truncated extensions length")
    exts_len = struct.unpack(">H", handshake_msg[off : off + 2])[0]
    off += 2
    if off + exts_len != len(handshake_msg):
        raise Tls13Error("ClientHello extensions length mismatch")

    extensions: List[Tuple[int, bytes]] = []
    ext_order: List[int] = []
    sni: Optional[str] = None
    alpn: List[bytes] = []
    supported_groups: List[int] = []
    signature_algorithms: List[int] = []
    supported_versions: List[int] = []
    key_shares: List[Tuple[int, bytes]] = []
    grease_ech: Optional[Dict[str, Any]] = None
    record_size_limit: Optional[int] = None
    delegated_credentials: Optional[List[int]] = None
    compress_certificate: Optional[List[int]] = None
    cookie: Optional[bytes] = None
    has_sct = False

    end_exts = off + exts_len
    while off < end_exts:
        if off + 4 > end_exts:
            raise Tls13Error("truncated extension header")
        etype, elen = struct.unpack(">HH", handshake_msg[off : off + 4])
        off += 4
        if off + elen > end_exts:
            raise Tls13Error("truncated extension data")
        edata = handshake_msg[off : off + elen]
        off += elen
        extensions.append((etype, edata))
        ext_order.append(etype)

        if etype == EXT_SERVER_NAME and len(edata) >= 5:
            list_len = struct.unpack(">H", edata[:2])[0]
            pos = 2
            while pos + 3 <= 2 + list_len and pos + 3 <= len(edata):
                ntype = edata[pos]
                nlen = struct.unpack(">H", edata[pos + 1 : pos + 3])[0]
                pos += 3
                if ntype == 0 and pos + nlen <= len(edata):
                    sni = edata[pos : pos + nlen].decode("utf-8", errors="replace")
                    break
                pos += nlen
        elif etype == EXT_ALPN and len(edata) >= 2:
            plen_total = struct.unpack(">H", edata[:2])[0]
            pos = 2
            while pos < 2 + plen_total and pos < len(edata):
                plen = edata[pos]
                pos += 1
                alpn.append(edata[pos : pos + plen])
                pos += plen
        elif etype == EXT_SUPPORTED_GROUPS and len(edata) >= 2:
            glen = struct.unpack(">H", edata[:2])[0]
            supported_groups = [
                struct.unpack(">H", edata[i : i + 2])[0]
                for i in range(2, min(len(edata), 2 + glen), 2)
            ]
        elif etype == EXT_SIGNATURE_ALGORITHMS and len(edata) >= 2:
            slen = struct.unpack(">H", edata[:2])[0]
            signature_algorithms = [
                struct.unpack(">H", edata[i : i + 2])[0]
                for i in range(2, min(len(edata), 2 + slen), 2)
            ]
        elif etype == EXT_SUPPORTED_VERSIONS and len(edata) >= 1:
            vlen = edata[0]
            supported_versions = [
                struct.unpack(">H", edata[i : i + 2])[0]
                for i in range(1, min(len(edata), 1 + vlen), 2)
            ]
        elif etype == EXT_KEY_SHARE and len(edata) >= 2:
            kslen = struct.unpack(">H", edata[:2])[0]
            pos = 2
            while pos + 4 <= 2 + kslen and pos + 4 <= len(edata):
                grp, dlen = struct.unpack(">HH", edata[pos : pos + 4])
                pos += 4
                key_shares.append((grp, edata[pos : pos + dlen]))
                pos += dlen
        elif etype == EXT_ENCRYPTED_CLIENT_HELLO and len(edata) >= 10:
            ch_type = edata[0]
            kdf_id, aead_id = struct.unpack(">HH", edata[1:5])
            cfg_id = edata[5]
            enc_len = struct.unpack(">H", edata[6:8])[0]
            enc_end = 8 + enc_len
            if enc_end + 2 <= len(edata):
                enc = edata[8:enc_end]
                p_len = struct.unpack(">H", edata[enc_end : enc_end + 2])[0]
                grease_ech = {
                    "client_hello_type": ch_type,
                    "kdf_id": kdf_id,
                    "aead_id": aead_id,
                    "config_id": cfg_id,
                    "enc": enc,
                    "payload_len": p_len,
                    "payload": edata[enc_end + 2 : enc_end + 2 + p_len],
                }
        elif etype == EXT_RECORD_SIZE_LIMIT and len(edata) == 2:
            record_size_limit = struct.unpack(">H", edata)[0]
        elif etype == EXT_DELEGATED_CREDENTIALS and len(edata) >= 2:
            dlen = struct.unpack(">H", edata[:2])[0]
            delegated_credentials = [
                struct.unpack(">H", edata[i : i + 2])[0]
                for i in range(2, min(len(edata), 2 + dlen), 2)
            ]
        elif etype == EXT_COMPRESS_CERTIFICATE and len(edata) >= 1:
            clen = edata[0]
            compress_certificate = [
                struct.unpack(">H", edata[i : i + 2])[0]
                for i in range(1, min(len(edata), 1 + clen), 2)
            ]
        elif etype == EXT_COOKIE and len(edata) >= 2:
            ck_len = struct.unpack(">H", edata[:2])[0]
            cookie = edata[2 : 2 + ck_len]
        elif etype == EXT_SCT:
            has_sct = True

    auth_x25519_pub: Optional[bytes] = None
    for grp, kbytes in key_shares:
        if grp == GROUP_X25519 and len(kbytes) == 32:
            auth_x25519_pub = kbytes
            break
    if auth_x25519_pub is None:
        for grp, kbytes in key_shares:
            if grp == GROUP_X25519_MLKEM768 and len(kbytes) == 1216:
                auth_x25519_pub = kbytes[1184:1216]
                break

    return ParsedClientHello(
        handshake_msg=handshake_msg,
        aad_zeroed_sid=bytes(aad_buf),
        legacy_version=legacy_version,
        random=random_bytes,
        legacy_session_id=legacy_session_id,
        cipher_suites=cipher_suites,
        compression_methods=compression_methods,
        extensions=extensions,
        ext_order=ext_order,
        sni=sni,
        alpn=alpn,
        supported_groups=supported_groups,
        signature_algorithms=signature_algorithms,
        supported_versions=supported_versions,
        supports_tls13=0x0304 in supported_versions,
        key_shares=key_shares,
        auth_x25519_pub=auth_x25519_pub,
        grease_ech=grease_ech,
        record_size_limit=record_size_limit,
        delegated_credentials=delegated_credentials,
        compress_certificate=compress_certificate,
        cookie=cookie,
        has_sct=has_sct,
    )


def parse_client_hello_record(wire: bytes) -> Tuple[ParsedClientHello, int]:
    """Parse one or more 0x16 TLS handshake records into `(ParsedClientHello, consumed_bytes)`."""
    off = 0
    hs_buf = bytearray()
    target_hs_len: Optional[int] = None
    while off + 5 <= len(wire):
        ct = wire[off]
        if ct != CT_HANDSHAKE or wire[off + 1] != 0x03:
            raise Tls13Error(f"unexpected record header in ClientHello: {wire[off:off+5]!r}")
        rec_len = struct.unpack(">H", wire[off + 3 : off + 5])[0]
        if rec_len == 0 or rec_len > MAX_CIPHERTEXT_LEN:
            raise Tls13Error(f"invalid record length: {rec_len}")
        if off + 5 + rec_len > len(wire):
            raise Tls13Error("incomplete ClientHello TLS record")
        hs_buf += wire[off + 5 : off + 5 + rec_len]
        off += 5 + rec_len
        if target_hs_len is None and len(hs_buf) >= 4:
            if hs_buf[0] != HS_CLIENT_HELLO:
                raise Tls13Error(f"expected ClientHello(1), got {hs_buf[0]}")
            body_len = (hs_buf[1] << 16) | (hs_buf[2] << 8) | hs_buf[3]
            target_hs_len = 4 + body_len
        if target_hs_len is not None and len(hs_buf) >= target_hs_len:
            if len(hs_buf) != target_hs_len:
                raise Tls13Error("trailing handshake bytes in ClientHello record")
            return parse_client_hello_handshake(bytes(hs_buf)), off
    raise Tls13Error("incomplete ClientHello wire bytes")


@dataclass
class BuiltClientHello:
    wire_record: bytes
    handshake_msg: bytes
    random: bytes
    session_id: bytes
    x25519_sk: bytes
    x25519_pk: bytes
    p256_sk: Optional[int]
    p256_pk: Optional[bytes]
    p384_sk: Optional[int]
    p384_pk: Optional[bytes]
    auth_key: Optional[bytes]
    extensions: List[Tuple[int, bytes]]
    cipher_suites: List[int]


def _random_grease(avoid: Optional[int] = None) -> int:
    while True:
        b = (random.randint(0, 15) << 4) | 0x0A
        val = (b << 8) | b
        if val != avoid:
            return val


def _encode_ext(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


def _encode_sni_ext(sni: str) -> bytes:
    nb = sni.encode("utf-8")
    entry = b"\x00" + struct.pack(">H", len(nb)) + nb
    return struct.pack(">H", len(entry)) + entry


def _encode_alpn_ext(protos: Sequence[bytes]) -> bytes:
    body = b"".join(bytes([len(p)]) + p for p in protos)
    return struct.pack(">H", len(body)) + body


def _encode_grease_ech(profile: str) -> bytes:
    _, ech_pub = x25519_keygen()
    if profile == "chrome":
        payload_len = random.choice((144, 176, 208, 240))
        aead_id = 0x0001
    else:
        payload_len = 239
        aead_id = random.choice((0x0001, 0x0003))
    cfg_id = random.randint(0, 255)
    payload = os.urandom(payload_len)
    return (
        struct.pack(">BHHBH", 0x00, 0x0001, aead_id, cfg_id, len(ech_pub))
        + ech_pub
        + struct.pack(">H", len(payload))
        + payload
    )


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def build_stealth_client_hello(
    *,
    profile: str = "chrome",
    sni: str = "localhost",
    server_public_key: Optional[bytes] = None,
    short_id: Optional[bytes] = None,
    unix_now: Optional[int] = None,
    include_pq: bool = False,
    extra_key_shares: Sequence[Tuple[int, bytes]] = (),
    cookie: Optional[bytes] = None,
    random_override: Optional[bytes] = None,
    auth_version: int = STEALTH_AUTH_VERSION,
    auth_flags: int = 0,
    auth_reserved: bytes = b"\x00\x00",
    session_id_override: Optional[bytes] = None,
    alpn_protocols: Sequence[bytes] = (b"h2", b"http/1.1"),
    supported_groups_override: Optional[Sequence[int]] = None,
    key_shares_override: Optional[Sequence[Tuple[int, bytes]]] = None,
    cipher_suites_override: Optional[Sequence[int]] = None,
) -> BuiltClientHello:
    prof = profile.lower()
    if prof not in ("chrome", "firefox"):
        raise ValueError(f"unsupported profile: {profile!r}")

    rand_bytes = os.urandom(32) if random_override is None else bytes(random_override)
    if len(rand_bytes) != 32:
        raise ValueError("random_override must be 32 bytes")

    x_sk, x_pk = x25519_keygen()
    p256_sk: Optional[int] = None
    p256_pk: Optional[bytes] = None
    p384_sk: Optional[int] = None
    p384_pk: Optional[bytes] = None

    if prof == "firefox":
        p256_sk, p256_pk = ec_keygen(P256_CURVE)

    grease_cipher = _random_grease()
    grease_group = _random_grease()
    grease_version = _random_grease()
    grease_ext_first = _random_grease()
    grease_ext_last = _random_grease(avoid=grease_ext_first)

    if cipher_suites_override is not None:
        cipher_suites = list(cipher_suites_override)
    elif prof == "chrome":
        cipher_suites = [
            grease_cipher, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
            0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
        ]
    else:
        cipher_suites = [
            0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030,
            0xC00A, 0xC009, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
        ]

    if supported_groups_override is not None:
        groups = list(supported_groups_override)
    elif prof == "chrome":
        groups = [grease_group] + ([GROUP_X25519_MLKEM768] if include_pq else []) + [
            GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1
        ]
    else:
        groups = ([GROUP_X25519_MLKEM768] if include_pq else []) + [
            GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1,
            GROUP_SECP521R1, GROUP_FFDHE2048, GROUP_FFDHE3072,
        ]

    if key_shares_override is not None:
        shares_list = list(key_shares_override)
    else:
        shares_list = []
        if prof == "chrome":
            shares_list.append((grease_group, b"\x00"))
        if include_pq:
            shares_list.append((GROUP_X25519_MLKEM768, os.urandom(1184) + x_pk))
        shares_list.append((GROUP_X25519, x_pk))
        if prof == "firefox" and p256_pk is not None:
            shares_list.append((GROUP_SECP256R1, p256_pk))
        shares_list.extend(extra_key_shares)

    ks_body = b"".join(struct.pack(">HH", g, len(k)) + k for g, k in shares_list)
    ks_ext_val = struct.pack(">H", len(ks_body)) + ks_body
    sg_body = b"".join(struct.pack(">H", g) for g in groups)
    sg_ext_val = struct.pack(">H", len(sg_body)) + sg_body

    sig_algs = CHROME_SIG_ALGS if prof == "chrome" else FIREFOX_SIG_ALGS
    sa_body = b"".join(struct.pack(">H", s) for s in sig_algs)
    sa_ext_val = struct.pack(">H", len(sa_body)) + sa_body

    versions = ([grease_version] if prof == "chrome" else []) + [0x0304, 0x0303]
    sv_body = b"".join(struct.pack(">H", v) for v in versions)
    sv_ext_val = bytes([len(sv_body)]) + sv_body

    include_sni = bool(sni) and not _is_ip_literal(sni)

    if prof == "chrome":
        middle: List[Tuple[int, bytes]] = []
        if include_sni:
            middle.append((EXT_SERVER_NAME, _encode_sni_ext(sni)))
        middle.append((EXT_EXTENDED_MASTER_SECRET, b""))
        middle.append((EXT_RENEGOTIATION_INFO, b"\x00"))
        middle.append((EXT_SUPPORTED_GROUPS, sg_ext_val))
        middle.append((EXT_EC_POINT_FORMATS, b"\x01\x00"))
        middle.append((EXT_SESSION_TICKET, b""))
        if alpn_protocols:
            middle.append((EXT_ALPN, _encode_alpn_ext(alpn_protocols)))
        middle.append((EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"))
        middle.append((EXT_SIGNATURE_ALGORITHMS, sa_ext_val))
        middle.append((EXT_SCT, b""))
        middle.append((EXT_COMPRESS_CERTIFICATE, b"\x02\x00\x02"))
        middle.append((EXT_APPLICATION_SETTINGS, b"\x00\x03\x02h2"))
        middle.append((EXT_ENCRYPTED_CLIENT_HELLO, _encode_grease_ech("chrome")))
        middle.append((EXT_KEY_SHARE, ks_ext_val))
        middle.append((EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01"))
        middle.append((EXT_SUPPORTED_VERSIONS, sv_ext_val))
        if cookie is not None:
            middle.append((EXT_COOKIE, struct.pack(">H", len(cookie)) + cookie))
        random.shuffle(middle)
        extensions = [(grease_ext_first, b"")] + middle + [(grease_ext_last, b"\x00")]
    else:
        extensions = []
        if include_sni:
            extensions.append((EXT_SERVER_NAME, _encode_sni_ext(sni)))
        extensions.append((EXT_EXTENDED_MASTER_SECRET, b""))
        extensions.append((EXT_RENEGOTIATION_INFO, b"\x00"))
        extensions.append((EXT_SUPPORTED_GROUPS, sg_ext_val))
        extensions.append((EXT_EC_POINT_FORMATS, b"\x01\x00"))
        if alpn_protocols:
            extensions.append((EXT_ALPN, _encode_alpn_ext(alpn_protocols)))
        extensions.append((EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"))
        extensions.append(
            (EXT_DELEGATED_CREDENTIALS, b"\x00\x08\x04\x03\x05\x03\x06\x03\x02\x03")
        )
        extensions.append((EXT_SCT, b""))
        extensions.append((EXT_KEY_SHARE, ks_ext_val))
        extensions.append((EXT_SUPPORTED_VERSIONS, sv_ext_val))
        extensions.append((EXT_SIGNATURE_ALGORITHMS, sa_ext_val))
        extensions.append((EXT_RECORD_SIZE_LIMIT, b"\x40\x01"))
        extensions.append((EXT_COMPRESS_CERTIFICATE, b"\x02\x00\x02"))
        if cookie is not None:
            extensions.append((EXT_COOKIE, struct.pack(">H", len(cookie)) + cookie))
        extensions.append((EXT_ENCRYPTED_CLIENT_HELLO, _encode_grease_ech("firefox")))

    return _assemble_built_client_hello(
        rand_bytes=rand_bytes,
        cipher_suites=cipher_suites,
        extensions=extensions,
        x_sk=x_sk,
        x_pk=x_pk,
        p256_sk=p256_sk,
        p256_pk=p256_pk,
        p384_sk=p384_sk,
        p384_pk=p384_pk,
        server_public_key=server_public_key,
        short_id=short_id,
        unix_now=unix_now,
        auth_version=auth_version,
        auth_flags=auth_flags,
        auth_reserved=auth_reserved,
        session_id_override=session_id_override,
    )


def _assemble_built_client_hello(
    *,
    rand_bytes: bytes,
    cipher_suites: List[int],
    extensions: List[Tuple[int, bytes]],
    x_sk: bytes,
    x_pk: bytes,
    p256_sk: Optional[int],
    p256_pk: Optional[bytes],
    p384_sk: Optional[int],
    p384_pk: Optional[bytes],
    server_public_key: Optional[bytes],
    short_id: Optional[bytes],
    unix_now: Optional[int],
    auth_version: int,
    auth_flags: int,
    auth_reserved: bytes,
    session_id_override: Optional[bytes],
) -> BuiltClientHello:
    ext_bytes = b"".join(_encode_ext(t, d) for t, d in extensions)
    cs_bytes = b"".join(struct.pack(">H", c) for c in cipher_suites)

    sid_len = 32 if session_id_override is None else len(session_id_override)
    body = bytearray()
    body += struct.pack(">H", 0x0303)
    body += rand_bytes
    body.append(sid_len)
    sid_off_in_body = len(body)
    body += b"\x00" * sid_len
    body += struct.pack(">H", len(cs_bytes)) + cs_bytes
    body += b"\x01\x00"
    body += struct.pack(">H", len(ext_bytes)) + ext_bytes

    hs_msg = bytearray(
        bytes([HS_CLIENT_HELLO]) + struct.pack(">I", len(body))[1:] + body
    )
    sid_off_in_hs = 4 + sid_off_in_body

    auth_key: Optional[bytes] = None
    if session_id_override is not None:
        sid = bytes(session_id_override)
        if server_public_key is not None:
            ecdhe = x25519_scalarmult(x_sk, server_public_key)
            auth_key = derive_stealth_auth_key(ecdhe, rand_bytes[:20])
    elif server_public_key is not None and short_id is not None:
        ecdhe = x25519_scalarmult(x_sk, server_public_key)
        auth_key = derive_stealth_auth_key(ecdhe, rand_bytes[:20])
        now_ts = int(time.time()) if unix_now is None else int(unix_now)
        sid = seal_stealth_session_id(
            auth_key,
            rand_bytes[20:32],
            short_id,
            now_ts,
            bytes(hs_msg),
            version=auth_version,
            flags=auth_flags,
            reserved=auth_reserved,
        )
    else:
        sid = os.urandom(32)

    hs_msg[sid_off_in_hs : sid_off_in_hs + sid_len] = sid
    hs_bytes = bytes(hs_msg)
    wire_record = struct.pack(">BHH", CT_HANDSHAKE, 0x0301, len(hs_bytes)) + hs_bytes

    return BuiltClientHello(
        wire_record=wire_record,
        handshake_msg=hs_bytes,
        random=rand_bytes,
        session_id=sid,
        x25519_sk=x_sk,
        x25519_pk=x_pk,
        p256_sk=p256_sk,
        p256_pk=p256_pk,
        p384_sk=p384_sk,
        p384_pk=p384_pk,
        auth_key=auth_key,
        extensions=list(extensions),
        cipher_suites=list(cipher_suites),
    )


# ---------------------------------------------------------------------------
# UK v3 Varints, Frame Codec, Settings, AuthResponseV3 / AuthAck, TcpOpen
# ---------------------------------------------------------------------------

FT_AUTH_CHALLENGE = 0x01
FT_AUTH_RESPONSE = 0x02
FT_SETTINGS = 0x03
FT_PING = 0x04
FT_PONG = 0x05
FT_AUTH_ACK = 0x06
FT_PADDING = 0x07
FT_TCP_OPEN = 0x10
FT_TCP_DATA = 0x11
FT_TCP_CLOSE = 0x12
FT_UDP_OPEN = 0x20
FT_UDP_DATA = 0x21
FT_UDP_CLOSE = 0x22
FT_ERROR = 0x30
FT_POLICY_DENIED = 0x31
FT_RESOURCE_LIMIT = 0x32

SETTING_MAX_FRAME_SIZE = 1
SETTING_MAX_STREAMS = 2
SETTING_MAX_UDP_FLOWS = 3
SETTING_SUPPORTS_UDP_DATAGRAM = 4
SETTING_SUPPORTS_UDP_STREAM_FALLBACK = 5
SETTING_IDLE_TIMEOUT_SECONDS = 6
SETTING_PROTOCOL_REVISION = 7
SETTING_SUPPORTS_PADDING = 8


def uk_encode_varint(v: int) -> bytes:
    if v < 0 or v >= (1 << 62):
        raise UkProtocolError(f"varint out of range: {v}")
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack(">H", 0x4000 | v)
    if v < 1073741824:
        return struct.pack(">I", 0x80000000 | v)
    return struct.pack(">Q", 0xC000000000000000 | v)


def uk_decode_varint(buf: bytes, off: int = 0) -> Tuple[int, int]:
    if off >= len(buf):
        raise UkTruncatedVarintError("truncated varint")
    first = buf[off]
    prefix = first >> 6
    length = 1 << prefix
    if off + length > len(buf):
        raise UkTruncatedVarintError("truncated multi-byte varint")
    if length == 1:
        val = first & 0x3F
    elif length == 2:
        val = struct.unpack(">H", buf[off : off + 2])[0] & 0x3FFF
        if val < 64:
            raise UkProtocolError("non-canonical 2-byte varint")
    elif length == 4:
        val = struct.unpack(">I", buf[off : off + 4])[0] & 0x3FFFFFFF
        if val < 16384:
            raise UkProtocolError("non-canonical 4-byte varint")
    else:
        val = struct.unpack(">Q", buf[off : off + 8])[0] & 0x3FFFFFFFFFFFFFFF
        if val < 1073741824:
            raise UkProtocolError("non-canonical 8-byte varint")
    return val, off + length


@dataclass(frozen=True)
class UkFrame:
    version: int
    frame_type: int
    flags: int
    flow_id: int
    payload: bytes


def uk_encode_frame(
    frame_type: int, payload: bytes = b"", flow_id: int = 0, flags: int = 0
) -> bytes:
    return (
        struct.pack(">BBH", 1, frame_type, flags)
        + uk_encode_varint(flow_id)
        + uk_encode_varint(len(payload))
        + payload
    )


def uk_decode_frame(buf: bytes, off: int = 0) -> Optional[Tuple[UkFrame, int]]:
    if len(buf) - off < 6:
        return None
    ver, ftype, flags = struct.unpack(">BBH", buf[off : off + 4])
    if ver != 1:
        raise UkProtocolError(f"unsupported UK frame version {ver}")
    try:
        flow_id, pos = uk_decode_varint(buf, off + 4)
        plen, pos = uk_decode_varint(buf, pos)
    except UkTruncatedVarintError:
        return None
    if len(buf) - pos < plen:
        return None
    payload = buf[pos : pos + plen]
    return UkFrame(ver, ftype, flags, flow_id, payload), pos + plen


def uk_encode_settings(values: Dict[int, int]) -> bytes:
    out = bytearray(uk_encode_varint(len(values)))
    for k in sorted(values):
        out += uk_encode_varint(k)
        out += uk_encode_varint(values[k])
    return bytes(out)


def uk_decode_settings(payload: bytes) -> Dict[int, int]:
    count, off = uk_decode_varint(payload, 0)
    out: Dict[int, int] = {}
    for _ in range(count):
        k, off = uk_decode_varint(payload, off)
        v, off = uk_decode_varint(payload, off)
        out[k] = v
    if off != len(payload):
        raise UkProtocolError("trailing bytes in SETTINGS payload")
    return out


def uk_encode_tcp_open(host: str, port: int, open_flags: int = 0) -> bytes:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if ip.version == 4:
            t = b"\x02\x04" + ip.packed + struct.pack(">H", port)
        else:
            t = b"\x03\x10" + ip.packed + struct.pack(">H", port)
    except ValueError:
        hb = host.encode("utf-8")
        t = b"\x01" + uk_encode_varint(len(hb)) + hb + struct.pack(">H", port)
    return t + struct.pack(">H", open_flags)


def uk_build_auth_response_v3(
    key_id: bytes,
    secret: bytes,
    exporter_32: bytes,
    client_time: Optional[int] = None,
    caps: bytes = b"",
    client_nonce: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    nonce = os.urandom(32) if client_nonce is None else bytes(client_nonce)
    ts = int(time.time()) if client_time is None else int(client_time)
    prefix = (
        uk_encode_varint(len(key_id))
        + key_id
        + nonce
        + struct.pack(">Q", ts)
        + uk_encode_varint(len(caps))
        + caps
    )
    tag = hmac.new(secret, b"UK-AUTH-v3-C2S" + exporter_32 + prefix, hashlib.sha256).digest()
    return prefix + tag, tag


def uk_verify_auth_ack(
    secret: bytes, exporter_32: bytes, client_tag: bytes, ack_payload: bytes
) -> bool:
    if len(ack_payload) != 32:
        return False
    expected = hmac.new(
        secret, b"UK-AUTH-v3-S2C" + exporter_32 + client_tag, hashlib.sha256
    ).digest()
    return hmac.compare_digest(ack_payload, expected)


# ---------------------------------------------------------------------------
# UkStealthWireClient
# ---------------------------------------------------------------------------

def _normalize_hex_bytes(val: Union[str, bytes], expected_len: int, label: str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        if len(val) != expected_len:
            raise ValueError(f"{label} must be {expected_len} bytes")
        return bytes(val)
    cleaned = val.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[7:]
    cleaned = cleaned.replace(":", "")
    raw = bytes.fromhex(cleaned)
    if len(raw) != expected_len:
        raise ValueError(f"{label} hex must decode to {expected_len} bytes")
    return raw


def _connect_tcp_nodelay(host: str, port: int, timeout: float) -> socket.socket:
    infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    last_err: Optional[OSError] = None
    for family, stype, proto, _, sa in infos:
        s = socket.socket(family, stype, proto)
        try:
            s.settimeout(timeout)
            if family in (socket.AF_INET, socket.AF_INET6):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.connect(sa)
            return s
        except OSError as exc:
            last_err = exc
            s.close()
    raise last_err if last_err is not None else OSError(f"cannot connect {host}:{port}")


class UkStealthWireClient:
    """Pure-Python stealth TLS 1.3 + UK v3 wire client for opaque-box E2E tests."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        sni: str = "localhost",
        profile: str = "chrome",
        server_public_key: Optional[Union[str, bytes]] = None,
        short_id: Optional[Union[str, bytes]] = None,
        verify_mode: str = "reality",
        pinned_cert_sha256: Sequence[str] = (),
        ca_cert_pem: Optional[Union[str, bytes, Path]] = None,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.sni = sni
        self.profile = profile
        self.server_public_key: Optional[bytes] = (
            _normalize_hex_bytes(server_public_key, 32, "server_public_key")
            if server_public_key is not None
            else None
        )
        self.short_id: Optional[bytes] = (
            _normalize_hex_bytes(short_id, 8, "short_id")
            if short_id is not None
            else None
        )
        self.verify_mode = verify_mode
        self.pins: List[bytes] = [
            _normalize_hex_bytes(p, 32, "pinned_cert_sha256") for p in pinned_cert_sha256
        ]
        self.ca_certs: List[X509Cert] = []
        if ca_cert_pem is not None:
            for d in _load_pem_or_der_certs(ca_cert_pem):
                self.ca_certs.append(parse_x509_cert(d))
        self.timeout = timeout

        self._sock: Optional[socket.socket] = None
        self._rx_buf = bytearray()
        self._hs_buf = bytearray()
        self._uk_buf = bytearray()

        self._read_cipher: Optional[RecordCipher] = None
        self._write_cipher: Optional[RecordCipher] = None
        self._s_app_cipher: Optional[RecordCipher] = None
        self._hs_secrets: Optional[Tuple[bytes, bytes, bytes]] = None
        self._sf_hash: Optional[bytes] = None
        self._app_secrets: Optional[Tuple[bytes, bytes, bytes]] = None
        self._built_ch: Optional[BuiltClientHello] = None
        self._sent_ccs = False
        self._server_finished_seen = False
        self._handshake_complete = False

        # Telemetry
        self.sh_ext_order: List[int] = []
        self.sh_raw_extensions: List[Tuple[int, bytes]] = []
        self.cipher_suite: Optional[int] = None
        self.selected_group: Optional[int] = None
        self.s2c_ccs_count: int = 0
        self.s2c_flight_record_lens: List[int] = []
        self.s2c_nst_records: List[bytes] = []
        self.s2c_nst_record_lens: List[int] = []
        self.s2c_alerts: List[Tuple[str, int, int]] = []
        self.ch_to_sh_rtt_s: Optional[float] = None
        self.negotiated_alpn: Optional[bytes] = None
        self.server_certs: List[X509Cert] = []
        self.exporter_32: Optional[bytes] = None
        self.server_settings: Optional[Dict[int, int]] = None

    @property
    def ext_order(self) -> List[int]:
        return self.sh_ext_order

    @property
    def raw_extensions(self) -> List[Tuple[int, bytes]]:
        return self.sh_raw_extensions

    def _recv_more(self, timeout: Optional[float] = None) -> bytes:
        assert self._sock is not None
        self._sock.settimeout(self.timeout if timeout is None else timeout)
        chunk = self._sock.recv(65536)
        if not chunk:
            raise EOFError("peer closed TLS connection")
        self._rx_buf += chunk
        return chunk

    def _read_tls_record(self, timeout: Optional[float] = None) -> Tuple[int, int, bytes]:
        while len(self._rx_buf) < 5:
            self._recv_more(timeout)
        ct, ver, rec_len = struct.unpack(">BHH", self._rx_buf[:5])
        while len(self._rx_buf) < 5 + rec_len:
            self._recv_more(timeout)
        hdr5 = bytes(self._rx_buf[:5])
        payload = bytes(self._rx_buf[5 : 5 + rec_len])
        del self._rx_buf[: 5 + rec_len]

        if ct == CT_CHANGE_CIPHER_SPEC:
            if payload != b"\x01":
                raise Tls13Error(f"malformed CCS payload: {payload!r}")
            self.s2c_ccs_count += 1
            return ct, ver, payload

        if ct == CT_ALERT and self._read_cipher is None:
            if len(payload) >= 2:
                self.s2c_alerts.append(("plaintext", payload[0], payload[1]))
                raise TlsAlertError(payload[0], payload[1], encrypted=False)
            raise Tls13Error("truncated plaintext alert")

        if ct == CT_APPLICATION_DATA and self._read_cipher is not None:
            if not self._server_finished_seen:
                self.s2c_flight_record_lens.append(len(payload))
            inner_ct, pt = self._read_cipher.decrypt_record(hdr5, payload)
            if inner_ct == CT_ALERT:
                if len(pt) >= 2:
                    self.s2c_alerts.append(("encrypted", pt[0], pt[1]))
                    raise TlsAlertError(pt[0], pt[1], encrypted=True)
                raise Tls13Error("truncated encrypted alert")
            return inner_ct, ver, pt

        return ct, ver, payload

    def _read_handshake_msg(self, timeout: Optional[float] = None) -> Tuple[int, bytes]:
        while len(self._hs_buf) < 4:
            ct, _ver, payload = self._read_tls_record(timeout)
            if ct == CT_CHANGE_CIPHER_SPEC:
                continue
            if ct == CT_HANDSHAKE:
                self._hs_buf += payload
            else:
                raise Tls13Error(f"unexpected record type {ct} while reading handshake")
        mtype = self._hs_buf[0]
        mlen = (self._hs_buf[1] << 16) | (self._hs_buf[2] << 8) | self._hs_buf[3]
        while len(self._hs_buf) < 4 + mlen:
            ct, _ver, payload = self._read_tls_record(timeout)
            if ct == CT_CHANGE_CIPHER_SPEC:
                continue
            if ct == CT_HANDSHAKE:
                self._hs_buf += payload
            else:
                raise Tls13Error(f"unexpected record type {ct} mid-handshake message")
        raw = bytes(self._hs_buf[: 4 + mlen])
        del self._hs_buf[: 4 + mlen]
        return mtype, raw

    def _parse_server_hello(
        self, sh_raw: bytes
    ) -> Tuple[bool, int, bytes, Optional[int], Optional[bytes], Optional[bytes]]:
        body = sh_raw[4:]
        if len(body) < 38:
            raise Tls13Error("ServerHello too short")
        sh_random = body[2:34]
        is_hrr = sh_random == HELLO_RETRY_REQUEST_RANDOM
        sid_len = body[34]
        off = 35
        sid_echo = body[off : off + sid_len]
        off += sid_len
        suite = struct.unpack(">H", body[off : off + 2])[0]
        off += 2
        off += 1  # compression_method
        exts_len = struct.unpack(">H", body[off : off + 2])[0]
        off += 2
        end_exts = off + exts_len
        self.sh_ext_order = []
        self.sh_raw_extensions = []
        selected_group: Optional[int] = None
        peer_share: Optional[bytes] = None
        cookie: Optional[bytes] = None
        while off < end_exts:
            etype, elen = struct.unpack(">HH", body[off : off + 4])
            off += 4
            edata = body[off : off + elen]
            off += elen
            self.sh_ext_order.append(etype)
            self.sh_raw_extensions.append((etype, edata))
            if etype == EXT_KEY_SHARE:
                if is_hrr and len(edata) == 2:
                    selected_group = struct.unpack(">H", edata)[0]
                elif len(edata) >= 4:
                    selected_group, klen = struct.unpack(">HH", edata[:4])
                    peer_share = edata[4 : 4 + klen]
            elif etype == EXT_COOKIE and len(edata) >= 2:
                ck_len = struct.unpack(">H", edata[:2])[0]
                cookie = edata[2 : 2 + ck_len]
        return is_hrr, suite, sid_echo, selected_group, peer_share, cookie

    def _compute_ecdh(self, group: int, peer_share: bytes, ch: BuiltClientHello) -> bytes:
        if group == GROUP_X25519:
            return x25519_scalarmult(ch.x25519_sk, peer_share)
        if group == GROUP_SECP256R1 and ch.p256_sk is not None:
            return ecdh_agree(P256_CURVE, ch.p256_sk, peer_share)
        if group == GROUP_SECP384R1 and ch.p384_sk is not None:
            return ecdh_agree(P384_CURVE, ch.p384_sk, peer_share)
        raise Tls13Error(f"unsupported or unoffered key_share group 0x{group:04x}")

    def connect(
        self,
        *,
        unix_now: Optional[int] = None,
        auth_version: int = STEALTH_AUTH_VERSION,
        auth_flags: int = 0,
        auth_reserved: bytes = b"\x00\x00",
        raw_client_hello_override: Optional[bytes] = None,
        stop_before_client_finished: bool = False,
        pre_finished_ccs_count: int = 1,
    ) -> "UkStealthWireClient":
        self._sock = _connect_tcp_nodelay(self.host, self.port, self.timeout)
        built = build_stealth_client_hello(
            profile=self.profile,
            sni=self.sni,
            server_public_key=self.server_public_key,
            short_id=self.short_id,
            unix_now=unix_now,
            auth_version=auth_version,
            auth_flags=auth_flags,
            auth_reserved=auth_reserved,
        )
        self._built_ch = built
        wire_ch = (
            raw_client_hello_override
            if raw_client_hello_override is not None
            else built.wire_record
        )
        t_send = time.monotonic()
        self._sock.sendall(wire_ch)

        mtype, sh_raw = self._read_handshake_msg()
        self.ch_to_sh_rtt_s = time.monotonic() - t_send
        if mtype != HS_SERVER_HELLO:
            raise Tls13Error(f"expected ServerHello(2), got {mtype}")

        is_hrr, suite, sid_echo, sel_grp, peer_share, hrr_cookie = (
            self._parse_server_hello(sh_raw)
        )
        if suite not in CIPHER_SUITES:
            raise Tls13Error(f"unsupported cipher suite 0x{suite:04x}")
        self.cipher_suite = suite
        transcript = Transcript(suite)
        if raw_client_hello_override is not None:
            try:
                ch_transcript_msg = parse_client_hello_record(
                    raw_client_hello_override
                )[0].handshake_msg
            except Tls13Error:
                if (
                    len(raw_client_hello_override) >= 5
                    and raw_client_hello_override[0] == CT_HANDSHAKE
                ):
                    rlen = struct.unpack(">H", raw_client_hello_override[3:5])[0]
                    ch_transcript_msg = raw_client_hello_override[5 : 5 + rlen]
                else:
                    ch_transcript_msg = raw_client_hello_override
        else:
            ch_transcript_msg = built.handshake_msg
        transcript.update(ch_transcript_msg)

        if is_hrr:
            transcript.replace_with_message_hash()
            transcript.update(sh_raw)
            # Rebuild CH2 preserving CH1.random and updating key_share / cookie
            p256_sk = built.p256_sk
            p256_pk = built.p256_pk
            p384_sk = built.p384_sk
            p384_pk = built.p384_pk
            new_shares: Optional[List[Tuple[int, bytes]]] = None
            if sel_grp is not None:
                if sel_grp == GROUP_X25519:
                    new_shares = [(GROUP_X25519, built.x25519_pk)]
                elif sel_grp == GROUP_SECP256R1:
                    if p256_sk is None or p256_pk is None:
                        p256_sk, p256_pk = ec_keygen(P256_CURVE)
                    new_shares = [(GROUP_SECP256R1, p256_pk)]
                elif sel_grp == GROUP_SECP384R1:
                    p384_sk, p384_pk = ec_keygen(P384_CURVE)
                    new_shares = [(GROUP_SECP384R1, p384_pk)]
                else:
                    raise Tls13Error(f"HRR requested unsupported group 0x{sel_grp:04x}")

            new_exts: List[Tuple[int, bytes]] = []
            saw_cookie = False
            for etype, edata in built.extensions:
                if etype == EXT_KEY_SHARE and new_shares is not None:
                    ks_b = b"".join(struct.pack(">HH", g, len(k)) + k for g, k in new_shares)
                    new_exts.append((EXT_KEY_SHARE, struct.pack(">H", len(ks_b)) + ks_b))
                elif etype == EXT_COOKIE and hrr_cookie is not None:
                    new_exts.append((EXT_COOKIE, struct.pack(">H", len(hrr_cookie)) + hrr_cookie))
                    saw_cookie = True
                else:
                    new_exts.append((etype, edata))
            if hrr_cookie is not None and not saw_cookie:
                new_exts.append((EXT_COOKIE, struct.pack(">H", len(hrr_cookie)) + hrr_cookie))

            ch2 = _assemble_built_client_hello(
                rand_bytes=built.random,
                cipher_suites=built.cipher_suites,
                extensions=new_exts,
                x_sk=built.x25519_sk,
                x_pk=built.x25519_pk,
                p256_sk=p256_sk,
                p256_pk=p256_pk,
                p384_sk=p384_sk,
                p384_pk=p384_pk,
                server_public_key=self.server_public_key,
                short_id=self.short_id,
                unix_now=unix_now,
                auth_version=auth_version,
                auth_flags=auth_flags,
                auth_reserved=auth_reserved,
                session_id_override=built.session_id,
            )
            built = ch2
            self._built_ch = ch2
            self._sock.sendall(FAKE_CCS_RECORD + ch2.wire_record)
            self._sent_ccs = True
            transcript.update(ch2.handshake_msg)
            mtype, sh_raw = self._read_handshake_msg()
            if mtype != HS_SERVER_HELLO:
                raise Tls13Error(f"expected ServerHello after HRR, got {mtype}")
            is_hrr2, suite, sid_echo, sel_grp, peer_share, _ = self._parse_server_hello(sh_raw)
            if is_hrr2:
                raise Tls13Error("unexpected second HelloRetryRequest")
            self.cipher_suite = suite

        if raw_client_hello_override is None and sid_echo != built.session_id:
            raise Tls13Error("ServerHello legacy_session_id_echo mismatch")
        if sel_grp is None or peer_share is None:
            raise Tls13Error("ServerHello missing key_share")
        self.selected_group = sel_grp

        transcript.update(sh_raw)
        ch_sh_hash = transcript.current_hash()
        shared_secret = self._compute_ecdh(sel_grp, peer_share, built)
        hs_secret, c_hs, s_hs = derive_handshake_secrets(suite, shared_secret, ch_sh_hash)
        self._hs_secrets = (hs_secret, c_hs, s_hs)
        self._read_cipher = RecordCipher(suite, s_hs)
        self._write_cipher = RecordCipher(suite, c_hs)

        # EncryptedExtensions
        mtype, ee_raw = self._read_handshake_msg()
        if mtype != HS_ENCRYPTED_EXTENSIONS:
            raise Tls13Error(f"expected EncryptedExtensions(8), got {mtype}")
        self.negotiated_alpn = self._parse_ee_alpn(ee_raw[4:])
        transcript.update(ee_raw)

        # Certificate
        mtype, cert_raw = self._read_handshake_msg()
        if mtype == HS_COMPRESSED_CERTIFICATE:
            raise Tls13Error("CompressedCertificate (0x19) not supported by pure-stdlib client")
        if mtype != HS_CERTIFICATE:
            raise Tls13Error(f"expected Certificate(11), got {mtype}")
        self.server_certs = self._parse_certificate_msg(cert_raw[4:])
        if not self.server_certs:
            raise Tls13Error("server sent empty Certificate chain")
        transcript.update(cert_raw)

        # Verify leaf cert per verify_mode
        leaf = self.server_certs[0]
        if self.verify_mode == "reality":
            if built.auth_key is None or not verify_reality_cert_hmac(leaf, built.auth_key):
                raise StealthAuthError("REALITY certificate HMAC verification failed")
        elif self.verify_mode == "pinned_self_signed":
            if not self.pins or not any(hmac.compare_digest(leaf.sha256, p) for p in self.pins):
                raise StealthAuthError("pinned_self_signed SHA-256 mismatch")
        elif self.verify_mode == "own_cert":
            if not self.pins or not any(hmac.compare_digest(leaf.sha256, p) for p in self.pins):
                raise StealthAuthError("own_cert SHA-256 pin mismatch")
            if self.ca_certs:
                chain_ok = False
                for ca in self.ca_certs:
                    if verify_x509_signature(leaf, ca):
                        chain_ok = True
                        break
                if not chain_ok and len(self.server_certs) > 1:
                    for ca in self.ca_certs:
                        if verify_x509_signature(self.server_certs[1], ca) and verify_x509_signature(leaf, self.server_certs[1]):
                            chain_ok = True
                            break
                if not chain_ok:
                    raise StealthAuthError("own_cert CA signature verification failed")
        elif self.verify_mode == "insecure":
            pass
        else:
            raise ValueError(f"unknown verify_mode: {self.verify_mode!r}")

        # CertificateVerify
        mtype, cv_raw = self._read_handshake_msg()
        if mtype != HS_CERTIFICATE_VERIFY:
            raise Tls13Error(f"expected CertificateVerify(15), got {mtype}")
        sig_scheme, sig_len = struct.unpack(">HH", cv_raw[4:8])
        sig_bytes = cv_raw[8 : 8 + sig_len]
        if not verify_tls13_certificate_verify(leaf, sig_scheme, sig_bytes, transcript.current_hash()):
            raise StealthAuthError(f"CertificateVerify signature failed (scheme=0x{sig_scheme:04x})")
        transcript.update(cv_raw)

        # Server Finished
        mtype, sf_raw = self._read_handshake_msg()
        if mtype != HS_FINISHED:
            raise Tls13Error(f"expected Server Finished(20), got {mtype}")
        expected_sf = compute_finished_verify_data(suite, s_hs, transcript.current_hash())
        if not hmac.compare_digest(sf_raw[4:], expected_sf):
            raise StealthAuthError("Server Finished verify_data mismatch")
        transcript.update(sf_raw)

        self._sf_hash = transcript.current_hash()
        self._server_finished_seen = True
        c_app, s_app, exp_master = derive_application_secrets(suite, hs_secret, self._sf_hash)
        self._app_secrets = (c_app, s_app, exp_master)
        hash_name = CIPHER_SUITES[suite][0]
        self.exporter_32 = tls_exporter(hash_name, exp_master, b"EXPORTER-UK-v3", None, 32)
        self._s_app_cipher = RecordCipher(suite, s_app)

        # Drain any initial-flight NewSessionTickets that arrived coalesced before Client Finished
        self._drain_buffered_nst()
        # RFC 8446 §5.3/§7.3: once ServerFinished is processed, all subsequent server
        # records (including fatal Alerts on ClientFinished failure) use server_app_secret.
        self._read_cipher = self._s_app_cipher

        if not stop_before_client_finished:
            self.send_client_finished(ccs_count=pre_finished_ccs_count)
        return self

    def _drain_buffered_nst(self) -> None:
        assert self._sock is not None and self._s_app_cipher is not None
        saved_reader = self._read_cipher
        self._read_cipher = self._s_app_cipher
        try:
            while len(self._rx_buf) >= 5:
                rec_len = struct.unpack(">H", self._rx_buf[3:5])[0]
                if len(self._rx_buf) < 5 + rec_len:
                    break
                ct, _ver, pt = self._read_tls_record()
                if ct == CT_HANDSHAKE and pt and pt[0] == HS_NEW_SESSION_TICKET:
                    self.s2c_nst_records.append(pt)
                    self.s2c_nst_record_lens.append(rec_len)
        finally:
            self._read_cipher = saved_reader

    def send_client_finished(
        self, *, ccs_count: int = 1, bad_verify_data: bool = False
    ) -> None:
        assert self._sock is not None and self._write_cipher is not None
        assert self._hs_secrets is not None and self._sf_hash is not None
        assert self.cipher_suite is not None and self._app_secrets is not None
        _, c_hs, _ = self._hs_secrets
        vd = bytearray(compute_finished_verify_data(self.cipher_suite, c_hs, self._sf_hash))
        if bad_verify_data:
            vd[0] ^= 0xFF
        cf_msg = bytes([HS_FINISHED, 0, 0, len(vd)]) + bytes(vd)
        cf_rec = self._write_cipher.encrypt_record(CT_HANDSHAKE, cf_msg)
        prefix = b"" if self._sent_ccs else (FAKE_CCS_RECORD * ccs_count)
        self._sock.sendall(prefix + cf_rec)
        if ccs_count > 0:
            self._sent_ccs = True

        if not bad_verify_data:
            # Switch both directions to application traffic secrets (preserving _s_app_cipher seq)
            c_app, _s_app, _ = self._app_secrets
            self._read_cipher = self._s_app_cipher
            self._write_cipher = RecordCipher(self.cipher_suite, c_app)
            self._handshake_complete = True

    def _parse_ee_alpn(self, body: bytes) -> Optional[bytes]:
        if len(body) < 2:
            return None
        exts_len = struct.unpack(">H", body[:2])[0]
        off = 2
        while off + 4 <= 2 + exts_len and off + 4 <= len(body):
            etype, elen = struct.unpack(">HH", body[off : off + 4])
            off += 4
            edata = body[off : off + elen]
            off += elen
            if etype == EXT_ALPN and len(edata) >= 3:
                plen = edata[2]
                return edata[3 : 3 + plen]
        return None

    def _parse_certificate_msg(self, body: bytes) -> List[X509Cert]:
        ctx_len = body[0]
        off = 1 + ctx_len
        list_len = (body[off] << 16) | (body[off + 1] << 8) | body[off + 2]
        off += 3
        end = off + list_len
        certs: List[X509Cert] = []
        while off < end:
            clen = (body[off] << 16) | (body[off + 1] << 8) | body[off + 2]
            off += 3
            certs.append(parse_x509_cert(body[off : off + clen]))
            off += clen
            ext_len = struct.unpack(">H", body[off : off + 2])[0]
            off += 2 + ext_len
        return certs

    def uk_v3_handshake(
        self,
        key_id: Union[str, bytes],
        secret: Union[str, bytes],
        *,
        supports_padding: int = 1,
        pad_len: int = 96,
        client_time: Optional[int] = None,
    ) -> Tuple[Dict[int, int], List[Tuple[int, int]]]:
        assert self._sock is not None and self._write_cipher is not None
        assert self.exporter_32 is not None
        kid_b = key_id.encode("utf-8") if isinstance(key_id, str) else bytes(key_id)
        sec_b = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        auth_payload, client_tag = uk_build_auth_response_v3(
            kid_b, sec_b, self.exporter_32, client_time=client_time
        )
        settings_payload = uk_encode_settings(
            {
                SETTING_MAX_FRAME_SIZE: 16_777_216,
                SETTING_MAX_STREAMS: 1024,
                SETTING_MAX_UDP_FLOWS: 1024,
                SETTING_SUPPORTS_UDP_DATAGRAM: 0,
                SETTING_SUPPORTS_UDP_STREAM_FALLBACK: 1,
                SETTING_IDLE_TIMEOUT_SECONDS: 0,
                SETTING_PROTOCOL_REVISION: 3,
                SETTING_SUPPORTS_PADDING: 1 if supports_padding else 0,
            }
        )
        coalesced = (
            uk_encode_frame(FT_AUTH_RESPONSE, auth_payload)
            + uk_encode_frame(FT_SETTINGS, settings_payload)
        )
        if pad_len > 0:
            coalesced += uk_encode_frame(FT_PADDING, os.urandom(pad_len))
        rec = self._write_cipher.encrypt_record(CT_APPLICATION_DATA, coalesced)
        self._sock.sendall(rec)

        seen: List[Tuple[int, int]] = []
        got_ack = False
        got_settings = False
        while not (got_ack and got_settings):
            frame, rec_wire_len = self._recv_uk_frame_with_len(timeout=self.timeout, skip_padding=False)
            seen.append((frame.frame_type, rec_wire_len))
            if frame.frame_type == FT_AUTH_ACK:
                if not uk_verify_auth_ack(sec_b, self.exporter_32, client_tag, frame.payload):
                    raise StealthAuthError("server AuthAck verification failed")
                got_ack = True
            elif frame.frame_type == FT_SETTINGS:
                self.server_settings = uk_decode_settings(frame.payload)
                got_settings = True
            elif frame.frame_type == FT_PADDING:
                continue
            elif frame.frame_type in (FT_ERROR, FT_POLICY_DENIED, FT_RESOURCE_LIMIT):
                raise UkProtocolError(f"server returned error frame 0x{frame.frame_type:02x}")
        assert self.server_settings is not None
        return self.server_settings, seen

    def _recv_uk_frame_with_len(
        self, timeout: float = 3.0, *, skip_padding: bool = True
    ) -> Tuple[UkFrame, int]:
        last_rec_len = 0
        while True:
            dec = uk_decode_frame(bytes(self._uk_buf), 0)
            if dec is not None:
                frame, consumed = dec
                del self._uk_buf[:consumed]
                if skip_padding and frame.frame_type == FT_PADDING:
                    continue
                return frame, last_rec_len
            # Need next encrypted TLS 1.3 record
            while True:
                while len(self._rx_buf) < 5:
                    self._recv_more(timeout)
                rec_len = struct.unpack(">H", self._rx_buf[3:5])[0]
                last_rec_len = 5 + rec_len
                ct, _ver, pt = self._read_tls_record(timeout)
                if ct == CT_HANDSHAKE and pt and pt[0] == HS_NEW_SESSION_TICKET:
                    self.s2c_nst_records.append(pt)
                    self.s2c_nst_record_lens.append(rec_len)
                    continue
                if ct == CT_APPLICATION_DATA:
                    self._uk_buf += pt
                    break

    def recv_uk_frame(self, timeout: float = 3.0, *, skip_padding: bool = True) -> UkFrame:
        frame, _ = self._recv_uk_frame_with_len(timeout=timeout, skip_padding=skip_padding)
        return frame

    def open_tcp_flow(
        self, host: str, port: int, *, flow_id: int = 1, pad_len: Optional[int] = None
    ) -> Tuple[UkFrame, int]:
        assert self._sock is not None and self._write_cipher is not None
        payload = uk_encode_tcp_open(host, port)
        wire = uk_encode_frame(FT_TCP_OPEN, payload, flow_id=flow_id)
        if pad_len is not None and pad_len > 0:
            wire += uk_encode_frame(FT_PADDING, os.urandom(pad_len))
        self._sock.sendall(self._write_cipher.encrypt_record(CT_APPLICATION_DATA, wire))
        while True:
            frame, rec_wire_len = self._recv_uk_frame_with_len(timeout=self.timeout, skip_padding=True)
            if frame.flow_id == flow_id:
                return frame, rec_wire_len

    def send_tcp_data(
        self, flow_id: int, data: bytes, *, pad_len: Optional[int] = None
    ) -> None:
        assert self._sock is not None and self._write_cipher is not None
        wire = uk_encode_frame(FT_TCP_DATA, data, flow_id=flow_id)
        if pad_len is not None and pad_len > 0:
            wire += uk_encode_frame(FT_PADDING, os.urandom(pad_len))
        self._sock.sendall(self._write_cipher.encrypt_record(CT_APPLICATION_DATA, wire))

    def drain_post_hs_nst(self, timeout: float = 1.0) -> List[int]:
        assert self._sock is not None
        deadline = time.monotonic() + timeout
        out: List[int] = []
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return out
            try:
                while len(self._rx_buf) < 5:
                    self._recv_more(rem)
                rec_len = struct.unpack(">H", self._rx_buf[3:5])[0]
                ct, _ver, pt = self._read_tls_record(rem)
                if ct == CT_HANDSHAKE and pt and pt[0] == HS_NEW_SESSION_TICKET:
                    self.s2c_nst_records.append(pt)
                    self.s2c_nst_record_lens.append(rec_len)
                    out.append(rec_len)
            except (socket.timeout, EOFError, TlsAlertError):
                return out

    # Fault injection & negative probes
    def inject_post_hs_ccs(self, payload: bytes = b"\x01") -> None:
        assert self._sock is not None
        rec = struct.pack(">BHH", CT_CHANGE_CIPHER_SPEC, 0x0303, len(payload)) + payload
        self._sock.sendall(rec)

    def inject_useless_records(self, n: int, *, mode: str = "empty_app_data") -> None:
        assert self._sock is not None and self._write_cipher is not None
        buf = bytearray()
        for _ in range(n):
            if mode == "empty_app_data":
                buf += self._write_cipher.encrypt_record(CT_APPLICATION_DATA, b"")
            elif mode == "ccs":
                buf += FAKE_CCS_RECORD
            else:
                raise ValueError(f"unsupported useless record mode: {mode!r}")
        self._sock.sendall(bytes(buf))

    def send_corrupt_aead(self) -> None:
        assert self._sock is not None and self._write_cipher is not None
        rec = bytearray(self._write_cipher.encrypt_record(CT_APPLICATION_DATA, b"corrupt"))
        rec[-1] ^= 0xFF
        self._sock.sendall(bytes(rec))

    def send_bad_finished(self) -> None:
        self.send_client_finished(ccs_count=0 if self._sent_ccs else 1, bad_verify_data=True)

    def send_wrong_handshake_msg(self, msg_type: int = HS_CLIENT_HELLO) -> None:
        assert self._sock is not None and self._write_cipher is not None
        msg = bytes([msg_type, 0, 0, 4, 0, 0, 0, 0])
        prefix = b"" if self._sent_ccs else FAKE_CCS_RECORD
        self._sock.sendall(prefix + self._write_cipher.encrypt_record(CT_HANDSHAKE, msg))

    def send_oversized_record(self, ciphertext_len: int = 16641) -> None:
        assert self._sock is not None
        hdr = struct.pack(">BHH", CT_APPLICATION_DATA, 0x0303, ciphertext_len)
        self._sock.sendall(hdr + os.urandom(ciphertext_len))

    def send_close_notify(self) -> None:
        assert self._sock is not None and self._write_cipher is not None
        rec = self._write_cipher.encrypt_record(CT_ALERT, b"\x01\x00")
        self._sock.sendall(rec)

    def read_until_alert_or_close(
        self, timeout: float = 3.0
    ) -> Tuple[str, List[Tuple[str, int, int]]]:
        assert self._sock is not None
        deadline = time.monotonic() + timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return "TIMEOUT", list(self.s2c_alerts)
            try:
                self._read_tls_record(rem)
            except TlsAlertError:
                return "ALERT", list(self.s2c_alerts)
            except EOFError:
                return "FIN", list(self.s2c_alerts)
            except ConnectionResetError:
                return "RST", list(self.s2c_alerts)
            except socket.timeout:
                return "TIMEOUT", list(self.s2c_alerts)
            except OSError:
                return "RST", list(self.s2c_alerts)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "UkStealthWireClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# MockTls13DecoyServer (TCP + UDS, PROXY xver, HRR, NST, H2/H1.1, Alerts)
# ---------------------------------------------------------------------------

_PROXY_V2_SIG = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"


def _build_fake_nst(target_ct_len: int, nonce_seq: int) -> Optional[bytes]:
    pt_len = target_ct_len - 17
    if pt_len < 19:
        return None
    if pt_len >= 26:
        nonce_b = nonce_seq.to_bytes(8, "big")
        fixed = 25
    else:
        nonce_b = bytes([nonce_seq & 0xFF])
        fixed = 18
    ticket_len = pt_len - fixed
    body = (
        struct.pack(">II", 7200, random.randint(0, 0xFFFFFFFF))
        + bytes([len(nonce_b)])
        + nonce_b
        + struct.pack(">H", ticket_len)
        + os.urandom(ticket_len)
        + b"\x00\x00"
    )
    return bytes([HS_NEW_SESSION_TICKET]) + struct.pack(">I", len(body))[1:] + body


class MockTls13DecoyServer:
    """Configurable pure-Python TLS 1.3 + HTTP/2/HTTP/1.1 + PROXY decoy server."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        unix_path: Optional[Union[str, Path]] = None,
        xver: Union[int, str, None] = None,
        sh_ext_order: Sequence[int] = (0x002B, 0x0033),
        sh_extra_extensions: Sequence[Tuple[int, bytes]] = (),
        send_ccs: bool = True,
        cipher_suite: Optional[int] = None,
        flight_record_lens: Optional[Sequence[int]] = None,
        sni_flight_record_lens: Optional[Dict[str, Sequence[int]]] = None,
        nst_mode: str = "none",
        nst_lens: Sequence[int] = (240,),
        nst_delay_s: float = 0.0,
        mss_split_initial_nst: bool = False,
        keep_open_s: Optional[float] = None,
        hrr_mode: Optional[Dict[str, Any]] = None,
        artificial_rtt_delay_s: float = 0.0,
        alpn: Optional[bytes] = b"h2",
        http2_mode: bool = False,
        http2_send_ping: bool = False,
        http1_mode: bool = False,
        slow_response_chunks: Optional[Sequence[Tuple[bytes, float]]] = None,
        inject_post_hs_ccs: bool = False,
        inject_useless_count: int = 0,
        useless_record_kind: str = "empty_app_data",
        corrupt_cv_sig: bool = False,
        corrupt_sf_verify_data: bool = False,
        sni_hang_prefixes: Sequence[str] = (),
        ca_cert: Optional[Union[str, Path, bytes]] = None,
        server_cert: Optional[Union[str, Path, bytes]] = None,
        server_key: Optional[Union[str, Path, bytes]] = None,
        common_name: str = "localhost",
        san_dns: Sequence[str] = ("localhost",),
        read_timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.unix_path = Path(unix_path) if unix_path is not None else None
        self.xver = xver
        self.sh_ext_order = list(sh_ext_order)
        self.sh_extra_extensions = list(sh_extra_extensions)
        self.send_ccs = send_ccs
        self.cipher_suite = cipher_suite
        self.flight_record_lens = list(flight_record_lens) if flight_record_lens is not None else None
        self.sni_flight_record_lens: Dict[str, List[int]] = (
            {k.lower(): list(v) for k, v in sni_flight_record_lens.items()}
            if sni_flight_record_lens is not None
            else {}
        )
        self.nst_mode = nst_mode
        self.nst_lens = list(nst_lens)
        self.nst_delay_s = nst_delay_s
        self.mss_split_initial_nst = mss_split_initial_nst
        self.keep_open_s = keep_open_s
        self.hrr_mode = dict(hrr_mode) if hrr_mode is not None else None
        self.artificial_rtt_delay_s = artificial_rtt_delay_s
        self.alpn = alpn
        self.http2_mode = http2_mode
        self.http2_send_ping = http2_send_ping
        self.http1_mode = http1_mode
        self.slow_response_chunks = (
            list(slow_response_chunks) if slow_response_chunks is not None else None
        )
        self.inject_post_hs_ccs = inject_post_hs_ccs
        self.inject_useless_count = inject_useless_count
        self.useless_record_kind = useless_record_kind
        self.corrupt_cv_sig = corrupt_cv_sig
        self.corrupt_sf_verify_data = corrupt_sf_verify_data
        self.sni_hang_prefixes = tuple(sni_hang_prefixes)
        self.read_timeout = read_timeout

        self._cert_lock = threading.Lock()
        if server_cert is not None and server_key is not None:
            self._cert_ders = _load_pem_or_der_certs(server_cert)
            self._priv_key = load_private_key_pem(server_key)
        else:
            c_der, seed32, _ = generate_ed25519_self_signed_cert(
                common_name=common_name, san_dns=san_dns
            )
            self._cert_ders = [c_der]
            self._priv_key = LoadedPrivateKey(kind="ed25519", seed=seed32)
        if ca_cert is not None:
            self._ca_ders = _load_pem_or_der_certs(ca_cert)
        else:
            self._ca_ders = []

        if self.unix_path is not None:
            try:
                if self.unix_path.exists():
                    self.unix_path.unlink()
            except OSError:
                pass
            self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener.bind(str(self.unix_path))
            self.port: Optional[int] = None
        else:
            fam = socket.AF_INET6 if ":" in host else socket.AF_INET
            self._listener = socket.socket(fam, socket.SOCK_STREAM)
            self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._listener.bind((host, port))
            self.port = int(self._listener.getsockname()[1])
        self._listener.listen(64)
        self._listener.setblocking(False)

        self._stop_event = threading.Event()
        self.probe_event = threading.Event()
        self.conn_cond = threading.Condition()

        self.accepted_connections: int = 0
        self.completed_handshakes: int = 0
        self.total_wire_bytes_received: int = 0
        self.transient_accept_errors: int = 0
        self.received_client_hellos: List[ParsedClientHello] = []
        self.received_h2_frames: List[uk_http2.H2Frame] = []
        self.received_h2_headers: List[List[Tuple[str, str]]] = []
        self.received_proxy_headers: List[Dict[str, Any]] = []
        self.received_raw_bytes: List[bytes] = []
        self.received_app_streams: List[Tuple[Optional[bytes], bytes, str]] = []
        self.received_client_alerts: List[Tuple[str, int, int]] = []
        self.close_notify_received: bool = False

        self._active_socks: List[socket.socket] = []
        self._threads: List[threading.Thread] = []
        self._accept_thread: Optional[threading.Thread] = None

    @property
    def addr(self) -> str:
        if self.unix_path is not None:
            return str(self.unix_path)
        assert self.port is not None
        if ":" in self.host and not self.host.startswith("["):
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"

    def set_cert_and_key(
        self,
        cert_path: Union[str, Path, bytes],
        key_path: Union[str, Path, bytes],
    ) -> None:
        cert_ders = _load_pem_or_der_certs(cert_path)
        priv_key = load_private_key_pem(key_path)
        with self._cert_lock:
            self._cert_ders = cert_ders
            self._priv_key = priv_key

    def start(self) -> "MockTls13DecoyServer":
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="uk-mock-tls13-decoy", daemon=True
        )
        self._accept_thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
        try:
            self._listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._listener.close()
        except OSError:
            pass
        with self.conn_cond:
            socks = list(self._active_socks)
            threads = list(self._threads)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for t in threads:
            t.join(timeout=3.0)
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        with self.conn_cond:
            self._active_socks.clear()
            self._threads.clear()
            self.conn_cond.notify_all()
        if self.unix_path is not None:
            try:
                self.unix_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> "MockTls13DecoyServer":
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()

    def wait_for_probe(self, timeout: float = 10.0) -> None:
        if not self.probe_event.wait(timeout=timeout):
            raise TimeoutError("MockTls13DecoyServer timed out waiting for probe")

    def _accept_loop(self) -> None:
        if self._stop_event.is_set():
            return
        sel = selectors.DefaultSelector()
        try:
            try:
                sel.register(self._listener, selectors.EVENT_READ)
            except (OSError, ValueError):
                return
            while not self._stop_event.is_set():
                try:
                    events = sel.select(timeout=0.05)
                except OSError as exc:
                    if not self._stop_event.is_set() and exc.errno == errno.EINTR:
                        continue
                    break
                except ValueError:
                    break
                if not events:
                    continue
                if self._stop_event.is_set():
                    break
                try:
                    conn, _addr = self._listener.accept()
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    if _is_transient_accept_error(exc):
                        self.transient_accept_errors += 1
                        _logger.debug("MockTls13DecoyServer transient accept error: %s", exc)
                        continue
                    break
                if conn.family in (socket.AF_INET, socket.AF_INET6):
                    try:
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
                with self.conn_cond:
                    self.accepted_connections += 1
                    self._active_socks.append(conn)
                    self._threads.append(t)
                    self.conn_cond.notify_all()
                t.start()
        finally:
            sel.close()

    def _recv_wire(self, conn: socket.socket, n: int) -> bytes:
        chunk = conn.recv(n)
        if chunk:
            with self.conn_cond:
                self.total_wire_bytes_received += len(chunk)
        return chunk

    def _consume_proxy_header(self, buf: bytearray, conn: socket.socket) -> Optional[Dict[str, Any]]:
        if self.xver in (None, 0):
            return None
        mode = self.xver
        while True:
            if mode == "auto":
                if len(buf) >= 12 and buf[:12] == _PROXY_V2_SIG:
                    eff = 2
                elif len(buf) >= 6 and buf[:6] == b"PROXY ":
                    eff = 1
                elif len(buf) > 0 and not _PROXY_V2_SIG.startswith(buf) and not b"PROXY ".startswith(buf):
                    return None
                else:
                    eff = 0
            else:
                eff = int(mode)

            if eff == 1:
                idx = buf.find(b"\r\n", 0, 108)
                if idx >= 0:
                    raw = bytes(buf[: idx + 2])
                    del buf[: idx + 2]
                    parts = raw[:-2].decode("ascii", errors="replace").split()
                    if len(parts) == 2 and parts[1] == "UNKNOWN":
                        return {
                            "version": 1, "proto": "UNKNOWN",
                            "src_ip": None, "dst_ip": None,
                            "src_port": None, "dst_port": None, "raw": raw,
                        }
                    if len(parts) == 6:
                        return {
                            "version": 1, "proto": parts[1],
                            "src_ip": parts[2], "dst_ip": parts[3],
                            "src_port": int(parts[4]), "dst_port": int(parts[5]), "raw": raw,
                        }
                    raise Tls13Error(f"invalid PROXY v1 header: {raw!r}")
                if len(buf) >= 108 or (len(buf) >= 6 and not buf.startswith(b"PROXY ")):
                    raise Tls13Error(f"invalid PROXY v1 header: {bytes(buf[:64])!r}")
            elif eff == 2 and len(buf) >= 16:
                if bytes(buf[:12]) != _PROXY_V2_SIG:
                    raise Tls13Error("invalid PROXY v2 signature")
                ver_cmd = buf[12]
                ver = ver_cmd >> 4
                cmd_val = ver_cmd & 0x0F
                if ver != 2 or cmd_val not in (0, 1):
                    raise Tls13Error(f"invalid PROXY v2 ver_cmd: 0x{ver_cmd:02x}")
                fam = buf[13]
                alen = struct.unpack(">H", buf[14:16])[0]
                if len(buf) >= 16 + alen:
                    raw = bytes(buf[: 16 + alen])
                    ab = bytes(buf[16 : 16 + alen])
                    del buf[: 16 + alen]
                    cmd = "PROXY" if cmd_val == 1 else "LOCAL"
                    src_ip = dst_ip = None
                    src_p = dst_p = None
                    if cmd_val == 0 or fam == 0x00:
                        fam_str = "UNSPEC"
                    elif fam in (0x11, 0x12):
                        if len(ab) < 12:
                            raise Tls13Error(f"truncated PROXY v2 IPv4 addr len {len(ab)}")
                        src_ip = socket.inet_ntop(socket.AF_INET, ab[0:4])
                        dst_ip = socket.inet_ntop(socket.AF_INET, ab[4:8])
                        src_p, dst_p = struct.unpack(">HH", ab[8:12])
                        fam_str = "TCP4" if fam == 0x11 else "UDP4"
                    elif fam in (0x21, 0x22):
                        if len(ab) < 36:
                            raise Tls13Error(f"truncated PROXY v2 IPv6 addr len {len(ab)}")
                        src_ip = socket.inet_ntop(socket.AF_INET6, ab[0:16])
                        dst_ip = socket.inet_ntop(socket.AF_INET6, ab[16:32])
                        src_p, dst_p = struct.unpack(">HH", ab[32:36])
                        fam_str = "TCP6" if fam == 0x21 else "UDP6"
                    else:
                        raise Tls13Error(f"unsupported PROXY v2 family/proto: 0x{fam:02x}")
                    return {
                        "version": 2, "cmd": cmd, "family": fam_str,
                        "src_ip": src_ip, "dst_ip": dst_ip,
                        "src_port": src_p, "dst_port": dst_p, "raw": raw,
                    }
            chunk = self._recv_wire(conn, 4096)
            if not chunk:
                return None
            buf += chunk

    def _read_one_client_hello(
        self, buf: bytearray, conn: socket.socket
    ) -> Optional[ParsedClientHello]:
        while True:
            if len(buf) >= 5 and buf[0] == CT_HANDSHAKE and buf[1] == 0x03:
                try:
                    ch, consumed = parse_client_hello_record(bytes(buf))
                    del buf[:consumed]
                    return ch
                except Tls13Error as exc:
                    if "incomplete" not in str(exc):
                        return None
            elif len(buf) > 0:
                # Non-TLS first byte
                if buf[0] != CT_HANDSHAKE or (len(buf) >= 2 and buf[1] != 0x03):
                    return None
            try:
                chunk = self._recv_wire(conn, 65536)
            except OSError:
                return None
            if not chunk:
                return None
            buf += chunk

    def _build_sh_msg(
        self,
        *,
        random_bytes: bytes,
        session_id: bytes,
        suite: int,
        is_hrr: bool,
        selected_group: int,
        server_share: bytes = b"",
        cookie: Optional[bytes] = None,
    ) -> bytes:
        ext_map: Dict[int, bytes] = {
            EXT_SUPPORTED_VERSIONS: b"\x03\x04",
        }
        if is_hrr:
            if selected_group != 0:
                ext_map[EXT_KEY_SHARE] = struct.pack(">H", selected_group)
            if cookie is not None:
                ext_map[EXT_COOKIE] = struct.pack(">H", len(cookie)) + cookie
        else:
            ext_map[EXT_KEY_SHARE] = (
                struct.pack(">HH", selected_group, len(server_share)) + server_share
            )

        ordered_exts = bytearray()
        emitted = set()
        for etype in self.sh_ext_order:
            if etype in ext_map:
                ordered_exts += _encode_ext(etype, ext_map[etype])
                emitted.add(etype)
        for etype, edata in ext_map.items():
            if etype not in emitted:
                ordered_exts += _encode_ext(etype, edata)
        for etype, edata in self.sh_extra_extensions:
            ordered_exts += _encode_ext(etype, edata)

        body = (
            struct.pack(">H", 0x0303)
            + random_bytes
            + bytes([len(session_id)])
            + session_id
            + struct.pack(">HB", suite, 0x00)
            + struct.pack(">H", len(ordered_exts))
            + bytes(ordered_exts)
        )
        return bytes([HS_SERVER_HELLO]) + struct.pack(">I", len(body))[1:] + body

    def _encrypt_flight(
        self, cipher: RecordCipher, flight: bytes, sni: Optional[str] = None
    ) -> bytes:
        lens = (
            self.sni_flight_record_lens.get(sni.lower())
            if sni is not None and self.sni_flight_record_lens
            else None
        )
        if lens is None:
            lens = self.flight_record_lens
        if not lens:
            return cipher.encrypt_record(CT_HANDSHAKE, flight, 0)
        out = bytearray()
        off = 0
        rem_lens = list(lens)
        for idx, target_ct_len in enumerate(rem_lens):
            if off >= len(flight):
                break
            room = target_ct_len - 17
            if room <= 0:
                continue
            if idx == len(rem_lens) - 1:
                take = len(flight) - off
                pad = max(0, room - take)
            else:
                take = min(room, len(flight) - off)
                if take == len(flight) - off and len(rem_lens) - idx > 1:
                    take = max(1, take - 1)
                pad = max(0, room - take)
            out += cipher.encrypt_record(CT_HANDSHAKE, flight[off : off + take], pad)
            off += take
        while off < len(flight):
            take = min(MAX_PLAINTEXT_LEN, len(flight) - off)
            out += cipher.encrypt_record(CT_HANDSHAKE, flight[off : off + take], 0)
            off += take
        return bytes(out)

    def _handle_conn(self, conn: socket.socket) -> None:
        buf = bytearray()
        saw_client_hello = False
        try:
            conn.settimeout(self.read_timeout)
            proxy_hdr = self._consume_proxy_header(buf, conn)
            if proxy_hdr is not None:
                with self.conn_cond:
                    self.received_proxy_headers.append(proxy_hdr)
                    self.conn_cond.notify_all()

            if not buf:
                first = self._recv_wire(conn, 65536)
                if not first:
                    return
                buf += first

            ch = self._read_one_client_hello(buf, conn)
            if ch is None:
                if self._stop_event.is_set():
                    return
                raw_payload = bytes(buf)
                if not raw_payload:
                    return
                with self.conn_cond:
                    self.received_raw_bytes.append(raw_payload)
                    self.conn_cond.notify_all()
                self.probe_event.set()
                if self.slow_response_chunks is not None:
                    for chunk_data, delay_s in self.slow_response_chunks:
                        if self._stop_event.is_set():
                            return
                        if chunk_data:
                            conn.sendall(chunk_data)
                        if delay_s > 0:
                            self._stop_event.wait(delay_s)
                elif raw_payload.startswith((b"GET ", b"HEAD ", b"POST ")):
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
                else:
                    conn.sendall(raw_payload)
                return

            saw_client_hello = True
            with self.conn_cond:
                self.received_client_hellos.append(ch)
                self.conn_cond.notify_all()

            if ch.sni and self.sni_hang_prefixes and any(
                ch.sni.lower().startswith(p.lower()) for p in self.sni_hang_prefixes
            ):
                if self._stop_event.is_set():
                    return
                hang_deadline = time.monotonic() + 10.0
                hang_sel = selectors.DefaultSelector()
                try:
                    try:
                        conn.setblocking(False)
                        hang_sel.register(conn, selectors.EVENT_READ)
                    except (OSError, ValueError):
                        return
                    while not self._stop_event.is_set():
                        rem = hang_deadline - time.monotonic()
                        if rem <= 0:
                            break
                        try:
                            ev = hang_sel.select(timeout=min(0.05, rem))
                        except (OSError, ValueError):
                            break
                        if ev:
                            try:
                                tail = self._recv_wire(conn, 1024)
                            except BlockingIOError:
                                continue
                            except OSError:
                                break
                            if not tail:
                                break
                finally:
                    hang_sel.close()
                return

            if self.artificial_rtt_delay_s > 0:
                self._stop_event.wait(self.artificial_rtt_delay_s)

            suite = self.cipher_suite
            if suite is None:
                suite = next((c for c in ch.cipher_suites if c in CIPHER_SUITES), TLS_AES_128_GCM_SHA256)
            transcript = Transcript(suite)
            transcript.update(ch.handshake_msg)

            # Optional HelloRetryRequest
            forced_group: Optional[int] = None
            if self.hrr_mode is not None:
                hrr_cfg = self.hrr_mode
                hrr_suite = hrr_cfg.get("cipher_suite", suite)
                hrr_cookie = hrr_cfg.get("cookie")
                if hrr_cfg.get("empty_hrr"):
                    hrr_grp = 0
                elif "invalid_group" in hrr_cfg:
                    hrr_grp = int(hrr_cfg["invalid_group"])
                else:
                    hrr_grp = int(hrr_cfg.get("selected_group", 0))
                if hrr_grp not in (0,):
                    forced_group = hrr_grp
                hrr_sh = self._build_sh_msg(
                    random_bytes=HELLO_RETRY_REQUEST_RANDOM,
                    session_id=ch.legacy_session_id,
                    suite=hrr_suite,
                    is_hrr=True,
                    selected_group=hrr_grp,
                    cookie=hrr_cookie,
                )
                hrr_wire = struct.pack(">BHH", CT_HANDSHAKE, 0x0303, len(hrr_sh)) + hrr_sh
                if self.send_ccs:
                    hrr_wire += FAKE_CCS_RECORD
                conn.sendall(hrr_wire)
                transcript.replace_with_message_hash()
                transcript.update(hrr_sh)

                # Read CH2 (skip optional CCS)
                while True:
                    while len(buf) < 5:
                        c = self._recv_wire(conn, 65536)
                        if not c:
                            return
                        buf += c
                    if buf[0] == CT_CHANGE_CIPHER_SPEC:
                        rlen = struct.unpack(">H", buf[3:5])[0]
                        while len(buf) < 5 + rlen:
                            c = self._recv_wire(conn, 65536)
                            if not c:
                                return
                            buf += c
                        del buf[: 5 + rlen]
                        continue
                    if buf[0] == CT_ALERT:
                        rlen = struct.unpack(">H", buf[3:5])[0]
                        while len(buf) < 5 + rlen:
                            c = self._recv_wire(conn, 65536)
                            if not c:
                                return
                            buf += c
                        if rlen >= 2:
                            self.received_client_alerts.append(("plaintext", buf[5], buf[6]))
                        return
                    break

                ch2 = self._read_one_client_hello(buf, conn)
                if ch2 is None:
                    return
                with self.conn_cond:
                    self.received_client_hellos.append(ch2)
                    self.conn_cond.notify_all()
                ch = ch2
                transcript.update(ch.handshake_msg)

                if hrr_cfg.get("double_hrr"):
                    hrr2 = self._build_sh_msg(
                        random_bytes=HELLO_RETRY_REQUEST_RANDOM,
                        session_id=ch.legacy_session_id,
                        suite=hrr_suite,
                        is_hrr=True,
                        selected_group=hrr_grp or GROUP_SECP256R1,
                        cookie=hrr_cookie,
                    )
                    conn.sendall(struct.pack(">BHH", CT_HANDSHAKE, 0x0303, len(hrr2)) + hrr2)
                    # Wait briefly for client fatal alert
                    try:
                        tail = self._recv_wire(conn, 4096)
                        if len(tail) >= 7 and tail[0] == CT_ALERT:
                            self.received_client_alerts.append(("plaintext", tail[5], tail[6]))
                    except OSError:
                        pass
                    return

            # Select server key share & compute ECDH
            sel_grp: Optional[int] = None
            peer_pub: Optional[bytes] = None
            preferred = [forced_group] if forced_group else [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
            for target_g in preferred:
                for g, k in ch.key_shares:
                    if g == target_g:
                        sel_grp, peer_pub = g, k
                        break
                if sel_grp is not None:
                    break
            if sel_grp is None or peer_pub is None:
                conn.sendall(struct.pack(">BHHBB", CT_ALERT, 0x0303, 2, 2, 40))
                return

            if sel_grp == GROUP_X25519:
                srv_sk, srv_pub = x25519_keygen()
                shared_secret = x25519_scalarmult(srv_sk, peer_pub)
            elif sel_grp == GROUP_SECP256R1:
                srv_d, srv_pub = ec_keygen(P256_CURVE)
                shared_secret = ecdh_agree(P256_CURVE, srv_d, peer_pub)
            elif sel_grp == GROUP_SECP384R1:
                srv_d, srv_pub = ec_keygen(P384_CURVE)
                shared_secret = ecdh_agree(P384_CURVE, srv_d, peer_pub)
            else:
                conn.sendall(struct.pack(">BHHBB", CT_ALERT, 0x0303, 2, 2, 40))
                return

            sh_msg = self._build_sh_msg(
                random_bytes=os.urandom(32),
                session_id=ch.legacy_session_id,
                suite=suite,
                is_hrr=False,
                selected_group=sel_grp,
                server_share=srv_pub,
            )
            transcript.update(sh_msg)
            hs_secret, c_hs, s_hs = derive_handshake_secrets(
                suite, shared_secret, transcript.current_hash()
            )
            write_hs = RecordCipher(suite, s_hs)
            read_hs = RecordCipher(suite, c_hs)

            # EncryptedExtensions
            ee_exts = b""
            negotiated_alpn: Optional[bytes] = None
            if self.alpn is not None and self.alpn in ch.alpn:
                negotiated_alpn = self.alpn
                proto_entry = bytes([len(self.alpn)]) + self.alpn
                alpn_body = struct.pack(">H", len(proto_entry)) + proto_entry
                ee_exts = _encode_ext(EXT_ALPN, alpn_body)
            ee_body = struct.pack(">H", len(ee_exts)) + ee_exts
            ee_msg = bytes([HS_ENCRYPTED_EXTENSIONS]) + struct.pack(">I", len(ee_body))[1:] + ee_body
            transcript.update(ee_msg)

            with self._cert_lock:
                cert_ders = list(self._cert_ders)
                priv_key = self._priv_key

            # Certificate
            cert_entries = bytearray()
            for c_der in cert_ders:
                cert_entries += struct.pack(">I", len(c_der))[1:] + c_der + b"\x00\x00"
            cert_body = b"\x00" + struct.pack(">I", len(cert_entries))[1:] + bytes(cert_entries)
            cert_msg = bytes([HS_CERTIFICATE]) + struct.pack(">I", len(cert_body))[1:] + cert_body
            transcript.update(cert_msg)

            # CertificateVerify
            cv_content = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify\x00" + transcript.current_hash()
            sig_scheme, sig_bytes = priv_key.sign_tls13_cv(cv_content, ch.signature_algorithms)
            if self.corrupt_cv_sig and sig_bytes:
                sig_bytes = bytes([sig_bytes[0] ^ 0x01]) + sig_bytes[1:]
            cv_body = struct.pack(">HH", sig_scheme, len(sig_bytes)) + sig_bytes
            cv_msg = bytes([HS_CERTIFICATE_VERIFY]) + struct.pack(">I", len(cv_body))[1:] + cv_body
            transcript.update(cv_msg)

            # Server Finished
            sf_vd = compute_finished_verify_data(suite, s_hs, transcript.current_hash())
            if self.corrupt_sf_verify_data and sf_vd:
                sf_vd = bytes([sf_vd[0] ^ 0x01]) + sf_vd[1:]
            sf_msg = bytes([HS_FINISHED, 0, 0, len(sf_vd)]) + sf_vd
            transcript.update(sf_msg)

            c_app, s_app, _ = derive_application_secrets(
                suite, hs_secret, transcript.current_hash()
            )
            write_app = RecordCipher(suite, s_app)
            read_app = RecordCipher(suite, c_app)

            sh_wire = struct.pack(">BHH", CT_HANDSHAKE, 0x0303, len(sh_msg)) + sh_msg
            flight_wire = self._encrypt_flight(write_hs, ee_msg + cert_msg + cv_msg + sf_msg, ch.sni)
            coalesced = bytearray(sh_wire)
            if self.send_ccs:
                coalesced += FAKE_CCS_RECORD
            coalesced += flight_wire

            nst_wire = bytearray()
            if self.nst_mode == "initial_flight":
                for idx, nlen in enumerate(self.nst_lens):
                    nst = _build_fake_nst(nlen, idx)
                    if nst is not None:
                        nst_wire += write_app.encrypt_record(CT_HANDSHAKE, nst, 0)

            if self.mss_split_initial_nst and nst_wire:
                conn.sendall(bytes(coalesced))
                self._stop_event.wait(0.025)
                conn.sendall(bytes(nst_wire[:5]))
                self._stop_event.wait(0.02)
                conn.sendall(bytes(nst_wire[5:]))
            else:
                conn.sendall(bytes(coalesced + nst_wire))

            # Read Client Finished (skip CCS, capture any client Alerts)
            cf_hs_buf = bytearray()
            while True:
                while len(buf) < 5:
                    c = self._recv_wire(conn, 65536)
                    if not c:
                        return
                    buf += c
                ct, _ver, rlen = struct.unpack(">BHH", buf[:5])
                while len(buf) < 5 + rlen:
                    c = self._recv_wire(conn, 65536)
                    if not c:
                        return
                    buf += c
                hdr5 = bytes(buf[:5])
                rec_payload = bytes(buf[5 : 5 + rlen])
                del buf[: 5 + rlen]

                if ct == CT_CHANGE_CIPHER_SPEC:
                    continue
                if ct == CT_ALERT:
                    if len(rec_payload) >= 2:
                        self.received_client_alerts.append(("plaintext", rec_payload[0], rec_payload[1]))
                    return
                if ct == CT_APPLICATION_DATA:
                    try:
                        inner_ct, pt = read_hs.decrypt_record(hdr5, rec_payload)
                    except TlsAlertError:
                        return
                    if inner_ct == CT_ALERT:
                        if len(pt) >= 2:
                            self.received_client_alerts.append(("encrypted", pt[0], pt[1]))
                            if pt[:2] == b"\x01\x00":
                                self.close_notify_received = True
                        return
                    if inner_ct == CT_HANDSHAKE:
                        cf_hs_buf += pt
                        if len(cf_hs_buf) >= 4:
                            mlen = (cf_hs_buf[1] << 16) | (cf_hs_buf[2] << 8) | cf_hs_buf[3]
                            if len(cf_hs_buf) >= 4 + mlen:
                                cf_msg = bytes(cf_hs_buf[: 4 + mlen])
                                if cf_msg[0] != HS_FINISHED:
                                    try:
                                        conn.sendall(
                                            write_app.encrypt_record(CT_ALERT, b"\x02\x0a")
                                        )
                                    except OSError:
                                        pass
                                    return
                                expected_cf = compute_finished_verify_data(
                                    suite, c_hs, transcript.current_hash()
                                )
                                if not hmac.compare_digest(cf_msg[4:], expected_cf):
                                    try:
                                        conn.sendall(
                                            write_app.encrypt_record(CT_ALERT, b"\x02\x33")
                                        )
                                    except OSError:
                                        pass
                                    return
                                break

            self.probe_event.set()
            with self.conn_cond:
                self.completed_handshakes += 1
                self.conn_cond.notify_all()

            if self.nst_mode == "post_finished":
                if self.nst_delay_s > 0:
                    self._stop_event.wait(self.nst_delay_s)
                nst_wire = bytearray()
                for idx, nlen in enumerate(self.nst_lens):
                    nst = _build_fake_nst(nlen, idx)
                    if nst is not None:
                        nst_wire += write_app.encrypt_record(CT_HANDSHAKE, nst, 0)
                if nst_wire:
                    conn.sendall(bytes(nst_wire))

            if self.inject_post_hs_ccs:
                conn.sendall(FAKE_CCS_RECORD)

            if self.inject_useless_count > 0:
                uwire = bytearray()
                for idx in range(self.inject_useless_count):
                    if self.useless_record_kind == "nst":
                        nst = _build_fake_nst(200, idx)
                        if nst is not None:
                            uwire += write_app.encrypt_record(CT_HANDSHAKE, nst, 0)
                    else:
                        uwire += write_app.encrypt_record(CT_APPLICATION_DATA, b"", 0)
                conn.sendall(bytes(uwire))

            # Post-handshake application loop (HTTP/2, HTTP/1.1, or alert drain)
            self._handle_app_data(
                conn, buf, read_app, write_app, negotiated_alpn=negotiated_alpn
            )
        except (OSError, Tls13Error):
            pass
        finally:
            if saw_client_hello:
                self.probe_event.set()
            with self.conn_cond:
                if conn in self._active_socks:
                    self._active_socks.remove(conn)
                self.conn_cond.notify_all()
            try:
                conn.close()
            except OSError:
                pass

    def _handle_app_data(
        self,
        conn: socket.socket,
        buf: bytearray,
        read_app: RecordCipher,
        write_app: RecordCipher,
        *,
        negotiated_alpn: Optional[bytes] = None,
    ) -> None:
        h2_dec = uk_http2.H2FrameDecoder()
        h2_hpack = uk_http2.HpackDecoder()
        h2_sent_settings = False
        pending_h_stream: Optional[int] = None
        pending_h_buf = bytearray()
        conn_app = bytearray()
        conn_close_reason = "error"
        http1_replied = False
        slow_replied = False

        # Short idle timeout if neither http2_mode nor http1_mode (unless keep_open_s is set), else read_timeout
        idle_to = (
            self.keep_open_s
            if self.keep_open_s is not None
            else (self.read_timeout if (self.http2_mode or self.http1_mode) else 0.5)
        )
        conn.settimeout(idle_to)
        try:
            while not self._stop_event.is_set():
                while len(buf) < 5:
                    try:
                        c = self._recv_wire(conn, 65536)
                    except socket.timeout:
                        conn_close_reason = "timeout"
                        return
                    except OSError:
                        conn_close_reason = "error"
                        return
                    if not c:
                        conn_close_reason = "eof"
                        return
                    buf += c
                ct, _ver, rlen = struct.unpack(">BHH", buf[:5])
                while len(buf) < 5 + rlen:
                    try:
                        c = self._recv_wire(conn, 65536)
                    except socket.timeout:
                        conn_close_reason = "timeout"
                        return
                    except OSError:
                        conn_close_reason = "error"
                        return
                    if not c:
                        conn_close_reason = "eof"
                        return
                    buf += c
                hdr5 = bytes(buf[:5])
                rec_payload = bytes(buf[5 : 5 + rlen])
                del buf[: 5 + rlen]

                if ct == CT_ALERT:
                    if len(rec_payload) >= 2:
                        self.received_client_alerts.append(("plaintext", rec_payload[0], rec_payload[1]))
                    conn_close_reason = "alert"
                    return
                if ct != CT_APPLICATION_DATA:
                    continue
                try:
                    inner_ct, pt = read_app.decrypt_record(hdr5, rec_payload)
                except TlsAlertError:
                    conn_close_reason = "error"
                    return
                if inner_ct == CT_ALERT:
                    if len(pt) >= 2:
                        with self.conn_cond:
                            self.received_client_alerts.append(("encrypted", pt[0], pt[1]))
                            if pt[:2] == b"\x01\x00":
                                self.close_notify_received = True
                                conn_close_reason = "close_notify"
                            else:
                                conn_close_reason = "alert"
                            self.conn_cond.notify_all()
                    else:
                        conn_close_reason = "alert"
                    return
                if inner_ct != CT_APPLICATION_DATA:
                    continue

                if self.http2_mode:
                    conn_app += pt
                    with self.conn_cond:
                        self.received_raw_bytes.append(pt)
                        self.conn_cond.notify_all()
                    h2_dec.feed(pt)
                    if not h2_dec.preface_consumed:
                        if not h2_dec.consume_preface():
                            continue
                        if not h2_sent_settings:
                            srv_init = (
                                uk_http2.encode_settings_frame([(uk_http2.SETTINGS_MAX_CONCURRENT_STREAMS, 100)])
                                + uk_http2.encode_window_update_frame(0, 65536)
                            )
                            if self.http2_send_ping:
                                srv_init += uk_http2.encode_ping_frame(
                                    b"\x11\x22\x33\x44\x55\x66\x77\x88"
                                )
                            try:
                                conn.sendall(write_app.encrypt_record(CT_APPLICATION_DATA, srv_init))
                            except OSError:
                                pass
                            h2_sent_settings = True
                    while True:
                        frame = h2_dec.pop_frame()
                        if frame is None:
                            break
                        with self.conn_cond:
                            self.received_h2_frames.append(frame)
                            self.conn_cond.notify_all()
                        if frame.frame_type == uk_http2.H2_SETTINGS and not (frame.flags & uk_http2.FLAG_ACK):
                            try:
                                conn.sendall(
                                    write_app.encrypt_record(
                                        CT_APPLICATION_DATA, uk_http2.encode_settings_frame(ack=True)
                                    )
                                )
                            except OSError:
                                pass
                        elif frame.frame_type == uk_http2.H2_HEADERS:
                            frag = uk_http2.extract_headers_fragment(frame)
                            if frame.flags & uk_http2.FLAG_END_HEADERS:
                                hdrs = h2_hpack.decode_block(frag)
                                with self.conn_cond:
                                    self.received_h2_headers.append([(h.name, h.value) for h in hdrs])
                                    self.conn_cond.notify_all()
                            else:
                                pending_h_stream = frame.stream_id
                                pending_h_buf = bytearray(frag)
                        elif frame.frame_type == uk_http2.H2_CONTINUATION and pending_h_stream == frame.stream_id:
                            pending_h_buf += uk_http2.extract_headers_fragment(frame)
                            if frame.flags & uk_http2.FLAG_END_HEADERS:
                                hdrs = h2_hpack.decode_block(bytes(pending_h_buf))
                                with self.conn_cond:
                                    self.received_h2_headers.append([(h.name, h.value) for h in hdrs])
                                    self.conn_cond.notify_all()
                                pending_h_stream = None
                                pending_h_buf.clear()
                        elif frame.frame_type == uk_http2.H2_GOAWAY:
                            # Continue briefly for encrypted close_notify
                            conn.settimeout(0.5)
                elif self.http1_mode:
                    conn_app += pt
                    with self.conn_cond:
                        self.received_raw_bytes.append(pt)
                        self.conn_cond.notify_all()
                    if not http1_replied and b"\r\n\r\n" in conn_app:
                        http1_replied = True
                        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        conn.sendall(write_app.encrypt_record(CT_APPLICATION_DATA, resp))
                        conn.sendall(write_app.encrypt_record(CT_ALERT, b"\x01\x00"))
                        conn.settimeout(0.5)
                elif self.slow_response_chunks is not None:
                    conn_app += pt
                    with self.conn_cond:
                        self.received_raw_bytes.append(pt)
                        self.conn_cond.notify_all()
                    if not slow_replied and b"\r\n\r\n" in conn_app:
                        slow_replied = True
                        for chunk_data, delay_s in self.slow_response_chunks:
                            if self._stop_event.is_set():
                                return
                            if chunk_data:
                                conn.sendall(
                                    write_app.encrypt_record(CT_APPLICATION_DATA, chunk_data)
                                )
                            if delay_s > 0:
                                self._stop_event.wait(delay_s)
                        try:
                            conn.sendall(write_app.encrypt_record(CT_ALERT, b"\x01\x00"))
                        except OSError:
                            pass
                        conn.settimeout(0.5)
                else:
                    conn_app += pt
                    with self.conn_cond:
                        self.received_raw_bytes.append(pt)
                        self.conn_cond.notify_all()
        finally:
            if conn_app:
                with self.conn_cond:
                    self.received_app_streams.append(
                        (negotiated_alpn, bytes(conn_app), conn_close_reason)
                    )
                    self.conn_cond.notify_all()


# ---------------------------------------------------------------------------
# Self-Test (Crypto RFC/NIST vectors + Live Wire Handshakes)
# ---------------------------------------------------------------------------

def self_test() -> None:
    """Verify pure-Python crypto vectors and live UkStealthWireClient <-> MockTls13DecoyServer."""
    # 1. X25519 RFC 7748 §6.1
    alice_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pk = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_sk = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pk = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared_exp = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519_pubkey(alice_sk) == alice_pk
    assert x25519_pubkey(bob_sk) == bob_pk
    assert x25519_scalarmult(alice_sk, bob_pk) == shared_exp
    assert x25519_scalarmult(bob_sk, alice_pk) == shared_exp

    # 2. P-256 RFC 5903 ECDH + ECDSA
    d_a = 0xC88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433
    q_b = bytes.fromhex(
        "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63"
        "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab"
    )
    z_exp = bytes.fromhex("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de")
    assert ecdh_agree(P256_CURVE, d_a, q_b) == z_exp
    ec256_d, ec256_pub = ec_keygen(P256_CURVE)
    sig256 = ecdsa_sign(P256_CURVE, ec256_d, b"p256-msg")
    assert ecdsa_verify(P256_CURVE, ec256_pub, b"p256-msg", sig256)
    assert not ecdsa_verify(P256_CURVE, ec256_pub, b"p256-bad", sig256)

    # 3. P-384 ECDH + ECDSA
    d384_1, p384_1 = ec_keygen(P384_CURVE)
    d384_2, p384_2 = ec_keygen(P384_CURVE)
    assert ecdh_agree(P384_CURVE, d384_1, p384_2) == ecdh_agree(P384_CURVE, d384_2, p384_1)
    sig384 = ecdsa_sign(P384_CURVE, d384_1, b"p384-msg")
    assert ecdsa_verify(P384_CURVE, p384_1, b"p384-msg", sig384)

    # 4. Ed25519 RFC 8032 §7.1 Vector 1 + X.509 cert roundtrip
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pub_exp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ed_sig_exp = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_pubkey(ed_seed) == ed_pub_exp
    assert ed25519_sign(ed_seed, b"") == ed_sig_exp
    assert ed25519_verify(ed_pub_exp, b"", ed_sig_exp)
    c_der, c_seed, c_sha = generate_ed25519_self_signed_cert("decoy.example", san_dns=("decoy.example",))
    parsed_c = parse_x509_cert(c_der)
    assert parsed_c.sha256 == c_sha and parsed_c.subject_cn == "decoy.example"
    assert parsed_c.san_dns == ["decoy.example"]
    assert verify_x509_signature(parsed_c, parsed_c)

    # 4b. ECDSA cross-curve/digest X.509 verification (P-384 + SHA-256, P-256 + SHA-384)
    def _build_ec_x509(curve_obj: _CurveParams, priv_d: int, pub_bytes: bytes, curve_oid_der: bytes, sig_alg_der: bytes, hname: str) -> X509Cert:
        atv = b"\x06\x03\x55\x04\x03" + der_tlv(0x0C, b"ec.example")
        name_der = der_tlv(0x30, der_tlv(0x31, der_tlv(0x30, atv)))
        val_der = der_tlv(0x30, der_tlv(0x17, b"240101000000Z") + der_tlv(0x17, b"360101000000Z"))
        spki_alg = der_tlv(0x30, bytes.fromhex("06072a8648ce3d0201") + curve_oid_der)
        spki = der_tlv(0x30, spki_alg + der_tlv(0x03, b"\x00" + pub_bytes))
        tbs = der_tlv(0x30, b"\xa0\x03\x02\x01\x02" + der_int(1) + sig_alg_der + name_der + val_der + name_der + spki)
        sig = ecdsa_sign(curve_obj, priv_d, tbs, hname)
        return parse_x509_cert(der_tlv(0x30, tbs + sig_alg_der + der_tlv(0x03, b"\x00" + sig)))

    p384_sha256_cert = _build_ec_x509(
        P384_CURVE,
        d384_1,
        p384_1,
        bytes.fromhex("06052b81040022"),
        der_tlv(0x30, bytes.fromhex("06082a8648ce3d040302")),
        "sha256",
    )
    assert verify_x509_signature(p384_sha256_cert, p384_sha256_cert)
    p256_sha384_cert = _build_ec_x509(
        P256_CURVE,
        ec256_d,
        ec256_pub,
        bytes.fromhex("06082a8648ce3d030107"),
        der_tlv(0x30, bytes.fromhex("06082a8648ce3d040303")),
        "sha384",
    )
    assert verify_x509_signature(p256_sha384_cert, p256_sha384_cert)
    assert not verify_x509_signature(p384_sha256_cert, p256_sha384_cert)
    unknown_curve_issuer = X509Cert(
        **{**p384_sha256_cert.__dict__, "spki_param_oid": "1.2.3.4.5"}
    )
    assert not verify_x509_signature(p384_sha256_cert, unknown_curve_issuer)

    # 5. AES-128-GCM NIST Case 3
    aes_k = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
    aes_iv = bytes.fromhex("cafebabefacedbaddecaf888")
    aes_pt = bytes.fromhex(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    )
    aes_ct_exp = bytes.fromhex(
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
    )
    aes_tag_exp = bytes.fromhex("4d5c2af327cd64a62cf35abd2ba6fab4")
    ct, tag = aes_gcm_seal(aes_k, aes_iv, aes_pt, b"")
    assert ct == aes_ct_exp and tag == aes_tag_exp
    assert aes_gcm_open(aes_k, aes_iv, ct, tag, b"") == aes_pt

    # 6. ChaCha20-Poly1305 RFC 8439 §2.8.2
    cc_k = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    cc_n = bytes.fromhex("070000004041424344454647")
    cc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    cc_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    cc_tag_exp = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    c_ct, c_tag = chacha20_poly1305_seal(cc_k, cc_n, cc_pt, cc_aad)
    assert c_tag == cc_tag_exp
    assert chacha20_poly1305_open(cc_k, cc_n, c_ct, c_tag, cc_aad) == cc_pt

    # 7. RFC 8448 §3 HKDF-Expand-Label vector + stealth session_id roundtrip
    early = hkdf_extract("sha256", b"\x00" * 32, b"\x00" * 32)
    derived = derive_secret("sha256", early, b"derived", hashlib.sha256(b"").digest())
    assert derived.hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"

    srv_sk, srv_pk = x25519_keygen()
    sid_8 = os.urandom(8)
    built = build_stealth_client_hello(
        profile="firefox",
        sni="decoy.example",
        server_public_key=srv_pk,
        short_id=sid_8,
        unix_now=1700000000,
        include_pq=True,
    )
    parsed_ch = parse_client_hello_handshake(built.handshake_msg)
    assert parsed_ch.ext_order == [
        0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005,
        0x0022, 0x0012, 0x0033, 0x002B, 0x000D, 0x001C, 0x001B, 0xFE0D,
    ]
    assert [g for g, _ in parsed_ch.key_shares] == [0x11EC, 0x001D, 0x0017]
    assert parsed_ch.key_shares[0][1][-32:] == parsed_ch.key_shares[1][1]
    assert is_valid_x25519_grease_enc(parsed_ch.grease_ech["enc"])
    ecdhe_srv = x25519_scalarmult(srv_sk, parsed_ch.auth_x25519_pub)
    ak_srv = derive_stealth_auth_key(ecdhe_srv, parsed_ch.random[:20])
    opened = open_stealth_session_id(
        ak_srv, parsed_ch.random[20:32], parsed_ch.legacy_session_id, parsed_ch.aad_zeroed_sid
    )
    assert opened["short_id"] == sid_8 and opened["timestamp"] == 1700000000

    # 8. Live UkStealthWireClient <-> MockTls13DecoyServer (standard + HRR P-384 + cookie-only HRR + H2 + close_notify)
    with MockTls13DecoyServer(
        sh_ext_order=[0x0033, 0x002B],
        send_ccs=False,
        cipher_suite=TLS_CHACHA20_POLY1305_SHA256,
        http2_mode=True,
    ) as srv:
        pin = srv._cert_ders[0]
        pin_hex = hashlib.sha256(pin).hexdigest()
        with UkStealthWireClient(
            "127.0.0.1",
            srv.port,
            sni="localhost",
            profile="chrome",
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin_hex],
        ) as cli:
            cli.connect()
            assert cli.sh_ext_order == [0x0033, 0x002B]
            assert cli.s2c_ccs_count == 0
            assert cli.cipher_suite == TLS_CHACHA20_POLY1305_SHA256
            # Send H2 preface + SETTINGS + HEADERS
            h2_blk = uk_http2.hpack_encode_headers(
                [(":method", "GET"), (":authority", "localhost"), (":scheme", "https"), (":path", "/test")],
                huffman=True,
            )
            cli._sock.sendall(
                cli._write_cipher.encrypt_record(
                    CT_APPLICATION_DATA,
                    uk_http2.H2_PREFACE
                    + uk_http2.encode_settings_frame(uk_http2.CHROME_SETTINGS)
                    + uk_http2.encode_headers_frame(1, h2_blk)
                    + uk_http2.encode_goaway_frame(0, 0),
                )
            )
            cli.send_close_notify()
        srv.wait_for_probe(timeout=5.0)
        with srv.conn_cond:
            srv.conn_cond.wait_for(lambda: srv.close_notify_received and len(srv.received_h2_headers) == 1, timeout=5.0)
        assert srv.received_h2_headers[0][3] == (":path", "/test")
        assert len(srv.received_app_streams) == 1
        assert srv.received_app_streams[0][2] == "close_notify"

    # HRR secp384r1 + cookie-only HRR
    for hrr_cfg in ({"selected_group": GROUP_SECP384R1, "cookie": b"ck384"}, {"cookie": b"ck-only"}):
        with MockTls13DecoyServer(hrr_mode=hrr_cfg) as srv:
            pin_hex = hashlib.sha256(srv._cert_ders[0]).hexdigest()
            with UkStealthWireClient(
                "127.0.0.1",
                srv.port,
                sni="localhost",
                profile="firefox",
                verify_mode="pinned_self_signed",
                pinned_cert_sha256=[pin_hex],
            ) as cli:
                cli.connect()
                assert len(srv.received_client_hellos) == 2
                assert srv.received_client_hellos[0].random == srv.received_client_hellos[1].random
                cli.send_close_notify()
            with srv.conn_cond:
                srv.conn_cond.wait_for(lambda: srv.close_notify_received, timeout=5.0)

    # AES-256-GCM-SHA384 + initial_flight NST + post_finished NST
    with MockTls13DecoyServer(
        cipher_suite=TLS_AES_256_GCM_SHA384,
        flight_record_lens=[180, 700, 120],
        nst_mode="initial_flight",
        nst_lens=[240],
    ) as srv:
        pin_hex = hashlib.sha256(srv._cert_ders[0]).hexdigest()
        with UkStealthWireClient(
            "127.0.0.1",
            srv.port,
            sni="localhost",
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin_hex],
        ) as cli:
            cli.connect()
            assert cli.cipher_suite == TLS_AES_256_GCM_SHA384
            assert len(cli.s2c_flight_record_lens) == 3
            assert len(cli.s2c_nst_record_lens) == 1 and cli.s2c_nst_record_lens[0] == 240
            cli.send_close_notify()

    with MockTls13DecoyServer(
        nst_mode="post_finished",
        nst_delay_s=0.05,
        nst_lens=[210, 210],
    ) as srv:
        pin_hex = hashlib.sha256(srv._cert_ders[0]).hexdigest()
        with UkStealthWireClient(
            "127.0.0.1",
            srv.port,
            sni="localhost",
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin_hex],
        ) as cli:
            cli.connect()
            got = cli.drain_post_hs_nst(timeout=2.0)
            assert got == [210, 210], f"expected [210, 210] NSTs, got {got}"
            assert srv.completed_handshakes == 1
            cli.send_close_notify()

    # C2-E2E-03 regression: MockTls13DecoyServer must reject non-HS_FINISHED encrypted handshake msg
    with MockTls13DecoyServer(
        nst_mode="post_finished",
        nst_delay_s=0.01,
        nst_lens=[200],
    ) as srv:
        pin_hex = hashlib.sha256(srv._cert_ders[0]).hexdigest()
        with UkStealthWireClient(
            "127.0.0.1",
            srv.port,
            sni="localhost",
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin_hex],
        ) as cli:
            cli.connect(stop_before_client_finished=True)
            cli.send_wrong_handshake_msg(HS_CLIENT_HELLO)
            st, alerts = cli.read_until_alert_or_close(timeout=2.0)
            assert st == "ALERT" and ("encrypted", 2, 10) in alerts, (
                f"expected encrypted unexpected_message(10) on non-HS_FINISHED, got {st} {alerts}"
            )
            assert cli.s2c_nst_record_lens == [], (
                f"decoy must not emit post-Finished NSTs after non-HS_FINISHED: {cli.s2c_nst_record_lens}"
            )
        with srv.conn_cond:
            assert srv.conn_cond.wait_for(lambda: not srv._active_socks, timeout=2.0)
            assert srv.completed_handshakes == 0, (
                f"expected completed_handshakes==0 after non-HS_FINISHED, got {srv.completed_handshakes}"
            )

    # C2-E2E-04 regression: uk_decode_frame must raise UkProtocolError on <20B non-canonical varints
    # while still returning None on genuinely truncated multi-byte varints.
    assert uk_decode_frame(b"\x01\x11\x00\x00\x40", 0) is None
    assert uk_decode_frame(b"\x01\x11\x00\x00\x01\x80\x00", 0) is None
    for bad_short in (
        b"\x01\x11\x00\x00\x40\x00\x00",  # non-canonical 2B flow_id=0 (7B total < 20B)
        b"\x01\x11\x00\x00\x01\x40\x00",  # non-canonical 2B plen=0 (7B total < 20B)
        b"\x01\x12\x00\x00\x80\x00\x00\x01\x00",  # non-canonical 4B flow_id=1 (9B total < 20B)
    ):
        try:
            uk_decode_frame(bad_short, 0)
        except UkTruncatedVarintError as exc:
            raise AssertionError(
                f"non-canonical frame {bad_short.hex()} wrongly raised UkTruncatedVarintError: {exc}"
            ) from exc
        except UkProtocolError:
            pass
        else:
            raise AssertionError(
                f"uk_decode_frame failed to raise UkProtocolError for {bad_short.hex()}"
            )

    # C3-E2E-03 regression: MockTls13DecoyServer._accept_loop must survive transient accept()
    # OSErrors (ECONNABORTED / EAGAIN / EINTR) and still serve subsequent TLS 1.3 handshakes.
    class _FaultInjectingListener:
        def __init__(self, real_sock: socket.socket, errors: Sequence[OSError]) -> None:
            self._real = real_sock
            self._errors = list(errors)

        def fileno(self) -> int:
            return self._real.fileno()

        def accept(self) -> Tuple[socket.socket, Any]:
            if self._errors:
                raise self._errors.pop(0)
            return self._real.accept()

        def __getattr__(self, name: str) -> Any:
            return getattr(self._real, name)

    srv_f = MockTls13DecoyServer()
    srv_f._listener = _FaultInjectingListener(  # type: ignore[assignment]
        srv_f._listener,
        [
            ConnectionAbortedError(errno.ECONNABORTED, "aborted"),
            BlockingIOError(errno.EAGAIN, "again"),
            InterruptedError(errno.EINTR, "interrupted"),
        ],
    )
    with srv_f:
        pin_hex = hashlib.sha256(srv_f._cert_ders[0]).hexdigest()
        with UkStealthWireClient(
            "127.0.0.1",
            srv_f.port,
            sni="localhost",
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin_hex],
        ) as cli:
            cli.connect()
            cli.send_close_notify()
        assert srv_f.transient_accept_errors == 3
        assert srv_f._accept_thread is not None and srv_f._accept_thread.is_alive()
        with srv_f.conn_cond:
            assert srv_f.conn_cond.wait_for(
                lambda: srv_f.completed_handshakes == 1, timeout=2.0
            ), f"expected completed_handshakes==1, got {srv_f.completed_handshakes}"

    # C3-E2E-01 cross-check: Chrome and Firefox stealth ClientHellos both classify as "probe"
    try:
        from .uk_wire import _tls13_client_hello_probe_state
    except ImportError:  # pragma: no cover
        from uk_wire import _tls13_client_hello_probe_state
    for prof in ("chrome", "firefox"):
        built = build_stealth_client_hello(profile=prof, sni="localhost")
        assert _tls13_client_hello_probe_state(built.wire_record) == "probe", (
            f"stealth ClientHello profile={prof} failed probe classification"
        )

    # C4-E2E-01 regression: rapid start()/stop() and closed-FD _accept_loop on MockTls13DecoyServer
    thread_excs: List[Tuple[str, str, str]] = []
    orig_excepthook = threading.excepthook

    def _capture_thread_exc(args: Any) -> None:
        thread_excs.append(
            (
                getattr(args.thread, "name", "?"),
                getattr(args.exc_type, "__name__", str(args.exc_type)),
                str(args.exc_value),
            )
        )

    threading.excepthook = _capture_thread_exc
    try:
        for _ in range(30):
            d_fast = MockTls13DecoyServer()
            d_fast.start()
            d_fast.stop()
    finally:
        threading.excepthook = orig_excepthook
    assert not thread_excs, f"unhandled thread exceptions on rapid MockTls13DecoyServer start/stop: {thread_excs}"

    pre_closed = MockTls13DecoyServer()
    pre_closed._listener.close()
    pre_closed._accept_loop()  # Closed FD without _stop_event must exit cleanly
    pre_closed._stop_event.set()
    pre_closed._accept_loop()  # _stop_event set before sel.register must exit cleanly

    # C4-E2E-02 regression: sni_hang_prefixes wakes promptly on peer close (abort_all)
    # and routes any trailing bytes through _recv_wire / total_wire_bytes_received.
    with MockTls13DecoyServer(sni_hang_prefixes=("hang-",)) as hang_srv:
        hang_ch = build_stealth_client_hello(profile="chrome", sni="hang-01.example")
        extra = b"trailing-hang-bytes"
        hsock = socket.create_connection(("127.0.0.1", hang_srv.port), timeout=2.0)
        try:
            hsock.sendall(hang_ch.wire_record)
            with hang_srv.conn_cond:
                assert hang_srv.conn_cond.wait_for(
                    lambda: len(hang_srv.received_client_hellos) == 1, timeout=2.0
                )
            t_close = time.monotonic()
            hsock.sendall(extra)
            hsock.shutdown(socket.SHUT_WR)
            with hang_srv.conn_cond:
                assert hang_srv.conn_cond.wait_for(
                    lambda: not hang_srv._active_socks, timeout=2.0
                ), "sni_hang_prefixes handler did not exit promptly on peer close"
        finally:
            hsock.close()
        assert time.monotonic() - t_close < 1.0, (
            "sni_hang_prefixes handler lingered instead of waking on peer EOF"
        )
        expected_wire = len(hang_ch.wire_record) + len(extra)
        assert hang_srv.total_wire_bytes_received == expected_wire, (
            f"sni_hang_prefixes miscounted wire bytes: got {hang_srv.total_wire_bytes_received}, expected {expected_wire}"
        )


if __name__ == "__main__":
    self_test()
    print("uk_tls13 self_test ok")
