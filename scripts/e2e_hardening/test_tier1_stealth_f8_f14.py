"""Tier 1 Stealth Feature Tests (F8-F14) for Uncrowned King.

35 opaque-box E2E tests (5 per feature F8-F14):
  F8  (t1_f08_01..05): Chrome GREASE ECH & Firefox HelloFirefox_148 ClientHello parity
  F9  (t1_f09_01..05): RFC 8446 §4.1.2 HRR ClientHello2 compliance
  F10 (t1_f10_01..05): fallback.rs bidirectional idle/half-close/RST/TokenBucket & stealth-spec.md
  F11 (t1_f11_01..05): TCP_OPEN/open-ack padding, reality ca_cert_path, bare-IP SNI, WARN advisories
  F12 (t1_f12_01..05): P2 HTTP/2 Spider fidelity (SETTINGS, ACK, Huffman HPACK, GOAWAY, close_notify)
  F13 (t1_f13_01..05): PROXY xver 1/2, UDS fallback, keygen -i, metrics, safe SIGHUP [stealth]
  F14 (t1_f14_01..05): Multi-mode E2E, helm-config-check, ephemeral cert uniqueness, invariants, curl
"""

import hashlib
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from .uk_harness import (
        CertBundle,
        E2ETestCase,
        EphemeralWorkspace,
        LocalHttpServer,
        LocalTcpEchoServer,
        LocalUdpEchoServer,
        TestContext,
        UkClientProcess,
        UkServerProcess,
        allow_loopback_policy,
        assert_rejected,
        build_client_toml,
        build_server_toml,
        cert_sha256_der,
        deterministic_bytes,
        free_tcp_port,
        make_secret,
        resolve_keygen_in_flag,
        resolve_stealth_xver_key,
        run_client_handshake,
        run_config_check,
        run_keygen,
        wait_for_condition,
    )
    from .uk_http2 import (
        CHROME_PSEUDO_ORDER,
        CHROME_SETTINGS,
        CHROME_WINDOW_UPDATE,
        FIREFOX_PSEUDO_ORDER,
        FIREFOX_SETTINGS,
        FIREFOX_WINDOW_UPDATE,
        FLAG_ACK,
        H2_DATA,
        H2_GOAWAY,
        H2_HEADERS,
        H2_SETTINGS,
        H2_WINDOW_UPDATE,
        decode_stream as h2_decode_stream,
        extract_headers_fragment,
        hpack_decode_headers,
        parse_goaway_payload,
        parse_settings_payload,
        parse_window_update_payload,
    )
    from .uk_tls13 import (
        AUTH_HKDF_INFO,
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        EXT_ENCRYPTED_CLIENT_HELLO,
        EXT_SERVER_NAME,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        STEALTH_AUTH_VERSION,
        MockTls13DecoyServer,
        ParsedClientHello,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
    )
    from .uk_wire import (
        CloseKind,
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        read_until_close,
    )
except ImportError:  # pragma: no cover
    from uk_harness import (
        CertBundle,
        E2ETestCase,
        EphemeralWorkspace,
        LocalHttpServer,
        LocalTcpEchoServer,
        LocalUdpEchoServer,
        TestContext,
        UkClientProcess,
        UkServerProcess,
        allow_loopback_policy,
        assert_rejected,
        build_client_toml,
        build_server_toml,
        cert_sha256_der,
        deterministic_bytes,
        free_tcp_port,
        make_secret,
        resolve_keygen_in_flag,
        resolve_stealth_xver_key,
        run_client_handshake,
        run_config_check,
        run_keygen,
        wait_for_condition,
    )
    from uk_http2 import (
        CHROME_PSEUDO_ORDER,
        CHROME_SETTINGS,
        CHROME_WINDOW_UPDATE,
        FIREFOX_PSEUDO_ORDER,
        FIREFOX_SETTINGS,
        FIREFOX_WINDOW_UPDATE,
        FLAG_ACK,
        H2_DATA,
        H2_GOAWAY,
        H2_HEADERS,
        H2_SETTINGS,
        H2_WINDOW_UPDATE,
        decode_stream as h2_decode_stream,
        extract_headers_fragment,
        hpack_decode_headers,
        parse_goaway_payload,
        parse_settings_payload,
        parse_window_update_payload,
    )
    from uk_tls13 import (
        AUTH_HKDF_INFO,
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        EXT_ENCRYPTED_CLIENT_HELLO,
        EXT_SERVER_NAME,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        STEALTH_AUTH_VERSION,
        MockTls13DecoyServer,
        ParsedClientHello,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
    )
    from uk_wire import (
        CloseKind,
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        read_until_close,
    )


# ---------------------------------------------------------------------------
# Local Helpers
# ---------------------------------------------------------------------------

def _is_grease(val: int) -> bool:
    return (val >> 8) == (val & 0xFF) and (val & 0x0F) == 0x0A


def _provision_stealth_server(
    ctx: TestContext,
    ws: EphemeralWorkspace,
    *,
    mode: str = "reality",
    fallback_dest: str,
    server_names: Optional[Sequence[str]] = ("localhost",),
    stealth_extra: Optional[Dict[str, Any]] = None,
    limits: Optional[Dict[str, Any]] = None,
    cert_bundle: Optional[CertBundle] = None,
    key_prefix: str = "stealth",
    wait_ready: bool = True,
    fallback_ca_cert_path: Optional[Any] = None,
) -> Tuple[UkServerProcess, int, int, str, List[Dict[str, Any]], Optional[CertBundle]]:
    key_path = ws.path / f"{key_prefix}.key"
    rc, out, err, kd = run_keygen(ctx.server_bin, ["--out-key", str(key_path)])
    assert rc == 0, f"keygen failed: {out}\n{err}"
    server_pub = str(kd["server_public_key"])
    creds = [
        {
            "key_id": "k1",
            "secret": make_secret(),
            "short_id": str(kd["short_id"]),
        }
    ]
    certs = cert_bundle
    cert_path = None
    tls_key_path = None
    if mode in ("own_cert", "pinned_self_signed"):
        if certs is None:
            certs = ws.generate_certs(prefix=f"{key_prefix}_tls")
        cert_path = certs.cert
        tls_key_path = certs.key

    srv_port = free_tcp_port("127.0.0.1")
    obs_port = free_tcp_port("127.0.0.1")
    pol_path = ws.write_secret("policy.toml", allow_loopback_policy())

    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "private_key_path": str(key_path),
        "fallback_dest": fallback_dest,
    }
    if server_names is not None:
        stealth_cfg["server_names"] = list(server_names)
    if fallback_ca_cert_path is not None:
        stealth_cfg["fallback_ca_cert_path"] = str(fallback_ca_cert_path)
    if stealth_extra:
        stealth_cfg.update(stealth_extra)

    srv_toml = build_server_toml(
        listen=f"127.0.0.1:{srv_port}",
        observability_listen=f"127.0.0.1:{obs_port}",
        cert_path=cert_path,
        key_path=tls_key_path,
        policy_path=pol_path,
        credentials=creds,
        limits=limits,
        stealth=stealth_cfg,
    )
    cfg_path = ws.write_secret("server.toml", srv_toml)
    srv = ws.enter(UkServerProcess(ctx.server_bin, cfg_path, f"127.0.0.1:{obs_port}"))
    if wait_ready:
        srv.wait_ready(timeout=15.0)
    return srv, srv_port, obs_port, server_pub, creds, certs


def _capture_client_hellos(
    ctx: TestContext,
    ws: EphemeralWorkspace,
    *,
    profile: str,
    count: int,
    hrr_mode: Optional[Dict[str, Any]] = None,
) -> Tuple[List[ParsedClientHello], MockTls13DecoyServer, WireRecorderProxy]:
    certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
    decoy = ws.enter(
        MockTls13DecoyServer(
            hrr_mode=hrr_mode,
            http2_mode=True,
            server_cert=certs.cert,
            server_key=certs.key,
        )
    )
    proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy.port))
    cli_cfg = ws.write_secret(
        f"client_{profile}.toml",
        build_client_toml(
            server_addr=proxy.addr,
            server_name="localhost",
            ca_cert_path=certs.ca_cert,
            key_id="k1",
            secret=make_secret(),
            stealth={
                "mode": "reality",
                "fingerprint": profile,
                "server_public_key": "09" + "00" * 31,
                "short_id": "0011223344556677",
            },
        ),
    )
    for _ in range(count):
        run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
    expected_chs = count * (2 if hrr_mode is not None else 1)
    with decoy.conn_cond:
        ok = decoy.conn_cond.wait_for(
            lambda: len(decoy.received_client_hellos) >= expected_chs, timeout=5.0
        )
        assert ok, (
            f"expected {expected_chs} ClientHellos, got {len(decoy.received_client_hellos)}"
        )
        return list(decoy.received_client_hellos), decoy, proxy


def _run_spider_capture(
    ctx: TestContext,
    ws: EphemeralWorkspace,
    *,
    profile: str,
    spider_path: str = "/portal/status",
) -> MockTls13DecoyServer:
    certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
    decoy = ws.enter(
        MockTls13DecoyServer(
            http2_mode=True,
            server_cert=certs.cert,
            server_key=certs.key,
        )
    )
    cli_cfg = ws.write_secret(
        f"spider_{profile}.toml",
        build_client_toml(
            server_addr=decoy.addr,
            server_name="localhost",
            ca_cert_path=certs.ca_cert,
            key_id="k1",
            secret=make_secret(),
            stealth={
                "mode": "reality",
                "fingerprint": profile,
                "server_public_key": "09" + "00" * 31,
                "short_id": "0011223344556677",
                "spider_path": spider_path,
            },
        ),
    )
    run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
    with decoy.conn_cond:
        ok = decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)
        assert ok, "timed out waiting for Spider close_notify"
    return decoy


# ---------------------------------------------------------------------------
# Feature F8: Chrome GREASE ECH & Firefox HelloFirefox_148 Parity (t1_f08_01..05)
# ---------------------------------------------------------------------------

def t1_f08_01_chrome_grease_ech_aead_0001_only(ctx: TestContext) -> None:
    """Across 8 Chrome ClientHellos, 0xfe0d uses kdf=1, aead=1, and valid payload_len."""
    with ctx.workspace("t1_f08_01") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="chrome", count=8)
        assert len(chs) == 8
        for idx, ch in enumerate(chs):
            assert ch.grease_ech is not None, f"sample {idx}: missing 0xfe0d GREASE ECH"
            assert ch.grease_ech["client_hello_type"] == 0x00
            assert ch.grease_ech["kdf_id"] == 0x0001
            assert ch.grease_ech["aead_id"] == 0x0001, (
                f"sample {idx}: expected Chrome aead_id=0x0001, got 0x{ch.grease_ech['aead_id']:04x}"
            )
            assert ch.grease_ech["payload_len"] in {144, 176, 208, 240}
            assert 0x0807 not in ch.signature_algorithms
            assert ch.alpn == [b"h2", b"http/1.1"]


def t1_f08_02_chrome_grease_ech_valid_x25519_enc(ctx: TestContext) -> None:
    """Across 8 Chrome ClientHellos, 0xfe0d enc is valid distinct 32B X25519 pubkey."""
    with ctx.workspace("t1_f08_02") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="chrome", count=8)
        encs = []
        for idx, ch in enumerate(chs):
            assert ch.grease_ech is not None
            enc = ch.grease_ech["enc"]
            assert is_valid_x25519_grease_enc(enc), (
                f"sample {idx}: invalid X25519 GREASE ECH enc (len={len(enc)}, msb={enc[31] & 0x80 if len(enc) == 32 else -1})"
            )
            encs.append(enc)
        assert len(set(encs)) == 8, "expected distinct ephemeral GREASE ECH enc per connection"


def t1_f08_03_firefox_148_exact_extension_order_and_set(ctx: TestContext) -> None:
    """Firefox ClientHello emits exact 15-extension order [0x0000..0xfe0d] without GREASE/0x0023/0x002d."""
    expected_order = [
        0x0000, 0x0017, 0xFF01, 0x000A, 0x000B,
        0x0010, 0x0005, 0x0022, 0x0012, 0x0033,
        0x002B, 0x000D, 0x001C, 0x001B, 0xFE0D,
    ]
    with ctx.workspace("t1_f08_03") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="firefox", count=5)
        assert len(chs) == 5
        for idx, ch in enumerate(chs):
            assert ch.ext_order == expected_order, (
                f"sample {idx}: expected Firefox 15-ext order {[hex(x) for x in expected_order]}, "
                f"got {[hex(x) for x in ch.ext_order]}"
            )
            assert 0x0023 not in ch.ext_order
            assert 0x002D not in ch.ext_order
            all_vals = (
                ch.cipher_suites
                + ch.ext_order
                + ch.supported_groups
                + ch.supported_versions
                + [g for g, _ in ch.key_shares]
            )
            assert not any(_is_grease(v) for v in all_vals), (
                f"sample {idx}: unexpected GREASE codepoint in Firefox ClientHello"
            )


def t1_f08_04_firefox_148_reuses_x25519_and_3_key_shares(ctx: TestContext) -> None:
    """Firefox key_share has [0x11ec(1216B), 0x001d(32B), 0x0017(65B)] and reuses X25519 pubkey."""
    with ctx.workspace("t1_f08_04") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="firefox", count=2)
        for ch in chs:
            assert [g for g, _ in ch.key_shares] == [0x11EC, 0x001D, 0x0017], (
                f"unexpected Firefox key_share groups: {[hex(g) for g, _ in ch.key_shares]}"
            )
            pq_pub, x_pub, p256_pub = (k for _, k in ch.key_shares)
            assert len(pq_pub) == 1216 and len(x_pub) == 32 and len(p256_pub) == 65
            assert p256_pub[0] == 0x04
            assert pq_pub[-32:] == x_pub, "Firefox hybrid X25519MLKEM768 must reuse X25519 pubkey"


def t1_f08_05_firefox_148_groups_rsl_dc_sct_compress_ech(ctx: TestContext) -> None:
    """Firefox supported_groups, record_size_limit=0x4001, 0x0022, 0x0012, 0x001b, and 0xfe0d."""
    with ctx.workspace("t1_f08_05") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="firefox", count=1)
        ch = chs[0]
        assert ch.supported_groups == [0x11EC, 0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]
        assert ch.record_size_limit == 0x4001
        assert ch.delegated_credentials is not None and len(ch.delegated_credentials) > 0
        assert ch.has_sct is True
        assert ch.compress_certificate == [0x0001, 0x0002, 0x0003], (
            f"expected Firefox [zlib, brotli, zstd] compress_certificate, got {ch.compress_certificate}"
        )
        assert ch.grease_ech is not None
        assert ch.grease_ech["kdf_id"] == 0x0001
        assert ch.grease_ech["aead_id"] in (0x0001, 0x0003)
        assert ch.grease_ech["payload_len"] == 239
        assert is_valid_x25519_grease_enc(ch.grease_ech["enc"])


def t1_f08_06_chrome_155_trust_anchors_and_mldsa_sig_algs(ctx: TestContext) -> None:
    """Chrome 155 ClientHello emits 0x000d (GREASE + MLDSA44/65/87 + 8 classical) and 0xca34 (28 trust anchors)."""
    with ctx.workspace("t1_f08_06") as ws:
        chs, _, _ = _capture_client_hellos(ctx, ws, profile="chrome", count=4)
        assert len(chs) == 4
        sig_greases = set()
        for idx, ch in enumerate(chs):
            assert len(ch.ext_order) == 19, f"sample {idx}: expected 19 Chrome 155 extensions, got {len(ch.ext_order)}"
            assert 0xCA34 in ch.ext_order, f"sample {idx}: missing 0xca34 trust_anchors extension"
            assert len(ch.signature_algorithms) == 12, (
                f"sample {idx}: expected 12 sig_algs, got {ch.signature_algorithms}"
            )
            assert _is_grease(ch.signature_algorithms[0]), (
                f"sample {idx}: expected leading GREASE sig_alg, got 0x{ch.signature_algorithms[0]:04x}"
            )
            sig_greases.add(ch.signature_algorithms[0])
            assert ch.signature_algorithms[1:4] == [0x0904, 0x0905, 0x0906], (
                f"sample {idx}: expected MLDSA44/65/87, got {[hex(x) for x in ch.signature_algorithms[1:4]]}"
            )
            assert ch.signature_algorithms[4:] == [
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601
            ]
            assert 0x0807 not in ch.signature_algorithms

            ta_body = dict(ch.extensions)[0xCA34]
            assert len(ta_body) == 186, f"expected 186B 0xca34 extension body, got {len(ta_body)}"
            list_len = struct.unpack(">H", ta_body[:2])[0]
            assert list_len == 184
            off = 2
            ta_ids: List[bytes] = []
            while off < len(ta_body):
                id_len = ta_body[off]
                off += 1
                assert id_len > 0 and off + id_len <= len(ta_body)
                ta_ids.append(ta_body[off : off + id_len])
                off += id_len
            assert off == len(ta_body)
            assert len(ta_ids) == 28, f"expected 28 Chrome 155 trust anchors, got {len(ta_ids)}"
            assert ta_ids[0] == bytes.fromhex("82df130201")
            assert ta_ids[-1] == bytes.fromhex("d679090f")
        assert len(sig_greases) >= 2, f"expected randomized GREASE sig_alg slot, got {sig_greases}"


# ---------------------------------------------------------------------------
# Feature F9: RFC 8446 §4.1.2 HRR ClientHello2 Compliance (t1_f09_01..05)
# ---------------------------------------------------------------------------

def t1_f09_01_hrr_secp256r1_preserves_ch1_random_and_extensions(ctx: TestContext) -> None:
    """Chrome HRR (secp256r1) preserves CH1.random, session_id, suites, and non-KS extensions."""
    with ctx.workspace("t1_f09_01") as ws:
        chs, decoy, _ = _capture_client_hellos(
            ctx, ws, profile="chrome", count=1, hrr_mode={"selected_group": GROUP_SECP256R1}
        )
        assert len(chs) == 2
        ch1, ch2 = chs
        assert ch2.random == ch1.random
        assert ch2.legacy_session_id == ch1.legacy_session_id
        assert ch2.cipher_suites == ch1.cipher_suites
        assert ch2.compression_methods == ch1.compression_methods
        ch1_non_ks = [(t, d) for t, d in ch1.extensions if t != 0x0033]
        ch2_non_ks = [(t, d) for t, d in ch2.extensions if t != 0x0033]
        assert ch2_non_ks == ch1_non_ks
        assert [g for g, _ in ch2.key_shares] == [GROUP_SECP256R1]
        assert len(ch2.key_shares[0][1]) == 65
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)


def t1_f09_02_hrr_secp384r1_chrome_and_firefox(ctx: TestContext) -> None:
    """Both Chrome and Firefox complete HRR for secp384r1 (97B 0x04||X||Y) and Spider."""
    for profile in ("chrome", "firefox"):
        with ctx.workspace(f"t1_f09_02_{profile}") as ws:
            chs, decoy, _ = _capture_client_hellos(
                ctx, ws, profile=profile, count=1, hrr_mode={"selected_group": GROUP_SECP384R1}
            )
            assert len(chs) == 2
            ch1, ch2 = chs
            assert ch2.random == ch1.random
            assert [g for g, _ in ch2.key_shares] == [GROUP_SECP384R1]
            pub = ch2.key_shares[0][1]
            assert len(pub) == 97 and pub[0] == 0x04
            with decoy.conn_cond:
                assert decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)
                assert len(decoy.received_h2_headers) >= 1


def t1_f09_03_hrr_cookie_only_keeps_ch1_key_share(ctx: TestContext) -> None:
    """Cookie-only HRR echoes 0x002c without mutating CH1 key_share and completes handshake."""
    cookie = b"uk-hrr-cookie-123"
    with ctx.workspace("t1_f09_03") as ws:
        chs, decoy, _ = _capture_client_hellos(
            ctx, ws, profile="chrome", count=1, hrr_mode={"cookie": cookie}
        )
        assert len(chs) == 2
        ch1, ch2 = chs
        assert ch2.random == ch1.random
        assert ch2.cookie == cookie
        assert ch2.key_shares == ch1.key_shares
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)


def t1_f09_04_hrr_group_plus_cookie_single_ccs(ctx: TestContext) -> None:
    """HRR with secp384r1 + cookie updates both and emits exactly 1 client FAKE_CCS_RECORD."""
    cookie = b"uk-hrr-cookie-456"
    with ctx.workspace("t1_f09_04") as ws:
        chs, decoy, proxy = _capture_client_hellos(
            ctx,
            ws,
            profile="chrome",
            count=1,
            hrr_mode={"selected_group": GROUP_SECP384R1, "cookie": cookie},
        )
        assert len(chs) == 2
        ch1, ch2 = chs
        assert ch2.cookie == cookie
        assert [g for g, _ in ch2.key_shares] == [GROUP_SECP384R1]
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)
        ccs_recs = [
            r for r in proxy.records_since(0) if r[0] == "c2s" and r[1] == CT_CHANGE_CIPHER_SPEC
        ]
        assert len(ccs_recs) == 1, f"expected exactly 1 C2S CCS record across HRR, got {len(ccs_recs)}"


def t1_f09_05_hrr_preserves_signature_algorithms_and_grease_ech(ctx: TestContext) -> None:
    """Chrome CH2 omits 0x0807 from signature_algorithms and keeps CH1 GREASE/ECH bytes."""
    with ctx.workspace("t1_f09_05") as ws:
        chs, decoy, _ = _capture_client_hellos(
            ctx, ws, profile="chrome", count=1, hrr_mode={"selected_group": GROUP_SECP384R1}
        )
        assert len(chs) == 2
        ch1, ch2 = chs
        assert 0x0807 not in ch2.signature_algorithms
        assert ch2.signature_algorithms == ch1.signature_algorithms
        ext1 = dict(ch1.extensions)
        ext2 = dict(ch2.extensions)
        assert ext2[EXT_ENCRYPTED_CLIENT_HELLO] == ext1[EXT_ENCRYPTED_CLIENT_HELLO]
        assert [t for t in ch2.ext_order if _is_grease(t)] == [
            t for t in ch1.ext_order if _is_grease(t)
        ]
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)


# ---------------------------------------------------------------------------
# Feature F10: fallback.rs Fixes & docs/stealth-spec.md Sync (t1_f10_01..05)
# ---------------------------------------------------------------------------

def t1_f10_01_fallback_shared_bidirectional_idle_timer(ctx: TestContext) -> None:
    """fallback_idle_timeout_seconds=2: 4s unidirectional S2C slow stream completes 100%."""
    with ctx.workspace("t1_f10_01") as ws:
        hdr = b"HTTP/1.1 200 OK\r\nContent-Length: 3328\r\nConnection: close\r\n\r\n"
        chunks = [(hdr, 0.3)] + [(b"X" * 256, 0.3) for _ in range(13)]
        decoy = ws.enter(MockTcpProxyDecoyServer(slow_response_chunks=chunks))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_idle_timeout_seconds": 2},
        )

        sock = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
        try:
            sock.sendall(b"GET /slow HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
            res = read_until_close(sock, timeout=10.0)
            assert res.close_kind == CloseKind.FIN, f"expected clean FIN, got {res}"
            body = res.received.split(b"\r\n\r\n", 1)[1]
            assert body == b"X" * (13 * 256)
            assert res.elapsed_s >= 3.5
        finally:
            sock.close()

        # Also verify bidirectional silence drops cleanly around ~2s
        gate = threading.Event()
        idle_decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        try:
            _, srv_port2, _, _, _, _ = _provision_stealth_server(
                ctx,
                ws,
                mode="pinned_self_signed",
                fallback_dest=idle_decoy.addr,
                stealth_extra={"fallback_idle_timeout_seconds": 2},
                key_prefix="stealth_idle",
            )
            s_idle = MaskedTcpProbe.open_socket("127.0.0.1", srv_port2, timeout=3.0)
            try:
                s_idle.sendall(b"GET /quiet HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
                res_idle = read_until_close(s_idle, timeout=6.0)
                assert 1.3 <= res_idle.elapsed_s <= 3.8, (
                    f"expected ~2s bidirectional idle drop, took {res_idle.elapsed_s:.3f}s"
                )
            finally:
                s_idle.close()
        finally:
            gate.set()


def t1_f10_02_fallback_clean_half_close_fin_preserved(ctx: TestContext) -> None:
    """Client GET + SHUT_WR preserves delayed S2C response until clean FIN."""
    with ctx.workspace("t1_f10_02") as ws:
        body = b"Y" * 1024
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n" + body
        decoy = ws.enter(MockTcpProxyDecoyServer(slow_response_chunks=[(b"", 0.3), (resp, 0.0)]))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx, ws, mode="pinned_self_signed", fallback_dest=decoy.addr
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            b"GET /delayed HTTP/1.1\r\nHost: x\r\n\r\n",
            shutdown_wr=True,
            wait_for_close=True,
            timeout=5.0,
        )
        assert res.close_kind == CloseKind.FIN
        assert res.received == resp


def t1_f10_03_fallback_upstream_rst_cancels_client_immediately(ctx: TestContext) -> None:
    """fallback_idle_timeout_seconds=15: upstream RST closes client socket in <0.8s."""
    with ctx.workspace("t1_f10_03") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(rst_after_bytes=10))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            b"GET /rst-now HTTP/1.1\r\nHost: x\r\n\r\n",
            shutdown_wr=False,
            wait_for_close=True,
            timeout=5.0,
        )
        assert res.elapsed_s < 0.8, f"expected immediate cancel on upstream RST, took {res.elapsed_s:.3f}s"
        assert res.close_kind in (CloseKind.RST, CloseKind.FIN)


def t1_f10_04_fallback_low_rate_token_bucket_accurate(ctx: TestContext) -> None:
    """limit_fallback_download(after=0, bps=512, burst=256) clamps burst>=512 and throttles accurately."""
    with ctx.workspace("t1_f10_04") as ws:
        payload = deterministic_bytes(3584, seed=0x1004)
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=payload))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={
                "limit_fallback_download": {
                    "after_bytes": 0,
                    "bytes_per_sec": 512,
                    "burst_bytes": 256,
                }
            },
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            b"GET /dl HTTP/1.1\r\nHost: x\r\n\r\n",
            shutdown_wr=True,
            wait_for_close=True,
            timeout=15.0,
        )
        assert res.close_kind == CloseKind.FIN and res.received == payload
        # Burst clamped to >=512 -> remaining 3072B @ 512 B/s takes ~6.0s (no 1.6 KiB/s floor)
        assert 4.5 <= res.elapsed_s <= 10.0, (
            f"expected 3584B at 512 B/s to take ~6.0s, took {res.elapsed_s:.3f}s"
        )


def t1_f10_05_stealth_spec_md_matches_wire_auth_format(ctx: TestContext) -> None:
    """docs/stealth-spec.md §2 constants match uk_tls13 wire format and live uk-server."""
    spec_path = ctx.repo_root / "docs" / "stealth-spec.md"
    text = spec_path.read_text(encoding="utf-8")
    for token in (
        'info = "uk/stealth/v1/auth", len = 32',
        "aead_key = auth_key[..16]",
        "version[1] = 1",
        "flags[1] = 0",
        "timestamp[4]",
        "short_id[8]",
        "reserved[2] = [0x00, 0x00]",
    ):
        assert token in text, f"docs/stealth-spec.md missing synced spec token: {token!r}"
    assert AUTH_HKDF_INFO == b"uk/stealth/v1/auth"
    assert STEALTH_AUTH_VERSION == 1

    with ctx.workspace("t1_f10_05") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect()
            settings, _ = cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert settings


# ---------------------------------------------------------------------------
# Feature F11: Operational Guardrails (t1_f11_01..05)
# ---------------------------------------------------------------------------

def t1_f11_01_tcp_open_padded_when_supports_padding(ctx: TestContext) -> None:
    """TCP_OPEN TLS 0x17 record on v3 stealth session is >=90B and varies across 5 opens."""
    with ctx.workspace("t1_f11_01") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))

        socks_port = free_tcp_port("127.0.0.1")
        cli_obs = free_tcp_port("127.0.0.1")
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=proxy.addr,
                server_name="localhost",
                key_id=creds[0]["key_id"],
                secret=creds[0]["secret"],
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": srv_pub,
                    "short_id": creds[0]["short_id"],
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_cfg,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        c2s_open_lens: List[int] = []
        held_socks: List[socket.socket] = []
        try:
            for _ in range(5):
                m = proxy.mark()
                s = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo.port)
                held_socks.append(s)
                recs = proxy.wait_for_records(
                    lambda all_r: any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA for r in all_r[m:]),
                    timeout=5.0,
                )[m:]
                c2s_rec = next(r for r in recs if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA)
                c2s_open_lens.append(c2s_rec[4])
        finally:
            for s in held_socks:
                try:
                    s.close()
                except OSError:
                    pass

        assert all(w >= 90 for w in c2s_open_lens), (
            f"expected padded TCP_OPEN >=90B across all 5 opens, got {c2s_open_lens}"
        )
        assert len(set(c2s_open_lens)) >= 2, (
            f"expected randomized TCP_OPEN padding lengths, got constant {c2s_open_lens}"
        )


def t1_f11_02_empty_tcp_data_open_ack_padded(ctx: TestContext) -> None:
    """Silent TCP target emits S2C empty-TCP_DATA open-ack >=85B with variable padding."""
    with ctx.workspace("t1_f11_02") as ws:
        silent_target = ws.enter(LocalTcpEchoServer(echo=False))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))

        socks_port = free_tcp_port("127.0.0.1")
        cli_obs = free_tcp_port("127.0.0.1")
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=proxy.addr,
                server_name="localhost",
                key_id=creds[0]["key_id"],
                secret=creds[0]["secret"],
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": srv_pub,
                    "short_id": creds[0]["short_id"],
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_cfg,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        s2c_ack_lens: List[int] = []
        held_socks: List[socket.socket] = []
        try:
            for _ in range(5):
                m = proxy.mark()
                s = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", silent_target.port)
                held_socks.append(s)
                recs = proxy.wait_for_records(
                    lambda all_r: any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in all_r[m:]),
                    timeout=5.0,
                )[m:]
                s2c_rec = next(r for r in recs if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA)
                s2c_ack_lens.append(s2c_rec[4])
        finally:
            for s in held_socks:
                try:
                    s.close()
                except OSError:
                    pass

        assert all(w >= 85 for w in s2c_ack_lens), (
            f"expected padded empty TCP_DATA open-ack >=85B (not 24-27B), got {s2c_ack_lens}"
        )
        assert len(set(s2c_ack_lens)) >= 2, (
            f"expected randomized open-ack padding lengths, got constant {s2c_ack_lens}"
        )


def t1_f11_03_reality_ca_cert_path_appends_custom_ca(ctx: TestContext) -> None:
    """reality with ca_cert_path=CA_A trusts CA_A decoy for Spider; config-check enforces rules."""
    with ctx.workspace("t1_f11_03") as ws:
        ca_a = ws.generate_certs(
            prefix="ca_a", san_dns=("decoy.example",), san_ips=("127.0.0.1",), cn="decoy.example"
        )
        ca_b = ws.generate_certs(
            prefix="ca_b", san_dns=("decoy.example",), san_ips=("127.0.0.1",), cn="decoy.example"
        )
        decoy_a = ws.enter(
            MockTls13DecoyServer(http2_mode=True, server_cert=ca_a.cert, server_key=ca_a.key)
        )
        cli_cfg_a = ws.write_secret(
            "client_reality_ca_a.toml",
            build_client_toml(
                server_addr=decoy_a.addr,
                server_name="decoy.example",
                ca_cert_path=ca_a.ca_cert,
                key_id="k1",
                secret=make_secret(),
                stealth={
                    "mode": "reality",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                },
            ),
        )
        assert run_config_check(ctx.client_bin, cli_cfg_a).returncode == 0
        proc = run_client_handshake(ctx.client_bin, cli_cfg_a, timeout=10.0)
        assert proc.returncode != 0
        with decoy_a.conn_cond:
            assert decoy_a.conn_cond.wait_for(lambda: decoy_a.close_notify_received, timeout=5.0)
            assert len(decoy_a.received_h2_headers) >= 1

        # Negative contrast: own_cert with ca_cert_path=CA_A rejects CA_B-signed cert
        decoy_b = ws.enter(MockTls13DecoyServer(server_cert=ca_b.cert, server_key=ca_b.key))
        cli_cfg_own = ws.write_secret(
            "client_own_ca_a.toml",
            build_client_toml(
                server_addr=decoy_b.addr,
                server_name="decoy.example",
                ca_cert_path=ca_a.ca_cert,
                key_id="k1",
                secret=make_secret(),
                stealth={
                    "mode": "own_cert",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                    "pinned_cert_sha256": [cert_sha256_der(ca_b.cert)],
                },
            ),
        )
        proc_own = run_client_handshake(ctx.client_bin, cli_cfg_own, timeout=10.0)
        assert proc_own.returncode != 0
        with decoy_b.conn_cond:
            assert decoy_b.conn_cond.wait_for(lambda: bool(decoy_b.received_client_alerts), timeout=5.0)
            assert not decoy_b.received_h2_headers
            assert not decoy_b.received_raw_bytes


def t1_f11_04_bare_ip_probe_omits_sni_extension(ctx: TestContext) -> None:
    """fallback_dest=127.0.0.1:<port> without fallback_sni omits 0x0000 SNI extension in probe."""
    with ctx.workspace("t1_f11_04") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr, server_names=["localhost"]
        )
        decoy.wait_for_probe(timeout=10.0)
        assert len(decoy.received_client_hellos) >= 1
        probe_ch = decoy.received_client_hellos[0]
        assert EXT_SERVER_NAME not in probe_ch.ext_order
        assert probe_ch.sni is None


def _is_advisory_warn_event(
    ev: Dict[str, Any], event_name: str, keywords: Tuple[str, ...]
) -> bool:
    if str(ev.get("level", "")).upper() != "WARN":
        return False
    fields = ev.get("fields")
    ev_val = fields.get("event") if isinstance(fields, dict) else ev.get("event")
    if ev_val == event_name:
        return True
    blob = repr(ev).lower()
    return any(k in blob for k in keywords)


def t1_f11_05_startup_advisory_warnings_emitted(ctx: TestContext) -> None:
    """uk-server emits WARN advisories for empty server_names, limit_fallback_*, and bare-IP without fallback_sni."""
    with ctx.workspace("t1_f11_05") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, _, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            server_names=None,
            stealth_extra={
                "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 4096},
            },
        )

        ev_names = srv.wait_for_log_predicate(
            lambda ev: _is_advisory_warn_event(
                ev,
                "server.stealth.unrestricted_server_names",
                ("server_names", "server names"),
            ),
            timeout=5.0,
        )
        ev_limit = srv.wait_for_log_predicate(
            lambda ev: _is_advisory_warn_event(
                ev,
                "server.stealth.fallback_rate_limit_enabled",
                ("limit_fallback", "fallback rate", "fallback_limit"),
            ),
            timeout=5.0,
        )
        ev_bare_ip = srv.wait_for_log_predicate(
            lambda ev: _is_advisory_warn_event(
                ev,
                "server.stealth.bare_ip_fallback_without_sni",
                ("fallback_sni", "bare ip", "bare-ip"),
            ),
            timeout=5.0,
        )
        assert ev_names is not ev_limit and ev_names is not ev_bare_ip and ev_limit is not ev_bare_ip, (
            f"expected 3 distinct advisory WARN events, got: {ev_names!r}, {ev_limit!r}, {ev_bare_ip!r}"
        )


# ---------------------------------------------------------------------------
# Feature F12: P2 HTTP/2 Spider Fidelity (t1_f12_01..05)
# ---------------------------------------------------------------------------

def t1_f12_01_chrome_spider_h2_settings_and_pseudo_order(ctx: TestContext) -> None:
    """Chrome Spider sends H2 preface, Chrome SETTINGS, WINDOW_UPDATE(15663105), and pseudo order."""
    with ctx.workspace("t1_f12_01") as ws:
        decoy = _run_spider_capture(ctx, ws, profile="chrome", spider_path="/portal/status")
        settings_frames = [
            parse_settings_payload(f)[1]
            for f in decoy.received_h2_frames
            if f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK)
        ]
        assert settings_frames and settings_frames[0] == list(CHROME_SETTINGS), (
            f"expected Chrome SETTINGS {list(CHROME_SETTINGS)}, got {settings_frames}"
        )
        wu = [
            parse_window_update_payload(f)
            for f in decoy.received_h2_frames
            if f.frame_type == H2_WINDOW_UPDATE
        ]
        assert CHROME_WINDOW_UPDATE in wu, f"expected Chrome WINDOW_UPDATE {CHROME_WINDOW_UPDATE}, got {wu}"
        assert decoy.received_h2_headers
        hdrs = decoy.received_h2_headers[0]
        pseudos = tuple(k for k, _ in hdrs if k.startswith(":"))
        assert pseudos == CHROME_PSEUDO_ORDER
        hdr_map = dict(hdrs)
        assert hdr_map[":path"] == "/portal/status"
        assert "Chrome/155.0.0.0" in hdr_map.get("user-agent", ""), (
            f"expected Chrome/155.0.0.0 UA, got {hdr_map.get('user-agent')!r}"
        )
        assert "148" not in hdr_map.get("user-agent", "")


def t1_f12_02_firefox_spider_h2_settings_and_pseudo_order(ctx: TestContext) -> None:
    """Firefox Spider sends Firefox SETTINGS, WINDOW_UPDATE(12517377), pseudo order, Firefox/148 UA."""
    with ctx.workspace("t1_f12_02") as ws:
        decoy = _run_spider_capture(ctx, ws, profile="firefox", spider_path="/portal/status")
        settings_frames = [
            parse_settings_payload(f)[1]
            for f in decoy.received_h2_frames
            if f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK)
        ]
        assert settings_frames and settings_frames[0] == list(FIREFOX_SETTINGS), (
            f"expected Firefox SETTINGS {list(FIREFOX_SETTINGS)}, got {settings_frames}"
        )
        wu = [
            parse_window_update_payload(f)
            for f in decoy.received_h2_frames
            if f.frame_type == H2_WINDOW_UPDATE
        ]
        assert FIREFOX_WINDOW_UPDATE in wu, f"expected Firefox WINDOW_UPDATE {FIREFOX_WINDOW_UPDATE}, got {wu}"
        assert decoy.received_h2_headers
        hdrs = decoy.received_h2_headers[0]
        pseudos = tuple(k for k, _ in hdrs if k.startswith(":"))
        assert pseudos == FIREFOX_PSEUDO_ORDER
        assert "Firefox/148" in dict(hdrs).get("user-agent", "")


def t1_f12_03_spider_sends_h2_settings_ack(ctx: TestContext) -> None:
    """After decoy sends H2 SETTINGS, Spider replies with SETTINGS ACK (type=4, flags=1, len=0)."""
    with ctx.workspace("t1_f12_03") as ws:
        decoy = _run_spider_capture(ctx, ws, profile="chrome", spider_path="/portal/status")
        acks = [
            f
            for f in decoy.received_h2_frames
            if f.frame_type == H2_SETTINGS and (f.flags & FLAG_ACK) and f.stream_id == 0 and len(f.payload) == 0
        ]
        assert len(acks) >= 1, f"expected client SETTINGS ACK frame, got {decoy.received_h2_frames}"


def t1_f12_04_spider_uses_huffman_hpack_and_modern_headers(ctx: TestContext) -> None:
    """Spider HEADERS uses RFC 7541 Huffman (H=1) on :path and modern Chrome headers."""
    with ctx.workspace("t1_f12_04") as ws:
        decoy = _run_spider_capture(ctx, ws, profile="chrome", spider_path="/portal/status")
        hdr_frames = [f for f in decoy.received_h2_frames if f.frame_type == H2_HEADERS]
        assert hdr_frames
        decoded = hpack_decode_headers(extract_headers_fragment(hdr_frames[0]))
        by_name = {h.name: h for h in decoded}
        assert by_name[":path"].value == "/portal/status"
        assert by_name[":path"].value_huffman is True, (
            f"expected Huffman encoding on :path, got {by_name[':path']}"
        )
        for req_hdr in (
            "accept-encoding",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
        ):
            assert req_hdr in by_name, f"missing modern Chrome header {req_hdr!r}"
            if by_name[req_hdr].name_huffman is not None:
                assert by_name[req_hdr].name_huffman is True
            if req_hdr != "sec-ch-ua-mobile":
                assert by_name[req_hdr].value_huffman is True, (
                    f"expected Huffman value on {req_hdr!r}, got {by_name[req_hdr]}"
                )
        assert '"155"' in by_name["sec-ch-ua"].value, (
            f"expected Chrome 155 in sec-ch-ua, got {by_name['sec-ch-ua'].value!r}"
        )
        assert '"148"' not in by_name["sec-ch-ua"].value


def t1_f12_05_spider_sends_goaway_close_notify_zero_uk_bytes(ctx: TestContext) -> None:
    """Spider via uk-server sends GOAWAY(0), encrypted close_notify, and 0 UK bytes on wire."""
    with ctx.workspace("t1_f12_05") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(http2_mode=True, server_cert=certs.cert, server_key=certs.key)
        )
        _, srv_port, _, srv_pub, _, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        cli_secret = make_secret()
        cli_cfg = ws.write_secret(
            "client_wrong_sid.toml",
            build_client_toml(
                server_addr=proxy.addr,
                server_name="localhost",
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=cli_secret,
                stealth={
                    "mode": "reality",
                    "server_public_key": srv_pub,
                    "short_id": "ffffffffffffffff",
                    "spider_path": "/portal/status",
                },
            ),
        )
        proc = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert_rejected(proc, context="spider fallback client", expected_stderr="fallback")
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(
                lambda: decoy.close_notify_received and len(decoy.received_app_streams) >= 1,
                timeout=5.0,
            )
            app_streams = list(decoy.received_app_streams)
        assert len(app_streams) == 1, f"expected 1 spider app stream, got {len(app_streams)}"
        alpn, app_bytes, close_reason = app_streams[0]
        assert close_reason == "close_notify", f"expected close_notify, got {close_reason!r}"
        assert alpn == b"h2", f"expected h2 ALPN, got {alpn!r}"
        decoded = h2_decode_stream(app_bytes, expect_preface=True)
        assert decoded.preface_present is True
        assert decoded.trailing_bytes == b"", (
            f"unexpected unparsed trailing bytes after H2 spider stream ({len(decoded.trailing_bytes)}B): "
            f"{decoded.trailing_bytes[:32].hex()}"
        )
        assert all(f.frame_type != H2_DATA for f in decoded.frames), (
            f"unexpected H2 DATA frame in GET spider stream: {decoded.frames}"
        )
        assert any(err == 0 for _, err, _ in decoded.goaways), (
            f"expected GOAWAY(NO_ERROR=0), got {decoded.goaways}"
        )
        assert b"uk/1" not in app_bytes
        assert b"k1" not in app_bytes
        assert cli_secret.encode("utf-8") not in app_bytes
        assert b"uk/1" not in proxy.c2s_bytes() and b"uk/1" not in proxy.s2c_bytes()


# ---------------------------------------------------------------------------
# Feature F13: Ops Parity — PROXY xver, UDS, keygen -i, Metrics, SIGHUP (t1_f13_01..05)
# ---------------------------------------------------------------------------

def t1_f13_01_proxy_protocol_v1_tcp_fallback_and_probe(ctx: TestContext) -> None:
    """xver=1 emits valid PROXY TCP4 header on both startup probe and TCP fallback relay."""
    with ctx.workspace("t1_f13_01") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        decoy = ws.enter(MockTls13DecoyServer(xver=1))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            stealth_extra={xver_key: 1},
        )
        decoy.wait_for_probe(timeout=10.0)
        with decoy.conn_cond:
            assert len(decoy.received_proxy_headers) >= 1
            probe_hdr = decoy.received_proxy_headers[0]
            assert probe_hdr["version"] == 1 and probe_hdr["proto"] == "TCP4"

        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
        try:
            cli_local_port = int(s.getsockname()[1])
            s.sendall(b"GET /xver1 HTTP/1.1\r\nHost: x\r\n\r\n")
            s.shutdown(socket.SHUT_WR)
            res = read_until_close(s, timeout=5.0)
            assert b"200 OK" in res.received
        finally:
            s.close()

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: len(decoy.received_proxy_headers) >= 2, timeout=5.0)
            assert ok
            fb_hdr = decoy.received_proxy_headers[-1]
            assert fb_hdr["version"] == 1 and fb_hdr["proto"] == "TCP4"
            assert fb_hdr["src_ip"] == "127.0.0.1" and fb_hdr["src_port"] == cli_local_port


def t1_f13_02_proxy_protocol_v2_tcp_and_uds_fallback(ctx: TestContext) -> None:
    """xver=2 emits valid PROXY v2 header over TCP and UDS fallback_dest (raw & unix://)."""
    with ctx.workspace("t1_f13_02") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        tcp_decoy = ws.enter(MockTcpProxyDecoyServer(xver=2, ignore_tls_flight_probes=True))
        _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=tcp_decoy.addr,
            stealth_extra={xver_key: 2},
            key_prefix="tcp_x2",
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            _get_listen_port_from_toml(ws.path / "server.toml"),
            b"GET /xver2 HTTP/1.1\r\nHost: x\r\n\r\n",
            shutdown_wr=True,
            wait_for_close=True,
            timeout=5.0,
        )
        assert b"200 OK" in res.received
        hdrs = tcp_decoy.wait_for_proxy_headers(1, timeout=5.0)
        assert hdrs[-1].version == 2 and hdrs[-1].family == "TCP4" and hdrs[-1].src_addr == "127.0.0.1"

    for use_prefix in (False, True):
        with ctx.workspace(f"t1_f13_02_uds_{int(use_prefix)}") as ws_u:
            xver_key = resolve_stealth_xver_key(ctx.server_bin, ws_u.path, ctx=ctx)
            sock_path = ws_u.unix_socket_path("decoy.sock")
            uds_decoy = ws_u.enter(MockTls13DecoyServer(unix_path=sock_path, xver=2))
            fb_dest = f"unix://{sock_path}" if use_prefix else str(sock_path)
            _, srv_port_u, _, srv_pub_u, creds_u, _ = _provision_stealth_server(
                ctx,
                ws_u,
                mode="reality",
                fallback_dest=fb_dest,
                stealth_extra={xver_key: 2},
                key_prefix="uds_x2",
            )
            uds_decoy.wait_for_probe(timeout=10.0)
            with uds_decoy.conn_cond:
                assert uds_decoy.received_proxy_headers
                probe_hdr = uds_decoy.received_proxy_headers[0]
                assert (
                    probe_hdr["version"] == 2
                    and probe_hdr["cmd"] == "PROXY"
                    and probe_hdr["family"] == "UNSPEC"
                ), f"unexpected UDS startup probe PROXY v2 header: {probe_hdr}"

            s_u = MaskedTcpProbe.open_socket("127.0.0.1", srv_port_u, timeout=3.0)
            try:
                cli_u_port = int(s_u.getsockname()[1])
                s_u.sendall(b"GET /uds HTTP/1.1\r\nHost: x\r\n\r\n")
                s_u.shutdown(socket.SHUT_WR)
                fb_res = read_until_close(s_u, timeout=5.0)
                assert b"200 OK" in fb_res.received
            finally:
                s_u.close()

            with uds_decoy.conn_cond:
                ok_hdr = uds_decoy.conn_cond.wait_for(
                    lambda: any(
                        h.get("src_port") == cli_u_port for h in uds_decoy.received_proxy_headers
                    ),
                    timeout=5.0,
                )
                assert ok_hdr, (
                    f"missing UDS fallback PROXY v2 header for src_port={cli_u_port}: "
                    f"{uds_decoy.received_proxy_headers}"
                )
                fb_hdr = next(
                    h for h in reversed(uds_decoy.received_proxy_headers) if h.get("src_port") == cli_u_port
                )
                assert fb_hdr["version"] == 2 and fb_hdr["cmd"] == "PROXY" and fb_hdr["family"] == "TCP4"
                assert fb_hdr["src_ip"] == "127.0.0.1" and fb_hdr["dst_ip"] == "127.0.0.1"
                assert fb_hdr["src_port"] == cli_u_port and fb_hdr["dst_port"] == srv_port_u
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port_u,
                sni="localhost",
                server_public_key=srv_pub_u,
                short_id=creds_u[0]["short_id"],
                verify_mode="reality",
                pinned_cert_sha256=(),
            ) as cli:
                cli.connect()
                cli.uk_v3_handshake(creds_u[0]["key_id"], creds_u[0]["secret"])


def _get_listen_port_from_toml(toml_path: Path) -> int:
    m = re.search(r'^listen\s*=\s*"[^"]+:(\d+)"', toml_path.read_text(encoding="utf-8"), re.M)
    assert m is not None
    return int(m.group(1))


def t1_f13_03_keygen_derive_public_key_with_dash_i(ctx: TestContext) -> None:
    """uk-server keygen -i <hex> and -i <key_file> derive matching server_public_key cleanly."""
    with ctx.workspace("t1_f13_03") as ws:
        in_flag = resolve_keygen_in_flag(ctx.server_bin, ctx=ctx)
        key_file = ws.path / "stealth.key"
        rc, out, err, orig = run_keygen(ctx.server_bin, ["--out-key", str(key_file)])
        assert rc == 0, f"keygen failed: {out}\n{err}"
        orig_pub = str(orig["server_public_key"])
        orig_hex = key_file.read_text(encoding="utf-8").strip()
        orig_mode = key_file.stat().st_mode & 0o777

        rc_hex, out_h, err_h, d_hex = run_keygen(ctx.server_bin, [in_flag, orig_hex])
        assert rc_hex == 0, f"keygen {in_flag} <hex> failed: {out_h}\n{err_h}"
        assert d_hex["server_public_key"] == orig_pub

        rc_file, out_f, err_f, d_file = run_keygen(ctx.server_bin, [in_flag, str(key_file)])
        assert rc_file == 0, f"keygen {in_flag} <file> failed: {out_f}\n{err_f}"
        assert d_file["server_public_key"] == orig_pub
        assert key_file.read_text(encoding="utf-8").strip() == orig_hex
        assert (key_file.stat().st_mode & 0o777) == orig_mode


def t1_f13_04_stealth_metrics_fallback_bytes_active_probe_and_client_phase(ctx: TestContext) -> None:
    """Verifies active_fallbacks, fallback_bytes_total, probe_failures_total, and client fallback_detected."""
    # Part A: probe_failures_total increments when fallback_dest is unreachable
    with ctx.workspace("t1_f13_04a") as ws_a:
        dead_port = free_tcp_port("127.0.0.1")
        srv_a, _, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws_a,
            mode="reality",
            fallback_dest=f"127.0.0.1:{dead_port}",
            wait_ready=False,
        )
        srv_a.wait_ready(timeout=15.0)
        srv_a.wait_for_metric(
            "uncrowned_king_server_stealth_probe_failures_total", lambda v: v >= 1, timeout=10.0
        )
        metrics_a = srv_a.get_metrics()
        assert "# HELP uncrowned_king_server_stealth_probe_failures_total" in metrics_a
        assert "# TYPE uncrowned_king_server_stealth_probe_failures_total counter" in metrics_a

    # Part B: active_fallbacks (1 -> 0) and fallback_bytes_total (both directions)
    with ctx.workspace("t1_f13_04b") as ws_b:
        gate = threading.Event()
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nREPLY_OK"
        decoy_b = ws_b.enter(MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=reply))
        srv_b, srv_port_b, _, _, _, _ = _provision_stealth_server(
            ctx, ws_b, mode="pinned_self_signed", fallback_dest=decoy_b.addr
        )
        req = b"GET /metrics-fb HTTP/1.1\r\nHost: x\r\n\r\n"
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port_b, timeout=3.0)
        try:
            s.sendall(req)
            decoy_b.wait_for_active_conns(1, timeout=5.0)
            srv_b.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 1.0, timeout=5.0
            )
            gate.set()
            res = read_until_close(s, timeout=5.0)
            assert res.received == reply
        finally:
            s.close()

        srv_b.wait_for_metric(
            "uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 0.0, timeout=5.0
        )
        srv_b.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_bytes_total",
            lambda v: v >= len(req),
            labels={"direction": "client_to_upstream"},
            timeout=5.0,
        )
        srv_b.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_bytes_total",
            lambda v: v >= len(reply),
            labels={"direction": "upstream_to_client"},
            timeout=5.0,
        )
        metrics_b = srv_b.get_metrics()
        for mname, mtype in (
            ("uncrowned_king_server_stealth_active_fallbacks", "gauge"),
            ("uncrowned_king_server_stealth_fallback_bytes_total", "counter"),
        ):
            assert f"# HELP {mname}" in metrics_b
            assert f"# TYPE {mname} {mtype}" in metrics_b

    # Part C: client endpoint_failures_total{phase="fallback_detected"}
    with ctx.workspace("t1_f13_04c") as ws_c:
        certs = ws_c.generate_certs(san_dns=("localhost",), cn="localhost")
        decoy_c = ws_c.enter(
            MockTls13DecoyServer(http2_mode=True, server_cert=certs.cert, server_key=certs.key)
        )
        cli_obs = free_tcp_port("127.0.0.1")
        cli_socks = free_tcp_port("127.0.0.1")
        cli_cfg = ws_c.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=decoy_c.addr,
                server_name="localhost",
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=make_secret(),
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws_c.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_cfg,
                socks_listen=f"127.0.0.1:{cli_socks}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=False, timeout=10.0)
        cli.wait_for_metric(
            "uncrowned_king_client_endpoint_failures_total",
            lambda v: v >= 1,
            labels={"phase": "fallback_detected"},
            timeout=10.0,
        )
        assert cli.metric("uncrowned_king_client_endpoint_failures_total", labels={"phase": "tls"}) == 0.0


def t1_f13_05_sighup_hot_reloads_server_names_and_fallback_limits(ctx: TestContext) -> None:
    """SIGHUP atomically updates server_names and limit_fallback_* without dropping active streams."""
    with ctx.workspace("t1_f13_05") as ws:
        http_srv = ws.enter(LocalHttpServer())
        fb_payload = b"HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n" + b"Z" * 8192
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=fb_payload))
        certs = ws.generate_certs(
            san_dns=("a.example", "b.example", "localhost"),
            cn="a.example",
            prefix="stealth_tls",
        )
        srv, srv_port, obs_port, srv_pub, creds, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            server_names=["a.example"],
            cert_bundle=certs,
        )

        socks_port = free_tcp_port("127.0.0.1")
        cli_obs = free_tcp_port("127.0.0.1")
        pin_a = cert_sha256_der(certs.cert)
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                server_name="a.example",
                key_id=creds[0]["key_id"],
                secret=creds[0]["secret"],
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "pinned_self_signed",
                    "server_public_key": srv_pub,
                    "short_id": creds[0]["short_id"],
                    "pinned_cert_sha256": [pin_a],
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_cfg,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        expected = deterministic_bytes(65536)
        slow_res: Dict[str, Any] = {}

        def _slow() -> None:
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1",
                socks_port,
                "127.0.0.1",
                http_srv.port,
                "/slow?bytes=65536&chunk=4096&delay_ms=25",
                timeout=15.0,
            )
            slow_res["status"] = st
            slow_res["body"] = body

        t = threading.Thread(target=_slow, daemon=True)
        t.start()
        wait_for_condition(
            lambda: srv.metric("uncrowned_king_server_active_flows", labels={"protocol": "tcp"}) >= 1,
            timeout=5.0,
            desc="active flow",
        )

        new_toml = build_server_toml(
            listen=f"127.0.0.1:{srv_port}",
            observability_listen=f"127.0.0.1:{obs_port}",
            cert_path=certs.cert,
            key_path=certs.key,
            policy_path=ws.path / "policy.toml",
            credentials=creds,
            stealth={
                "mode": "pinned_self_signed",
                "private_key_path": str(ws.path / "stealth.key"),
                "fallback_dest": decoy.addr,
                "server_names": ["b.example"],
                "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 2048, "burst_bytes": 2048},
            },
        )
        ws.write_secret("server.toml", new_toml)
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)

        t.join(timeout=12.0)
        assert not t.is_alive()
        assert slow_res.get("status") == 200 and slow_res.get("body") == expected

        # b.example now admitted
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="b.example",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),),
        ) as cli_b:
            cli_b.connect()
            cli_b.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])

        # a.example now falls back AND reloaded limit_fallback_download throttles decoy response
        fb_before = srv.metric("uncrowned_king_server_stealth_fallback_total")
        ch_a = build_stealth_client_hello(
            profile="chrome",
            sni="a.example",
            server_public_key=bytes.fromhex(srv_pub),
            short_id=bytes.fromhex(creds[0]["short_id"]),
        )
        res_fb = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            ch_a.wire_record,
            shutdown_wr=True,
            wait_for_close=True,
            timeout=15.0,
        )
        assert res_fb.close_kind == CloseKind.FIN, f"expected clean FIN fallback, got {res_fb}"
        assert res_fb.received == fb_payload, (
            f"expected full {len(fb_payload)}B fallback payload, got {len(res_fb.received)}B"
        )
        assert res_fb.elapsed_s >= 2.0, (
            f"expected post-SIGHUP limit_fallback_download (2048 B/s) to throttle {len(fb_payload)}B, "
            f"took {res_fb.elapsed_s:.3f}s"
        )
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_total", lambda v: v >= fb_before + 1, timeout=5.0
        )


# ---------------------------------------------------------------------------
# Feature F14: Invariants & CI Gates (t1_f14_01..05)
# ---------------------------------------------------------------------------

def t1_f14_01_all_three_stealth_modes_end_to_end_http_and_udp(ctx: TestContext) -> None:
    """own_cert, pinned_self_signed, and reality each relay HTTP GET/POST + UDP echo cleanly."""
    for mode in ("own_cert", "pinned_self_signed", "reality"):
        with ctx.workspace(f"t1_f14_01_{mode}") as ws:
            http_srv = ws.enter(LocalHttpServer())
            udp_srv = ws.enter(LocalUdpEchoServer())
            decoy_ca = None
            if mode == "own_cert":
                decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
                decoy = ws.enter(
                    MockTls13DecoyServer(
                        server_cert=decoy_certs.cert,
                        server_key=decoy_certs.key,
                        ca_cert=decoy_certs.ca_cert,
                    )
                )
                decoy_ca = decoy_certs.ca_cert
            else:
                decoy = ws.enter(MockTls13DecoyServer())
            _, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
                ctx,
                ws,
                mode=mode,
                fallback_dest=decoy.addr,
                fallback_ca_cert_path=decoy_ca,
            )
            if mode == "reality":
                decoy.wait_for_probe(timeout=10.0)

            socks_port = free_tcp_port("127.0.0.1")
            cli_obs = free_tcp_port("127.0.0.1")
            stealth_cli: Dict[str, Any] = {
                "mode": mode,
                "server_public_key": srv_pub,
                "short_id": creds[0]["short_id"],
            }
            if mode in ("own_cert", "pinned_self_signed") and certs is not None:
                stealth_cli["pinned_cert_sha256"] = [cert_sha256_der(certs.cert)]
            ca_path = certs.ca_cert if mode == "own_cert" and certs is not None else None

            cli_cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"127.0.0.1:{srv_port}",
                    server_name="localhost",
                    ca_cert_path=ca_path,
                    key_id=creds[0]["key_id"],
                    secret=creds[0]["secret"],
                    observability_listen=f"127.0.0.1:{cli_obs}",
                    stealth=stealth_cli,
                    extra={"keep_health_session": True},
                ),
            )
            cli = ws.enter(
                UkClientProcess(
                    ctx.client_bin,
                    cli_cfg,
                    socks_listen=f"127.0.0.1:{socks_port}",
                    observability_listen=f"127.0.0.1:{cli_obs}",
                )
            )
            cli.wait_ready(require_session=True, timeout=15.0)

            st_g, _, body_g = Socks5Client.socks5_http_get(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/bytes/4096"
            )
            assert st_g == 200 and body_g == deterministic_bytes(4096)

            post_data = deterministic_bytes(2048, seed=0x1401)
            st_p, _, body_p = Socks5Client.socks5_http_post(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/sha256", post_data
            )
            assert st_p == 200 and body_p.decode("ascii") == hashlib.sha256(post_data).hexdigest()

            udp_pkts = [b"udp-alpha", b"udp-beta-" * 40]
            udp_rx = Socks5Client.socks5_udp_exchange(
                "127.0.0.1", socks_port, "127.0.0.1", udp_srv.port, udp_pkts
            )
            assert udp_rx == udp_pkts


def t1_f14_02_helm_config_check_with_new_stealth_fields(ctx: TestContext) -> None:
    """./scripts/helm-config-check.sh passes against compiled uk-server and uk-client."""
    script = ctx.repo_root / "scripts" / "helm-config-check.sh"
    assert script.is_file(), f"missing {script}"
    proc = subprocess.run(
        [str(script), str(ctx.bin_dir)],
        cwd=str(ctx.repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60.0,
        check=False,
    )
    assert proc.returncode == 0, (
        f"helm-config-check.sh failed (rc={proc.returncode}):\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )


def t1_f14_03_per_connection_ephemeral_cert_and_key_uniqueness(ctx: TestContext) -> None:
    """Two consecutive reality handshakes produce distinct ephemeral Ed25519 pubkeys and serials."""
    with ctx.workspace("t1_f14_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)

        certs_seen = []
        for _ in range(2):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                sni="localhost",
                server_public_key=srv_pub,
                short_id=creds[0]["short_id"],
                verify_mode="reality",
                pinned_cert_sha256=(),
            ) as cli:
                cli.connect()
                assert cli.server_certs
                certs_seen.append(cli.server_certs[0])

        c1, c2 = certs_seen
        assert c1.spki_pub_bytes != c2.spki_pub_bytes, "ephemeral reality pubkey was reused"
        assert c1.serial != c2.serial, "ephemeral reality certificate serial was reused"


def t1_f14_04_workspace_safety_and_legacy_archive_invariants(ctx: TestContext) -> None:
    """archive/legacy-mask/ exists, is excluded from Cargo.toml members, and unsafe_code=forbid holds."""
    assert (ctx.repo_root / "archive" / "legacy-mask" / "uk-mask").is_dir()
    cargo_text = (ctx.repo_root / "Cargo.toml").read_text(encoding="utf-8")
    assert re.search(r'^\s*unsafe_code\s*=\s*"forbid"', cargo_text, re.M), (
        "Cargo.toml missing workspace lint unsafe_code = \"forbid\""
    )
    exclude_m = re.search(r"^\s*exclude\s*=\s*\[(.*?)\]", cargo_text, re.M | re.S)
    assert exclude_m and "archive/legacy-mask/uk-mask" in exclude_m.group(1), (
        "Cargo.toml must exclude archive/legacy-mask/uk-mask"
    )
    members_m = re.search(r"^\s*members\s*=\s*\[(.*?)\]", cargo_text, re.M | re.S)
    assert members_m and "uk-mask" not in members_m.group(1), (
        "Cargo.toml members must not include legacy uk-mask"
    )


def t1_f14_05_interop_curl_script_passes(ctx: TestContext) -> None:
    """curl --socks5-hostname (RFC 1929 auth) + direct HTTPS fallback probe pass across stealth modes."""
    curl_bin = shutil.which("curl")
    assert curl_bin is not None, "curl binary not found on PATH"

    for mode in ("reality", "pinned_self_signed", "own_cert"):
        with ctx.workspace(f"t1_f14_05_{mode}") as ws:
            http_srv = ws.enter(LocalHttpServer())
            decoy_certs = ws.generate_certs(
                prefix="decoy",
                san_dns=("localhost", "decoy.example"),
                san_ips=("127.0.0.1",),
                cn="decoy.example",
            )
            decoy = ws.enter(
                MockTls13DecoyServer(
                    alpn=b"http/1.1",
                    http1_mode=True,
                    server_cert=decoy_certs.cert,
                    server_key=decoy_certs.key,
                    ca_cert=decoy_certs.ca_cert,
                )
            )
            _, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
                ctx,
                ws,
                mode=mode,
                fallback_dest=decoy.addr,
                server_names=["localhost", "decoy.example"],
                fallback_ca_cert_path=decoy_certs.ca_cert if mode == "own_cert" else None,
            )
            if mode == "reality":
                decoy.wait_for_probe(timeout=10.0)

            socks_port = free_tcp_port("127.0.0.1")
            cli_obs = free_tcp_port("127.0.0.1")
            stealth_cli: Dict[str, Any] = {
                "mode": mode,
                "server_public_key": srv_pub,
                "short_id": creds[0]["short_id"],
            }
            if mode in ("own_cert", "pinned_self_signed") and certs is not None:
                stealth_cli["pinned_cert_sha256"] = [cert_sha256_der(certs.cert)]
            ca_path = certs.ca_cert if mode == "own_cert" and certs is not None else None

            cli_cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"127.0.0.1:{srv_port}",
                    server_name="localhost",
                    ca_cert_path=ca_path,
                    key_id=creds[0]["key_id"],
                    secret=creds[0]["secret"],
                    observability_listen=f"127.0.0.1:{cli_obs}",
                    stealth=stealth_cli,
                    socks_auth={"username": "u1", "password": "p1"},
                    extra={"keep_health_session": True},
                ),
            )
            cli = ws.enter(
                UkClientProcess(
                    ctx.client_bin,
                    cli_cfg,
                    socks_listen=f"127.0.0.1:{socks_port}",
                    observability_listen=f"127.0.0.1:{cli_obs}",
                )
            )
            cli.wait_ready(require_session=True, timeout=15.0)

            proc = subprocess.run(
                [
                    curl_bin,
                    "-fsS",
                    "--max-time",
                    "15",
                    "--socks5-hostname",
                    f"127.0.0.1:{socks_port}",
                    "--proxy-user",
                    "u1:p1",
                    f"http://127.0.0.1:{http_srv.port}/bytes/2048",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20.0,
                check=False,
            )
            assert proc.returncode == 0, (
                f"curl SOCKS5 failed in {mode}: rc={proc.returncode}, stderr={proc.stderr!r}"
            )
            assert proc.stdout == deterministic_bytes(2048)

            # Direct HTTPS curl fallback probe to decoy via uk-server
            fb_proc = subprocess.run(
                [
                    curl_bin,
                    "-fsS",
                    "--max-time",
                    "15",
                    "--http1.1",
                    "--cacert",
                    str(decoy_certs.ca_cert),
                    "--resolve",
                    f"decoy.example:{srv_port}:127.0.0.1",
                    f"https://decoy.example:{srv_port}/",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=20.0,
                check=False,
            )
            assert fb_proc.returncode == 0 and fb_proc.stdout == b"ok", (
                f"curl HTTPS fallback failed in {mode}: rc={fb_proc.returncode}, "
                f"out={fb_proc.stdout!r}, err={fb_proc.stderr!r}"
            )

    if os.environ.get("UK_E2E_RUN_INTEROP_SCRIPT") == "1":
        script = ctx.repo_root / "scripts" / "interop-curl.sh"
        assert script.is_file(), f"missing {script}"
        iproc = subprocess.run(
            [str(script)],
            cwd=str(ctx.repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180.0,
            check=False,
        )
        assert iproc.returncode == 0, (
            f"interop-curl.sh failed (rc={iproc.returncode}):\nstdout:\n{iproc.stdout}\nstderr:\n{iproc.stderr}"
        )


def t1_f14_06_k8s_client_manifest_optional_ca_crt_in_reality(ctx: TestContext) -> None:
    """uncrowned-king-client.yaml guards optional ca.crt in stage-config and passes config-check in reality mode without ca.crt."""
    manifest = (ctx.repo_root / "deploy" / "kubernetes" / "uncrowned-king-client.yaml").read_text(
        encoding="utf-8"
    )
    assert "relay_buffer_size = 16364" in manifest, (
        "uncrowned-king-client.yaml must sync relay_buffer_size = 16364"
    )
    assert "if [ -f /staging/secret/ca.crt ]; then" in manifest, (
        "stage-config initContainer must guard optional /staging/secret/ca.crt"
    )
    m_block = re.search(
        r"if \[ -f /staging/secret/ca\.crt \]; then(.*?)fi",
        manifest,
        re.S,
    )
    assert m_block is not None
    assert "cp /staging/secret/ca.crt /etc/uncrowned-king/ca.crt" in m_block.group(1)
    assert "chmod 0600 /etc/uncrowned-king/ca.crt" in m_block.group(1)

    with ctx.workspace("t1_f14_06") as ws:
        key_path = ws.path / "stealth.key"
        rc_kg, out_kg, err_kg, parsed_kg = run_keygen(ctx.server_bin, ["--out-key", str(key_path)])
        assert rc_kg == 0, f"keygen failed: {out_kg!r} {err_kg!r}"
        srv_pub = str(parsed_kg["server_public_key"])
        sid = str(parsed_kg["short_id"])
        # Extract client.toml template from ConfigMap and configure reality without ca_cert_path/ca.crt
        cm_match = re.search(r"  client\.toml: \|\n((?:    .*\n)+)", manifest)
        assert cm_match is not None, "could not extract client.toml from manifest"
        raw_toml = "\n".join(
            line[4:] if line.startswith("    ") else line
            for line in cm_match.group(1).splitlines()
        )
        reality_toml = "\n".join(
            line for line in raw_toml.splitlines() if not line.strip().startswith("ca_cert_path")
        )
        reality_toml = reality_toml.replace("__POD_IP__", "127.0.0.1")
        reality_toml += (
            f'\nkey_id = "k8s-client"\nsecret = "{make_secret()}"\n'
            f'[stealth]\nmode = "reality"\nfingerprint = "chrome"\n'
            f'server_public_key = "{srv_pub}"\nshort_id = "{sid}"\nspider_path = "/"\n'
        )
        reality_cfg = ws.write_secret("client-reality.toml", reality_toml)
        rc_ok = run_config_check(ctx.client_bin, reality_cfg)
        assert rc_ok.returncode == 0, (
            f"uk-client config-check failed in reality without ca.crt: {rc_ok.stderr}"
        )

        # Non-stealth without ca_cert_path must remain fail-closed
        non_stealth_toml = "\n".join(
            line for line in raw_toml.splitlines() if not line.strip().startswith("ca_cert_path")
        )
        non_stealth_toml = non_stealth_toml.replace("__POD_IP__", "127.0.0.1")
        non_stealth_toml += f'\nkey_id = "k8s-client"\nsecret = "{make_secret()}"\n'
        bad_cfg = ws.write_secret("client-non-stealth.toml", non_stealth_toml)
        rc_bad = run_config_check(ctx.client_bin, bad_cfg)
        assert_rejected(
            rc_bad,
            context="non-stealth client without ca_cert_path",
            expected_stderr="ca_cert_path",
        )


# ---------------------------------------------------------------------------
# Test Discovery
# ---------------------------------------------------------------------------

def collect_tests(ctx: TestContext) -> List[E2ETestCase]:
    del ctx
    specs: List[Tuple[str, Any]] = [
        ("F8", t1_f08_01_chrome_grease_ech_aead_0001_only),
        ("F8", t1_f08_02_chrome_grease_ech_valid_x25519_enc),
        ("F8", t1_f08_03_firefox_148_exact_extension_order_and_set),
        ("F8", t1_f08_04_firefox_148_reuses_x25519_and_3_key_shares),
        ("F8", t1_f08_05_firefox_148_groups_rsl_dc_sct_compress_ech),
        ("F8", t1_f08_06_chrome_155_trust_anchors_and_mldsa_sig_algs),
        ("F9", t1_f09_01_hrr_secp256r1_preserves_ch1_random_and_extensions),
        ("F9", t1_f09_02_hrr_secp384r1_chrome_and_firefox),
        ("F9", t1_f09_03_hrr_cookie_only_keeps_ch1_key_share),
        ("F9", t1_f09_04_hrr_group_plus_cookie_single_ccs),
        ("F9", t1_f09_05_hrr_preserves_signature_algorithms_and_grease_ech),
        ("F10", t1_f10_01_fallback_shared_bidirectional_idle_timer),
        ("F10", t1_f10_02_fallback_clean_half_close_fin_preserved),
        ("F10", t1_f10_03_fallback_upstream_rst_cancels_client_immediately),
        ("F10", t1_f10_04_fallback_low_rate_token_bucket_accurate),
        ("F10", t1_f10_05_stealth_spec_md_matches_wire_auth_format),
        ("F11", t1_f11_01_tcp_open_padded_when_supports_padding),
        ("F11", t1_f11_02_empty_tcp_data_open_ack_padded),
        ("F11", t1_f11_03_reality_ca_cert_path_appends_custom_ca),
        ("F11", t1_f11_04_bare_ip_probe_omits_sni_extension),
        ("F11", t1_f11_05_startup_advisory_warnings_emitted),
        ("F12", t1_f12_01_chrome_spider_h2_settings_and_pseudo_order),
        ("F12", t1_f12_02_firefox_spider_h2_settings_and_pseudo_order),
        ("F12", t1_f12_03_spider_sends_h2_settings_ack),
        ("F12", t1_f12_04_spider_uses_huffman_hpack_and_modern_headers),
        ("F12", t1_f12_05_spider_sends_goaway_close_notify_zero_uk_bytes),
        ("F13", t1_f13_01_proxy_protocol_v1_tcp_fallback_and_probe),
        ("F13", t1_f13_02_proxy_protocol_v2_tcp_and_uds_fallback),
        ("F13", t1_f13_03_keygen_derive_public_key_with_dash_i),
        ("F13", t1_f13_04_stealth_metrics_fallback_bytes_active_probe_and_client_phase),
        ("F13", t1_f13_05_sighup_hot_reloads_server_names_and_fallback_limits),
        ("F14", t1_f14_01_all_three_stealth_modes_end_to_end_http_and_udp),
        ("F14", t1_f14_02_helm_config_check_with_new_stealth_fields),
        ("F14", t1_f14_03_per_connection_ephemeral_cert_and_key_uniqueness),
        ("F14", t1_f14_04_workspace_safety_and_legacy_archive_invariants),
        ("F14", t1_f14_05_interop_curl_script_passes),
        ("F14", t1_f14_06_k8s_client_manifest_optional_ca_crt_in_reality),
    ]
    return [
        E2ETestCase(
            name=fn.__name__,
            tier=1,
            fn=fn,
            requirement=req,
            description=(fn.__doc__ or "").splitlines()[0],
        )
        for req, fn in specs
    ]
