"""Tier 2 Stealth / REALITY Boundary & Negative Tests (F8-F14).

35 opaque-box boundary, negative, and corner-case tests (5 each for F8-F14)
covering:
  F8:  Chrome GREASE ECH (aead_id=0x0001 + valid X25519 enc) & Firefox_148 ClientHello
  F9:  RFC 8446 §4.1.2 HelloRetryRequest negative/rejection boundaries
  F10: fallback.rs RST cancellation, idle_timeout=0, TokenBucket, auth bounds
  F11: Operational guardrails (SupportsPadding=0, reality CA append, bare-IP SNI, warnings)
  F12: P2 HTTP/2 & HTTP/1.1 Spider boundary handling & zero UK leakage
  F13: Ops parity (xver bounds, UDS fallback, keygen -i, immutable SIGHUP, FallbackDetected)
  F14: Architectural invariants (stealth+QUIC, short_id/0644, key_id binding, SSRF, bind)
"""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from uk_harness import (
    CertBundle,
    E2ETestCase,
    EphemeralWorkspace,
    LocalHttpServer,
    LocalTcpEchoServer,
    TestContext,
    UkClientProcess,
    UkServerProcess,
    allow_loopback_policy,
    assert_rejected,
    build_client_toml,
    build_server_toml,
    cert_sha256_der,
    discover_loopback_sources,
    format_host_port,
    free_tcp_port,
    http_get,
    make_secret,
    resolve_keygen_in_flag,
    resolve_stealth_xver_key,
    run_client_handshake,
    run_config_check,
    run_keygen,
    wait_for_condition,
)
from uk_http2 import (
    FLAG_ACK,
    H2_DATA,
    H2_GOAWAY,
    H2_SETTINGS,
    decode_stream as h2_decode_stream,
)
from uk_tls13 import (
    FT_TCP_DATA,
    GROUP_SECP521R1,
    GROUP_SECP384R1,
    GROUP_X25519,
    MockTls13DecoyServer,
    StealthAuthError,
    UkProtocolError,
    UkStealthWireClient,
    is_valid_x25519_grease_enc,
)
from uk_wire import (
    CloseKind,
    MaskedTcpProbe,
    MockTcpProxyDecoyServer,
    Socks5Client,
    Socks5Error,
    WireRecorderProxy,
    read_until_close,
)


FIREFOX_148_EXT_ORDER: List[int] = [
    0x0000,
    0x0017,
    0xFF01,
    0x000A,
    0x000B,
    0x0010,
    0x0005,
    0x0022,
    0x0012,
    0x0033,
    0x002B,
    0x000D,
    0x001C,
    0x001B,
    0xFE0D,
]


# ---------------------------------------------------------------------------
# Local Helpers
# ---------------------------------------------------------------------------

def _is_grease_u16(val: int) -> bool:
    return (val & 0x0F0F) == 0x0A0A and (val >> 8) == (val & 0xFF)


def _close_all(sockets: Sequence[Optional[socket.socket]]) -> None:
    for s in sockets:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def _provision_stealth_key(
    ws: EphemeralWorkspace, server_bin: Path, filename: str = "stealth.key"
) -> Tuple[Path, str, str]:
    key_path = ws.path / filename
    rc, stdout, stderr, parsed = run_keygen(server_bin, ["--out-key", str(key_path)])
    assert rc == 0, f"keygen failed (rc={rc}): stdout={stdout!r}, stderr={stderr!r}"
    pub = str(parsed["server_public_key"])
    sid = str(parsed["short_id"])
    assert len(pub) == 64 and len(sid) == 16, f"unexpected keygen output: {parsed}"
    return key_path, pub, sid


def _setup_stealth_server(
    ws: EphemeralWorkspace,
    ctx: TestContext,
    *,
    mode: str = "reality",
    fallback_dest: str,
    fallback_sni: Optional[str] = None,
    credentials: Optional[List[Dict[str, Any]]] = None,
    limits: Optional[Dict[str, Any]] = None,
    stealth_extra: Optional[Dict[str, Any]] = None,
    listen_host: str = "127.0.0.1",
    policy_ports: Optional[List[int]] = None,
    extra_policy_rules: Sequence[Dict[str, Any]] = (),
    wait_ready: bool = True,
) -> Tuple[UkServerProcess, int, int, str, List[Dict[str, Any]], Optional[CertBundle], Path, Path]:
    key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
    if credentials is None:
        credentials = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]
    certs: Optional[CertBundle] = None
    if mode in ("own_cert", "pinned_self_signed"):
        certs = ws.generate_certs(san_dns=("localhost",), san_ips=("127.0.0.1", "::1"))

    tcp_port = free_tcp_port(listen_host)
    obs_port = free_tcp_port("127.0.0.1")
    pol_path = ws.write_secret(
        "policy.toml",
        allow_loopback_policy(ports=policy_ports, extra_rules=extra_policy_rules),
    )

    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "private_key_path": str(key_path),
        "fallback_dest": fallback_dest,
    }
    if mode == "own_cert":
        stealth_cfg["server_names"] = ["localhost"]
    if fallback_sni is not None:
        stealth_cfg["fallback_sni"] = fallback_sni
    if stealth_extra:
        stealth_cfg.update(stealth_extra)

    srv_cfg = ws.write_secret(
        "server.toml",
        build_server_toml(
            listen=format_host_port(listen_host, tcp_port),
            observability_listen=f"127.0.0.1:{obs_port}",
            cert_path=certs.cert if certs is not None else None,
            key_path=certs.key if certs is not None else None,
            policy_path=pol_path,
            credentials=credentials,
            limits=limits,
            stealth=stealth_cfg,
        ),
    )
    srv = ws.enter(UkServerProcess(ctx.server_bin, srv_cfg, f"127.0.0.1:{obs_port}"))
    if wait_ready:
        srv.wait_ready(timeout=12.0)
    return srv, tcp_port, obs_port, pub, credentials, certs, key_path, pol_path


def _json_events_snapshot(proc: UkServerProcess) -> List[Dict[str, Any]]:
    with proc._cond:
        return list(proc.json_events)


# ---------------------------------------------------------------------------
# F8: Chrome GREASE ECH & Firefox_148 ClientHello Boundaries (5 tests)
# ---------------------------------------------------------------------------

def t2_f08_01_chrome_clienthello_never_emits_ech_aead_0002_or_0003(ctx: TestContext) -> None:
    """Across 20 Chrome ClientHellos, GREASE ECH always uses aead_id=0x0001 and valid distinct X25519 enc."""
    with ctx.workspace("t2_f08_01") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=secret,
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "fingerprint": "chrome",
                    },
                ),
            )

            def _one(_idx: int) -> None:
                cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
                assert cp.returncode != 0  # FallbackDetected against decoy

            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(_one, i) for i in range(20)]
                for f in futs:
                    f.result(timeout=20.0)

            assert len(decoy.received_client_hellos) == 20, (
                f"expected 20 Chrome ClientHellos, got {len(decoy.received_client_hellos)}"
            )
            encs = set()
            for idx, ch in enumerate(decoy.received_client_hellos):
                ech = ch.grease_ech
                assert ech is not None, f"sample #{idx} missing 0xfe0d GREASE ECH"
                assert ech["client_hello_type"] == 0x00
                assert ech["kdf_id"] == 0x0001
                assert ech["aead_id"] == 0x0001, (
                    f"sample #{idx} emitted forbidden ECH aead_id=0x{ech['aead_id']:04x}"
                )
                assert len(ech["enc"]) == 32 and is_valid_x25519_grease_enc(ech["enc"]), (
                    f"sample #{idx} invalid X25519 GREASE ECH enc"
                )
                assert ech["payload_len"] in (144, 176, 208, 240), (
                    f"sample #{idx} unexpected ECH payload_len={ech['payload_len']}"
                )
                encs.add(ech["enc"])
            assert len(encs) == 20, f"expected 20 distinct ECH enc keys, got {len(encs)}"


def t2_f08_02_firefox_clienthello_never_emits_grease_or_ticket_or_psk(ctx: TestContext) -> None:
    """Across 5 Firefox ClientHellos, exact 15-ext order holds with zero GREASE, 0x0023, or 0x002d."""
    with ctx.workspace("t2_f08_02") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=secret,
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "fingerprint": "firefox",
                    },
                ),
            )
            for _ in range(5):
                run_client_handshake(ctx.client_bin, cfg, timeout=10.0)

            assert len(decoy.received_client_hellos) == 5
            for idx, ch in enumerate(decoy.received_client_hellos):
                assert 0x0023 not in ch.ext_order, f"#{idx} emitted session_ticket 0x0023"
                assert 0x002D not in ch.ext_order, f"#{idx} emitted psk_key_exchange_modes 0x002d"
                for group_name, vals in (
                    ("cipher_suites", ch.cipher_suites),
                    ("ext_order", ch.ext_order),
                    ("supported_groups", ch.supported_groups),
                    ("supported_versions", ch.supported_versions),
                    ("key_shares", [g for g, _ in ch.key_shares]),
                ):
                    grease = [hex(v) for v in vals if _is_grease_u16(v)]
                    assert not grease, f"#{idx} Firefox emitted GREASE in {group_name}: {grease}"
                assert ch.ext_order == FIREFOX_148_EXT_ORDER, (
                    f"#{idx} ext_order mismatch: {[hex(e) for e in ch.ext_order]}"
                )


def t2_f08_03_firefox_omits_sni_when_bare_ip_or_empty(ctx: TestContext) -> None:
    """Firefox ClientHello with bare IPv4 (127.0.0.1) or IPv6 (::1) server_name omits 0x0000 SNI."""
    sources = discover_loopback_sources(("::1", "127.0.0.1"))
    assert "::1" in sources and "127.0.0.1" in sources
    with ctx.workspace("t2_f08_03") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), san_ips=("127.0.0.1", "::1"))
        pin = cert_sha256_der(certs.cert, colon=True)
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        expected_14_exts = [e for e in FIREFOX_148_EXT_ORDER if e != 0x0000]
        for host, sname in (("127.0.0.1", "127.0.0.1"), ("::1", "::1")):
            with MockTls13DecoyServer(
                host=host,
                server_cert=certs.cert,
                server_key=certs.key,
                alpn=b"h2",
                http2_mode=False,
            ) as decoy:
                cfg = ws.write_secret(
                    f"cli_{host.replace(':', '_')}.toml",
                    build_client_toml(
                        server_addr=f"tls://{decoy.addr}",
                        key_id="k1",
                        secret=secret,
                        server_name=sname,
                        stealth={
                            "mode": "pinned_self_signed",
                            "server_public_key": pub,
                            "short_id": sid,
                            "fingerprint": "firefox",
                            "pinned_cert_sha256": [pin],
                        },
                    ),
                )
                run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
                assert len(decoy.received_client_hellos) >= 1
                ch = decoy.received_client_hellos[0]
                assert 0x0000 not in ch.ext_order and ch.sni is None, (
                    f"Firefox ClientHello for bare IP {sname!r} must omit 0x0000 SNI, "
                    f"got sni={ch.sni!r}, exts={[hex(e) for e in ch.ext_order]}"
                )
                assert ch.ext_order == expected_14_exts, (
                    f"expected 14-ext Firefox order without SNI, got {[hex(e) for e in ch.ext_order]}"
                )


def t2_f08_04_tampered_clienthello_extension_breaks_aad_falls_back(ctx: TestContext) -> None:
    """Flipping 1 bit in a ClientHello extension breaks full-CH AAD and falls back cleanly."""
    with ctx.workspace("t2_f08_04") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"DECOY_FALLBACK_OK"))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws, ctx, mode="pinned_self_signed", fallback_dest=decoy.addr
        )
        assert certs is not None

        def _flip_ext_bit(chunk: bytes, total_c2s: int) -> bytes:
            if total_c2s == 0 and len(chunk) > 20:
                mut = bytearray(chunk)
                mut[-10] ^= 0x01
                return bytes(mut)
            return chunk

        proxy = ws.enter(
            WireRecorderProxy("127.0.0.1", srv_port, on_c2s_chunk=_flip_ext_bit)
        )
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"tls://{proxy.addr}",
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "pinned_self_signed",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "fingerprint": "chrome",
                    "pinned_cert_sha256": [cert_sha256_der(certs.cert)],
                },
            ),
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        cp = run_client_handshake(ctx.client_bin, cli_cfg, timeout=8.0)
        assert cp.returncode != 0
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_fallback_total",
                lambda v: v >= 1,
                timeout=4.0,
            )
            >= 1
        )
        assert len(decoy.wait_for_payloads(payload_mark + 1, timeout=4.0)) >= payload_mark + 1
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 0


def t2_f08_05_invalid_fingerprint_config_rejected(ctx: TestContext) -> None:
    """uk-client config-check rejects unsupported fingerprint values ('safari' and '')."""
    with ctx.workspace("t2_f08_05") as ws:
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()
        for idx, fp in enumerate(("safari", "")):
            cfg = ws.write_secret(
                f"bad_fp_{idx}.toml",
                build_client_toml(
                    server_addr="tls://127.0.0.1:9443",
                    key_id="k1",
                    secret=secret,
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "fingerprint": fp,
                    },
                ),
            )
            cp = run_config_check(ctx.client_bin, cfg)
            assert_rejected(
                cp,
                context=f"fingerprint={fp!r}",
                expected_stderr="fingerprint",
            )


# ---------------------------------------------------------------------------
# F9: RFC 8446 §4.1.2 HelloRetryRequest Negative Boundaries (5 tests)
# ---------------------------------------------------------------------------

def _run_hrr_rejection_case(
    ctx: TestContext,
    name: str,
    hrr_mode: Dict[str, Any],
    expected_alert: Tuple[str, int, int],
    expected_ch_count: Optional[int] = None,
) -> None:
    with ctx.workspace(name) as ws:
        certs = ws.generate_certs(san_dns=("localhost",))
        pin = cert_sha256_der(certs.cert, colon=True)
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        with MockTls13DecoyServer(
            server_cert=certs.cert,
            server_key=certs.key,
            hrr_mode=hrr_mode,
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "pinned_self_signed",
                        "server_public_key": pub,
                        "short_id": sid,
                        "fingerprint": "chrome",
                        "pinned_cert_sha256": [pin],
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
            assert cp.returncode != 0, f"expected handshake failure for {hrr_mode}"
            decoy.wait_for_probe(timeout=5.0)
            wait_for_condition(
                lambda: expected_alert in decoy.received_client_alerts,
                timeout=4.0,
                desc=f"client alert {expected_alert}",
            )
            if expected_ch_count is not None:
                assert len(decoy.received_client_hellos) == expected_ch_count, (
                    f"expected {expected_ch_count} ClientHellos, got {len(decoy.received_client_hellos)}"
                )


def t2_f09_01_hrr_unoffered_group_rejected_illegal_parameter(ctx: TestContext) -> None:
    """Chrome rejects HRR requesting unoffered secp521r1 (0x0019) with plaintext illegal_parameter(47)."""
    _run_hrr_rejection_case(
        ctx,
        "t2_f09_01",
        {"invalid_group": GROUP_SECP521R1},
        ("plaintext", 2, 47),
    )


def t2_f09_02_hrr_already_sent_group_rejected_illegal_parameter(ctx: TestContext) -> None:
    """Client rejects HRR requesting X25519 (already offered in CH1) with illegal_parameter(47)."""
    _run_hrr_rejection_case(
        ctx,
        "t2_f09_02",
        {"selected_group": GROUP_X25519},
        ("plaintext", 2, 47),
    )


def t2_f09_03_hrr_empty_no_group_no_cookie_rejected(ctx: TestContext) -> None:
    """Client rejects empty HRR (neither key_share nor cookie) with plaintext illegal_parameter(47)."""
    _run_hrr_rejection_case(
        ctx,
        "t2_f09_03",
        {"empty_hrr": True},
        ("plaintext", 2, 47),
    )


def t2_f09_04_consecutive_second_hrr_rejected_unexpected_message(ctx: TestContext) -> None:
    """Client rejects a second consecutive HRR after CH2 with plaintext unexpected_message(10)."""
    _run_hrr_rejection_case(
        ctx,
        "t2_f09_04",
        {"selected_group": GROUP_SECP384R1, "double_hrr": True},
        ("plaintext", 2, 10),
        expected_ch_count=2,
    )


def t2_f09_05_hrr_unknown_cipher_suite_rejected(ctx: TestContext) -> None:
    """Client rejects HRR selecting an unoffered cipher suite (0x1304) with illegal_parameter(47)."""
    _run_hrr_rejection_case(
        ctx,
        "t2_f09_05",
        {"selected_group": GROUP_SECP384R1, "cipher_suite": 0x1304},
        ("plaintext", 2, 47),
    )


# ---------------------------------------------------------------------------
# F10: fallback.rs Relay & TokenBucket Fixes + Auth Edge Bounds (5 tests)
# ---------------------------------------------------------------------------

def t2_f10_01_client_rst_cancels_upstream_immediately(ctx: TestContext) -> None:
    """Client SO_LINGER=0 RST cancels upstream held fallback relay in <0.5s instead of 15s idle."""
    with ctx.workspace("t2_f10_01") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, ignore_tls_flight_probes=True))
        srv, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        decoy.wait_for_active_conns(0, timeout=2.0)
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=4.0)
        try:
            s.sendall(b"GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
            decoy.wait_for_active_conns(1, timeout=4.0)
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 1,
                timeout=4.0,
            )
            t0 = time.monotonic()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
            decoy.wait_for_active_conns(0, timeout=1.5)
            dt = time.monotonic() - t0
            assert dt < 0.5, f"upstream fallback did not cancel promptly on client RST: {dt:.3f}s"
        finally:
            gate.set()
            _close_all([s])


def t2_f10_02_fallback_idle_timeout_zero_disables_idle_drop(ctx: TestContext) -> None:
    """fallback_idle_timeout_seconds=0 keeps idle fallback open >2.6s until gate releases payload."""
    with ctx.workspace("t2_f10_02") as ws:
        gate = threading.Event()
        decoy = ws.enter(
            MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=b"ALIVE_DONE")
        )
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_idle_timeout_seconds": 0},
        )
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=6.0)
        try:
            s.sendall(b"GET /idle0 HTTP/1.1\r\nHost: x\r\n\r\n")
            decoy.wait_for_active_conns(1, timeout=4.0)
            res1 = read_until_close(s, timeout=2.6)
            assert res1.close_kind == CloseKind.TIMEOUT and res1.raw_received == b"", (
                f"idle_timeout=0 closed prematurely: {res1}"
            )
            gate.set()
            res2 = read_until_close(s, timeout=3.0)
            assert res2.close_kind == CloseKind.FIN and res2.raw_received == b"ALIVE_DONE", (
                f"expected b'ALIVE_DONE' after gate release, got {res2}"
            )
        finally:
            gate.set()
            _close_all([s])


def t2_f10_03_token_bucket_after_bytes_allowance_unthrottled(ctx: TestContext) -> None:
    """Download TokenBucket sends first 4096B after_bytes unthrottled (<0.5s), then throttles 2048B tail (>=2.2s)."""
    with ctx.workspace("t2_f10_03") as ws:
        decoy = ws.enter(
            MockTcpProxyDecoyServer(
                slow_response_chunks=[(b"B" * 4096, 0.08), (b"T" * 2048, 0.0)]
            )
        )
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={
                "limit_fallback_download": {
                    "after_bytes": 4096,
                    "bytes_per_sec": 512,
                    "burst_bytes": 512,
                }
            },
        )
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=10.0)
        try:
            t0 = time.monotonic()
            s.sendall(b"GET /tb HTTP/1.1\r\nHost: x\r\n\r\n")
            buf = bytearray()
            t_first: Optional[float] = None
            s.settimeout(10.0)
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if t_first is None and len(buf) >= 4096:
                    t_first = time.monotonic() - t0
            t_total = time.monotonic() - t0
            assert bytes(buf) == (b"B" * 4096 + b"T" * 2048), f"unexpected payload len={len(buf)}"
            assert t_first is not None and t_first < 0.5, (
                f"first 4096B after_bytes allowance was throttled: t_first={t_first:.3f}s"
            )
            assert t_total >= 2.2, (
                f"2048B tail @ 512 B/s finished too fast: t_total={t_total:.3f}s"
            )
        finally:
            _close_all([s])


def t2_f10_04_token_bucket_upload_direction_rate_limited(ctx: TestContext) -> None:
    """Upload TokenBucket throttles 5120B upload after 30B header (bytes_per_sec=1024, burst=1024 -> >=3.5s)."""
    with ctx.workspace("t2_f10_04") as ws:
        decoy = ws.enter(
            MockTcpProxyDecoyServer(
                read_idle_before_reply_s=2.0,
                response_bytes=b"OK",
                ignore_tls_flight_probes=True,
            )
        )
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={
                "limit_fallback_upload": {
                    "after_bytes": 0,
                    "bytes_per_sec": 1024,
                    "burst_bytes": 1024,
                }
            },
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=12.0)
        try:
            header = b"POST /up HTTP/1.1\r\nHost: x\r\n\r\n"
            assert len(header) == 30
            s.sendall(header)
            decoy.wait_for_active_conns(1, timeout=4.0)

            t0 = time.monotonic()
            s.sendall(b"U" * 5120)
            s.shutdown(socket.SHUT_WR)
            res = read_until_close(s, timeout=12.0)
            elapsed = time.monotonic() - t0

            assert res.raw_received == b"OK", f"got {res.raw_received!r}"
            assert elapsed >= 3.5, (
                f"upload TokenBucket did not throttle 5120B @ 1024B/s: elapsed={elapsed:.3f}s"
            )
            expected_upload = header + b"U" * 5120
            wait_for_condition(
                lambda: any(p == expected_upload for p in decoy.received_payloads[payload_mark:]),
                timeout=4.0,
                desc="5150B upload payload",
            )
        finally:
            _close_all([s])


def t2_f10_05_stealth_auth_wrong_flags_or_version_or_reserved_falls_back(ctx: TestContext) -> None:
    """Wrong auth_version=2, auth_flags=1, or auth_reserved=0x0001 in ClientHello all fail closed into fallback."""
    with ctx.workspace("t2_f10_05") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)
        before_chs = len(decoy.received_client_hellos)

        for label, kw in (
            ("version=2", {"auth_version": 2}),
            ("flags=1", {"auth_flags": 1}),
            ("reserved=0001", {"auth_reserved": b"\x00\x01"}),
        ):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                raised = False
                try:
                    cli.connect(**kw)
                except StealthAuthError:
                    raised = True
                assert raised, f"{label} unexpectedly authenticated against REALITY server"

        fb = srv.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_total",
            lambda v: v >= 3,
            timeout=4.0,
        )
        assert fb == 3, f"expected 3 fallbacks, got {fb}"
        wait_for_condition(
            lambda: len(decoy.received_client_hellos) >= before_chs + 3,
            timeout=4.0,
            desc="3 fallback ClientHellos at decoy",
        )


# ---------------------------------------------------------------------------
# F11: Operational Guardrails (5 tests)
# ---------------------------------------------------------------------------

def t2_f11_01_v3_client_with_supports_padding_0_gets_unpadded_open_ack(ctx: TestContext) -> None:
    """UK v3 client negotiating supports_padding=0 receives unpadded empty TCP_DATA open-ack (<=35B wire)."""
    with ctx.workspace("t2_f11_01") as ws:
        silent_srv = ws.enter(LocalTcpEchoServer(echo=False))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            policy_ports=[silent_srv.port],
        )
        decoy.wait_for_probe(timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(
                str(creds[0]["key_id"]),
                str(creds[0]["secret"]),
                supports_padding=0,
                pad_len=0,
            )
            frame, rec_wire_len = cli.open_tcp_flow("127.0.0.1", silent_srv.port, flow_id=1)
            assert frame.frame_type == FT_TCP_DATA and frame.payload == b""
            assert rec_wire_len <= 35, (
                f"expected unpadded open-ack <=35B when supports_padding=0, got {rec_wire_len}B"
            )


def t2_f11_02_reality_ca_cert_path_rejects_untrusted_unknown_ca(ctx: TestContext) -> None:
    """In reality mode, ca_cert_path=CA_A rejects CA_B-signed decoy with alert(2, 46) and 0 H2 bytes."""
    with ctx.workspace("t2_f11_02") as ws:
        ca_a = ws.generate_certs(prefix="ca_a", cn="localhost", san_dns=("localhost",))
        ca_b = ws.generate_certs(prefix="ca_b", cn="localhost", san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        with MockTls13DecoyServer(
            server_cert=ca_b.cert, server_key=ca_b.key, http2_mode=True
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca_a.ca_cert,
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "spider_path": "/no-spider",
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
            assert cp.returncode != 0
            wait_for_condition(
                lambda: ("encrypted", 2, 46) in decoy.received_client_alerts,
                timeout=4.0,
                desc="certificate_unknown(46) alert from reality client",
            )
            assert len(decoy.received_h2_frames) == 0
            assert len(decoy.received_raw_bytes) == 0


def t2_f11_03_bare_ipv6_fallback_dest_probe_omits_sni(ctx: TestContext) -> None:
    """Startup probe to bare IPv6 fallback_dest=[::1]:port without fallback_sni omits 0x0000 SNI."""
    sources = discover_loopback_sources(("::1",))
    assert "::1" in sources, f"need ::1 loopback, got {sources}"
    with ctx.workspace("t2_f11_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer(host="::1"))
        _setup_stealth_server(ws, ctx, mode="reality", fallback_dest=decoy.addr)
        decoy.wait_for_probe(timeout=8.0)
        assert len(decoy.received_client_hellos) >= 1
        ch = decoy.received_client_hellos[0]
        assert 0x0000 not in ch.ext_order and ch.sni is None, (
            f"bare IPv6 probe unexpectedly sent SNI={ch.sni!r}"
        )


def t2_f11_04_explicit_fallback_sni_overrides_bare_ip_probe(ctx: TestContext) -> None:
    """Explicit fallback_sni sends SNI on bare-IP probe and emits zero bare-IP fallback_sni WARN."""
    with ctx.workspace("t2_f11_04") as ws:
        decoy = ws.enter(MockTls13DecoyServer(host="127.0.0.1"))
        srv, _, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            fallback_sni="decoy.example",
            stealth_extra={"server_names": ["decoy.example"]},
        )
        decoy.wait_for_probe(timeout=8.0)
        assert len(decoy.received_client_hellos) >= 1
        assert decoy.received_client_hellos[0].sni == "decoy.example"

        warns = [
            ev
            for ev in _json_events_snapshot(srv)
            if str(ev.get("level", "")).upper() == "WARN"
        ]
        bare_ip_warns = [
            ev
            for ev in warns
            if "fallback_sni" in str(ev).lower() or "bare" in str(ev).lower()
        ]
        assert not bare_ip_warns, f"unexpected bare-IP WARN with explicit fallback_sni: {bare_ip_warns}"


def t2_f11_05_non_empty_server_names_and_no_limits_suppresses_warnings(ctx: TestContext) -> None:
    """Non-empty server_names + explicit fallback_sni + no limit_fallback_* emits 0 advisory WARNs (only non_443)."""
    with ctx.workspace("t2_f11_05") as ws:
        decoy = ws.enter(MockTls13DecoyServer(host="127.0.0.1"))
        srv, _, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            fallback_sni="decoy.example",
            stealth_extra={"server_names": ["decoy.example"]},
        )
        decoy.wait_for_probe(timeout=8.0)
        warns = [
            ev
            for ev in _json_events_snapshot(srv)
            if str(ev.get("level", "")).upper() == "WARN"
        ]
        for ev in warns:
            ev_str = str(ev).lower()
            assert "server_names" not in ev_str, f"unexpected server_names WARN: {ev}"
            assert "limit_fallback" not in ev_str, f"unexpected limit_fallback WARN: {ev}"
            assert "fallback_sni" not in ev_str and "bare" not in ev_str, (
                f"unexpected bare-IP WARN: {ev}"
            )


# ---------------------------------------------------------------------------
# F12: P2 HTTP/2 & HTTP/1.1 Spider Fidelity Boundaries (5 tests)
# ---------------------------------------------------------------------------

def t2_f12_01_spider_http11_alpn_fallback_clean(ctx: TestContext) -> None:
    """Decoy negotiating ALPN http/1.1 receives clean GET <spider_path> HTTP/1.1 + close_notify, 0 UK bytes."""
    with ctx.workspace("t2_f12_01") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"http/1.1", http1_mode=True
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "spider_path": "/portal/h1",
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
            assert cp.returncode != 0
            wait_for_condition(
                lambda: decoy.close_notify_received and len(decoy.received_raw_bytes) >= 1,
                timeout=4.0,
                desc="HTTP/1.1 spider request + close_notify",
            )
            raw = b"".join(decoy.received_raw_bytes)
            assert raw.startswith(b"GET /portal/h1 HTTP/1.1\r\n"), f"got {raw[:80]!r}"
            assert b"uk/1" not in raw and b"k1" not in raw


def t2_f12_02_spider_handles_server_settings_plus_window_update_before_headers(ctx: TestContext) -> None:
    """HTTP/2 Spider replies with SETTINGS ACK, sends GOAWAY, and closes with encrypted close_notify."""
    with ctx.workspace("t2_f12_02") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
        ) as decoy:
            cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "spider_path": "/portal/h2",
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
            assert cp.returncode != 0
            wait_for_condition(
                lambda: decoy.close_notify_received,
                timeout=4.0,
                desc="HTTP/2 spider close_notify",
            )
            tuples = [(f.frame_type, f.flags, f.stream_id) for f in decoy.received_h2_frames]
            assert (H2_SETTINGS, FLAG_ACK, 0) in tuples, f"missing SETTINGS ACK: {tuples}"
            assert any(ft == H2_GOAWAY for ft, _, _ in tuples), f"missing GOAWAY: {tuples}"


def t2_f12_03_spider_handles_decoy_early_close_or_silent_timeout(ctx: TestContext) -> None:
    """HTTP/2 Spider handles both early TCP close after SETTINGS and silent non-responding server cleanly (<3s)."""
    with ctx.workspace("t2_f12_03") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        # Case A: Early close via WireRecorderProxy as soon as decoy receives first H2 frame
        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
        ) as decoy_a:
            proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy_a.port))
            stop_watch = threading.Event()

            def _closer() -> None:
                with decoy_a.conn_cond:
                    decoy_a.conn_cond.wait_for(
                        lambda: len(decoy_a.received_h2_frames) >= 1 or stop_watch.is_set(),
                        timeout=5.0,
                    )
                if not stop_watch.is_set():
                    proxy.close_all(rst=False)

            watcher = threading.Thread(target=_closer, daemon=True)
            watcher.start()
            try:
                cfg_a = ws.write_secret(
                    "cli_a.toml",
                    build_client_toml(
                        server_addr=f"tls://{proxy.addr}",
                        ca_cert_path=ca.ca_cert,
                        key_id="k1",
                        secret=secret,
                        stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                    ),
                )
                t0 = time.monotonic()
                cp_a = run_client_handshake(ctx.client_bin, cfg_a, timeout=8.0)
                dt_a = time.monotonic() - t0
            finally:
                stop_watch.set()
                watcher.join(timeout=3.0)
            assert cp_a.returncode != 0 and dt_a < 3.0, (
                f"early-close Spider took {dt_a:.3f}s (rc={cp_a.returncode})"
            )
            combined_a = (cp_a.stdout + cp_a.stderr).lower()
            assert "fallback" in combined_a, f"expected fallback signal in logs: {combined_a}"

        # Case B: Silent H2 server (http2_mode=False -> never answers Spider)
        with MockTls13DecoyServer(
            server_cert=ca.cert,
            server_key=ca.key,
            alpn=b"h2",
            http2_mode=False,
            read_timeout=2.0,
        ) as decoy_b:
            cfg_b = ws.write_secret(
                "cli_b.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy_b.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=secret,
                    stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                ),
            )
            t0 = time.monotonic()
            cp_b = run_client_handshake(ctx.client_bin, cfg_b, timeout=8.0)
            dt_b = time.monotonic() - t0
            assert cp_b.returncode != 0 and dt_b < 3.0, (
                f"silent Spider hung or exceeded 3s budget: {dt_b:.3f}s"
            )
            combined_b = (cp_b.stdout + cp_b.stderr).lower()
            assert "fallback" in combined_b, f"expected fallback signal in logs: {combined_b}"


def t2_f12_04_spider_path_validation_rejects_malformed_paths(ctx: TestContext) -> None:
    """config-check rejects malformed spider_path values and accepts exact 256B '/' + 'a'*255."""
    with ctx.workspace("t2_f12_04") as ws:
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()
        for idx, bad_path in enumerate(("no-slash", "/" + "a" * 256, "/bad\r\npath", "/bad space")):
            cfg = ws.write_secret(
                f"bad_sp_{idx}.toml",
                build_client_toml(
                    server_addr="tls://127.0.0.1:9443",
                    key_id="k1",
                    secret=secret,
                    stealth={
                        "mode": "reality",
                        "server_public_key": pub,
                        "short_id": sid,
                        "spider_path": bad_path,
                    },
                ),
            )
            assert_rejected(
                run_config_check(ctx.client_bin, cfg),
                context=f"spider_path={bad_path!r}",
                expected_stderr="spider_path",
            )

        ok_cfg = ws.write_secret(
            "ok_sp.toml",
            build_client_toml(
                server_addr="tls://127.0.0.1:9443",
                key_id="k1",
                secret=secret,
                stealth={
                    "mode": "reality",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/" + "a" * 255,
                },
            ),
        )
        cp_ok = run_config_check(ctx.client_bin, ok_cfg)
        assert cp_ok.returncode == 0, f"256B spider_path rejected: {cp_ok.stderr}"


def t2_f12_05_spider_never_leaks_uk_alpn_or_auth_bytes(ctx: TestContext) -> None:
    """Both Chrome and Firefox Spiders emit zero uk/1 ALPN, zero key_id, and zero secret bytes."""
    with ctx.workspace("t2_f12_05") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        leak_kid = "unique_leak_kid"
        leak_secret = "unique_leak_secret_" + make_secret()

        for fp in ("chrome", "firefox"):
            with MockTls13DecoyServer(
                server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
            ) as decoy:
                proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy.port))
                cfg = ws.write_secret(
                    f"cli_{fp}.toml",
                    build_client_toml(
                        server_addr=f"tls://{proxy.addr}",
                        ca_cert_path=ca.ca_cert,
                        key_id=leak_kid,
                        secret=leak_secret,
                        stealth={
                            "mode": "reality",
                            "server_public_key": pub,
                            "short_id": sid,
                            "fingerprint": fp,
                            "spider_path": "/portal/clean",
                        },
                    ),
                )
                cp = run_client_handshake(ctx.client_bin, cfg, timeout=10.0)
                assert_rejected(cp, context=f"{fp} spider fallback handshake", expected_stderr="fallback")
                wait_for_condition(
                    lambda: (
                        decoy.close_notify_received
                        and len(decoy.received_h2_headers) >= 1
                        and len(decoy.received_app_streams) >= 1
                    ),
                    timeout=4.0,
                    desc=f"{fp} spider headers + app stream + close_notify",
                )
                ch = decoy.received_client_hellos[0]
                assert ch.alpn == [b"h2", b"http/1.1"] and b"uk/1" not in ch.alpn
                with decoy.conn_cond:
                    app_streams = list(decoy.received_app_streams)
                assert len(app_streams) == 1, f"expected 1 spider app stream, got {len(app_streams)}"
                alpn, app_bytes, close_reason = app_streams[0]
                assert close_reason == "close_notify", f"expected close_notify, got {close_reason!r}"
                assert alpn == b"h2", f"expected h2 ALPN, got {alpn!r}"
                decoded = h2_decode_stream(app_bytes, expect_preface=True)
                assert decoded.preface_present is True
                assert decoded.trailing_bytes == b"", (
                    f"{fp} spider had {len(decoded.trailing_bytes)}B unparsed trailing bytes: "
                    f"{decoded.trailing_bytes[:32].hex()}"
                )
                assert all(f.frame_type != H2_DATA for f in decoded.frames), (
                    f"unexpected H2 DATA frame in {fp} spider stream: {decoded.frames}"
                )
                assert any(err == 0 for _, err, _ in decoded.goaways), (
                    f"expected GOAWAY(0) in {fp} spider stream, got {decoded.goaways}"
                )
                assert leak_kid.encode() not in app_bytes
                assert leak_secret.encode() not in app_bytes
                assert b"uk/1" not in app_bytes
                for hdr_list in decoy.received_h2_headers:
                    flat = repr(hdr_list)
                    assert leak_kid not in flat and leak_secret not in flat and "uk/1" not in flat
                hdr_map = dict(decoy.received_h2_headers[0])
                if fp == "chrome":
                    assert "Chrome/155.0.0.0" in hdr_map.get("user-agent", "")
                    assert "148" not in hdr_map.get("user-agent", "")
                    assert '"155"' in hdr_map.get("sec-ch-ua", "")
                    assert '"148"' not in hdr_map.get("sec-ch-ua", "")
                else:
                    assert "Firefox/148.0" in hdr_map.get("user-agent", "")
                for f in decoy.received_h2_frames:
                    assert leak_kid.encode() not in f.payload
                    assert leak_secret.encode() not in f.payload
                    assert b"uk/1" not in f.payload
                recs = proxy.records_since(0)
                assert recs and all(r[1] in (0x14, 0x16, 0x17) for r in recs)


# ---------------------------------------------------------------------------
# F13: Ops Parity — PROXY xver, UDS, keygen -i, SIGHUP, FallbackDetected (5 tests)
# ---------------------------------------------------------------------------

def t2_f13_01_invalid_xver_greater_than_2_rejected(ctx: TestContext) -> None:
    """config-check rejects xver=3 and xver=255 while accepting boundary values 0, 1, 2."""
    with ctx.workspace("t2_f13_01") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx)
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        creds = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]

        for bad_val in (3, 255):
            cfg = ws.write_secret(
                f"bad_xver_{bad_val}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": "127.0.0.1:443",
                        xver_key: bad_val,
                    },
                ),
            )
            assert_rejected(
                run_config_check(ctx.server_bin, cfg),
                context=f"{xver_key}={bad_val}",
                expected_stderr="xver",
            )

        for ok_val in (0, 1, 2):
            cfg = ws.write_secret(
                f"ok_xver_{ok_val}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": "127.0.0.1:443",
                        xver_key: ok_val,
                    },
                ),
            )
            cp = run_config_check(ctx.server_bin, cfg)
            assert cp.returncode == 0, f"{xver_key}={ok_val} rejected: {cp.stderr}"


def t2_f13_02_uds_nonexistent_socket_and_invalid_path_handled(ctx: TestContext) -> None:
    """Invalid UDS fallback_dest paths fail config-check; valid nonexistent UDS keeps server healthy."""
    with ctx.workspace("t2_f13_02") as ws:
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        creds = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]
        for idx, bad_dest in enumerate(
            ("relative.sock", "unix:", "unix://", "/tmp/bad\nsock", "")
        ):
            cfg = ws.write_secret(
                f"bad_uds_{idx}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": bad_dest,
                    },
                ),
            )
            assert_rejected(
                run_config_check(ctx.server_bin, cfg),
                context=f"invalid fallback_dest={bad_dest!r}",
                expected_stderr="fallback_dest",
            )

        missing_sock = ws.unix_socket_path("missing.sock")
        srv, srv_port, obs_port, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=str(missing_sock),
            stealth_extra={"fallback_connect_timeout_seconds": 1},
        )
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_probe_failures_total",
                lambda v: v >= 1,
                timeout=6.0,
            )
            >= 1
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res.close_kind in (CloseKind.FIN, CloseKind.RST)
        st, body = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st == 200 and "ready" in body


def t2_f13_03_keygen_dash_i_rejects_bad_hex_and_missing_file(ctx: TestContext) -> None:
    """uk-server keygen -i rejects malformed hex and missing file paths, and matches valid hex/file."""
    with ctx.workspace("t2_f13_03") as ws:
        in_flag = resolve_keygen_in_flag(ctx.server_bin, ctx)
        key_path, expected_pub, _ = _provision_stealth_key(ws, ctx.server_bin)
        key_hex = key_path.read_text(encoding="utf-8").strip()

        for bad in ("deadbeef", "z" * 64, str(ws.path / "missing.key")):
            rc, _, stderr, _ = run_keygen(ctx.server_bin, [in_flag, bad])
            assert rc != 0 and stderr.strip() != "", (
                f"keygen {in_flag} {bad!r} should fail with stderr, got rc={rc}, stderr={stderr!r}"
            )

        rc_f, _, stderr_f, parsed_f = run_keygen(ctx.server_bin, [in_flag, str(key_path)])
        assert rc_f == 0, f"keygen {in_flag} <file> failed: {stderr_f}"
        assert parsed_f.get("server_public_key") == expected_pub

        rc_h, _, stderr_h, parsed_h = run_keygen(ctx.server_bin, [in_flag, key_hex])
        assert rc_h == 0, f"keygen {in_flag} <hex> failed: {stderr_h}"
        assert parsed_h.get("server_public_key") == expected_pub


def t2_f13_04_sighup_rejects_immutable_stealth_field_changes(ctx: TestContext) -> None:
    """SIGHUP rejects changes to mode, fallback_dest, private_key_path, replay_capacity, and xver."""
    with ctx.workspace("t2_f13_04") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx)
        decoy1_certs = ws.generate_certs(prefix="decoy1", san_dns=("localhost",), cn="localhost")
        decoy2_certs = ws.generate_certs(prefix="decoy2", san_dns=("localhost",), cn="localhost")
        decoy1 = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy1_certs.cert,
                server_key=decoy1_certs.key,
                ca_cert=decoy1_certs.ca_cert,
            )
        )
        decoy2 = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy2_certs.cert,
                server_key=decoy2_certs.key,
                ca_cert=decoy2_certs.ca_cert,
            )
        )
        k2_path, _, _ = _provision_stealth_key(ws, ctx.server_bin, filename="stealth2.key")

        srv, srv_port, obs_port, _, creds, certs, k1_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy1.addr,
            stealth_extra={
                "replay_capacity": 1024,
                xver_key: 0,
                "server_names": ["localhost"],
                "fallback_ca_cert_path": str(decoy1_certs.ca_cert),
            },
        )
        assert certs is not None

        mutations: List[Tuple[str, Dict[str, Any]]] = [
            ("mode", {"mode": "reality", "private_key_path": str(k1_path), "fallback_dest": decoy1.addr, "replay_capacity": 1024, xver_key: 0}),
            ("fallback_dest", {"mode": "own_cert", "private_key_path": str(k1_path), "fallback_dest": decoy2.addr, "replay_capacity": 1024, xver_key: 0, "server_names": ["localhost"], "fallback_ca_cert_path": str(decoy1_certs.ca_cert)}),
            ("private_key_path", {"mode": "own_cert", "private_key_path": str(k2_path), "fallback_dest": decoy1.addr, "replay_capacity": 1024, xver_key: 0, "server_names": ["localhost"], "fallback_ca_cert_path": str(decoy1_certs.ca_cert)}),
            ("replay_capacity", {"mode": "own_cert", "private_key_path": str(k1_path), "fallback_dest": decoy1.addr, "replay_capacity": 2048, xver_key: 0, "server_names": ["localhost"], "fallback_ca_cert_path": str(decoy1_certs.ca_cert)}),
            (xver_key, {"mode": "own_cert", "private_key_path": str(k1_path), "fallback_dest": decoy1.addr, "replay_capacity": 1024, xver_key: 1, "server_names": ["localhost"], "fallback_ca_cert_path": str(decoy1_certs.ca_cert)}),
        ]
        for idx, (field_name, mut_stealth) in enumerate(mutations, 1):
            ws.write_secret(
                "server.toml",
                build_server_toml(
                    listen=f"127.0.0.1:{srv_port}",
                    observability_listen=f"127.0.0.1:{obs_port}",
                    cert_path=None if mut_stealth["mode"] == "reality" else certs.cert,
                    key_path=None if mut_stealth["mode"] == "reality" else certs.key,
                    policy_path=pol_path,
                    credentials=creds,
                    stealth=mut_stealth,
                ),
            )
            srv.send_sighup()
            fails = srv.wait_for_metric(
                "uncrowned_king_server_config_reload_failures_total",
                lambda v, exp=idx: v >= exp,
                timeout=5.0,
            )
            assert fails == idx, f"mutating {field_name} expected failures={idx}, got {fails}"
            assert srv.metric("uncrowned_king_server_security_generation") == 1


def t2_f13_05_client_fallback_detected_metric_distinct_from_tls_error(ctx: TestContext) -> None:
    """Client endpoint_failures_total separates phase=fallback_detected from phase=tcp and phase=tls."""
    with ctx.workspace("t2_f13_05") as ws:
        ca = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        # (1) REALITY fallback -> phase="fallback_detected" >= 1, tcp == 0, tls == 0
        with MockTls13DecoyServer(
            server_cert=ca.cert, server_key=ca.key, alpn=b"h2", http2_mode=True
        ) as decoy1:
            s1, o1 = free_tcp_port(), free_tcp_port()
            cfg1 = ws.write_secret(
                "cli1.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy1.addr}",
                    ca_cert_path=ca.ca_cert,
                    key_id="k1",
                    secret=secret,
                    observability_listen=f"127.0.0.1:{o1}",
                    stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                    extra={"keep_health_session": True, "server_connect_retry_delay_millis": 50},
                ),
            )
            c1 = ws.enter(
                UkClientProcess(ctx.client_bin, cfg1, f"127.0.0.1:{s1}", f"127.0.0.1:{o1}")
            )
            c1.wait_ready(require_session=False, timeout=10.0)
            c1.wait_for_metric(
                "uncrowned_king_client_endpoint_failures_total",
                lambda v: v >= 1,
                labels={"phase": "fallback_detected"},
                timeout=6.0,
            )
            assert c1.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "tls"}) == 0
            assert c1.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "tcp"}) == 0
            c1.stop()

        # (2) Closed port -> phase="tcp" >= 1, fallback_detected == 0
        closed_port = free_tcp_port()
        s2, o2 = free_tcp_port(), free_tcp_port()
        cfg2 = ws.write_secret(
            "cli2.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{closed_port}",
                key_id="k1",
                secret=secret,
                observability_listen=f"127.0.0.1:{o2}",
                stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                extra={"keep_health_session": True, "server_connect_retry_delay_millis": 50},
            ),
        )
        c2 = ws.enter(
            UkClientProcess(ctx.client_bin, cfg2, f"127.0.0.1:{s2}", f"127.0.0.1:{o2}")
        )
        c2.wait_ready(require_session=False, timeout=10.0)
        c2.wait_for_metric(
            "uncrowned_king_client_endpoint_failures_total",
            lambda v: v >= 1,
            labels={"phase": "tcp"},
            timeout=6.0,
        )
        assert (
            c2.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "fallback_detected"})
            == 0
        )
        c2.stop()

        # (3) pinned_self_signed wrong pin -> phase="tls" >= 1, fallback_detected == 0
        with MockTls13DecoyServer(server_cert=ca.cert, server_key=ca.key) as decoy3:
            s3, o3 = free_tcp_port(), free_tcp_port()
            cfg3 = ws.write_secret(
                "cli3.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy3.addr}",
                    key_id="k1",
                    secret=secret,
                    observability_listen=f"127.0.0.1:{o3}",
                    stealth={
                        "mode": "pinned_self_signed",
                        "server_public_key": pub,
                        "short_id": sid,
                        "pinned_cert_sha256": ["00" * 32],
                    },
                    extra={"keep_health_session": True, "server_connect_retry_delay_millis": 50},
                ),
            )
            c3 = ws.enter(
                UkClientProcess(ctx.client_bin, cfg3, f"127.0.0.1:{s3}", f"127.0.0.1:{o3}")
            )
            c3.wait_ready(require_session=False, timeout=10.0)
            c3.wait_for_metric(
                "uncrowned_king_client_endpoint_failures_total",
                lambda v: v >= 1,
                labels={"phase": "tls"},
                timeout=6.0,
            )
            assert (
                c3.metric(
                    "uncrowned_king_client_endpoint_failures_total",
                    {"phase": "fallback_detected"},
                )
                == 0
            )
            c3.stop()


def t2_f13_06_proxy_protocol_non_local_fallback_privacy_warning(ctx: TestContext) -> None:
    """config-check emits server.stealth.proxy_protocol_non_local_fallback iff xver > 0 and fallback_dest is non-UDS non-loopback."""
    with ctx.workspace("t2_f13_06") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx)
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        creds = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]

        for idx, (xv, dest) in enumerate(
            (
                (1, "cdn.example.com:443"),
                (2, "198.51.100.1:443"),
            )
        ):
            cfg = ws.write_secret(
                f"warn_{idx}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": dest,
                        xver_key: xv,
                    },
                ),
            )
            cp = run_config_check(ctx.server_bin, cfg, log_format="json")
            assert cp.returncode == 0, f"config-check failed for {dest}: {cp.stderr}"
            combined = cp.stdout + "\n" + cp.stderr
            assert "server.stealth.proxy_protocol_non_local_fallback" in combined, (
                f"expected privacy warning for xver={xv}, dest={dest}; got:\n{combined}"
            )

        for idx, (xv, dest) in enumerate(
            (
                (0, "cdn.example.com:443"),
                (2, "127.0.0.1:443"),
                (2, "localhost:443"),
                (2, "[::1]:443"),
                (2, "[::ffff:127.0.0.1]:443"),
                (2, "unix:///tmp/uk-fb.sock"),
            )
        ):
            cfg = ws.write_secret(
                f"clean_{idx}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": dest,
                        xver_key: xv,
                    },
                ),
            )
            cp = run_config_check(ctx.server_bin, cfg, log_format="json")
            assert cp.returncode == 0, f"config-check failed for {dest}: {cp.stderr}"
            combined = cp.stdout + "\n" + cp.stderr
            assert "server.stealth.proxy_protocol_non_local_fallback" not in combined, (
                f"unexpected privacy warning for xver={xv}, dest={dest}; got:\n{combined}"
            )


# ---------------------------------------------------------------------------
# F14: Architectural Invariants & CI Guardrails (5 tests)
# ---------------------------------------------------------------------------

def t2_f14_01_config_check_rejects_stealth_plus_quic_and_missing_pin(ctx: TestContext) -> None:
    """config-check rejects stealth+QUIC on server/client, missing pin in pinned_self_signed, and pin in reality."""
    with ctx.workspace("t2_f14_01") as ws:
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        srv_quic = ws.write_secret(
            "srv_quic.toml",
            build_server_toml(
                listen="127.0.0.1:9443",
                quic_listen="127.0.0.1:9443",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                stealth={
                    "mode": "reality",
                    "private_key_path": str(key_path),
                    "fallback_dest": "127.0.0.1:443",
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.server_bin, srv_quic),
            context="stealth + quic_listen",
            expected_stderr="quic_listen",
        )

        invalid_clients = [
            ("cli_quic_addr.toml", "quic://127.0.0.1:9443", None, {"mode": "reality", "server_public_key": pub, "short_id": sid}, "quic://"),
            ("cli_quic_addrs.toml", "tls://127.0.0.1:9443", ["tls://127.0.0.1:9444", "quic://127.0.0.1:9443"], {"mode": "reality", "server_public_key": pub, "short_id": sid}, "quic://"),
            ("cli_pin_missing.toml", "tls://127.0.0.1:9443", None, {"mode": "pinned_self_signed", "server_public_key": pub, "short_id": sid}, "pinned_cert_sha256"),
            ("cli_pin_empty.toml", "tls://127.0.0.1:9443", None, {"mode": "pinned_self_signed", "server_public_key": pub, "short_id": sid, "pinned_cert_sha256": []}, "pinned_cert_sha256"),
            ("cli_own_pin_missing.toml", "tls://127.0.0.1:9443", None, {"mode": "own_cert", "server_public_key": pub, "short_id": sid}, "pinned_cert_sha256"),
            ("cli_own_pin_empty.toml", "tls://127.0.0.1:9443", None, {"mode": "own_cert", "server_public_key": pub, "short_id": sid, "pinned_cert_sha256": []}, "pinned_cert_sha256"),
            ("cli_reality_pin.toml", "tls://127.0.0.1:9443", None, {"mode": "reality", "server_public_key": pub, "short_id": sid, "pinned_cert_sha256": ["aa" * 32]}, "pinned_cert_sha256"),
        ]
        for fname, saddr, saddrs, st_cfg, expected_err in invalid_clients:
            cfg = ws.write_secret(
                fname,
                build_client_toml(
                    server_addr=saddr,
                    server_addrs=saddrs,
                    key_id="k1",
                    secret=secret,
                    stealth=st_cfg,
                ),
            )
            cp = run_config_check(ctx.client_bin, cfg)
            assert_rejected(cp, context=fname, expected_stderr=expected_err)


def t2_f14_02_config_check_rejects_missing_or_duplicate_short_id_and_0644_key(ctx: TestContext) -> None:
    """Server config-check rejects missing/bad/duplicate short_id and 0644 stealth.key or server.toml."""
    with ctx.workspace("t2_f14_02") as ws:
        key_path, _, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        s1, s2 = make_secret(), make_secret()

        bad_cred_sets = [
            ("omitted_sid.toml", [{"key_id": "k1", "secret": s1}]),
            ("nonhex_sid.toml", [{"key_id": "k1", "secret": s1, "short_id": "zzzzzzzzzzzzzzzz"}]),
            ("short_sid.toml", [{"key_id": "k1", "secret": s1, "short_id": "0011"}]),
            ("dup_sid.toml", [{"key_id": "k1", "secret": s1, "short_id": sid1}, {"key_id": "k2", "secret": s2, "short_id": sid1}]),
        ]
        for fname, creds in bad_cred_sets:
            cfg = ws.write_secret(
                fname,
                build_server_toml(
                    listen="127.0.0.1:9443",
                    credentials=creds,
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": "127.0.0.1:443",
                    },
                ),
            )
            assert_rejected(
                run_config_check(ctx.server_bin, cfg),
                context=fname,
                expected_stderr="short_id",
            )

        ok_cfg = ws.write_secret(
            "ok.toml",
            build_server_toml(
                listen="127.0.0.1:9443",
                credentials=[
                    {"key_id": "k1", "secret": s1, "short_id": sid1},
                    {"key_id": "k2", "secret": s2, "short_id": "0011223344556677"},
                ],
                stealth={
                    "mode": "reality",
                    "private_key_path": str(key_path),
                    "fallback_dest": "127.0.0.1:443",
                },
            ),
        )
        assert run_config_check(ctx.server_bin, ok_cfg).returncode == 0

        os.chmod(key_path, 0o644)
        assert_rejected(
            run_config_check(ctx.server_bin, ok_cfg),
            context="0644 stealth private key",
            expected_stderr="must not be accessible by group or other users",
        )
        os.chmod(key_path, 0o600)

        os.chmod(ok_cfg, 0o644)
        assert_rejected(
            run_config_check(ctx.server_bin, ok_cfg),
            context="0644 server.toml",
            expected_stderr="must not be accessible by group or other users",
        )
        os.chmod(ok_cfg, 0o600)
        assert run_config_check(ctx.server_bin, ok_cfg).returncode == 0


def t2_f14_03_wrong_short_id_or_key_id_binding_rejected(ctx: TestContext) -> None:
    """Mixing ClientHello short_id=sid1 with UK v3 AuthResponse key_id='k2' is rejected with FT_ERROR(0x30)."""
    with ctx.workspace("t2_f14_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        sid1 = "1111111111111111"
        sid2 = "2222222222222222"
        sec1, sec2 = make_secret(), make_secret()
        srv, srv_port, _, pub, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            credentials=[
                {"key_id": "k1", "secret": sec1, "short_id": sid1},
                {"key_id": "k2", "secret": sec2, "short_id": sid2},
            ],
        )
        decoy.wait_for_probe(timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=sid1,
        ) as cli:
            cli.connect()
            raised = False
            try:
                cli.uk_v3_handshake("k2", sec2)
            except UkProtocolError:
                raised = True
            assert raised, "mismatched (short_id=sid1, key_id=k2) should raise UkProtocolError"

        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_handshake_failures_total",
                lambda v: v >= 1,
                labels={"reason": "auth"},
                timeout=4.0,
            )
            >= 1
        )


def t2_f14_04_policy_ssrf_and_metadata_blocked_over_stealth(ctx: TestContext) -> None:
    """Over stealth carrier, 169.254.169.254:80 and unlisted loopback ports fail with Socks5Error(0x02)."""
    with ctx.workspace("t2_f14_04") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        unused_port = free_tcp_port("127.0.0.1")
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            policy_ports=[echo_srv.port],
            extra_policy_rules=[
                {
                    "action": "allow",
                    "cidr": "0.0.0.0/0",
                    "port_start": 80,
                    "port_end": 80,
                    "private": True,
                }
            ],
        )
        decoy.wait_for_probe(timeout=8.0)

        socks_port = free_tcp_port("127.0.0.1")
        cli_obs = free_tcp_port("127.0.0.1")
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin, cli_cfg, f"127.0.0.1:{socks_port}", f"127.0.0.1:{cli_obs}"
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        for host, port in (("169.254.169.254", 80), ("127.0.0.1", unused_port)):
            err: Optional[Socks5Error] = None
            try:
                Socks5Client.socks5_connect("127.0.0.1", socks_port, host, port, timeout=5.0)
            except Socks5Error as exc:
                err = exc
            assert err is not None and err.reply_code == 0x02, (
                f"expected Socks5Error(0x02) for {host}:{port}, got {err!r}"
            )

        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_flow_open_failures_total",
                lambda v: v >= 2,
                labels={"protocol": "tcp", "reason": "policy_denied"},
                timeout=4.0,
            )
            >= 2
        )


def t2_f14_05_observability_wildcard_and_v4mapped_rejected_in_stealth(ctx: TestContext) -> None:
    """config-check rejects 0.0.0.0, [::], and [::ffff:0.0.0.0] observability binds, while accepting [::ffff:127.0.0.1]."""
    with ctx.workspace("t2_f14_05") as ws:
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        for idx, bind in enumerate(("0.0.0.0:9090", "[::]:9090", "[::ffff:0.0.0.0]:9090")):
            s_cfg = ws.write_secret(
                f"srv_bad_{idx}.toml",
                build_server_toml(
                    listen="127.0.0.1:9443",
                    observability_listen=bind,
                    credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                    stealth={
                        "mode": "reality",
                        "private_key_path": str(key_path),
                        "fallback_dest": "127.0.0.1:443",
                    },
                ),
            )
            assert_rejected(
                run_config_check(ctx.server_bin, s_cfg),
                context=f"server observability_listen={bind!r}",
                expected_stderr="wildcard",
            )
            c_cfg = ws.write_secret(
                f"cli_bad_{idx}.toml",
                build_client_toml(
                    server_addr="tls://127.0.0.1:9443",
                    observability_listen=bind,
                    key_id="k1",
                    secret=secret,
                    stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                ),
            )
            assert_rejected(
                run_config_check(ctx.client_bin, c_cfg),
                context=f"client observability_listen={bind!r}",
                expected_stderr="wildcard",
            )

        s_ok = ws.write_secret(
            "srv_ok.toml",
            build_server_toml(
                listen="127.0.0.1:9443",
                observability_listen="[::ffff:127.0.0.1]:9090",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                stealth={
                    "mode": "reality",
                    "private_key_path": str(key_path),
                    "fallback_dest": "127.0.0.1:443",
                },
            ),
        )
        assert run_config_check(ctx.server_bin, s_ok).returncode == 0
        c_ok = ws.write_secret(
            "cli_ok.toml",
            build_client_toml(
                server_addr="tls://127.0.0.1:9443",
                observability_listen="[::ffff:127.0.0.1]:9090",
                key_id="k1",
                secret=secret,
                stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
            ),
        )
        assert run_config_check(ctx.client_bin, c_ok).returncode == 0


def t2_f14_06_require_stealth_blocks_non_stealth_configs_and_client_sighup_downgrade(
    ctx: TestContext,
) -> None:
    """--require-stealth blocks non-stealth server/client CLI runs and rejects client SIGHUP removal of [stealth]."""
    with ctx.workspace("t2_f14_06") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
        pol_path = ws.write_secret("policy.toml", allow_loopback_policy())
        key_path, pub, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        sid2 = os.urandom(8).hex()
        creds = [
            {"key_id": "k1", "secret": make_secret(), "short_id": sid1},
            {"key_id": "k2", "secret": make_secret(), "short_id": sid2},
        ]

        srv_plain = ws.write_secret(
            "srv_plain.toml",
            build_server_toml(
                listen="127.0.0.1:9443",
                cert_path=certs.cert,
                key_path=certs.key,
                policy_path=pol_path,
                credentials=[{"key_id": "k1", "secret": creds[0]["secret"]}],
            ),
        )
        cli_plain = ws.write_secret(
            "cli_plain.toml",
            build_client_toml(
                server_addr="tls://127.0.0.1:9443",
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=str(creds[0]["secret"]),
            ),
        )
        cp_sc = run_config_check(ctx.server_bin, srv_plain, require_stealth=True)
        assert cp_sc.returncode != 0
        assert "--require-stealth is set, but [stealth] is not configured" in (
            cp_sc.stdout + cp_sc.stderr
        )

        cp_cc = run_config_check(ctx.client_bin, cli_plain, require_stealth=True)
        assert cp_cc.returncode != 0
        assert "--require-stealth is set, but [stealth] is not configured" in (
            cp_cc.stdout + cp_cc.stderr
        )

        with UkServerProcess(ctx.server_bin, srv_plain, require_stealth=True) as srv_bad:
            rc = srv_bad.wait_exit(timeout=10.0)
            assert rc != 0
            assert "--require-stealth is set, but [stealth] is not configured" in srv_bad.logs_text()

        cp_hs = run_client_handshake(ctx.client_bin, cli_plain, require_stealth=True)
        assert cp_hs.returncode != 0
        assert "--require-stealth is set, but [stealth] is not configured" in (
            cp_hs.stdout + cp_hs.stderr
        )

        # Positive config-check with [stealth]
        srv_stealth_chk = ws.write_secret(
            "srv_stealth_chk.toml",
            build_server_toml(
                listen="127.0.0.1:9443",
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "reality",
                    "private_key_path": str(key_path),
                    "fallback_dest": "127.0.0.1:443",
                },
            ),
        )
        assert run_config_check(ctx.server_bin, srv_stealth_chk, require_stealth=True).returncode == 0

        # Live server + client with --require-stealth, then SIGHUP downgrade rejection
        http_srv = ws.enter(LocalHttpServer())
        decoy = ws.enter(MockTls13DecoyServer())
        srv_port = free_tcp_port("127.0.0.1")
        srv_obs = free_tcp_port("127.0.0.1")
        srv_cfg = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{srv_obs}",
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "reality",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(
                ctx.server_bin, srv_cfg, f"127.0.0.1:{srv_obs}", require_stealth=True
            )
        )
        srv.wait_ready(timeout=12.0)

        cli_socks = free_tcp_port("127.0.0.1")
        cli_obs = free_tcp_port("127.0.0.1")
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": pub,
                    "short_id": sid1,
                },
                extra={"keep_health_session": True},
            ),
        )
        assert run_config_check(ctx.client_bin, cli_cfg, require_stealth=True).returncode == 0
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_cfg,
                f"127.0.0.1:{cli_socks}",
                f"127.0.0.1:{cli_obs}",
                require_stealth=True,
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)
        st1, _, b1 = Socks5Client.socks5_http_get(
            "127.0.0.1", cli_socks, "127.0.0.1", http_srv.port, "/health"
        )
        assert st1 == 200 and b1 == b"ok\n"

        # SIGHUP dropping [stealth] must be rejected under --require-stealth
        ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                ca_cert_path=certs.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                observability_listen=f"127.0.0.1:{cli_obs}",
                extra={"keep_health_session": True},
            ),
        )
        cli.send_sighup()
        cli.wait_for_log_event("client.config.reload_require_stealth_rejected", timeout=8.0)
        cli.wait_for_metric(
            "uncrowned_king_client_config_reload_failures_total",
            lambda v: v >= 1,
            timeout=8.0,
        )
        assert cli.metric("uncrowned_king_client_config_reload_successes_total") == 0.0
        st2, _, b2 = Socks5Client.socks5_http_get(
            "127.0.0.1", cli_socks, "127.0.0.1", http_srv.port, "/health"
        )
        assert st2 == 200 and b2 == b"ok\n"

        # Valid SIGHUP retaining [stealth] with k2 succeeds
        ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                key_id=str(creds[1]["key_id"]),
                secret=str(creds[1]["secret"]),
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "server_public_key": pub,
                    "short_id": sid2,
                },
                extra={"keep_health_session": True},
            ),
        )
        cli.send_sighup()
        cli.wait_for_metric(
            "uncrowned_king_client_config_reload_successes_total",
            lambda v: v >= 1,
            timeout=8.0,
        )
        st3, _, b3 = Socks5Client.socks5_http_get(
            "127.0.0.1", cli_socks, "127.0.0.1", http_srv.port, "/health"
        )
        assert st3 == 200 and b3 == b"ok\n"


# ---------------------------------------------------------------------------
# Test Discovery
# ---------------------------------------------------------------------------

def collect_tests(ctx: TestContext) -> List[E2ETestCase]:
    del ctx
    specs: List[Tuple[str, Callable[[TestContext], None]]] = [
        ("F8", t2_f08_01_chrome_clienthello_never_emits_ech_aead_0002_or_0003),
        ("F8", t2_f08_02_firefox_clienthello_never_emits_grease_or_ticket_or_psk),
        ("F8", t2_f08_03_firefox_omits_sni_when_bare_ip_or_empty),
        ("F8", t2_f08_04_tampered_clienthello_extension_breaks_aad_falls_back),
        ("F8", t2_f08_05_invalid_fingerprint_config_rejected),
        ("F9", t2_f09_01_hrr_unoffered_group_rejected_illegal_parameter),
        ("F9", t2_f09_02_hrr_already_sent_group_rejected_illegal_parameter),
        ("F9", t2_f09_03_hrr_empty_no_group_no_cookie_rejected),
        ("F9", t2_f09_04_consecutive_second_hrr_rejected_unexpected_message),
        ("F9", t2_f09_05_hrr_unknown_cipher_suite_rejected),
        ("F10", t2_f10_01_client_rst_cancels_upstream_immediately),
        ("F10", t2_f10_02_fallback_idle_timeout_zero_disables_idle_drop),
        ("F10", t2_f10_03_token_bucket_after_bytes_allowance_unthrottled),
        ("F10", t2_f10_04_token_bucket_upload_direction_rate_limited),
        ("F10", t2_f10_05_stealth_auth_wrong_flags_or_version_or_reserved_falls_back),
        ("F11", t2_f11_01_v3_client_with_supports_padding_0_gets_unpadded_open_ack),
        ("F11", t2_f11_02_reality_ca_cert_path_rejects_untrusted_unknown_ca),
        ("F11", t2_f11_03_bare_ipv6_fallback_dest_probe_omits_sni),
        ("F11", t2_f11_04_explicit_fallback_sni_overrides_bare_ip_probe),
        ("F11", t2_f11_05_non_empty_server_names_and_no_limits_suppresses_warnings),
        ("F12", t2_f12_01_spider_http11_alpn_fallback_clean),
        ("F12", t2_f12_02_spider_handles_server_settings_plus_window_update_before_headers),
        ("F12", t2_f12_03_spider_handles_decoy_early_close_or_silent_timeout),
        ("F12", t2_f12_04_spider_path_validation_rejects_malformed_paths),
        ("F12", t2_f12_05_spider_never_leaks_uk_alpn_or_auth_bytes),
        ("F13", t2_f13_01_invalid_xver_greater_than_2_rejected),
        ("F13", t2_f13_02_uds_nonexistent_socket_and_invalid_path_handled),
        ("F13", t2_f13_03_keygen_dash_i_rejects_bad_hex_and_missing_file),
        ("F13", t2_f13_04_sighup_rejects_immutable_stealth_field_changes),
        ("F13", t2_f13_05_client_fallback_detected_metric_distinct_from_tls_error),
        ("F13", t2_f13_06_proxy_protocol_non_local_fallback_privacy_warning),
        ("F14", t2_f14_01_config_check_rejects_stealth_plus_quic_and_missing_pin),
        ("F14", t2_f14_02_config_check_rejects_missing_or_duplicate_short_id_and_0644_key),
        ("F14", t2_f14_03_wrong_short_id_or_key_id_binding_rejected),
        ("F14", t2_f14_04_policy_ssrf_and_metadata_blocked_over_stealth),
        ("F14", t2_f14_05_observability_wildcard_and_v4mapped_rejected_in_stealth),
        ("F14", t2_f14_06_require_stealth_blocks_non_stealth_configs_and_client_sighup_downgrade),
    ]
    return [
        E2ETestCase(
            name=fn.__name__,
            tier=2,
            fn=fn,
            requirement=req,
            description=(fn.__doc__ or "").splitlines()[0],
        )
        for req, fn in specs
    ]
