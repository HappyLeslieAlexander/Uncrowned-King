"""Tier 3: Pairwise Combinatorial E2E Tests for Stealth / REALITY Hardening (F1–F14).

Covers 18 cross-feature pairwise interaction tests (t3_s01 .. t3_s18):
  t3_s01: F1 x F11(a)  — Padded TCP_OPEN / open-ack vs unpadded steady-state coalesced records
  t3_s02: F1 x F5      — Steady-state vectored relay followed by SIGTERM encrypted close_notify
  t3_s03: F2 x F3      — Timeout raw_wire fallback releases pre_auth_guard for concurrent client
  t3_s04: F2 x F10     — EOF partial-prefix fallback obeys shared bidir idle & clamped TokenBucket
  t3_s05: F3 x F13     — High-concurrency fallback (16 > limits) + UDS xver=2 + active/bytes metrics
  t3_s06: F4 x F5      — Useless record cap (32 ok / 33 fail) & post-hs CCS exact alert(10), 0 pre-auth alerts
  t3_s07: F4 x F7      — Mirrored multi-NST post-Finished flight under MAX_USELESS_RECORDS=32 budget
  t3_s08: F5 x F12     — REALITY CA-trusted decoy triggers Chrome H2 Spider -> GOAWAY -> close_notify
  t3_s09: F6 x F13     — Two-stage SIGHUP: safe [stealth] rotation + auth_skew_seconds replay preservation
  t3_s10: F7 x F8      — Chrome GREASE ECH & Firefox_148 against mirrored no-CCS 2-NST decoy
  t3_s11: F7 x F9      — Startup FallbackProfile probe succeeds against HRR (secp384r1 + cookie) decoy
  t3_s12: F7 x F11(c)  — Bare-IP decoy offline at startup -> WARN + backoff recovery + SNI omitted
  t3_s13: F8 x F9      — Firefox_148 HRR preserves all 15 extensions verbatim and sends single CCS
  t3_s14: F8 x F12     — Chrome vs Firefox fingerprint-matched H2 Spider profiles + Huffman HPACK
  t3_s15: F9 x F12     — HRR decoy completes into Chrome Huffman H2 Spider with zero UK bytes
  t3_s16: F10 x F13    — UDS xver=2 fallback bidirectional shared idle timer & clamped download limit
  t3_s17: F11(b) x F12 x F13 — Appended CA triggers H2 Spider + phase="fallback_detected" vs untrusted "tls"
  t3_s18: F13 x F14    — keygen -i derivation, config-check parity, xver=1, and SIGHUP server_names
"""

import hashlib
import os
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from .uk_harness import (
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
        deterministic_bytes,
        free_tcp_port,
        generate_test_certs,
        make_secret,
        parse_prometheus_metrics,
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
        CT_ALERT,
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        CT_HANDSHAKE,
        EXT_ALPN,
        EXT_COOKIE,
        EXT_ENCRYPTED_CLIENT_HELLO,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SERVER_NAME,
        EXT_SESSION_TICKET,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        GROUP_X25519,
        GROUP_X25519_MLKEM768,
        HS_SERVER_HELLO,
        MockTls13DecoyServer,
        ParsedClientHello,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
        parse_client_hello_record,
    )
    from .uk_wire import (
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        build_tls12_client_hello,
        read_until_close,
    )
except ImportError:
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
        deterministic_bytes,
        free_tcp_port,
        generate_test_certs,
        make_secret,
        parse_prometheus_metrics,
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
        CT_ALERT,
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        CT_HANDSHAKE,
        EXT_ALPN,
        EXT_COOKIE,
        EXT_ENCRYPTED_CLIENT_HELLO,
        EXT_KEY_SHARE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SERVER_NAME,
        EXT_SESSION_TICKET,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        GROUP_X25519,
        GROUP_X25519_MLKEM768,
        HS_SERVER_HELLO,
        MockTls13DecoyServer,
        ParsedClientHello,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
        parse_client_hello_record,
    )
    from uk_wire import (
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        build_tls12_client_hello,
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


def _recv_exact_bytes(sock: socket.socket, n: int, timeout: float = 10.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n}B, got EOF at {len(buf)}B")
        buf += chunk
    return bytes(buf)


def _recv_uk_flow_bytes(
    cli: UkStealthWireClient, flow_id: int, n: int, timeout: float = 10.0
) -> bytes:
    deadline = time.monotonic() + timeout
    buf = bytearray()
    while len(buf) < n:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"flow {flow_id} timed out at {len(buf)}/{n}B")
        fr = cli.recv_uk_frame(timeout=rem)
        if fr.flow_id == flow_id and fr.payload:
            buf += fr.payload
    return bytes(buf)


def _close_sockets(sockets: Sequence[socket.socket]) -> None:
    for s in sockets:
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


def _parse_server_hello_record_payload(rec_payload: bytes) -> Tuple[int, List[int]]:
    """Parse raw TLS 1.3 ServerHello handshake message payload -> (cipher_suite, ext_order)."""
    assert len(rec_payload) >= 42, f"ServerHello record too short: {len(rec_payload)}B"
    assert rec_payload[0] == HS_SERVER_HELLO, f"expected ServerHello(2), got {rec_payload[0]}"
    mlen = (rec_payload[1] << 16) | (rec_payload[2] << 8) | rec_payload[3]
    body = rec_payload[4 : 4 + mlen]
    sid_len = body[34]
    off = 35 + sid_len
    suite = struct.unpack(">H", body[off : off + 2])[0]
    off += 3  # suite(2) + compression(1)
    exts_len = struct.unpack(">H", body[off : off + 2])[0]
    off += 2
    end = off + exts_len
    ext_order: List[int] = []
    while off < end:
        etype, elen = struct.unpack(">HH", body[off : off + 4])
        ext_order.append(etype)
        off += 4 + elen
    return suite, ext_order


def _extract_client_hellos_from_wire(wire: bytes) -> List[ParsedClientHello]:
    """Extract sequential ClientHello messages from raw C2S wire bytes."""
    out: List[ParsedClientHello] = []
    off = 0
    while off + 5 <= len(wire):
        ct = wire[off]
        rlen = struct.unpack(">H", wire[off + 3 : off + 5])[0]
        if off + 5 + rlen > len(wire):
            break
        if ct == CT_HANDSHAKE:
            try:
                ch, consumed = parse_client_hello_record(wire[off:])
                out.append(ch)
                off += consumed
                continue
            except Exception:
                pass
        off += 5 + rlen
    return out


def _fallback_direction_bytes(metrics_text: str) -> Tuple[float, float]:
    """Read stealth fallback byte counters supporting both direction label conventions."""
    assert "# HELP uncrowned_king_server_stealth_fallback_bytes_total" in metrics_text, (
        "missing # HELP uncrowned_king_server_stealth_fallback_bytes_total"
    )
    parsed = parse_prometheus_metrics(metrics_text)
    pairs = (
        ("client_to_upstream", "upstream_to_client"),
        ("client_to_target", "target_to_client"),
    )
    for c2u_lbl, u2c_lbl in pairs:
        k_c2u = ("uncrowned_king_server_stealth_fallback_bytes_total", (("direction", c2u_lbl),))
        k_u2c = ("uncrowned_king_server_stealth_fallback_bytes_total", (("direction", u2c_lbl),))
        if k_c2u in parsed or k_u2c in parsed:
            return parsed.get(k_c2u, 0.0), parsed.get(k_u2c, 0.0)
    raise AssertionError(
        "uncrowned_king_server_stealth_fallback_bytes_total direction labels missing from /metrics"
    )


def _assert_chrome_ch(ch: ParsedClientHello) -> None:
    assert ch.grease_ech is not None, "Chrome ClientHello missing GREASE ECH (0xfe0d)"
    assert ch.grease_ech["aead_id"] == 0x0001, (
        f"expected Chrome GREASE ECH aead_id=0x0001, got 0x{ch.grease_ech['aead_id']:04x}"
    )
    assert is_valid_x25519_grease_enc(ch.grease_ech["enc"]), (
        "Chrome GREASE ECH enc failed X25519 high-bit / validity check"
    )
    assert 0x0807 not in ch.signature_algorithms, (
        "Chrome ClientHello must omit Ed25519 (0x0807) from signature_algorithms"
    )
    assert ch.alpn == [b"h2", b"http/1.1"], f"unexpected Chrome ALPN: {ch.alpn}"


def _assert_firefox_148_ch(ch: ParsedClientHello) -> None:
    assert ch.ext_order == FIREFOX_148_EXT_ORDER, (
        f"Firefox_148 ext_order mismatch: got {[hex(e) for e in ch.ext_order]}"
    )
    assert EXT_SESSION_TICKET not in ch.ext_order, "Firefox_148 must omit session_ticket (0x0023)"
    assert EXT_PSK_KEY_EXCHANGE_MODES not in ch.ext_order, (
        "Firefox_148 must omit psk_key_exchange_modes (0x002d)"
    )
    ks_groups = [g for g, _ in ch.key_shares]
    assert ks_groups == [GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1], (
        f"unexpected Firefox_148 key_share groups: {[hex(g) for g in ks_groups]}"
    )
    ks_map = dict(ch.key_shares)
    assert len(ks_map[GROUP_X25519]) == 32
    assert ks_map[GROUP_X25519_MLKEM768][-32:] == ks_map[GROUP_X25519], (
        "Firefox_148 hybrid key share must share X25519 public key"
    )


# ---------------------------------------------------------------------------
# T3-S01: F1 x F11(a) — Padded TCP_OPEN/open-ack & unpadded steady-state coalescing
# ---------------------------------------------------------------------------

def t3_s01_f1_f11a_padded_open_and_unpadded_steady_wire_profile(ctx: TestContext) -> None:
    """F1 x F11(a): TCP_OPEN and empty TCP_DATA open-ack are padded while steady-state writes coalesce into single unsplit records."""
    with ctx.workspace("t3_s01") as ws:
        certs = ws.generate_certs()
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                http2_mode=True,
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[echo_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "own_cert",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(decoy_certs.ca_cert),
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=proxy.addr,
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "pinned_cert_sha256": [cert_sha256_der(certs.cert)],
                },
                extra={"keep_health_session": True, "max_carrier_sessions": 1},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_toml,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        m_open = proxy.mark()
        s1 = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            recs_open = proxy.wait_for_records(
                lambda rs: (
                    any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA for r in rs[m_open:])
                    and any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in rs[m_open:])
                ),
                timeout=5.0,
            )[m_open:]
            c2s_open = [r for r in recs_open if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA]
            s2c_open = [r for r in recs_open if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA]
            assert c2s_open[0][4] >= 90, f"expected padded TCP_OPEN >= 90B, got {c2s_open[0][4]}B"
            assert s2c_open[0][4] >= 85, (
                f"expected padded empty TCP_DATA open-ack >= 85B, got {s2c_open[0][4]}B"
            )

            # Clear FlowShapingState (6 frames / 16 KiB)
            for idx in range(8):
                chunk = deterministic_bytes(4096, seed=0x100 + idx)
                s1.sendall(chunk)
                assert _recv_exact_bytes(s1, len(chunk)) == chunk

            # Snapshot BEFORE closing s1 so TCP_CLOSE (~30B) is excluded
            m_steady = proxy.mark()
            for sz_idx, sz in enumerate((128, 1024, 4096)):
                payload = deterministic_bytes(sz, seed=0x200 + sz_idx)
                s1.sendall(payload)
                assert _recv_exact_bytes(s1, sz) == payload

            steady = proxy.wait_for_records(
                lambda rs: (
                    len([r for r in rs[m_steady:] if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA]) >= 3
                    and len([r for r in rs[m_steady:] if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA]) >= 3
                ),
                timeout=5.0,
            )[m_steady:]
            app_steady = [r for r in steady if r[1] == CT_APPLICATION_DATA]
            small_splits = [r for r in app_steady if len(r[3]) <= 36]
            assert not small_splits, f"unexpected header-split records in steady state: {[(r[0], r[4]) for r in small_splits]}"
            c2s_lens = [len(r[3]) for r in app_steady if r[0] == "c2s"]
            s2c_lens = [len(r[3]) for r in app_steady if r[0] == "s2c"]
            total_raw = 128 + 1024 + 4096
            assert 3 <= len(c2s_lens) <= 6, f"unexpected C2S steady record count: {c2s_lens}"
            assert 3 <= len(s2c_lens) <= 6, f"unexpected S2C steady record count: {s2c_lens}"
            assert total_raw + 20 * len(c2s_lens) <= sum(c2s_lens) <= total_raw + 34 * len(c2s_lens), (
                f"C2S steady total ciphertext {sum(c2s_lens)}B outside coalesced unpadded budget "
                f"for {len(c2s_lens)} records: {c2s_lens}"
            )
            assert total_raw + 20 * len(s2c_lens) <= sum(s2c_lens) <= total_raw + 34 * len(s2c_lens), (
                f"S2C steady total ciphertext {sum(s2c_lens)}B outside coalesced unpadded budget "
                f"for {len(s2c_lens)} records: {s2c_lens}"
            )
            if len(c2s_lens) == 3:
                for sz, clen in zip((128, 1024, 4096), c2s_lens):
                    assert sz + 20 <= clen <= sz + 34, f"C2S {sz}B not coalesced cleanly: payload={clen}B"
            if len(s2c_lens) == 3:
                for sz, slen in zip((128, 1024, 4096), s2c_lens):
                    assert sz + 20 <= slen <= sz + 34, f"S2C {sz}B not coalesced cleanly: payload={slen}B"
        finally:
            s1.close()


# ---------------------------------------------------------------------------
# T3-S02: F1 x F5 — Vectored steady relay then SIGTERM encrypted close_notify
# ---------------------------------------------------------------------------

def t3_s02_f1_f5_vectored_relay_then_encrypted_close_notify(ctx: TestContext) -> None:
    """F1 x F5: Steady-state vectored relay emits single coalesced records and SIGTERM sends encrypted close_notify."""
    with ctx.workspace("t3_s02") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy = ws.enter(MockTls13DecoyServer(http2_mode=True))
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[echo_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                limits={"shutdown_timeout_seconds": 5},
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            profile="chrome",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake("k1", secret, supports_padding=1)
            ack, _ = cli.open_tcp_flow("127.0.0.1", echo_srv.port, flow_id=1)
            assert ack is not None

            for idx in range(8):
                chunk = deterministic_bytes(4096, seed=0x300 + idx)
                cli.send_tcp_data(1, chunk)
                assert _recv_uk_flow_bytes(cli, 1, len(chunk), timeout=5.0) == chunk

            m = proxy.mark()
            payload = deterministic_bytes(2048, seed=0x302)
            cli.send_tcp_data(1, payload)
            assert _recv_uk_flow_bytes(cli, 1, len(payload), timeout=5.0) == payload

            s2c_recs = [
                r for r in proxy.records_since(m)
                if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA
            ]
            assert s2c_recs, "expected S2C application data records"
            s2c_lens = [len(r[3]) for r in s2c_recs]
            assert 1 <= len(s2c_lens) <= 2, f"unexpected S2C steady record count: {s2c_lens}"
            assert all(n > 36 for n in s2c_lens), (
                f"unexpected header-split S2C record <=36B: {s2c_lens}"
            )
            assert 2048 + 20 * len(s2c_lens) <= sum(s2c_lens) <= 2048 + 34 * len(s2c_lens), (
                f"S2C steady total ciphertext {sum(s2c_lens)}B outside coalesced unpadded budget: {s2c_lens}"
            )
            if len(s2c_lens) == 1:
                assert 2068 <= s2c_lens[0] <= 2082, (
                    f"unexpected S2C payload size {s2c_lens[0]}B"
                )

            srv.send_sigterm()
            status, alerts = cli.read_until_alert_or_close(timeout=10.0)
            assert status == "ALERT", f"expected encrypted close_notify ALERT, got {status} ({alerts})"
            assert alerts.count(("encrypted", 1, 0)) == 1, f"expected 1 encrypted close_notify, got {alerts}"
            assert srv.wait_exit(timeout=10.0) == 0


# ---------------------------------------------------------------------------
# T3-S03: F2 x F3 — Timeout raw_wire fallback releases pre_auth_guard
# ---------------------------------------------------------------------------

def t3_s03_f2_f3_timeout_raw_wire_fallback_releases_pre_auth_guard(ctx: TestContext) -> None:
    """F2 x F3: Timed-out incomplete ClientHellos preserve raw_wire to fallback_dest and release pre_auth_guard."""
    with ctx.workspace("t3_s03") as ws:
        certs = ws.generate_certs()
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        gate = threading.Event()
        gate.set()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, echo=True))
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[echo_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                limits={
                    "max_pre_auth_per_source": 2,
                    "max_pre_auth_connections": 4,
                    "handshake_timeout_seconds": 1,
                },
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_idle_timeout_seconds": 30,
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)
        gate.clear()
        decoy.wait_for_active_conns(0, timeout=2.0)

        probes: List[socket.socket] = []
        prefixes: List[bytes] = []
        try:
            for wave in range(4):
                for j in range(2):
                    idx = wave * 2 + j
                    prefix = b"\x16\x03\x01\x01\x00" + deterministic_bytes(19, seed=0x500 + idx)
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=10.0)
                    s.sendall(prefix)
                    probes.append(s)
                    prefixes.append(prefix)
                decoy.wait_for_active_conns((wave + 1) * 2, timeout=5.0)

            assert srv.metric("uncrowned_king_server_rejected_pre_auth_connections_total") == 0.0
            assert srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v >= 8.0,
                timeout=5.0,
            ) >= 8.0

            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                sni="localhost",
                profile="chrome",
                server_public_key=pub,
                short_id=sid,
                verify_mode="pinned_self_signed",
                pinned_cert_sha256=(
                    bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
                ),
            ) as cli:
                cli.connect()
                cli.uk_v3_handshake("k1", secret, supports_padding=1)
                cli.open_tcp_flow("127.0.0.1", echo_srv.port, flow_id=1)
                msg = deterministic_bytes(512, seed=0x555)
                cli.send_tcp_data(1, msg)
                assert _recv_uk_flow_bytes(cli, 1, len(msg), timeout=5.0) == msg

            gate.set()
            for s, prefix in zip(probes, prefixes):
                echoed = _recv_exact_bytes(s, len(prefix), timeout=5.0)
                assert echoed == prefix, f"fallback prefix mismatch: {echoed!r} != {prefix!r}"
            _close_sockets(probes)
            probes.clear()
            decoy.wait_for_active_conns(0, timeout=5.0)
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 0.0,
                timeout=5.0,
            )
            for p in prefixes:
                assert p in decoy.received_payloads, f"missing forwarded timeout raw_wire {p!r}"
        finally:
            gate.set()
            _close_sockets(probes)


# ---------------------------------------------------------------------------
# T3-S04: F2 x F10 — EOF partial-prefix fallback obeys bidir idle & TokenBucket
# ---------------------------------------------------------------------------

def t3_s04_f2_f10_partial_prefix_fallback_respects_idle_and_rate_limit(ctx: TestContext) -> None:
    """F2 x F10: Partial prefix + EOF forwards raw_wire immediately, survives unidirectional slow download > idle, and respects clamped TokenBucket."""
    with ctx.workspace("t3_s04") as ws:
        secret = make_secret()
        key_path, _pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        chunks = [(deterministic_bytes(448, seed=0x600 + i), 0.30) for i in range(8)]
        expected = b"".join(c for c, _ in chunks)

        decoy = ws.enter(MockTcpProxyDecoyServer(slow_response_chunks=chunks))
        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                limits={"handshake_timeout_seconds": 2},
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_idle_timeout_seconds": 1,
                    "limit_fallback_download": {
                        "after_bytes": 0,
                        "bytes_per_sec": 768,
                        "burst_bytes": 256,
                    },
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        payload_mark = len(decoy.received_payloads)
        probe_bytes = b"GET /slow-fallback H"
        t0 = time.monotonic()
        sock = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=15.0)
        try:
            sock.sendall(probe_bytes)
            sock.shutdown(socket.SHUT_WR)
            res = read_until_close(sock, timeout=15.0, start_time=t0)
        finally:
            sock.close()

        decoy.wait_for_payloads(payload_mark + 1, timeout=5.0)
        assert probe_bytes in decoy.received_payloads[payload_mark:], (
            f"partial EOF prefix not forwarded to decoy: {decoy.received_payloads[payload_mark:]!r}"
        )
        assert res.raw_received == expected, (
            f"expected full {len(expected)}B across >1s idle timeout, got {len(res.raw_received)}B"
        )
        assert res.elapsed_s >= 3.0, (
            f"expected TokenBucket 768B/s pacing >= 3.0s (no 1.6KiB/s floor drift), got {res.elapsed_s:.2f}s"
        )


# ---------------------------------------------------------------------------
# T3-S05: F3 x F13 — High-concurrency fallback + UDS xver=2 + metrics
# ---------------------------------------------------------------------------

def t3_s05_f3_f13_high_concurrency_fallback_metrics_and_uds_xver2(ctx: TestContext) -> None:
    """F3 x F13: 16 held fallbacks over UDS PROXY v2 exceed pre-auth caps without blocking legit client and emit exact fallback metrics."""
    with ctx.workspace("t3_s05") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        uds_path = ws.unix_socket_path("d05.sock")
        certs = ws.generate_certs()
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        gate = threading.Event()
        gate.set()
        decoy = ws.enter(MockTcpProxyDecoyServer(unix_path=uds_path, xver=2, hold_gate=gate, echo=False))
        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                limits={"max_pre_auth_per_source": 2, "max_pre_auth_connections": 4},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": f"unix:{uds_path}",
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_idle_timeout_seconds": 30,
                    xver_key: 2,
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)
        gate.clear()
        decoy.wait_for_active_conns(0, timeout=2.0)

        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "pinned_self_signed",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "pinned_cert_sha256": [cert_sha256_der(certs.cert)],
                },
                extra={"keep_health_session": True},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_toml,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        req = b"GET /p HTTP/1.1\r\nHost: localhost\r\n\r\n"
        probes: List[socket.socket] = []
        probe_ports: List[int] = []
        try:
            for wave in range(8):
                for _ in range(2):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=10.0)
                    probe_ports.append(s.getsockname()[1])
                    s.sendall(req)
                    probes.append(s)
                decoy.wait_for_active_conns((wave + 1) * 2, timeout=5.0)

            assert srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v >= 16.0,
                timeout=5.0,
            ) >= 16.0

            def _all_probe_headers() -> Optional[List[Any]]:
                hdrs = [
                    h for h in decoy.received_proxy_headers
                    if h.src_port in probe_ports
                ]
                return hdrs if len(hdrs) == 16 else None

            matched_hdrs = wait_for_condition(_all_probe_headers, timeout=5.0, desc="16 UDS PROXY v2 headers")
            for h in matched_hdrs:
                assert h.version == 2 and h.command == "PROXY" and h.family == "TCP4"
                assert h.src_addr == "127.0.0.1"

            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/2048"
            )
            assert st == 200 and body == deterministic_bytes(2048)

            gate.set()
            for s in probes:
                res = read_until_close(s, timeout=5.0)
                assert b"HTTP/1.1 200 OK" in res.raw_received and res.raw_received.endswith(b"ok")
            _close_sockets(probes)
            probes.clear()

            decoy.wait_for_active_conns(0, timeout=5.0)
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 0.0,
                timeout=5.0,
            )
            c2u, u2c = _fallback_direction_bytes(srv.get_metrics())
            assert c2u >= 16 * len(req), f"expected c2u >= {16 * len(req)}, got {c2u}"
            assert u2c >= 16 * 59, f"expected u2c >= {16 * 59}, got {u2c}"
        finally:
            gate.set()
            _close_sockets(probes)


# ---------------------------------------------------------------------------
# T3-S06: F4 x F5 — Useless cap (32 ok / 33 alert) & post-hs CCS alert(10)
# ---------------------------------------------------------------------------

def t3_s06_f4_f5_useless_cap_and_post_hs_ccs_emit_exact_alert_10(ctx: TestContext) -> None:
    """F4 x F5: 32 useless records tolerated, 33rd and post-hs CCS emit encrypted unexpected_message(10), pre-auth fallback emits 0 alerts."""
    with ctx.workspace("t3_s06") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy = ws.enter(MockTls13DecoyServer(http2_mode=True))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))

        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c1:
            c1.connect()
            c1.inject_useless_records(32, mode="empty_app_data")
            settings, _ = c1.uk_v3_handshake("k1", secret, supports_padding=1)
            assert settings

        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c2:
            c2.connect()
            c2.inject_useless_records(33, mode="empty_app_data")
            st, alerts = c2.read_until_alert_or_close(timeout=5.0)
            assert st == "ALERT" and ("encrypted", 2, 10) in alerts, f"33 useless expected alert(10), got {st} {alerts}"

        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c3:
            c3.connect()
            c3.inject_post_hs_ccs()
            st, alerts = c3.read_until_alert_or_close(timeout=5.0)
            assert st == "ALERT" and ("encrypted", 2, 10) in alerts, f"post-hs CCS expected alert(10), got {st} {alerts}"

        # Pre-auth fallback must emit 0 alerts
        m_pre = proxy.mark()
        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            server_public_key=pub,
            short_id="0000000000000000",
            verify_mode="insecure",
            pinned_cert_sha256=(),
        ) as c4:
            c4.connect()
            c4.close()
        pre_alerts = [r for r in proxy.records_since(m_pre) if r[1] == CT_ALERT]
        assert not pre_alerts, f"pre-auth fallback must emit 0 alerts, got {pre_alerts}"

        # Client-side post-hs CCS rejection
        decoy_certs = generate_test_certs(ws.path, san_dns=("localhost",), cn="localhost", prefix="dcli")
        decoy_ccs = ws.enter(
            MockTls13DecoyServer(
                inject_post_hs_ccs=True,
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
            )
        )
        cli_toml = ws.write_secret(
            "cli_ccs.toml",
            build_client_toml(
                server_addr=decoy_ccs.addr,
                ca_cert_path=decoy_certs.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="localhost",
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "pinned_cert_sha256": [cert_sha256_der(decoy_certs.cert)],
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_toml, timeout=10.0)
        assert cp.returncode != 0, "uk-client must abort on post-handshake plaintext CCS"
        with decoy_ccs.conn_cond:
            ok = decoy_ccs.conn_cond.wait_for(
                lambda: ("encrypted", 2, 10) in decoy_ccs.received_client_alerts,
                timeout=5.0,
            )
            assert ok, f"expected uk-client encrypted alert(10), got {decoy_ccs.received_client_alerts}"


# ---------------------------------------------------------------------------
# T3-S07: F4 x F7 — Mirrored multi-NST post-Finished flight under useless budget
# ---------------------------------------------------------------------------

def t3_s07_f4_f7_mirrored_multi_nst_under_useless_record_budget(ctx: TestContext) -> None:
    """F4 x F7: Mirrored 4 post-Finished NSTs do not exhaust client/server MAX_USELESS_RECORDS=32 budget."""
    with ctx.workspace("t3_s07") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        nst_lens = [180, 220, 260, 300]
        decoy = ws.enter(
            MockTls13DecoyServer(
                nst_mode="post_finished",
                nst_delay_s=0.1,
                nst_lens=nst_lens,
                http2_mode=True,
            )
        )
        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        decoy.wait_for_probe(timeout=10.0)
        srv.wait_ready(timeout=10.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli_wire:
            cli_wire.connect()
            got_nst = cli_wire.drain_post_hs_nst(timeout=2.0)
            assert len(got_nst) == 4, f"expected 4 mirrored NSTs, got {got_nst}"
            for g, exp in zip(got_nst, nst_lens):
                assert abs(g - exp) <= 16, f"NST len {g} diverges from {exp}"
            cli_wire.uk_v3_handshake("k1", secret, supports_padding=1)
            cli_wire.inject_useless_records(29, mode="empty_app_data")
            ack, _ = cli_wire.open_tcp_flow("127.0.0.1", http_srv.port, flow_id=1)
            assert ack is not None

        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                },
                extra={"keep_health_session": True, "max_carrier_sessions": 1},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin,
                cli_toml,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)
        st, _, body = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/4096"
        )
        assert st == 200 and body == deterministic_bytes(4096)


# ---------------------------------------------------------------------------
# T3-S08: F5 x F12 — REALITY H2 Spider -> GOAWAY -> encrypted close_notify
# ---------------------------------------------------------------------------

def t3_s08_f5_f12_reality_spider_clean_goaway_and_close_notify(ctx: TestContext) -> None:
    """F5 x F12: Wrong-short_id REALITY fallback hits CA-trusted decoy and runs Chrome H2 Spider -> GOAWAY -> encrypted close_notify."""
    with ctx.workspace("t3_s08") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_decoy = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="decoy")

        decoy = ws.enter(
            MockTls13DecoyServer(
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_decoy.ca_cert,
                server_cert=ca_decoy.cert,
                server_key=ca_decoy.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )
        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "decoy.example",
                    "server_names": ["decoy.example"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                ca_cert_path=ca_decoy.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": "deadbeefcafebabe",
                    "spider_path": "/spider/check",
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_toml, timeout=15.0)
        assert cp.returncode != 0, "FallbackDetected must fail UK client handshake"

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: decoy.close_notify_received
                and any(f.frame_type == H2_GOAWAY for f in decoy.received_h2_frames)
                and any(f.frame_type == H2_HEADERS for f in decoy.received_h2_frames),
                timeout=5.0,
            )
            assert ok, "timed out waiting for Spider H2 GOAWAY + close_notify"
            frames = list(decoy.received_h2_frames)
            alerts = list(decoy.received_client_alerts)

        settings_non_ack = [
            parse_settings_payload(f)[1]
            for f in frames
            if f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK)
        ]
        assert list(CHROME_SETTINGS) in settings_non_ack, f"Chrome H2 SETTINGS mismatch: {settings_non_ack}"
        assert any(f.frame_type == H2_SETTINGS and (f.flags & FLAG_ACK) for f in frames), "missing SETTINGS ACK"
        wus = [parse_window_update_payload(f) for f in frames if f.frame_type == H2_WINDOW_UPDATE]
        assert CHROME_WINDOW_UPDATE in wus, f"Chrome WINDOW_UPDATE mismatch: {wus}"

        hdr_frame = next(f for f in frames if f.frame_type == H2_HEADERS)
        hpack_hdrs = hpack_decode_headers(extract_headers_fragment(hdr_frame))
        pseudos = [h.name for h in hpack_hdrs if h.name.startswith(":")]
        assert tuple(pseudos) == CHROME_PSEUDO_ORDER, f"Chrome pseudo order mismatch: {pseudos}"
        path_hdr = next(h for h in hpack_hdrs if h.name == ":path")
        assert path_hdr.value == "/spider/check" and path_hdr.value_huffman is True, (
            f"expected Huffman-encoded /spider/check, got {path_hdr}"
        )
        goaway_frame = next(f for f in frames if f.frame_type == H2_GOAWAY)
        assert parse_goaway_payload(goaway_frame)[:2] == (0, 0)
        assert alerts.count(("encrypted", 1, 0)) == 1, f"expected 1 close_notify, got {alerts}"


# ---------------------------------------------------------------------------
# T3-S09: F6 x F13 — Two-stage SIGHUP: safe [stealth] rotation + auth_skew_seconds
# ---------------------------------------------------------------------------

def t3_s09_f6_f13_sighup_rotates_short_id_server_names_and_preserves_replay(ctx: TestContext) -> None:
    """F6 x F13: Two-stage SIGHUP rotates short_id/server_names/limit_fallback_download and preserves StealthReplayCache safety under auth_skew_seconds change."""
    with ctx.workspace("t3_s09") as ws:
        s1 = make_secret()
        s2 = make_secret()
        key_path, pub, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        sid2 = "0123456789abcdef" if sid1 != "0123456789abcdef" else "fedcba9876543210"

        decoy = ws.enter(
            MockTcpProxyDecoyServer(
                response_bytes=b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nDECOYOK"
            )
        )
        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))
        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": s1, "short_id": sid1}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=15,
                limits={"replay_cache_window_seconds": 300},
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["alpha.example"],
                    "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 65536},
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="alpha.example",
            server_public_key=pub,
            short_id=sid1,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c1:
            c1.connect(unix_now=t0)
            c1.uk_v3_handshake("k1", s1, supports_padding=1)
            assert c1._built_ch is not None
            ch1_wire = c1._built_ch.wire_record

        rep1 = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, ch1_wire, shutdown_wr=True, timeout=5.0)
        assert b"DECOYOK" in rep1.raw_received
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1.0, timeout=5.0)

        # Stage 1: safe [stealth] + credential rotation
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k2", "secret": s2, "short_id": sid2}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=15,
                limits={"replay_cache_window_seconds": 300},
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["beta.example"],
                    "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 1024},
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1.0, timeout=10.0)

        # Old ch1_wire and old SNI alpha.example now fall back
        assert b"DECOYOK" in MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, ch1_wire, shutdown_wr=True, timeout=5.0).raw_received
        bad_sni = build_stealth_client_hello(
            sni="alpha.example",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(sid2),
            unix_now=int(time.time()),
        )
        assert b"DECOYOK" in MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, bad_sni.wire_record, shutdown_wr=True, timeout=5.0).raw_received

        t1 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="beta.example",
            server_public_key=pub,
            short_id=sid2,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c2:
            c2.connect(unix_now=t1)
            c2.uk_v3_handshake("k2", s2, supports_padding=1)
            assert c2._built_ch is not None
            ch2_wire = c2._built_ch.wire_record

        rep_before = srv.metric("uncrowned_king_server_stealth_replay_rejects_total")
        assert b"DECOYOK" in MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, ch2_wire, shutdown_wr=True, timeout=5.0).raw_received
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= rep_before + 1.0, timeout=5.0)

        # Stage 2: SIGHUP raising auth_skew_seconds=90 dynamically widens StealthReplayCache retention
        att_before = srv.metric("uncrowned_king_server_config_reload_attempts_total")
        succ_before = srv.metric("uncrowned_king_server_config_reload_successes_total")
        fail_before = srv.metric("uncrowned_king_server_config_reload_failures_total")
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k2", "secret": s2, "short_id": sid2}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=90,
                limits={"replay_cache_window_seconds": 300},
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["beta.example"],
                    "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 1024},
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= att_before + 1.0, timeout=10.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= succ_before + 1.0, timeout=10.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == fail_before

        # ch2_wire MUST remain rejected as a replay after SIGHUP widens auth_skew_seconds
        rep_stage2 = srv.metric("uncrowned_king_server_stealth_replay_rejects_total")
        assert b"DECOYOK" in MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, ch2_wire, shutdown_wr=True, timeout=5.0).raw_received
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= rep_stage2 + 1.0, timeout=5.0)

        # Dynamic StealthReplayCache retention sync: t1-60 admitted and its replay blocked
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="beta.example",
            server_public_key=pub,
            short_id=sid2,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as c_skew:
            c_skew.connect(unix_now=t1 - 60)
            c_skew.uk_v3_handshake("k2", s2, supports_padding=1)
            assert c_skew._built_ch is not None
            skew_wire = c_skew._built_ch.wire_record
        rep_skew = srv.metric("uncrowned_king_server_stealth_replay_rejects_total")
        assert b"DECOYOK" in MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, skew_wire, shutdown_wr=True, timeout=5.0).raw_received
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= rep_skew + 1.0, timeout=5.0)


# ---------------------------------------------------------------------------
# T3-S10: F7 x F8 — Chrome & Firefox against mirrored no-CCS 2-NST decoy
# ---------------------------------------------------------------------------

def t3_s10_f7_f8_chrome_and_firefox_against_mirrored_openssl_no_ccs_decoy(ctx: TestContext) -> None:
    """F7 x F8: Chrome GREASE ECH and Firefox_148 both complete against a mirrored no-CCS [0x0033, 0x002B] 2-NST decoy."""
    with ctx.workspace("t3_s10") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy = ws.enter(
            MockTls13DecoyServer(
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
                nst_mode="post_finished",
                nst_delay_s=0.6,
                nst_lens=[220, 220],
            )
        )
        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        decoy.wait_for_probe(timeout=10.0)
        srv.wait_ready(timeout=10.0)

        for fp in ("chrome", "firefox"):
            proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
            socks_port = free_tcp_port()
            cli_obs = free_tcp_port()
            cli_toml = ws.write_secret(
                f"cli_{fp}.toml",
                build_client_toml(
                    server_addr=proxy.addr,
                    key_id="k1",
                    secret=secret,
                    server_name="localhost",
                    observability_listen=f"127.0.0.1:{cli_obs}",
                    stealth={
                        "mode": "reality",
                        "fingerprint": fp,
                        "server_public_key": pub,
                        "short_id": sid,
                    },
                    extra={"keep_health_session": True, "max_carrier_sessions": 1},
                ),
            )
            with UkClientProcess(
                ctx.client_bin,
                cli_toml,
                socks_listen=f"127.0.0.1:{socks_port}",
                observability_listen=f"127.0.0.1:{cli_obs}",
            ) as cli:
                cli.wait_ready(require_session=True, timeout=15.0)
                st, _, body = Socks5Client.socks5_http_get(
                    "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/2048"
                )
                assert st == 200 and body == deterministic_bytes(2048)

                chs = _extract_client_hellos_from_wire(proxy.c2s_bytes(conn_id=0))
                assert chs, f"no ClientHello captured for {fp}"
                if fp == "chrome":
                    _assert_chrome_ch(chs[0])
                else:
                    _assert_firefox_148_ch(chs[0])

                recs = proxy.records_since(0)
                sh_recs = [r for r in recs if r[0] == "s2c" and r[1] == CT_HANDSHAKE]
                assert sh_recs, f"missing ServerHello for {fp}"
                _, sh_exts = _parse_server_hello_record_payload(sh_recs[0][3])
                assert sh_exts == [0x0033, 0x002B], f"SH ext order mismatch: {sh_exts}"
                s2c_ccs = [r for r in recs if r[0] == "s2c" and r[1] == CT_CHANGE_CIPHER_SPEC]
                assert len(s2c_ccs) == 0, f"expected 0 S2C CCS records, got {len(s2c_ccs)}"

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as wcli:
            wcli.connect()
            assert wcli.sh_ext_order == [0x0033, 0x002B]
            assert wcli.s2c_ccs_count == 0
            nsts = wcli.drain_post_hs_nst(timeout=2.0)
            assert nsts == [220, 220], f"expected 2 mirrored NSTs [220, 220], got {nsts}"


# ---------------------------------------------------------------------------
# T3-S11: F7 x F9 — Startup FallbackProfile probe handles HRR (secp384r1 + cookie)
# ---------------------------------------------------------------------------

def t3_s11_f7_f9_startup_probe_succeeds_against_hrr_secp384r1_decoy(ctx: TestContext) -> None:
    """F7 x F9: Startup FallbackProfile probe completes HRR (secp384r1 + cookie, single CCS) and mirrors ServerHello + 3-record flight."""
    with ctx.workspace("t3_s11") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy = ws.enter(
            MockTls13DecoyServer(
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
                flight_record_lens=[160, 800, 100],
                hrr_mode={"selected_group": GROUP_SECP384R1, "cookie": b"hrr-probe-ck"},
            )
        )
        probe_proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy.port))

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": probe_proxy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        decoy.wait_for_probe(timeout=10.0)
        srv.wait_ready(timeout=10.0)

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: len(decoy.received_client_hellos) >= 2, timeout=5.0)
            assert ok, "decoy did not receive CH1 and CH2"
            ch1, ch2 = decoy.received_client_hellos[0], decoy.received_client_hellos[1]

        assert ch1.random == ch2.random
        assert ch1.legacy_session_id == ch2.legacy_session_id
        assert ch1.cipher_suites == ch2.cipher_suites
        assert len(ch2.key_shares) == 1 and ch2.key_shares[0][0] == GROUP_SECP384R1
        assert len(ch2.key_shares[0][1]) == 97 and ch2.key_shares[0][1][0] == 0x04
        assert ch2.cookie == b"hrr-probe-ck"

        c2s_ccs = [r for r in probe_proxy.records_since(0) if r[0] == "c2s" and r[1] == CT_CHANGE_CIPHER_SPEC]
        assert len(c2s_ccs) == 1, f"expected exactly 1 C2S CCS during HRR probe, got {len(c2s_ccs)}"

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect()
            assert cli.sh_ext_order == [0x0033, 0x002B]
            assert cli.s2c_ccs_count == 0
            assert len(cli.s2c_flight_record_lens) == 3, (
                f"expected mirrored 3-record server flight, got {cli.s2c_flight_record_lens}"
            )


# ---------------------------------------------------------------------------
# T3-S12: F7 x F11(c) — Bare-IP decoy offline at startup -> WARN + backoff recovery
# ---------------------------------------------------------------------------

def t3_s12_f7_f11c_bare_ip_decoy_probe_backoff_recovery(ctx: TestContext) -> None:
    """F7 x F11(c): Bare-IP fallback_dest offline at startup emits WARN + probe_failures_total, recovers via backoff, and omits SNI."""
    with ctx.workspace("t3_s12") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy_port = free_tcp_port("127.0.0.1")

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": f"127.0.0.1:{decoy_port}",
                    "fallback_connect_timeout_seconds": 1,
                    "server_names": ["localhost"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)
        srv.wait_for_metric("uncrowned_king_server_stealth_probe_failures_total", lambda v: v >= 1.0, timeout=10.0)
        assert (
            srv.has_log_event("server.stealth.bare_ip_fallback_without_sni")
            or bool(srv.find_log_messages("fallback_sni"))
        ), f"expected bare-IP without fallback_sni warning in logs: {srv.logs_text()}"

        decoy = ws.enter(
            MockTls13DecoyServer(
                host="127.0.0.1",
                port=decoy_port,
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
            )
        )
        decoy.wait_for_probe(timeout=15.0)
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: len(decoy.received_client_hellos) >= 1, timeout=5.0)
            assert ok
            probe_ch = decoy.received_client_hellos[0]
        assert EXT_SERVER_NAME not in probe_ch.ext_order and probe_ch.sni is None, (
            f"bare-IP probe must omit SNI (0x0000), got sni={probe_ch.sni!r}"
        )

        srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=10.0)
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect()
            assert cli.sh_ext_order == [0x0033, 0x002B]
            assert cli.s2c_ccs_count == 0


# ---------------------------------------------------------------------------
# T3-S13: F8 x F9 — Firefox_148 HRR preserves all 15 extensions & single CCS
# ---------------------------------------------------------------------------

def t3_s13_f8_f9_firefox_148_hrr_preserves_all_15_exts_and_single_ccs(ctx: TestContext) -> None:
    """F8 x F9: Firefox_148 HRR (secp384r1 + cookie) preserves random, session_id, cipher_suites, all 15 extensions verbatim, and 1 CCS."""
    with ctx.workspace("t3_s13") as ws:
        secret = make_secret()
        _kp, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_decoy = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="decoy")

        decoy = ws.enter(
            MockTls13DecoyServer(
                hrr_mode={"selected_group": GROUP_SECP384R1, "cookie": b"ff-hrr-99"},
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_decoy.ca_cert,
                server_cert=ca_decoy.cert,
                server_key=ca_decoy.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy.port))
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=proxy.addr,
                ca_cert_path=ca_decoy.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                stealth={
                    "mode": "reality",
                    "fingerprint": "firefox",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/ff-hrr",
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_toml, timeout=15.0)
        assert cp.returncode != 0

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: len(decoy.received_client_hellos) == 2 and decoy.close_notify_received,
                timeout=5.0,
            )
            assert ok, "timed out waiting for Firefox HRR CH1/CH2 + close_notify"
            ch1, ch2 = decoy.received_client_hellos[0], decoy.received_client_hellos[1]

        _assert_firefox_148_ch(ch1)
        assert ch2.random == ch1.random
        assert ch2.legacy_session_id == ch1.legacy_session_id
        assert ch2.cipher_suites == ch1.cipher_suites
        assert EXT_SESSION_TICKET not in ch2.ext_order
        assert EXT_PSK_KEY_EXCHANGE_MODES not in ch2.ext_order
        assert [e for e in ch2.ext_order if e != EXT_COOKIE] == ch1.ext_order
        assert len(ch2.key_shares) == 1 and ch2.key_shares[0][0] == GROUP_SECP384R1
        assert len(ch2.key_shares[0][1]) == 97 and ch2.key_shares[0][1][0] == 0x04
        assert ch2.cookie == b"ff-hrr-99"

        ch1_exts = {t: d for t, d in ch1.extensions if t not in (EXT_KEY_SHARE, EXT_COOKIE)}
        ch2_exts = {t: d for t, d in ch2.extensions if t not in (EXT_KEY_SHARE, EXT_COOKIE)}
        assert ch2_exts == ch1_exts, "CH2 altered non-HRR extension bytes"

        c2s_ccs = [r for r in proxy.records_since(0) if r[0] == "c2s" and r[1] == CT_CHANGE_CIPHER_SPEC]
        assert len(c2s_ccs) == 1, f"expected 1 C2S CCS across HRR, got {len(c2s_ccs)}"


# ---------------------------------------------------------------------------
# T3-S14: F8 x F12 — Fingerprint-matched H2 Spider (Chrome vs Firefox)
# ---------------------------------------------------------------------------

def t3_s14_f8_f12_fingerprint_matched_h2_spider_chrome_vs_firefox(ctx: TestContext) -> None:
    """F8 x F12: REALITY Spider matches Chrome vs Firefox H2 SETTINGS, WINDOW_UPDATE, pseudo-header order, User-Agent, and Huffman HPACK."""
    with ctx.workspace("t3_s14") as ws:
        secret = make_secret()
        _kp, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_decoy = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="decoy")

        decoy = ws.enter(
            MockTls13DecoyServer(
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_decoy.ca_cert,
                server_cert=ca_decoy.cert,
                server_key=ca_decoy.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )

        # Run 1: Chrome
        chrome_toml = ws.write_secret(
            "cli_chrome.toml",
            build_client_toml(
                server_addr=decoy.addr,
                ca_cert_path=ca_decoy.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/portal/check",
                },
            ),
        )
        assert run_client_handshake(ctx.client_bin, chrome_toml, timeout=15.0).returncode != 0
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: (
                    len(decoy.received_h2_headers) >= 1
                    and len([a for a in decoy.received_client_alerts if a == ("encrypted", 1, 0)]) >= 1
                    and any(f.frame_type == H2_GOAWAY for f in decoy.received_h2_frames)
                ),
                timeout=5.0,
            )
            assert ok, "Chrome Spider did not complete"
            ch_chrome = decoy.received_client_hellos[0]
            chrome_frames = list(decoy.received_h2_frames)
            chrome_hdrs_list = list(decoy.received_h2_headers[0])
            n_ch = len(decoy.received_client_hellos)
            n_frames = len(decoy.received_h2_frames)
            n_hdrs = len(decoy.received_h2_headers)
            n_cn = len([a for a in decoy.received_client_alerts if a == ("encrypted", 1, 0)])

        _assert_chrome_ch(ch_chrome)
        assert any(
            f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK) and parse_settings_payload(f)[1] == list(CHROME_SETTINGS)
            for f in chrome_frames
        )
        assert any(
            f.frame_type == H2_WINDOW_UPDATE and parse_window_update_payload(f) == CHROME_WINDOW_UPDATE
            for f in chrome_frames
        )
        chrome_hpack = hpack_decode_headers(
            extract_headers_fragment(next(f for f in chrome_frames if f.frame_type == H2_HEADERS))
        )
        assert tuple(h.name for h in chrome_hpack if h.name.startswith(":")) == CHROME_PSEUDO_ORDER
        chrome_hdr_map = dict(chrome_hdrs_list)
        assert "Chrome/155.0.0.0" in chrome_hdr_map.get("user-agent", "")
        assert "148" not in chrome_hdr_map.get("user-agent", "")
        assert '"155"' in chrome_hdr_map.get("sec-ch-ua", "")
        assert '"148"' not in chrome_hdr_map.get("sec-ch-ua", "")
        assert next(h for h in chrome_hpack if h.name == ":path").value_huffman is True

        # Run 2: Firefox
        ff_toml = ws.write_secret(
            "cli_firefox.toml",
            build_client_toml(
                server_addr=decoy.addr,
                ca_cert_path=ca_decoy.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                stealth={
                    "mode": "reality",
                    "fingerprint": "firefox",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/portal/check",
                },
            ),
        )
        assert run_client_handshake(ctx.client_bin, ff_toml, timeout=15.0).returncode != 0
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: (
                    len(decoy.received_h2_headers) >= n_hdrs + 1
                    and len([a for a in decoy.received_client_alerts if a == ("encrypted", 1, 0)]) >= n_cn + 1
                    and any(f.frame_type == H2_GOAWAY for f in decoy.received_h2_frames[n_frames:])
                ),
                timeout=5.0,
            )
            assert ok, "Firefox Spider did not complete"
            ch_ff = decoy.received_client_hellos[n_ch]
            ff_frames = list(decoy.received_h2_frames[n_frames:])
            ff_hdrs_list = list(decoy.received_h2_headers[n_hdrs])

        _assert_firefox_148_ch(ch_ff)
        assert any(
            f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK) and parse_settings_payload(f)[1] == list(FIREFOX_SETTINGS)
            for f in ff_frames
        )
        assert any(
            f.frame_type == H2_WINDOW_UPDATE and parse_window_update_payload(f) == FIREFOX_WINDOW_UPDATE
            for f in ff_frames
        )
        ff_hpack = hpack_decode_headers(
            extract_headers_fragment(next(f for f in ff_frames if f.frame_type == H2_HEADERS))
        )
        assert tuple(h.name for h in ff_hpack if h.name.startswith(":")) == FIREFOX_PSEUDO_ORDER
        ff_hdr_map = dict(ff_hdrs_list)
        assert "Firefox/148.0" in ff_hdr_map.get("user-agent", "")
        assert "sec-ch-ua" not in ff_hdr_map
        assert next(h for h in ff_hpack if h.name == ":path").value_huffman is True


# ---------------------------------------------------------------------------
# T3-S15: F9 x F12 — HRR decoy completes into Huffman H2 Spider
# ---------------------------------------------------------------------------

def t3_s15_f9_f12_hrr_decoy_completes_into_huffman_h2_spider(ctx: TestContext) -> None:
    """F9 x F12: Chrome client completes HRR against CA-trusted decoy and proceeds into Huffman H2 Spider with zero UK bytes."""
    with ctx.workspace("t3_s15") as ws:
        secret = make_secret()
        _kp, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_decoy = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="decoy")

        decoy = ws.enter(
            MockTls13DecoyServer(
                hrr_mode={"selected_group": GROUP_SECP384R1, "cookie": b"spider-hrr"},
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_decoy.ca_cert,
                server_cert=ca_decoy.cert,
                server_key=ca_decoy.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=decoy.addr,
                ca_cert_path=ca_decoy.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/hrr/spider",
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_toml, timeout=15.0)
        assert_rejected(cp, context="HRR spider fallback client", expected_stderr="fallback")

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: (
                    len(decoy.received_client_hellos) == 2
                    and decoy.close_notify_received
                    and len(decoy.received_app_streams) >= 1
                    and len(decoy.received_h2_headers) >= 1
                    and any(f.frame_type == H2_GOAWAY for f in decoy.received_h2_frames)
                ),
                timeout=5.0,
            )
            assert ok
            ch2 = decoy.received_client_hellos[1]
            frames = list(decoy.received_h2_frames)
            hdr_list = list(decoy.received_h2_headers[0])
            app_streams = list(decoy.received_app_streams)

        assert ch2.key_shares[0][0] == GROUP_SECP384R1 and len(ch2.key_shares[0][1]) == 97
        assert ch2.cookie == b"spider-hrr"
        assert any(f.frame_type == H2_SETTINGS and (f.flags & FLAG_ACK) for f in frames)
        hpack_hdrs = hpack_decode_headers(
            extract_headers_fragment(next(f for f in frames if f.frame_type == H2_HEADERS))
        )
        hdr_by_name = {h.name: h for h in hpack_hdrs}
        assert hdr_by_name[":path"].value == "/hrr/spider" and hdr_by_name[":path"].value_huffman is True
        assert hdr_by_name["sec-fetch-mode"].value == "navigate" and hdr_by_name["sec-fetch-mode"].value_huffman is True
        assert hdr_by_name["sec-fetch-dest"].value == "document" and hdr_by_name["sec-fetch-dest"].value_huffman is True
        assert len(app_streams) == 1, f"expected 1 HRR spider app stream, got {len(app_streams)}"
        alpn, app_bytes, close_reason = app_streams[0]
        assert close_reason == "close_notify", f"expected close_notify, got {close_reason!r}"
        assert alpn == b"h2", f"expected h2 ALPN, got {alpn!r}"
        decoded = h2_decode_stream(app_bytes, expect_preface=True)
        assert decoded.preface_present is True
        assert decoded.trailing_bytes == b"", (
            f"unexpected unparsed trailing bytes after HRR H2 spider ({len(decoded.trailing_bytes)}B): "
            f"{decoded.trailing_bytes[:32].hex()}"
        )
        assert all(f.frame_type != H2_DATA for f in decoded.frames), (
            f"unexpected H2 DATA frame in HRR spider stream: {decoded.frames}"
        )
        assert any(err == 0 for _, err, _ in decoded.goaways), (
            f"expected GOAWAY(0) in HRR spider stream, got {decoded.goaways}"
        )
        assert b"uk/1" not in app_bytes
        assert b"k1" not in app_bytes
        assert secret.encode("utf-8") not in app_bytes
        assert all(b"uk/1" not in f.payload for f in frames)
        assert all("uk/1" not in k.lower() and "uk/1" not in v.lower() for k, v in hdr_list)
        assert all("uk/1" not in h.name.lower() and "uk/1" not in h.value.lower() for h in hpack_hdrs)


# ---------------------------------------------------------------------------
# T3-S16: F10 x F13 — UDS xver=2 fallback bidir idle & clamped download limit
# ---------------------------------------------------------------------------

def t3_s16_f10_f13_uds_xver2_fallback_bidirectional_idle_and_rate_limit(ctx: TestContext) -> None:
    """F10 x F13: UDS PROXY v2 fallback preserves bidirectional shared idle timer and clamped download TokenBucket."""
    with ctx.workspace("t3_s16") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        uds_path = ws.unix_socket_path("d16.sock")
        secret = make_secret()
        key_path, _pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        chunks = [(deterministic_bytes(512, seed=0x700 + i), 0.30) for i in range(7)]
        expected = b"".join(c for c, _ in chunks)

        decoy = ws.enter(MockTcpProxyDecoyServer(unix_path=uds_path, xver=2, slow_response_chunks=chunks))
        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": f"unix:{uds_path}",
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_idle_timeout_seconds": 1,
                    "limit_fallback_download": {
                        "after_bytes": 0,
                        "bytes_per_sec": 1024,
                        "burst_bytes": 512,
                    },
                    xver_key: 2,
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        decoy.wait_for_conn_events(1, timeout=10.0)
        srv.wait_ready(timeout=10.0)

        req = b"GET /slow-uds HTTP/1.1\r\nHost: localhost\r\n\r\n"
        t0 = time.monotonic()
        sock = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=15.0)
        try:
            src_port = sock.getsockname()[1]
            sock.sendall(req)  # No SHUT_WR; silent C2S while server streams > 1s idle
            res = read_until_close(sock, timeout=15.0, start_time=t0)
        finally:
            sock.close()

        assert res.raw_received == expected, f"got {len(res.raw_received)}B, expected {len(expected)}B"
        assert res.elapsed_s >= 2.3, f"expected TokenBucket >= 2.3s, got {res.elapsed_s:.2f}s"
        hdrs = wait_for_condition(
            lambda: [h for h in decoy.received_proxy_headers if h.src_port == src_port] or None,
            timeout=5.0,
            desc="PROXY v2 header on UDS",
        )
        assert hdrs[-1].version == 2 and hdrs[-1].command == "PROXY" and hdrs[-1].family == "TCP4"
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_active_fallbacks",
            lambda v: v == 0.0,
            timeout=5.0,
        )
        c2u, u2c = _fallback_direction_bytes(srv.get_metrics())
        assert c2u >= len(req) and u2c >= len(expected)


# ---------------------------------------------------------------------------
# T3-S17: F11(b) x F12 x F13 — Appended CA triggers H2 Spider + FallbackDetected
# ---------------------------------------------------------------------------

def t3_s17_f11b_f12_reality_appended_ca_triggers_h2_spider_and_metric(ctx: TestContext) -> None:
    """F11(b) x F12 x F13: Appended ca_cert_path trusts Decoy A (H2 Spider + phase="fallback_detected"), while untrusted Decoy B records phase="tls"."""
    with ctx.workspace("t3_s17") as ws:
        secret = make_secret()
        _kp, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_a = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="ca_a")
        ca_b = generate_test_certs(ws.path, san_dns=("decoy.example",), cn="decoy.example", prefix="ca_b")

        decoy_a = ws.enter(
            MockTls13DecoyServer(
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_a.ca_cert,
                server_cert=ca_a.cert,
                server_key=ca_a.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )
        decoy_b = ws.enter(
            MockTls13DecoyServer(
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_b.ca_cert,
                server_cert=ca_b.cert,
                server_key=ca_b.key,
                common_name="decoy.example",
                san_dns=("decoy.example",),
            )
        )

        # Client A against trusted appended CA_A
        socks_a = free_tcp_port()
        obs_a = free_tcp_port()
        toml_a = ws.write_secret(
            "cli_a.toml",
            build_client_toml(
                server_addr=decoy_a.addr,
                ca_cert_path=ca_a.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                observability_listen=f"127.0.0.1:{obs_a}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/appended-ca",
                },
                extra={"keep_health_session": True, "server_connect_retry_delay_millis": 200},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, toml_a, socks_listen=f"127.0.0.1:{socks_a}", observability_listen=f"127.0.0.1:{obs_a}"
        ) as cli_a:
            cli_a.wait_ready(require_session=False, timeout=10.0)
            cli_a.wait_for_metric(
                "uncrowned_king_client_endpoint_failures_total",
                lambda v: v >= 1.0,
                labels={"phase": "fallback_detected"},
                timeout=15.0,
            )
            assert cli_a.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "tls"}) == 0.0
            with decoy_a.conn_cond:
                ok = decoy_a.conn_cond.wait_for(
                    lambda: decoy_a.close_notify_received and len(decoy_a.received_h2_headers) >= 1,
                    timeout=5.0,
                )
                assert ok
                assert (":path", "/appended-ca") in decoy_a.received_h2_headers[0]
                assert any(f.frame_type == H2_SETTINGS and (f.flags & FLAG_ACK) for f in decoy_a.received_h2_frames)
                assert any(f.frame_type == H2_GOAWAY for f in decoy_a.received_h2_frames)

        # Client B with ca_a against untrusted Decoy B -> phase="tls", 0 H2 Spider frames
        socks_b = free_tcp_port()
        obs_b = free_tcp_port()
        toml_b = ws.write_secret(
            "cli_b.toml",
            build_client_toml(
                server_addr=decoy_b.addr,
                ca_cert_path=ca_a.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="decoy.example",
                observability_listen=f"127.0.0.1:{obs_b}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/appended-ca",
                },
                extra={"keep_health_session": True, "server_connect_retry_delay_millis": 200},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, toml_b, socks_listen=f"127.0.0.1:{socks_b}", observability_listen=f"127.0.0.1:{obs_b}"
        ) as cli_b:
            cli_b.wait_ready(require_session=False, timeout=10.0)
            cli_b.wait_for_metric(
                "uncrowned_king_client_endpoint_failures_total",
                lambda v: v >= 1.0,
                labels={"phase": "tls"},
                timeout=15.0,
            )
            assert cli_b.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "fallback_detected"}) == 0.0
            assert len(decoy_b.received_h2_frames) == 0


# ---------------------------------------------------------------------------
# T3-S18: F13 x F14 — keygen -i, config-check parity, xver=1 & SIGHUP server_names
# ---------------------------------------------------------------------------

def t3_s18_f13_f14_keygen_i_derived_key_plus_helm_and_sighup_parity(ctx: TestContext) -> None:
    """F13 x F14: keygen -i derivation, config-check parity, PROXY v1 xver=1, and SIGHUP server_names live enforcement."""
    with ctx.workspace("t3_s18") as ws:
        secret = make_secret()
        key_path, pub1, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        priv_hex = key_path.read_text(encoding="utf-8").strip()
        stat_before = key_path.stat()

        in_flag = resolve_keygen_in_flag(ctx.server_bin, ctx=ctx)
        for arg in (str(key_path), priv_hex):
            rc, out, err, parsed = run_keygen(ctx.server_bin, [in_flag, arg])
            assert rc == 0, f"keygen {in_flag} failed (rc={rc}): {out!r} {err!r}"
            assert parsed.get("server_public_key") == pub1
        stat_after = key_path.stat()
        assert (stat_after.st_mode & 0o777) == 0o600
        assert key_path.read_text(encoding="utf-8").strip() == priv_hex
        assert stat_after.st_mtime_ns == stat_before.st_mtime_ns

        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        decoy = ws.enter(MockTcpProxyDecoyServer(xver=1, echo=True))
        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))
        certs = ws.generate_certs()
        pin = cert_sha256_der(certs.cert)

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()

        # Config-check parity matrix
        valid_cfg = ws.write_secret(
            "valid_reality.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid1}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["s1.example"],
                    xver_key: 1,
                },
            ),
        )
        assert run_config_check(ctx.server_bin, valid_cfg).returncode == 0

        bad_xver = ws.write_secret(
            "bad_xver.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid1}],
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    xver_key: 3,
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.server_bin, bad_xver),
            context="xver=3",
            expected_stderr="xver",
        )

        bad_quic = ws.write_secret(
            "bad_quic.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                quic_listen=f"127.0.0.1:{free_tcp_port()}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid1}],
                stealth={
                    "mode": "own_cert",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.server_bin, bad_quic),
            context="stealth + quic_listen",
            expected_stderr="quic_listen",
        )

        bad_perm_key = ws.write_secret("perm0644.key", priv_hex + "\n", mode=0o644)
        bad_perm = ws.write_secret(
            "bad_perm.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid1}],
                stealth={
                    "mode": "reality",
                    "private_key_path": bad_perm_key,
                    "fallback_dest": decoy.addr,
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.server_bin, bad_perm),
            context="0644 stealth private key",
            expected_stderr="must not be accessible by group or other users",
        )

        bad_no_pin = ws.write_secret(
            "bad_no_pin.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                stealth={"mode": "pinned_self_signed", "server_public_key": pub1, "short_id": sid1},
            ),
        )
        assert_rejected(
            run_config_check(ctx.client_bin, bad_no_pin),
            context="pinned_self_signed without pin",
            expected_stderr="pinned_cert_sha256",
        )

        bad_real_pin = ws.write_secret(
            "bad_real_pin.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                stealth={
                    "mode": "reality",
                    "server_public_key": pub1,
                    "short_id": sid1,
                    "pinned_cert_sha256": [pin],
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.client_bin, bad_real_pin),
            context="reality with pinned_cert_sha256",
            expected_stderr="pinned_cert_sha256",
        )

        # Live server + client + xver=1 probe + SIGHUP server_names
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, valid_cfg, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        decoy.wait_for_conn_events(1, timeout=10.0)
        srv.wait_ready(timeout=10.0)

        socks1 = free_tcp_port()
        obs1 = free_tcp_port()
        cli1_toml = ws.write_secret(
            "cli1.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                server_name="s1.example",
                observability_listen=f"127.0.0.1:{obs1}",
                stealth={"mode": "reality", "fingerprint": "chrome", "server_public_key": pub1, "short_id": sid1},
                extra={"keep_health_session": True},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, cli1_toml, socks_listen=f"127.0.0.1:{socks1}", observability_listen=f"127.0.0.1:{obs1}"
        ) as cli1:
            cli1.wait_ready(require_session=True, timeout=15.0)
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks1, "127.0.0.1", http_srv.port, path="/bytes/1024"
            )
            assert st == 200 and body == deterministic_bytes(1024)

        raw_probe = b"GET /xver1 HTTP/1.1\r\nHost: s1.example\r\n\r\n"
        with MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=5.0) as ps:
            ps_port = ps.getsockname()[1]
            ps.sendall(raw_probe)
            ps.shutdown(socket.SHUT_WR)
            assert read_until_close(ps, timeout=5.0).raw_received == raw_probe
        h1 = wait_for_condition(
            lambda: [h for h in decoy.received_proxy_headers if h.src_port == ps_port] or None,
            timeout=5.0,
            desc="PROXY v1 header",
        )
        assert h1[-1].version == 1 and h1[-1].family == "TCP4" and h1[-1].src_addr == "127.0.0.1"

        # SIGHUP server_names -> ["s2.example"]
        ws.write_secret(
            "valid_reality.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid1}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["s2.example"],
                    xver_key: 1,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1.0, timeout=10.0)

        socks2 = free_tcp_port()
        obs2 = free_tcp_port()
        cli2_toml = ws.write_secret(
            "cli2.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=secret,
                server_name="s2.example",
                observability_listen=f"127.0.0.1:{obs2}",
                stealth={"mode": "reality", "fingerprint": "chrome", "server_public_key": pub1, "short_id": sid1},
                extra={"keep_health_session": True},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, cli2_toml, socks_listen=f"127.0.0.1:{socks2}", observability_listen=f"127.0.0.1:{obs2}"
        ) as cli2:
            cli2.wait_ready(require_session=True, timeout=15.0)
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks2, "127.0.0.1", http_srv.port, path="/bytes/1024"
            )
            assert st == 200 and body == deterministic_bytes(1024)

        old_sni_ch = build_stealth_client_hello(
            sni="s1.example",
            server_public_key=bytes.fromhex(pub1),
            short_id=bytes.fromhex(sid1),
            unix_now=int(time.time()),
        )
        with MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=5.0) as ps2:
            ps2_port = ps2.getsockname()[1]
            ps2.sendall(old_sni_ch.wire_record)
            ps2.shutdown(socket.SHUT_WR)
            assert read_until_close(ps2, timeout=5.0).raw_received == old_sni_ch.wire_record
        h2 = wait_for_condition(
            lambda: [h for h in decoy.received_proxy_headers if h.src_port == ps2_port] or None,
            timeout=5.0,
            desc="PROXY v1 header after SIGHUP SNI removal",
        )
        assert h2[-1].version == 1 and h2[-1].family == "TCP4"


def collect_tests(_ctx: TestContext) -> List[E2ETestCase]:
    return [
        E2ETestCase(
            name="t3_s01_f1_f11a_padded_open_and_unpadded_steady_wire_profile",
            tier=3,
            requirement="F1+F11(a)",
            fn=t3_s01_f1_f11a_padded_open_and_unpadded_steady_wire_profile,
            description="Padded TCP_OPEN/open-ack followed by unpadded single-record steady-state vectored coalescing.",
        ),
        E2ETestCase(
            name="t3_s02_f1_f5_vectored_relay_then_encrypted_close_notify",
            tier=3,
            requirement="F1+F5",
            fn=t3_s02_f1_f5_vectored_relay_then_encrypted_close_notify,
            description="Steady-state vectored relay coalescing followed by SIGTERM encrypted close_notify.",
        ),
        E2ETestCase(
            name="t3_s03_f2_f3_timeout_raw_wire_fallback_releases_pre_auth_guard",
            tier=3,
            requirement="F2+F3",
            fn=t3_s03_f2_f3_timeout_raw_wire_fallback_releases_pre_auth_guard,
            description="8 timed-out incomplete ClientHellos forward raw_wire and release pre_auth_guard for legit client.",
        ),
        E2ETestCase(
            name="t3_s04_f2_f10_partial_prefix_fallback_respects_idle_and_rate_limit",
            tier=3,
            requirement="F2+F10",
            fn=t3_s04_f2_f10_partial_prefix_fallback_respects_idle_and_rate_limit,
            description="EOF partial prefix forwards raw_wire immediately and honors shared idle timer + clamped TokenBucket.",
        ),
        E2ETestCase(
            name="t3_s05_f3_f13_high_concurrency_fallback_metrics_and_uds_xver2",
            tier=3,
            requirement="F3+F13",
            fn=t3_s05_f3_f13_high_concurrency_fallback_metrics_and_uds_xver2,
            description="16 held UDS PROXY v2 fallbacks exceed pre-auth caps without blocking legit client and emit fallback metrics.",
        ),
        E2ETestCase(
            name="t3_s06_f4_f5_useless_cap_and_post_hs_ccs_emit_exact_alert_10",
            tier=3,
            requirement="F4+F5",
            fn=t3_s06_f4_f5_useless_cap_and_post_hs_ccs_emit_exact_alert_10,
            description="32 useless records ok, 33rd and post-hs CCS emit encrypted alert(10), pre-auth fallback emits 0 alerts.",
        ),
        E2ETestCase(
            name="t3_s07_f4_f7_mirrored_multi_nst_under_useless_record_budget",
            tier=3,
            requirement="F4+F7",
            fn=t3_s07_f4_f7_mirrored_multi_nst_under_useless_record_budget,
            description="Mirrored 4 post-Finished NSTs do not exhaust MAX_USELESS_RECORDS=32 budget.",
        ),
        E2ETestCase(
            name="t3_s08_f5_f12_reality_spider_clean_goaway_and_close_notify",
            tier=3,
            requirement="F5+F12",
            fn=t3_s08_f5_f12_reality_spider_clean_goaway_and_close_notify,
            description="CA-trusted REALITY fallback runs Chrome H2 Spider -> GOAWAY -> encrypted close_notify.",
        ),
        E2ETestCase(
            name="t3_s09_f6_f13_sighup_rotates_short_id_server_names_and_preserves_replay",
            tier=3,
            requirement="F6+F13",
            fn=t3_s09_f6_f13_sighup_rotates_short_id_server_names_and_preserves_replay,
            description="Two-stage SIGHUP rotates short_id/server_names/fallback limit and preserves replay protection across auth_skew_seconds.",
        ),
        E2ETestCase(
            name="t3_s10_f7_f8_chrome_and_firefox_against_mirrored_openssl_no_ccs_decoy",
            tier=3,
            requirement="F7+F8",
            fn=t3_s10_f7_f8_chrome_and_firefox_against_mirrored_openssl_no_ccs_decoy,
            description="Chrome GREASE ECH and Firefox_148 relay against mirrored no-CCS [0x0033, 0x002B] 2-NST decoy.",
        ),
        E2ETestCase(
            name="t3_s11_f7_f9_startup_probe_succeeds_against_hrr_secp384r1_decoy",
            tier=3,
            requirement="F7+F9",
            fn=t3_s11_f7_f9_startup_probe_succeeds_against_hrr_secp384r1_decoy,
            description="Startup FallbackProfile probe handles HRR (secp384r1 + cookie, 1 CCS) and mirrors 3-record flight.",
        ),
        E2ETestCase(
            name="t3_s12_f7_f11c_bare_ip_decoy_probe_backoff_recovery",
            tier=3,
            requirement="F7+F11(c)+F11(d)",
            fn=t3_s12_f7_f11c_bare_ip_decoy_probe_backoff_recovery,
            description="Bare-IP decoy offline at startup logs WARN, increments probe_failures_total, recovers via backoff, and omits SNI.",
        ),
        E2ETestCase(
            name="t3_s13_f8_f9_firefox_148_hrr_preserves_all_15_exts_and_single_ccs",
            tier=3,
            requirement="F8+F9",
            fn=t3_s13_f8_f9_firefox_148_hrr_preserves_all_15_exts_and_single_ccs,
            description="Firefox_148 HRR preserves random, session_id, cipher_suites, all 15 extensions verbatim, and 1 CCS.",
        ),
        E2ETestCase(
            name="t3_s14_f8_f12_fingerprint_matched_h2_spider_chrome_vs_firefox",
            tier=3,
            requirement="F8+F12",
            fn=t3_s14_f8_f12_fingerprint_matched_h2_spider_chrome_vs_firefox,
            description="Chrome vs Firefox REALITY Spider profiles match H2 SETTINGS, WINDOW_UPDATE, pseudo-headers, UA, and Huffman.",
        ),
        E2ETestCase(
            name="t3_s15_f9_f12_hrr_decoy_completes_into_huffman_h2_spider",
            tier=3,
            requirement="F9+F12",
            fn=t3_s15_f9_f12_hrr_decoy_completes_into_huffman_h2_spider,
            description="HRR decoy completes into Chrome Huffman H2 Spider with zero UK bytes on the wire.",
        ),
        E2ETestCase(
            name="t3_s16_f10_f13_uds_xver2_fallback_bidirectional_idle_and_rate_limit",
            tier=3,
            requirement="F10+F13",
            fn=t3_s16_f10_f13_uds_xver2_fallback_bidirectional_idle_and_rate_limit,
            description="UDS PROXY v2 fallback preserves bidirectional shared idle timer and clamped download TokenBucket.",
        ),
        E2ETestCase(
            name="t3_s17_f11b_f12_reality_appended_ca_triggers_h2_spider_and_metric",
            tier=3,
            requirement="F11(b)+F12+F13",
            fn=t3_s17_f11b_f12_reality_appended_ca_triggers_h2_spider_and_metric,
            description="Appended ca_cert_path trusts Decoy A (H2 Spider + fallback_detected) while untrusted Decoy B emits phase=tls.",
        ),
        E2ETestCase(
            name="t3_s18_f13_f14_keygen_i_derived_key_plus_helm_and_sighup_parity",
            tier=3,
            requirement="F13+F14",
            fn=t3_s18_f13_f14_keygen_i_derived_key_plus_helm_and_sighup_parity,
            description="keygen -i derivation, config-check parity, PROXY v1 xver=1, and SIGHUP server_names enforcement.",
        ),
    ]
