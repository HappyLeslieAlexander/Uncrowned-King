"""Tier 4: Realistic Application Workload E2E Scenarios for Stealth / REALITY (F1–F14).

Covers 8 end-to-end concurrent application workload scenarios (t4_s01 .. t4_s08):
  t4_s01: Concurrent Chrome & Firefox mixed HTTP/UDP workload in REALITY mirroring mode
  t4_s02: Active censorship probe storm (HTTP/TLS1.2/sid=0/EOF/timeout/replay/CCS) during legit relay
  t4_s03: Live SIGHUP rotation of short_id, server_names, limit_fallback_download, auth_skew_seconds under load
  t4_s04: Real-site MITM HRR (secp384r1) + Huffman H2 Spider + FallbackDetected failover to secondary server
  t4_s05: Local Nginx-style UDS fallback_dest + PROXY xver=2 + own_cert + slow bidir decoy download
  t4_s06: Graceful SIGTERM drain of 4 concurrent stealth /slow streams with encrypted close_notify
  t4_s07: Delayed decoy startup recovery via exponential backoff and mirrored profile convergence
  t4_s08: Multi-credential keygen -i provisioning, curl --socks5-hostname, and SSRF metadata block
"""

import hashlib
import shutil
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from .uk_harness import (
        E2ETestCase,
        EphemeralWorkspace,
        LocalHttpServer,
        LocalTcpEchoServer,
        LocalUdpEchoServer,
        TestContext,
        UkClientProcess,
        UkServerProcess,
        allow_loopback_policy,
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
        run_keygen,
        wait_for_condition,
    )
    from .uk_http2 import (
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
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        CT_HANDSHAKE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SERVER_NAME,
        EXT_SESSION_TICKET,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        GROUP_X25519,
        GROUP_X25519_MLKEM768,
        MockTls13DecoyServer,
        ParsedClientHello,
        TlsAlertError,
        UkProtocolError,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
        parse_client_hello_record,
    )
    from .uk_wire import (
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        Socks5Error,
        WireRecorderProxy,
        build_tls12_client_hello,
        read_until_close,
    )
except ImportError:
    from uk_harness import (
        E2ETestCase,
        EphemeralWorkspace,
        LocalHttpServer,
        LocalTcpEchoServer,
        LocalUdpEchoServer,
        TestContext,
        UkClientProcess,
        UkServerProcess,
        allow_loopback_policy,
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
        run_keygen,
        wait_for_condition,
    )
    from uk_http2 import (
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
        CT_APPLICATION_DATA,
        CT_CHANGE_CIPHER_SPEC,
        CT_HANDSHAKE,
        EXT_PSK_KEY_EXCHANGE_MODES,
        EXT_SERVER_NAME,
        EXT_SESSION_TICKET,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
        GROUP_X25519,
        GROUP_X25519_MLKEM768,
        MockTls13DecoyServer,
        ParsedClientHello,
        TlsAlertError,
        UkProtocolError,
        UkStealthWireClient,
        build_stealth_client_hello,
        is_valid_x25519_grease_enc,
        parse_client_hello_record,
    )
    from uk_wire import (
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        Socks5Error,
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


def _close_sockets(sockets: Sequence[socket.socket]) -> None:
    for s in sockets:
        try:
            s.close()
        except OSError:
            pass


def _recv_exact_bytes(sock: socket.socket, n: int, timeout: float = 10.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n}B, got EOF at {len(buf)}B")
        buf += chunk
    return bytes(buf)


def _provision_stealth_key(
    ws: EphemeralWorkspace, server_bin: Path, filename: str = "stealth.key"
) -> Tuple[Path, str, str]:
    key_path = ws.path / filename
    rc, stdout, stderr, parsed = run_keygen(server_bin, ["--out-key", str(key_path)])
    assert rc == 0, f"keygen failed (rc={rc}): stdout={stdout!r}, stderr={stderr!r}"
    return key_path, str(parsed["server_public_key"]), str(parsed["short_id"])


def _extract_client_hellos_from_wire(wire: bytes) -> List[ParsedClientHello]:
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


def _extract_client_hellos_by_conn(proxy: WireRecorderProxy) -> List[ParsedClientHello]:
    conn_ids = sorted({cid for cid, direction, _, _ in proxy.chunks() if direction == "c2s"})
    out: List[ParsedClientHello] = []
    for cid in conn_ids:
        out.extend(_extract_client_hellos_from_wire(proxy.c2s_bytes(conn_id=cid)))
    return out


def _fallback_direction_bytes(metrics_text: str) -> Tuple[float, float]:
    assert "# HELP uncrowned_king_server_stealth_fallback_bytes_total" in metrics_text, (
        "missing # HELP uncrowned_king_server_stealth_fallback_bytes_total"
    )
    parsed = parse_prometheus_metrics(metrics_text)
    for c2u_lbl, u2c_lbl in (
        ("client_to_upstream", "upstream_to_client"),
        ("client_to_target", "target_to_client"),
    ):
        k_c2u = ("uncrowned_king_server_stealth_fallback_bytes_total", (("direction", c2u_lbl),))
        k_u2c = ("uncrowned_king_server_stealth_fallback_bytes_total", (("direction", u2c_lbl),))
        if k_c2u in parsed or k_u2c in parsed:
            return parsed.get(k_c2u, 0.0), parsed.get(k_u2c, 0.0)
    raise AssertionError("fallback_bytes_total direction labels missing")


def _assert_coalesced_bulk_records(
    recs: Sequence[Tuple[str, int, int, bytes, int]],
    *,
    max_small_per_dir: int,
    min_large_s2c: int = 1,
) -> None:
    """Verify poll_write_vectored coalescing across multi-flow bulk traffic.

    Excludes valid MAX_PLAINTEXT_LEN (16406B wire) tail remainders and bounded
    per-flow TCP_CLOSE / PING frames so only systematic header-split regressions fail.
    """
    app = [r for r in recs if r[1] == CT_APPLICATION_DATA]
    s2c_large = sum(1 for r in app if r[0] == "s2c" and r[4] > 200)
    assert s2c_large >= min_large_s2c, (
        f"expected >= {min_large_s2c} large S2C coalesced records, got {s2c_large}"
    )
    for direction in ("c2s", "s2c"):
        d_recs = [r for r in app if r[0] == direction]
        small_unexplained = 0
        for i, rec in enumerate(d_recs):
            w = rec[4]
            if 27 <= w <= 36:
                # 16406B = 5B TLS hdr + 16384B MAX_PLAINTEXT_LEN + 17B AEAD tag+ct
                if i > 0 and d_recs[i - 1][4] == 16406:
                    continue
                small_unexplained += 1
        assert small_unexplained <= max_small_per_dir, (
            f"too many small ({small_unexplained} > {max_small_per_dir}) {direction} records "
            f"(possible poll_write_vectored header-split regression)"
        )


def _socks5_http_get_streaming(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    path: str,
    *,
    started_event: Optional[threading.Event] = None,
    min_trigger_bytes: int = 32768,
    timeout: float = 25.0,
) -> Tuple[int, bytes]:
    sock = Socks5Client.socks5_connect(socks_host, socks_port, target_host, target_port, timeout=timeout)
    try:
        sock.settimeout(timeout)
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(req)
        raw = bytearray()
        hdr_end = -1
        while hdr_end < 0:
            chunk = sock.recv(8192)
            if not chunk:
                raise EOFError("EOF before HTTP response headers")
            raw += chunk
            hdr_end = raw.find(b"\r\n\r\n")
        hdr_bytes = bytes(raw[:hdr_end])
        body = bytearray(raw[hdr_end + 4 :])
        lines = hdr_bytes.decode("latin1").split("\r\n")
        status = int(lines[0].split()[1])
        content_len: Optional[int] = None
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "content-length":
                    content_len = int(v.strip())
        if started_event is not None and len(body) >= min_trigger_bytes:
            started_event.set()
        while content_len is None or len(body) < content_len:
            chunk = sock.recv(16384)
            if not chunk:
                break
            body += chunk
            if started_event is not None and len(body) >= min_trigger_bytes:
                started_event.set()
        if content_len is not None:
            return status, bytes(body[:content_len])
        return status, bytes(body)
    finally:
        sock.close()


def _is_chrome_ch(ch: ParsedClientHello) -> bool:
    return (
        ch.grease_ech is not None
        and ch.grease_ech["aead_id"] == 0x0001
        and is_valid_x25519_grease_enc(ch.grease_ech["enc"])
        and 0x0807 not in ch.signature_algorithms
        and ch.alpn == [b"h2", b"http/1.1"]
    )


def _is_firefox_148_ch(ch: ParsedClientHello) -> bool:
    if ch.ext_order != FIREFOX_148_EXT_ORDER:
        return False
    if EXT_SESSION_TICKET in ch.ext_order or EXT_PSK_KEY_EXCHANGE_MODES in ch.ext_order:
        return False
    ks_groups = [g for g, _ in ch.key_shares]
    if ks_groups != [GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1]:
        return False
    ks = dict(ch.key_shares)
    return len(ks[GROUP_X25519]) == 32 and ks[GROUP_X25519_MLKEM768][-32:] == ks[GROUP_X25519]


# ---------------------------------------------------------------------------
# T4-S01: Concurrent Chrome & Firefox Mixed HTTP + UDP Workload in REALITY
# ---------------------------------------------------------------------------

def t4_s01_stealth_reality_chrome_firefox_concurrent_mixed_workload(ctx: TestContext) -> None:
    """Concurrent Chrome + Firefox uk-clients run 16 HTTP GET/POST + 8 UDP bursts in REALITY mirroring mode."""
    with ctx.workspace("t4_s01") as ws:
        s1 = make_secret()
        s2 = make_secret()
        key_path, pub, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        sid2 = "0123456789abcdef" if sid1 != "0123456789abcdef" else "fedcba9876543210"

        decoy = ws.enter(
            MockTls13DecoyServer(
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
                nst_mode="post_finished",
                nst_lens=[210, 210],
                nst_delay_s=0.45,
                http2_mode=True,
            )
        )
        http_srv = ws.enter(LocalHttpServer())
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        udp_srv = ws.enter(LocalUdpEchoServer())
        policy_toml = ws.write_secret(
            "policy.toml",
            allow_loopback_policy(ports=[http_srv.port, echo_srv.port, udp_srv.port]),
        )

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[
                    {"key_id": "k1", "secret": s1, "short_id": sid1},
                    {"key_id": "k2", "secret": s2, "short_id": sid2},
                ],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                limits={"max_sessions": 64, "max_streams": 64},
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

        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        socks_c = free_tcp_port()
        obs_c = free_tcp_port()
        socks_f = free_tcp_port()
        obs_f = free_tcp_port()

        cli_c_toml = ws.write_secret(
            "cli_chrome.toml",
            build_client_toml(
                server_addr=proxy.addr,
                key_id="k1",
                secret=s1,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{obs_c}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid1,
                },
                extra={"max_carrier_sessions": 2, "keep_health_session": True},
            ),
        )
        cli_f_toml = ws.write_secret(
            "cli_firefox.toml",
            build_client_toml(
                server_addr=proxy.addr,
                key_id="k2",
                secret=s2,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{obs_f}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "firefox",
                    "server_public_key": pub,
                    "short_id": sid2,
                },
                extra={"max_carrier_sessions": 2, "keep_health_session": True},
            ),
        )
        cli_c = ws.enter(
            UkClientProcess(ctx.client_bin, cli_c_toml, socks_listen=f"127.0.0.1:{socks_c}", observability_listen=f"127.0.0.1:{obs_c}")
        )
        cli_f = ws.enter(
            UkClientProcess(ctx.client_bin, cli_f_toml, socks_listen=f"127.0.0.1:{socks_f}", observability_listen=f"127.0.0.1:{obs_f}")
        )
        cli_c.wait_ready(require_session=True, timeout=15.0)
        cli_f.wait_ready(require_session=True, timeout=15.0)

        # F8 Chrome & Firefox ClientHello checks (per-connection to avoid partial-record concat hazard)
        chs = _extract_client_hellos_by_conn(proxy)
        assert any(_is_chrome_ch(ch) for ch in chs), "missing valid Chrome ClientHello"
        assert any(_is_firefox_148_ch(ch) for ch in chs), "missing valid Firefox_148 ClientHello"

        # F7 Mirroring check via UkStealthWireClient
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid1,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as wcli:
            wcli.connect()
            assert wcli.sh_ext_order == [0x0033, 0x002B]
            assert wcli.s2c_ccs_count == 0
            assert wcli.drain_post_hs_nst(timeout=2.0) == [210, 210]

        # F11(a) padded TCP_OPEN/open-ack + F1 steady-state coalescing on single flow
        mark0 = proxy.mark()
        esock = Socks5Client.socks5_connect("127.0.0.1", socks_c, "127.0.0.1", echo_srv.port)
        try:
            open_recs = proxy.wait_for_records(
                lambda rs: (
                    any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA for r in rs[mark0:])
                    and any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in rs[mark0:])
                ),
                timeout=5.0,
            )[mark0:]
            c2s_open = [r for r in open_recs if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA]
            s2c_open = [r for r in open_recs if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA]
            assert c2s_open[0][4] >= 90, f"TCP_OPEN not padded: {c2s_open[0][4]}B"
            assert s2c_open[0][4] >= 85, f"open-ack not padded: {s2c_open[0][4]}B"

            for idx in range(8):
                chunk = deterministic_bytes(2560, seed=0xB00 + idx)
                esock.sendall(chunk)
                assert _recv_exact_bytes(esock, len(chunk)) == chunk

            mark1 = proxy.mark()
            steady_msg = deterministic_bytes(4096, seed=0xB99)
            esock.sendall(steady_msg)
            assert _recv_exact_bytes(esock, 4096) == steady_msg
            steady_recs = proxy.wait_for_records(
                lambda rs: (
                    any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA for r in rs[mark1:])
                    and any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in rs[mark1:])
                ),
                timeout=5.0,
            )[mark1:]
            app_steady = [r for r in steady_recs if r[1] == CT_APPLICATION_DATA]
            assert all(r[4] > 40 for r in app_steady), f"small record in steady state: {[r[4] for r in app_steady]}"
            c2s_s = [r for r in app_steady if r[0] == "c2s"]
            s2c_s = [r for r in app_steady if r[0] == "s2c"]
            assert 1 <= len(c2s_s) <= 2, f"unexpected C2S steady record count: {[r[4] for r in c2s_s]}"
            assert 1 <= len(s2c_s) <= 2, f"unexpected S2C steady record count: {[r[4] for r in s2c_s]}"
            c2s_total = sum(r[4] for r in c2s_s)
            s2c_total = sum(r[4] for r in s2c_s)
            assert 4096 + 22 * len(c2s_s) <= c2s_total <= 4096 + 39 * len(c2s_s), (
                f"C2S steady total wire len {c2s_total}B outside coalesced unpadded budget: {[r[4] for r in c2s_s]}"
            )
            assert 4096 + 22 * len(s2c_s) <= s2c_total <= 4096 + 39 * len(s2c_s), (
                f"S2C steady total wire len {s2c_total}B outside coalesced unpadded budget: {[r[4] for r in s2c_s]}"
            )
            if len(c2s_s) == 1:
                assert 4118 <= c2s_s[0][4] <= 4135
            if len(s2c_s) == 1:
                assert 4118 <= s2c_s[0][4] <= 4135
        finally:
            esock.close()

        # F14 24 concurrent HTTP + UDP workers across Chrome and Firefox clients
        barrier = threading.Barrier(24)
        errors: List[str] = []
        completed: Dict[str, int] = {"http": 0, "udp": 0}
        err_lock = threading.Lock()

        def _http_worker(worker_id: int) -> None:
            try:
                sp = socks_c if worker_id % 2 == 0 else socks_f
                barrier.wait(timeout=15.0)
                if worker_id % 4 == 3:
                    body = deterministic_bytes(32768 + worker_id * 1024, seed=0xC00 + worker_id)
                    st, _, resp = Socks5Client.socks5_http_post(
                        "127.0.0.1", sp, "127.0.0.1", http_srv.port, path="/sha256", body=body, timeout=20.0
                    )
                    assert st == 200 and resp.decode("ascii") == hashlib.sha256(body).hexdigest()
                else:
                    sz = 1024 * (1 << (worker_id % 7)) * 4  # 4 KiB .. 256 KiB
                    st, _, resp = Socks5Client.socks5_http_get(
                        "127.0.0.1", sp, "127.0.0.1", http_srv.port, path=f"/bytes/{sz}", timeout=20.0
                    )
                    assert st == 200 and hashlib.sha256(resp).digest() == hashlib.sha256(deterministic_bytes(sz)).digest()
                with err_lock:
                    completed["http"] += 1
            except Exception as exc:
                with err_lock:
                    errors.append(f"http-{worker_id}: {exc!r}")

        def _udp_worker(worker_id: int) -> None:
            try:
                sp = socks_c if worker_id % 2 == 0 else socks_f
                pkts = [deterministic_bytes(512 + (j * 64), seed=0xD00 + worker_id * 16 + j) for j in range(8)]
                barrier.wait(timeout=15.0)
                echoed = Socks5Client.socks5_udp_exchange(
                    "127.0.0.1", sp, "127.0.0.1", udp_srv.port, pkts, timeout=15.0
                )
                assert echoed == pkts, f"UDP echo mismatch on worker {worker_id}"
                with err_lock:
                    completed["udp"] += 1
            except Exception as exc:
                with err_lock:
                    errors.append(f"udp-{worker_id}: {exc!r}")

        threads = [threading.Thread(target=_http_worker, args=(i,), daemon=True) for i in range(16)] + [
            threading.Thread(target=_udp_worker, args=(i,), daemon=True) for i in range(8)
        ]
        for t in threads:
            t.start()
        for idx, t in enumerate(threads):
            t.join(timeout=30.0)
            assert not t.is_alive(), f"t4_s01 worker thread[{idx}] timed out"
        assert not errors, f"mixed workload errors: {errors}"
        assert completed["http"] == 16 and completed["udp"] == 8, (
            f"expected 16 HTTP and 8 UDP completions, got {completed}"
        )

        _assert_coalesced_bulk_records(proxy.records_since(mark0), max_small_per_dir=48, min_large_s2c=16)


# ---------------------------------------------------------------------------
# T4-S02: Active Censorship Probe Storm During Legitimate Stealth Relay
# ---------------------------------------------------------------------------

def t4_s02_active_censorship_probe_storm_during_legit_stealth_relay(ctx: TestContext) -> None:
    """Phase A proves pre_auth_guard decoupling (6 held probes > 2/4 caps) while Phase B runs 30 concurrent censorship probes alongside legit stealth relay."""
    with ctx.workspace("t4_s02") as ws:
        certs = ws.generate_certs()
        pin = cert_sha256_der(certs.cert)
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))

        # Phase A: Hold 6 probes open (> max_pre_auth_per_source=2, max_pre_auth_connections=4) on srv_a.
        # PinnedSelfSigned still runs startup & periodic background TLS 1.3 flight probes against
        # fallback_dest; MockTcpProxyDecoyServer(hold_gate=..., ignore_tls_flight_probes=True)
        # isolates those probes from active_conns and closes them immediately without holding on gate.
        gate = threading.Event()
        gate.set()
        srv_a_port = free_tcp_port()
        srv_a_obs = free_tcp_port()
        with MockTcpProxyDecoyServer(
            hold_gate=gate, echo=True, ignore_tls_flight_probes=True
        ) as decoy_a:
            srv_a_toml = ws.write_secret(
                "server_a.toml",
                build_server_toml(
                    listen=f"127.0.0.1:{srv_a_port}",
                    cert_path=certs.cert,
                    key_path=certs.key,
                    credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                    policy_path=policy_toml,
                    observability_listen=f"127.0.0.1:{srv_a_obs}",
                    limits={
                        "max_pre_auth_per_source": 2,
                        "max_pre_auth_connections": 4,
                        "handshake_timeout_seconds": 1,
                        "auth_rate_limit_failures": 2,
                    },
                    stealth={
                        "mode": "pinned_self_signed",
                        "private_key_path": key_path,
                        "fallback_dest": decoy_a.addr,
                        "fallback_sni": "localhost",
                        "server_names": ["localhost"],
                        "fallback_idle_timeout_seconds": 30,
                    },
                ),
            )
            with UkServerProcess(ctx.server_bin, srv_a_toml, observability_listen=f"127.0.0.1:{srv_a_obs}") as srv_a:
                srv_a.wait_ready(timeout=10.0)
                gate.clear()
                decoy_a.wait_for_active_conns(0, timeout=2.0)
                held_probes: List[socket.socket] = []
                try:
                    for wave in range(3):
                        for _ in range(2):
                            s = MaskedTcpProbe.open_socket("127.0.0.1", srv_a_port, timeout=10.0)
                            s.sendall(b"GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n")
                            held_probes.append(s)
                        decoy_a.wait_for_active_conns((wave + 1) * 2, timeout=5.0)
                    srv_a.wait_for_metric("uncrowned_king_server_stealth_active_fallbacks", lambda v: v >= 6.0, timeout=5.0)

                    socks_a = free_tcp_port()
                    obs_a = free_tcp_port()
                    cli_a_toml = ws.write_secret(
                        "legit_a.toml",
                        build_client_toml(
                            server_addr=f"127.0.0.1:{srv_a_port}",
                            key_id="k1",
                            secret=secret,
                            server_name="localhost",
                            observability_listen=f"127.0.0.1:{obs_a}",
                            stealth={
                                "mode": "pinned_self_signed",
                                "fingerprint": "chrome",
                                "server_public_key": pub,
                                "short_id": sid,
                                "pinned_cert_sha256": [pin],
                            },
                            extra={"keep_health_session": True},
                        ),
                    )
                    with UkClientProcess(
                        ctx.client_bin, cli_a_toml, socks_listen=f"127.0.0.1:{socks_a}", observability_listen=f"127.0.0.1:{obs_a}"
                    ) as cli_a:
                        cli_a.wait_ready(require_session=True, timeout=15.0)
                        st_a, _, body_a = Socks5Client.socks5_http_get(
                            "127.0.0.1", socks_a, "127.0.0.1", http_srv.port, path="/bytes/2048"
                        )
                        assert st_a == 200 and body_a == deterministic_bytes(2048)

                    assert srv_a.metric("uncrowned_king_server_rejected_pre_auth_connections_total") == 0.0
                finally:
                    gate.set()
                    _close_sockets(held_probes)
                    decoy_a.wait_for_active_conns(0, timeout=5.0)
                    srv_a.wait_for_metric("uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 0.0, timeout=5.0)

        # Phase B: 30-way Barrier probe storm + 2 continuous legit client workloads on srv_b
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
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
                    "max_pre_auth_per_source": 64,
                    "max_pre_auth_connections": 64,
                    "handshake_timeout_seconds": 1,
                    "auth_rate_limit_failures": 2,
                },
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                    "fallback_idle_timeout_seconds": 30,
                    "limit_fallback_download": {
                        "after_bytes": 0,
                        "bytes_per_sec": 4096,
                        "burst_bytes": 4096,
                    },
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        legit_clients: List[UkClientProcess] = []
        socks_ports: List[int] = []
        for idx in range(2):
            sp = free_tcp_port()
            op = free_tcp_port()
            ct = ws.write_secret(
                f"legit_{idx}.toml",
                build_client_toml(
                    server_addr=f"127.0.0.1:{srv_port}",
                    key_id="k1",
                    secret=secret,
                    server_name="localhost",
                    observability_listen=f"127.0.0.1:{op}",
                    stealth={
                        "mode": "pinned_self_signed",
                        "fingerprint": "chrome",
                        "server_public_key": pub,
                        "short_id": sid,
                        "pinned_cert_sha256": [pin],
                    },
                    extra={"keep_health_session": True},
                ),
            )
            c = ws.enter(
                UkClientProcess(ctx.client_bin, ct, socks_listen=f"127.0.0.1:{sp}", observability_listen=f"127.0.0.1:{op}")
            )
            c.wait_ready(require_session=True, timeout=15.0)
            legit_clients.append(c)
            socks_ports.append(sp)

        # Capture 1 valid stealth ClientHello for replay probes
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin],
        ) as cap_cli:
            cap_cli.connect()
            cap_cli.uk_v3_handshake("k1", secret, supports_padding=1)
            assert cap_cli._built_ch is not None
            replay_ch = cap_cli._built_ch.wire_record

        # Phase B: 30 concurrent probes + 2 continuous legit client workloads
        barrier = threading.Barrier(32)
        errors: List[str] = []
        completed: Dict[str, int] = {"legit": 0, "probes": 0}
        err_lock = threading.Lock()
        expected_prefixes: List[bytes] = []
        exp_lock = threading.Lock()

        def _legit_worker(idx: int) -> None:
            try:
                sp = socks_ports[idx]
                barrier.wait(timeout=15.0)
                st, body = _socks5_http_get_streaming(
                    "127.0.0.1", sp, "127.0.0.1", http_srv.port, "/slow?bytes=262144&chunk=16384&delay_ms=15", timeout=25.0
                )
                assert st == 200 and hashlib.sha256(body).digest() == hashlib.sha256(deterministic_bytes(262144)).digest()
                post_data = deterministic_bytes(65536, seed=0xE10 + idx)
                st2, _, resp2 = Socks5Client.socks5_http_post(
                    "127.0.0.1", sp, "127.0.0.1", http_srv.port, path="/sha256", body=post_data, timeout=20.0
                )
                assert st2 == 200 and resp2.decode("ascii") == hashlib.sha256(post_data).hexdigest()
                with err_lock:
                    completed["legit"] += 1
            except Exception as exc:
                with err_lock:
                    errors.append(f"legit-{idx}: {exc!r}")

        def _probe_worker(idx: int) -> None:
            try:
                if idx < 6:
                    payload = f"GET /probe-{idx} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("ascii")
                    barrier.wait(timeout=15.0)
                    res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, payload, shutdown_wr=True, timeout=10.0)
                    assert res.raw_received == payload
                    with exp_lock:
                        expected_prefixes.append(payload)
                elif idx < 12:
                    payload = build_tls12_client_hello(server_name="localhost")
                    barrier.wait(timeout=15.0)
                    res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, payload, shutdown_wr=True, timeout=10.0)
                    assert res.raw_received == payload
                    with exp_lock:
                        expected_prefixes.append(payload)
                elif idx < 18:
                    payload = build_stealth_client_hello(sni="localhost", session_id_override=b"").wire_record
                    barrier.wait(timeout=15.0)
                    res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, payload, shutdown_wr=True, timeout=10.0)
                    assert res.raw_received == payload
                    with exp_lock:
                        expected_prefixes.append(payload)
                elif idx < 22:
                    payload = b"\x16\x03\x01\x01\x00" + deterministic_bytes(19, seed=0xE50 + idx)
                    barrier.wait(timeout=15.0)
                    res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, payload, shutdown_wr=True, timeout=10.0)
                    assert res.raw_received == payload
                    with exp_lock:
                        expected_prefixes.append(payload)
                elif idx < 26:
                    payload = b"\x16\x03\x01\x01\x00" + deterministic_bytes(15, seed=0xE70 + idx)
                    barrier.wait(timeout=15.0)
                    with MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=10.0) as s:
                        s.sendall(payload)  # Held open past 1s handshake_timeout_seconds
                        echoed = _recv_exact_bytes(s, len(payload), timeout=10.0)
                        assert echoed == payload
                    with exp_lock:
                        expected_prefixes.append(payload)
                elif idx < 28:
                    barrier.wait(timeout=15.0)
                    res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, replay_ch, shutdown_wr=True, timeout=10.0)
                    assert res.raw_received == replay_ch
                    with exp_lock:
                        expected_prefixes.append(replay_ch)
                else:
                    barrier.wait(timeout=15.0)
                    with UkStealthWireClient(
                        "127.0.0.1",
                        srv_port,
                        sni="localhost",
                        server_public_key=pub,
                        short_id=sid,
                        verify_mode="pinned_self_signed",
                        pinned_cert_sha256=[pin],
                    ) as wcli:
                        wcli.connect()
                        wcli.inject_post_hs_ccs()
                        st, alerts = wcli.read_until_alert_or_close(timeout=5.0)
                        assert st == "ALERT" and ("encrypted", 2, 10) in alerts
                with err_lock:
                    completed["probes"] += 1
            except Exception as exc:
                with err_lock:
                    errors.append(f"probe-{idx}: {exc!r}")

        workers = [threading.Thread(target=_legit_worker, args=(i,), daemon=True) for i in range(2)] + [
            threading.Thread(target=_probe_worker, args=(i,), daemon=True) for i in range(30)
        ]
        for t in workers:
            t.start()
        for idx, t in enumerate(workers):
            t.join(timeout=35.0)
            assert not t.is_alive(), f"t4_s02 worker thread[{idx}] timed out"
        assert not errors, f"probe storm errors: {errors}"
        assert completed["legit"] == 2 and completed["probes"] == 30, (
            f"expected 2 legit and 30 probe completions, got {completed}"
        )

        srv.wait_for_metric("uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 0.0, timeout=10.0)
        assert srv.metric("uncrowned_king_server_rejected_pre_auth_connections_total") == 0.0
        assert srv.metric("uncrowned_king_server_rate_limited_connections_total") == 0.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") >= 25.0
        assert srv.metric("uncrowned_king_server_stealth_replay_rejects_total") >= 2.0
        assert srv.metric("uncrowned_king_server_handshake_failures_total", {"reason": "replay"}) >= 2.0
        c2u, u2c = _fallback_direction_bytes(srv.get_metrics())
        assert c2u > 0.0 and u2c > 0.0
        for p in expected_prefixes:
            assert p in decoy.received_payloads, f"missing probe payload in decoy: len={len(p)}"

        # Final check: 127.0.0.1 not banned and pre_auth_guard completely clear
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin],
        ) as final_cli:
            final_cli.connect()
            final_cli.uk_v3_handshake("k1", secret, supports_padding=1)


# ---------------------------------------------------------------------------
# T4-S03: Live SIGHUP Rotation Under Active Load
# ---------------------------------------------------------------------------

def t4_s03_live_sighup_credential_sni_limit_rotation_under_load(ctx: TestContext) -> None:
    """Two-stage SIGHUP rotates short_id, server_names, limit_fallback_download, and auth_skew_seconds while /slow streams cleanly."""
    with ctx.workspace("t4_s03") as ws:
        certs = ws.generate_certs(san_dns=("alpha.example", "beta.example", "localhost"), cn="alpha.example")
        pin = cert_sha256_der(certs.cert)
        pin_bytes = bytes.fromhex(cert_sha256_der(certs.cert, colon=False))
        s1 = make_secret()
        s2 = make_secret()
        key_path, pub, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        sid2 = "0123456789abcdef" if sid1 != "0123456789abcdef" else "fedcba9876543210"

        decoy_body = deterministic_bytes(4096, seed=0xF01)
        decoy_resp = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(decoy_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + decoy_body
        )
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=decoy_resp))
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
                credentials=[{"key_id": "k1", "secret": s1, "short_id": sid1}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=15,
                limits={"replay_cache_window_seconds": 300, "shutdown_timeout_seconds": 10},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["alpha.example"],
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        socks1 = free_tcp_port()
        obs1 = free_tcp_port()
        cli1_toml = ws.write_secret(
            "cli1.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k1",
                secret=s1,
                server_name="alpha.example",
                observability_listen=f"127.0.0.1:{obs1}",
                stealth={
                    "mode": "pinned_self_signed",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid1,
                    "pinned_cert_sha256": [pin],
                },
                extra={"keep_health_session": True},
            ),
        )
        cli1 = ws.enter(
            UkClientProcess(ctx.client_bin, cli1_toml, socks_listen=f"127.0.0.1:{socks1}", observability_listen=f"127.0.0.1:{obs1}")
        )
        cli1.wait_ready(require_session=True, timeout=15.0)

        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="alpha.example",
            server_public_key=pub,
            short_id=sid1,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(pin_bytes,),
        ) as cap:
            cap.connect(unix_now=t0)
            cap.uk_v3_handshake("k1", s1, supports_padding=1)
            assert cap._built_ch is not None
            captured_ch = cap._built_ch.wire_record

        rep_res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, captured_ch, shutdown_wr=True, timeout=5.0)
        assert decoy_body in rep_res.raw_received
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1.0, timeout=5.0)

        in_flight_started = threading.Event()
        slow_result: Dict[str, Any] = {}

        def _slow_worker() -> None:
            try:
                st, body = _socks5_http_get_streaming(
                    "127.0.0.1",
                    socks1,
                    "127.0.0.1",
                    http_srv.port,
                    "/slow?bytes=524288&chunk=8192&delay_ms=150",
                    started_event=in_flight_started,
                    min_trigger_bytes=16384,
                    timeout=30.0,
                )
                slow_result["status"] = st
                slow_result["body"] = body
            except Exception as exc:
                slow_result["error"] = exc

        slow_t = threading.Thread(target=_slow_worker, daemon=True)
        slow_t.start()
        assert in_flight_started.wait(timeout=10.0), "/slow stream did not start"

        # Stage 1 SIGHUP: add k2(sid2), expand server_names -> ["alpha.example", "beta.example"],
        # enable limit_fallback_download, and raise auth_skew_seconds=90
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[
                    {"key_id": "k1", "secret": s1, "short_id": sid1},
                    {"key_id": "k2", "secret": s2, "short_id": sid2},
                ],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=90,
                limits={"replay_cache_window_seconds": 300, "shutdown_timeout_seconds": 10},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["alpha.example", "beta.example"],
                    "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 1024, "burst_bytes": 1024},
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1.0, timeout=10.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0.0

        # Replay of captured_ch (alpha.example, k1, t0) still reaches StealthReplayCache across SIGHUP + auth_skew reload
        rep_before = srv.metric("uncrowned_king_server_stealth_replay_rejects_total")
        rep2_res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, captured_ch, shutdown_wr=True, timeout=15.0)
        assert decoy_body in rep2_res.raw_received and rep2_res.elapsed_s >= 2.5
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_replay_rejects_total",
            lambda v: v >= max(2.0, rep_before + 1.0),
            timeout=5.0,
        )

        # New SNI beta.example + k2(sid2) + widened auth_skew_seconds=90 (t0 - 60) succeeds and records replay
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="beta.example",
            server_public_key=pub,
            short_id=sid2,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(pin_bytes,),
        ) as c_skew:
            c_skew.connect(unix_now=t0 - 60)
            c_skew.uk_v3_handshake("k2", s2, supports_padding=1)
            assert c_skew._built_ch is not None
            skew_wire = c_skew._built_ch.wire_record
        rep_s = srv.metric("uncrowned_king_server_stealth_replay_rejects_total")
        skew_rep_res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, skew_wire, shutdown_wr=True, timeout=15.0)
        assert decoy_body in skew_rep_res.raw_received and skew_rep_res.elapsed_s >= 2.5
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= rep_s + 1.0, timeout=5.0)

        # Stage 2 SIGHUP: remove alpha.example -> server_names = ["beta.example"] while /slow is still active
        att_before = srv.metric("uncrowned_king_server_config_reload_attempts_total")
        succ_before = srv.metric("uncrowned_king_server_config_reload_successes_total")
        fail_before = srv.metric("uncrowned_king_server_config_reload_failures_total")
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                credentials=[
                    {"key_id": "k1", "secret": s1, "short_id": sid1},
                    {"key_id": "k2", "secret": s2, "short_id": sid2},
                ],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{srv_obs}",
                auth_skew_seconds=90,
                limits={"replay_cache_window_seconds": 300, "shutdown_timeout_seconds": 10},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": key_path,
                    "fallback_dest": decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["beta.example"],
                    "limit_fallback_download": {"after_bytes": 0, "bytes_per_sec": 1024, "burst_bytes": 1024},
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= att_before + 1.0, timeout=10.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= succ_before + 1.0, timeout=10.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == fail_before

        # Unlisted SNI alpha.example now falls back under 1024 B/s download throttle (>= 2.5s for 4096B)
        old_sni_ch = build_stealth_client_hello(
            sni="alpha.example",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(sid1),
            unix_now=int(time.time()),
        )
        fb_res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, old_sni_ch.wire_record, shutdown_wr=True, timeout=15.0)
        assert decoy_body in fb_res.raw_received and fb_res.elapsed_s >= 2.5

        # In-flight /slow completes with 100% SHA-256 parity
        slow_t.join(timeout=30.0)
        assert not slow_t.is_alive(), "t4_s03 /slow stream thread timed out"
        assert "error" not in slow_result, f"/slow stream failed: {slow_result['error']!r}"
        assert slow_result.get("status") == 200
        assert hashlib.sha256(slow_result["body"]).digest() == hashlib.sha256(deterministic_bytes(524288)).digest()

        # New cli2 (k2, sid2, beta.example) relays 131072B cleanly
        socks2 = free_tcp_port()
        obs2 = free_tcp_port()
        cli2_toml = ws.write_secret(
            "cli2.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                key_id="k2",
                secret=s2,
                server_name="beta.example",
                observability_listen=f"127.0.0.1:{obs2}",
                stealth={
                    "mode": "pinned_self_signed",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid2,
                    "pinned_cert_sha256": [pin],
                },
                extra={"keep_health_session": True},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, cli2_toml, socks_listen=f"127.0.0.1:{socks2}", observability_listen=f"127.0.0.1:{obs2}"
        ) as cli2:
            cli2.wait_ready(require_session=True, timeout=15.0)
            st2, _, body2 = Socks5Client.socks5_http_get(
                "127.0.0.1", socks2, "127.0.0.1", http_srv.port, path="/bytes/131072"
            )
            assert st2 == 200 and hashlib.sha256(body2).digest() == hashlib.sha256(deterministic_bytes(131072)).digest()

        # Clean shutdown emits encrypted close_notify
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="beta.example",
            server_public_key=pub,
            short_id=sid2,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(pin_bytes,),
        ) as tail_cli:
            tail_cli.connect()
            tail_cli.uk_v3_handshake("k2", s2, supports_padding=1)
            srv.send_sigterm()
            st, alerts = tail_cli.read_until_alert_or_close(timeout=10.0)
            assert st == "ALERT" and ("encrypted", 1, 0) in alerts
            assert srv.wait_exit(timeout=10.0) == 0


# ---------------------------------------------------------------------------
# T4-S04: Real-Site MITM HRR + Huffman H2 Spider + FallbackDetected Failover
# ---------------------------------------------------------------------------

def t4_s04_real_site_mitm_and_hrr_spider_failover_scenario(ctx: TestContext) -> None:
    """Primary MITM HRR decoy triggers Firefox_148 HRR -> Huffman H2 Spider -> close_notify -> phase=fallback_detected -> seamless failover to secondary uk-server."""
    with ctx.workspace("t4_s04") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        ca_mitm = generate_test_certs(ws.path, san_dns=("localhost",), cn="localhost", prefix="mitm")

        decoy = ws.enter(
            MockTls13DecoyServer(
                hrr_mode={"selected_group": GROUP_SECP384R1, "cookie": b"hrr-mitm-ck"},
                http2_mode=True,
                alpn=b"h2",
                ca_cert=ca_mitm.ca_cert,
                server_cert=ca_mitm.cert,
                server_key=ca_mitm.key,
                common_name="localhost",
                san_dns=("localhost",),
            )
        )
        primary_proxy = ws.enter(WireRecorderProxy("127.0.0.1", decoy.port))
        sec_decoy = ws.enter(MockTls13DecoyServer(http2_mode=True))

        http_srv = ws.enter(LocalHttpServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port]))
        sec_port = free_tcp_port()
        sec_obs = free_tcp_port()
        sec_toml = ws.write_secret(
            "secondary_server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{sec_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                policy_path=policy_toml,
                observability_listen=f"127.0.0.1:{sec_obs}",
                stealth={
                    "mode": "reality",
                    "private_key_path": key_path,
                    "fallback_dest": sec_decoy.addr,
                    "fallback_sni": "localhost",
                    "server_names": ["localhost"],
                },
            ),
        )
        sec_srv = ws.enter(
            UkServerProcess(ctx.server_bin, sec_toml, observability_listen=f"127.0.0.1:{sec_obs}")
        )
        sec_srv.wait_ready(timeout=10.0)

        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=primary_proxy.addr,
                server_addrs=[f"127.0.0.1:{sec_port}"],
                ca_cert_path=ca_mitm.ca_cert,
                key_id="k1",
                secret=secret,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "reality",
                    "fingerprint": "firefox",
                    "server_public_key": pub,
                    "short_id": sid,
                    "spider_path": "/portal/status",
                },
                extra={"keep_health_session": False},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin, cli_toml, socks_listen=f"127.0.0.1:{socks_port}", observability_listen=f"127.0.0.1:{cli_obs}"
            )
        )
        cli.wait_ready(require_session=False, timeout=10.0)

        st, _, body = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/16384", timeout=20.0
        )
        assert st == 200 and body == deterministic_bytes(16384)

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: (
                    len(decoy.received_client_hellos) >= 2
                    and decoy.close_notify_received
                    and len(decoy.received_app_streams) >= 1
                    and any(f.frame_type == H2_GOAWAY for f in decoy.received_h2_frames)
                ),
                timeout=5.0,
            )
            assert ok
            ch1, ch2 = decoy.received_client_hellos[0], decoy.received_client_hellos[1]
            frames = list(decoy.received_h2_frames)
            hdr_list = list(decoy.received_h2_headers[0])
            app_streams = list(decoy.received_app_streams)

        assert _is_firefox_148_ch(ch1)
        assert [e for e in ch2.ext_order if e != 0x002C] == ch1.ext_order
        assert ch1.random == ch2.random
        assert ch2.key_shares[0][0] == GROUP_SECP384R1 and len(ch2.key_shares[0][1]) == 97
        assert ch2.cookie == b"hrr-mitm-ck"
        c2s_ccs = [r for r in primary_proxy.records_since(0) if r[0] == "c2s" and r[1] == CT_CHANGE_CIPHER_SPEC]
        assert len(c2s_ccs) == 1

        assert any(
            f.frame_type == H2_SETTINGS and not (f.flags & FLAG_ACK) and parse_settings_payload(f)[1] == list(FIREFOX_SETTINGS)
            for f in frames
        )
        assert any(
            f.frame_type == H2_WINDOW_UPDATE and parse_window_update_payload(f) == FIREFOX_WINDOW_UPDATE
            for f in frames
        )
        assert any(f.frame_type == H2_SETTINGS and (f.flags & FLAG_ACK) for f in frames)
        hpack_hdrs = hpack_decode_headers(extract_headers_fragment(next(f for f in frames if f.frame_type == H2_HEADERS)))
        assert tuple(h.name for h in hpack_hdrs if h.name.startswith(":")) == FIREFOX_PSEUDO_ORDER
        assert next(h for h in hpack_hdrs if h.name == ":path").value == "/portal/status"
        assert next(h for h in hpack_hdrs if h.name == ":path").value_huffman is True
        hdr_map = dict(hdr_list)
        assert "Firefox/148.0" in hdr_map.get("user-agent", "")
        assert any(f.frame_type == H2_GOAWAY and parse_goaway_payload(f)[:2] == (0, 0) for f in frames)
        assert len(app_streams) >= 1, "expected >= 1 decrypted H2 spider app stream"
        for idx, (alpn, app_bytes, close_reason) in enumerate(app_streams):
            assert close_reason == "close_notify", (
                f"spider stream[{idx}] must end with close_notify, got {close_reason!r}"
            )
            assert alpn == b"h2", f"spider stream[{idx}] expected h2 ALPN, got {alpn!r}"
            decoded = h2_decode_stream(app_bytes, expect_preface=True)
            assert decoded.preface_present is True
            assert decoded.trailing_bytes == b"", (
                f"spider stream[{idx}] had {len(decoded.trailing_bytes)}B unparsed trailing bytes: "
                f"{decoded.trailing_bytes[:32].hex()}"
            )
            assert all(f.frame_type != H2_DATA for f in decoded.frames), (
                f"unexpected H2 DATA frame in spider stream[{idx}]: {decoded.frames}"
            )
            assert any(err == 0 for _, err, _ in decoded.goaways), (
                f"expected GOAWAY(0) in spider stream[{idx}], got {decoded.goaways}"
            )
            assert b"uk/1" not in app_bytes
            assert b"k1" not in app_bytes
            assert secret.encode("utf-8") not in app_bytes
        assert all(b"uk/1" not in f.payload for f in frames)
        assert all("uk/1" not in k.lower() and "uk/1" not in v.lower() for k, v in hdr_list)
        assert all("uk/1" not in h.name.lower() and "uk/1" not in h.value.lower() for h in hpack_hdrs)
        assert b"uk/1" not in primary_proxy.c2s_bytes() and b"uk/1" not in primary_proxy.s2c_bytes()

        cli.wait_for_metric(
            "uncrowned_king_client_endpoint_failures_total",
            lambda v: v >= 1.0,
            labels={"phase": "fallback_detected"},
            timeout=10.0,
        )
        assert cli.metric("uncrowned_king_client_endpoint_failures_total", {"phase": "tls"}) == 0.0


# ---------------------------------------------------------------------------
# T4-S05: Local Nginx-style UDS fallback_dest + xver=2 + own_cert + slow bidir
# ---------------------------------------------------------------------------

def t4_s05_local_nginx_style_uds_proxy_v2_own_cert_deployment(ctx: TestContext) -> None:
    """Nginx-style UDS PROXY v2 fallback_dest with own_cert emits F11(d) warning, relays legit traffic, and preserves bidir idle on slow download."""
    with ctx.workspace("t4_s05") as ws:
        xver_key = resolve_stealth_xver_key(ctx.server_bin, ws.path, ctx=ctx)
        uds_path = ws.unix_socket_path("nginx_decoy.sock")
        certs = ws.generate_certs()
        pin = cert_sha256_der(certs.cert)
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        chunks = [(deterministic_bytes(256, seed=0xA00 + i), 0.25) for i in range(14)]
        expected = b"".join(c for c, _ in chunks)
        decoy_certs = ws.generate_certs(prefix="decoy", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                unix_path=uds_path,
                xver=2,
                slow_response_chunks=chunks,
                alpn=b"http/1.1",
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )

        http_srv = ws.enter(LocalHttpServer())
        udp_srv = ws.enter(LocalUdpEchoServer())
        policy_toml = ws.write_secret("policy.toml", allow_loopback_policy(ports=[http_srv.port, udp_srv.port]))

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
                    "fallback_dest": f"unix:{uds_path}",
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(decoy_certs.ca_cert),
                    "fallback_idle_timeout_seconds": 2,
                    xver_key: 2,
                },
            ),
        )
        srv = ws.enter(
            UkServerProcess(ctx.server_bin, srv_toml, observability_listen=f"127.0.0.1:{srv_obs}")
        )
        srv.wait_ready(timeout=10.0)

        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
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
                    "pinned_cert_sha256": [pin],
                },
                extra={"keep_health_session": True},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, cli_toml, socks_listen=f"127.0.0.1:{socks_port}", observability_listen=f"127.0.0.1:{cli_obs}"
        ) as cli:
            cli.wait_ready(require_session=True, timeout=15.0)
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/4096"
            )
            assert st == 200 and body == deterministic_bytes(4096)
            pkts = [b"udp-1", b"udp-2"]
            assert Socks5Client.socks5_udp_exchange("127.0.0.1", socks_port, "127.0.0.1", udp_srv.port, pkts) == pkts

        req = b"GET /slow-nginx HTTP/1.1\r\nHost: localhost\r\n\r\n"
        # Raw non-TLS HTTP probe to own_cert must be blocked with 0 bytes forwarded.
        raw_res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, req, shutdown_wr=False, wait_for_close=True, timeout=3.0
        )
        assert raw_res.raw_received == b"", (
            f"raw HTTP probe to own_cert must be blocked with 0 bytes, got {raw_res.raw_received!r}"
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total", lambda v: v >= 1, timeout=5.0)

        # Non-stealth TLS 1.3 ClientHello (SNI="localhost") + encrypted GET /slow-nginx
        # exercises slow bidirectional UDS PROXY v2 fallback relay across >2s idle timeout.
        decoy_pin = cert_sha256_der(decoy_certs.cert, colon=False)
        t0 = time.monotonic()
        received_app = bytearray()
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            profile="chrome",
            verify_mode="own_cert",
            pinned_cert_sha256=[decoy_pin],
            ca_cert_pem=decoy_certs.ca_cert,
            timeout=15.0,
        ) as cli:
            cli.connect()
            assert cli._sock is not None and cli._write_cipher is not None
            src_port = cli._sock.getsockname()[1]
            cli._sock.sendall(cli._write_cipher.encrypt_record(CT_APPLICATION_DATA, req))
            while True:
                try:
                    ct, _, pt = cli._read_tls_record(timeout=15.0)
                except TlsAlertError as alert_exc:
                    assert alert_exc.level == 1 and alert_exc.description == 0, (
                        f"unexpected TLS alert during slow download: {alert_exc}"
                    )
                    break
                except EOFError:
                    break
                if ct == CT_APPLICATION_DATA:
                    received_app += pt
            try:
                cli.send_close_notify()
            except OSError:
                pass
        elapsed_s = time.monotonic() - t0

        assert bytes(received_app) == expected, f"got {len(received_app)}B, expected {len(expected)}B"
        assert elapsed_s >= 3.0
        hdrs = wait_for_condition(
            lambda: [
                h for h in decoy.received_proxy_headers if h.get("src_port") == src_port
            ]
            or None,
            timeout=5.0,
            desc="UDS PROXY v2 header",
        )
        h = hdrs[-1]
        assert h["version"] == 2 and h["cmd"] == "PROXY" and h["family"] == "TCP4"
        assert h["src_ip"] == "127.0.0.1" and h["dst_ip"] == "127.0.0.1" and h["dst_port"] == srv_port

        srv.wait_for_metric("uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 0.0, timeout=5.0)
        c2u, u2c = _fallback_direction_bytes(srv.get_metrics())
        assert c2u >= len(req) and u2c >= len(expected)

        # F11(c): bare-IP fallback_dest without fallback_sni omits SNI in probe CH
        # F11(d): omitted server_names on reality emits startup advisory
        tls_decoy = ws.enter(MockTls13DecoyServer(host="127.0.0.1"))
        s2_port = free_tcp_port()
        s2_obs = free_tcp_port()
        s2_toml = ws.write_secret(
            "server_bare_ip.toml",
            build_server_toml(
                listen=f"127.0.0.1:{s2_port}",
                credentials=[{"key_id": "k1", "secret": secret, "short_id": sid}],
                observability_listen=f"127.0.0.1:{s2_obs}",
                stealth={"mode": "reality", "private_key_path": key_path, "fallback_dest": tls_decoy.addr},
            ),
        )
        s2 = ws.enter(UkServerProcess(ctx.server_bin, s2_toml, observability_listen=f"127.0.0.1:{s2_obs}"))
        tls_decoy.wait_for_probe(timeout=10.0)
        s2.wait_ready(timeout=10.0)
        assert (
            s2.has_log_event("server.stealth.unrestricted_server_names")
            or bool(s2.find_log_messages("unrestricted_server_names"))
        ), f"missing server.stealth.unrestricted_server_names warning on reality s2: {s2.logs_text()}"
        assert EXT_SERVER_NAME not in tls_decoy.received_client_hellos[0].ext_order


# ---------------------------------------------------------------------------
# T4-S06: Graceful SIGTERM Drain of 4 Concurrent Stealth /slow Streams
# ---------------------------------------------------------------------------

def t4_s06_graceful_sigterm_drain_and_encrypted_close_notify(ctx: TestContext) -> None:
    """4 concurrent stealth /slow streams drain cleanly on SIGTERM with 100% SHA-256 parity, zero split-headers, and encrypted close_notify."""
    with ctx.workspace("t4_s06") as ws:
        certs = ws.generate_certs()
        pin = cert_sha256_der(certs.cert)
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)

        decoy = ws.enter(MockTls13DecoyServer(http2_mode=True))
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
                limits={"shutdown_timeout_seconds": 15},
                stealth={
                    "mode": "pinned_self_signed",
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
        socks_port = free_tcp_port()
        cli_obs = free_tcp_port()
        cli_toml = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=proxy.addr,
                key_id="k1",
                secret=secret,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{cli_obs}",
                stealth={
                    "mode": "pinned_self_signed",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": sid,
                    "pinned_cert_sha256": [pin],
                },
                extra={"keep_health_session": True, "max_carrier_sessions": 2},
            ),
        )
        cli = ws.enter(
            UkClientProcess(
                ctx.client_bin, cli_toml, socks_listen=f"127.0.0.1:{socks_port}", observability_listen=f"127.0.0.1:{cli_obs}"
            )
        )
        cli.wait_ready(require_session=True, timeout=15.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=[pin],
        ) as wire_cli:
            wire_cli.connect()
            wire_cli.uk_v3_handshake("k1", secret, supports_padding=1)

            started_events = [threading.Event() for _ in range(4)]
            results: List[Dict[str, Any]] = [{} for _ in range(4)]

            def _stream_worker(idx: int) -> None:
                try:
                    st, body = _socks5_http_get_streaming(
                        "127.0.0.1",
                        socks_port,
                        "127.0.0.1",
                        http_srv.port,
                        "/slow?bytes=262144&chunk=8192&delay_ms=25",
                        started_event=started_events[idx],
                        min_trigger_bytes=32768,
                        timeout=30.0,
                    )
                    results[idx]["status"] = st
                    results[idx]["body"] = body
                except Exception as exc:
                    results[idx]["error"] = exc

            threads = [threading.Thread(target=_stream_worker, args=(i,), daemon=True) for i in range(4)]
            for t in threads:
                t.start()
            for idx, ev in enumerate(started_events):
                assert ev.wait(timeout=15.0), f"stream {idx} did not reach 32 KiB before timeout"

            mark = proxy.mark()
            srv.send_sigterm()

            for idx, t in enumerate(threads):
                t.join(timeout=25.0)
                assert not t.is_alive(), f"t4_s06 stream {idx} thread timed out"
                assert "error" not in results[idx], f"stream {idx} error: {results[idx]['error']!r}"
                assert results[idx].get("status") == 200
                assert len(results[idx]["body"]) == 262144
                assert (
                    hashlib.sha256(results[idx]["body"]).digest()
                    == hashlib.sha256(deterministic_bytes(262144)).digest()
                )

            _st, alerts = wire_cli.read_until_alert_or_close(timeout=15.0)
            assert ("encrypted", 1, 0) in alerts, f"expected encrypted close_notify, got {alerts}"
            _assert_coalesced_bulk_records(proxy.records_since(mark), max_small_per_dir=12, min_large_s2c=32)
            assert srv.wait_exit(timeout=15.0) == 0


# ---------------------------------------------------------------------------
# T4-S07: Delayed Decoy Startup Recovery via Exponential Backoff
# ---------------------------------------------------------------------------

def t4_s07_delayed_decoy_startup_backoff_and_fallback_recovery(ctx: TestContext) -> None:
    """Offline decoy at startup increments probe_failures_total without blocking startup, recovers via backoff, and mirrors NST/SH profile."""
    with ctx.workspace("t4_s07") as ws:
        secret = make_secret()
        key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        decoy_port = free_tcp_port("127.0.0.1")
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
                    "fallback_dest": f"127.0.0.1:{decoy_port}",
                    "fallback_sni": "localhost",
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
                stealth={"mode": "reality", "fingerprint": "chrome", "server_public_key": pub, "short_id": sid},
                extra={"keep_health_session": True},
            ),
        )
        with UkClientProcess(
            ctx.client_bin, cli_toml, socks_listen=f"127.0.0.1:{socks_port}", observability_listen=f"127.0.0.1:{cli_obs}"
        ) as cli:
            cli.wait_ready(require_session=True, timeout=15.0)
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, path="/bytes/16384"
            )
            assert st == 200 and body == deterministic_bytes(16384)

        decoy = ws.enter(
            MockTls13DecoyServer(
                host="127.0.0.1",
                port=decoy_port,
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
                nst_mode="post_finished",
                nst_lens=[240],
                nst_delay_s=0.4,
                http1_mode=True,
            )
        )
        decoy.wait_for_probe(timeout=20.0)
        srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=10.0)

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
            assert wcli.drain_post_hs_nst(timeout=2.0) == [240]

        probe = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
        res = MaskedTcpProbe.send_and_probe("127.0.0.1", srv_port, probe, shutdown_wr=True, timeout=5.0)
        assert (
            res.raw_received == b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        ), f"unexpected fallback HTTP response: {res.raw_received!r}"
        srv.wait_for_metric("uncrowned_king_server_stealth_active_fallbacks", lambda v: v == 0.0, timeout=5.0)
        c2u, u2c = _fallback_direction_bytes(srv.get_metrics())
        assert c2u >= len(probe) and u2c > 0.0


# ---------------------------------------------------------------------------
# T4-S08: Multi-Credential keygen -i, curl --socks5-hostname, SSRF Block
# ---------------------------------------------------------------------------

def t4_s08_multi_credential_keygen_i_curl_and_ssrf_enforcement(ctx: TestContext) -> None:
    """keygen -i multi-credential provisioning, short_id<->key_id binding, curl --socks5-hostname + UDS, and SSRF 169.254.169.254 block."""
    with ctx.workspace("t4_s08") as ws:
        s1 = make_secret()
        s2 = make_secret()
        key_path, pub, sid1 = _provision_stealth_key(ws, ctx.server_bin)
        sid2 = "0123456789abcdef" if sid1 != "0123456789abcdef" else "fedcba9876543210"
        priv_hex = key_path.read_text(encoding="utf-8").strip()
        stat_before = key_path.stat()

        in_flag = resolve_keygen_in_flag(ctx.server_bin, ctx=ctx)
        for arg in (str(key_path), priv_hex):
            rc, out, err, parsed = run_keygen(ctx.server_bin, [in_flag, arg])
            assert rc == 0, f"keygen {in_flag} failed: {out!r} {err!r}"
            assert parsed.get("server_public_key") == pub
        stat_after = key_path.stat()
        assert (stat_after.st_mode & 0o777) == 0o600
        assert key_path.read_text(encoding="utf-8").strip() == priv_hex
        assert stat_after.st_mtime_ns == stat_before.st_mtime_ns

        decoy = ws.enter(MockTls13DecoyServer(http2_mode=True))
        http_srv = ws.enter(LocalHttpServer())
        denied_port = free_tcp_port()
        policy_toml = ws.write_secret(
            "policy.toml",
            allow_loopback_policy(ports=[http_srv.port], allow_v6=False),
        )

        srv_port = free_tcp_port()
        srv_obs = free_tcp_port()
        srv_toml = ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                credentials=[
                    {"key_id": "k1", "secret": s1, "short_id": sid1},
                    {"key_id": "k2", "secret": s2, "short_id": sid2},
                ],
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
        srv.wait_ready(timeout=10.0)

        # Negative short_id <-> key_id binding check
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=pub,
            short_id=sid1,
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as mismatch_cli:
            mismatch_cli.connect()
            rejected = False
            try:
                mismatch_cli.uk_v3_handshake("k2", s2, supports_padding=1)
            except (UkProtocolError, EOFError, TlsAlertError, OSError):
                rejected = True
            assert rejected, "mismatched short_id(sid1) + key_id(k2) must be rejected"

        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        socks1 = free_tcp_port()
        obs1 = free_tcp_port()
        uds2 = ws.unix_socket_path("c2.sock")
        obs2 = free_tcp_port()

        cli1_toml = ws.write_secret(
            "cli1.toml",
            build_client_toml(
                server_addr=proxy.addr,
                key_id="k1",
                secret=s1,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{obs1}",
                stealth={"mode": "reality", "fingerprint": "chrome", "server_public_key": pub, "short_id": sid1},
                socks_auth={"username": "u1", "password": "p1"},
                extra={"keep_health_session": True},
            ),
        )
        cli2_toml = ws.write_secret(
            "cli2.toml",
            build_client_toml(
                server_addr=proxy.addr,
                key_id="k2",
                secret=s2,
                server_name="localhost",
                observability_listen=f"127.0.0.1:{obs2}",
                stealth={"mode": "reality", "fingerprint": "firefox", "server_public_key": pub, "short_id": sid2},
                extra={"keep_health_session": True},
            ),
        )
        cli1 = ws.enter(
            UkClientProcess(ctx.client_bin, cli1_toml, socks_listen=f"127.0.0.1:{socks1}", observability_listen=f"127.0.0.1:{obs1}")
        )
        cli2 = ws.enter(
            UkClientProcess(ctx.client_bin, cli2_toml, unix_socket=uds2, observability_listen=f"127.0.0.1:{obs2}")
        )
        cli1.wait_ready(require_session=True, timeout=15.0)
        cli2.wait_ready(require_session=True, timeout=15.0)

        chs = _extract_client_hellos_by_conn(proxy)
        assert any(_is_chrome_ch(ch) for ch in chs)
        assert any(_is_firefox_148_ch(ch) for ch in chs)

        m_open = proxy.mark()
        expected_131k = deterministic_bytes(131072)
        curl_bin = shutil.which("curl")
        if curl_bin is not None:
            cp = subprocess.run(
                [
                    curl_bin,
                    "-fsS",
                    "--max-time",
                    "15",
                    "--socks5-hostname",
                    f"127.0.0.1:{socks1}",
                    "--proxy-user",
                    "u1:p1",
                    f"http://127.0.0.1:{http_srv.port}/bytes/131072",
                ],
                capture_output=True,
                timeout=20.0,
            )
            assert cp.returncode == 0, f"curl --socks5-hostname failed: {cp.stderr!r}"
            assert hashlib.sha256(cp.stdout).digest() == hashlib.sha256(expected_131k).digest()
        else:
            st, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks1, "127.0.0.1", http_srv.port, path="/bytes/131072", username="u1", password="p1"
            )
            assert st == 200 and hashlib.sha256(body).digest() == hashlib.sha256(expected_131k).digest()

        st2, _, body2 = Socks5Client.socks5_http_get(
            "127.0.0.1", 0, "127.0.0.1", http_srv.port, path="/bytes/32768", unix_socket=uds2
        )
        assert st2 == 200 and body2 == deterministic_bytes(32768)

        open_recs = [r for r in proxy.records_since(m_open) if r[1] == CT_APPLICATION_DATA]
        c2s_app = [r for r in open_recs if r[0] == "c2s"]
        s2c_app = [r for r in open_recs if r[0] == "s2c"]
        assert c2s_app and c2s_app[0][4] >= 90, f"expected padded TCP_OPEN >=90B, got {c2s_app[0][4]}B"
        assert s2c_app and s2c_app[0][4] >= 85, f"expected padded open-ack >=85B, got {s2c_app[0][4]}B"

        for bad_host, bad_port in (("169.254.169.254", 80), ("127.0.0.1", denied_port)):
            blocked = False
            try:
                Socks5Client.socks5_connect(
                    "127.0.0.1", socks1, bad_host, bad_port, username="u1", password="p1", timeout=10.0
                )
            except Socks5Error as exc:
                assert exc.reply_code == 0x02, f"expected SOCKS5 PolicyDenied (0x02), got 0x{exc.reply_code:02x}"
                blocked = True
            assert blocked, f"SSRF/policy target {bad_host}:{bad_port} was not blocked"

        srv.wait_for_metric(
            "uncrowned_king_server_flow_open_failures_total",
            lambda v: v >= 2.0,
            labels={"protocol": "tcp", "reason": "policy_denied"},
            timeout=5.0,
        )


def collect_tests(_ctx: TestContext) -> List[E2ETestCase]:
    return [
        E2ETestCase(
            name="t4_s01_stealth_reality_chrome_firefox_concurrent_mixed_workload",
            tier=4,
            requirement="F1+F7+F8+F11(a)+F14",
            fn=t4_s01_stealth_reality_chrome_firefox_concurrent_mixed_workload,
            description="Concurrent Chrome & Firefox clients run 16 HTTP GET/POST + 8 UDP bursts in REALITY mirroring mode.",
        ),
        E2ETestCase(
            name="t4_s02_active_censorship_probe_storm_during_legit_stealth_relay",
            tier=4,
            requirement="F2+F3+F4+F10+F13",
            fn=t4_s02_active_censorship_probe_storm_during_legit_stealth_relay,
            description="30 concurrent censorship probes run alongside legitimate stealth HTTP transfers without IP bans.",
        ),
        E2ETestCase(
            name="t4_s03_live_sighup_credential_sni_limit_rotation_under_load",
            tier=4,
            requirement="F1+F5+F6+F13+F14",
            fn=t4_s03_live_sighup_credential_sni_limit_rotation_under_load,
            description="Two-stage SIGHUP rotates short_id, server_names, fallback limits, and auth_skew_seconds under active /slow load.",
        ),
        E2ETestCase(
            name="t4_s04_real_site_mitm_and_hrr_spider_failover_scenario",
            tier=4,
            requirement="F7+F8+F9+F11(b)+F12+F13",
            fn=t4_s04_real_site_mitm_and_hrr_spider_failover_scenario,
            description="Primary MITM HRR triggers Firefox H2 Spider -> close_notify -> FallbackDetected -> failover to secondary server.",
        ),
        E2ETestCase(
            name="t4_s05_local_nginx_style_uds_proxy_v2_own_cert_deployment",
            tier=4,
            requirement="F10+F11(c)+F11(d)+F13+F14",
            fn=t4_s05_local_nginx_style_uds_proxy_v2_own_cert_deployment,
            description="Nginx-style UDS PROXY v2 fallback_dest with own_cert emits F11(d) warning and preserves bidir idle on slow download.",
        ),
        E2ETestCase(
            name="t4_s06_graceful_sigterm_drain_and_encrypted_close_notify",
            tier=4,
            requirement="F1+F5+F14",
            fn=t4_s06_graceful_sigterm_drain_and_encrypted_close_notify,
            description="4 concurrent stealth /slow streams drain cleanly on SIGTERM with 100% SHA-256 parity and encrypted close_notify.",
        ),
        E2ETestCase(
            name="t4_s07_delayed_decoy_startup_backoff_and_fallback_recovery",
            tier=4,
            requirement="F3+F7+F10+F13",
            fn=t4_s07_delayed_decoy_startup_backoff_and_fallback_recovery,
            description="Offline decoy at startup increments probe_failures_total, recovers via backoff, and converges mirrored profile.",
        ),
        E2ETestCase(
            name="t4_s08_multi_credential_keygen_i_curl_and_ssrf_enforcement",
            tier=4,
            requirement="F8+F11(a)+F13+F14",
            fn=t4_s08_multi_credential_keygen_i_curl_and_ssrf_enforcement,
            description="keygen -i multi-credential provisioning, curl --socks5-hostname + UDS, and SSRF 169.254.169.254 block.",
        ),
    ]
