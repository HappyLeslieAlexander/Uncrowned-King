"""Tier 1 Stealth Feature Tests (F1-F7) for Uncrowned King.

35 opaque-box E2E tests (5 per feature F1-F7):
  F1 (t1_f01_01..05): StealthStream::poll_write_vectored TLS record coalescing
  F2 (t1_f02_01..05): 3-state ClientHello pre-read & raw_wire buffer preservation
  F3 (t1_f03_01..05): pre_auth_guard decoupling from transparent fallback relay
  F4 (t1_f04_01..05): Post-handshake CCS rejection & MAX_USELESS_RECORDS cap
  F5 (t1_f05_01..05): Encrypted close_notify & fatal TLS alerts
  F6 (t1_f06_01..05): SIGHUP auth_skew_seconds vs StealthReplayCache retention
  F7 (t1_f07_01..05): ServerHello order/CCS mirroring, startup probe wait, NST window, RTT
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import selectors
import socket
import statistics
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
        build_client_toml,
        build_server_toml,
        cert_sha256_der,
        deterministic_bytes,
        free_tcp_port,
        make_secret,
        run_client_handshake,
        run_keygen,
        wait_for_condition,
    )
    from .uk_tls13 import (
        CT_APPLICATION_DATA,
        FT_TCP_DATA,
        MockTls13DecoyServer,
        UkStealthWireClient,
        build_stealth_client_hello,
    )
    from .uk_wire import (
        CloseKind,
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        build_tls12_client_hello,
        check_socket_closed,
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
        build_client_toml,
        build_server_toml,
        cert_sha256_der,
        deterministic_bytes,
        free_tcp_port,
        make_secret,
        run_client_handshake,
        run_keygen,
        wait_for_condition,
    )
    from uk_tls13 import (
        CT_APPLICATION_DATA,
        FT_TCP_DATA,
        MockTls13DecoyServer,
        UkStealthWireClient,
        build_stealth_client_hello,
    )
    from uk_wire import (
        CloseKind,
        MaskedTcpProbe,
        MockTcpProxyDecoyServer,
        Socks5Client,
        WireRecorderProxy,
        build_tls12_client_hello,
        check_socket_closed,
        read_until_close,
    )


# ---------------------------------------------------------------------------
# Local Helpers
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF reading {n} bytes (got {len(buf)})")
        buf += chunk
    return bytes(buf)


def _close_all(sockets: Sequence[socket.socket]) -> None:
    for s in sockets:
        try:
            s.close()
        except OSError:
            pass


def _provision_stealth_server(
    ctx: TestContext,
    ws: EphemeralWorkspace,
    *,
    mode: str = "reality",
    fallback_dest: str,
    server_names: Optional[Sequence[str]] = ("localhost",),
    auth_skew_seconds: Optional[int] = None,
    limits: Optional[Dict[str, Any]] = None,
    stealth_extra: Optional[Dict[str, Any]] = None,
    extra_creds: int = 0,
    cert_bundle: Optional[CertBundle] = None,
    key_prefix: str = "stealth",
    fallback_ca_cert_path: Optional[Any] = None,
) -> Tuple[UkServerProcess, int, int, str, List[Dict[str, Any]], Optional[CertBundle]]:
    key_path = ws.path / f"{key_prefix}.key"
    rc, out, err, kd = run_keygen(ctx.server_bin, ["--out-key", str(key_path)])
    assert rc == 0, (
        f"keygen failed (rc={rc}, bin={ctx.server_bin}, key_path={key_path}): "
        f"stdout={out!r} stderr={err!r}"
    )
    server_pub = str(kd["server_public_key"])
    creds: List[Dict[str, Any]] = [
        {
            "key_id": "k1",
            "secret": make_secret(),
            "short_id": str(kd["short_id"]),
        }
    ]
    for idx in range(extra_creds):
        creds.append(
            {
                "key_id": f"k{idx + 2}",
                "secret": make_secret(),
                "short_id": os.urandom(8).hex(),
            }
        )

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
        auth_skew_seconds=auth_skew_seconds,
        limits=limits,
        stealth=stealth_cfg,
    )
    cfg_path = ws.write_secret("server.toml", srv_toml)
    srv = ws.enter(UkServerProcess(ctx.server_bin, cfg_path, f"127.0.0.1:{obs_port}"))
    srv.wait_ready(timeout=15.0)
    return srv, srv_port, obs_port, server_pub, creds, certs


def _start_stealth_client(
    ctx: TestContext,
    ws: EphemeralWorkspace,
    *,
    server_addr: str,
    mode: str,
    server_pub: str,
    cred: Dict[str, Any],
    fingerprint: str = "chrome",
    server_name: str = "localhost",
    ca_cert_path: Optional[Any] = None,
    pinned_cert_sha256: Optional[Sequence[str]] = None,
    keep_health_session: bool = True,
    extra: Optional[Dict[str, Any]] = None,
    cfg_name: str = "client.toml",
) -> Tuple[UkClientProcess, int, int]:
    socks_port = free_tcp_port("127.0.0.1")
    obs_port = free_tcp_port("127.0.0.1")
    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "fingerprint": fingerprint,
        "server_public_key": server_pub,
        "short_id": cred["short_id"],
    }
    if pinned_cert_sha256 is not None:
        stealth_cfg["pinned_cert_sha256"] = list(pinned_cert_sha256)

    client_extra: Dict[str, Any] = {}
    if keep_health_session:
        client_extra["keep_health_session"] = True
    if extra:
        client_extra.update(extra)

    cli_toml = build_client_toml(
        server_addr=server_addr,
        server_name=server_name,
        ca_cert_path=ca_cert_path,
        key_id=cred["key_id"],
        secret=cred["secret"],
        observability_listen=f"127.0.0.1:{obs_port}",
        stealth=stealth_cfg,
        extra=client_extra or None,
    )
    cli_cfg = ws.write_secret(cfg_name, cli_toml)
    cli = ws.enter(
        UkClientProcess(
            ctx.client_bin,
            cli_cfg,
            socks_listen=f"127.0.0.1:{socks_port}",
            observability_listen=f"127.0.0.1:{obs_port}",
        )
    )
    cli.wait_ready(require_session=keep_health_session, timeout=15.0)
    return cli, socks_port, obs_port


def _warmup_flow_shaping(sock: socket.socket) -> None:
    """Exceed FlowShapingState's 6-frame and 16 KiB threshold in both directions."""
    sock.settimeout(10.0)
    for idx in range(8):
        chunk = deterministic_bytes(2560, seed=0x7100 + idx)
        sock.sendall(chunk)
        echoed = _recv_exact(sock, len(chunk))
        assert echoed == chunk


def _assert_single_coalesced_record(
    records: Sequence[Tuple[str, int, int, bytes, int]],
    *,
    direction: str,
    payload_len: int,
    label: str,
) -> None:
    app_recs = [r for r in records if r[0] == direction and r[1] == CT_APPLICATION_DATA]
    split_recs = [r for r in app_recs if r[4] <= 40]
    assert not split_recs, (
        f"{label} ({direction}): found split header-only 0x17 records <=40B: {split_recs}"
    )
    assert len(app_recs) == 1, (
        f"{label} ({direction}): expected exactly 1 coalesced 0x17 record, "
        f"got {len(app_recs)}: {[r[4] for r in app_recs]}"
    )
    # Coalesced record wire_len = 5(TLS hdr) + 6..12(uk hdr) + payload_len + 1(inner_ct) + 16(tag)
    wire_len = app_recs[0][4]
    assert 28 + payload_len <= wire_len <= 34 + payload_len, (
        f"{label} ({direction}): unexpected coalesced wire_len={wire_len} for payload={payload_len}"
    )


# ---------------------------------------------------------------------------
# Feature F1: StealthStream::poll_write_vectored Coalescing (t1_f01_01..05)
# ---------------------------------------------------------------------------

def t1_f01_01_vectored_coalesces_steady_c2s_tcp_data(ctx: TestContext) -> None:
    """Steady-state C2S TCP_DATA (128B, 1024B, 4096B) emits 1 TLS 0x17 record per frame."""
    with ctx.workspace("t1_f01_01") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
        decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        srv, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
            ctx,
            ws,
            mode="own_cert",
            fallback_dest=decoy.addr,
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=proxy.addr,
            mode="own_cert",
            server_pub=srv_pub,
            cred=creds[0],
            ca_cert_path=certs.ca_cert,
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
        )

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo.port)
        try:
            _warmup_flow_shaping(sock)
            for idx, size in enumerate((128, 1024, 4096)):
                mark = proxy.mark()
                data = deterministic_bytes(size, seed=0x101 + idx)
                sock.sendall(data)
                assert _recv_exact(sock, size) == data
                recs = proxy.wait_for_records(
                    lambda all_r: any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in all_r[mark:]),
                    timeout=5.0,
                )[mark:]
                _assert_single_coalesced_record(
                    recs, direction="c2s", payload_len=size, label=f"c2s-{size}"
                )
        finally:
            sock.close()
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") >= 1
        assert srv.metric("uncrowned_king_server_active_sessions") >= 1


def t1_f01_02_vectored_coalesces_steady_s2c_tcp_data(ctx: TestContext) -> None:
    """Steady-state S2C TCP_DATA echoes emit 1 TLS 0x17 record per frame with zero <=40B splits."""
    with ctx.workspace("t1_f01_02") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=proxy.addr,
            mode="reality",
            server_pub=srv_pub,
            cred=creds[0],
        )

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo.port)
        try:
            _warmup_flow_shaping(sock)
            for idx, size in enumerate((128, 1024, 4096)):
                mark = proxy.mark()
                data = deterministic_bytes(size, seed=0x102 + idx)
                sock.sendall(data)
                assert _recv_exact(sock, size) == data
                recs = proxy.wait_for_records(
                    lambda all_r: any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in all_r[mark:]),
                    timeout=5.0,
                )[mark:]
                _assert_single_coalesced_record(
                    recs, direction="s2c", payload_len=size, label=f"s2c-{size}"
                )
        finally:
            sock.close()


def t1_f01_03_vectored_coalesces_udp_data_frames(ctx: TestContext) -> None:
    """SOCKS5 UDP relay (UDP_OPEN + UDP_DATA 256B/2048B) coalesces each frame cleanly."""
    with ctx.workspace("t1_f01_03") as ws:
        udp_echo = ws.enter(LocalUdpEchoServer())
        decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        _, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
            ctx,
            ws,
            mode="own_cert",
            fallback_dest=decoy.addr,
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=proxy.addr,
            mode="own_cert",
            server_pub=srv_pub,
            cred=creds[0],
            ca_cert_path=certs.ca_cert,
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
        )

        mark = proxy.mark()
        payloads = [b"U" * 256, b"V" * 2048]
        replies = Socks5Client.socks5_udp_exchange(
            "127.0.0.1", socks_port, "127.0.0.1", udp_echo.port, payloads, timeout=10.0
        )
        assert replies == payloads

        recs = proxy.wait_for_records(
            lambda all_r: (
                any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA and r[4] >= 2070 for r in all_r[mark:])
                and any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA and r[4] >= 2070 for r in all_r[mark:])
            ),
            timeout=5.0,
        )[mark:]
        app_recs = [r for r in recs if r[1] == CT_APPLICATION_DATA]
        c2s_lens = [r[4] for r in app_recs if r[0] == "c2s"]
        s2c_lens = [r[4] for r in app_recs if r[0] == "s2c"]
        # UDP_OPEN is single coalesced 36B; S2C empty UDP_DATA open-ack is single 28B;
        # 256B and 2048B UDP_DATA frames must be single coalesced records (not split 29+278 or 30+2070)
        assert any(284 <= w <= 292 for w in c2s_lens), f"expected coalesced 256B C2S UDP_DATA, got {c2s_lens}"
        assert any(284 <= w <= 292 for w in s2c_lens), f"expected coalesced 256B S2C UDP_DATA, got {s2c_lens}"
        assert any(2076 <= w <= 2084 for w in c2s_lens), f"expected coalesced 2048B C2S UDP_DATA, got {c2s_lens}"
        assert any(2076 <= w <= 2084 for w in s2c_lens), f"expected coalesced 2048B S2C UDP_DATA, got {s2c_lens}"
        assert not any(w in (278, 2070) for w in c2s_lens + s2c_lens), (
            f"found uncoalesced payload-only UDP_DATA records: c2s={c2s_lens}, s2c={s2c_lens}"
        )


def t1_f01_04_vectored_coalesces_control_and_close_frames(ctx: TestContext) -> None:
    """TCP_CLOSE (30B) and idle keepalive PING/PONG each serialize as 1 coalesced 0x17 record."""
    with ctx.workspace("t1_f01_04") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
        decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        _, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
            ctx,
            ws,
            mode="own_cert",
            fallback_dest=decoy.addr,
            limits={"idle_timeout_seconds": 2},
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=proxy.addr,
            mode="own_cert",
            server_pub=srv_pub,
            cred=creds[0],
            ca_cert_path=certs.ca_cert,
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            keep_health_session=True,
        )

        # 1. Verify TCP_CLOSE coalesces to single 30B TLS 0x17 record (never 28B + 24B split)
        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo.port)
        try:
            _warmup_flow_shaping(sock)
            mark_close = proxy.mark()
            sock.shutdown(socket.SHUT_WR)
            close_res = read_until_close(sock, timeout=5.0)
            assert close_res.close_kind == CloseKind.FIN
        finally:
            sock.close()

        close_recs = proxy.wait_for_records(
            lambda all_r: any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA for r in all_r[mark_close:]),
            timeout=5.0,
        )[mark_close:]
        c2s_close = [r for r in close_recs if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA]
        assert any(r[4] == 30 for r in c2s_close), (
            f"expected coalesced TCP_CLOSE wire_len=30, got {[r[4] for r in c2s_close]}"
        )
        assert not any(r[4] in (24, 28) for r in c2s_close), (
            f"found split TCP_CLOSE header/payload records: {[r[4] for r in c2s_close]}"
        )

        # 2. Verify idle keepalive PING -> PONG pair is coalesced (matching wire_len, zero <=32B split)
        mark_ping = proxy.mark()
        idle_recs = proxy.wait_for_records(
            lambda all_r: (
                any(r[0] == "c2s" and r[1] == CT_APPLICATION_DATA and r[4] >= 36 for r in all_r[mark_ping:])
                and any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA and r[4] >= 36 for r in all_r[mark_ping:])
            ),
            timeout=6.0,
        )[mark_ping:]
        c2s_pings = [r for r in idle_recs if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA]
        s2c_pongs = [r for r in idle_recs if r[0] == "s2c" and r[1] == CT_APPLICATION_DATA]
        assert not any(r[4] <= 32 for r in c2s_pings + s2c_pongs), (
            f"found uncoalesced PING/PONG header-only records: c2s={[r[4] for r in c2s_pings]} s2c={[r[4] for r in s2c_pongs]}"
        )
        assert any(p[4] == q[4] and p[4] >= 36 for p in c2s_pings for q in s2c_pongs), (
            f"expected matching coalesced PING/PONG wire_len >= 36, got c2s={[r[4] for r in c2s_pings]} s2c={[r[4] for r in s2c_pongs]}"
        )


def t1_f01_05_vectored_multi_mode_parity(ctx: TestContext) -> None:
    """Coalescing holds across own_cert, pinned_self_signed, and reality with chrome/firefox."""
    combos = (
        ("own_cert", "chrome"),
        ("pinned_self_signed", "firefox"),
        ("reality", "chrome"),
    )
    for mode, profile in combos:
        with ctx.workspace(f"t1_f01_05_{mode}") as ws:
            echo = ws.enter(LocalTcpEchoServer(echo=True))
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
            proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
            pins = (
                [cert_sha256_der(certs.cert)]
                if mode in ("own_cert", "pinned_self_signed") and certs
                else None
            )
            ca_path = certs.ca_cert if mode == "own_cert" and certs else None
            _, socks_port, _ = _start_stealth_client(
                ctx,
                ws,
                server_addr=proxy.addr,
                mode=mode,
                server_pub=srv_pub,
                cred=creds[0],
                fingerprint=profile,
                ca_cert_path=ca_path,
                pinned_cert_sha256=pins,
            )
            sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo.port)
            try:
                _warmup_flow_shaping(sock)
                mark = proxy.mark()
                data = deterministic_bytes(1024, seed=0x105)
                sock.sendall(data)
                assert _recv_exact(sock, 1024) == data
                recs = proxy.wait_for_records(
                    lambda all_r: any(r[0] == "s2c" and r[1] == CT_APPLICATION_DATA for r in all_r[mark:]),
                    timeout=5.0,
                )[mark:]
                _assert_single_coalesced_record(recs, direction="c2s", payload_len=1024, label=f"{mode}/{profile}")
                _assert_single_coalesced_record(recs, direction="s2c", payload_len=1024, label=f"{mode}/{profile}")
            finally:
                sock.close()


# ---------------------------------------------------------------------------
# Feature F2: 3-State ClientHello Pre-Read & Buffer Preservation (t1_f02_01..05)
# ---------------------------------------------------------------------------

def t1_f02_01_http_plaintext_probe_falls_back_immediately(ctx: TestContext) -> None:
    """Raw HTTP/1.1 GET triggers FallbackNow (<0.5s), full request reaches fallback_dest."""
    with ctx.workspace("t1_f02_01") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 3},
        )
        decoy.wait_for_probe(timeout=10.0)

        req = b"GET /probe HTTP/1.1\r\nHost: decoy.example\r\nConnection: close\r\n\r\n"
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, req, shutdown_wr=False, wait_for_close=True, timeout=3.0
        )
        assert res.elapsed_s < 0.8, f"expected immediate fallback (<0.8s), took {res.elapsed_s:.3f}s"
        assert b"HTTP/1.1 200 OK" in res.received and res.received.endswith(b"ok"), (
            f"unexpected fallback reply: {res.received!r}"
        )
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: req in decoy.received_raw_bytes, timeout=3.0)


def t1_f02_02_tls12_clienthello_falls_back_immediately(ctx: TestContext) -> None:
    """Complete TLS 1.2 ClientHello falls back immediately (<0.5s) with full CH intact."""
    with ctx.workspace("t1_f02_02") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 3},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        tls12_ch = build_tls12_client_hello("decoy.example")
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, tls12_ch, shutdown_wr=True, wait_for_close=True, timeout=3.0
        )
        assert res.elapsed_s < 0.8, f"expected immediate TLS 1.2 fallback, took {res.elapsed_s:.3f}s"
        assert res.received == tls12_ch, (
            f"expected exact {len(tls12_ch)}B TLS 1.2 CH echoed, got {len(res.received)}B"
        )
        payloads = decoy.wait_for_payloads(payload_mark + 1, timeout=3.0)
        assert tls12_ch in payloads[payload_mark:]


def t1_f02_03_tls13_non_stealth_sid_falls_back_immediately(ctx: TestContext) -> None:
    """Standard TLS 1.3 ClientHello with sid_len=0 and sid_len=16 falls back to decoy TLS."""
    with ctx.workspace("t1_f02_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 3},
        )
        decoy.wait_for_probe(timeout=10.0)

        for sid in (b"", os.urandom(16)):
            ch = build_stealth_client_hello(
                profile="chrome", sni="decoy.example", session_id_override=sid
            )
            res = MaskedTcpProbe.send_and_probe(
                "127.0.0.1", srv_port, ch.wire_record, shutdown_wr=False, wait_for_close=False, timeout=2.0
            )
            assert res.elapsed_s < 0.8, f"sid_len={len(sid)} took {res.elapsed_s:.3f}s"
            assert len(res.received) >= 6 and res.received[0] == 0x16 and res.received[5] == 0x02, (
                f"expected decoy ServerHello for sid_len={len(sid)}, got {res.received[:16]!r}"
            )

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: {len(c.legacy_session_id) for c in decoy.received_client_hellos} >= {0, 16},
                timeout=3.0,
            )
            assert ok


def t1_f02_04_fragmented_valid_stealth_ch_admitted(ctx: TestContext) -> None:
    """Valid stealth ClientHello trickled in 5-byte TCP segments returns NeedMore->Parsed and succeeds."""
    with ctx.workspace("t1_f02_04") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(
            WireRecorderProxy("127.0.0.1", srv_port, split_chunk_size=5, split_direction="c2s")
        )

        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            sni="localhost",
            profile="chrome",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect()
            settings, _ = cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert settings
            cli.open_tcp_flow("127.0.0.1", echo.port, flow_id=1)
            msg = b"fragmented-stealth-ok"
            cli.send_tcp_data(1, msg)
            frame = cli.recv_uk_frame(timeout=5.0)
            assert frame.frame_type == FT_TCP_DATA and frame.payload == msg


def t1_f02_05_partial_prefix_eof_forwards_raw_wire(ctx: TestContext) -> None:
    """32B incomplete ClientHello followed by SHUT_WR forwards exact 32B raw_wire to fallback_dest."""
    with ctx.workspace("t1_f02_05") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 3},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        partial = build_tls12_client_hello("decoy.example")[:32]
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, partial, shutdown_wr=True, wait_for_close=True, timeout=3.0
        )
        assert res.elapsed_s < 1.0, f"expected prompt EOF fallback, took {res.elapsed_s:.3f}s"
        assert res.received == partial, (
            f"expected exact 32B partial prefix forwarded & echoed, got {res.received!r}"
        )
        payloads = decoy.wait_for_payloads(payload_mark + 1, timeout=3.0)
        assert partial in payloads[payload_mark:]


# ---------------------------------------------------------------------------
# Feature F3: pre_auth_guard Decoupled from Fallback Relay (t1_f03_01..05)
# ---------------------------------------------------------------------------

def t1_f03_01_fallback_releases_pre_auth_guard_for_legit_client(ctx: TestContext) -> None:
    """max_pre_auth_per_source=2: 6 held fallback relays on 127.0.0.1 do not block legit client."""
    with ctx.workspace("t1_f03_01") as ws:
        http_srv = ws.enter(LocalHttpServer())
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        srv, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={
                "max_pre_auth_connections": 16,
                "max_pre_auth_per_source": 2,
                "handshake_timeout_seconds": 3,
            },
            stealth_extra={"fallback_idle_timeout_seconds": 10},
        )
        assert certs is not None

        held: List[socket.socket] = []
        try:
            for _ in range(0, 6, 2):
                for _ in range(2):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
                    s.sendall(b"GET /hold HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
                    held.append(s)
                decoy.wait_for_active_conns(len(held), timeout=5.0)
            for s in held:
                assert check_socket_closed(s, timeout=0.05) == CloseKind.OPEN

            _, socks_port, _ = _start_stealth_client(
                ctx,
                ws,
                server_addr=f"127.0.0.1:{srv_port}",
                mode="pinned_self_signed",
                server_pub=srv_pub,
                cred=creds[0],
                pinned_cert_sha256=[cert_sha256_der(certs.cert)],
                keep_health_session=True,
            )
            status, _, body = Socks5Client.socks5_http_get(
                "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/health"
            )
            assert status == 200 and body == b"ok\n"
            assert srv.metric("uncrowned_king_server_stealth_fallback_total") >= 6
        finally:
            gate.set()
            _close_all(held)
            decoy.wait_for_active_conns(0, timeout=5.0)


def t1_f03_02_exceeds_32_fallback_probes_without_rst_drop(ctx: TestContext) -> None:
    """40 simultaneously held fallback HTTP probes from single source (>32) all succeed with zero RSTs."""
    with ctx.workspace("t1_f03_02") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        srv, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_idle_timeout_seconds": 10},
        )
        req = b"GET /probe HTTP/1.1\r\nHost: decoy.example\r\nConnection: close\r\n\r\n"

        held: List[socket.socket] = []
        try:
            for batch_sz in (16, 16, 8):
                for _ in range(batch_sz):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=8.0)
                    s.sendall(req)
                    held.append(s)
                decoy.wait_for_active_conns(len(held), timeout=5.0)

            assert len(held) == 40
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 40,
                timeout=5.0,
            )
            for s in held:
                assert check_socket_closed(s, timeout=0.01) == CloseKind.OPEN

            gate.set()
            for s in held:
                s.shutdown(socket.SHUT_WR)
            with ThreadPoolExecutor(max_workers=40) as pool:
                results = list(pool.map(lambda sock: read_until_close(sock, timeout=8.0), held))

            rsts = [r for r in results if r.close_kind == CloseKind.RST]
            assert not rsts, f"unexpected RST drops across 40 concurrent fallbacks: {len(rsts)}"
            assert all(b"200 OK" in r.received and r.received.endswith(b"ok") for r in results)
        finally:
            gate.set()
            _close_all(held)
            decoy.wait_for_active_conns(0, timeout=5.0)


def t1_f03_03_global_pre_auth_cap_unaffected_by_active_fallbacks(ctx: TestContext) -> None:
    """max_pre_auth_connections=4: 12 active fallback relays do not block 2 concurrent legit clients."""
    with ctx.workspace("t1_f03_03") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        _, srv_port, _, srv_pub, creds, certs = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={
                "max_pre_auth_connections": 4,
                "max_pre_auth_per_source": 4,
                "handshake_timeout_seconds": 3,
            },
            stealth_extra={"fallback_idle_timeout_seconds": 10},
        )
        assert certs is not None

        held: List[socket.socket] = []
        try:
            for _ in range(0, 12, 4):
                for _ in range(4):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
                    s.sendall(b"GET /hold HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
                    held.append(s)
                decoy.wait_for_active_conns(len(held), timeout=5.0)

            pin = bytes.fromhex(cert_sha256_der(certs.cert, colon=False))

            def _legit(_idx: int) -> bool:
                with UkStealthWireClient(
                    "127.0.0.1",
                    srv_port,
                    sni="localhost",
                    profile="chrome",
                    server_public_key=srv_pub,
                    short_id=creds[0]["short_id"],
                    verify_mode="pinned_self_signed",
                    pinned_cert_sha256=(pin,),
                ) as cli:
                    cli.connect()
                    cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
                    cli.send_close_notify()
                    return True

            with ThreadPoolExecutor(max_workers=2) as pool:
                assert list(pool.map(_legit, range(2))) == [True, True]
        finally:
            gate.set()
            _close_all(held)
            decoy.wait_for_active_conns(0, timeout=5.0)


def t1_f03_04_fallback_permits_released_on_completion(ctx: TestContext) -> None:
    """Closing 10 held fallback connections restores capacity for a second wave of 10 probes."""
    with ctx.workspace("t1_f03_04") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        _, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"max_pre_auth_connections": 4, "max_pre_auth_per_source": 2},
            stealth_extra={"fallback_idle_timeout_seconds": 10},
        )

        for _wave in range(2):
            gate.clear()
            held: List[socket.socket] = []
            try:
                for _ in range(0, 10, 2):
                    for _ in range(2):
                        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
                        s.sendall(b"GET /wave HTTP/1.1\r\nHost: x\r\n\r\n")
                        held.append(s)
                    decoy.wait_for_active_conns(len(held), timeout=5.0)
                for s in held:
                    assert check_socket_closed(s, timeout=0.05) == CloseKind.OPEN
            finally:
                gate.set()
                _close_all(held)
                decoy.wait_for_active_conns(0, timeout=5.0)


def t1_f03_05_pre_auth_limiter_still_protects_stalled_zero_byte_sockets(ctx: TestContext) -> None:
    """Stalled 0-byte sockets still hit max_pre_auth_per_source=2 while fallback relays stay open."""
    with ctx.workspace("t1_f03_05") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate))
        srv, srv_port, _, _, _, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={
                "max_pre_auth_connections": 16,
                "max_pre_auth_per_source": 2,
                "handshake_timeout_seconds": 5,
            },
            stealth_extra={"fallback_idle_timeout_seconds": 10},
        )

        fallbacks: List[socket.socket] = []
        stalled: List[socket.socket] = []
        try:
            for _ in range(0, 4, 2):
                for _ in range(2):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=3.0)
                    s.sendall(b"GET /fb HTTP/1.1\r\nHost: x\r\n\r\n")
                    fallbacks.append(s)
                decoy.wait_for_active_conns(len(fallbacks), timeout=5.0)

            for _ in range(2):
                s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=2.0)
                stalled.append(s)
                assert check_socket_closed(s, timeout=0.05) == CloseKind.OPEN

            s3 = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=2.0)
            stalled.append(s3)
            res3 = read_until_close(s3, timeout=1.5)
            assert res3.close_kind in (CloseKind.FIN, CloseKind.RST) and not res3.raw_received, (
                f"expected immediate FIN/RST for 3rd 0-byte staller, got {res3}"
            )
            assert res3.elapsed_s < 0.5
            srv.wait_for_metric(
                "uncrowned_king_server_rejected_pre_auth_connections_total",
                lambda v: v >= 1,
                timeout=5.0,
            )
            for s in fallbacks:
                assert check_socket_closed(s, timeout=0.05) == CloseKind.OPEN
        finally:
            gate.set()
            _close_all(fallbacks)
            _close_all(stalled)
            decoy.wait_for_active_conns(0, timeout=5.0)


# ---------------------------------------------------------------------------
# Feature F4: Post-Handshake CCS Rejection & Useless Record Cap (t1_f04_01..05)
# ---------------------------------------------------------------------------

def t1_f04_01_post_hs_plaintext_ccs_rejected_by_server(ctx: TestContext) -> None:
    """Post-handshake plaintext ChangeCipherSpec triggers encrypted unexpected_message(10)."""
    with ctx.workspace("t1_f04_01") as ws:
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
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            cli.inject_post_hs_ccs()
            kind, alerts = cli.read_until_alert_or_close(timeout=3.0)
            assert kind in ("ALERT", "FIN"), f"expected ALERT/FIN after post-HS CCS, got {kind}"
            assert ("encrypted", 2, 10) in alerts, f"expected encrypted unexpected_message(10), got {alerts}"


def t1_f04_02_post_hs_plaintext_ccs_rejected_by_client(ctx: TestContext) -> None:
    """MockTls13DecoyServer post-HS plaintext CCS causes uk-client to emit unexpected_message(10)."""
    with ctx.workspace("t1_f04_02") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                inject_post_hs_ccs=True,
                http2_mode=True,
                server_cert=certs.cert,
                server_key=certs.key,
            )
        )
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=decoy.addr,
                server_name="localhost",
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=make_secret(),
                stealth={
                    "mode": "reality",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                },
            ),
        )
        proc = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert proc.returncode != 0
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: bool(decoy.received_client_alerts), timeout=5.0)
            assert ok, "timed out waiting for client fatal alert after post-HS CCS"
            assert ("encrypted", 2, 10) in decoy.received_client_alerts, (
                f"expected client encrypted unexpected_message(10), got {decoy.received_client_alerts}"
            )


def t1_f04_03_pre_hs_ccs_within_cap_succeeds(ctx: TestContext) -> None:
    """16 pre-Finished FAKE_CCS_RECORDs within cap (32) succeed cleanly."""
    with ctx.workspace("t1_f04_03") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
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
            cli.connect(pre_finished_ccs_count=16)
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            cli.open_tcp_flow("127.0.0.1", echo.port, flow_id=1)
            cli.send_tcp_data(1, b"pre-hs-ccs-16-ok")
            frame = cli.recv_uk_frame(timeout=5.0)
            assert frame.frame_type == FT_TCP_DATA and frame.payload == b"pre-hs-ccs-16-ok"


def t1_f04_04_post_hs_nst_within_cap_ignored_cleanly(ctx: TestContext) -> None:
    """4 post-handshake NewSessionTicket records ignored cleanly by uk-client Spider."""
    with ctx.workspace("t1_f04_04") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                inject_useless_count=4,
                useless_record_kind="nst",
                http2_mode=True,
                server_cert=certs.cert,
                server_key=certs.key,
            )
        )
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=decoy.addr,
                server_name="localhost",
                ca_cert_path=certs.ca_cert,
                key_id="k1",
                secret=make_secret(),
                stealth={
                    "mode": "reality",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                },
            ),
        )
        run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: decoy.close_notify_received, timeout=5.0)
            assert ok, "expected Spider to finish with close_notify after 4 NSTs"
            assert len(decoy.received_h2_headers) >= 1
            fatal_alerts = [a for a in decoy.received_client_alerts if a[1] == 2]
            assert not fatal_alerts, f"unexpected fatal alerts: {fatal_alerts}"


def t1_f04_05_post_hs_empty_app_data_within_cap_tolerated(ctx: TestContext) -> None:
    """8 empty encrypted CT_APPLICATION_DATA records tolerated before UK v3 handshake & relay."""
    with ctx.workspace("t1_f04_05") as ws:
        echo = ws.enter(LocalTcpEchoServer(echo=True))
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
            cli.inject_useless_records(8, mode="empty_app_data")
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            cli.open_tcp_flow("127.0.0.1", echo.port, flow_id=1)
            cli.send_tcp_data(1, b"empty-app-8-ok")
            frame = cli.recv_uk_frame(timeout=5.0)
            assert frame.frame_type == FT_TCP_DATA and frame.payload == b"empty-app-8-ok"


# ---------------------------------------------------------------------------
# Feature F5: Encrypted close_notify & Fatal TLS Alerts (t1_f05_01..05)
# ---------------------------------------------------------------------------

def t1_f05_01_server_shutdown_emits_encrypted_close_notify(ctx: TestContext) -> None:
    """SIGTERM on uk-server emits encrypted close_notify (warning=1, desc=0) before FIN."""
    with ctx.workspace("t1_f05_01") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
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
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            srv.send_sigterm()
            kind, alerts = cli.read_until_alert_or_close(timeout=5.0)
            assert kind in ("ALERT", "FIN"), f"expected ALERT/FIN on server shutdown, got {kind}"
            assert alerts.count(("encrypted", 1, 0)) == 1, (
                f"expected exactly 1 encrypted close_notify, got {alerts}"
            )
            assert srv.wait_exit(timeout=10.0) == 0


def t1_f05_02_client_shutdown_emits_encrypted_close_notify(ctx: TestContext) -> None:
    """SIGTERM on uk-client emits encrypted close_notify (24B 0x17 record) before FIN."""
    with ctx.workspace("t1_f05_02") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        cli, _, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=proxy.addr,
            mode="reality",
            server_pub=srv_pub,
            cred=creds[0],
            keep_health_session=True,
        )

        mark = proxy.mark()
        cli.send_sigterm()
        rc = cli.wait_exit(timeout=10.0)
        assert rc == 0, f"expected clean uk-client SIGTERM exit, got {rc}"
        srv.wait_for_log_event("server.session.peer_closed", timeout=5.0)
        recs = proxy.wait_for_records(
            lambda all_r: any(
                r[0] == "c2s" and r[1] == CT_APPLICATION_DATA and r[4] == 24 for r in all_r[mark:]
            ),
            timeout=5.0,
        )[mark:]
        c2s_24 = [r for r in recs if r[0] == "c2s" and r[1] == CT_APPLICATION_DATA and r[4] == 24]
        assert len(c2s_24) == 1, f"expected 1 encrypted close_notify (24B), got {c2s_24}"


def t1_f05_03_corrupt_aead_record_emits_bad_record_mac_alert(ctx: TestContext) -> None:
    """Corrupted AEAD ciphertext record triggers encrypted bad_record_mac(20) alert."""
    with ctx.workspace("t1_f05_03") as ws:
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
            cli.send_corrupt_aead()
            kind, alerts = cli.read_until_alert_or_close(timeout=3.0)
            assert kind in ("ALERT", "FIN"), f"expected ALERT/FIN, got {kind}"
            assert ("encrypted", 2, 20) in alerts, f"expected bad_record_mac(20), got {alerts}"


def t1_f05_04_bad_client_finished_emits_decrypt_error_alert(ctx: TestContext) -> None:
    """Invalid Client Finished verify_data triggers encrypted decrypt_error(51) alert."""
    with ctx.workspace("t1_f05_04") as ws:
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
            cli.connect(stop_before_client_finished=True)
            cli.send_bad_finished()
            kind, alerts = cli.read_until_alert_or_close(timeout=3.0)
            assert kind in ("ALERT", "FIN"), f"expected ALERT/FIN, got {kind}"
            assert ("encrypted", 2, 51) in alerts, f"expected decrypt_error(51), got {alerts}"


def t1_f05_05_client_pin_mismatch_emits_bad_cert_alert(ctx: TestContext) -> None:
    """uk-client pinned_self_signed with wrong pin emits fatal cert alert (42 or 46)."""
    with ctx.workspace("t1_f05_05") as ws:
        certs = ws.generate_certs(san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(MockTls13DecoyServer(server_cert=certs.cert, server_key=certs.key))
        wrong_pin = ":".join(["00"] * 32)
        cli_cfg = ws.write_secret(
            "client.toml",
            build_client_toml(
                server_addr=decoy.addr,
                server_name="localhost",
                key_id="k1",
                secret=make_secret(),
                stealth={
                    "mode": "pinned_self_signed",
                    "server_public_key": "09" + "00" * 31,
                    "short_id": "0011223344556677",
                    "pinned_cert_sha256": [wrong_pin],
                },
            ),
        )
        proc = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert proc.returncode != 0
        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(lambda: bool(decoy.received_client_alerts), timeout=5.0)
            assert ok, "timed out waiting for client certificate alert"
            assert any(lvl == 2 and desc in (42, 46) for _enc, lvl, desc in decoy.received_client_alerts), (
                f"expected fatal bad_certificate(42) or certificate_unknown(46), got {decoy.received_client_alerts}"
            )


# ---------------------------------------------------------------------------
# Feature F6: SIGHUP auth_skew_seconds vs StealthReplayCache (t1_f06_01..05)
# ---------------------------------------------------------------------------

def _rewrite_server_toml(
    ws: EphemeralWorkspace,
    *,
    srv_port: int,
    obs_port: int,
    mode: str,
    stealth_key_path: str,
    fallback_dest: str,
    creds: Sequence[Dict[str, Any]],
    auth_skew_seconds: int,
    limits: Optional[Dict[str, Any]] = None,
    cert_path: Optional[Any] = None,
    key_path: Optional[Any] = None,
    fallback_ca_cert_path: Optional[Any] = None,
) -> None:
    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "private_key_path": stealth_key_path,
        "fallback_dest": fallback_dest,
        "server_names": ["localhost"],
    }
    if fallback_ca_cert_path is not None:
        stealth_cfg["fallback_ca_cert_path"] = str(fallback_ca_cert_path)
    toml_txt = build_server_toml(
        listen=f"127.0.0.1:{srv_port}",
        observability_listen=f"127.0.0.1:{obs_port}",
        cert_path=cert_path,
        key_path=key_path,
        policy_path=ws.path / "policy.toml",
        credentials=creds,
        auth_skew_seconds=auth_skew_seconds,
        limits=limits,
        stealth=stealth_cfg,
    )
    ws.write_secret("server.toml", toml_txt)


def t1_f06_01_replay_rejected_before_and_after_sighup_skew_change(ctx: TestContext) -> None:
    """Captured ClientHello at T0 is rejected on replay both before and after SIGHUP skew change."""
    with ctx.workspace("t1_f06_01") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            auth_skew_seconds=15,
            limits={"replay_cache_window_seconds": 300},
        )
        decoy.wait_for_probe(timeout=10.0)

        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect(unix_now=t0)
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert cli._built_ch is not None
            captured_wire = cli._built_ch.wire_record

        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_wire, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1, timeout=5.0)
        srv.wait_for_metric(
            "uncrowned_king_server_handshake_failures_total",
            lambda v: v >= 1,
            labels={"reason": "replay"},
            timeout=5.0,
        )

        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=int(srv.observability_listen.split(":")[-1]),
            mode="reality",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=creds,
            auth_skew_seconds=60,
            limits={"replay_cache_window_seconds": 300},
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= 1, timeout=5.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0, (
            "SIGHUP reload unexpectedly failed"
        )
        assert srv.metric("uncrowned_king_server_security_generation") >= 2

        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_wire, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 2, timeout=5.0)
        srv.wait_for_metric(
            "uncrowned_king_server_handshake_failures_total",
            lambda v: v >= 2,
            labels={"reason": "replay"},
            timeout=5.0,
        )

        # Prove widened auth_skew_seconds=60 actually took effect (45s skew exceeds initial 15s)
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli_post:
            cli_post.connect(unix_now=int(time.time()) - 45)
            cli_post.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])


def t1_f06_02_sighup_preserves_replay_cache_across_cert_rotation(ctx: TestContext) -> None:
    """SIGHUP rotating own_cert TLS cert + adding k2 preserves k1 replay cache."""
    with ctx.workspace("t1_f06_02") as ws:
        decoy_certs = ws.generate_certs(prefix="decoy_tls", san_dns=("localhost",), cn="localhost")
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        srv, srv_port, obs_port, srv_pub, creds, certs1 = _provision_stealth_server(
            ctx,
            ws,
            mode="own_cert",
            fallback_dest=decoy.addr,
            auth_skew_seconds=30,
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs1 is not None

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="own_cert",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs1.cert, colon=False)),
            ),
            ca_cert_pem=certs1.ca_cert,
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert cli._built_ch is not None
            captured_wire = cli._built_ch.wire_record

        certs2 = ws.generate_certs(prefix="rotated_tls")
        cred2 = {"key_id": "k2", "secret": make_secret(), "short_id": os.urandom(8).hex()}
        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=obs_port,
            mode="own_cert",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=[creds[0], cred2],
            auth_skew_seconds=30,
            cert_path=certs2.cert,
            key_path=certs2.key,
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)

        # Replay of pre-SIGHUP k1 ClientHello MUST still be rejected
        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_wire, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1, timeout=5.0)

        # New k2 credential against rotated cert succeeds
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=cred2["short_id"],
            verify_mode="own_cert",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs2.cert, colon=False)),
            ),
            ca_cert_pem=certs2.ca_cert,
        ) as cli2:
            cli2.connect()
            cli2.uk_v3_handshake(cred2["key_id"], cred2["secret"])


def t1_f06_03_sighup_skew_increase_sync_or_safe_reject(ctx: TestContext) -> None:
    """Raising auth_skew_seconds (15->90) dynamically widens StealthReplayCache retention on SIGHUP."""
    with ctx.workspace("t1_f06_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, obs_port, srv_pub, creds, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            auth_skew_seconds=15,
            limits={"replay_cache_window_seconds": 300},
        )
        decoy.wait_for_probe(timeout=10.0)

        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect(unix_now=t0)
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert cli._built_ch is not None
            captured_t0 = cli._built_ch.wire_record

        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_t0, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1, timeout=5.0)

        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=obs_port,
            mode="reality",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=creds,
            auth_skew_seconds=90,
            limits={"replay_cache_window_seconds": 300},
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= 1, timeout=5.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0

        # Invariant 1: T0 replay remains blocked after SIGHUP widens auth_skew_seconds!
        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_t0, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 2, timeout=5.0)

        # SIGHUP widened retention -> T0-60 now admitted AND its replay blocked
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli_old:
            cli_old.connect(unix_now=t0 - 60)
            cli_old.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert cli_old._built_ch is not None
            captured_old = cli_old._built_ch.wire_record

        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_old, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 3, timeout=5.0
        )

        # Negative invariant: auth_skew_seconds=200 (2*200 > 300) MUST be rejected
        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=obs_port,
            mode="reality",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=creds,
            auth_skew_seconds=200,
            limits={"replay_cache_window_seconds": 300},
        )
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total", lambda v: v >= 1, timeout=5.0
        )


def t1_f06_04_sighup_skew_decrease_retains_prior_entries(ctx: TestContext) -> None:
    """Lowering auth_skew_seconds (60->15) on SIGHUP retains T0 replay entries while tightening skew."""
    with ctx.workspace("t1_f06_04") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, obs_port, srv_pub, creds, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            auth_skew_seconds=60,
            limits={"replay_cache_window_seconds": 300},
        )
        decoy.wait_for_probe(timeout=10.0)

        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="localhost",
            server_public_key=srv_pub,
            short_id=creds[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli:
            cli.connect(unix_now=t0)
            cli.uk_v3_handshake(creds[0]["key_id"], creds[0]["secret"])
            assert cli._built_ch is not None
            captured_t0 = cli._built_ch.wire_record

        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=obs_port,
            mode="reality",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=creds,
            auth_skew_seconds=15,
            limits={"replay_cache_window_seconds": 300},
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= 1, timeout=5.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0

        # Prior T0 entry remains blocked in replay cache
        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, captured_t0, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric("uncrowned_king_server_stealth_replay_rejects_total", lambda v: v >= 1, timeout=5.0)

        fb_before = srv.metric("uncrowned_king_server_stealth_fallback_total")
        old_ch = build_stealth_client_hello(
            profile="chrome",
            sni="localhost",
            server_public_key=bytes.fromhex(srv_pub),
            short_id=bytes.fromhex(creds[0]["short_id"]),
            unix_now=t0 - 30,
        )
        MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, old_ch.wire_record, shutdown_wr=False, wait_for_close=False, timeout=2.0
        )
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_total", lambda v: v >= fb_before + 1, timeout=5.0
        )


def t1_f06_05_legit_client_unaffected_across_auth_skew_sighup(ctx: TestContext) -> None:
    """Active SOCKS5 transfer and fresh post-SIGHUP connections succeed seamlessly."""
    with ctx.workspace("t1_f06_05") as ws:
        http_srv = ws.enter(LocalHttpServer())
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, obs_port, srv_pub, creds, _ = _provision_stealth_server(
            ctx,
            ws,
            mode="reality",
            fallback_dest=decoy.addr,
            auth_skew_seconds=30,
            limits={"replay_cache_window_seconds": 300},
        )
        decoy.wait_for_probe(timeout=10.0)
        _, socks_port, _ = _start_stealth_client(
            ctx,
            ws,
            server_addr=f"127.0.0.1:{srv_port}",
            mode="reality",
            server_pub=srv_pub,
            cred=creds[0],
            keep_health_session=True,
        )

        expected = deterministic_bytes(65536)
        slow_res: Dict[str, Any] = {}

        def _run_slow() -> None:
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

        t = threading.Thread(target=_run_slow, daemon=True)
        t.start()
        wait_for_condition(
            lambda: srv.metric("uncrowned_king_server_active_flows", labels={"protocol": "tcp"}) >= 1,
            timeout=5.0,
            desc="active slow flow",
        )

        _rewrite_server_toml(
            ws,
            srv_port=srv_port,
            obs_port=obs_port,
            mode="reality",
            stealth_key_path=str(ws.path / "stealth.key"),
            fallback_dest=decoy.addr,
            creds=creds,
            auth_skew_seconds=25,
            limits={"replay_cache_window_seconds": 300},
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_attempts_total", lambda v: v >= 1, timeout=5.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=5.0)
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0, (
            "SIGHUP reload unexpectedly failed"
        )
        assert srv.metric("uncrowned_king_server_security_generation") >= 2
        t.join(timeout=12.0)
        assert not t.is_alive()
        assert slow_res.get("status") == 200 and slow_res.get("body") == expected

        st2, _, b2 = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/health"
        )
        assert st2 == 200 and b2 == b"ok\n"

        # Establish a brand-new post-SIGHUP stealth carrier connection and relay over it
        fresh_cli_cfg = ws.write_secret(
            "client_post_sighup.toml",
            build_client_toml(
                server_addr=f"127.0.0.1:{srv_port}",
                server_name="localhost",
                key_id=creds[0]["key_id"],
                secret=creds[0]["secret"],
                stealth={
                    "mode": "reality",
                    "fingerprint": "chrome",
                    "server_public_key": srv_pub,
                    "short_id": creds[0]["short_id"],
                },
            ),
        )
        cp_fresh = run_client_handshake(ctx.client_bin, fresh_cli_cfg, timeout=10.0)
        assert cp_fresh.returncode == 0, (
            f"fresh post-SIGHUP stealth handshake failed (rc={cp_fresh.returncode}): {cp_fresh.stderr}"
        )


# ---------------------------------------------------------------------------
# Feature F7: ServerHello Order/CCS Mirroring, Probe Wait, NST, RTT (t1_f07_01..05)
# ---------------------------------------------------------------------------

def t1_f07_01_mirrors_openssl_serverhello_ext_order(ctx: TestContext) -> None:
    """MockTls13DecoyServer [0x0033, 0x002B] ServerHello order mirrored on uk-server."""
    with ctx.workspace("t1_f07_01") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=True,
                flight_record_lens=[120, 1100, 90],
            )
        )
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
            assert cli.sh_ext_order == [0x0033, 0x002B], (
                f"expected mirrored ServerHello order [0x0033, 0x002B], got {[hex(x) for x in cli.sh_ext_order]}"
            )
            assert cli.s2c_flight_record_lens == [120, 1100, 90], (
                f"expected mirrored Server Flight [120, 1100, 90], got {cli.s2c_flight_record_lens}"
            )


def t1_f07_02_mirrors_no_ccs_behavior_from_decoy(ctx: TestContext) -> None:
    """MockTls13DecoyServer send_ccs=False causes uk-server reality to emit 0 FAKE_CCS_RECORDs."""
    with ctx.workspace("t1_f07_02") as ws:
        decoy = ws.enter(MockTls13DecoyServer(sh_ext_order=[0x002B, 0x0033], send_ccs=False))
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
            assert cli.s2c_ccs_count == 0, f"expected 0 S2C CCS records, got {cli.s2c_ccs_count}"


def t1_f07_03_startup_waits_for_initial_probe_before_ready(ctx: TestContext) -> None:
    """uk-server waits for initial decoy probe (0.35s delay) before /readyz=200; 1st client mirrors."""
    with ctx.workspace("t1_f07_03") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(
                artificial_rtt_delay_s=0.35,
                sh_ext_order=[0x0033, 0x002B],
                send_ccs=False,
            )
        )
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        # wait_ready() already returned /readyz == 200; initial probe MUST already be done!
        assert decoy.probe_event.is_set(), (
            "/readyz became 200 before initial FallbackProfile probe completed"
        )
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
            assert cli.sh_ext_order == [0x0033, 0x002B]
            assert cli.s2c_ccs_count == 0


def t1_f07_04_mirrors_initial_flight_nst_and_post_finished_nst(ctx: TestContext) -> None:
    """Separately mirrors initial_flight NST (before CF) vs post_finished NST (>350ms after CF)."""
    # Subcase A: initial_flight NST coalesced before Client Finished
    with ctx.workspace("t1_f07_04a") as ws_a:
        decoy_a = ws_a.enter(MockTls13DecoyServer(nst_mode="initial_flight", nst_lens=[240]))
        _, srv_port_a, _, srv_pub_a, creds_a, _ = _provision_stealth_server(
            ctx, ws_a, mode="reality", fallback_dest=decoy_a.addr
        )
        decoy_a.wait_for_probe(timeout=10.0)
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port_a,
            sni="localhost",
            server_public_key=srv_pub_a,
            short_id=creds_a[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli_a:
            cli_a.connect(stop_before_client_finished=True)
            assert cli_a.s2c_nst_record_lens == [240], (
                f"expected initial-flight NST [240] before Client Finished, got {cli_a.s2c_nst_record_lens}"
            )
            cli_a.send_client_finished()

    # Subcase B: post_finished NST delayed 0.6s (>350ms window) emitted after Client Finished
    with ctx.workspace("t1_f07_04b") as ws_b:
        decoy_b = ws_b.enter(
            MockTls13DecoyServer(nst_mode="post_finished", nst_delay_s=0.6, nst_lens=[210, 210])
        )
        _, srv_port_b, _, srv_pub_b, creds_b, _ = _provision_stealth_server(
            ctx, ws_b, mode="reality", fallback_dest=decoy_b.addr
        )
        decoy_b.wait_for_probe(timeout=10.0)
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port_b,
            sni="localhost",
            server_public_key=srv_pub_b,
            short_id=creds_b[0]["short_id"],
            verify_mode="reality",
            pinned_cert_sha256=(),
        ) as cli_b:
            cli_b.connect()
            assert cli_b.s2c_nst_record_lens == [], (
                f"expected 0 initial-flight NSTs for post_finished mode, got {cli_b.s2c_nst_record_lens}"
            )
            post_nsts = cli_b.drain_post_hs_nst(timeout=2.5)
            assert post_nsts == [210, 210], (
                f"expected post-Finished NSTs [210, 210], got {post_nsts}"
            )


def t1_f07_05_remote_decoy_rtt_convergence(ctx: TestContext) -> None:
    """MockTls13DecoyServer with 80ms artificial RTT causes authenticated CH->SH RTT to converge."""
    with ctx.workspace("t1_f07_05") as ws:
        decoy = ws.enter(MockTls13DecoyServer(artificial_rtt_delay_s=0.08))
        _, srv_port, _, srv_pub, creds, _ = _provision_stealth_server(
            ctx, ws, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=10.0)

        rtts: List[float] = []
        for _ in range(5):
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
                assert cli.ch_to_sh_rtt_s is not None
                rtts.append(cli.ch_to_sh_rtt_s)

        med = statistics.median(rtts)
        assert med >= 0.050, (
            f"expected authenticated CH->SH median RTT to converge toward 80ms decoy (>=0.050s), got {med:.4f}s ({rtts})"
        )


# ---------------------------------------------------------------------------
# Test Discovery
# ---------------------------------------------------------------------------

def collect_tests(ctx: TestContext) -> List[E2ETestCase]:
    del ctx
    specs: List[Tuple[str, Any]] = [
        ("F1", t1_f01_01_vectored_coalesces_steady_c2s_tcp_data),
        ("F1", t1_f01_02_vectored_coalesces_steady_s2c_tcp_data),
        ("F1", t1_f01_03_vectored_coalesces_udp_data_frames),
        ("F1", t1_f01_04_vectored_coalesces_control_and_close_frames),
        ("F1", t1_f01_05_vectored_multi_mode_parity),
        ("F2", t1_f02_01_http_plaintext_probe_falls_back_immediately),
        ("F2", t1_f02_02_tls12_clienthello_falls_back_immediately),
        ("F2", t1_f02_03_tls13_non_stealth_sid_falls_back_immediately),
        ("F2", t1_f02_04_fragmented_valid_stealth_ch_admitted),
        ("F2", t1_f02_05_partial_prefix_eof_forwards_raw_wire),
        ("F3", t1_f03_01_fallback_releases_pre_auth_guard_for_legit_client),
        ("F3", t1_f03_02_exceeds_32_fallback_probes_without_rst_drop),
        ("F3", t1_f03_03_global_pre_auth_cap_unaffected_by_active_fallbacks),
        ("F3", t1_f03_04_fallback_permits_released_on_completion),
        ("F3", t1_f03_05_pre_auth_limiter_still_protects_stalled_zero_byte_sockets),
        ("F4", t1_f04_01_post_hs_plaintext_ccs_rejected_by_server),
        ("F4", t1_f04_02_post_hs_plaintext_ccs_rejected_by_client),
        ("F4", t1_f04_03_pre_hs_ccs_within_cap_succeeds),
        ("F4", t1_f04_04_post_hs_nst_within_cap_ignored_cleanly),
        ("F4", t1_f04_05_post_hs_empty_app_data_within_cap_tolerated),
        ("F5", t1_f05_01_server_shutdown_emits_encrypted_close_notify),
        ("F5", t1_f05_02_client_shutdown_emits_encrypted_close_notify),
        ("F5", t1_f05_03_corrupt_aead_record_emits_bad_record_mac_alert),
        ("F5", t1_f05_04_bad_client_finished_emits_decrypt_error_alert),
        ("F5", t1_f05_05_client_pin_mismatch_emits_bad_cert_alert),
        ("F6", t1_f06_01_replay_rejected_before_and_after_sighup_skew_change),
        ("F6", t1_f06_02_sighup_preserves_replay_cache_across_cert_rotation),
        ("F6", t1_f06_03_sighup_skew_increase_sync_or_safe_reject),
        ("F6", t1_f06_04_sighup_skew_decrease_retains_prior_entries),
        ("F6", t1_f06_05_legit_client_unaffected_across_auth_skew_sighup),
        ("F7", t1_f07_01_mirrors_openssl_serverhello_ext_order),
        ("F7", t1_f07_02_mirrors_no_ccs_behavior_from_decoy),
        ("F7", t1_f07_03_startup_waits_for_initial_probe_before_ready),
        ("F7", t1_f07_04_mirrors_initial_flight_nst_and_post_finished_nst),
        ("F7", t1_f07_05_remote_decoy_rtt_convergence),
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
