"""Tier 2 Stealth / REALITY Boundary & Negative Tests (F1-F7).

35 opaque-box boundary, negative, and corner-case tests (5 each for F1-F7)
covering:
  F1: StealthStream::poll_write_vectored record coalescing & MAX_PLAINTEXT_LEN split
  F2: 3-state ClientHello pre-read (NeedMore/Parsed/FallbackNow) & raw_wire preservation
  F3: Decoupling pre_auth_guard from fallback relay & concurrency isolation
  F4: Post-handshake CCS rejection & MAX_USELESS_RECORDS=32 cap
  F5: Encrypted close_notify & fatal TLS Alerts (zero pre-auth alert leakage)
  F6: SIGHUP auth_skew_seconds vs StealthReplayCache retention invariants
  F7: ServerHello ext order/CCS mirroring, startup probe backoff, NST window, own_cert
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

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
    cert_spki_sha256_der,
    deterministic_bytes,
    discover_loopback_sources,
    format_host_port,
    free_tcp_port,
    http_get,
    make_secret,
    run_client_handshake,
    run_config_check,
    run_keygen,
    wait_for_condition,
)
from uk_http2 import (
    FLAG_ACK,
    H2_GOAWAY,
    H2_HEADERS,
    H2_PING,
    H2_SETTINGS,
    H2_WINDOW_UPDATE,
    decode_stream as h2_decode_stream,
)
from uk_tls13 import (
    MockTls13DecoyServer,
    StealthAuthError,
    Tls13Error,
    TlsAlertError,
    UkStealthWireClient,
    _load_pem_or_der_certs,
    build_stealth_client_hello,
    der_tlv,
    load_private_key_pem,
    parse_client_hello_record,
    read_der_tlv,
)
from uk_wire import (
    CloseKind,
    MaskedTcpProbe,
    MockTcpProxyDecoyServer,
    Socks5Client,
    WireRecorderProxy,
    build_padded_tls13_client_hello,
    check_socket_closed,
    read_until_close,
)


# ---------------------------------------------------------------------------
# Local Helpers
# ---------------------------------------------------------------------------

def _recv_exact(sock: socket.socket, n: int, timeout: float = 10.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n}B, got EOF at {len(buf)}B")
        buf += chunk
    return bytes(buf)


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
    auth_skew_seconds: Optional[int] = None,
    cert_bundle: Optional[CertBundle] = None,
    server_names: Optional[Sequence[str]] = None,
    fallback_ca_cert_path: Optional[Any] = None,
    wait_ready: bool = True,
    require_stealth: bool = False,
) -> Tuple[UkServerProcess, int, int, str, List[Dict[str, Any]], Optional[CertBundle], Path, Path]:
    key_path, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
    if credentials is None:
        credentials = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]
    certs: Optional[CertBundle] = cert_bundle
    if mode in ("own_cert", "pinned_self_signed") and certs is None:
        certs = ws.generate_certs(san_dns=("localhost",), san_ips=("127.0.0.1", "::1"))

    tcp_port = free_tcp_port(listen_host)
    obs_port = free_tcp_port("127.0.0.1")
    pol_path = ws.write_secret("policy.toml", allow_loopback_policy(ports=policy_ports))

    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "private_key_path": str(key_path),
        "fallback_dest": fallback_dest,
    }
    if server_names is not None:
        stealth_cfg["server_names"] = list(server_names)
    elif mode == "own_cert" and (not stealth_extra or "server_names" not in stealth_extra):
        stealth_cfg["server_names"] = ["localhost"]
    if fallback_ca_cert_path is not None:
        stealth_cfg["fallback_ca_cert_path"] = str(fallback_ca_cert_path)
    if fallback_sni is not None:
        stealth_cfg["fallback_sni"] = fallback_sni
    if stealth_extra:
        stealth_cfg.update(stealth_extra)

    srv_toml = build_server_toml(
        listen=format_host_port(listen_host, tcp_port),
        observability_listen=f"127.0.0.1:{obs_port}",
        cert_path=certs.cert if certs is not None else None,
        key_path=certs.key if certs is not None else None,
        policy_path=pol_path,
        auth_skew_seconds=auth_skew_seconds,
        credentials=credentials,
        limits=limits,
        stealth=stealth_cfg,
    )
    srv_cfg = ws.write_secret("server.toml", srv_toml)
    srv = ws.enter(
        UkServerProcess(
            ctx.server_bin,
            srv_cfg,
            f"127.0.0.1:{obs_port}",
            require_stealth=require_stealth,
        )
    )
    if wait_ready:
        srv.wait_ready(timeout=12.0)
    return srv, tcp_port, obs_port, pub, credentials, certs, key_path, pol_path


def _setup_stealth_client_socks(
    ws: EphemeralWorkspace,
    ctx: TestContext,
    *,
    server_addr: str,
    server_public_key: str,
    short_id: str,
    key_id: str,
    secret: str,
    mode: str = "reality",
    fingerprint: str = "chrome",
    ca_cert_path: Optional[Path] = None,
    pinned_cert_sha256: Optional[List[str]] = None,
    server_name: str = "localhost",
    extra: Optional[Dict[str, Any]] = None,
    cfg_name: str = "client.toml",
) -> Tuple[UkClientProcess, int, int]:
    socks_port = free_tcp_port("127.0.0.1")
    cli_obs = free_tcp_port("127.0.0.1")
    stealth_cfg: Dict[str, Any] = {
        "mode": mode,
        "server_public_key": server_public_key,
        "short_id": short_id,
        "fingerprint": fingerprint,
    }
    if pinned_cert_sha256 is not None:
        stealth_cfg["pinned_cert_sha256"] = pinned_cert_sha256

    merged_extra: Dict[str, Any] = {"keep_health_session": True}
    if extra:
        merged_extra.update(extra)

    cli_cfg = ws.write_secret(
        cfg_name,
        build_client_toml(
            server_addr=server_addr,
            ca_cert_path=ca_cert_path,
            key_id=key_id,
            secret=secret,
            server_name=server_name,
            observability_listen=f"127.0.0.1:{cli_obs}",
            stealth=stealth_cfg,
            extra=merged_extra,
        ),
    )
    cli = ws.enter(
        UkClientProcess(
            ctx.client_bin,
            cli_cfg,
            f"127.0.0.1:{socks_port}",
            f"127.0.0.1:{cli_obs}",
        )
    )
    cli.wait_ready(require_session=True, timeout=15.0)
    return cli, socks_port, cli_obs


def _exhaust_flow_shaping(sock: socket.socket) -> None:
    """Send 7 sequential 2560B roundtrips (>6 frames and >16KiB) to exit FlowShapingState."""
    for idx in range(7):
        chunk = deterministic_bytes(2560, seed=0x7100 + idx)
        sock.sendall(chunk)
        got = _recv_exact(sock, 2560, timeout=10.0)
        assert got == chunk, f"warmup echo #{idx} mismatch"


def _wait_for_x17_records(
    proxy: WireRecorderProxy,
    mark: int,
    direction: str,
    min_count: int,
    timeout: float = 8.0,
) -> List[Tuple[str, int, int, bytes, int]]:
    recs = proxy.wait_for_records(
        lambda all_recs: len(
            [r for r in all_recs[mark:] if r[0] == direction and r[1] == 0x17]
        )
        >= min_count,
        timeout=timeout,
    )
    return [r for r in recs[mark:] if r[0] == direction and r[1] == 0x17]


# ---------------------------------------------------------------------------
# F1: StealthStream::poll_write_vectored Coalescing Boundaries (5 tests)
# ---------------------------------------------------------------------------

def t2_f01_01_vectored_exact_max_plaintext_16384b(ctx: TestContext) -> None:
    """16377B payload (+7B hdr = 16384B) emits 1 TLS record [16401]; 16378B (+7B = 16385B) splits [16401, 18]."""
    with ctx.workspace("t2_f01_01") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"relay_buffer_size": 32768},
            policy_ports=[echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            extra={"relay_buffer_size": 32768},
        )

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            _exhaust_flow_shaping(sock)

            # Exact MAX_PLAINTEXT_LEN: 7B FrameHeader + 16377B payload = 16384B plaintext -> 16401B ciphertext
            p1 = deterministic_bytes(16377, seed=1)
            m1 = proxy.mark()
            sock.sendall(p1)
            assert _recv_exact(sock, 16377, timeout=10.0) == p1

            c2s_1 = _wait_for_x17_records(proxy, m1, "c2s", 1)
            s2c_1 = _wait_for_x17_records(proxy, m1, "s2c", 1)
            assert [len(r[3]) for r in c2s_1] == [16401], (
                f"expected single 16401B C2S record for 16384B plaintext, got {[len(r[3]) for r in c2s_1]}"
            )
            assert [len(r[3]) for r in s2c_1] == [16401], (
                f"expected single 16401B S2C record for 16384B plaintext, got {[len(r[3]) for r in s2c_1]}"
            )

            # MAX_PLAINTEXT_LEN + 1: 7B FrameHeader + 16378B payload = 16385B plaintext -> [16401, 18]
            p2 = deterministic_bytes(16378, seed=2)
            m2 = proxy.mark()
            sock.sendall(p2)
            assert _recv_exact(sock, 16378, timeout=10.0) == p2

            c2s_2 = _wait_for_x17_records(proxy, m2, "c2s", 2)
            s2c_2 = _wait_for_x17_records(proxy, m2, "s2c", 2)
            assert [len(r[3]) for r in c2s_2] == [16401, 18], (
                f"expected [16401, 18] C2S records for 16385B plaintext, got {[len(r[3]) for r in c2s_2]}"
            )
            assert [len(r[3]) for r in s2c_2] == [16401, 18], (
                f"expected [16401, 18] S2C records for 16385B plaintext, got {[len(r[3]) for r in s2c_2]}"
            )
        finally:
            _close_all([sock])


def t2_f01_02_vectored_zero_byte_target_write_and_1b_echo(ctx: TestContext) -> None:
    """Silent target produces zero 17B empty-plaintext records; 1B echo coalesces into single 24B record."""
    with ctx.workspace("t2_f01_02") as ws:
        silent_srv = ws.enter(LocalTcpEchoServer(echo=False))
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"relay_buffer_size": 32768},
            policy_ports=[silent_srv.port, echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            extra={"relay_buffer_size": 32768},
        )

        # Part A: Open flow to silent target, ensure no empty 17B (0B plaintext + 17B AEAD/type) records
        m_silent = proxy.mark()
        s_silent = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", silent_srv.port)
        try:
            _wait_for_x17_records(proxy, m_silent, "s2c", 1)
            empty_recs = [
                r for r in proxy.records_since(m_silent) if r[1] == 0x17 and len(r[3]) == 17
            ]
            assert not empty_recs, f"unexpected empty 17B TLS records: {empty_recs}"
        finally:
            _close_all([s_silent])

        # Part B: 1B steady-state echo -> 6B FrameHeader + 1B payload + 17B = 24B ciphertext (29B wire)
        s_echo = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            _exhaust_flow_shaping(s_echo)
            m_one = proxy.mark()
            s_echo.sendall(b"Z")
            assert _recv_exact(s_echo, 1, timeout=10.0) == b"Z"

            c2s_1 = _wait_for_x17_records(proxy, m_one, "c2s", 1)
            s2c_1 = _wait_for_x17_records(proxy, m_one, "s2c", 1)
            assert [len(r[3]) for r in c2s_1] == [24], (
                f"expected single 24B coalesced C2S record for 1B echo, got {[len(r[3]) for r in c2s_1]}"
            )
            assert [len(r[3]) for r in s2c_1] == [24], (
                f"expected single 24B coalesced S2C record for 1B echo, got {[len(r[3]) for r in s2c_1]}"
            )
        finally:
            _close_all([s_echo])


def t2_f01_03_vectored_under_small_tcp_segments(ctx: TestContext) -> None:
    """With 13B wire splitting in both directions, HTTP SHA-256 and steady-state echoes coalesce with 0 micro-records."""
    with ctx.workspace("t2_f01_03") as ws:
        http_srv = ws.enter(LocalHttpServer())
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"relay_buffer_size": 8192},
            policy_ports=[http_srv.port, echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(
            WireRecorderProxy(
                "127.0.0.1",
                srv_port,
                split_chunk_size=13,
                split_direction="both",
            )
        )
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            extra={"relay_buffer_size": 8192},
        )

        st, _, body = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/bytes/32768", timeout=20.0
        )
        assert st == 200 and body == deterministic_bytes(32768)

        post_data = deterministic_bytes(32768, seed=0xF0103)
        st_p, _, digest_hex = Socks5Client.socks5_http_post(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/sha256", post_data, timeout=20.0
        )
        assert st_p == 200
        assert digest_hex.decode("ascii") == hashlib.sha256(post_data).hexdigest()

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            _exhaust_flow_shaping(sock)
            m = proxy.mark()
            for idx in range(8):
                msg = deterministic_bytes(1024, seed=0x1030 + idx)
                sock.sendall(msg)
                assert _recv_exact(sock, 1024, timeout=15.0) == msg

            _wait_for_x17_records(proxy, m, "c2s", 8, timeout=10.0)
            _wait_for_x17_records(proxy, m, "s2c", 8, timeout=10.0)
            micro = [
                r for r in proxy.records_since(m) if r[1] == 0x17 and len(r[3]) <= 36
            ]
            assert not micro, f"unexpected header-split micro-records under 13B segments: {[len(r[3]) for r in micro]}"
        finally:
            _close_all([sock])


def t2_f01_04_vectored_large_256kib_stream_zero_micro_records(ctx: TestContext) -> None:
    """256 KiB bidirectional echo stream with relay_buffer_size=8192 produces zero <=36B 0x17 micro-records."""
    with ctx.workspace("t2_f01_04") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"relay_buffer_size": 8192},
            policy_ports=[echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            extra={"relay_buffer_size": 8192},
        )

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            _exhaust_flow_shaping(sock)
            total = 262144
            payload = deterministic_bytes(total, seed=0x256004)
            m = proxy.mark()

            received_box: List[bytes] = []
            err_box: List[BaseException] = []

            def _reader() -> None:
                try:
                    received_box.append(_recv_exact(sock, total, timeout=25.0))
                except BaseException as exc:  # pragma: no cover - surfaced below
                    err_box.append(exc)

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            for off in range(0, total, 4096):
                sock.sendall(payload[off : off + 4096])
            t.join(timeout=25.0)
            assert not t.is_alive(), "t2_f01_04 reader thread timed out"
            assert not err_box, f"reader error: {err_box[0]}"
            assert len(received_box) == 1
            assert hashlib.sha256(received_box[0]).digest() == hashlib.sha256(payload).digest()

            # Inspect records BEFORE closing sock so TCP_CLOSE is not mixed in
            recs = proxy.records_since(m)
            c2s_0x17 = [len(r[3]) for r in recs if r[0] == "c2s" and r[1] == 0x17]
            s2c_0x17 = [len(r[3]) for r in recs if r[0] == "s2c" and r[1] == 0x17]
            assert sum(c2s_0x17) >= total and sum(s2c_0x17) >= total
            micro = [n for n in c2s_0x17 + s2c_0x17 if n <= 36]
            assert not micro, f"found <=36B 0x17 micro-records in 256 KiB stream: {micro}"
        finally:
            _close_all([sock])


def t2_f01_05_vectored_concurrent_multiplexed_flows(ctx: TestContext) -> None:
    """4 barrier-synced concurrent multiplexed SOCKS5 flows on 1 stealth session emit zero <=36B micro-records."""
    with ctx.workspace("t2_f01_05") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"max_streams": 16, "relay_buffer_size": 8192},
            policy_ports=[echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
            extra={"max_carrier_sessions": 1, "relay_buffer_size": 8192},
        )

        socks = [
            Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
            for _ in range(4)
        ]
        try:
            for s in socks:
                _exhaust_flow_shaping(s)

            m = proxy.mark()
            barrier = threading.Barrier(4)

            def _worker(idx: int) -> None:
                s = socks[idx]
                barrier.wait(timeout=10.0)
                for j in range(8):
                    chunk = deterministic_bytes(1024, seed=0x5000 + idx * 16 + j)
                    s.sendall(chunk)
                    assert _recv_exact(s, 1024, timeout=15.0) == chunk

            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(_worker, i) for i in range(4)]
                for f in futs:
                    f.result(timeout=20.0)

            recs = proxy.records_since(m)
            c2s_lens = [len(r[3]) for r in recs if r[0] == "c2s" and r[1] == 0x17]
            s2c_lens = [len(r[3]) for r in recs if r[0] == "s2c" and r[1] == 0x17]
            assert sum(c2s_lens) >= 4 * 8192 and sum(s2c_lens) >= 4 * 8192
            micro = [n for n in c2s_lens + s2c_lens if n <= 36]
            assert not micro, f"unexpected <=36B micro-records across concurrent flows: {micro}"
        finally:
            _close_all(socks)


def t2_f01_06_default_relay_buffer_16384b_bulk_stream_zero_micro_records(ctx: TestContext) -> None:
    """Default relay_buffer_size (16364B) streaming 16384B chunks produces zero 31-32B (<=36B) trailing TLS records."""
    with ctx.workspace("t2_f01_06") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        # Deliberately omit relay_buffer_size so both server and client use default 16364B.
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            policy_ports=[echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://{proxy.addr}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="pinned_self_signed",
            pinned_cert_sha256=[cert_sha256_der(certs.cert)],
        )

        sock = Socks5Client.socks5_connect("127.0.0.1", socks_port, "127.0.0.1", echo_srv.port)
        try:
            # First test FlowShapingState opening phase + continuous 16384B bulk chunks
            total = 16 * 16384  # 256 KiB in exact 16384B writes
            payload = deterministic_bytes(total, seed=0x16384B)
            m = proxy.mark()

            received_box: List[bytes] = []
            err_box: List[BaseException] = []

            def _reader() -> None:
                try:
                    received_box.append(_recv_exact(sock, total, timeout=25.0))
                except BaseException as exc:  # pragma: no cover - surfaced below
                    err_box.append(exc)

            t = threading.Thread(target=_reader, daemon=True)
            t.start()
            for off in range(0, total, 16384):
                sock.sendall(payload[off : off + 16384])
            t.join(timeout=25.0)
            assert not t.is_alive(), "t2_f01_06 reader thread timed out"
            assert not err_box, f"reader error: {err_box[0]}"
            assert len(received_box) == 1
            assert hashlib.sha256(received_box[0]).digest() == hashlib.sha256(payload).digest()

            recs = proxy.records_since(m)
            c2s_0x17 = [len(r[3]) for r in recs if r[0] == "c2s" and r[1] == 0x17]
            s2c_0x17 = [len(r[3]) for r in recs if r[0] == "s2c" and r[1] == 0x17]
            assert sum(c2s_0x17) >= total and sum(s2c_0x17) >= total
            micro = [n for n in c2s_0x17 + s2c_0x17 if n <= 36]
            assert not micro, (
                f"default relay_buffer_size emitted <=36B trailing TLS micro-records on 16384B stream: {micro}"
            )
        finally:
            _close_all([sock])


# ---------------------------------------------------------------------------
# F2: 3-State ClientHello Pre-Read & raw_wire Preservation (5 tests)
# ---------------------------------------------------------------------------

def t2_f02_01_incomplete_ch_timeout_preserves_raw_wire(ctx: TestContext) -> None:
    """19B incomplete ClientHello held past handshake_timeout forwards exact 19B raw_wire to fallback_dest."""
    with ctx.workspace("t2_f02_01") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True, read_idle_before_reply_s=0.1))
        srv, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 1},
            stealth_extra={"fallback_idle_timeout_seconds": 5},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        prefix = b"\x16\x03\x01\x01\x00\x01\x00\x00\xfc\x03\x03" + b"\xaa" * 8
        assert len(prefix) == 19
        s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=5.0)
        try:
            s.sendall(prefix)
            payloads = decoy.wait_for_payloads(payload_mark + 1, timeout=5.0)
            assert prefix in payloads[payload_mark:], (
                f"fallback_dest received {payloads[payload_mark:]!r}, expected exact 19B {prefix!r}"
            )
            res = read_until_close(s, timeout=4.0)
            assert res.received == prefix, (
                f"client expected echoed 19B {prefix!r}, got {res.received!r}"
            )
            fb_total = srv.wait_for_metric(
                "uncrowned_king_server_stealth_fallback_total",
                lambda v: v >= 1,
                timeout=3.0,
            )
            assert fb_total >= 1
        finally:
            _close_all([s])


def t2_f02_02_zero_byte_eof_and_timeout_clean_close(ctx: TestContext) -> None:
    """0B immediate EOF and 0B handshake timeout close cleanly with FIN and send 0 connections to fallback_dest."""
    with ctx.workspace("t2_f02_02") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True, ignore_tls_flight_probes=True))
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 1},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        conns_before = decoy.total_conns
        payloads_before = len(decoy.received_payloads)
        s1 = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=4.0)
        s2: Optional[socket.socket] = None
        try:
            s1.shutdown(socket.SHUT_WR)
            res1 = read_until_close(s1, timeout=3.0)
            assert res1.close_kind == CloseKind.FIN and res1.raw_received == b"", (
                f"0B EOF expected clean FIN + 0B, got {res1}"
            )

            s2 = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=4.0)
            res2 = read_until_close(s2, timeout=3.5)
            assert res2.close_kind == CloseKind.FIN and res2.raw_received == b"", (
                f"0B timeout expected clean FIN + 0B, got {res2}"
            )
            assert decoy.total_conns == conns_before and decoy.received_payloads[payloads_before:] == [], (
                f"0B probes must not connect to fallback_dest: total_conns={decoy.total_conns} (base={conns_before}), "
                f"payloads={decoy.received_payloads[payloads_before:]}"
            )
        finally:
            _close_all([s1, s2])


def t2_f02_03_oversized_clienthello_16kib_plus_1_falls_back(ctx: TestContext) -> None:
    """16385B (> MAX_CLIENT_HELLO_WIRE_BYTES 16384B) ClientHello triggers immediate fallback with full bytes."""
    with ctx.workspace("t2_f02_03") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True, read_idle_before_reply_s=0.15))
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 5},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        wire = build_padded_tls13_client_hello(total_wire_bytes=16385, alpn=b"h2")
        assert len(wire) == 16385
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            wire,
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        payloads = decoy.wait_for_payloads(payload_mark + 1, timeout=3.0)
        assert wire in payloads[payload_mark:], f"decoy payload lens={[len(p) for p in payloads[payload_mark:]]} != [16385]"
        assert res.received == wire, f"client received len={len(res.received)} != 16385"
        assert res.elapsed_s < 1.5, f"oversized CH fallback took too long: {res.elapsed_s:.3f}s"


def t2_f02_04_multi_handshake_in_single_record_falls_back(ctx: TestContext) -> None:
    """Single 0x16 record containing two ClientHello messages triggers immediate FallbackNow."""
    with ctx.workspace("t2_f02_04") as ws:
        decoy = ws.enter(
            MockTcpProxyDecoyServer(response_bytes=b"MULTI_HS_OK", read_idle_before_reply_s=0.05)
        )
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 5},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        ch1 = build_stealth_client_hello(
            profile="chrome",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(str(creds[0]["short_id"])),
        ).handshake_msg
        ch2_dummy = b"\x01\x00\x00\x28" + b"\x00" * 40
        inner = ch1 + ch2_dummy
        wire = struct.pack(">BHH", 0x16, 0x0301, len(inner)) + inner

        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            wire,
            shutdown_wr=False,
            wait_for_close=False,
            timeout=3.0,
        )
        assert res.raw_received == b"MULTI_HS_OK", f"got {res.raw_received!r}"
        assert res.elapsed_s < 1.0, f"multi-handshake fallback stalled: {res.elapsed_s:.3f}s"
        assert wire in decoy.wait_for_payloads(payload_mark + 1, timeout=3.0)[payload_mark:]


def t2_f02_05_corrupt_tls_record_header_falls_back_immediately(ctx: TestContext) -> None:
    """Corrupt TLS handshake/app-data headers fall back immediately with exact bytes preserved."""
    with ctx.workspace("t2_f02_05") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True, read_idle_before_reply_s=0.05))
        _, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"handshake_timeout_seconds": 5},
        )
        decoy.wait_for_active_conns(0, timeout=5.0)
        payload_mark = len(decoy.received_payloads)
        for idx, pkt in enumerate(
            (bytes.fromhex("1603030002ffff"), bytes.fromhex("17030300050102030405")), 1
        ):
            res = MaskedTcpProbe.send_and_probe(
                "127.0.0.1",
                srv_port,
                pkt,
                shutdown_wr=False,
                wait_for_close=True,
                timeout=3.0,
            )
            payloads = decoy.wait_for_payloads(payload_mark + idx, timeout=3.0)
            assert pkt in payloads[payload_mark:]
            assert res.received == pkt, f"got {res.received!r}, expected {pkt!r}"
            assert res.elapsed_s < 0.8, f"corrupt header fallback took {res.elapsed_s:.3f}s"


# ---------------------------------------------------------------------------
# F3: Decouple pre_auth_guard from Fallback Relay (5 tests)
# ---------------------------------------------------------------------------

def t2_f03_01_per_source_pre_auth_1_vs_many_fallbacks(ctx: TestContext) -> None:
    """With max_pre_auth_per_source=1, 15 held fallback relays do not block legit client admission."""
    with ctx.workspace("t2_f03_01") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=b"HELD_OK"))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"max_pre_auth_per_source": 1, "max_pre_auth_connections": 4},
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        assert certs is not None
        probes: List[socket.socket] = []
        try:
            for idx in range(15):
                s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=4.0)
                probes.append(s)
                s.sendall(b"GET /h HTTP/1.1\r\nHost: localhost\r\n\r\n")
                decoy.wait_for_active_conns(idx + 1, timeout=4.0)

            decoy.wait_for_active_conns(15, timeout=6.0)
            assert (
                srv.metric("uncrowned_king_server_rejected_pre_auth_connections_total") == 0
            ), "fallback relays must release pre_auth_guard with zero pre-auth rejections"
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 15,
                timeout=5.0,
            )

            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="pinned_self_signed",
                pinned_cert_sha256=(
                    bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
                ),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect()
                cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

            gate.set()
            for idx, s in enumerate(probes):
                res = read_until_close(s, timeout=5.0)
                assert res.raw_received == b"HELD_OK", f"probe #{idx} got {res.raw_received!r}"
                s.close()
            probes.clear()
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 0,
                timeout=5.0,
            )
        finally:
            gate.set()
            _close_all(probes)


def t2_f03_02_ipv6_slash64_pre_auth_isolation_with_fallbacks(ctx: TestContext) -> None:
    """On [::] listener with per_source=1, 6 ::1 fallbacks allow both ::1 and 127.0.0.1 legit clients."""
    sources = discover_loopback_sources(("::1", "127.0.0.1"))
    assert "::1" in sources and "127.0.0.1" in sources, f"need ::1 & 127.0.0.1, got {sources}"
    with ctx.workspace("t2_f03_02") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=b"V6_OK"))
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            listen_host="::",
            limits={"max_pre_auth_per_source": 1, "max_pre_auth_connections": 4},
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        assert certs is not None
        probes: List[socket.socket] = []
        try:
            for idx in range(6):
                s = MaskedTcpProbe.open_socket("::1", srv_port, source_addr="::1", timeout=4.0)
                probes.append(s)
                s.sendall(b"GET /v6 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                decoy.wait_for_active_conns(idx + 1, timeout=4.0)

            decoy.wait_for_active_conns(6, timeout=5.0)

            for target_host in ("::1", "127.0.0.1"):
                with UkStealthWireClient(
                    target_host,
                    srv_port,
                    verify_mode="pinned_self_signed",
                    pinned_cert_sha256=(
                        bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
                    ),
                    server_public_key=pub,
                    short_id=str(creds[0]["short_id"]),
                ) as cli:
                    cli.connect()
                    cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

            gate.set()
            for idx, s in enumerate(probes):
                res = read_until_close(s, timeout=5.0)
                assert res.raw_received == b"V6_OK", f"v6 probe #{idx} got {res.raw_received!r}"
        finally:
            gate.set()
            _close_all(probes)


def t2_f03_03_slowloris_pre_auth_isolated_from_fallback_pool(ctx: TestContext) -> None:
    """4 held fallbacks do not exhaust pre-auth; 2 slowloris 0B sockets fill per_source=2 and 3rd is rejected."""
    sources = discover_loopback_sources(("::1", "127.0.0.1"))
    assert "::1" in sources, f"need ::1 loopback, got {sources}"
    with ctx.workspace("t2_f03_03") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=b"OK"))
        srv, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            listen_host="::",
            limits={
                "max_pre_auth_per_source": 2,
                "max_pre_auth_connections": 4,
                "handshake_timeout_seconds": 10,
            },
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        fb_socks: List[socket.socket] = []
        loris_socks: List[socket.socket] = []
        s3: Optional[socket.socket] = None
        try:
            for idx in range(4):
                s = MaskedTcpProbe.open_socket("::1", srv_port, source_addr="::1", timeout=4.0)
                fb_socks.append(s)
                s.sendall(b"GET /fb HTTP/1.1\r\nHost: localhost\r\n\r\n")
                decoy.wait_for_active_conns(idx + 1, timeout=4.0)
            decoy.wait_for_active_conns(4, timeout=5.0)

            for _ in range(2):
                ls = MaskedTcpProbe.open_socket("::1", srv_port, source_addr="::1", timeout=4.0)
                loris_socks.append(ls)
                assert check_socket_closed(ls, timeout=0.05) == CloseKind.OPEN

            s3 = MaskedTcpProbe.open_socket("::1", srv_port, source_addr="::1", timeout=2.0)
            res3 = read_until_close(s3, timeout=1.5)
            assert res3.close_kind != CloseKind.OPEN and res3.elapsed_s < 0.8, (
                f"3rd slowloris socket expected immediate pre-auth drop, got {res3}"
            )
            rej = srv.wait_for_metric(
                "uncrowned_king_server_rejected_pre_auth_connections_total",
                lambda v: v >= 1,
                timeout=3.0,
            )
            assert rej >= 1
            assert decoy.active_conns == 4, (
                f"fallback relays affected by pre-auth saturation: active_conns={decoy.active_conns}"
            )

            gate.set()
            for s in fb_socks:
                assert read_until_close(s, timeout=5.0).raw_received == b"OK"
        finally:
            gate.set()
            _close_all([*fb_socks, *loris_socks, s3])


def t2_f03_04_fallback_concurrency_cap_graceful_bound(ctx: TestContext) -> None:
    """64 concurrent fallback relays stay healthy alongside legit clients and release permits cleanly for wave 2."""
    with ctx.workspace("t2_f03_04") as ws:
        gate = threading.Event()
        decoy = ws.enter(MockTcpProxyDecoyServer(hold_gate=gate, response_bytes=b"CAP_OK"))
        srv, srv_port, obs_port, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"max_pre_auth_per_source": 2, "max_pre_auth_connections": 4},
            stealth_extra={"fallback_idle_timeout_seconds": 15},
        )
        assert certs is not None
        socks: List[socket.socket] = []
        try:
            for batch_start in range(0, 64, 2):
                for _ in range(2):
                    s = MaskedTcpProbe.open_socket("127.0.0.1", srv_port, timeout=6.0)
                    socks.append(s)
                    s.sendall(b"GET /cap HTTP/1.1\r\nHost: localhost\r\n\r\n")
                decoy.wait_for_active_conns(batch_start + 2, timeout=6.0)

            decoy.wait_for_active_conns(64, timeout=10.0)
            assert (
                srv.metric("uncrowned_king_server_rejected_pre_auth_connections_total") == 0
            ), "64 batched fallback probes must enter relay_fallback without pre-auth rejections"
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 64,
                timeout=5.0,
            )
            st, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
            assert st == 200

            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="pinned_self_signed",
                pinned_cert_sha256=(
                    bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
                ),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect()
                cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

            gate.set()
            with ThreadPoolExecutor(max_workers=16) as pool:
                res_list = list(pool.map(lambda s: read_until_close(s, timeout=6.0), socks))
            for idx, r in enumerate(res_list):
                assert r.raw_received == b"CAP_OK", f"wave1 #{idx} got {r.raw_received!r}"
            _close_all(socks)
            socks.clear()

            srv.wait_for_metric(
                "uncrowned_king_server_stealth_active_fallbacks",
                lambda v: v == 0,
                timeout=6.0,
            )

            for idx in range(10):
                res = MaskedTcpProbe.send_and_probe(
                    "127.0.0.1",
                    srv_port,
                    b"GET /wave2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    shutdown_wr=False,
                    wait_for_close=True,
                    timeout=4.0,
                )
                assert res.raw_received == b"CAP_OK", f"wave2 #{idx} got {res.raw_received!r}"
        finally:
            gate.set()
            _close_all(socks)


def t2_f03_05_fallback_never_triggers_ip_ban(ctx: TestContext) -> None:
    """50 rapid bad-short_id and HTTP fallback probes never increment rate_limited_connections_total or ban source."""
    with ctx.workspace("t2_f03_05") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"NO_BAN_OK"))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={
                "auth_rate_limit_failures": 3,
                "auth_rate_limit_window_seconds": 60,
                "auth_rate_limit_ban_seconds": 60,
            },
        )
        assert certs is not None
        pub_b = bytes.fromhex(pub)
        bad_sid = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe"
        for i in range(50):
            if i % 2 == 0:
                wire = build_stealth_client_hello(
                    profile="chrome", server_public_key=pub_b, short_id=bad_sid
                ).wire_record
            else:
                wire = b"GET /probe HTTP/1.1\r\nHost: localhost\r\n\r\n"
            res = MaskedTcpProbe.send_and_probe(
                "127.0.0.1",
                srv_port,
                wire,
                shutdown_wr=False,
                wait_for_close=True,
                timeout=4.0,
            )
            assert res.raw_received == b"NO_BAN_OK", f"probe #{i} got {res.raw_received!r}"

        fb = srv.wait_for_metric(
            "uncrowned_king_server_stealth_fallback_total", lambda v: v >= 50, timeout=4.0
        )
        assert fb >= 50
        assert srv.metric("uncrowned_king_server_rate_limited_connections_total") == 0

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


# ---------------------------------------------------------------------------
# F4: Post-Handshake CCS Rejection & MAX_USELESS_RECORDS=32 Cap (5 tests)
# ---------------------------------------------------------------------------

def t2_f04_01_post_hs_33rd_empty_app_data_rejected(ctx: TestContext) -> None:
    """32 empty encrypted app-data records succeed; 33rd triggers encrypted unexpected_message(10)."""
    with ctx.workspace("t2_f04_01") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            policy_ports=[echo_srv.port],
        )
        decoy.wait_for_probe(timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli1:
            cli1.connect()
            cli1.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            cli1.inject_useless_records(32, mode="empty_app_data")
            cli1.open_tcp_flow("127.0.0.1", echo_srv.port, flow_id=1)
            cli1.send_tcp_data(1, b"ok")
            frame = cli1.recv_uk_frame(timeout=5.0)
            assert frame.payload == b"ok", f"expected b'ok' after 32 empty app records, got {frame}"

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli2:
            cli2.connect()
            cli2.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            cli2.inject_useless_records(33, mode="empty_app_data")
            status, alerts = cli2.read_until_alert_or_close(timeout=4.0)
            assert status == "ALERT" and ("encrypted", 2, 10) in alerts, (
                f"33rd empty app record expected encrypted alert(2, 10), got status={status}, alerts={alerts}"
            )


def t2_f04_02_pre_hs_33rd_ccs_rejected(ctx: TestContext) -> None:
    """32 pre-Finished CCS records succeed; 33rd triggers encrypted unexpected_message(10)."""
    with ctx.workspace("t2_f04_02") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli1:
            cli1.connect(stop_before_client_finished=True)
            cli1.inject_useless_records(32, mode="ccs")
            cli1.send_client_finished(ccs_count=0)
            cli1.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli2:
            cli2.connect(stop_before_client_finished=True)
            cli2.inject_useless_records(33, mode="ccs")
            status, alerts = cli2.read_until_alert_or_close(timeout=4.0)
            assert status == "ALERT" and ("encrypted", 2, 10) in alerts, (
                f"33rd pre-hs CCS expected encrypted alert(2, 10), got status={status}, alerts={alerts}"
            )


def t2_f04_03_client_33rd_post_hs_nst_rejected(ctx: TestContext) -> None:
    """uk-client tolerates 32 post-hs NewSessionTickets in Spider and rejects 33rd with alert(2, 10)."""
    with ctx.workspace("t2_f04_03") as ws:
        certs = ws.generate_certs(san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        secret = make_secret()

        with MockTls13DecoyServer(
            http2_mode=True,
            inject_useless_count=32,
            useless_record_kind="nst",
            ca_cert=certs.ca_cert,
            server_cert=certs.cert,
            server_key=certs.key,
        ) as decoy_ok:
            cfg_ok = ws.write_secret(
                "cli_32.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy_ok.addr}",
                    ca_cert_path=certs.ca_cert,
                    key_id="k1",
                    secret=secret,
                    stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                ),
            )
            cp_ok = run_client_handshake(ctx.client_bin, cfg_ok, timeout=10.0)
            assert cp_ok.returncode != 0  # FallbackDetected after Spider
            wait_for_condition(
                lambda: ("encrypted", 1, 0) in decoy_ok.received_client_alerts,
                timeout=5.0,
                desc="client clean close_notify after 32 NSTs",
            )
            assert ("encrypted", 2, 10) not in decoy_ok.received_client_alerts

        with MockTls13DecoyServer(
            http2_mode=True,
            inject_useless_count=33,
            useless_record_kind="nst",
            ca_cert=certs.ca_cert,
            server_cert=certs.cert,
            server_key=certs.key,
        ) as decoy_bad:
            cfg_bad = ws.write_secret(
                "cli_33.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy_bad.addr}",
                    ca_cert_path=certs.ca_cert,
                    key_id="k1",
                    secret=secret,
                    stealth={"mode": "reality", "server_public_key": pub, "short_id": sid},
                ),
            )
            cp_bad = run_client_handshake(ctx.client_bin, cfg_bad, timeout=10.0)
            assert cp_bad.returncode != 0
            wait_for_condition(
                lambda: ("encrypted", 2, 10) in decoy_bad.received_client_alerts,
                timeout=5.0,
                desc="client unexpected_message(10) on 33rd NST",
            )


def t2_f04_04_invalid_ccs_payload_0x02_rejected(ctx: TestContext) -> None:
    """Invalid CCS payloads (0x02 post-hs, 0x0101 post-hs, 0x02 pre-Finished) trigger decode_error(50)."""
    with ctx.workspace("t2_f04_04") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)

        for label, stop_before, payload in (
            ("post-hs 0x02", False, b"\x02"),
            ("post-hs 0x0101", False, b"\x01\x01"),
            ("pre-Finished 0x02", True, b"\x02"),
        ):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect(stop_before_client_finished=stop_before)
                cli.inject_post_hs_ccs(payload)
                status, alerts = cli.read_until_alert_or_close(timeout=4.0)
                assert status == "ALERT" and ("encrypted", 2, 50) in alerts, (
                    f"{label} expected encrypted decode_error(50), got status={status}, alerts={alerts}"
                )


def t2_f04_05_post_hs_ccs_mid_active_socks5_relay(ctx: TestContext) -> None:
    """Plaintext CCS mid-active TCP relay triggers encrypted unexpected_message(10) and cleans active_sessions."""
    with ctx.workspace("t2_f04_05") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTls13DecoyServer())
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            policy_ports=[echo_srv.port],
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
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            cli.open_tcp_flow("127.0.0.1", echo_srv.port, flow_id=1)
            cli.send_tcp_data(1, b"mid-relay")
            assert cli.recv_uk_frame(timeout=5.0).payload == b"mid-relay"

            cli.inject_post_hs_ccs(b"\x01")
            status, alerts = cli.read_until_alert_or_close(timeout=4.0)
            assert status == "ALERT" and ("encrypted", 2, 10) in alerts, (
                f"mid-relay CCS expected alert(2, 10), got status={status}, alerts={alerts}"
            )
            status2, _ = cli.read_until_alert_or_close(timeout=2.0)
            assert status2 in ("FIN", "RST")

        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_active_sessions", lambda v: v == 0, timeout=5.0
            )
            == 0
        )


# ---------------------------------------------------------------------------
# F5: Encrypted close_notify & Fatal TLS Alerts (5 tests)
# ---------------------------------------------------------------------------

def t2_f05_01_poll_shutdown_idempotent_single_close_notify(ctx: TestContext) -> None:
    """Server SIGTERM drain emits exactly 1 encrypted close_notify (1, 0) and exits cleanly with 0."""
    with ctx.workspace("t2_f05_01") as ws:
        echo_srv = ws.enter(LocalTcpEchoServer(echo=True))
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"shutdown_timeout_seconds": 3},
            policy_ports=[echo_srv.port],
        )
        assert certs is not None
        proxy = ws.enter(
            WireRecorderProxy(
                "127.0.0.1",
                srv_port,
                s2c_delay_s=0.01,
                split_chunk_size=32,
                split_direction="s2c",
            )
        )
        with UkStealthWireClient(
            "127.0.0.1",
            proxy.port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            cli.open_tcp_flow("127.0.0.1", echo_srv.port, flow_id=1)
            cli.send_tcp_data(1, b"pre-shutdown")
            assert cli.recv_uk_frame(timeout=5.0).payload == b"pre-shutdown"

            srv.send_sigterm()
            while True:
                try:
                    cli._read_tls_record(timeout=8.0)
                except TlsAlertError:
                    continue
                except EOFError:
                    break

            assert cli.s2c_alerts.count(("encrypted", 1, 0)) == 1, (
                f"expected exactly 1 encrypted close_notify (1, 0), got {cli.s2c_alerts}"
            )
        rc = srv.wait_exit(timeout=10.0)
        assert rc == 0, f"server SIGTERM exit code {rc} != 0"


def t2_f05_02_oversized_record_emits_record_overflow_22(ctx: TestContext) -> None:
    """Oversized 16641B ciphertext (> MAX_CIPHERTEXT_LEN 16640B) triggers encrypted record_overflow(22)."""
    with ctx.workspace("t2_f05_02") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)

        for label, stop_before in (("post-hs", False), ("pre-Finished", True)):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect(stop_before_client_finished=stop_before)
                cli.send_oversized_record(16641)
                status, alerts = cli.read_until_alert_or_close(timeout=4.0)
                assert status == "ALERT" and ("encrypted", 2, 22) in alerts, (
                    f"{label} expected encrypted record_overflow(22), got status={status}, alerts={alerts}"
                )


def t2_f05_03_wrong_handshake_msg_emits_unexpected_message_10(ctx: TestContext) -> None:
    """Wrong handshake message types pre-Finished and post-hs trigger encrypted unexpected_message(10)."""
    with ctx.workspace("t2_f05_03") as ws:
        decoy = ws.enter(MockTls13DecoyServer())
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)

        for label, stop_before, mtype in (
            ("pre-Finished HS_CLIENT_HELLO", True, 0x01),
            ("pre-Finished HS_KEY_UPDATE", True, 0x18),
            ("post-hs HS_CLIENT_HELLO", False, 0x01),
        ):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect(stop_before_client_finished=stop_before)
                cli.send_wrong_handshake_msg(mtype)
                status, alerts = cli.read_until_alert_or_close(timeout=4.0)
                assert status == "ALERT" and ("encrypted", 2, 10) in alerts, (
                    f"{label} expected encrypted unexpected_message(10), got status={status}, alerts={alerts}"
                )


def t2_f05_04_pre_auth_fallback_emits_zero_alerts(ctx: TestContext) -> None:
    """Tampered legacy_session_id, wrong short_id, and replay fall back with zero 0x15/0x17 records."""
    with ctx.workspace("t2_f05_04") as ws:
        decoy = ws.enter(
            MockTcpProxyDecoyServer(
                response_bytes=b"CLEAN_FALLBACK", read_idle_before_reply_s=0.05
            )
        )
        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws, ctx, mode="pinned_self_signed", fallback_dest=decoy.addr
        )
        assert certs is not None
        proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))

        # Admit one genuine handshake first and capture its wire_record for replay test
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as legit:
            legit.connect()
            legit.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            assert legit._built_ch is not None
            replay_wire = legit._built_ch.wire_record

        pub_b = bytes.fromhex(pub)
        sid_b = bytes.fromhex(str(creds[0]["short_id"]))

        valid_ch = build_stealth_client_hello(
            profile="chrome", server_public_key=pub_b, short_id=sid_b
        )
        tampered_hs = bytearray(valid_ch.handshake_msg)
        # Flip byte 0 of 32B legacy_session_id (offset 4 + 2 + 32 + 1 = 39)
        tampered_hs[39] ^= 0x01
        tampered_wire = (
            struct.pack(">BHH", 0x16, 0x0301, len(tampered_hs)) + bytes(tampered_hs)
        )
        wrong_sid_wire = build_stealth_client_hello(
            profile="chrome", server_public_key=pub_b, short_id=b"\x99" * 8
        ).wire_record

        for label, probe_wire in (
            ("tampered_sid", tampered_wire),
            ("wrong_short_id", wrong_sid_wire),
            ("replay", replay_wire),
        ):
            m = proxy.mark()
            res = MaskedTcpProbe.send_and_probe(
                "127.0.0.1",
                proxy.port,
                probe_wire,
                shutdown_wr=False,
                wait_for_close=True,
                timeout=4.0,
            )
            assert res.raw_received == b"CLEAN_FALLBACK", f"{label} got {res.raw_received!r}"
            s2c_bad = [
                r for r in proxy.records_since(m) if r[0] == "s2c" and r[1] in (0x15, 0x17)
            ]
            assert not s2c_bad, f"{label} leaked TLS alert/app records on fallback: {s2c_bad}"


def t2_f05_05_untrusted_ca_own_cert_emits_unknown_ca_48(ctx: TestContext) -> None:
    """uk-client own_cert with ca_cert_path=CA_A emits fatal unknown_ca(48) against CA_B-signed server."""
    with ctx.workspace("t2_f05_05") as ws:
        ca_a = ws.generate_certs(prefix="ca_a", cn="localhost", san_dns=("localhost",))
        ca_b = ws.generate_certs(prefix="ca_b", cn="localhost", san_dns=("localhost",))
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        with MockTls13DecoyServer(
            server_cert=ca_b.cert, server_key=ca_b.key, ca_cert=ca_b.ca_cert
        ) as decoy:
            cli_cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    ca_cert_path=ca_a.ca_cert,
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "own_cert",
                        "server_public_key": pub,
                        "short_id": sid,
                        "pinned_cert_sha256": [cert_sha256_der(ca_b.cert)],
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cli_cfg, timeout=8.0)
            assert cp.returncode != 0
            wait_for_condition(
                lambda: ("encrypted", 2, 48) in decoy.received_client_alerts,
                timeout=4.0,
                desc="client unknown_ca(48) alert",
            )
            assert decoy.received_raw_bytes == []
            assert decoy.received_h2_frames == []
            assert decoy.received_app_streams == []


def t2_f05_07_own_cert_wrong_sni_aborts_with_zero_http_and_zero_uk_bytes(
    ctx: TestContext,
) -> None:
    """uk-client own_cert aborts on SAN/SNI mismatch with fatal alert, 0 HTTP bytes, and 0 UK bytes."""
    with ctx.workspace("t2_f05_07") as ws:
        wrong_sni = ws.generate_certs(
            prefix="wrong_sni", cn="wrong.invalid", san_dns=("wrong.invalid",)
        )
        _, pub, sid = _provision_stealth_key(ws, ctx.server_bin)
        with MockTls13DecoyServer(
            http2_mode=True,
            server_cert=wrong_sni.cert,
            server_key=wrong_sni.key,
            ca_cert=wrong_sni.ca_cert,
        ) as decoy:
            cli_cfg = ws.write_secret(
                "client.toml",
                build_client_toml(
                    server_addr=f"tls://{decoy.addr}",
                    server_name="localhost",
                    ca_cert_path=wrong_sni.ca_cert,
                    key_id="k1",
                    secret=make_secret(),
                    stealth={
                        "mode": "own_cert",
                        "server_public_key": pub,
                        "short_id": sid,
                        "pinned_cert_sha256": [cert_sha256_der(wrong_sni.cert)],
                    },
                ),
            )
            cp = run_client_handshake(ctx.client_bin, cli_cfg, timeout=8.0)
            assert cp.returncode != 0
            wait_for_condition(
                lambda: any(
                    lvl == 2 and desc in (42, 46, 48, 112)
                    for _, lvl, desc in decoy.received_client_alerts
                ),
                timeout=4.0,
                desc="client fatal TLS alert on wrong SNI",
            )
            assert decoy.received_raw_bytes == []
            assert decoy.received_h2_frames == []
            assert decoy.received_app_streams == []


def t2_f05_06_post_server_finished_alert_uses_server_app_secret_with_initial_nst(
    ctx: TestContext,
) -> None:
    """ClientFinished failure post-ServerFinished (with initial-flight NST seq=0) decrypts Alert(2,51) via server_app_secret (seq=1)."""
    with ctx.workspace("t2_f05_06") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(nst_mode="initial_flight", nst_lens=(192,))
        )
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        decoy.wait_for_probe(timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect(stop_before_client_finished=True)
            assert cli.s2c_nst_record_lens == [192], (
                f"expected initial-flight NST [192] advancing server_app_secret seq=0, got {cli.s2c_nst_record_lens}"
            )
            cli.send_bad_finished()
            status, alerts = cli.read_until_alert_or_close(timeout=4.0)
            assert status == "ALERT" and ("encrypted", 2, 51) in alerts, (
                f"expected server_app_secret decrypt_error(51) without bad_record_mac, got status={status}, alerts={alerts}"
            )


# ---------------------------------------------------------------------------
# F6: SIGHUP auth_skew_seconds vs StealthReplayCache Retention (5 tests)
# ---------------------------------------------------------------------------

def t2_f06_01_sighup_skew_exceeding_half_replay_window_rejected(ctx: TestContext) -> None:
    """SIGHUP raising auth_skew_seconds so 2 * skew > replay_cache_window_seconds is rejected."""
    with ctx.workspace("t2_f06_01") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(echo=True))
        srv, srv_port, obs_port, _, creds, certs, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            auth_skew_seconds=30,
            limits={"replay_cache_window_seconds": 300},
        )
        assert certs is not None
        bad_toml = build_server_toml(
            listen=f"127.0.0.1:{srv_port}",
            observability_listen=f"127.0.0.1:{obs_port}",
            cert_path=certs.cert,
            key_path=certs.key,
            policy_path=pol_path,
            auth_skew_seconds=160,
            credentials=creds,
            limits={"replay_cache_window_seconds": 300},
            stealth={
                "mode": "pinned_self_signed",
                "private_key_path": str(key_path),
                "fallback_dest": decoy.addr,
            },
        )
        cfg_path = ws.write_secret("server.toml", bad_toml)
        assert_rejected(
            run_config_check(ctx.server_bin, cfg_path),
            context="replay_cache_window_seconds < 2 * auth_skew_seconds + 1",
            expected_stderr="replay_cache_window_seconds",
        )
        srv.send_sighup()
        fails = srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total",
            lambda v: v >= 1,
            timeout=5.0,
        )
        assert fails == 1
        assert srv.metric("uncrowned_king_server_security_generation") == 1


def t2_f06_02_stale_timestamp_outside_skew_falls_back_no_replay_burn(ctx: TestContext) -> None:
    """Stale timestamp (now - 35 with skew=30) falls back twice without burning replay_capacity=1."""
    with ctx.workspace("t2_f06_02") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"STALE_OK"))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            auth_skew_seconds=30,
            stealth_extra={"replay_capacity": 1},
        )
        assert certs is not None
        stale = build_stealth_client_hello(
            profile="chrome",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(str(creds[0]["short_id"])),
            unix_now=int(time.time()) - 35,
        )
        for _ in range(2):
            res = MaskedTcpProbe.send_and_probe(
                "127.0.0.1",
                srv_port,
                stale.wire_record,
                shutdown_wr=False,
                wait_for_close=True,
                timeout=4.0,
            )
            assert res.raw_received == b"STALE_OK"

        assert srv.metric("uncrowned_king_server_stealth_replay_rejects_total") == 0
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_fallback_total", lambda v: v >= 2, timeout=3.0
            )
            >= 2
        )

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f06_03_future_timestamp_outside_skew_falls_back(ctx: TestContext) -> None:
    """Future timestamp (now + 35 with skew=30) falls back cleanly without consuming replay_capacity=1."""
    with ctx.workspace("t2_f06_03") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"FUTURE_OK"))
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            auth_skew_seconds=30,
            stealth_extra={"replay_capacity": 1},
        )
        assert certs is not None
        future = build_stealth_client_hello(
            profile="chrome",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(str(creds[0]["short_id"])),
            unix_now=int(time.time()) + 35,
        )
        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            future.wire_record,
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res.raw_received == b"FUTURE_OK"
        assert srv.metric("uncrowned_king_server_stealth_replay_rejects_total") == 0

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f06_04_boundary_timestamp_exact_skew_edge(ctx: TestContext) -> None:
    """Admitted T0-9 CH remains replay-blocked across SIGHUP skew=10->90; T0-60 obeys Option A/B invariant."""
    with ctx.workspace("t2_f06_04") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"REPLAY_FB"))
        srv, srv_port, obs_port, pub, creds, certs, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            auth_skew_seconds=10,
            limits={"replay_cache_window_seconds": 300},
        )
        assert certs is not None
        t0 = int(time.time())
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect(unix_now=t0 - 9)
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            assert cli._built_ch is not None
            wire_ch = cli._built_ch.wire_record

        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                policy_path=pol_path,
                auth_skew_seconds=90,
                credentials=creds,
                limits={"replay_cache_window_seconds": 300},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_attempts_total",
            lambda v: v >= 1,
            timeout=5.0,
        )
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_successes_total",
            lambda v: v >= 1,
            timeout=5.0,
        )
        assert srv.metric("uncrowned_king_server_config_reload_failures_total") == 0

        # Prior captured wire_ch MUST still be rejected as a replay after SIGHUP widens auth_skew_seconds
        res_rep = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            wire_ch,
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res_rep.raw_received == b"REPLAY_FB"
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_replay_rejects_total",
                lambda v: v >= 1,
                timeout=3.0,
            )
            >= 1
        )
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_handshake_failures_total",
                lambda v: v >= 1,
                labels={"reason": "replay"},
                timeout=3.0,
            )
            >= 1
        )

        # Dynamic StealthReplayCache retention sync: T0-60 is within 90s skew, and replay is blocked
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="pinned_self_signed",
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli_new:
            cli_new.connect(unix_now=int(time.time()) - 60)
            cli_new.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
            assert cli_new._built_ch is not None
            wire_new = cli_new._built_ch.wire_record

        res_rep2 = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            wire_new,
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res_rep2.raw_received == b"REPLAY_FB"
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_replay_rejects_total",
                lambda v: v >= 2,
                timeout=3.0,
            )
            >= 2
        )


def t2_f06_05_replay_capacity_eviction_and_sighup_immutable(ctx: TestContext) -> None:
    """replay_capacity=4 fails closed on 5th fresh CH without evicting unexpired 1..4; SIGHUP change rejected."""
    with ctx.workspace("t2_f06_05") as ws:
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=b"CAP_FB"))
        srv, srv_port, obs_port, pub, creds, certs, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="pinned_self_signed",
            fallback_dest=decoy.addr,
            limits={"replay_cache_window_seconds": 65},
            stealth_extra={"replay_capacity": 4},
        )
        assert certs is not None
        captured: List[bytes] = []
        for _ in range(4):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="pinned_self_signed",
                pinned_cert_sha256=(
                    bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
                ),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect()
                cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
                assert cli._built_ch is not None
                captured.append(cli._built_ch.wire_record)

        # 5th brand-new CH hits replay_capacity=4 saturation (fail-closed fallback +
        # handshake_failures_total{reason="resource_limit"}, NOT stealth_replay_rejects_total)
        built5 = build_stealth_client_hello(
            profile="chrome",
            server_public_key=bytes.fromhex(pub),
            short_id=bytes.fromhex(str(creds[0]["short_id"])),
        )
        res5 = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            built5.wire_record,
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res5.raw_received == b"CAP_FB"
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_handshake_failures_total",
                lambda v: v == 1,
                labels={"reason": "resource_limit"},
                timeout=3.0,
            )
            == 1
        )
        assert srv.metric("uncrowned_king_server_stealth_replay_rejects_total") == 0
        assert (
            srv.metric(
                "uncrowned_king_server_handshake_failures_total",
                labels={"reason": "replay"},
            )
            == 0
        )

        # Replay wire_1 -> must STILL be rejected (no eviction of unexpired entries)
        res1 = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            captured[0],
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res1.raw_received == b"CAP_FB"
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_replay_rejects_total",
                lambda v: v == 1,
                timeout=3.0,
            )
            == 1
        )
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_handshake_failures_total",
                lambda v: v == 1,
                labels={"reason": "replay"},
                timeout=3.0,
            )
            == 1
        )
        assert (
            srv.metric(
                "uncrowned_king_server_handshake_failures_total",
                labels={"reason": "resource_limit"},
            )
            == 1
        )

        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=certs.cert,
                key_path=certs.key,
                policy_path=pol_path,
                credentials=creds,
                limits={"replay_cache_window_seconds": 65},
                stealth={
                    "mode": "pinned_self_signed",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "replay_capacity": 8,
                },
            ),
        )
        srv.send_sighup()
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_config_reload_failures_total",
                lambda v: v >= 1,
                timeout=5.0,
            )
            == 1
        )


# ---------------------------------------------------------------------------
# F7: ServerHello Mirroring, Startup Probe Wait/Backoff, NST Window, own_cert (5 tests)
# ---------------------------------------------------------------------------

def t2_f07_01_unreachable_decoy_triggers_backoff_and_recovers(ctx: TestContext) -> None:
    """Closed decoy lets /readyz pass within bounded wait, counts probe_failures, and recovers via backoff."""
    with ctx.workspace("t2_f07_01") as ws:
        decoy_port = free_tcp_port("127.0.0.1")
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=f"127.0.0.1:{decoy_port}",
            stealth_extra={"fallback_connect_timeout_seconds": 1},
            wait_ready=False,
        )
        srv.wait_ready(timeout=8.0)
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_probe_failures_total",
                lambda v: v >= 1,
                timeout=5.0,
            )
            >= 1
        )

        with MockTls13DecoyServer(
            host="127.0.0.1",
            port=decoy_port,
            sh_ext_order=(0x0033, 0x002B),
            send_ccs=False,
            flight_record_lens=(180, 900, 110),
        ) as decoy:
            decoy.wait_for_probe(timeout=15.0)
            srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=15.0)

            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli:
                cli.connect()
                assert cli.sh_ext_order == [0x0033, 0x002B], (
                    f"expected mirrored [0x0033, 0x002b], got {[hex(x) for x in cli.sh_ext_order]}"
                )
                assert cli.s2c_ccs_count == 0, f"expected 0 CCS, got {cli.s2c_ccs_count}"


def t2_f07_02_probe_non_tls_decoy_falls_back_to_default_flight(ctx: TestContext) -> None:
    """Non-TLS HTTP decoy increments probe_failures_total; reality falls back to default profile cleanly."""
    with ctx.workspace("t2_f07_02") as ws:
        http_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        decoy = ws.enter(MockTcpProxyDecoyServer(response_bytes=http_reply))
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            stealth_extra={"fallback_connect_timeout_seconds": 1},
        )
        assert (
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_probe_failures_total",
                lambda v: v >= 1,
                timeout=5.0,
            )
            >= 1
        )
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

        res = MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            shutdown_wr=False,
            wait_for_close=True,
            timeout=4.0,
        )
        assert res.raw_received == http_reply


def t2_f07_03_nst_outside_max_len_or_count_clamped(ctx: TestContext) -> None:
    """Oversized (4096B) post-Finished NSTs are filtered and >4 valid NSTs are capped at MAX_MIRRORED_POST_HS_RECORDS=4."""
    with ctx.workspace("t2_f07_03_len") as ws_len:
        decoy_len = ws_len.enter(
            MockTls13DecoyServer(
                nst_mode="post_finished",
                nst_delay_s=0.05,
                nst_lens=(180, 4096, 200, 220),
            )
        )
        srv_len, srv_port_len, _, pub_len, creds_len, _, _, _ = _setup_stealth_server(
            ws_len, ctx, mode="reality", fallback_dest=decoy_len.addr
        )
        decoy_len.wait_for_probe(timeout=8.0)
        srv_len.wait_for_log_event("server.stealth.flight_probe_updated", timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port_len,
            verify_mode="reality",
            server_public_key=pub_len,
            short_id=str(creds_len[0]["short_id"]),
        ) as cli:
            cli.connect()
            nst_lens = cli.drain_post_hs_nst(timeout=0.5)
            assert 1 <= len(nst_lens) <= 4, f"unexpected filtered NST count: {nst_lens}"
            assert all(36 <= n <= 2048 for n in nst_lens), (
                f"mirrored NST lengths out of [36, 2048] bounds: {nst_lens}"
            )
            assert 4096 not in nst_lens
            cli.uk_v3_handshake(str(creds_len[0]["key_id"]), str(creds_len[0]["secret"]))

    with ctx.workspace("t2_f07_03_cnt") as ws_cnt:
        decoy_cnt = ws_cnt.enter(
            MockTls13DecoyServer(
                nst_mode="post_finished",
                nst_delay_s=0.05,
                nst_lens=(180, 200, 220, 240, 260, 280),
            )
        )
        srv_cnt, srv_port_cnt, _, pub_cnt, creds_cnt, _, _, _ = _setup_stealth_server(
            ws_cnt, ctx, mode="reality", fallback_dest=decoy_cnt.addr
        )
        decoy_cnt.wait_for_probe(timeout=8.0)
        srv_cnt.wait_for_log_event("server.stealth.flight_probe_updated", timeout=8.0)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port_cnt,
            verify_mode="reality",
            server_public_key=pub_cnt,
            short_id=str(creds_cnt[0]["short_id"]),
        ) as cli:
            cli.connect()
            nst_lens = cli.drain_post_hs_nst(timeout=0.5)
            assert len(nst_lens) == 4, (
                f"expected MAX_MIRRORED_POST_HS_RECORDS=4 NSTs, got {len(nst_lens)}: {nst_lens}"
            )
            assert all(36 <= n <= 2048 for n in nst_lens), (
                f"mirrored NST lengths out of [36, 2048] bounds: {nst_lens}"
            )
            cli.uk_v3_handshake(str(creds_cnt[0]["key_id"]), str(creds_cnt[0]["secret"]))


def t2_f07_04_probe_early_exit_on_decoy_eof(ctx: TestContext) -> None:
    """Post-handshake probe exits early on decoy EOF (<2.5s vs 4s window) while capturing 1 NST."""
    with ctx.workspace("t2_f07_04") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(
                nst_mode="post_finished",
                nst_delay_s=0.05,
                nst_lens=(200,),
                http2_mode=False,
                http1_mode=False,
            )
        )
        t0 = time.monotonic()
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=6.0)
        dt = time.monotonic() - t0
        assert dt < 2.5, f"probe did not exit early on decoy EOF: elapsed={dt:.3f}s"

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            nst_lens = cli.drain_post_hs_nst(timeout=0.5)
            assert len(nst_lens) == 1, f"expected 1 mirrored NST, got {nst_lens}"


def t2_f07_05_own_cert_probes_decoy_mirrors_flight_and_uses_pinned_real_cert(
    ctx: TestContext,
) -> None:
    """own_cert probes decoy at startup, mirrors FallbackProfile flight/NSTs, uses pinned real cert, and stays auth-independent."""
    with ctx.workspace("t2_f07_05") as ws:
        decoy_certs = ws.generate_certs(prefix="decoy", cn="localhost", san_dns=("localhost",))
        decoy = ws.enter(
            MockTls13DecoyServer(
                sh_ext_order=(0x0033, 0x002B),
                send_ccs=False,
                flight_record_lens=(180, 900, 120),
                nst_mode="initial_flight",
                nst_lens=(192,),
                server_cert=decoy_certs.cert,
                server_key=decoy_certs.key,
                ca_cert=decoy_certs.ca_cert,
            )
        )
        srv, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs is not None
        assert len(decoy.received_client_hellos) >= 1, (
            "expected own_cert startup probe to contact fallback_dest"
        )
        expected_sha = bytes.fromhex(cert_sha256_der(certs.cert, colon=False))
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=certs.ca_cert,
            pinned_cert_sha256=(expected_sha,),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            assert cli.server_certs[0].sha256 == expected_sha
            assert cli.sh_ext_order == [0x0033, 0x002B], (
                f"expected mirrored [0x0033, 0x002b], got {[hex(x) for x in cli.sh_ext_order]}"
            )
            assert cli.s2c_ccs_count == 0, f"expected 0 CCS, got {cli.s2c_ccs_count}"
            assert len(cli.s2c_flight_record_lens) >= 2, (
                f"expected mirrored multi-record ServerFlight, got {cli.s2c_flight_record_lens}"
            )
            assert cli.s2c_nst_record_lens == [192], (
                f"expected mirrored initial-flight NST [192], got {cli.s2c_nst_record_lens}"
            )
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

        # FallbackProfile alignment does NOT weaken client pin/auth enforcement
        wrong_pin_cfg = ws.write_secret(
            "wrong_pin_client.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=certs.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "pinned_cert_sha256": ["00" * 32],
                },
            ),
        )
        cp_bad = run_client_handshake(ctx.client_bin, wrong_pin_cfg, timeout=8.0)
        assert cp_bad.returncode != 0
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 1.0

        # Non-stealth probe must still fall back to decoy
        before_ch = len(decoy.received_client_hellos)
        non_stealth = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
        MaskedTcpProbe.send_and_probe(
            "127.0.0.1",
            srv_port,
            non_stealth,
            shutdown_wr=False,
            wait_for_close=False,
            timeout=3.0,
        )
        wait_for_condition(
            lambda: len(decoy.received_client_hellos) >= before_ch + 1,
            timeout=4.0,
            desc="non-stealth fallback to decoy",
        )


def t2_f07_06_delayed_decoy_no_bimodal_rtt_gap_and_zero_nst_sampling(
    ctx: TestContext,
) -> None:
    """Delayed 0-NST decoy (45ms, keep_open_s=5.0) completes RTT sampling and shows no 2:1 auth vs fallback RTT gap."""
    with ctx.workspace("t2_f07_06") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(
                artificial_rtt_delay_s=0.045,
                nst_mode="none",
                keep_open_s=5.0,
                http2_mode=False,
                http1_mode=False,
            )
        )
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws, ctx, mode="reality", fallback_dest=decoy.addr
        )
        ev = srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=12.0)
        rtt_ms = ev.get("fields", {}).get("rtt_median_ms")
        assert rtt_ms is not None and int(rtt_ms) >= 35, (
            f"expected 0-NST decoy to complete RTT sampling with rtt_median_ms >= 35, got {ev}"
        )

        auth_rtts: List[float] = []
        for _ in range(3):
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="reality",
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
                timeout=5.0,
            ) as cli:
                cli.connect()
                assert cli.ch_to_sh_rtt_s is not None
                auth_rtts.append(cli.ch_to_sh_rtt_s)

        fb_rtts: List[float] = []
        for _ in range(3):
            non_stealth = build_stealth_client_hello(
                profile="chrome",
                sni="localhost",
                server_public_key=bytes.fromhex(pub),
                short_id=b"\x00" * 8,
            ).wire_record
            with socket.create_connection(("127.0.0.1", srv_port), timeout=5.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                t0 = time.monotonic()
                s.sendall(non_stealth)
                hdr = _recv_exact(s, 5, timeout=5.0)
                fb_rtts.append(time.monotonic() - t0)
                assert hdr[0] == 0x16, f"expected ServerHello handshake record, got {hdr!r}"

        auth_med = sorted(auth_rtts)[1]
        fb_med = sorted(fb_rtts)[1]
        ratio = auth_med / max(fb_med, 0.001)
        assert 0.45 <= ratio <= 1.8, (
            f"bimodal RTT asymmetry detected: auth_med={auth_med:.4f}s, fb_med={fb_med:.4f}s, ratio={ratio:.2f}"
        )


def t2_f07_07_multi_server_names_distinct_profiles_and_mss_split_initial_nst(
    ctx: TestContext,
) -> None:
    """Multi-server_names caches distinct per-SNI FallbackProfiles and captures MSS-split initial-flight NST."""
    with ctx.workspace("t2_f07_07") as ws:
        decoy = ws.enter(
            MockTls13DecoyServer(
                sni_flight_record_lens={
                    "alpha.example": [900],
                    "beta.example": [1500, 1800],
                },
                nst_mode="initial_flight",
                nst_lens=(192,),
                mss_split_initial_nst=True,
            )
        )
        srv, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="reality",
            fallback_dest=decoy.addr,
            fallback_sni="alpha.example",
            stealth_extra={"server_names": ["alpha.example", "beta.example"]},
        )
        srv.wait_for_log_event("server.stealth.flight_probe_updated", timeout=10.0, min_count=2)

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="alpha.example",
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli_a:
            cli_a.connect()
            assert len(cli_a.s2c_flight_record_lens) == 1, (
                f"expected alpha.example single-record flight [900], got {cli_a.s2c_flight_record_lens}"
            )
            assert cli_a.s2c_nst_record_lens == [192], (
                f"expected MSS-split initial-flight NST [192] for alpha, got {cli_a.s2c_nst_record_lens}"
            )
            cli_a.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            sni="beta.example",
            verify_mode="reality",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli_b:
            cli_b.connect()
            assert len(cli_b.s2c_flight_record_lens) == 2, (
                f"expected beta.example two-record flight [1500, 1800], got {cli_b.s2c_flight_record_lens}"
            )
            assert sum(cli_b.s2c_flight_record_lens) > sum(cli_a.s2c_flight_record_lens)
            assert cli_b.s2c_nst_record_lens == [192], (
                f"expected MSS-split initial-flight NST [192] for beta, got {cli_b.s2c_nst_record_lens}"
            )
            cli_b.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f07_08_own_cert_localhost_multi_addr_fallback_relays_decoy(ctx: TestContext) -> None:
    """own_cert localhost:<port> relays decoy ServerHello across multi-address loopback resolution."""
    with ctx.workspace("t2_f07_08") as ws:
        infos = socket.getaddrinfo("localhost", 443, 0, socket.SOCK_STREAM)
        usable = set(discover_loopback_sources(("127.0.0.1", "::1")))
        ordered_usable: List[str] = []
        for info in infos:
            ip = str(info[4][0]).split("%", 1)[0]
            if ip in usable and ip not in ordered_usable:
                ordered_usable.append(ip)
        assert ordered_usable, f"localhost resolved to no usable loopback addresses: {infos!r}"
        if len(ordered_usable) < 2:
            if os.environ.get("UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST") == "1":
                raise AssertionError(
                    f"UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST=1 set but localhost resolved to "
                    f"only {ordered_usable!r}"
                )
            print(
                f"WARN: t2_f07_08 localhost resolved to single usable loopback {ordered_usable!r}; "
                "multi-address DNS failover is also verified unconditionally by cargo test "
                "(set UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST=1 to require >=2 addresses).",
                file=sys.stderr,
            )
        decoy_host = ordered_usable[-1] if len(ordered_usable) >= 2 else ordered_usable[0]

        decoy_certs = ws.generate_certs(prefix="decoy", cn="localhost", san_dns=("localhost",))
        bound_port = 0
        if len(ordered_usable) >= 2:
            other_host = ordered_usable[0]
            other_fam = socket.AF_INET6 if ":" in other_host else socket.AF_INET
            for _ in range(16):
                with socket.socket(other_fam, socket.SOCK_STREAM) as probe_sock:
                    probe_sock.bind((other_host, 0))
                    candidate_port = int(probe_sock.getsockname()[1])
                try:
                    decoy_obj = MockTls13DecoyServer(
                        host=decoy_host,
                        port=candidate_port,
                        sh_ext_order=(0x0033, 0x002B),
                        send_ccs=False,
                        flight_record_lens=(180, 900, 120),
                        server_cert=decoy_certs.cert,
                        server_key=decoy_certs.key,
                        ca_cert=decoy_certs.ca_cert,
                    )
                    decoy = ws.enter(decoy_obj)
                    bound_port = int(decoy.port or 0)
                    break
                except OSError:
                    continue
        if bound_port == 0:
            decoy = ws.enter(
                MockTls13DecoyServer(
                    host=decoy_host,
                    sh_ext_order=(0x0033, 0x002B),
                    send_ccs=False,
                    flight_record_lens=(180, 900, 120),
                    server_cert=decoy_certs.cert,
                    server_key=decoy_certs.key,
                    ca_cert=decoy_certs.ca_cert,
                )
            )
            bound_port = int(decoy.port or 0)

        _, srv_port, _, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=f"localhost:{bound_port}",
            fallback_ca_cert_path=decoy_certs.ca_cert,
        )
        assert certs is not None

        for _ in range(3):
            non_stealth = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
            with socket.create_connection(("127.0.0.1", srv_port), timeout=5.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.sendall(non_stealth)
                hdr = _recv_exact(s, 6, timeout=5.0)
                assert hdr[0] == 0x16 and hdr[1:3] == b"\x03\x03" and hdr[5] == 0x02, (
                    f"expected TLS 1.3 ServerHello from fallback decoy, got {hdr!r}"
                )

        wait_for_condition(
            lambda: len(decoy.received_client_hellos) >= 3,
            timeout=4.0,
            desc="3 fallback probes relayed to localhost decoy",
        )

        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=certs.ca_cert,
            pinned_cert_sha256=(
                bytes.fromhex(cert_sha256_der(certs.cert, colon=False)),
            ),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli:
            cli.connect()
            cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f07_09_own_cert_fallback_wait_for_eof_strict_h2_and_h1_zero_uk_bytes(
    ctx: TestContext,
) -> None:
    """own_cert fallback holding valid same-CA cert B reads until EOF; 100% of app bytes parse as H2/H1.1 Spider with 0 trailing/UK bytes."""
    # Part 1: HTTP/2 fallback with SETTINGS + PING ACK + GOAWAY + close_notify
    with ctx.workspace("t2_f07_09_h2") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        fb_b = ws.generate_certs(
            prefix="fb_b",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        assert cert_sha256_der(uk_a.cert) != cert_sha256_der(fb_b.cert)
        assert cert_spki_sha256_der(uk_a.cert) != cert_spki_sha256_der(fb_b.cert)

        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=fb_b.cert,
                server_key=fb_b.key,
                ca_cert=ca.ca_cert,
                alpn=b"h2",
                http2_mode=True,
                http2_send_ping=True,
            )
        )
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=uk_a,
            fallback_ca_cert_path=ca.ca_cert,
        )
        secret = str(creds[0]["secret"])
        pin_a = cert_sha256_der(uk_a.cert)
        cli_cfg = ws.write_secret(
            "client_h2.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=secret,
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": "ff" * 8,
                    "pinned_cert_sha256": [pin_a],
                    "spider_path": "/astra-own-cert",
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert cp.returncode != 0

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: decoy.close_notify_received and len(decoy.received_app_streams) >= 1,
                timeout=8.0,
            )
            assert ok, "timed out waiting for own_cert H2 spider stream + close_notify"
        assert len(decoy.received_app_streams) == 1
        for idx, (alpn, app_bytes, close_reason) in enumerate(decoy.received_app_streams):
            assert close_reason == "close_notify", (
                f"H2 fallback stream[{idx}] must end with close_notify, got {close_reason!r}"
            )
            assert alpn == b"h2"
            decoded = h2_decode_stream(app_bytes, expect_preface=True)
            assert decoded.preface_present is True
            assert decoded.trailing_bytes == b"", (
                f"expected 0 trailing unparsed H2 bytes on stream[{idx}], got {len(decoded.trailing_bytes)}"
            )
            assert any(not is_ack and pairs for is_ack, pairs in decoded.settings_frames)
            assert any(is_ack for is_ack, _ in decoded.settings_frames)
            assert len(decoded.window_updates) >= 1
            assert any(
                is_ack and opaque == b"\x11\x22\x33\x44\x55\x66\x77\x88"
                for is_ack, opaque in decoded.pings
            ), f"expected PING ACK in {decoded.pings}"
            assert len(decoded.goaways) >= 1 and decoded.goaways[0][1] == 0
            assert len(decoded.header_blocks) == 1
            hdr_map = {h.name: h.value for h in decoded.header_blocks[0][1]}
            assert hdr_map[":path"] == "/astra-own-cert"
            assert "Chrome/155.0.0.0" in hdr_map.get("user-agent", "")
            assert '"155"' in hdr_map.get("sec-ch-ua", "")
            assert b"uk/1" not in app_bytes
            assert b"k1" not in app_bytes
            assert secret.encode("utf-8") not in app_bytes

    # Part 2: HTTP/1.1 fallback
    with ctx.workspace("t2_f07_09_h1") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        fb_b = ws.generate_certs(
            prefix="fb_b",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=fb_b.cert,
                server_key=fb_b.key,
                ca_cert=ca.ca_cert,
                alpn=b"http/1.1",
                http1_mode=True,
            )
        )
        _, srv_port, _, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=uk_a,
            fallback_ca_cert_path=ca.ca_cert,
        )
        secret = str(creds[0]["secret"])
        pin_a = cert_sha256_der(uk_a.cert)
        cli_cfg = ws.write_secret(
            "client_h1.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=secret,
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": "ff" * 8,
                    "pinned_cert_sha256": [pin_a],
                    "spider_path": "/astra-h1",
                },
            ),
        )
        cp = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert cp.returncode != 0

        with decoy.conn_cond:
            ok = decoy.conn_cond.wait_for(
                lambda: decoy.close_notify_received and len(decoy.received_app_streams) >= 1,
                timeout=8.0,
            )
            assert ok, "timed out waiting for own_cert H1.1 spider stream + close_notify"
        assert len(decoy.received_app_streams) == 1
        for idx, (alpn, raw, close_reason) in enumerate(decoy.received_app_streams):
            assert close_reason == "close_notify", (
                f"H1.1 fallback stream[{idx}] must end with close_notify, got {close_reason!r}"
            )
            assert alpn == b"http/1.1"
            assert raw.startswith(b"GET /astra-h1 HTTP/1.1\r\n"), f"unexpected H1.1 request: {raw!r}"
            assert b"Chrome/155.0.0.0" in raw
            assert raw.index(b"\r\n\r\n") + 4 == len(raw), f"unexpected trailing H1.1 bytes: {raw!r}"
            assert b"uk/1" not in raw
            assert secret.encode("utf-8") not in raw


def t2_f07_10_own_cert_distinct_keypair_same_ca_pinned_relays_v3_socks5(
    ctx: TestContext,
) -> None:
    """Shared CA signing distinct UK cert A and decoy cert B with client pin A passes /readyz and relays SOCKS5 TCP+UDP."""
    with ctx.workspace("t2_f07_10") as ws:
        http_srv = ws.enter(LocalHttpServer())
        udp_srv = ws.enter(LocalUdpEchoServer())
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        fb_b = ws.generate_certs(
            prefix="fb_b",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        assert cert_spki_sha256_der(uk_a.cert) != cert_spki_sha256_der(fb_b.cert)
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=fb_b.cert,
                server_key=fb_b.key,
                ca_cert=ca.ca_cert,
                alpn=b"h2",
                http2_mode=True,
            )
        )
        srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=uk_a,
            fallback_ca_cert_path=ca.ca_cert,
        )
        st, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st == 200
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://127.0.0.1:{srv_port}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="own_cert",
            ca_cert_path=ca.ca_cert,
            pinned_cert_sha256=[cert_sha256_der(uk_a.cert)],
        )
        st_g, _, body_g = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/bytes/2048"
        )
        assert st_g == 200 and body_g == deterministic_bytes(2048)
        udp_rx = Socks5Client.socks5_udp_exchange(
            "127.0.0.1", socks_port, "127.0.0.1", udp_srv.port, [b"astra-udp-1", b"astra-udp-2"]
        )
        assert udp_rx == [b"astra-udp-1", b"astra-udp-2"]
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") >= 1.0


def t2_f07_11_own_cert_rejects_same_spki_different_der_on_startup_and_sighup(
    ctx: TestContext,
) -> None:
    """Two distinct cert DERs sharing one keypair (identical SPKI) are rejected on own_cert startup and SIGHUP."""
    with ctx.workspace("t2_f07_11") as ws:
        a1 = ws.generate_certs(prefix="a1", cn="localhost", san_dns=("localhost",))
        a2 = ws.generate_cert_with_existing_key(
            a1.key, a1.ca_cert, a1.ca_key, prefix="a2", days=3
        )
        b = ws.generate_certs(prefix="b", cn="localhost", san_dns=("localhost",))
        assert cert_sha256_der(a1.cert) != cert_sha256_der(a2.cert)
        assert cert_spki_sha256_der(a1.cert) == cert_spki_sha256_der(a2.cert)
        assert cert_spki_sha256_der(b.cert) != cert_spki_sha256_der(a1.cert)

        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=a1.cert, server_key=a1.key, ca_cert=a1.ca_cert
            )
        )

        # Startup check: server with a2 (same SPKI as decoy's a1) refuses to start
        key_fail, _, sid_fail = _provision_stealth_key(ws, ctx.server_bin, "stealth_fail.key")
        pol_path = ws.write_secret("policy.toml", allow_loopback_policy())
        fail_port = free_tcp_port("127.0.0.1")
        fail_obs = free_tcp_port("127.0.0.1")
        fail_cfg = ws.write_secret(
            "server_fail.toml",
            build_server_toml(
                listen=f"127.0.0.1:{fail_port}",
                observability_listen=f"127.0.0.1:{fail_obs}",
                cert_path=a2.cert,
                key_path=a2.key,
                policy_path=pol_path,
                credentials=[{"key_id": "k1", "secret": make_secret(), "short_id": sid_fail}],
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_fail),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(a1.ca_cert),
                },
            ),
        )
        with UkServerProcess(
            ctx.server_bin, fail_cfg, f"127.0.0.1:{fail_obs}", require_stealth=True
        ) as srv_fail:
            rc = srv_fail.wait_exit(timeout=10.0)
            assert rc != 0, "expected own_cert startup to reject same-SPKI cert"
            assert "spki" in srv_fail.logs_text().lower()

        # SIGHUP check: live server with distinct b rejects SIGHUP to a2 without revoking b
        srv, srv_port, obs_port, pub, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=b,
            fallback_ca_cert_path=a1.ca_cert,
            require_stealth=True,
        )
        pin_b = bytes.fromhex(cert_sha256_der(b.cert, colon=False))
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=b.ca_cert,
            pinned_cert_sha256=(pin_b,),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli1:
            cli1.connect()
            cli1.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=a2.cert,
                key_path=a2.key,
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(a1.ca_cert),
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total",
            lambda v: v >= 1,
            timeout=10.0,
        )
        assert srv.metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total") == 0.0
        st, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st == 200
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=b.ca_cert,
            pinned_cert_sha256=(pin_b,),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli2:
            cli2.connect()
            cli2.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f07_12_own_cert_startup_unknown_holds_503_and_blocks_admission_until_verified(
    ctx: TestContext,
) -> None:
    """own_cert with unreachable fallback_dest starts Unknown (/readyz=503, admission blocked) and recovers to 200 after decoy starts."""
    with ctx.workspace("t2_f07_12") as ws:
        decoy_certs = ws.generate_certs(prefix="decoy", cn="localhost", san_dns=("localhost",))
        dead_port = free_tcp_port("127.0.0.1")
        srv, srv_port, obs_port, pub, creds, certs, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=f"127.0.0.1:{dead_port}",
            stealth_extra={"fallback_connect_timeout_seconds": 1},
            fallback_ca_cert_path=decoy_certs.ca_cert,
            wait_ready=False,
        )
        assert certs is not None
        srv.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
        st, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st == 503, f"expected /readyz=503 in Unknown state, got {st}"

        pin_uk = bytes.fromhex(cert_sha256_der(certs.cert, colon=False))
        blocked = False
        try:
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="own_cert",
                ca_cert_pem=certs.ca_cert,
                pinned_cert_sha256=(pin_uk,),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
                timeout=3.0,
            ) as cli_blk:
                cli_blk.connect()
                cli_blk.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
        except (OSError, EOFError, Tls13Error, StealthAuthError):
            blocked = True
        assert blocked, "expected Unknown own_cert server to block stealth admission"
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 0.0

        with MockTls13DecoyServer(
            host="127.0.0.1",
            port=dead_port,
            server_cert=decoy_certs.cert,
            server_key=decoy_certs.key,
            ca_cert=decoy_certs.ca_cert,
        ):
            srv.wait_ready(timeout=15.0)
            st2, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
            assert st2 == 200
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="own_cert",
                ca_cert_pem=certs.ca_cert,
                pinned_cert_sha256=(pin_uk,),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
            ) as cli_ok:
                cli_ok.connect()
                cli_ok.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))


def t2_f07_13_own_cert_live_spki_conflict_sighup_and_reprobe_revokes_readyz_and_admission(
    ctx: TestContext,
) -> None:
    """Live SPKI collision on SIGHUP and background reprobe sets /readyz=503, increments conflict metric, blocks admission, and recovers via SIGHUP to new key."""
    # Part A: Live conflict detected during SIGHUP -> revokes readiness -> SIGHUP to distinct C recovers
    with ctx.workspace("t2_f07_13_sighup") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        a1 = ws.generate_certs(
            prefix="a1", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        a2 = ws.generate_cert_with_existing_key(
            a1.key, ca.ca_cert, ca.ca_key, prefix="a2", days=3
        )
        b = ws.generate_certs(
            prefix="b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        c = ws.generate_certs(
            prefix="c", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(server_cert=b.cert, server_key=b.key, ca_cert=ca.ca_cert)
        )
        srv, srv_port, obs_port, pub, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=a1,
            fallback_ca_cert_path=ca.ca_cert,
        )
        pin_a1 = bytes.fromhex(cert_sha256_der(a1.cert, colon=False))
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=ca.ca_cert,
            pinned_cert_sha256=(pin_a1,),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli_ok:
            cli_ok.connect()
            cli_ok.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
        sessions_before = srv.metric("uncrowned_king_server_authenticated_sessions_total")

        # Decoy rotates to a2 (same SPKI as live UK cert a1)
        decoy.set_cert_and_key(a2.cert, a2.key)
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=a1.cert,
                key_path=a1.key,
                policy_path=pol_path,
                auth_skew_seconds=45,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_stealth_own_cert_spki_conflicts_total",
            lambda v: v >= 1,
            timeout=10.0,
        )
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total",
            lambda v: v >= 1,
            timeout=10.0,
        )
        st, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st == 503, f"expected /readyz=503 on live SPKI conflict, got {st}"

        blocked = False
        try:
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                verify_mode="own_cert",
                ca_cert_pem=ca.ca_cert,
                pinned_cert_sha256=(pin_a1,),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
                timeout=3.0,
            ) as cli_blk:
                cli_blk.connect()
                cli_blk.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
        except (OSError, EOFError, Tls13Error, StealthAuthError):
            blocked = True
        assert blocked, "expected live SPKI conflict to block UK admission"
        assert (
            srv.metric("uncrowned_king_server_authenticated_sessions_total")
            == sessions_before
        )
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
        assert len(decoy.received_app_streams) == 0

        # Attempting SIGHUP recovery to C while decoy STILL holds quarantined prior UK key A2
        # (re-signed cert sharing A1's canonical public key, distinct leaf DER from A1) MUST be
        # rejected by server-side same-pubkey quarantine; note A2 itself would not match a client
        # pinned solely to A1's leaf DER, whereas exact-leaf A1 collision is covered by t2_f07_19.
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=c.cert,
                key_path=c.key,
                policy_path=pol_path,
                auth_skew_seconds=45,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total",
            lambda v: v >= 2,
            timeout=10.0,
        )
        st_still_503, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st_still_503 == 503, f"expected /readyz=503 while decoy holds quarantined A2, got {st_still_503}"
        assert len(decoy.received_app_streams) == 0

        # Replace decoy off quarantined key A onto independent B, then retry SIGHUP to C -> recovers /readyz=200.
        decoy.set_cert_and_key(b.cert, b.key)
        srv.send_sighup()
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_successes_total",
            lambda v: v >= 1,
            timeout=10.0,
        )
        st_rec, _ = http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)
        assert st_rec == 200
        pin_c = bytes.fromhex(cert_sha256_der(c.cert, colon=False))
        with UkStealthWireClient(
            "127.0.0.1",
            srv_port,
            verify_mode="own_cert",
            ca_cert_pem=ca.ca_cert,
            pinned_cert_sha256=(pin_c,),
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
        ) as cli_rec:
            cli_rec.connect()
            cli_rec.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))

    # Part B: Background reprobe detects SPKI conflict on retry tick
    with ctx.workspace("t2_f07_13_reprobe") as ws:
        a1 = ws.generate_certs(prefix="a1", cn="localhost", san_dns=("localhost",))
        a2 = ws.generate_cert_with_existing_key(
            a1.key, a1.ca_cert, a1.ca_key, prefix="a2", days=3
        )
        fb_port = free_tcp_port("127.0.0.1")
        srv_b, srv_port_b, obs_port_b, pub_b, creds_b, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=f"127.0.0.1:{fb_port}",
            stealth_extra={"fallback_connect_timeout_seconds": 1},
            cert_bundle=a1,
            fallback_ca_cert_path=a1.ca_cert,
            wait_ready=False,
        )
        srv_b.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
        assert http_get("127.0.0.1", port=obs_port_b, path="/readyz", timeout=2.0)[0] == 503

        with MockTls13DecoyServer(
            host="127.0.0.1",
            port=fb_port,
            server_cert=a2.cert,
            server_key=a2.key,
            ca_cert=a1.ca_cert,
        ):
            srv_b.wait_for_metric(
                "uncrowned_king_server_stealth_own_cert_spki_conflicts_total",
                lambda v: v >= 1,
                timeout=15.0,
            )
            assert http_get("127.0.0.1", port=obs_port_b, path="/readyz", timeout=2.0)[0] == 503
            pin_a1 = bytes.fromhex(cert_sha256_der(a1.cert, colon=False))
            blocked = False
            try:
                with UkStealthWireClient(
                    "127.0.0.1",
                    srv_port_b,
                    verify_mode="own_cert",
                    ca_cert_pem=a1.ca_cert,
                    pinned_cert_sha256=(pin_a1,),
                    server_public_key=pub_b,
                    short_id=str(creds_b[0]["short_id"]),
                    timeout=3.0,
                ) as cli_blk:
                    cli_blk.connect()
                    cli_blk.uk_v3_handshake(str(creds_b[0]["key_id"]), str(creds_b[0]["secret"]))
            except (OSError, EOFError, Tls13Error, StealthAuthError):
                blocked = True
            assert blocked
            assert srv_b.metric("uncrowned_king_server_authenticated_sessions_total") == 0.0


def _build_expired_rsa_cert_pem(
    template_leaf_pem: Path, ca_cert_pem: Path, ca_key_pem: Path
) -> bytes:
    """Re-sign `template_leaf_pem` with `ca_key_pem` using expired Validity (2020-2021)."""
    leaf_der = _load_pem_or_der_certs(template_leaf_pem)[0]
    _ca_der = _load_pem_or_der_certs(ca_cert_pem)[0]
    ca_priv = load_private_key_pem(ca_key_pem)
    assert ca_priv.kind == "rsa" and ca_priv.n is not None and ca_priv.d is not None

    _, cert_seq, _ = read_der_tlv(leaf_der, 0, 0x30)
    _, tbs_body, _ = read_der_tlv(cert_seq, 0, 0x30)
    off = 0
    if tbs_body[off] == 0xA0:
        _, _, off = read_der_tlv(tbs_body, off, 0xA0)
    _, _, off = read_der_tlv(tbs_body, off, 0x02)  # serialNumber
    _, _, off = read_der_tlv(tbs_body, off, 0x30)  # signature
    _, _, off = read_der_tlv(tbs_body, off, 0x30)  # issuer
    val_start = off
    _, _, val_end = read_der_tlv(tbs_body, off, 0x30)  # validity

    expired_validity = der_tlv(
        0x30, der_tlv(0x17, b"200101000000Z") + der_tlv(0x17, b"210101000000Z")
    )
    new_tbs_der = der_tlv(0x30, tbs_body[:val_start] + expired_validity + tbs_body[val_end:])

    digest = hashlib.sha256(new_tbs_der).digest()
    digest_info = (
        b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20" + digest
    )
    k = (ca_priv.n.bit_length() + 7) // 8
    ps_len = k - len(digest_info) - 3
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig = pow(int.from_bytes(em, "big"), ca_priv.d, ca_priv.n).to_bytes(k, "big")
    sha256_rsa_alg = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
    new_cert_der = der_tlv(0x30, new_tbs_der + sha256_rsa_alg + der_tlv(0x03, b"\x00" + sig))
    b64 = base64.encodebytes(new_cert_der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n".encode("ascii")


def t2_f07_14_own_cert_true_conflict_and_unknown_zero_byte_leak(ctx: TestContext) -> None:
    """Blocker #1: True A1+K1 conflict and startup Unknown block uk-client with 0 forwarded connections and 0 decrypted UK bytes."""
    # Part A: True A1+K1 conflict (h2 decoy)
    with ctx.workspace("t2_f07_14_conflict") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        fb_b = ws.generate_certs(
            prefix="fb_b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=fb_b.cert,
                server_key=fb_b.key,
                ca_cert=ca.ca_cert,
                alpn=b"h2",
                http2_mode=True,
            )
        )
        srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=uk_a,
            fallback_ca_cert_path=ca.ca_cert,
            stealth_extra={"fallback_verification_ttl_seconds": 5},
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        pin_a1 = cert_sha256_der(uk_a.cert)
        cli_cfg = ws.write_secret(
            "client_a1.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "chrome",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "pinned_cert_sha256": [pin_a1],
                    "spider_path": "/decoy",
                },
            ),
        )
        cp_ok = run_client_handshake(ctx.client_bin, cli_cfg, timeout=10.0)
        assert cp_ok.returncode == 0, f"baseline own_cert handshake failed: {cp_ok.stderr}"
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 1.0

        # Switch decoy to exact UK cert A1 + key K1
        decoy.set_cert_and_key(uk_a.cert, uk_a.key)
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=8.0)
        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=5.0,
            desc="/readyz == 503 after true conflict",
        )

        with decoy.conn_cond:
            n_ch_before = len(decoy.received_client_hellos)
            n_raw_before = len(decoy.received_raw_bytes)
            n_app_before = len(decoy.received_app_streams)

        attack_proxy = ws.enter(WireRecorderProxy("127.0.0.1", srv_port))
        cli_attack_cfg = ws.write_secret(
            "client_a1_attack.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{attack_proxy.port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "fingerprint": "firefox",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "pinned_cert_sha256": [pin_a1],
                    "spider_path": "/decoy",
                },
            ),
        )
        for _ in range(2):
            cp_blk = run_client_handshake(ctx.client_bin, cli_attack_cfg, timeout=6.0)
            assert cp_blk.returncode != 0, "conflicted own_cert must reject uk-client"

        with attack_proxy._cond:
            attack_cids = sorted(attack_proxy._c2s_by_conn)
        attack_chs = [
            parse_client_hello_record(attack_proxy.c2s_bytes(cid))[0]
            for cid in attack_cids
            if attack_proxy.c2s_bytes(cid)
        ]
        assert len(attack_chs) == 2, f"expected 2 attack ClientHellos recorded, got {len(attack_chs)}"
        attack_randoms = {ch.random for ch in attack_chs}
        attack_sids = {ch.legacy_session_id for ch in attack_chs}

        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 2.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
        assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 1.0
        assert len(decoy.received_app_streams) == n_app_before == 0
        assert len(decoy.received_raw_bytes) == n_raw_before == 0
        with decoy.conn_cond:
            new_decoy_chs = list(decoy.received_client_hellos[n_ch_before:])
        leaked_chs = [
            ch
            for ch in new_decoy_chs
            if ch.random in attack_randoms
            or ch.legacy_session_id in attack_sids
            or ch.record_size_limit is not None
        ]
        assert leaked_chs == [], (
            f"conflicted own_cert forwarded {len(leaked_chs)} attack ClientHello(s) to decoy"
        )

    # Part B: Startup Unknown forwards strictly 0 client bytes
    with ctx.workspace("t2_f07_14_unknown") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe_sock.bind(("127.0.0.1", 0))
        probe_sock.listen(32)
        probe_sock.settimeout(0.2)
        fb_port = int(probe_sock.getsockname()[1])

        stop_evt = threading.Event()
        armed_evt = threading.Event()
        post_stats = {"conns": 0, "bytes": 0}
        post_payloads: List[bytes] = []
        stats_lock = threading.Lock()

        def _non_tls_loop() -> None:
            while not stop_evt.is_set():
                try:
                    c, _ = probe_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with c:
                    c.settimeout(0.4)
                    if armed_evt.is_set():
                        buf = bytearray()
                        while True:
                            try:
                                chunk = c.recv(4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            buf += chunk
                        with stats_lock:
                            post_stats["conns"] += 1
                            post_stats["bytes"] += len(buf)
                            post_payloads.append(bytes(buf))
                    else:
                        try:
                            c.recv(4096)
                            c.sendall(b"NOT_TLS\r\n")
                        except OSError:
                            pass

        t_srv = threading.Thread(target=_non_tls_loop, daemon=True)
        t_srv.start()
        try:
            srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
                ws,
                ctx,
                mode="own_cert",
                fallback_dest=f"127.0.0.1:{fb_port}",
                cert_bundle=uk_a,
                fallback_ca_cert_path=ca.ca_cert,
                stealth_extra={"fallback_verification_ttl_seconds": 30},
                wait_ready=False,
            )
            srv.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
            srv.wait_for_metric("uncrowned_king_server_stealth_probe_failures_total", lambda v: v >= 1, timeout=5.0)
            assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503

            failures_before = srv.metric("uncrowned_king_server_stealth_probe_failures_total")
            armed_evt.set()

            cli_cfg = ws.write_secret(
                "client_unknown.toml",
                build_client_toml(
                    server_addr=f"tls://127.0.0.1:{srv_port}",
                    server_name="localhost",
                    ca_cert_path=ca.ca_cert,
                    key_id=str(creds[0]["key_id"]),
                    secret=str(creds[0]["secret"]),
                    stealth={
                        "mode": "own_cert",
                        "fingerprint": "chrome",
                        "server_public_key": pub,
                        "short_id": str(creds[0]["short_id"]),
                        "pinned_cert_sha256": [cert_sha256_der(uk_a.cert)],
                    },
                ),
            )
            assert run_client_handshake(ctx.client_bin, cli_cfg, timeout=6.0).returncode != 0
            ch_bytes = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
            r_tls = MaskedTcpProbe.send_and_probe(
                "127.0.0.1", srv_port, ch_bytes, shutdown_wr=False, wait_for_close=True, timeout=3.0
            )
            assert r_tls.raw_received == b""
            r_http = MaskedTcpProbe.send_and_probe(
                "127.0.0.1",
                srv_port,
                b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                shutdown_wr=True,
                wait_for_close=True,
                timeout=3.0,
            )
            assert r_http.raw_received == b""

            assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 3.0
            assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
            with stats_lock:
                observed_conns = post_stats["conns"]
                observed_bytes = post_stats["bytes"]
                observed_payloads = list(post_payloads)
            assert all(b"GET / HTTP/1.1" not in p for p in observed_payloads), (
                f"HTTP probe leaked to fallback_dest: {observed_payloads!r}"
            )
            assert ch_bytes not in observed_payloads, (
                "non-stealth TLS ClientHello leaked to fallback_dest"
            )
            if observed_conns > 0:
                # Only legitimate 5s background reprobes may connect to fallback_dest;
                # every such connection must increment stealth_probe_failures_total.
                srv.wait_for_metric(
                    "uncrowned_king_server_stealth_probe_failures_total",
                    lambda v: v >= failures_before + observed_conns,
                    timeout=3.0,
                )
            else:
                assert observed_bytes == 0
        finally:
            stop_evt.set()
            try:
                probe_sock.close()
            except OSError:
                pass
            t_srv.join(timeout=3.0)


def t2_f07_15_own_cert_forged_fallbacks_yield_unknown_503_zero_forward(ctx: TestContext) -> None:
    """Blocker #2: Invalid CV, invalid ServerFinished, untrusted CA, wrong SNI/expired cert, and pin mismatch all yield Unknown (/readyz=503, 0 forwarded)."""
    scenarios = (
        "bad_cv",
        "bad_sf",
        "untrusted_ca",
        "wrong_sni",
        "expired",
        "pin_mismatch",
    )
    for kind in scenarios:
        with ctx.workspace(f"t2_f07_15_{kind}") as ws:
            ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
            uk_a = ws.generate_certs(
                prefix="uk_a", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
            )
            fb_b = ws.generate_certs(
                prefix="fb_b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
            )

            decoy_kwargs: Dict[str, Any] = {
                "server_cert": fb_b.cert,
                "server_key": fb_b.key,
                "ca_cert": ca.ca_cert,
            }
            stealth_extra: Dict[str, Any] = {}
            if kind == "bad_cv":
                decoy_kwargs["corrupt_cv_sig"] = True
            elif kind == "bad_sf":
                decoy_kwargs["corrupt_sf_verify_data"] = True
            elif kind == "untrusted_ca":
                other = ws.generate_certs(prefix="untrusted", cn="localhost", san_dns=("localhost",))
                decoy_kwargs = {"server_cert": other.cert, "server_key": other.key, "ca_cert": other.ca_cert}
            elif kind == "wrong_sni":
                wrong = ws.generate_certs(
                    prefix="wrong_sni",
                    cn="wrong.invalid",
                    san_dns=("wrong.invalid",),
                    ca_cert=ca.ca_cert,
                    ca_key=ca.ca_key,
                )
                decoy_kwargs = {"server_cert": wrong.cert, "server_key": wrong.key, "ca_cert": ca.ca_cert}
            elif kind == "expired":
                exp_pem = _build_expired_rsa_cert_pem(fb_b.cert, ca.ca_cert, ca.ca_key)
                exp_path = ws.path / "expired.pem"
                exp_path.write_bytes(exp_pem)
                decoy_kwargs = {"server_cert": exp_path, "server_key": fb_b.key, "ca_cert": ca.ca_cert}
            elif kind == "pin_mismatch":
                stealth_extra["fallback_pinned_cert_sha256"] = ["11" * 32]

            decoy = ws.enter(MockTls13DecoyServer(**decoy_kwargs))
            srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
                ws,
                ctx,
                mode="own_cert",
                fallback_dest=decoy.addr,
                cert_bundle=uk_a,
                fallback_ca_cert_path=ca.ca_cert,
                stealth_extra=stealth_extra or None,
                wait_ready=False,
            )
            srv.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
            assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503

            with decoy.conn_cond:
                ch_before = len(decoy.received_client_hellos)
                raw_before = len(decoy.received_raw_bytes)
                app_before = len(decoy.received_app_streams)

            blocked = False
            cli_random: Optional[bytes] = None
            cli_sid: Optional[bytes] = None
            try:
                with UkStealthWireClient(
                    "127.0.0.1",
                    srv_port,
                    profile="firefox",
                    verify_mode="own_cert",
                    ca_cert_pem=ca.ca_cert,
                    pinned_cert_sha256=(bytes.fromhex(cert_sha256_der(uk_a.cert, colon=False)),),
                    server_public_key=pub,
                    short_id=str(creds[0]["short_id"]),
                    timeout=3.0,
                ) as cli:
                    try:
                        cli.connect()
                        cli.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
                    finally:
                        if cli._built_ch is not None:
                            cli_random = cli._built_ch.random
                            cli_sid = cli._built_ch.session_id
            except (OSError, EOFError, Tls13Error, StealthAuthError):
                blocked = True
            assert blocked, f"{kind}: forged fallback server must block stealth admission"
            assert cli_random is not None and cli_sid is not None, (
                f"{kind}: expected UkStealthWireClient ClientHello identity to be recorded"
            )

            probe_built = build_stealth_client_hello(profile="firefox", sni="localhost")
            r = MaskedTcpProbe.send_and_probe(
                "127.0.0.1", srv_port, probe_built.wire_record, shutdown_wr=False, wait_for_close=True, timeout=3.0
            )
            assert r.raw_received == b"", f"{kind}: fallback probe must receive 0 bytes, got {r.raw_received!r}"

            attack_randoms = {cli_random, probe_built.random}
            attack_sids = {cli_sid, probe_built.session_id}
            assert len(attack_randoms) == 2

            assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 2.0
            assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
            assert srv.metric("uncrowned_king_server_authenticated_sessions_total") == 0.0
            assert len(decoy.received_app_streams) == app_before == 0
            assert len(decoy.received_raw_bytes) == raw_before == 0
            with decoy.conn_cond:
                new_decoy_chs = list(decoy.received_client_hellos[ch_before:])
            leaked_chs = [
                ch
                for ch in new_decoy_chs
                if ch.random in attack_randoms
                or ch.legacy_session_id in attack_sids
                or ch.record_size_limit is not None
            ]
            assert leaked_chs == [], (
                f"{kind}: forged fallback forwarded {len(leaked_chs)} business/probe ClientHello(s) to decoy"
            )


_CANON_TEST_CA_PEM = """-----BEGIN CERTIFICATE-----
MIIC/jCCAeagAwIBAgIUSy38mYeECPDyYCA1lbVpFbDzpeowDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAfMR0wGwYDVQQDDBRVSyBDYW5vbmljYWwgVGVz
dCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK0lBNzDgk4azSKb
4p8dnQ+X8B/XGzJg+svFMfIwqTAEsgImLI2KujzvBRNbYEaMaywCnmJb4hsd+DaY
32tGhTRK8zcF5luztpY7fBeVpyy3DAdtVAmFK6MMlWNsNwM7ffcEOnet6q1f3GiW
uUvgRkHJHsSTxJtH/uZViTrk/8dvRLoDvy7bz4VPOtk9Csl3DjIycAjySCWHS9Eq
fM1g782u55dr/Pd43wXSJcDTfhjMgXmwPKz+S4qEfqJtxp9a3wufzHl8W6oUR0S8
nCUpKv38fZ7oj6sPrztCLqbNYor1CR4PknU/lmxOQRmReDIrM0aiJEymcLBJPDjU
d1hpMKsCAwEAAaMyMDAwHQYDVR0OBBYEFEgEX9nz85gIMknrPyxkY5XO2KShMA8G
A1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAEfL7cD1SbYi0bEzmHCg
ptCDCIO2oxHlEgSTZtcSO2mbb11p1tDpN/gZy+qRy0QSVIPy5Ibfjc9t0M5ZDBvH
Vgdldd3XjeL2OdjnyWM0DUPjcPt0r6lY8AwIT0j+G39hwRhrc92DSU2ciaDmpCgk
wfylV6jQT3D+V0gVAo+7ByQk4jKRQhMBwG1FtmuXRQLVW6mb2brbOTR6yNRQcCZ2
fTXBuGsg2oV0JdsEAEcGjbq/kR5r0HDl+lVdicJDlGIPlnlzEJIKtvOg8sAhlzdc
t2QYbiVgq6BBPmx0Mw8zukwYmh4vBiLAQJg+PvjRyFLaiYncWb9Gsqo3971rNs4W
fnA=
-----END CERTIFICATE-----
"""

_CANON_EC_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgDq//M0Y6VmXgKlyM
Kc50QqmNUb+Q4vvdM8X+P7P9DBmhRANCAARwbBexGZEid2ASxWxch4IfYiDoypmf
d3he60bVBrQvmSqZ+DHMrd/CQrXusDAQAjdTtyC2PrW9014RpaLGcUbi
-----END PRIVATE KEY-----
"""

_CANON_EC_UNCOMP_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIICOzCCASOgAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOowDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAARwbBexGZEid2ASxWxch4IfYiDoypmfd3he60bV
BrQvmSqZ+DHMrd/CQrXusDAQAjdTtyC2PrW9014RpaLGcUbio0UwQzAJBgNVHRME
AjAAMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDALBgNVHQ8EBAMCB4AwEwYDVR0lBAww
CgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEBAF+agSoCWBfR/PD3kaEpOa7B
aetTEZzaL/LPcy02nXIwbRYVMpTqzwZSOBLLT+bL2cLoa098CWkKVkKfvh031OoS
IlwosaKVR5S0e9u9Wy3PTq7ypUOUz+nYXSJM4tXy1uqNhndT33O9rXTSfvBIFCYK
rJK+HNfNA1Ek51fwIwhZUKpQuZ7CVm8iWsGbvhFLnwMbOZuBFZan1ue4Ad4Y8ii3
V5Sa18ba78EVNtXirj/6Cvyh0Ok8hcOehyxhQCd2sVRNDPsXSfz/bzMOlKniNj0q
VUmz6kJVyEQDH4lUPERtsNMBkB3ix6u1uh+Bzp05xblHfg72h8kp7y4Xxy61QFw=
-----END CERTIFICATE-----
"""

_CANON_EC_COMP_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIICGzCCAQOgAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOswDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwOTATBgcq
hkjOPQIBBggqhkjOPQMBBwMiAAJwbBexGZEid2ASxWxch4IfYiDoypmfd3he60bV
BrQvmaNFMEMwCQYDVR0TBAIwADAUBgNVHREEDTALgglsb2NhbGhvc3QwCwYDVR0P
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMA0GCSqGSIb3DQEBCwUAA4IBAQCD
5U+1v8tG9+SPuDOPwHe7HpUfyDLhobMbJk18q+Dau5P4vPvsM/7DICF+TSa1nFt3
2Ri1BkdYbP/eTV7XimTTnqJZuTz+3igYy6R3VkPZOIQ0R3Y1ROyqWF9lpIUG4UVB
DutgyhJJo1mq6tPCUSrAG9DDGi47StWTYB7fwP9Y2z4lRaE4atWy8nPbGDPcB3E3
PniDKBJuIZnCgoH/xq6qFv4UJRQHdWeCWix0Yz807iYcWB7WfAin8yzJ976ZA9oY
sOjXNbIYWRO6IaVtUQkIVTqYE5Jq3XlcMIVYEpqCeLbFFmThsc3b3RCUFO+lC9Gj
ghkluiJ9auvFwogLe3x9
-----END CERTIFICATE-----
"""

_CANON_RSA_KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCysscxhzwYGADp
N0QuDV6YOwv8NYzSNJXyQ+76hwZMDHHXSMO31KV1aLYI1eE4w4J6kRqr2QkMDu0e
cqAIxNsUrl3TRFbSh5W1ttR84KeWgeJ54cdR8qxOjvd3CQL8lLWUxi44/BbfORT5
MeLAjouoLSihLvCymMireADf5uivDCtcjHnAMuz3SnCkfPuZowz+gzPezz8P0gKX
Svvyw7s6G27W2o2zHB34weUEkeMvH1yCv1NrJghM19pSsF3mXCpveGU6UU1GfI36
nA7ck5XpERXofR4OtTWMKSvY1p3TVqG8CYOAJ6r+P+n4oy3QA0YBYKI01Y4q8Po2
ADowWmBRAgMBAAECggEAL0YXZzVhAvi6qPfLbClySHB6e7bI8cUik+w/2PwGgPDb
3vmreULioLxaR90ZD3S9XGJtvV+VwqBiP2dQifFWCdMVFDJki559zww2i3C9NRZY
TSkbG0VJKyEsO0vhg+NtZBXHnaCnBleqAkCdvZYYQR3tPTLXT1AW6jG9fX4vOTtc
B4EkuUeTe1G/eQu3yAYhOaPAoAtkfBsABem29xtASCNtluBiOlwE4fztk2jPU0zd
bleyML03Uo+Plulzm0+jatZbFOsBb3QY70uCvTyc+BnsHmmDlEly67CZTYoeRxQo
LBHwRUGjECdbHi1ZQBMntviQzSvSQ4ZyzVs7gAGdbwKBgQDkP/XQEtwrhG7KyNVz
uT25jApDRq04NE84Dy/qSzs5ve0BYSXuLX+okojMnUHsahpKACydXiJ4dK07A+wz
QFXjnifnEOQix46QbPli5RXHM77Zts0JkcQteVSTTLgnhacWM/QSbcFMX3MZg43G
hraReQWUjDVfL6y0kHbrsVpwswKBgQDIbJQ85F+gP+QPXKMgMhxC/oSSPpu7g/6z
7Tt9Iu8okVosyBdQvlCrj0oH1sAqNix+RjlP1DgXA0MI/lJ+Ix+Fx2NKbRxsCpF2
g+ug44uQ50KncnK4q6yrtlDXgZPUcGxGuj+fSRusNa1OxReJxdAIxsBVo00GL6q9
tZJFgfVk6wKBgQCCzVicHkLIOYOYeFFCmTSTQXqcJUOdQvTnBmUKGoTdSUcqFDc9
cBuJSjhVMgWWaxOXttPadxi/+PVRLaVNlZ/i6j6pv1dNyxibEag1EV1SpAfKEmUc
B8np2W8rXrrmA0TGh41mhjlRAB4gz/AOhiLX6QfWoibv3o1ViLhtx1wx2wKBgBeo
eXcWnhMUd584mCjcwWlHEe8RZOClnBMxFayXyxNG1RYkKFxnmq4lo995AgX5jxb4
wxshOd29jNQq8SHik33/I0FNz+UQ+kq7F71OHtNj+QI7CD+0RBWg17oYmZKiEqXm
pkvvHU0eqO57ZWPl7cCbdWimdhkc11K9dB6wUH8xAoGAY9eIQqleedD2RygrWiXh
VP7/1gOgcjEWPyZ07bZ8yC3qKd/2iappvlKj2CXMnL24hsjfYiPnRP05JtUG7CVe
HDX3ly+QnolVsokcd9EcBXdIUHSJYV6B0nP1gbHfJOe0gPalwcdbwkkopHyA4URv
8e7d149RDcrgPwYJMfoxK9w=
-----END PRIVATE KEY-----
"""

_CANON_RSA_PKCS1_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDBjCCAe6gAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIOwwDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0G
CSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCysscxhzwYGADpN0QuDV6YOwv8NYzS
NJXyQ+76hwZMDHHXSMO31KV1aLYI1eE4w4J6kRqr2QkMDu0ecqAIxNsUrl3TRFbS
h5W1ttR84KeWgeJ54cdR8qxOjvd3CQL8lLWUxi44/BbfORT5MeLAjouoLSihLvCy
mMireADf5uivDCtcjHnAMuz3SnCkfPuZowz+gzPezz8P0gKXSvvyw7s6G27W2o2z
HB34weUEkeMvH1yCv1NrJghM19pSsF3mXCpveGU6UU1GfI36nA7ck5XpERXofR4O
tTWMKSvY1p3TVqG8CYOAJ6r+P+n4oy3QA0YBYKI01Y4q8Po2ADowWmBRAgMBAAGj
RTBDMAkGA1UdEwQCMAAwFAYDVR0RBA0wC4IJbG9jYWxob3N0MAsGA1UdDwQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAeU9wNRpc
OG/zmUKNLrhRghl8+tmPIPvNR8D+m4kRp7xaV11RqDP4AbKanuovM9wnY3QL8lZV
24v7aUJWC14eLgqwkDdVfYwCziY0OirW1iBJ/IGoLsRI4FeCiEfmqcae9yA/KS7J
Fw2hjudSunLRO1uIn5qvu2TZDCzcYyXxC/0jRYA1RnrT2g7yqdgKFt4UkisFbirO
d5yLsx7RYunnjgTmxtfmy5Xjn4S5BpX7qe3hyw9RjMuj1MYDzZWHh7w4xEXUNdX/
QHXxdaO2JZebmf/CYg8nWyashNstxWnQKqIfz9rxsJ/0sP/Weg/w9chz5+zcCspG
Meo4rrwEJ5LXnA==
-----END CERTIFICATE-----
"""

_CANON_RSA_PSS_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDBDCCAeygAwIBAgIUWettO0pqDNcTovvRZtYpGmhKIO0wDQYJKoZIhvcNAQEL
BQAwHzEdMBsGA1UEAwwUVUsgQ2Fub25pY2FsIFRlc3QgQ0EwHhcNMjYxMTI1MDUz
NDE1WhcNNDYxMTIwMDUzNDE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEgMAsG
CSqGSIb3DQEBCgOCAQ8AMIIBCgKCAQEAsrLHMYc8GBgA6TdELg1emDsL/DWM0jSV
8kPu+ocGTAxx10jDt9SldWi2CNXhOMOCepEaq9kJDA7tHnKgCMTbFK5d00RW0oeV
tbbUfOCnloHieeHHUfKsTo73dwkC/JS1lMYuOPwW3zkU+THiwI6LqC0ooS7wspjI
q3gA3+borwwrXIx5wDLs90pwpHz7maMM/oMz3s8/D9ICl0r78sO7Ohtu1tqNsxwd
+MHlBJHjLx9cgr9TayYITNfaUrBd5lwqb3hlOlFNRnyN+pwO3JOV6REV6H0eDrU1
jCkr2Nad01ahvAmDgCeq/j/p+KMt0ANGAWCiNNWOKvD6NgA6MFpgUQIDAQABo0Uw
QzAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDALBgNVHQ8EBAMCB4Aw
EwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEBABlPUwpd0d5L
6KHzp2Aww2VzMYIH+emdyL+Jnhc6KF/gqDXOJ7RWpZL1S+9Pye4L26SV1Qb4VjEY
ZQpj6Xq/XrSl9S1I17mE9zj9BCb0jKQou1WxgUZZoLccXUKqBcAufKIJNtsEBWQO
vJtRoy+z7nWJSYVb0wMc3cdPl3ZvHsL1ZwZy4UGuzrGHVplrosFAUhjglE0lGLAY
SXG9naI7jL6mMxHCG4D15sgIFRVCredge7zJInB7UGipKgXYQunUAcwhEj1Nx3PX
wiF3qNAdK+ZuUl9bxWuLyWZzwfaVH/LLZm/qVRWxWa5woiTHpb1uhw+xeXZFCYoy
1Uugn763itE=
-----END CERTIFICATE-----
"""


def t2_f07_16_own_cert_canonical_rsa_ecdsa_conflicts_and_config_checks(ctx: TestContext) -> None:
    """Blocker #2 + RCT-04: id-RSASSA-PSS UK leaf rejected fail-closed; RSA PKCS#1 UK vs id-RSASSA-PSS fallback stays Unknown (0-byte leak); ECDSA compressed vs uncompressed triggers Conflicted; offline config-check rejects UK-leaf pin and own_cert-only fields."""
    # 1a. RCT-04: id-RSASSA-PSS (1.2.840.113549.1.1.10) as UK server's own leaf cert
    # MUST be rejected fail-closed by both config-check and server startup.
    with ctx.workspace("t2_f07_16_rsa") as ws:
        ca_path = ws.write_secret("canon-ca.pem", _CANON_TEST_CA_PEM, mode=0o644)
        pss_cert = ws.write_secret("rsa-pss.pem", _CANON_RSA_PSS_CERT_PEM, mode=0o644)
        uk_key = ws.write_secret("rsa.key", _CANON_RSA_KEY_PEM)
        pkcs1_cert = ws.write_secret("rsa-pkcs1.pem", _CANON_RSA_PKCS1_CERT_PEM, mode=0o644)
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        pol_path = ws.write_secret("policy.toml", allow_loopback_policy())
        fb_port = free_tcp_port("127.0.0.1")

        pss_cfg = ws.write_secret(
            "rsa_pss_uk.toml",
            build_server_toml(
                listen=f"127.0.0.1:{free_tcp_port('127.0.0.1')}",
                observability_listen=f"127.0.0.1:{free_tcp_port('127.0.0.1')}",
                cert_path=pss_cert,
                key_path=uk_key,
                policy_path=pol_path,
                credentials=[{"key_id": "k1", "secret": make_secret(), "short_id": sid}],
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": f"127.0.0.1:{fb_port}",
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca_path),
                    "fallback_connect_timeout_seconds": 1,
                },
            ),
        )
        chk_res = run_config_check(ctx.server_bin, pss_cfg)
        assert_rejected(
            chk_res,
            context="config-check id-RSASSA-PSS UK leaf cert",
            expected_stderr="id-RSASSA-PSS",
        )

        serve_res = subprocess.run(
            [str(ctx.server_bin), "--config", str(pss_cfg), "serve"],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        assert_rejected(
            serve_res,
            context="uk-server serve id-RSASSA-PSS UK leaf cert",
            expected_stderr="id-RSASSA-PSS",
        )

        # 1b. Reversed direction: valid rsaEncryption (PKCS#1) UK leaf vs id-RSASSA-PSS fallback.
        # Per docs/threat-model.md:178, own_cert probes fallback_dest with HelloChrome_155 /
        # rustls-webpki TLS 1.3 CertificateVerify, which rejects id-RSASSA-PSS leaf SPKI; the
        # server must hold fail-closed in Unknown (/readyz == 503, BlockedUnsafeFallback, 0 bytes
        # leaked to fallback_dest).
        bundle_pkcs1 = CertBundle(ca_cert=ca_path, ca_key=uk_key, cert=pkcs1_cert, key=uk_key)
        decoy = ws.enter(
            MockTls13DecoyServer(
                host="127.0.0.1", port=fb_port, server_cert=pss_cert, server_key=uk_key, ca_cert=ca_path
            )
        )
        srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=f"127.0.0.1:{fb_port}",
            stealth_extra={"fallback_connect_timeout_seconds": 1},
            cert_bundle=bundle_pkcs1,
            fallback_ca_cert_path=ca_path,
            wait_ready=False,
        )
        decoy.wait_for_probe(timeout=10.0)
        srv.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
        assert len(decoy.received_client_hellos) >= 1, (
            "expected startup own_cert probe to reach id-RSASSA-PSS fallback decoy"
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503
        built_probe = build_stealth_client_hello(profile="chrome", sni="localhost")
        r = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, built_probe.wire_record, shutdown_wr=False, wait_for_close=True, timeout=3.0
        )
        assert r.raw_received == b""
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
        assert srv.metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total") == 0.0
        assert all(ch.random != built_probe.random for ch in decoy.received_client_hellos), (
            "probe ClientHello was unexpectedly forwarded to id-RSASSA-PSS fallback decoy"
        )
        assert len(decoy.received_raw_bytes) == 0
        assert len(decoy.received_app_streams) == 0

    # 2. ECDSA P-256 uncompressed (UK) vs compressed (fallback)
    with ctx.workspace("t2_f07_16_ecdsa") as ws:
        ca_path = ws.write_secret("canon-ca.pem", _CANON_TEST_CA_PEM, mode=0o644)
        uk_cert = ws.write_secret("ec-uncomp.pem", _CANON_EC_UNCOMP_CERT_PEM, mode=0o644)
        uk_key = ws.write_secret("ec.key", _CANON_EC_KEY_PEM)
        fb_cert = ws.write_secret("ec-comp.pem", _CANON_EC_COMP_CERT_PEM, mode=0o644)
        bundle_ec = CertBundle(ca_cert=ca_path, ca_key=uk_key, cert=uk_cert, key=uk_key)

        fb_port = free_tcp_port("127.0.0.1")
        srv, srv_port, obs_port, pub, creds, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=f"127.0.0.1:{fb_port}",
            stealth_extra={"fallback_connect_timeout_seconds": 1},
            cert_bundle=bundle_ec,
            fallback_ca_cert_path=ca_path,
            wait_ready=False,
        )
        srv.wait_for_log_event("server.stealth.own_cert_startup_probe_unknown", timeout=10.0)
        with MockTls13DecoyServer(
            host="127.0.0.1", port=fb_port, server_cert=fb_cert, server_key=uk_key, ca_cert=ca_path
        ) as decoy:
            srv.wait_for_metric(
                "uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=15.0
            )
            assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503
            ch_bytes = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
            r = MaskedTcpProbe.send_and_probe(
                "127.0.0.1", srv_port, ch_bytes, shutdown_wr=False, wait_for_close=True, timeout=3.0
            )
            assert r.raw_received == b""
            assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
            assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
            assert len(decoy.received_app_streams) == 0

    # 3. Offline config-check validations
    with ctx.workspace("t2_f07_16_cfg") as ws:
        certs = ws.generate_certs(prefix="uk_a", cn="localhost", san_dns=("localhost",))
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        pol_path = ws.write_secret("policy.toml", allow_loopback_policy())
        uk_pin = cert_sha256_der(certs.cert, colon=False)
        creds = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]

        bad_uk_pin = ws.write_secret(
            "bad_uk_pin.toml",
            build_server_toml(
                listen="127.0.0.1:18443",
                cert_path=certs.cert,
                key_path=certs.key,
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": "127.0.0.1:443",
                    "server_names": ["localhost"],
                    "fallback_pinned_cert_sha256": [uk_pin],
                },
            ),
        )
        assert_rejected(
            run_config_check(ctx.server_bin, bad_uk_pin),
            context="own_cert fallback_pinned_cert_sha256 matching uk-server own leaf cert",
            expected_stderr="fallback_pinned_cert_sha256",
        )

        for non_own_mode in ("pinned_self_signed", "reality"):
            for extra_field, extra_val in (
                ("fallback_ca_cert_path", str(certs.ca_cert)),
                ("fallback_pinned_cert_sha256", ["22" * 32]),
                ("fallback_verification_ttl_seconds", 60),
            ):
                bad_mode_cfg = ws.write_secret(
                    f"bad_{non_own_mode}_{extra_field}.toml",
                    build_server_toml(
                        listen="127.0.0.1:18444",
                        cert_path=certs.cert if non_own_mode == "pinned_self_signed" else None,
                        key_path=certs.key if non_own_mode == "pinned_self_signed" else None,
                        policy_path=pol_path,
                        credentials=creds,
                        stealth={
                            "mode": non_own_mode,
                            "private_key_path": str(key_path),
                            "fallback_dest": "127.0.0.1:443",
                            extra_field: extra_val,
                        },
                    ),
                )
                assert_rejected(
                    run_config_check(ctx.server_bin, bad_mode_cfg),
                    context=f"{non_own_mode} own_cert-only field {extra_field}",
                    expected_stderr=extra_field,
                )


def t2_f07_17_own_cert_sni_gate_and_verified_endpoints_lock(ctx: TestContext) -> None:
    """High #3: own_cert config rejects missing/empty/IP server_names; ready server blocks unlisted/missing SNI, truncated/non-TLS probes; multi-addr never fails over to unverified IP."""
    # 1. Config rejection of missing/empty/IP-literal server_names
    with ctx.workspace("t2_f07_17_cfg") as ws:
        certs = ws.generate_certs(prefix="uk_a", cn="localhost", san_dns=("localhost",))
        key_path, _, sid = _provision_stealth_key(ws, ctx.server_bin)
        pol_path = ws.write_secret("policy.toml", allow_loopback_policy())
        creds = [{"key_id": "k1", "secret": make_secret(), "short_id": sid}]
        for idx, bad_names in enumerate((None, [], ["127.0.0.1"], ["::1"])):
            stealth: Dict[str, Any] = {
                "mode": "own_cert",
                "private_key_path": str(key_path),
                "fallback_dest": "127.0.0.1:443",
            }
            if bad_names is not None:
                stealth["server_names"] = bad_names
            cfg_p = ws.write_secret(
                f"bad_names_{idx}.toml",
                build_server_toml(
                    listen="127.0.0.1:18445",
                    cert_path=certs.cert,
                    key_path=certs.key,
                    policy_path=pol_path,
                    credentials=creds,
                    stealth=stealth,
                ),
            )
            assert_rejected(
                run_config_check(ctx.server_bin, cfg_p),
                context=f"own_cert server_names={bad_names!r}",
                expected_stderr="server_names",
            )

    # 2. Ready own_cert server blocks unlisted/missing SNI, truncated TLS, and non-TLS HTTP (0 bytes forwarded)
    with ctx.workspace("t2_f07_17_sni") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        fb_b = ws.generate_certs(
            prefix="fb_b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(server_cert=fb_b.cert, server_key=fb_b.key, ca_cert=ca.ca_cert)
        )
        srv, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=uk_a,
            fallback_ca_cert_path=ca.ca_cert,
        )
        with decoy.conn_cond:
            ch_before = len(decoy.received_client_hellos)
            raw_before = len(decoy.received_raw_bytes)

        unlisted_built = build_stealth_client_hello(profile="chrome", sni="unlisted.example")
        no_sni_built = build_stealth_client_hello(profile="chrome", sni="")
        truncated_ch = b"\x16\x03\x01\x02\x00"
        http_probe = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"

        for label, payload, shut_wr in (
            ("unlisted-sni", unlisted_built.wire_record, False),
            ("missing-sni", no_sni_built.wire_record, False),
            ("truncated", truncated_ch, True),
            ("non-tls-http", http_probe, True),
        ):
            r = MaskedTcpProbe.send_and_probe(
                "127.0.0.1", srv_port, payload, shutdown_wr=shut_wr, wait_for_close=True, timeout=3.0
            )
            assert r.raw_received == b"", f"{label}: expected 0 bytes returned, got {r.raw_received!r}"

        attack_randoms = {unlisted_built.random, no_sni_built.random}
        attack_sids = {unlisted_built.session_id, no_sni_built.session_id}
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 4.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
        assert len(decoy.received_raw_bytes) == raw_before == 0
        with decoy.conn_cond:
            new_decoy_chs = list(decoy.received_client_hellos[ch_before:])
        leaked_chs = [
            ch
            for ch in new_decoy_chs
            if ch.random in attack_randoms
            or ch.legacy_session_id in attack_sids
            or ch.sni != "localhost"
        ]
        assert leaked_chs == [], (
            f"ready own_cert forwarded {len(leaked_chs)} unlisted/missing-SNI ClientHello(s) to decoy"
        )

    # 3. Multi-address localhost:<P>: never fail over to unverified IP when verified IP goes down
    with ctx.workspace("t2_f07_17_multi") as ws:
        infos = socket.getaddrinfo("localhost", 443, 0, socket.SOCK_STREAM)
        usable = set(discover_loopback_sources(("127.0.0.1", "::1")))
        ordered_usable: List[str] = []
        for info in infos:
            ip = str(info[4][0]).split("%", 1)[0]
            if ip in usable and ip not in ordered_usable:
                ordered_usable.append(ip)
        assert ordered_usable, f"localhost resolved to no usable loopback addresses: {infos!r}"
        if len(ordered_usable) >= 2:
            ip_a, ip_b = ordered_usable[0], ordered_usable[1]
        else:
            if os.environ.get("UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST") == "1":
                raise AssertionError(
                    f"UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST=1 set but localhost resolved to "
                    f"only {ordered_usable!r}"
                )
            print(
                f"WARN: t2_f07_17 Part 3 localhost resolved to single usable loopback "
                f"{ordered_usable!r}; running verified-down fail-closed check with alternate "
                "loopback listener (multi-address failover is also unconditionally covered by "
                "cargo test r3_own_cert_verified_endpoints_only_never_fails_over_to_unverified_addr; "
                "set UK_E2E_REQUIRE_MULTI_ADDR_LOCALHOST=1 to require >=2 localhost addresses).",
                file=sys.stderr,
            )
            ip_a = ordered_usable[0]
            alt_candidates = [ip for ip in usable if ip != ip_a]
            ip_b = alt_candidates[0] if alt_candidates else None

        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        uk_a = ws.generate_certs(
            prefix="uk_a",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        fb_b = ws.generate_certs(
            prefix="fb_b",
            cn="localhost",
            san_dns=("localhost",),
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        # Find a port free on both ip_a and ip_b (when ip_b is available)
        fam_a = socket.AF_INET6 if ":" in ip_a else socket.AF_INET
        fam_b = (socket.AF_INET6 if ":" in ip_b else socket.AF_INET) if ip_b is not None else fam_a
        bound_port = 0
        decoy: Optional[MockTls13DecoyServer] = None
        for _ in range(16):
            bind_probe_host = ip_b if ip_b is not None else ip_a
            with socket.socket(fam_b, socket.SOCK_STREAM) as sb:
                sb.bind((bind_probe_host, 0))
                cand = int(sb.getsockname()[1])
            try:
                if ip_b is not None:
                    with socket.socket(fam_a, socket.SOCK_STREAM) as sa:
                        sa.bind((ip_a, cand))
                decoy = MockTls13DecoyServer(
                    host=ip_a,
                    port=cand,
                    server_cert=fb_b.cert,
                    server_key=fb_b.key,
                    ca_cert=ca.ca_cert,
                )
                decoy.start()
                bound_port = cand
                break
            except OSError:
                if decoy is not None:
                    decoy.stop()
                    decoy = None
                continue
        assert bound_port != 0 and decoy is not None, "could not bind common loopback port"
        try:
            srv, srv_port, _, _, _, _, _, _ = _setup_stealth_server(
                ws,
                ctx,
                mode="own_cert",
                fallback_dest=f"localhost:{bound_port}",
                cert_bundle=uk_a,
                fallback_ca_cert_path=ca.ca_cert,
            )
        finally:
            decoy.stop()

        # Now verified ip_a is down and unverified ip_b (when present) comes up on the same port
        unverified = (
            ws.enter(LocalTcpEchoServer(host=ip_b, port=bound_port, echo=False))
            if ip_b is not None
            else None
        )
        valid_sni_ch = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
        r = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, valid_sni_ch, shutdown_wr=False, wait_for_close=True, timeout=3.0
        )
        assert r.raw_received == b""
        if unverified is not None:
            assert unverified.total_received == 0
            assert len(unverified.per_conn_received) == 0


def t2_f07_18_own_cert_intra_gen_latch_ttl_expiry_and_streaming_sighup_conflict(
    ctx: TestContext,
) -> None:
    """Medium-High #4: Intra-gen Conflicted latch survives recovery to B; TTL=5s expiry -> Unknown/503; streaming SIGHUP fast-fail conflict."""
    # Part A: Intra-generation Conflicted latch survives fallback recovery to B until SIGHUP rotates UK key to C
    with ctx.workspace("t2_f07_18_latch") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        a1 = ws.generate_certs(
            prefix="a1", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        b = ws.generate_certs(
            prefix="b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        c = ws.generate_certs(
            prefix="c", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=b.cert,
                server_key=b.key,
                ca_cert=ca.ca_cert,
                keep_open_s=0.05,
            )
        )
        srv, srv_port, obs_port, pub, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=a1,
            fallback_ca_cert_path=ca.ca_cert,
            stealth_extra={"fallback_verification_ttl_seconds": 5},
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        # Trigger live conflict
        decoy.set_cert_and_key(a1.cert, a1.key)
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=8.0)
        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=5.0,
            desc="/readyz == 503",
        )

        # Ensure any in-flight conflict probe connection has fully closed on decoy before
        # switching back to distinct B, then snapshot counters and wait deterministically
        # for a complete Stage-1 + Stage-2 background reprobe cycle against B (1 verified
        # TLS 1.3 handshake + 2 extra Stage-2 RTT probes = 3 ClientHellos, with all decoy
        # probe sockets closed) so `apply_own_cert_background_probe_outcome` executes BEFORE
        # running the latch assertions.
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: not decoy._active_socks, timeout=5.0), (
                "conflict probe connection did not close on decoy before switching back to B"
            )
        decoy.set_cert_and_key(b.cert, b.key)
        with decoy.conn_cond:
            ch_before = len(decoy.received_client_hellos)
            hs_before = decoy.completed_handshakes
            ok = decoy.conn_cond.wait_for(
                lambda: (
                    decoy.completed_handshakes >= hs_before + 1
                    and len(decoy.received_client_hellos) >= ch_before + 3
                    and not decoy._active_socks
                ),
                timeout=12.0,
            )
            assert ok, (
                "timed out waiting for complete Stage-1 + Stage-2 background reprobe against recovered B "
                f"(hs={decoy.completed_handshakes}/{hs_before + 1}, "
                f"ch={len(decoy.received_client_hellos)}/{ch_before + 3}, "
                f"active={len(decoy._active_socks)})"
            )
        # Latch must keep /readyz == 503 and block client even after B reprobe completes & applies
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503
        pin_a1 = cert_sha256_der(a1.cert, colon=False)
        cli_a_cfg = ws.write_secret(
            "client_a1.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "pinned_cert_sha256": [pin_a1],
                },
            ),
        )
        assert run_client_handshake(ctx.client_bin, cli_a_cfg, timeout=6.0).returncode != 0
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0

        # Same-key SIGHUP must be rejected and stay 503
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=a1.cert,
                key_path=a1.key,
                policy_path=pol_path,
                auth_skew_seconds=45,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                    "fallback_verification_ttl_seconds": 5,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_failures_total", lambda v: v >= 1, timeout=8.0)
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503

        # SIGHUP rotating UK key to C restores /readyz=200
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=c.cert,
                key_path=c.key,
                policy_path=pol_path,
                auth_skew_seconds=45,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                    "fallback_verification_ttl_seconds": 5,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=8.0)
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

    # Part B: TTL=5s expiry downgrades VerifiedDistinct -> Unknown (/readyz=503, 0 forwarded)
    with ctx.workspace("t2_f07_18_ttl") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        a1 = ws.generate_certs(
            prefix="a1", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        b = ws.generate_certs(
            prefix="b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = MockTls13DecoyServer(server_cert=b.cert, server_key=b.key, ca_cert=ca.ca_cert)
        decoy.start()
        try:
            srv, srv_port, obs_port, _, _, _, _, _ = _setup_stealth_server(
                ws,
                ctx,
                mode="own_cert",
                fallback_dest=decoy.addr,
                cert_bundle=a1,
                fallback_ca_cert_path=ca.ca_cert,
                stealth_extra={"fallback_verification_ttl_seconds": 5},
            )
            assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200
        finally:
            decoy.stop()

        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=9.0,
            desc="TTL=5s expiry -> /readyz=503",
        )
        ch_bytes = build_stealth_client_hello(profile="chrome", sni="localhost").wire_record
        r = MaskedTcpProbe.send_and_probe(
            "127.0.0.1", srv_port, ch_bytes, shutdown_wr=False, wait_for_close=True, timeout=3.0
        )
        assert r.raw_received == b""
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0

    # Part C: Streaming SIGHUP fast-fail conflict (2 hang-* occupy Wave 1 slots alongside
    # collide-* inside FLIGHT_PROBE_CONCURRENCY=4 while 26 additional hang-* remain queued;
    # reload must abort in-flight/queued hangs and increment config_reload_failures_total fast)
    with ctx.workspace("t2_f07_18_streaming") as ws:
        collide_names = [f"collide-{i:02d}.example" for i in range(1, 9)]
        hang_names = [f"hang-{i:02d}.example" for i in range(1, 29)]
        san_all = ("localhost",) + tuple(collide_names)
        ca = ws.generate_certs(
            prefix="shared_ca", cn=collide_names[0], san_dns=san_all
        )
        a1 = ws.generate_certs(
            prefix="a1",
            cn=collide_names[0],
            san_dns=san_all,
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        b = ws.generate_certs(
            prefix="b",
            cn=collide_names[0],
            san_dns=san_all,
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        c = ws.generate_certs(
            prefix="c",
            cn=collide_names[0],
            san_dns=san_all,
            ca_cert=ca.ca_cert,
            ca_key=ca.ca_key,
        )
        decoy = ws.enter(
            MockTls13DecoyServer(server_cert=b.cert, server_key=b.key, ca_cert=ca.ca_cert)
        )
        srv, srv_port, obs_port, pub, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=a1,
            server_names=[collide_names[0]],
            fallback_ca_cert_path=ca.ca_cert,
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        decoy.set_cert_and_key(a1.cert, a1.key)
        decoy.sni_hang_prefixes = ("hang-",)
        # Place 2 hang-* targets ahead of collide-* so Wave 1 (FLIGHT_PROBE_CONCURRENCY=4)
        # launches [hang-01, hang-02, collide-01, collide-02] concurrently, ensuring active
        # slow probes are in-flight in join_set when conflict triggers abort_all().
        union_names = hang_names[:2] + collide_names + hang_names[2:]
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=c.cert,
                key_path=c.key,
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": union_names,
                    "fallback_ca_cert_path": str(ca.ca_cert),
                },
            ),
        )
        reload_fails_before = srv.metric("uncrowned_king_server_config_reload_failures_total")
        t0 = time.monotonic()
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=15.0)
        srv.wait_for_metric(
            "uncrowned_king_server_config_reload_failures_total",
            lambda v: v >= reload_fails_before + 1,
            timeout=15.0,
        )
        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=3.0,
            desc="streaming fast-fail /readyz == 503",
        )
        fast_fail_elapsed = time.monotonic() - t0
        assert fast_fail_elapsed < 4.0, (
            f"streaming SIGHUP conflict took {fast_fail_elapsed:.2f}s instead of aborting in-flight hang-* probes before FLIGHT_PROBE_TIMEOUT (5s)"
        )
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: not decoy._active_socks, timeout=2.0), (
                f"aborted Wave-1 hang-* probe sockets remained open on decoy: {len(decoy._active_socks)}"
            )
            hang_hellos = [
                ch.sni
                for ch in decoy.received_client_hellos
                if ch.sni and ch.sni.startswith("hang-")
            ]
        assert len(hang_hellos) <= 2, (
            f"streaming SIGHUP conflict failed to cancel queued hang-* probes beyond Wave 1: saw {len(hang_hellos)}/{len(hang_names)} ({hang_hellos})"
        )

        # Client pinning a1 must be blocked with 0 bytes forwarded
        pin_a1 = bytes.fromhex(cert_sha256_der(a1.cert, colon=False))
        blocked = False
        try:
            with UkStealthWireClient(
                "127.0.0.1",
                srv_port,
                sni=collide_names[0],
                verify_mode="own_cert",
                ca_cert_pem=ca.ca_cert,
                pinned_cert_sha256=(pin_a1,),
                server_public_key=pub,
                short_id=str(creds[0]["short_id"]),
                timeout=3.0,
            ) as cli_blk:
                cli_blk.connect()
                cli_blk.uk_v3_handshake(str(creds[0]["key_id"]), str(creds[0]["secret"]))
        except (OSError, EOFError, Tls13Error, StealthAuthError):
            blocked = True
        assert blocked
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 1.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0

        t_stop = time.monotonic()
        srv.stop()
        assert time.monotonic() - t_stop < 5.0


def t2_f07_19_own_cert_quarantined_prior_uk_key_and_overlapping_pin_recovery(
    ctx: TestContext,
) -> None:
    """Round-3 Finding 1: Quarantined prior UK key blocks SIGHUP recovery to C while fallback still holds A (protecting [A, C] rotation clients), succeeds after fallback moves to B, and re-latches Conflicted if fallback later reverts to A."""
    # Phase A (Steps 1-3): TTL=60s (20s background refresh) + SIGHUP-triggered conflict so zero
    # background probes fire during the Step 2 client attack window, allowing unconditional
    # zero-accept / zero-wire-byte / zero-ClientHello / zero-app-stream assertions.
    with ctx.workspace("t2_f07_19_quarantine") as ws:
        http_srv = ws.enter(LocalHttpServer())
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        a1 = ws.generate_certs(
            prefix="a1", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        b = ws.generate_certs(
            prefix="b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        c = ws.generate_certs(
            prefix="c", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=b.cert,
                server_key=b.key,
                ca_cert=ca.ca_cert,
                alpn=b"h2",
                http2_mode=True,
            )
        )
        srv, srv_port, obs_port, pub, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=a1,
            fallback_ca_cert_path=ca.ca_cert,
            stealth_extra={"fallback_verification_ttl_seconds": 60},
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        # 1. Decoy switches to exact UK cert A1 -> SIGHUP detects live conflict and latches Conflicted
        #    without waking the 20s background refresh loop.
        decoy.set_cert_and_key(a1.cert, a1.key)
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=a1.cert,
                key_path=a1.key,
                policy_path=pol_path,
                auth_skew_seconds=45,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                    "fallback_verification_ttl_seconds": 60,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=10.0)
        srv.wait_for_metric("uncrowned_king_server_config_reload_failures_total", lambda v: v >= 1, timeout=10.0)
        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=5.0,
            desc="conflicted /readyz == 503",
        )

        # 2. Operator attempts SIGHUP rotating UK to C while decoy STILL holds quarantined key A1 -> MUST FAIL!
        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=c.cert,
                key_path=c.key,
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                    "fallback_verification_ttl_seconds": 60,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_failures_total", lambda v: v >= 2, timeout=10.0)
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503

        # Ensure the Step 2 SIGHUP probe socket has fully closed on the decoy before snapshotting.
        with decoy.conn_cond:
            assert decoy.conn_cond.wait_for(lambda: not decoy._active_socks, timeout=5.0), (
                "decoy probe connection did not close after failed SIGHUP"
            )

        # Client holding overlapping [A1, C] rotation pins (both wrong short_id and valid short_id)
        # must NOT reach decoy A1 (unconditional 0 TCP accepts, 0 wire bytes, 0 ClientHellos, 0 app streams).
        pin_a1 = cert_sha256_der(a1.cert, colon=False)
        pin_c = cert_sha256_der(c.cert, colon=False)
        cli_overlap_wrong_cfg = ws.write_secret(
            "client_overlap_wrong_sid.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "server_public_key": pub,
                    "short_id": "deadbeefcafebabe",
                    "pinned_cert_sha256": [pin_a1, pin_c],
                },
            ),
        )
        cli_overlap_valid_cfg = ws.write_secret(
            "client_overlap_valid_sid.toml",
            build_client_toml(
                server_addr=f"tls://127.0.0.1:{srv_port}",
                server_name="localhost",
                ca_cert_path=ca.ca_cert,
                key_id=str(creds[0]["key_id"]),
                secret=str(creds[0]["secret"]),
                stealth={
                    "mode": "own_cert",
                    "server_public_key": pub,
                    "short_id": str(creds[0]["short_id"]),
                    "pinned_cert_sha256": [pin_a1, pin_c],
                },
            ),
        )
        with decoy.conn_cond:
            accepts_before = decoy.accepted_connections
            wire_bytes_before = decoy.total_wire_bytes_received
            ch_before = len(decoy.received_client_hellos)
            app_before = len(decoy.received_app_streams)
        assert run_client_handshake(ctx.client_bin, cli_overlap_wrong_cfg, timeout=6.0).returncode != 0
        assert run_client_handshake(ctx.client_bin, cli_overlap_valid_cfg, timeout=6.0).returncode != 0
        assert srv.metric("uncrowned_king_server_stealth_own_cert_blocked_connections_total") >= 2.0
        assert srv.metric("uncrowned_king_server_stealth_fallback_total") == 0.0
        with decoy.conn_cond:
            assert decoy.accepted_connections == accepts_before, (
                f"expected 0 TCP accepts on collided decoy A1 during blocked overlap attempts "
                f"(before={accepts_before}, after={decoy.accepted_connections})"
            )
            assert decoy.total_wire_bytes_received == wire_bytes_before, (
                f"expected 0 wire bytes on collided decoy A1 during blocked overlap attempts "
                f"(before={wire_bytes_before}, after={decoy.total_wire_bytes_received})"
            )
            assert len(decoy.received_client_hellos) == ch_before, (
                f"expected 0 ClientHellos on collided decoy A1 during blocked overlap attempts "
                f"(before={ch_before}, after={len(decoy.received_client_hellos)})"
            )
            assert len(decoy.received_app_streams) == app_before == 0, (
                f"expected 0 app streams on collided decoy A1 during blocked overlap attempts "
                f"(before={app_before}, after={len(decoy.received_app_streams)})"
            )

        # 3. Replace decoy off quarantined A1 onto independent B -> SIGHUP to C succeeds & real uk-client relays SOCKS5.
        decoy.set_cert_and_key(b.cert, b.key)
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=10.0)
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200
        _, socks_port, _ = _setup_stealth_client_socks(
            ws,
            ctx,
            server_addr=f"tls://127.0.0.1:{srv_port}",
            server_public_key=pub,
            short_id=str(creds[0]["short_id"]),
            key_id=str(creds[0]["key_id"]),
            secret=str(creds[0]["secret"]),
            mode="own_cert",
            ca_cert_path=ca.ca_cert,
            pinned_cert_sha256=[pin_a1, pin_c],
        )
        st_http, _, body_http = Socks5Client.socks5_http_get(
            "127.0.0.1", socks_port, "127.0.0.1", http_srv.port, "/bytes/512"
        )
        assert st_http == 200 and body_http == deterministic_bytes(512)

    # Phase B (Step 4): Dedicated TTL=5s server instance verifying background reprobe reversion detection.
    # Start clean on A1 + decoy B, cleanly rotate via SIGHUP to C, then revert decoy back onto prior
    # UK key A1 -> background reprobe MUST detect quarantined prior key A1 and latch Gen 2 (C) Conflicted!
    with ctx.workspace("t2_f07_19_reprobe") as ws:
        ca = ws.generate_certs(prefix="shared_ca", cn="localhost", san_dns=("localhost",))
        a1 = ws.generate_certs(
            prefix="a1", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        b = ws.generate_certs(
            prefix="b", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        c = ws.generate_certs(
            prefix="c", cn="localhost", san_dns=("localhost",), ca_cert=ca.ca_cert, ca_key=ca.ca_key
        )
        decoy = ws.enter(
            MockTls13DecoyServer(
                server_cert=b.cert,
                server_key=b.key,
                ca_cert=ca.ca_cert,
                alpn=b"h2",
                http2_mode=True,
            )
        )
        srv, srv_port, obs_port, _, creds, _, key_path, pol_path = _setup_stealth_server(
            ws,
            ctx,
            mode="own_cert",
            fallback_dest=decoy.addr,
            cert_bundle=a1,
            fallback_ca_cert_path=ca.ca_cert,
            stealth_extra={"fallback_verification_ttl_seconds": 5},
        )
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        ws.write_secret(
            "server.toml",
            build_server_toml(
                listen=f"127.0.0.1:{srv_port}",
                observability_listen=f"127.0.0.1:{obs_port}",
                cert_path=c.cert,
                key_path=c.key,
                policy_path=pol_path,
                credentials=creds,
                stealth={
                    "mode": "own_cert",
                    "private_key_path": str(key_path),
                    "fallback_dest": decoy.addr,
                    "server_names": ["localhost"],
                    "fallback_ca_cert_path": str(ca.ca_cert),
                    "fallback_verification_ttl_seconds": 5,
                },
            ),
        )
        srv.send_sighup()
        srv.wait_for_metric("uncrowned_king_server_config_reload_successes_total", lambda v: v >= 1, timeout=10.0)
        assert http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 200

        decoy.set_cert_and_key(a1.cert, a1.key)
        srv.wait_for_metric("uncrowned_king_server_stealth_own_cert_spki_conflicts_total", lambda v: v >= 1, timeout=10.0)
        wait_for_condition(
            lambda: http_get("127.0.0.1", port=obs_port, path="/readyz", timeout=2.0)[0] == 503,
            timeout=5.0,
            desc="reverted-to-quarantined-A1 /readyz == 503",
        )


# ---------------------------------------------------------------------------
# Test Discovery
# ---------------------------------------------------------------------------

def collect_tests(ctx: TestContext) -> List[E2ETestCase]:
    del ctx
    specs: List[Tuple[str, Callable[[TestContext], None]]] = [
        ("F1", t2_f01_01_vectored_exact_max_plaintext_16384b),
        ("F1", t2_f01_02_vectored_zero_byte_target_write_and_1b_echo),
        ("F1", t2_f01_03_vectored_under_small_tcp_segments),
        ("F1", t2_f01_04_vectored_large_256kib_stream_zero_micro_records),
        ("F1", t2_f01_05_vectored_concurrent_multiplexed_flows),
        ("F1", t2_f01_06_default_relay_buffer_16384b_bulk_stream_zero_micro_records),
        ("F2", t2_f02_01_incomplete_ch_timeout_preserves_raw_wire),
        ("F2", t2_f02_02_zero_byte_eof_and_timeout_clean_close),
        ("F2", t2_f02_03_oversized_clienthello_16kib_plus_1_falls_back),
        ("F2", t2_f02_04_multi_handshake_in_single_record_falls_back),
        ("F2", t2_f02_05_corrupt_tls_record_header_falls_back_immediately),
        ("F3", t2_f03_01_per_source_pre_auth_1_vs_many_fallbacks),
        ("F3", t2_f03_02_ipv6_slash64_pre_auth_isolation_with_fallbacks),
        ("F3", t2_f03_03_slowloris_pre_auth_isolated_from_fallback_pool),
        ("F3", t2_f03_04_fallback_concurrency_cap_graceful_bound),
        ("F3", t2_f03_05_fallback_never_triggers_ip_ban),
        ("F4", t2_f04_01_post_hs_33rd_empty_app_data_rejected),
        ("F4", t2_f04_02_pre_hs_33rd_ccs_rejected),
        ("F4", t2_f04_03_client_33rd_post_hs_nst_rejected),
        ("F4", t2_f04_04_invalid_ccs_payload_0x02_rejected),
        ("F4", t2_f04_05_post_hs_ccs_mid_active_socks5_relay),
        ("F5", t2_f05_01_poll_shutdown_idempotent_single_close_notify),
        ("F5", t2_f05_02_oversized_record_emits_record_overflow_22),
        ("F5", t2_f05_03_wrong_handshake_msg_emits_unexpected_message_10),
        ("F5", t2_f05_04_pre_auth_fallback_emits_zero_alerts),
        ("F5", t2_f05_05_untrusted_ca_own_cert_emits_unknown_ca_48),
        ("F5", t2_f05_06_post_server_finished_alert_uses_server_app_secret_with_initial_nst),
        ("F5", t2_f05_07_own_cert_wrong_sni_aborts_with_zero_http_and_zero_uk_bytes),
        ("F6", t2_f06_01_sighup_skew_exceeding_half_replay_window_rejected),
        ("F6", t2_f06_02_stale_timestamp_outside_skew_falls_back_no_replay_burn),
        ("F6", t2_f06_03_future_timestamp_outside_skew_falls_back),
        ("F6", t2_f06_04_boundary_timestamp_exact_skew_edge),
        ("F6", t2_f06_05_replay_capacity_eviction_and_sighup_immutable),
        ("F7", t2_f07_01_unreachable_decoy_triggers_backoff_and_recovers),
        ("F7", t2_f07_02_probe_non_tls_decoy_falls_back_to_default_flight),
        ("F7", t2_f07_03_nst_outside_max_len_or_count_clamped),
        ("F7", t2_f07_04_probe_early_exit_on_decoy_eof),
        ("F7", t2_f07_05_own_cert_probes_decoy_mirrors_flight_and_uses_pinned_real_cert),
        ("F7", t2_f07_06_delayed_decoy_no_bimodal_rtt_gap_and_zero_nst_sampling),
        ("F7", t2_f07_07_multi_server_names_distinct_profiles_and_mss_split_initial_nst),
        ("F7", t2_f07_08_own_cert_localhost_multi_addr_fallback_relays_decoy),
        ("F7", t2_f07_09_own_cert_fallback_wait_for_eof_strict_h2_and_h1_zero_uk_bytes),
        ("F7", t2_f07_10_own_cert_distinct_keypair_same_ca_pinned_relays_v3_socks5),
        ("F7", t2_f07_11_own_cert_rejects_same_spki_different_der_on_startup_and_sighup),
        ("F7", t2_f07_12_own_cert_startup_unknown_holds_503_and_blocks_admission_until_verified),
        ("F7", t2_f07_13_own_cert_live_spki_conflict_sighup_and_reprobe_revokes_readyz_and_admission),
        ("F7", t2_f07_14_own_cert_true_conflict_and_unknown_zero_byte_leak),
        ("F7", t2_f07_15_own_cert_forged_fallbacks_yield_unknown_503_zero_forward),
        ("F7", t2_f07_16_own_cert_canonical_rsa_ecdsa_conflicts_and_config_checks),
        ("F7", t2_f07_17_own_cert_sni_gate_and_verified_endpoints_lock),
        ("F7", t2_f07_18_own_cert_intra_gen_latch_ttl_expiry_and_streaming_sighup_conflict),
        ("F7", t2_f07_19_own_cert_quarantined_prior_uk_key_and_overlapping_pin_recovery),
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
