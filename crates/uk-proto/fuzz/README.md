# Uncrowned King parser fuzz targets

These libFuzzer targets cover the strict parsers required by the protocol test
plan (whitepaper §20). They form their own cargo workspace and are excluded
from the main workspace, so they never affect the stable CI build.

Requirements: a nightly toolchain and [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cargo install cargo-fuzz
```

Run a target (from this directory or with `--fuzz-dir`):

```sh
cargo +nightly fuzz run frame_header
cargo +nightly fuzz run target_decoder
cargo +nightly fuzz run auth_payload
cargo +nightly fuzz run tcp_state
cargo +nightly fuzz run udp_state
```

| Target | Parser under test |
| --- | --- |
| `frame_header` | `FrameHeader::decode` and `Frame::decode` |
| `target_decoder` | `Target::decode` |
| `auth_payload` | `AuthChallenge::decode`, `AuthResponse::decode`, `AuthResponseV3::decode`, and `AuthAck::decode` |
| `tcp_state` | `TcpOpen::decode` / `TcpClose::decode` (TCP flow state inputs) |
| `udp_state` | `UdpOpen::decode` / `UdpClose::decode` (UDP flow state inputs) |
| `datagram_decode` | `uk_proto::datagram::decode` |
| `settings_decode` | `Settings::decode`, `negotiated_v1_0`, and `negotiated_v3_0` |
| `error_payload_decode` | `ErrorPayload::decode` |
| `frame_reader` | `FrameReader::read_frame` and standalone `uk_proto::read_frame` streaming incremental decoding |
| `auth_verify` | v1 & v3 authentication verification, `AuthAck` mutual verification, and `ReplayCache` |
| `stealth_client_hello` | Stealth TLS 1.3 `ClientHello`/SNI pre-read, X.509/DER validators, `AuthPayload`/`ShortId`, `HandshakeIo::read_record`, and `connect_stealth_tls` (including multi-round HRR `ClientHello2` -> `ServerHello2` -> encrypted flight) |
| `redact` | `redact_toml_error_message` and `format_redacted_toml_error` allowlist redaction |
| `observability` | `uk_proto::observability` HTTP probe parser/dispatcher and `uk_proto::endpoint` bind validators |
| `shaping` | `FlowShapingState::shape_tcp_data` and `random_padding_frame` |
| `udp_datagram` | RFC 1928 SOCKS5 UDP datagram header/endpoint decoder (`uk_client::fuzz_decode_socks5_udp_datagram`) |
| `policy_toml` | `Cidr::from_str`, `PolicySet::from_toml`, and pre/post-resolve evaluation invariants |

Each target asserts the invariant that strict parsing of arbitrary bytes never
panics: it may only return a decode error or a well-formed value.
