#![no_main]

//! Fuzzes the RFC 1928 SOCKS5 UDP datagram header/endpoint decoder
//! (`uk_client::fuzz_decode_socks5_udp_datagram`).
//!
//! Asserts:
//! 1. Arbitrary, truncated, oversized, or non-UTF-8 UDP packets never panic.
//! 2. Packets shorter than the 4-byte header, with non-zero `RSV`, non-zero
//!    `FRAG`, or unsupported `ATYP` (`∉ {0x01, 0x03, 0x04}`) are always rejected.

use libfuzzer_sys::fuzz_target;
use uk_client::fuzz_decode_socks5_udp_datagram;

fuzz_target!(|data: &[u8]| {
    let result = fuzz_decode_socks5_udp_datagram(data);

    if data.len() < 4
        || data[0] != 0
        || data[1] != 0
        || data[2] != 0
        || !matches!(data[3], 0x01 | 0x03 | 0x04)
    {
        assert!(
            result.is_err(),
            "malformed SOCKS5 UDP header was unexpectedly accepted: {:?}",
            &data[..data.len().min(16)]
        );
    }
});
