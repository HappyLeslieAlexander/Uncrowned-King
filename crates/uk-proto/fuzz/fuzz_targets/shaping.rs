#![no_main]

//! Fuzzes `uk_proto::shaping::{FlowShapingState, random_padding_frame}`.
//!
//! Asserts:
//! 1. `FlowShapingState::shape_tcp_data` never panics and preserves exact
//!    payload bytes across all shaped batches.
//! 2. Every emitted `Padding` frame has `id == 0`, `flags == 0`, and length
//!    bounded by `min(max_frame_size, FLOW_SHAPING_MAX_PAD_BYTES)`.
//! 3. Every `[TcpData, Padding]` batch fits within the 16,384-byte TLS 1.3
//!    plaintext record budget.

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use uk_proto::{
    random_padding_frame, FlowShapingState, FrameType, ProtocolError, FLOW_SHAPING_MAX_PAD_BYTES,
    MAX_FRAME_PAYLOAD_SIZE,
};

const STEALTH_MAX_PLAINTEXT_LEN: usize = 16_384;
const MAX_FUZZ_PAYLOAD_LEN: usize = 32_768;

fn next_xorshift(state: &mut u64) -> u64 {
    if *state == 0 {
        *state = 0x9e37_79b9_7f4a_7c15;
    }
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }

    let enabled = (data[0] & 1) == 1;
    let mut seed = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    let mut rng = move || next_xorshift(&mut seed);

    let mut shaper = FlowShapingState::new(enabled);
    let mut cursor = &data[8..];

    // Drive up to 16 shaping calls per input to exercise opening budget,
    // mid-split exhaustion, zero headroom, and steady-state passthrough.
    for _ in 0..16 {
        if cursor.len() < 4 {
            break;
        }
        let flow_id = u64::from(cursor[0]) + 1;
        let max_frame_size = match cursor[1] % 5 {
            0 => 0,
            1 => 32,
            2 => 512,
            3 => 16_364,
            _ => 65_536,
        };
        let requested_len =
            (u16::from_le_bytes([cursor[2], cursor[3]]) as usize).min(MAX_FUZZ_PAYLOAD_LEN);
        cursor = &cursor[4..];

        let take = requested_len.min(cursor.len());
        let payload = Bytes::copy_from_slice(&cursor[..take]);
        cursor = &cursor[take..];

        if let Ok(batches) =
            shaper.shape_tcp_data(flow_id, payload.clone(), max_frame_size, &mut rng)
        {
            let mut reassembled = Vec::with_capacity(payload.len());
            for batch in &batches {
                assert!((1..=2).contains(&batch.len()));
                assert_eq!(batch[0].header.frame_type, FrameType::TcpData);
                assert_eq!(batch[0].header.id, flow_id);
                reassembled.extend_from_slice(&batch[0].payload);

                if let Some(pad) = batch.get(1) {
                    assert_eq!(pad.header.frame_type, FrameType::Padding);
                    assert_eq!(pad.header.id, 0);
                    assert_eq!(pad.header.flags, 0);
                    assert!(pad.payload.len() <= max_frame_size.min(FLOW_SHAPING_MAX_PAD_BYTES));

                    let mut encoded = Vec::new();
                    for frame in batch {
                        frame
                            .encode_into(&mut encoded)
                            .expect("shaped frame encodes");
                    }
                    assert!(encoded.len() <= STEALTH_MAX_PLAINTEXT_LEN);
                }
            }
            assert_eq!(reassembled, payload.as_ref());
        }
    }

    // Exercise `random_padding_frame` bounds (including reversed min/max, full usize span,
    // and pre-allocation rejection above `MAX_FRAME_PAYLOAD_SIZE`).
    let min_len = usize::from(data[0]) * 16;
    let max_len = usize::from(data[1]) * 16;
    let _ = random_padding_frame(min_len, max_len, &mut rng);
    let full_span = random_padding_frame(0, usize::MAX, || u64::from(data[2])).expect("valid pad");
    assert_eq!(full_span.header.frame_type, FrameType::Padding);
    assert_eq!(full_span.payload.len(), usize::from(data[2]));
    let oversized_len = MAX_FRAME_PAYLOAD_SIZE + 1 + u64::from(data[3]);
    assert_eq!(
        random_padding_frame(0, usize::MAX, || oversized_len),
        Err(ProtocolError::OversizedFrame {
            length: oversized_len,
            limit: MAX_FRAME_PAYLOAD_SIZE,
        })
    );
});
