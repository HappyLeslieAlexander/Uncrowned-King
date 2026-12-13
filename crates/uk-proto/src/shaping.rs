//! Flow-start TLS-in-TLS traffic shaping helpers (`PADDING` + chunk splitting).
//!
//! During the opening phase of a relayed TCP flow (where an inner TLS 1.3
//! `ClientHello` / `ServerHello` + `Certificate` exchange typically occurs),
//! [`FlowShapingState`] splits chunks larger than 600 bytes into 2–3 randomized
//! segments and pairs each with a random `FrameType::Padding` (`0x07`) frame.
//! Once 6 frames or 16 KiB have been sent on the flow, shaping disengages for
//! zero steady-state throughput overhead.

use bytes::{Bytes, BytesMut};

use crate::{Frame, FrameHeader, FrameType, MAX_FRAME_PAYLOAD_SIZE, ProtocolError, ProtocolResult};

/// Maximum TLS 1.3 record plaintext budget (`uk_stealth::MAX_PLAINTEXT_LEN`).
const STEALTH_MAX_PLAINTEXT_LEN: usize = 16_384;

/// Maximum number of `TCP_DATA` frames shaped per flow.
pub const FLOW_SHAPING_MAX_FRAMES: u8 = 6;

/// Maximum cumulative `TCP_DATA` payload bytes shaped per flow (16 KiB).
pub const FLOW_SHAPING_MAX_BYTES: usize = 16 * 1024;

/// Payload threshold above which an opening `TCP_DATA` chunk is split into
/// 2–3 randomized slices.
pub const FLOW_SHAPING_SPLIT_THRESHOLD: usize = 600;

/// Minimum random padding frame payload length in bytes.
pub const FLOW_SHAPING_MIN_PAD_BYTES: usize = 64;

/// Maximum random padding frame payload length in bytes.
pub const FLOW_SHAPING_MAX_PAD_BYTES: usize = 512;

/// Builds a connection-scoped (`id = 0`) [`FrameType::Padding`] frame filled
/// with pseudo-random bytes of length in `[min_len, max_len]` (inclusive).
///
/// Rejects sampled lengths exceeding [`MAX_FRAME_PAYLOAD_SIZE`] before
/// allocating buffer capacity.
pub fn random_padding_frame(
    min_len: usize,
    max_len: usize,
    mut next_u64: impl FnMut() -> u64,
) -> ProtocolResult<Frame> {
    let lo = min_len.min(max_len);
    let hi = min_len.max(max_len);
    let span = hi - lo;
    let len = if span == 0 {
        lo
    } else {
        // Compute modulo in `u128` so `span == usize::MAX` (`lo == 0`,
        // `hi == usize::MAX`) cannot overflow `span + 1` or divide by zero.
        let modulus = (span as u128) + 1;
        let offset = (u128::from(next_u64()) % modulus) as usize;
        lo + offset
    };
    let length = u64::try_from(len).map_err(|_| ProtocolError::OversizedFrame {
        length: u64::MAX,
        limit: MAX_FRAME_PAYLOAD_SIZE,
    })?;
    if length > MAX_FRAME_PAYLOAD_SIZE {
        return Err(ProtocolError::OversizedFrame {
            length,
            limit: MAX_FRAME_PAYLOAD_SIZE,
        });
    }
    let mut buf = BytesMut::with_capacity(len);
    while buf.len() < len {
        let word = next_u64().to_le_bytes();
        let take = (len - buf.len()).min(word.len());
        buf.extend_from_slice(&word[..take]);
    }
    Frame::new(FrameType::Padding, 0, 0, buf.freeze())
}

/// Per-TCP-flow traffic-shaping state.
#[derive(Debug, Clone, Copy)]
pub struct FlowShapingState {
    enabled: bool,
    frames_shaped: u8,
    bytes_shaped: usize,
}

impl FlowShapingState {
    /// Creates a new per-flow shaping state (`enabled = true` on v3 sessions
    /// where `SupportsPadding` is negotiated).
    pub const fn new(enabled: bool) -> Self {
        Self {
            enabled,
            frames_shaped: 0,
            bytes_shaped: 0,
        }
    }

    /// Returns `true` while the flow is still within its opening shaping budget.
    pub const fn is_active(&self) -> bool {
        self.enabled
            && self.frames_shaped < FLOW_SHAPING_MAX_FRAMES
            && self.bytes_shaped < FLOW_SHAPING_MAX_BYTES
    }

    /// Shapes one outbound `TCP_DATA` payload into one or more frame batches.
    ///
    /// Each inner `Vec<Frame>` should be sent in a single coalesced
    /// [`crate::write_frames`] call so each `TCP_DATA` slice and its paired
    /// `PADDING` frame share one outer TLS record.
    pub fn shape_tcp_data(
        &mut self,
        flow_id: u64,
        payload: Bytes,
        max_frame_size: usize,
        mut next_u64: impl FnMut() -> u64,
    ) -> ProtocolResult<Vec<Vec<Frame>>> {
        if !self.is_active() || payload.is_empty() {
            return Ok(vec![vec![Frame::new(
                FrameType::TcpData,
                0,
                flow_id,
                payload,
            )?]]);
        }

        let slices = split_payload(payload, &mut next_u64);
        let pad_cap = FLOW_SHAPING_MAX_PAD_BYTES.min(max_frame_size);
        let pad_min = FLOW_SHAPING_MIN_PAD_BYTES.min(pad_cap);
        let mut batches = Vec::with_capacity(slices.len());

        for slice in slices {
            let slice_len = slice.len();
            let data_frame = Frame::new(FrameType::TcpData, 0, flow_id, slice)?;
            let slice_budget = slice_len.saturating_add(FrameHeader::MAX_ENCODED_LEN);
            let max_pad_budget = STEALTH_MAX_PLAINTEXT_LEN.saturating_sub(slice_budget);
            // Padding frame has id = 0 (1-byte varint), so its header is 6B for
            // pad_len <= 63 and 7B for 64 <= pad_len <= 512.
            let max_pad_for_tls = if max_pad_budget >= 64 + 7 {
                max_pad_budget - 7
            } else if max_pad_budget > 6 {
                (max_pad_budget - 6).min(63)
            } else {
                0
            };
            let slice_pad_cap = pad_cap.min(max_pad_for_tls);
            let slice_pad_min = pad_min.min(slice_pad_cap);
            if self.is_active() {
                self.frames_shaped = self.frames_shaped.saturating_add(1);
                self.bytes_shaped = self.bytes_shaped.saturating_add(slice_len);
                if slice_pad_cap > 0 {
                    let pad_frame =
                        random_padding_frame(slice_pad_min, slice_pad_cap, &mut next_u64)?;
                    batches.push(vec![data_frame, pad_frame]);
                } else {
                    batches.push(vec![data_frame]);
                }
            } else {
                batches.push(vec![data_frame]);
            }
        }
        Ok(batches)
    }
}

fn split_payload(payload: Bytes, next_u64: &mut impl FnMut() -> u64) -> Vec<Bytes> {
    let len = payload.len();
    if len <= FLOW_SHAPING_SPLIT_THRESHOLD {
        return vec![payload];
    }
    let min_piece = 128_usize;
    let want_three = (next_u64() & 1) == 1 && len >= min_piece * 3 + 64;
    if want_three {
        let max_first = len - min_piece * 2;
        let first = min_piece + (next_u64() as usize % (max_first - min_piece + 1));
        let rem = len - first;
        let max_second = rem - min_piece;
        let second = min_piece + (next_u64() as usize % (max_second - min_piece + 1));
        vec![
            payload.slice(0..first),
            payload.slice(first..first + second),
            payload.slice(first + second..len),
        ]
    } else {
        let max_first = len - min_piece;
        let first = min_piece + (next_u64() as usize % (max_first - min_piece + 1));
        vec![payload.slice(0..first), payload.slice(first..len)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_rng(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    #[test]
    fn splits_large_initial_chunks_and_disengages_after_budget() {
        let mut rng = deterministic_rng(0xdead_beef_cafe_babe);
        let mut shaper = FlowShapingState::new(true);

        // Large opening chunk (simulating inner TLS ClientHello ~1400B) splits into 2-3 batches with padding.
        let original = Bytes::from(vec![0xab_u8; 1400]);
        let batches = shaper
            .shape_tcp_data(1, original.clone(), 65_536, &mut rng)
            .unwrap();
        assert!((2..=3).contains(&batches.len()));

        let mut reassembled = Vec::new();
        for batch in &batches {
            assert_eq!(batch.len(), 2);
            assert_eq!(batch[0].header.frame_type, FrameType::TcpData);
            assert_eq!(batch[1].header.frame_type, FrameType::Padding);
            assert!(
                (FLOW_SHAPING_MIN_PAD_BYTES..=FLOW_SHAPING_MAX_PAD_BYTES)
                    .contains(&batch[1].payload.len())
            );
            reassembled.extend_from_slice(&batch[0].payload);
        }
        assert_eq!(reassembled, original.as_ref());

        // Push past the 6-frame / 16 KiB budget; shaping must turn off completely.
        for _ in 0..8 {
            let _ = shaper
                .shape_tcp_data(1, Bytes::from_static(b"small"), 65_536, &mut rng)
                .unwrap();
        }
        assert!(!shaper.is_active());
        let after = shaper
            .shape_tcp_data(1, Bytes::from(vec![0xcd_u8; 2000]), 65_536, &mut rng)
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].len(), 1);
        assert_eq!(after[0][0].payload.len(), 2000);
    }

    #[test]
    fn disabled_shaper_passes_through_unmodified() {
        let mut rng = deterministic_rng(1);
        let mut shaper = FlowShapingState::new(false);
        let batches = shaper
            .shape_tcp_data(3, Bytes::from(vec![1_u8; 1500]), 65_536, &mut rng)
            .unwrap();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 1);
        assert_eq!(batches[0][0].payload.len(), 1500);
    }

    #[test]
    fn flow_shaping_empty_payload_threshold_and_budget_edges() {
        let mut rng = deterministic_rng(0x1234_5678_9abc_def0);
        let mut shaper = FlowShapingState::new(true);

        // 1. Empty payload passes through unmodified without consuming budget.
        let empty = shaper
            .shape_tcp_data(1, Bytes::new(), 65_536, &mut rng)
            .unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].len(), 1);
        assert!(empty[0][0].payload.is_empty());
        assert!(shaper.is_active());
        assert_eq!(shaper.frames_shaped, 0);
        assert_eq!(shaper.bytes_shaped, 0);

        // 2. Exact FLOW_SHAPING_SPLIT_THRESHOLD (600B) is not split; 601B splits.
        let exact_600 = shaper
            .shape_tcp_data(
                1,
                Bytes::from(vec![0x11_u8; FLOW_SHAPING_SPLIT_THRESHOLD]),
                65_536,
                &mut rng,
            )
            .unwrap();
        assert_eq!(exact_600.len(), 1);
        assert_eq!(exact_600[0].len(), 2);
        assert_eq!(exact_600[0][0].payload.len(), FLOW_SHAPING_SPLIT_THRESHOLD);
        assert_eq!(exact_600[0][1].header.frame_type, FrameType::Padding);

        let over_600 = shaper
            .shape_tcp_data(
                1,
                Bytes::from(vec![0x22_u8; FLOW_SHAPING_SPLIT_THRESHOLD + 1]),
                65_536,
                &mut rng,
            )
            .unwrap();
        assert!((2..=3).contains(&over_600.len()));
        assert_eq!(
            over_600.iter().map(|b| b[0].payload.len()).sum::<usize>(),
            FLOW_SHAPING_SPLIT_THRESHOLD + 1
        );

        // 3. FLOW_SHAPING_MAX_BYTES (16 KiB) disengages shaping in < 6 frames.
        let mut byte_cap_shaper = FlowShapingState::new(true);
        let _ = byte_cap_shaper
            .shape_tcp_data(2, Bytes::from(vec![0x33_u8; 500]), 65_536, &mut rng)
            .unwrap();
        assert!(byte_cap_shaper.is_active());
        let big_batches = byte_cap_shaper
            .shape_tcp_data(
                2,
                Bytes::from(vec![0x44_u8; FLOW_SHAPING_MAX_BYTES]),
                65_536,
                &mut rng,
            )
            .unwrap();
        assert!(!byte_cap_shaper.is_active());
        assert!(byte_cap_shaper.frames_shaped < FLOW_SHAPING_MAX_FRAMES);
        assert!(byte_cap_shaper.bytes_shaped >= FLOW_SHAPING_MAX_BYTES);
        assert_eq!(
            big_batches
                .iter()
                .map(|b| b[0].payload.len())
                .sum::<usize>(),
            FLOW_SHAPING_MAX_BYTES
        );

        // 4. Mid-split frame-6 budget exhaustion pads slice 0 (frame 6) and omits padding on remainder.
        let mut frame6_shaper = FlowShapingState::new(true);
        for _ in 0..(FLOW_SHAPING_MAX_FRAMES - 1) {
            let b = frame6_shaper
                .shape_tcp_data(3, Bytes::from_static(b"hi"), 65_536, &mut rng)
                .unwrap();
            assert_eq!(b.len(), 1);
            assert_eq!(b[0].len(), 2);
        }
        assert!(frame6_shaper.is_active());
        let mid_split = frame6_shaper
            .shape_tcp_data(3, Bytes::from(vec![0x55_u8; 1400]), 65_536, &mut rng)
            .unwrap();
        assert!((2..=3).contains(&mid_split.len()));
        assert_eq!(mid_split[0].len(), 2, "6th frame must include Padding");
        assert_eq!(mid_split[0][1].header.frame_type, FrameType::Padding);
        for rem_batch in &mid_split[1..] {
            assert_eq!(
                rem_batch.len(),
                1,
                "slices after frame-6 exhaustion must not emit Padding"
            );
            assert_eq!(rem_batch[0].header.frame_type, FrameType::TcpData);
        }
        assert!(!frame6_shaper.is_active());

        // 5. Small max_frame_size clamping (< 64 and 0).
        let mut small_max = FlowShapingState::new(true);
        let clamped = small_max
            .shape_tcp_data(4, Bytes::from_static(b"abc"), 32, &mut rng)
            .unwrap();
        assert_eq!(clamped[0].len(), 2);
        assert_eq!(clamped[0][1].payload.len(), 32);

        let mut zero_max = FlowShapingState::new(true);
        let unpadded = zero_max
            .shape_tcp_data(4, Bytes::from_static(b"abc"), 0, &mut rng)
            .unwrap();
        assert_eq!(unpadded.len(), 1);
        assert_eq!(unpadded[0].len(), 1);
        assert_eq!(zero_max.frames_shaped, 1);
        assert_eq!(zero_max.bytes_shaped, 3);
    }

    #[test]
    fn shape_tcp_data_disengages_when_oversized_slices_have_zero_pad_headroom() {
        let mut rng = deterministic_rng(0x55aa_1234_5678_9abc);
        let mut shaper = FlowShapingState::new(true);
        // 48 KiB payload splits into pieces whose length exceeds the single-record
        // padding headroom (`slice_pad_cap == 0`). Shaping must still account for
        // those frames/bytes and disengage once the 16 KiB / 6-frame cap is met.
        let bulk = Bytes::from(vec![0x77_u8; 48 * 1024]);
        let first = shaper
            .shape_tcp_data(1, bulk.clone(), 65_536, &mut rng)
            .unwrap();
        assert!((2..=3).contains(&first.len()));
        assert!(
            !shaper.is_active(),
            "shaper must disengage after sending 48 KiB even when slices have zero pad headroom"
        );
        assert!(shaper.bytes_shaped >= FLOW_SHAPING_MAX_BYTES);

        // Subsequent bulk chunks must pass through unsplit with zero steady-state overhead.
        let second = shaper.shape_tcp_data(1, bulk, 65_536, &mut rng).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].len(), 1);
        assert_eq!(second[0][0].payload.len(), 48 * 1024);
    }

    #[test]
    fn random_padding_frame_handles_full_usize_span_without_overflow() {
        // Previously `span + 1` overflowed (debug) or divided by zero (release)
        // when `min_len = 0` and `max_len = usize::MAX`.
        let frame = random_padding_frame(0, usize::MAX, || 16).unwrap();
        assert_eq!(frame.header.frame_type, FrameType::Padding);
        assert_eq!(frame.header.id, 0);
        assert_eq!(frame.payload.len(), 16);
    }

    #[test]
    fn random_padding_frame_rejects_oversized_length_before_allocating() {
        // Sampled length just above MAX_FRAME_PAYLOAD_SIZE (16 MiB) must fail
        // closed before `BytesMut::with_capacity(len)` is called.
        let over = MAX_FRAME_PAYLOAD_SIZE + 1;
        assert_eq!(
            random_padding_frame(0, usize::MAX, || over),
            Err(ProtocolError::OversizedFrame {
                length: over,
                limit: MAX_FRAME_PAYLOAD_SIZE,
            })
        );

        // Full u64::MAX RNG output under `max_len = usize::MAX` must never OOM.
        let expected_huge = u64::try_from(usize::MAX).unwrap_or(u64::MAX);
        assert_eq!(
            random_padding_frame(0, usize::MAX, || u64::MAX),
            Err(ProtocolError::OversizedFrame {
                length: expected_huge,
                limit: MAX_FRAME_PAYLOAD_SIZE,
            })
        );

        // Lower bound already above MAX_FRAME_PAYLOAD_SIZE must fail before allocation.
        let over_usize = usize::try_from(over).unwrap();
        assert_eq!(
            random_padding_frame(over_usize, usize::MAX, || 0),
            Err(ProtocolError::OversizedFrame {
                length: over,
                limit: MAX_FRAME_PAYLOAD_SIZE,
            })
        );
    }

    #[test]
    fn shape_tcp_data_16364_byte_payload_fits_single_tls_record_per_batch() {
        for seed in [1_u64, 7, 42, 0xdead_beef, 0xcafe_babe_1234_5678] {
            let mut rng = deterministic_rng(seed);
            let mut shaper = FlowShapingState::new(true);
            let payload = Bytes::from(vec![0x7a_u8; 16_364]);
            let batches = shaper.shape_tcp_data(1, payload, 65_536, &mut rng).unwrap();
            assert!((2..=3).contains(&batches.len()));
            for batch in &batches {
                assert_eq!(batch.len(), 2, "seed {seed}: expected padded batch");
                let data_len = batch[0].payload.len();
                let pad_len = batch[1].payload.len();
                assert!(
                    (data_len + FrameHeader::MAX_ENCODED_LEN) + (pad_len + 6)
                        <= STEALTH_MAX_PLAINTEXT_LEN
                );
                let mut encoded = Vec::new();
                for frame in batch {
                    frame.encode_into(&mut encoded).unwrap();
                }
                assert!(
                    encoded.len() <= STEALTH_MAX_PLAINTEXT_LEN,
                    "seed {seed}: batch encoded len {} > {}",
                    encoded.len(),
                    STEALTH_MAX_PLAINTEXT_LEN
                );
            }
        }

        // Oversized slice (> 16384 - 20 - 6) skips padding cleanly when headroom <= 0.
        let mut rng = deterministic_rng(99);
        let mut big_shaper = FlowShapingState::new(true);
        let oversized = Bytes::from(vec![0x3c_u8; 32_768]);
        let batches = big_shaper
            .shape_tcp_data(1, oversized, 65_536, &mut rng)
            .unwrap();
        for batch in &batches {
            if batch[0].payload.len() + FrameHeader::MAX_ENCODED_LEN + 6
                >= STEALTH_MAX_PLAINTEXT_LEN
            {
                assert_eq!(batch.len(), 1, "slice with zero headroom must skip Padding");
            }
        }
    }
}
