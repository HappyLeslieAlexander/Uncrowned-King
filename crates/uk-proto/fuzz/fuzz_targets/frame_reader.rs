#![no_main]

//! Fuzzes incremental frame reading through `FrameReader` and standalone `read_frame`.
//!
//! The input is fed in adversarially sized chunks (chunk boundaries are
//! derived from the input bytes themselves, so the fuzzer explores split
//! points). Three properties are checked:
//!
//! 1. Neither `FrameReader::read_frame` nor standalone `uk_proto::read_frame`
//!    (the pre-auth / handshake reader) ever panics, however the input is split.
//! 2. Both chunked async readers produce the exact same frame sequence as
//!    one-shot `Frame::decode` over the whole input (differential check).
//! 3. Both chunked async readers terminate with `FrameIoError::Closed` iff no
//!    trailing bytes remain after the decoded frames, and `FrameIoError::Protocol(_)`
//!    otherwise.

use std::io;
use std::pin::Pin;
use std::sync::LazyLock;
use std::task::{Context, Poll};

use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, ReadBuf};
use uk_proto::{read_frame, Frame, FrameIoError, FrameLimits, FrameReader};

/// In-memory reader that yields its input in chunks. The next chunk size is
/// derived from the byte at the current position (`1 + (byte % 32)`), so the
/// fuzzer controls split points by mutating content bytes. Deterministic for
/// a given input; never yields empty chunks while data remains.
struct ChunkReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl AsyncRead for ChunkReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.data.len() {
            // End of input: report EOF.
            return Poll::Ready(Ok(()));
        }
        let chunk = 1 + (self.data[self.pos] as usize % 32);
        let end = (self.pos + chunk)
            .min(self.data.len())
            .min(self.pos + buf.remaining());
        let n = end - self.pos;
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("fuzz tokio runtime builds")
});

fuzz_target!(|data: &[u8]| {
    let limits = FrameLimits {
        max_frame_size: 65_536,
    };

    // Incrementally decode through chunked `FrameReader` and standalone `read_frame`.
    let mut chunked_frames = Vec::new();
    let mut standalone_frames = Vec::new();
    let (chunked_end, standalone_end) = RUNTIME.block_on(async {
        let reader = ChunkReader { data, pos: 0 };
        let mut frame_reader = FrameReader::new(reader, limits);
        // Stop on closed, truncated, or decode errors: calling read_frame
        // again after a decode error would return the same error forever
        // since the buffer is untouched.
        let chunked_end = loop {
            match frame_reader.read_frame().await {
                Ok(frame) => chunked_frames.push(frame),
                Err(err) => break err,
            }
        };

        let mut standalone_reader = ChunkReader { data, pos: 0 };
        let standalone_end = loop {
            match read_frame(&mut standalone_reader, limits).await {
                Ok(frame) => standalone_frames.push(frame),
                Err(err) => break err,
            }
        };

        (chunked_end, standalone_end)
    });

    // One-shot decode of the same bytes for comparison.
    let mut oneshot_frames = Vec::new();
    let mut rest = data;
    while let Ok(frame) = Frame::decode(&mut rest, limits) {
        oneshot_frames.push(frame);
    }

    assert_eq!(chunked_frames, oneshot_frames);
    assert_eq!(standalone_frames, oneshot_frames);
    if rest.is_empty() {
        assert!(matches!(chunked_end, FrameIoError::Closed));
        assert!(matches!(standalone_end, FrameIoError::Closed));
    } else {
        assert!(matches!(chunked_end, FrameIoError::Protocol(_)));
        assert!(matches!(standalone_end, FrameIoError::Protocol(_)));
    }
});
