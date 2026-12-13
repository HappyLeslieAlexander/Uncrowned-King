#![no_main]

//! Fuzzes `uk_proto::observability` HTTP probe parsing/dispatch and
//! `uk_proto::endpoint` bind validators.
//!
//! Asserts:
//! 1. Request-line parsing, chunked header reading, probe handling, and bind
//!    validation never panic on arbitrary bytes.
//! 2. `read_request_head` never accepts headers larger than `MAX_REQUEST_HEAD_BYTES`.
//! 3. `405 Method Not Allowed` responses always include `Allow: GET, HEAD`
//!    (RFC 9110 §15.5.6) and responses to valid `HEAD` requests never carry a
//!    response body (RFC 9110 §9.3.2).

use std::io;
use std::pin::Pin;
use std::sync::LazyLock;
use std::task::{Context, Poll};

use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uk_proto::{
    observability::{
        parse_request_line, read_request_head, serve_probe_connection, MAX_REQUEST_HEAD_BYTES,
    },
    validate_host_port_endpoint, validate_observability_bind,
};

struct ChunkedProbeStream<'a> {
    input: &'a [u8],
    pos: usize,
    written: Vec<u8>,
}

impl<'a> ChunkedProbeStream<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            written: Vec::new(),
        }
    }
}

impl AsyncRead for ChunkedProbeStream<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos >= self.input.len() {
            return Poll::Ready(Ok(()));
        }
        let chunk = 1 + (self.input[self.pos] as usize % 48);
        let end = (self.pos + chunk)
            .min(self.input.len())
            .min(self.pos + buf.remaining());
        let n = end - self.pos;
        buf.put_slice(&self.input[self.pos..self.pos + n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ChunkedProbeStream<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("fuzz tokio runtime builds")
});

fuzz_target!(|data: &[u8]| {
    let parsed_head = parse_request_line(data);
    let is_head_request = matches!(parsed_head, Some(("HEAD", _, _)));

    RUNTIME.block_on(async {
        let mut head_stream = ChunkedProbeStream::new(data);
        if let Ok(head) = read_request_head(&mut head_stream).await {
            assert!(head.len() <= MAX_REQUEST_HEAD_BYTES);
        }

        for ready in [false, true] {
            let mut probe_stream = ChunkedProbeStream::new(data);
            if serve_probe_connection(
                &mut probe_stream,
                || ready,
                || {
                    "# HELP fuzz_metric A fuzz metric\n# TYPE fuzz_metric gauge\nfuzz_metric 1\n"
                        .to_owned()
                },
            )
            .await
            .is_ok()
            {
                let response = String::from_utf8_lossy(&probe_stream.written);
                if response.starts_with("HTTP/1.1 405 ") {
                    assert!(
                        response.contains("\r\nAllow: GET, HEAD\r\n"),
                        "405 missing Allow header: {response:?}"
                    );
                }
                if is_head_request && !response.is_empty() {
                    assert!(
                        response.ends_with("\r\n\r\n"),
                        "HEAD response carried unexpected body: {response:?}"
                    );
                }
                if matches!(
                    parsed_head,
                    Some(("GET" | "HEAD", raw_path, "HTTP/1.0" | "HTTP/1.1"))
                        if raw_path.split('?').next() == Some("/readyz")
                ) {
                    let expected_prefix = if ready {
                        "HTTP/1.1 200 OK\r\n"
                    } else {
                        "HTTP/1.1 503 Service Unavailable\r\n"
                    };
                    assert!(
                        response.starts_with(expected_prefix),
                        "ready={ready} /readyz returned unexpected status: {response:?}"
                    );
                }
            }
        }
    });

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_host_port_endpoint("fuzz", text);
        let _ = validate_observability_bind("fuzz", text);
    }
});
