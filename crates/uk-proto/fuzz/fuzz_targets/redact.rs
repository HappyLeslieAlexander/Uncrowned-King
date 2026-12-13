#![no_main]

//! Fuzzes `uk_proto::redact::{redact_toml_error_message, format_redacted_toml_error}`.
//!
//! Asserts two properties over arbitrary bytes:
//! 1. Redaction and line/column offset mapping never panic on malformed UTF-8
//!    boundaries, out-of-range spans, or adversarial escape sequences.
//! 2. A secret canary injected into user-controlled serde/toml_edit error shapes
//!    (`string "..."`, `unknown field`, `duplicate key`, `dotted key`, etc.)
//!    never leaks into the redacted output.

use libfuzzer_sys::fuzz_target;
use uk_proto::{format_redacted_toml_error, redact_toml_error_message};

const CANARY: &str = "UK_FUZZ_SECRET_CANARY_9F2A";

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = redact_toml_error_message(&text);

    // Exercise `format_redacted_toml_error` with arbitrary spans (including
    // out-of-range, inverted, and mid-codepoint byte offsets).
    if data.len() >= 4 {
        let start = u16::from_le_bytes([data[0], data[1]]) as usize;
        let end = u16::from_le_bytes([data[2], data[3]]) as usize;
        let body = &text[floor_char_boundary(&text, 4)..];
        let mid = floor_char_boundary(body, body.len() / 2);
        let (input, msg) = body.split_at(mid);
        let _ = format_redacted_toml_error("invalid config", input, Some(start..end), msg);
        let _ = format_redacted_toml_error("", input, None, msg);
    }

    // Security invariant: mutating user-controlled string/key slots carrying a
    // secret canary must never leak `CANARY` past the allowlist redactor.
    let escaped = format!("{CANARY}{text}");
    let crafted_cases = [
        format!("invalid type: string {:?}, expected a string", escaped),
        format!("invalid value: string {:?}, expected u16", escaped),
        format!("unknown field `{escaped}`, expected `listen`"),
        format!("unknown variant `{escaped}`, expected `reality`"),
        format!("duplicate key `{escaped}` in table `credentials`"),
        format!("duplicate field `{escaped}`"),
        format!("unexpected keys in table: {escaped}, available keys: listen"),
        format!("dotted key `{escaped}` attempted to extend non-table type (string)"),
        format!("missing field `{escaped}`"),
        format!("unexpected token `{escaped}`"),
    ];
    for raw in &crafted_cases {
        let out = redact_toml_error_message(raw);
        assert!(
            !out.contains(CANARY),
            "canary leaked from raw={raw:?} into out={out:?}"
        );
    }

    let raw_toml_line = format!("secret = \"{CANARY}{text}\"\n");
    let formatted = format_redacted_toml_error(
        "invalid server config",
        &raw_toml_line,
        Some(10..raw_toml_line.len()),
        &crafted_cases[0],
    );
    assert!(
        !formatted.contains(CANARY),
        "canary leaked in formatted output: {formatted:?}"
    );
});
