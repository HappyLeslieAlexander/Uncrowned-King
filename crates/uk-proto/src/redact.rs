//! Strict, allowlist-based redaction for TOML / `serde` parse error messages.
//!
//! Configuration files carry plaintext credentials (`secret`,
//! `socks_auth.password`, `stealth.short_id`, private key paths). Default
//! `toml::de::Error::to_string()` formatting echoes the offending raw source
//! line and `serde` / `toml_edit` error messages embed offending string,
//! numeric, or key literals directly. These pure-`std` helpers format errors
//! with only location metadata (1-based line and column) plus an allowlisted
//! structural summary, failing closed to a generic redacted message for any
//! unrecognized error text.

use std::ops::Range;

/// Formats a TOML parse error with optional caller context, 1-based
/// line/column location computed from `input` and `span`, and a strictly
/// redacted structural summary derived from `message`.
///
/// Never echoes any raw source line from `input` or any user-supplied literal
/// from `message`.
///
/// If `context` is non-empty (e.g. `"invalid server config /etc/uk/server.toml"`),
/// it prefixes the formatted diagnostic; if empty, only the location (when
/// `span` is present) and redacted summary are emitted.
pub fn format_redacted_toml_error(
    context: &str,
    input: &str,
    span: Option<Range<usize>>,
    message: &str,
) -> String {
    let summary = redact_toml_error_message(message);
    match (context.is_empty(), span) {
        (false, Some(span)) => {
            let (line, column) = line_and_column_for_offset(input, span.start);
            format!("{context} at line {line}, column {column}: {summary}")
        }
        (false, None) => format!("{context}: {summary}"),
        (true, Some(span)) => {
            let (line, column) = line_and_column_for_offset(input, span.start);
            format!("at line {line}, column {column}: {summary}")
        }
        (true, None) => summary,
    }
}

/// Redacts a `toml::de::Error::message()` string using a strict allowlist.
///
/// Any user-supplied string, numeric, character, key name, or enum variant
/// embedded by `serde` or `toml_edit` is stripped or replaced with a static
/// redacted placeholder. Unrecognized messages fail closed to
/// `"TOML syntax or schema error (details redacted)"`.
pub fn redact_toml_error_message(message: &str) -> String {
    if let Some(field) = message
        .strip_prefix("missing field `")
        .and_then(|rest| rest.strip_suffix('`'))
    {
        if is_safe_schema_field_name(field) {
            return message.to_owned();
        }
        return "missing required field".to_owned();
    }
    if message.starts_with("unknown field ") {
        return "unknown field (redacted)".to_owned();
    }
    if message.starts_with("unknown variant ") {
        return "unknown variant (redacted)".to_owned();
    }
    if message.starts_with("duplicate key ") {
        return "duplicate key (redacted)".to_owned();
    }
    if message.starts_with("duplicate field ") {
        return "duplicate field (redacted)".to_owned();
    }
    if message.starts_with("unexpected keys in table:") {
        return "unexpected keys in table (redacted)".to_owned();
    }
    if message.starts_with("dotted key ") {
        return "dotted key extends non-table (redacted)".to_owned();
    }
    for prefix in ["invalid type", "invalid value"] {
        if let Some(rest) = message
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix(": "))
        {
            return redact_serde_unexpected_message(prefix, rest);
        }
    }
    if let Some(rest) = message.strip_prefix("invalid length ") {
        return redact_serde_invalid_length_message(rest);
    }
    if is_safe_static_toml_syntax_message(message) {
        return message.to_owned();
    }
    "TOML syntax or schema error (details redacted)".to_owned()
}

fn is_safe_schema_field_name(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 64
        && field
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn redact_serde_unexpected_message(prefix: &str, rest: &str) -> String {
    let Some(after_unexpected) = strip_serde_unexpected_token(rest) else {
        return format!("{prefix} (details redacted)");
    };
    let Some(expected) = after_unexpected.strip_prefix(", expected ") else {
        return format!("{prefix} (details redacted)");
    };
    if is_safe_serde_expected_suffix(expected) {
        format!("{prefix} (value redacted), expected {expected}")
    } else {
        format!("{prefix} (details redacted)")
    }
}

fn redact_serde_invalid_length_message(rest: &str) -> String {
    let Some((len_token, expected)) = rest.split_once(", expected ") else {
        return "invalid length (details redacted)".to_owned();
    };
    if !len_token.is_empty()
        && len_token.bytes().all(|b| b.is_ascii_digit())
        && is_safe_serde_expected_suffix(expected)
    {
        format!("invalid length (redacted), expected {expected}")
    } else {
        "invalid length (details redacted)".to_owned()
    }
}

fn strip_serde_unexpected_token(rest: &str) -> Option<&str> {
    if let Some(after_open) = rest.strip_prefix("string \"") {
        let mut chars = after_open.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '\\' => {
                    // Consume the escaped character so `\"` and `\\` cannot
                    // prematurely terminate the quoted string literal.
                    chars.next()?;
                }
                '"' => return Some(&after_open[idx + 1..]),
                _ => {}
            }
        }
        return None;
    }
    if let Some(after_open) = rest.strip_prefix("integer `") {
        let end = after_open.find('`')?;
        let token = &after_open[..end];
        if !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+'))
        {
            return Some(&after_open[end + 1..]);
        }
        return None;
    }
    if let Some(after_open) = rest.strip_prefix("floating point `") {
        let end = after_open.find('`')?;
        let token = &after_open[..end];
        if !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
        {
            return Some(&after_open[end + 1..]);
        }
        return None;
    }
    if let Some(after_open) = rest.strip_prefix("boolean `") {
        return after_open
            .strip_prefix("true`")
            .or_else(|| after_open.strip_prefix("false`"));
    }
    if let Some(after_open) = rest.strip_prefix("character `") {
        let ch = after_open.chars().next()?;
        return after_open[ch.len_utf8()..].strip_prefix('`');
    }
    for kind in [
        "byte array",
        "unit value",
        "unit variant",
        "unit",
        "Option value",
        "option",
        "newtype struct",
        "newtype variant",
        "tuple variant",
        "struct variant",
        "sequence",
        "map",
        "enum",
    ] {
        if let Some(after) = rest.strip_prefix(kind) {
            return Some(after);
        }
    }
    None
}

fn is_safe_serde_expected_suffix(expected: &str) -> bool {
    !expected.is_empty()
        && expected.len() <= 256
        && !expected.contains(", expected ")
        && expected
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'"' | b'\'' | b'`'))
}

fn is_safe_static_toml_syntax_message(message: &str) -> bool {
    matches!(
        message,
        "invalid basic string"
            | "invalid literal string"
            | "invalid multiline basic string"
            | "invalid multiline literal string"
            | "invalid string"
            | "invalid number"
            | "invalid integer"
            | "invalid float"
            | "invalid datetime"
            | "invalid array"
            | "invalid table header"
            | "invalid inline table"
            | "invalid key"
            | "out of range integral type conversion attempted"
            | "value is out of range"
            | "recursion limit exceeded"
            | "TOML parse error"
    )
}

fn line_and_column_for_offset(input: &str, byte_offset: usize) -> (usize, usize) {
    let clamped = byte_offset.min(input.len());
    let prefix = &input.as_bytes()[..clamped];
    let mut line = 1_usize;
    let mut line_start = 0_usize;
    for (idx, &byte) in prefix.iter().enumerate() {
        if byte == b'\n' {
            line += 1;
            line_start = idx + 1;
        }
    }
    let column = clamped.saturating_sub(line_start) + 1;
    (line, column)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_safe_schema_missing_field_and_redacts_unsafe_ones() {
        assert_eq!(
            redact_toml_error_message("missing field `server_addr`"),
            "missing field `server_addr`"
        );
        assert_eq!(
            redact_toml_error_message("missing field `listen_v2`"),
            "missing field `listen_v2`"
        );
        for unsafe_msg in [
            "missing field ``",
            "missing field `SECRET_UPPER`",
            "missing field `secret with spaces`",
            "missing field `a`b`",
            "missing field `secret\"quote`",
            &format!("missing field `{}`", "a".repeat(65)),
        ] {
            assert_eq!(
                redact_toml_error_message(unsafe_msg),
                "missing required field",
                "failed to redact {unsafe_msg}"
            );
        }
    }

    #[test]
    fn redacts_unknown_duplicate_unexpected_and_dotted_keys() {
        let cases = [
            (
                "unknown field `SUPER_SECRET_KEY`, expected one of `listen`, `credentials`",
                "unknown field (redacted)",
            ),
            (
                "unknown field `SECRET`, expected INJECTED_LEAK`, expected `listen`",
                "unknown field (redacted)",
            ),
            (
                "unknown variant `SECRET_MODE`, expected `reality` or `own_cert`",
                "unknown variant (redacted)",
            ),
            (
                "duplicate key `SUPER_SECRET` in table `credentials`",
                "duplicate key (redacted)",
            ),
            (
                "duplicate field `SUPER_SECRET`",
                "duplicate field (redacted)",
            ),
            (
                "unexpected keys in table: SUPER_SECRET, available keys: listen",
                "unexpected keys in table (redacted)",
            ),
            (
                "dotted key `SUPER_SECRET.nested` attempted to extend non-table type (string)",
                "dotted key extends non-table (redacted)",
            ),
        ];
        for (input, expected) in cases {
            let redacted = redact_toml_error_message(input);
            assert_eq!(redacted, expected, "input: {input}");
            assert!(!redacted.contains("SECRET"));
            assert!(!redacted.contains("INJECTED_LEAK"));
        }
    }

    #[test]
    fn redacts_serde_invalid_type_and_value_across_all_token_kinds() {
        // String literal including escaped quotes and backslashes (attempted injection).
        let msg = r#"invalid type: string "SUPER_SECRET\", expected CRAFTED_LEAK", expected struct SocksAuth"#;
        let out = redact_toml_error_message(msg);
        assert_eq!(
            out,
            "invalid type (value redacted), expected struct SocksAuth"
        );
        assert!(!out.contains("SUPER_SECRET"));
        assert!(!out.contains("CRAFTED_LEAK"));

        // Escaped backslash immediately before closing quote must end string cleanly.
        let msg = r#"invalid type: string "SUPER_SECRET\\", expected u16"#;
        let out = redact_toml_error_message(msg);
        assert_eq!(out, "invalid type (value redacted), expected u16");
        assert!(!out.contains("SUPER_SECRET"));

        // Non-ASCII character after backslash must never panic on UTF-8 boundary.
        let msg = "invalid type: string \"\\é\", expected a string";
        let out = redact_toml_error_message(msg);
        assert_eq!(out, "invalid type (value redacted), expected a string");

        // Unescaped quote injection inside expected suffix is rejected by expected allowlist.
        let msg = r#"invalid type: string "SECRET", expected LEAK", expected u16"#;
        let out = redact_toml_error_message(msg);
        assert_eq!(out, "invalid type (details redacted)");
        assert!(!out.contains("SECRET"));
        assert!(!out.contains("LEAK"));

        // Backtick injection in expected suffix is rejected.
        let msg = "invalid type: integer `123456`, expected `SECRET_LEAK`";
        let out = redact_toml_error_message(msg);
        assert_eq!(out, "invalid type (details redacted)");
        assert!(!out.contains("123456"));
        assert!(!out.contains("SECRET_LEAK"));

        // Repeated `, expected ` injection is rejected.
        let msg = "invalid type: integer `123456`, expected u16, expected SECRET_LEAK";
        let out = redact_toml_error_message(msg);
        assert_eq!(out, "invalid type (details redacted)");
        assert!(!out.contains("SECRET_LEAK"));

        // Integer, float, boolean, character, Option value, sequence, map.
        for (raw, want, secret) in [
            (
                "invalid type: integer `1234567890123456`, expected a string",
                "invalid type (value redacted), expected a string",
                "1234567890123456",
            ),
            (
                "invalid value: integer `-999999`, expected u16",
                "invalid value (value redacted), expected u16",
                "-999999",
            ),
            (
                "invalid type: floating point `3.14159`, expected a string",
                "invalid type (value redacted), expected a string",
                "3.14159",
            ),
            (
                "invalid type: boolean `true`, expected a string",
                "invalid type (value redacted), expected a string",
                "true",
            ),
            (
                "invalid value: character `X`, expected a digit",
                "invalid value (value redacted), expected a digit",
                "`X`",
            ),
            (
                "invalid type: Option value, expected a string",
                "invalid type (value redacted), expected a string",
                "Option value",
            ),
            (
                "invalid type: sequence, expected a map",
                "invalid type (value redacted), expected a map",
                "sequence",
            ),
            (
                "invalid length 42, expected a tuple of size 2",
                "invalid length (redacted), expected a tuple of size 2",
                "42",
            ),
        ] {
            let got = redact_toml_error_message(raw);
            assert_eq!(got, want, "raw: {raw}");
            assert!(!got.contains(secret), "leaked {secret} in {got}");
        }

        // Unexpected::Other with arbitrary text fails closed.
        let other = "invalid value: SECRET_TOKEN_123, expected a valid mode";
        let got = redact_toml_error_message(other);
        assert_eq!(got, "invalid value (details redacted)");
        assert!(!got.contains("SECRET_TOKEN_123"));
    }

    #[test]
    fn allows_known_static_syntax_messages_and_fails_closed_on_unknown() {
        for safe in [
            "invalid basic string",
            "invalid literal string",
            "invalid multiline basic string",
            "invalid multiline literal string",
            "invalid string",
            "invalid number",
            "invalid integer",
            "invalid float",
            "invalid datetime",
            "invalid array",
            "invalid table header",
            "invalid inline table",
            "invalid key",
            "out of range integral type conversion attempted",
            "value is out of range",
            "recursion limit exceeded",
            "TOML parse error",
        ] {
            assert_eq!(redact_toml_error_message(safe), safe);
        }

        let unknown = "unexpected character `S` while reading secret = \"MY_SECRET_VALUE\"";
        let got = redact_toml_error_message(unknown);
        assert_eq!(got, "TOML syntax or schema error (details redacted)");
        assert!(!got.contains("MY_SECRET_VALUE"));
    }

    #[test]
    fn format_redacted_toml_error_reports_line_column_without_echoing_source() {
        let input = "listen = \"127.0.0.1:443\"\nsecret = \"SUPER_SECRET_RAW_LINE\n";
        let offset = input.find("SUPER_SECRET").unwrap();
        let formatted = format_redacted_toml_error(
            "invalid server config /etc/uk/server.toml",
            input,
            Some(offset..input.len()),
            "invalid basic string",
        );
        assert_eq!(
            formatted,
            "invalid server config /etc/uk/server.toml at line 2, column 11: invalid basic string"
        );
        assert!(!formatted.contains("SUPER_SECRET_RAW_LINE"));

        // Span-less and context-less variants work cleanly and never panic on out-of-range offsets.
        let no_span = format_redacted_toml_error(
            "invalid client config /etc/uk/client.toml",
            input,
            None,
            "unknown field `SUPER_SECRET_KEY`",
        );
        assert_eq!(
            no_span,
            "invalid client config /etc/uk/client.toml: unknown field (redacted)"
        );

        let no_ctx = format_redacted_toml_error(
            "",
            input,
            Some(usize::MAX..usize::MAX),
            "duplicate key `SUPER_SECRET`",
        );
        assert!(no_ctx.starts_with("at line 3, column 1: duplicate key (redacted)"));
        assert!(!no_ctx.contains("SUPER_SECRET"));
    }
}
