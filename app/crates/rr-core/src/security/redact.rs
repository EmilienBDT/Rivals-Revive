//! Secret redaction utilities preventing credential leaks in logs and bug reports.

use core::fmt;

const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "host_token",
    "auth_token",
    "access_token",
    "refresh_token",
    "eaauthcode",
    "ealaunchuserauthtoken",
    "easecurelaunchtokentemp",
    "ealaunchcode",
    "eartplaunchcode",
    "private_key",
    "secret_key",
    "api_key",
    "skey",
    "session_key",
];

/// Wrapper whose `Debug` and `Display` implementations always emit `"[REDACTED]"`.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    /// Wraps a sensitive value so accidental formatting cannot expose it.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrows the inner value explicitly when needed by security-sensitive code.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Scrubs credentials, EA auth tokens, JWTs, bearer headers, and PEM private keys from `input`.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let step1 = redact_pem_blocks(input);
    let step2 = redact_auth_headers(&step1);
    let step3 = redact_key_values(&step2);
    let step4 = redact_ea_origin_tokens(&step3);
    redact_jwt_tokens(&step4)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let Some(rel_header_end) = rest[start..].find("PRIVATE KEY-----") else {
            out.push_str(&rest[..start + 11]);
            rest = &rest[start + 11..];
            continue;
        };
        let end_marker = "PRIVATE KEY-----";
        let after_header = start + rel_header_end + end_marker.len();
        out.push_str(&rest[..start]);
        if let Some(rel_end) = rest[after_header..].find("-----END ")
            && let Some(rel_tail) = rest[after_header + rel_end..].find(end_marker)
        {
            out.push_str("[REDACTED_PRIVATE_KEY]");
            rest = &rest[after_header + rel_end + rel_tail + end_marker.len()..];
            continue;
        }
        out.push_str("[REDACTED_PRIVATE_KEY]");
        return out;
    }
    out.push_str(rest);
    out
}

fn redact_auth_headers(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut i = 0usize;
    while i < bytes.len() {
        let slice = &lower[i..];
        let matched = ["authorization: bearer ", "authorization: basic "]
            .into_iter()
            .find(|prefix| slice.starts_with(prefix));
        if let Some(prefix) = matched {
            let end_prefix = i + prefix.len();
            out.push_str(&input[i..end_prefix]);
            out.push_str(REDACTED);
            i = end_prefix;
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b',')
            {
                i += 1;
            }
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_values(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if is_key_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_key_char(bytes[i]) {
                i += 1;
            }
            let key = &input[start..i];
            let is_sensitive = is_sensitive_key(key);
            out.push_str(key);

            if is_sensitive {
                // Skip optional closing quote for JSON keys: `"password": "value"`
                let mut cursor = i;
                if cursor < bytes.len() && bytes[cursor] == b'"' {
                    out.push('"');
                    cursor += 1;
                }
                while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
                    out.push(bytes[cursor] as char);
                    cursor += 1;
                }
                if cursor < bytes.len() && matches!(bytes[cursor], b'=' | b':') {
                    out.push(bytes[cursor] as char);
                    cursor += 1;
                    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
                        out.push(bytes[cursor] as char);
                        cursor += 1;
                    }
                    if cursor < bytes.len() && bytes[cursor] == b'"' {
                        out.push('"');
                        out.push_str(REDACTED);
                        cursor += 1;
                        while cursor < bytes.len() {
                            if bytes[cursor] == b'\\' && cursor + 1 < bytes.len() {
                                cursor += 2;
                                continue;
                            }
                            if bytes[cursor] == b'"' {
                                out.push('"');
                                cursor += 1;
                                break;
                            }
                            cursor += 1;
                        }
                        i = cursor;
                        continue;
                    }
                    out.push_str(REDACTED);
                    while cursor < bytes.len()
                        && !matches!(
                            bytes[cursor],
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'&' | b'"' | b'}' | b']'
                        )
                    {
                        cursor += 1;
                    }
                    i = cursor;
                    continue;
                }
                i = cursor;
            }
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_ea_origin_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"AT1:") {
            out.push_str("[REDACTED_EA_TOKEN]");
            i += 4;
            while i < bytes.len()
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b',' | b';' | b'&'
                )
            {
                i += 1;
            }
            continue;
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_jwt_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"eyJ") && (i == 0 || !is_jwt_char(bytes[i - 1])) {
            let mut end = i;
            let mut dots = 0usize;
            while end < bytes.len() && is_jwt_char(bytes[end]) {
                if bytes[end] == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots == 2 && (end - i) >= 24 {
                out.push_str("[REDACTED_JWT]");
                i = end;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

const fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

const fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.contains(&lower.as_str())
}
