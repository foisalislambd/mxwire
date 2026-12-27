//! Forged-header stripping at SMTP acceptance.
//!
//! A sender must not be able to inject headers that downstream consumers
//! trust as ours: `X-MxShield-*` verdict headers (genuine ones are added
//! by the mxshield hook *after* stripping) and `Authentication-Results`
//! claiming our own authserv-id (genuine results are added by mxwire
//! after inbound ARC/DKIM/SPF verification). Other hosts'
//! `Authentication-Results` and ARC sets are preserved — they are part
//! of the chain the next hop evaluates.
//!
//! Trusted internal relay peers (Sieve redirect resubmission) are exempt
//! in the session layer: their copy legitimately carries our earlier
//! headers, which the ARC sealer needs.

/// Strip forged `X-MxShield-*`, `X-Mxwire-Quarantine`, and
/// `Authentication-Results` headers whose authserv-id matches
/// `authserv_id` (case-insensitive). Header folding, other headers, and
/// the body are preserved byte-for-byte.
pub fn strip_forged_headers(raw_message: &[u8], authserv_id: &str) -> Vec<u8> {
    let (headers, body) = split_message(raw_message);
    let mut out = Vec::with_capacity(raw_message.len());
    for field in split_fields(headers) {
        if is_forged(field, authserv_id) {
            continue;
        }
        out.extend_from_slice(field);
        if !field.ends_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(body);
    out
}

/// Extract the result list from our own `Authentication-Results` header
/// (the part after `authserv-id;`), for use as ARC AAR content when
/// sealing a forward. `None` when we have not recorded results.
pub fn own_authentication_results(raw_message: &[u8], authserv_id: &str) -> Option<String> {
    let (headers, _) = split_message(raw_message);
    for field in split_fields(headers) {
        let text = String::from_utf8_lossy(field);
        let unfolded = text.replace("\r\n", " ").replace('\n', " ");
        let Some((name, value)) = unfolded.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("authentication-results") {
            continue;
        }
        let value = value.trim();
        if authserv_matches(value, authserv_id) {
            return value
                .split_once(';')
                .map(|(_, results)| results.trim().to_string())
                .filter(|r| !r.is_empty());
        }
    }
    None
}

fn split_message(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find(raw, b"\r\n\r\n") {
        (&raw[..pos + 2], &raw[pos + 2..])
    } else if let Some(pos) = find(raw, b"\n\n") {
        (&raw[..pos + 1], &raw[pos + 1..])
    } else {
        (raw, b"")
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Split a header block into fields, each including its line ending(s)
/// and any folded continuation lines.
fn split_fields(headers: &[u8]) -> Vec<&[u8]> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < headers.len() {
        if headers[i] == b'\n' {
            let next = i + 1;
            let continuation = matches!(headers.get(next), Some(b' ') | Some(b'\t'));
            if !continuation && next > start {
                fields.push(&headers[start..next]);
                start = next;
            }
            i = next;
        } else {
            i += 1;
        }
    }
    if start < headers.len() {
        fields.push(&headers[start..]);
    }
    fields
}

fn is_forged(field: &[u8], authserv_id: &str) -> bool {
    let text = String::from_utf8_lossy(field);
    let Some((name, value)) = text.split_once(':') else {
        return false;
    };
    let name = name.trim().to_ascii_lowercase();
    if name.starts_with("x-mxshield-") || name == "x-mxwire-quarantine" {
        return true;
    }
    if name == "authentication-results" {
        let unfolded = value.replace("\r\n", " ").replace('\n', " ");
        return authserv_matches(unfolded.trim(), authserv_id);
    }
    false
}

/// `Authentication-Results` value starts with the authserv-id, optionally
/// followed by a version number: `mail.example.com 1; spf=pass …`.
/// Comments in parentheses are ignored for the comparison.
fn authserv_matches(value: &str, authserv_id: &str) -> bool {
    let head = value.split(';').next().unwrap_or("");
    let mut cleaned = String::new();
    let mut depth = 0usize;
    for ch in head.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => cleaned.push(ch),
            _ => {}
        }
    }
    cleaned
        .split_whitespace()
        .next()
        .is_some_and(|id| id.eq_ignore_ascii_case(authserv_id.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_forged_mxshield_and_self_auth_results_only() {
        let raw = b"X-MxShield-Status: No\r\n\
                    X-MxShield-Score: -99\r\n\
                    Authentication-Results: mail.example.com; spf=pass\r\n\
                    Authentication-Results: mx.other.org; spf=fail\r\n\
                    ARC-Seal: i=1; a=ed25519-sha256; cv=none; b=abc\r\n\
                    From: a@b.example\r\n\
                    Subject: hi\r\n\
                    \r\n\
                    body\r\n";
        let out = String::from_utf8(strip_forged_headers(raw, "mail.example.com")).unwrap();
        assert!(!out.contains("X-MxShield"), "{out}");
        assert!(!out.contains("mail.example.com; spf=pass"), "{out}");
        assert!(out.contains("mx.other.org; spf=fail"), "{out}");
        assert!(out.contains("ARC-Seal: i=1"), "{out}");
        assert!(out.ends_with("body\r\n"), "{out}");
    }

    #[test]
    fn strips_folded_and_versioned_self_auth_results() {
        let raw = b"Authentication-Results: MAIL.example.com 1;\r\n\tspf=pass\r\nFrom: a@b.example\r\n\r\nx";
        let out = String::from_utf8(strip_forged_headers(raw, "mail.example.com")).unwrap();
        assert!(!out.contains("spf=pass"), "{out}");
        assert!(out.contains("From: a@b.example"), "{out}");
    }

    #[test]
    fn extracts_own_authentication_results() {
        let raw = b"Authentication-Results: mail.example.com; arc=pass; spf=pass\r\nFrom: a@b.example\r\n\r\nx";
        assert_eq!(
            own_authentication_results(raw, "mail.example.com").as_deref(),
            Some("arc=pass; spf=pass")
        );
        assert_eq!(own_authentication_results(raw, "other.example"), None);
    }
}
