//! Authenticated Received Chain (ARC, RFC 8617) sealing and verification.
//!
//! An ARC set is three headers sharing an instance number `i=`:
//! `ARC-Authentication-Results` (AAR), `ARC-Message-Signature` (AMS, a
//! DKIM-like signature over message headers + body hash) and `ARC-Seal`
//! (AS, a signature over all ARC sets up to and including the current
//! one, carrying the chain-validation result `cv=`).
//!
//! Sealing is for intermediaries that forward mail onward (alias
//! expansion to an external domain, Sieve redirect): the seal preserves
//! the authentication results observed on receipt so the next hop can
//! still evaluate them after forwarding breaks SPF/DKIM alignment.
//! Originating submission mail is *not* ARC-sealed; it is DKIM-signed.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::auth::dkim::{
    canonicalize_body_relaxed, canonicalize_header_relaxed, parse_tag_list, split_headers_and_body,
    strip_b_tag_value, verify_canonical,
};
use crate::auth::{AuthError, DkimSigningKey, DnsResolver};

/// Outcome of ARC chain verification (RFC 8617 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArcResult {
    /// No ARC sets present.
    None,
    /// Chain is valid; `instances` sets, newest sealed by `domain`.
    Pass { instances: u32, domain: String },
    /// Chain present but invalid (broken seal, bad AMS, cv mismatch…).
    Fail { reason: String },
    /// DNS lookup failed transiently; retry may succeed.
    TempError,
    /// Malformed ARC headers / missing key material.
    PermError(String),
}

impl ArcResult {
    /// Short token for `Authentication-Results: …; arc=<token>`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass { .. } => "pass",
            Self::Fail { .. } | Self::PermError(_) => "fail",
            Self::TempError => "temperror",
        }
    }

    /// `cv=` value a sealer must record for the *next* set given this
    /// verification outcome for the existing chain.
    pub fn chain_validation(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass { .. } => "pass",
            _ => "fail",
        }
    }
}

/// One parsed ARC set (raw header fields preserved for canonicalization).
#[derive(Debug, Clone)]
struct ArcSet {
    instance: u32,
    aar: RawHeader,
    ams: RawHeader,
    seal: RawHeader,
}

#[derive(Debug, Clone)]
struct RawHeader {
    name: String,
    /// Unfolded value (continuations joined with a single space).
    value: String,
    /// Original field text without the trailing CRLF (folding intact).
    raw: String,
}

/// Parse the header block preserving each field's raw text.
fn parse_raw_headers(headers_raw: &[u8]) -> Vec<RawHeader> {
    let text = String::from_utf8_lossy(headers_raw);
    let mut out: Vec<RawHeader> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = out.last_mut() {
                last.raw.push_str("\r\n");
                last.raw.push_str(line);
                last.value.push(' ');
                last.value.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            out.push(RawHeader {
                name: name.trim().to_string(),
                value: val.trim().to_string(),
                raw: line.to_string(),
            });
        }
    }
    out
}

fn header_canon(header: &RawHeader, mode: &str) -> Vec<u8> {
    if mode == "simple" {
        let mut out = header.raw.clone().into_bytes();
        out.extend_from_slice(b"\r\n");
        out
    } else {
        let mut out = canonicalize_header_relaxed(&header.name, &header.value).into_bytes();
        out.extend_from_slice(b"\r\n");
        out
    }
}

fn body_canon(body: &[u8], mode: &str) -> Vec<u8> {
    if mode == "simple" {
        // RFC 6376 §3.4.3: ignore trailing empty lines; a body with no
        // trailing CRLF gains one; an empty body canonicalizes to CRLF.
        let text = String::from_utf8_lossy(body).replace("\r\n", "\n");
        let mut lines: Vec<&str> = text.split('\n').collect();
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        if lines.is_empty() {
            return b"\r\n".to_vec();
        }
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(line.trim_end_matches('\r').as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    } else {
        canonicalize_body_relaxed(body)
    }
}

fn canon_modes(c_tag: Option<&String>) -> (String, String) {
    let c = c_tag.map_or("relaxed/relaxed", String::as_str);
    let mut parts = c.split('/');
    let header = parts.next().unwrap_or("relaxed").trim().to_ascii_lowercase();
    let body = parts
        .next()
        .unwrap_or("relaxed")
        .trim()
        .to_ascii_lowercase();
    (header, body)
}

/// Collect ARC sets from parsed headers. `Err` describes a malformed chain
/// (duplicate/missing member, non-contiguous instance numbers).
fn collect_sets(headers: &[RawHeader]) -> Result<Vec<ArcSet>, String> {
    let mut aars: Vec<(u32, RawHeader)> = Vec::new();
    let mut amss: Vec<(u32, RawHeader)> = Vec::new();
    let mut seals: Vec<(u32, RawHeader)> = Vec::new();
    for h in headers {
        let bucket = if h.name.eq_ignore_ascii_case("arc-authentication-results") {
            &mut aars
        } else if h.name.eq_ignore_ascii_case("arc-message-signature") {
            &mut amss
        } else if h.name.eq_ignore_ascii_case("arc-seal") {
            &mut seals
        } else {
            continue;
        };
        // AAR value is `i=N; authserv-id; results…`; AMS/AS are tag lists.
        let instance = parse_instance(&h.value)
            .ok_or_else(|| format!("{} missing valid i= instance", h.name))?;
        bucket.push((instance, h.clone()));
    }
    if aars.is_empty() && amss.is_empty() && seals.is_empty() {
        return Ok(Vec::new());
    }
    let mut sets = Vec::new();
    let max_i = aars
        .iter()
        .chain(amss.iter())
        .chain(seals.iter())
        .map(|(i, _)| *i)
        .max()
        .unwrap_or(0);
    for i in 1..=max_i {
        let pick = |v: &[(u32, RawHeader)], what: &str| -> Result<RawHeader, String> {
            let found: Vec<&RawHeader> = v
                .iter()
                .filter(|(n, _)| *n == i)
                .map(|(_, h)| h)
                .collect();
            match found.len() {
                1 => Ok(found[0].clone()),
                0 => Err(format!("ARC set i={i} missing {what}")),
                _ => Err(format!("ARC set i={i} has duplicate {what}")),
            }
        };
        sets.push(ArcSet {
            instance: i,
            aar: pick(&aars, "ARC-Authentication-Results")?,
            ams: pick(&amss, "ARC-Message-Signature")?,
            seal: pick(&seals, "ARC-Seal")?,
        });
    }
    Ok(sets)
}

fn parse_instance(value: &str) -> Option<u32> {
    for part in value.split(';') {
        let part = part.trim();
        if let Some(rest) = part
            .strip_prefix("i=")
            .or_else(|| part.strip_prefix("I="))
        {
            return rest.trim().parse::<u32>().ok().filter(|i| *i >= 1);
        }
        // i= must be the first tag/field.
        return None;
    }
    None
}

/// Highest ARC instance present (0 when the message carries no ARC set).
pub fn arc_instance_count(raw_message: &[u8]) -> u32 {
    let (headers_raw, _) = split_headers_and_body(raw_message);
    let headers = parse_raw_headers(headers_raw);
    collect_sets(&headers).map_or(0, |sets| sets.len() as u32)
}

/// Whether the message carries any ARC header at all.
pub fn has_arc_headers(raw_message: &[u8]) -> bool {
    let (headers_raw, _) = split_headers_and_body(raw_message);
    parse_raw_headers(headers_raw).iter().any(|h| {
        h.name.eq_ignore_ascii_case("arc-seal")
            || h.name.eq_ignore_ascii_case("arc-message-signature")
            || h.name.eq_ignore_ascii_case("arc-authentication-results")
    })
}

async fn lookup_key<R: DnsResolver + ?Sized>(
    resolver: &R,
    selector: &str,
    domain: &str,
) -> Result<Vec<u8>, ArcResult> {
    let query = format!("{selector}._domainkey.{domain}");
    let txt_records = resolver
        .lookup_txt(&query)
        .await
        .map_err(|_| ArcResult::TempError)?;
    let pub_txt = txt_records
        .first()
        .ok_or_else(|| ArcResult::PermError(format!("no DKIM/ARC DNS record at {query}")))?;
    let pub_tags = parse_tag_list(pub_txt);
    let p_val = pub_tags
        .get("p")
        .ok_or_else(|| ArcResult::PermError("missing p= public key in DNS record".into()))?;
    if p_val.trim().is_empty() {
        return Err(ArcResult::PermError("revoked key (empty p=)".into()));
    }
    B64.decode(p_val.replace(char::is_whitespace, ""))
        .map_err(|_| ArcResult::PermError("invalid base64 in p=".into()))
}

/// Verify the ARC chain on a message (RFC 8617 §5.2): sets must be
/// contiguous from i=1 with exactly one AAR/AMS/AS each, `cv=` must be
/// `none` on the first seal and `pass` thereafter, every ARC-Seal must
/// verify, and the newest ARC-Message-Signature must verify against the
/// current headers/body.
pub async fn verify_arc<R: DnsResolver + ?Sized>(resolver: &R, raw_message: &[u8]) -> ArcResult {
    let (headers_raw, body_raw) = split_headers_and_body(raw_message);
    let headers = parse_raw_headers(headers_raw);
    let sets = match collect_sets(&headers) {
        Ok(s) => s,
        Err(reason) => return ArcResult::Fail { reason },
    };
    if sets.is_empty() {
        return ArcResult::None;
    }

    // cv= consistency.
    for set in &sets {
        let tags = parse_tag_list(&set.seal.value);
        let cv = tags
            .get("cv")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let expected = if set.instance == 1 { "none" } else { "pass" };
        if cv != expected {
            return ArcResult::Fail {
                reason: format!(
                    "ARC-Seal i={} cv={cv:?}, expected {expected:?}",
                    set.instance
                ),
            };
        }
    }

    // Every seal verifies over all sets up to its own.
    for set in &sets {
        if let Err(e) = verify_seal(resolver, &sets, set.instance).await {
            return e;
        }
    }

    // Newest AMS verifies against current message.
    let newest = sets.last().expect("non-empty");
    if let Err(e) = verify_ams(resolver, &headers, body_raw, newest).await {
        return e;
    }

    let domain = parse_tag_list(&newest.seal.value)
        .get("d")
        .map(|d| d.trim().to_ascii_lowercase())
        .unwrap_or_default();
    ArcResult::Pass {
        instances: sets.len() as u32,
        domain,
    }
}

async fn verify_seal<R: DnsResolver + ?Sized>(
    resolver: &R,
    sets: &[ArcSet],
    up_to: u32,
) -> Result<(), ArcResult> {
    let set = &sets[(up_to - 1) as usize];
    let tags = parse_tag_list(&set.seal.value);
    let alg = tags
        .get("a")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let domain = tags
        .get("d")
        .map(|d| d.trim().to_ascii_lowercase())
        .ok_or_else(|| ArcResult::PermError("ARC-Seal missing d=".into()))?;
    let selector = tags
        .get("s")
        .map(|s| s.trim().to_string())
        .ok_or_else(|| ArcResult::PermError("ARC-Seal missing s=".into()))?;
    let b_val = tags
        .get("b")
        .ok_or_else(|| ArcResult::PermError("ARC-Seal missing b=".into()))?;
    let (header_mode, _) = canon_modes(tags.get("c"));

    let mut input = Vec::new();
    for prior in sets.iter().filter(|s| s.instance <= up_to) {
        input.extend(header_canon(&prior.aar, &header_mode));
        input.extend(header_canon(&prior.ams, &header_mode));
        if prior.instance == up_to {
            // Current seal with b= emptied, no trailing CRLF (DKIM rule).
            let stripped = strip_b_tag_value(&prior.seal.value);
            let canon = if header_mode == "simple" {
                format!("{}:{}", prior.seal.name, stripped)
            } else {
                canonicalize_header_relaxed(&prior.seal.name, &stripped)
            };
            input.extend(canon.into_bytes());
        } else {
            input.extend(header_canon(&prior.seal, &header_mode));
        }
    }

    let pk = lookup_key(resolver, &selector, &domain).await?;
    match verify_canonical(&alg, &pk, b_val, &input) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ArcResult::Fail {
            reason: format!("ARC-Seal i={up_to} signature verification failed"),
        }),
        Err(reason) => Err(ArcResult::PermError(reason)),
    }
}

async fn verify_ams<R: DnsResolver + ?Sized>(
    resolver: &R,
    headers: &[RawHeader],
    body_raw: &[u8],
    set: &ArcSet,
) -> Result<(), ArcResult> {
    let tags = parse_tag_list(&set.ams.value);
    let alg = tags
        .get("a")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let domain = tags
        .get("d")
        .map(|d| d.trim().to_ascii_lowercase())
        .ok_or_else(|| ArcResult::PermError("ARC-Message-Signature missing d=".into()))?;
    let selector = tags
        .get("s")
        .map(|s| s.trim().to_string())
        .ok_or_else(|| ArcResult::PermError("ARC-Message-Signature missing s=".into()))?;
    let bh = tags
        .get("bh")
        .ok_or_else(|| ArcResult::PermError("ARC-Message-Signature missing bh=".into()))?;
    let b_val = tags
        .get("b")
        .ok_or_else(|| ArcResult::PermError("ARC-Message-Signature missing b=".into()))?;
    let h_val = tags
        .get("h")
        .ok_or_else(|| ArcResult::PermError("ARC-Message-Signature missing h=".into()))?;
    let (header_mode, body_mode) = canon_modes(tags.get("c"));

    let bh_actual = B64.encode(Sha256::digest(body_canon(body_raw, &body_mode)));
    if bh_actual != bh.replace(char::is_whitespace, "") {
        return Err(ArcResult::Fail {
            reason: "ARC-Message-Signature body hash mismatch".into(),
        });
    }

    // Signed headers, bottom-up, each header field used at most once.
    let mut used = vec![false; headers.len()];
    let mut input = Vec::new();
    for h_name in h_val.split(':').map(str::trim) {
        if h_name.is_empty() {
            continue;
        }
        let found = headers
            .iter()
            .enumerate()
            .rev()
            .find(|(idx, h)| !used[*idx] && h.name.eq_ignore_ascii_case(h_name));
        if let Some((idx, h)) = found {
            used[idx] = true;
            input.extend(header_canon(h, &header_mode));
        }
    }
    let stripped = strip_b_tag_value(&set.ams.value);
    let canon = if header_mode == "simple" {
        format!("{}:{}", set.ams.name, stripped)
    } else {
        canonicalize_header_relaxed(&set.ams.name, &stripped)
    };
    input.extend(canon.into_bytes());

    let pk = lookup_key(resolver, &selector, &domain).await?;
    match verify_canonical(&alg, &pk, b_val, &input) {
        Ok(true) => Ok(()),
        Ok(false) => Err(ArcResult::Fail {
            reason: "ARC-Message-Signature verification failed".into(),
        }),
        Err(reason) => Err(ArcResult::PermError(reason)),
    }
}

/// ARC sealer identity. The key is a DKIM key (same DNS record shape at
/// `<selector>._domainkey.<domain>`); mailox deployments may reuse the
/// DKIM selector or provision a dedicated ARC selector.
#[derive(Debug, Clone)]
pub struct ArcSigner {
    pub domain: String,
    pub selector: String,
    /// Authentication service identifier recorded in AAR (usually the
    /// receiving hostname, matching our `Authentication-Results`).
    pub authserv_id: String,
    pub headers: Vec<String>,
    key: DkimSigningKey,
}

impl ArcSigner {
    pub fn new(
        domain: impl Into<String>,
        selector: impl Into<String>,
        authserv_id: impl Into<String>,
        key: impl Into<DkimSigningKey>,
    ) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            selector: selector.into(),
            authserv_id: authserv_id.into().to_ascii_lowercase(),
            headers: [
                "from",
                "to",
                "cc",
                "subject",
                "date",
                "message-id",
                "mime-version",
                "content-type",
                "reply-to",
            ]
            .iter()
            .map(ToString::to_string)
            .collect(),
            key: key.into(),
        }
    }

    /// Verify any existing chain, then seal with the correct `cv=`.
    /// `auth_results` is the result list observed on receipt, e.g.
    /// `spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; arc=none`.
    pub async fn seal_verified<R: DnsResolver + ?Sized>(
        &self,
        resolver: &R,
        raw_message: &[u8],
        auth_results: &str,
    ) -> Result<Vec<u8>, AuthError> {
        let verdict = verify_arc(resolver, raw_message).await;
        self.seal_with_cv(raw_message, auth_results, verdict.chain_validation())
    }

    /// Seal with an explicit chain-validation value (`none`/`pass`/`fail`).
    /// Prepends `ARC-Seal`, `ARC-Message-Signature` and
    /// `ARC-Authentication-Results` for instance `max_existing + 1`.
    pub fn seal_with_cv(
        &self,
        raw_message: &[u8],
        auth_results: &str,
        cv: &str,
    ) -> Result<Vec<u8>, AuthError> {
        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let headers = parse_raw_headers(headers_raw);
        let existing = collect_sets(&headers).unwrap_or_default();
        let instance = existing.len() as u32 + 1;
        let cv = if instance == 1 { "none" } else { cv };
        let timestamp = chrono::Utc::now().timestamp();
        let alg = self.key.algorithm_name();

        let aar_value = format!(
            "i={instance}; {}; {}",
            self.authserv_id,
            auth_results.trim().trim_end_matches(';')
        );
        let aar = RawHeader {
            name: "ARC-Authentication-Results".to_string(),
            value: aar_value.clone(),
            raw: format!("ARC-Authentication-Results: {aar_value}"),
        };

        // AMS over message headers + body hash (relaxed/relaxed).
        let bh = B64.encode(Sha256::digest(canonicalize_body_relaxed(body_raw)));
        let mut signed_names = Vec::new();
        let mut ams_input = Vec::new();
        for wanted in &self.headers {
            if let Some(h) = headers
                .iter()
                .rev()
                .find(|h| h.name.eq_ignore_ascii_case(wanted))
            {
                signed_names.push(wanted.clone());
                ams_input.extend(header_canon(h, "relaxed"));
            }
        }
        if !signed_names.iter().any(|n| n == "from") {
            return Err(AuthError::InvalidDkim(
                "ARC sealing requires a From header".to_string(),
            ));
        }
        let ams_without_b = format!(
            "i={instance}; a={alg}; c=relaxed/relaxed; d={}; s={}; t={timestamp}; h={}; bh={bh}; b=",
            self.domain,
            self.selector,
            signed_names.join(":")
        );
        ams_input.extend(
            canonicalize_header_relaxed("arc-message-signature", &ams_without_b).into_bytes(),
        );
        let ams_value = format!("{ams_without_b}{}", self.key.sign_canonical(&ams_input));
        let ams = RawHeader {
            name: "ARC-Message-Signature".to_string(),
            value: ams_value.clone(),
            raw: format!("ARC-Message-Signature: {ams_value}"),
        };

        // Seal over every prior set plus the new AAR/AMS and this seal.
        let seal_without_b = format!(
            "i={instance}; a={alg}; c=relaxed/relaxed; d={}; s={}; t={timestamp}; cv={cv}; b=",
            self.domain, self.selector
        );
        let mut seal_input = Vec::new();
        for prior in &existing {
            seal_input.extend(header_canon(&prior.aar, "relaxed"));
            seal_input.extend(header_canon(&prior.ams, "relaxed"));
            seal_input.extend(header_canon(&prior.seal, "relaxed"));
        }
        seal_input.extend(header_canon(&aar, "relaxed"));
        seal_input.extend(header_canon(&ams, "relaxed"));
        seal_input
            .extend(canonicalize_header_relaxed("arc-seal", &seal_without_b).into_bytes());
        let seal_value = format!(
            "{seal_without_b}{}",
            self.key.sign_canonical(&seal_input)
        );

        let mut out = Vec::with_capacity(raw_message.len() + 1024);
        out.extend(format!("ARC-Seal: {seal_value}\r\n").into_bytes());
        out.extend(format!("ARC-Message-Signature: {ams_value}\r\n").into_bytes());
        out.extend(format!("ARC-Authentication-Results: {aar_value}\r\n").into_bytes());
        out.extend(raw_message);
        Ok(out)
    }
}
