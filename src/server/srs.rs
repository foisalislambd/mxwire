//! Sender Rewriting Scheme (SRS0 / SRS1) for SPF-safe mail forwarding.
//!
//! Implements HMAC-SHA256 authenticated envelope sender rewriting and reverse verification
//! with secret rotation and 1024-day base32 timestamp expiry checks.

use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Errors returned by SRS forward/reverse rewriting.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SrsError {
    #[error("invalid sender address: {0}")]
    InvalidAddress(String),
    #[error("invalid SRS address format: {0}")]
    InvalidFormat(String),
    #[error("SRS HMAC verification failed")]
    InvalidHash,
    #[error("SRS timestamp expired")]
    ExpiredTimestamp,
    #[error("SRS configuration error: {0}")]
    Config(String),
}

/// Configuration for the SRS rewriter.
#[derive(Debug, Clone)]
pub struct SrsConfig {
    /// Local forwarding domain appended to rewritten envelope senders.
    pub domain: String,
    /// Primary HMAC secret used for signing new SRS addresses.
    pub secret: String,
    /// Previous secrets still accepted during reverse verification for zero-downtime key rotation.
    pub previous_secrets: Vec<String>,
    /// Maximum age of an SRS0 timestamp in days (default: 21).
    pub max_age_days: u16,
}

impl SrsConfig {
    pub fn new(domain: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            secret: secret.into(),
            previous_secrets: Vec::new(),
            max_age_days: 21,
        }
    }
}

/// SRS0 / SRS1 envelope sender rewriter and reverse verifier.
#[derive(Debug, Clone)]
pub struct SrsRewriter {
    config: SrsConfig,
}

impl SrsRewriter {
    pub fn new(config: SrsConfig) -> Result<Self, SrsError> {
        if config.domain.trim().is_empty() {
            return Err(SrsError::Config("SRS domain cannot be empty".to_string()));
        }
        if config.secret.is_empty() {
            return Err(SrsError::Config("SRS secret cannot be empty".to_string()));
        }
        Ok(Self { config })
    }

    /// Forwarding domain rewritten senders are placed under.
    pub fn domain(&self) -> &str {
        &self.config.domain
    }

    /// Whether `address` looks like an SRS0/SRS1 address at our domain
    /// (a bounce returning to a forwarded sender).
    pub fn is_srs_address(&self, address: &str) -> bool {
        let Some((local, domain)) = address.trim().rsplit_once('@') else {
            return false;
        };
        domain.eq_ignore_ascii_case(&self.config.domain)
            && (strip_prefix_ci(local, "SRS0=").is_some()
                || strip_prefix_ci(local, "SRS1=").is_some())
    }

    /// Rewrite `sender` for outbound forwarding using today's UTC day number.
    pub fn forward(&self, sender: &str) -> Result<String, SrsError> {
        self.forward_at(sender, current_day_number())
    }

    /// Rewrite `sender` using an explicit day number (mod 1024) for deterministic testing.
    pub fn forward_at(&self, sender: &str, day_number: u16) -> Result<String, SrsError> {
        let trimmed = sender.trim();
        if trimmed.is_empty() {
            return Ok(String::new()); // Preserve null reverse-path <>
        }

        let (local, domain) = trimmed
            .rsplit_once('@')
            .ok_or_else(|| SrsError::InvalidAddress(trimmed.to_string()))?;
        if local.is_empty() || domain.is_empty() {
            return Err(SrsError::InvalidAddress(trimmed.to_string()));
        }

        let domain_lc = domain.to_ascii_lowercase();
        if domain_lc == self.config.domain {
            return Ok(trimmed.to_string());
        }

        // If already SRS0, wrap into SRS1 (avoiding nested SRS0 growth).
        if let Some(rest) = strip_prefix_ci(local, "SRS0=") {
            let hash = compute_hash(&self.config.secret, &format!("{domain_lc}={rest}"))?;
            return Ok(format!(
                "SRS1={hash}={domain_lc}=={rest}@{}",
                self.config.domain
            ));
        }

        // If already SRS1, re-sign for our forwarding domain preserving the original SRS1 host & SRS0 payload.
        if let Some(rest) = strip_prefix_ci(local, "SRS1=") {
            let Some((_, after_hash)) = rest.split_once('=') else {
                return Err(SrsError::InvalidFormat(trimmed.to_string()));
            };
            let Some((orig_fwd, srs0_payload)) = after_hash.split_once("==") else {
                return Err(SrsError::InvalidFormat(trimmed.to_string()));
            };
            let hash = compute_hash(&self.config.secret, &format!("{orig_fwd}={srs0_payload}"))?;
            return Ok(format!(
                "SRS1={hash}={orig_fwd}=={srs0_payload}@{}",
                self.config.domain
            ));
        }

        // Standard SRS0 rewrite: SRS0=<hash>=<TT>=<orig_domain>=<local>@<fwd_domain>
        let tt = encode_timestamp(day_number);
        let hash = compute_hash(&self.config.secret, &format!("{tt}{domain_lc}{local}"))?;
        Ok(format!(
            "SRS0={hash}={tt}={domain_lc}={local}@{}",
            self.config.domain
        ))
    }

    /// Reverse an SRS0 or SRS1 bounce recipient back to the original sender (using today's UTC day).
    /// Returns `Ok(None)` if `address` is not an SRS address.
    pub fn reverse(&self, address: &str) -> Result<Option<String>, SrsError> {
        self.reverse_at(address, current_day_number())
    }

    /// Reverse an SRS0 or SRS1 address using an explicit current day number (mod 1024).
    pub fn reverse_at(&self, address: &str, current_day: u16) -> Result<Option<String>, SrsError> {
        let trimmed = address.trim();
        let Some((local, _domain)) = trimmed.rsplit_once('@') else {
            return Ok(None);
        };

        if let Some(rest) = strip_prefix_ci(local, "SRS0=") {
            let mut parts = rest.splitn(4, '=');
            let hash = parts
                .next()
                .ok_or_else(|| SrsError::InvalidFormat(trimmed.to_string()))?;
            let tt = parts
                .next()
                .ok_or_else(|| SrsError::InvalidFormat(trimmed.to_string()))?;
            let orig_domain = parts
                .next()
                .ok_or_else(|| SrsError::InvalidFormat(trimmed.to_string()))?;
            let orig_local = parts
                .next()
                .ok_or_else(|| SrsError::InvalidFormat(trimmed.to_string()))?;

            if hash.is_empty() || orig_domain.is_empty() || orig_local.is_empty() {
                return Err(SrsError::InvalidFormat(trimmed.to_string()));
            }

            let data = format!("{tt}{orig_domain}{orig_local}");
            if !self.verify_any_secret(&data, hash)? {
                return Err(SrsError::InvalidHash);
            }

            let sent_day = decode_timestamp(tt)?;
            let age = (current_day + 1024 - sent_day) % 1024;
            if age > self.config.max_age_days {
                return Err(SrsError::ExpiredTimestamp);
            }

            return Ok(Some(format!("{orig_local}@{orig_domain}")));
        }

        if let Some(rest) = strip_prefix_ci(local, "SRS1=") {
            let Some((hash, after_hash)) = rest.split_once('=') else {
                return Err(SrsError::InvalidFormat(trimmed.to_string()));
            };
            let Some((orig_fwd, srs0_payload)) = after_hash.split_once("==") else {
                return Err(SrsError::InvalidFormat(trimmed.to_string()));
            };
            let data = format!("{orig_fwd}={srs0_payload}");
            if !self.verify_any_secret(&data, hash)? {
                return Err(SrsError::InvalidHash);
            }
            return Ok(Some(format!("SRS0={srs0_payload}@{orig_fwd}")));
        }

        Ok(None)
    }

    fn verify_any_secret(&self, data: &str, got_hash: &str) -> Result<bool, SrsError> {
        let got_lc = got_hash.to_ascii_lowercase();
        for secret in
            std::iter::once(&self.config.secret).chain(self.config.previous_secrets.iter())
        {
            let expected = compute_hash(secret, data)?.to_ascii_lowercase();
            if constant_time_eq(expected.as_bytes(), got_lc.as_bytes()) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn current_day_number() -> u16 {
    let secs = Utc::now().timestamp().max(0);
    let days = (secs / 86_400) % 1024;
    u16::try_from(days).unwrap_or(0)
}

fn encode_timestamp(day_number: u16) -> String {
    let d = (day_number % 1024) as usize;
    let hi = BASE32_ALPHABET[(d >> 5) & 0x1f] as char;
    let lo = BASE32_ALPHABET[d & 0x1f] as char;
    let mut s = String::with_capacity(2);
    s.push(hi);
    s.push(lo);
    s
}

fn decode_timestamp(tt: &str) -> Result<u16, SrsError> {
    let bytes = tt.to_ascii_uppercase().into_bytes();
    if bytes.len() != 2 {
        return Err(SrsError::InvalidFormat(format!(
            "invalid SRS timestamp '{tt}'"
        )));
    }
    let hi = BASE32_ALPHABET
        .iter()
        .position(|&c| c == bytes[0])
        .ok_or_else(|| SrsError::InvalidFormat(format!("invalid base32 char in '{tt}'")))?;
    let lo = BASE32_ALPHABET
        .iter()
        .position(|&c| c == bytes[1])
        .ok_or_else(|| SrsError::InvalidFormat(format!("invalid base32 char in '{tt}'")))?;
    u16::try_from((hi << 5) | lo)
        .map_err(|_| SrsError::InvalidFormat("timestamp overflow".to_string()))
}

fn compute_hash(secret: &str, data: &str) -> Result<String, SrsError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| SrsError::Config(format!("HMAC key error: {e}")))?;
    mac.update(data.to_ascii_lowercase().as_bytes());
    let digest = mac.finalize().into_bytes();
    // 4-char base64url tag (24 bits) per SRS specification.
    let n = (u32::from(digest[0]) << 16) | (u32::from(digest[1]) << 8) | u32::from(digest[2]);
    let mut out = String::with_capacity(4);
    out.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
    out.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
    out.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
    out.push(BASE64URL_ALPHABET[(n & 0x3f) as usize] as char);
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}
