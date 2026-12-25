use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use x509_parser::prelude::FromDer;

use crate::tls::TlsError;

/// DANE TLSA certificate usage field (RFC 6698 §2.1.1 / RFC 7672).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum CertUsage {
    /// CA constraint (PKIX-TA).
    PkixTa = 0,
    /// Service certificate constraint (PKIX-EE).
    PkixEe = 1,
    /// Trust anchor assertion (DANE-TA).
    DaneTa = 2,
    /// Domain-issued certificate (DANE-EE) — most common for SMTP.
    DaneEe = 3,
}

impl CertUsage {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::PkixTa),
            1 => Ok(Self::PkixEe),
            2 => Ok(Self::DaneTa),
            3 => Ok(Self::DaneEe),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA cert usage {other}"
            ))),
        }
    }
}

/// DANE TLSA selector field (RFC 6698 §2.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Selector {
    /// Full DER-encoded X.509 certificate.
    FullCert = 0,
    /// DER-encoded SubjectPublicKeyInfo (SPKI).
    Spki = 1,
}

impl Selector {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::FullCert),
            1 => Ok(Self::Spki),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA selector {other}"
            ))),
        }
    }
}

/// DANE TLSA matching type field (RFC 6698 §2.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MatchingType {
    /// Exact match of selected bytes.
    Exact = 0,
    /// SHA-256 digest of selected bytes.
    Sha256 = 1,
    /// SHA-512 digest of selected bytes.
    Sha512 = 2,
}

impl MatchingType {
    pub fn from_u8(v: u8) -> Result<Self, TlsError> {
        match v {
            0 => Ok(Self::Exact),
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Sha512),
            other => Err(TlsError::InvalidTlsaRecord(format!(
                "unknown TLSA matching type {other}"
            ))),
        }
    }
}

/// Parsed DANE TLSA DNS record (`_25._tcp.<mx-host> IN TLSA ...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsaRecord {
    pub usage: CertUsage,
    pub selector: Selector,
    pub matching_type: MatchingType,
    pub certificate_data: Vec<u8>,
}

impl TlsaRecord {
    /// Construct a TLSA record directly from raw wire fields.
    pub fn from_raw(
        usage: u8,
        selector: u8,
        matching_type: u8,
        certificate_data: Vec<u8>,
    ) -> Result<Self, TlsError> {
        Ok(Self {
            usage: CertUsage::from_u8(usage)?,
            selector: Selector::from_u8(selector)?,
            matching_type: MatchingType::from_u8(matching_type)?,
            certificate_data,
        })
    }

    /// Build a TLSA record from an X.509 DER certificate using the given usage, selector, and matching type.
    pub fn from_cert_der(
        cert_der: &[u8],
        usage: CertUsage,
        selector: Selector,
        matching_type: MatchingType,
    ) -> Result<Self, TlsError> {
        let selected = extract_selected_bytes(cert_der, selector)?;
        let certificate_data = match matching_type {
            MatchingType::Exact => selected,
            MatchingType::Sha256 => Sha256::digest(&selected).to_vec(),
            MatchingType::Sha512 => Sha512::digest(&selected).to_vec(),
        };
        Ok(Self {
            usage,
            selector,
            matching_type,
            certificate_data,
        })
    }

    /// Parse standard DNS presentation format: `<usage> <selector> <matching_type> <hex-data>`.
    pub fn parse_presentation(input: &str) -> Result<Self, TlsError> {
        let parts: Vec<&str> = input.split_whitespace().collect();
        if parts.len() < 4 {
            return Err(TlsError::InvalidTlsaRecord(
                "expected at least 4 whitespace-separated fields".to_string(),
            ));
        }

        let usage = parts[0]
            .parse::<u8>()
            .map_err(|_| TlsError::InvalidTlsaRecord(format!("invalid usage '{}'", parts[0])))?;
        let selector = parts[1]
            .parse::<u8>()
            .map_err(|_| TlsError::InvalidTlsaRecord(format!("invalid selector '{}'", parts[1])))?;
        let matching_type = parts[2].parse::<u8>().map_err(|_| {
            TlsError::InvalidTlsaRecord(format!("invalid matching type '{}'", parts[2]))
        })?;

        let hex_str: String = parts[3..].concat();
        let certificate_data = decode_hex(&hex_str)?;

        let usage = CertUsage::from_u8(usage)?;
        let selector = Selector::from_u8(selector)?;
        let matching_type = MatchingType::from_u8(matching_type)?;

        match matching_type {
            MatchingType::Sha256 if certificate_data.len() != 32 => {
                return Err(TlsError::InvalidTlsaRecord(format!(
                    "SHA-256 TLSA digest must be 32 bytes, got {}",
                    certificate_data.len()
                )));
            }
            MatchingType::Sha512 if certificate_data.len() != 64 => {
                return Err(TlsError::InvalidTlsaRecord(format!(
                    "SHA-512 TLSA digest must be 64 bytes, got {}",
                    certificate_data.len()
                )));
            }
            _ => {}
        }

        Ok(Self {
            usage,
            selector,
            matching_type,
            certificate_data,
        })
    }

    /// Format the RFC 6698 DNS query name for an MX host and port (e.g. `_25._tcp.mx.example.com`).
    pub fn query_name(mx_host: &str, port: u16) -> String {
        let host = mx_host.trim().trim_end_matches('.').to_ascii_lowercase();
        format!("_{port}._tcp.{host}")
    }

    /// Verify raw selected bytes (full cert DER or SPKI DER) against this TLSA record.
    pub fn matches_bytes(&self, selected_der: &[u8]) -> bool {
        match self.matching_type {
            MatchingType::Exact => selected_der == self.certificate_data.as_slice(),
            MatchingType::Sha256 => {
                let digest = Sha256::digest(selected_der);
                digest.as_slice() == self.certificate_data.as_slice()
            }
            MatchingType::Sha512 => {
                let digest = Sha512::digest(selected_der);
                digest.as_slice() == self.certificate_data.as_slice()
            }
        }
    }

    /// Verify a DER-encoded X.509 certificate against this TLSA record, automatically
    /// extracting SubjectPublicKeyInfo (SPKI) when `selector == Selector::Spki`
    /// (supporting `3 1 1`, `3 1 2`, `2 1 1`, `3 0 1`, `2 0 1`, etc.).
    pub fn matches_cert_der(&self, cert_der: &[u8]) -> Result<bool, TlsError> {
        let selected = extract_selected_bytes(cert_der, self.selector)?;
        Ok(self.matches_bytes(&selected))
    }
}

/// Extract either the full DER certificate or its raw DER SubjectPublicKeyInfo (SPKI).
pub fn extract_selected_bytes(cert_der: &[u8], selector: Selector) -> Result<Vec<u8>, TlsError> {
    match selector {
        Selector::FullCert => Ok(cert_der.to_vec()),
        Selector::Spki => {
            let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
                .map_err(|e| TlsError::X509Parse(e.to_string()))?;
            Ok(cert.public_key().raw.to_vec())
        }
    }
}

/// Verify a peer certificate chain (leaf first, followed by intermediates/roots)
/// against a set of DANE TLSA records per RFC 7672.
///
/// - `DANE-EE` (usage 3) and `PKIX-EE` (usage 1) match against the leaf certificate.
/// - `DANE-TA` (usage 2) and `PKIX-TA` (usage 0) match against any certificate in the chain.
pub fn verify_dane_chain(
    records: &[TlsaRecord],
    cert_chain: &[CertificateDer<'_>],
) -> Result<bool, TlsError> {
    if records.is_empty() || cert_chain.is_empty() {
        return Ok(false);
    }

    let leaf = cert_chain[0].as_ref();
    for rec in records {
        match rec.usage {
            CertUsage::DaneEe | CertUsage::PkixEe => {
                if rec.matches_cert_der(leaf)? {
                    return Ok(true);
                }
            }
            CertUsage::DaneTa | CertUsage::PkixTa => {
                for cert in cert_chain {
                    if rec.matches_cert_der(cert.as_ref())? {
                        return Ok(true);
                    }
                }
            }
        }
    }

    Ok(false)
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, TlsError> {
    if !hex.len().is_multiple_of(2) {
        return Err(TlsError::InvalidTlsaRecord(
            "odd-length hex certificate association data".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(pair[0])?;
        let lo = from_hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8, TlsError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(TlsError::InvalidTlsaRecord(format!(
            "invalid hex byte 0x{other:02x}"
        ))),
    }
}

/// DNSSEC validation status of a TLSA DNS response (RFC 7672 §2.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecStatus {
    /// Response was cryptographically authenticated (DNSSEC AD / Secure).
    Authenticated,
    /// Zone is unsigned / DNSSEC-insecure; TLSA records MUST NOT be used for DANE.
    Insecure,
    /// DNSSEC validation failed (Bogus); delivery MUST fail or defer.
    Bogus,
}

/// Result of a DNSSEC-aware TLSA lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsaLookupResult {
    pub status: DnssecStatus,
    pub records: Vec<TlsaRecord>,
}
