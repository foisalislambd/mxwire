use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rsa::pkcs1v15::{SigningKey as RsaSigningKey, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::{AuthError, DnsResolver};

/// RFC 6376 canonicalization mode for headers and body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Canonicalization {
    Simple,
    Relaxed,
}

impl Canonicalization {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Relaxed => "relaxed",
        }
    }
}

/// Decode the first PEM block in `pem` to DER bytes.
fn decode_pem_block(pem: &str) -> Result<Vec<u8>, AuthError> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_block = true;
        } else if line.starts_with("-----END") {
            break;
        } else if in_block && !line.contains(':') {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return Err(AuthError::InvalidDkim("no PEM block found".to_string()));
    }
    B64.decode(&b64)
        .map_err(|e| AuthError::InvalidDkim(format!("invalid PEM base64: {e}")))
}

/// Ed25519 DKIM key pair (RFC 8463 `ed25519-sha256`).
#[derive(Debug, Clone)]
pub struct DkimKeyPair {
    signing_key: SigningKey,
}

impl DkimKeyPair {
    /// Generate a fresh Ed25519 DKIM key pair.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng));
        Self { signing_key }
    }

    /// Load a key pair from a base64-encoded 32-byte Ed25519 secret seed.
    /// A base64-encoded PKCS#8 DER document is also accepted.
    pub fn from_secret_base64(secret_b64: &str) -> Result<Self, AuthError> {
        let bytes = B64
            .decode(secret_b64.trim())
            .map_err(|e| AuthError::InvalidDkim(format!("invalid base64 secret: {e}")))?;
        Self::from_seed_or_pkcs8_der(&bytes)
    }

    fn from_seed_or_pkcs8_der(bytes: &[u8]) -> Result<Self, AuthError> {
        const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
        if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
            return Ok(Self {
                signing_key: SigningKey::from_bytes(&arr),
            });
        }
        // PKCS#8 (RFC 8410): SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 },
        // OCTET STRING { OCTET STRING seed } } — the seed is the trailing
        // `04 20 <32 bytes>` and the Ed25519 OID must be present.
        let has_oid = bytes.windows(ED25519_OID.len()).any(|w| w == ED25519_OID);
        if has_oid && bytes.len() >= 34 {
            let tail = &bytes[bytes.len() - 34..];
            if tail[0] == 0x04 && tail[1] == 0x20 {
                let arr: [u8; 32] = tail[2..].try_into().expect("32-byte tail");
                return Ok(Self {
                    signing_key: SigningKey::from_bytes(&arr),
                });
            }
        }
        Err(AuthError::InvalidDkim(
            "Ed25519 secret key must be a 32-byte seed or PKCS#8 document".to_string(),
        ))
    }

    /// Load a key pair from a PKCS#8 PEM document (`BEGIN PRIVATE KEY`),
    /// as produced by OpenSSL / most control panels.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, AuthError> {
        let der = decode_pem_block(pem)?;
        Self::from_seed_or_pkcs8_der(&der)
    }

    /// Load from whatever a key file contains: PKCS#8 PEM or a bare
    /// base64 seed (the format `mxwire dkim keygen` prints).
    pub fn from_key_material(material: &str) -> Result<Self, AuthError> {
        if material.contains("-----BEGIN") {
            Self::from_pkcs8_pem(material)
        } else {
            Self::from_secret_base64(material)
        }
    }

    /// Export the private key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> String {
        // RFC 8410 PKCS#8 prefix for Ed25519, then OCTET STRING wrapping the seed.
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&self.signing_key.to_bytes());
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            B64.encode(der)
        )
    }

    pub fn secret_base64(&self) -> String {
        B64.encode(self.signing_key.to_bytes())
    }

    pub fn public_base64(&self) -> String {
        B64.encode(self.signing_key.verifying_key().to_bytes())
    }

    /// Format the DNS TXT record value for `<selector>._domainkey.<domain>`.
    pub fn dns_txt_record(&self) -> String {
        format!("v=DKIM1; k=ed25519; p={}", self.public_base64())
    }
}

/// RSA-SHA256 DKIM key pair (RFC 6376 `rsa-sha256`).
#[derive(Debug, Clone)]
pub struct RsaDkimKeyPair {
    private_key: PrivateKey,
}

impl RsaDkimKeyPair {
    /// Generate a fresh RSA DKIM key pair (recommended 2048 bits for production).
    pub fn generate(bits: usize) -> Result<Self, AuthError> {
        let private_key = PrivateKey::new(&mut getrandom::SysRng, bits)
            .map_err(|e| AuthError::InvalidDkim(format!("RSA keygen failed: {e}")))?;
        Ok(Self { private_key })
    }

    /// Load an RSA private key from PKCS#8 PEM.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, AuthError> {
        let private_key = PrivateKey::from_pkcs8_pem(pem)
            .map_err(|e| AuthError::InvalidDkim(format!("invalid RSA PKCS#8 PEM: {e}")))?;
        Ok(Self { private_key })
    }

    /// Load an RSA private key from PKCS#8 or PKCS#1 (`BEGIN RSA PRIVATE KEY`) PEM.
    pub fn from_key_material(material: &str) -> Result<Self, AuthError> {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        if material.contains("BEGIN RSA PRIVATE KEY") {
            let private_key = PrivateKey::from_pkcs1_pem(material)
                .map_err(|e| AuthError::InvalidDkim(format!("invalid RSA PKCS#1 PEM: {e}")))?;
            Ok(Self { private_key })
        } else {
            Self::from_pkcs8_pem(material)
        }
    }

    /// Export the private key as PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String, AuthError> {
        self.private_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| AuthError::InvalidDkim(format!("RSA PEM export failed: {e}")))
    }

    /// Base64-encoded SubjectPublicKeyInfo (DER) for the DNS `p=` tag.
    pub fn public_base64(&self) -> Result<String, AuthError> {
        let spki = self
            .private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| AuthError::InvalidDkim(format!("RSA SPKI export failed: {e}")))?;
        Ok(B64.encode(spki.as_bytes()))
    }

    /// Format the DNS TXT record value for `<selector>._domainkey.<domain>`.
    pub fn dns_txt_record(&self) -> Result<String, AuthError> {
        Ok(format!("v=DKIM1; k=rsa; p={}", self.public_base64()?))
    }
}

/// Unified DKIM signing key supporting both `ed25519-sha256` and `rsa-sha256`.
#[derive(Debug, Clone)]
pub enum DkimSigningKey {
    Ed25519(DkimKeyPair),
    Rsa(RsaDkimKeyPair),
}

impl From<DkimKeyPair> for DkimSigningKey {
    fn from(k: DkimKeyPair) -> Self {
        Self::Ed25519(k)
    }
}

impl From<RsaDkimKeyPair> for DkimSigningKey {
    fn from(k: RsaDkimKeyPair) -> Self {
        Self::Rsa(k)
    }
}

impl DkimSigningKey {
    /// Sign canonicalized header input, returning base64 signature.
    /// Ed25519 signs SHA-256(input) per RFC 8463; RSA is RSASSA-PKCS1-v1_5
    /// with SHA-256 per RFC 6376. Shared by DKIM and ARC (RFC 8617).
    pub(crate) fn sign_canonical(&self, input: &[u8]) -> String {
        match self {
            Self::Ed25519(kp) => {
                let digest = Sha256::digest(input);
                B64.encode(kp.signing_key.sign(&digest).to_bytes())
            }
            Self::Rsa(kp) => {
                let signing_key = RsaSigningKey::<rsa::sha2::Sha256>::new(kp.private_key.clone());
                let sig = signing_key.sign_with_rng(
                    &mut rsa::rand_core::UnwrapErr(getrandom::SysRng),
                    input,
                );
                B64.encode(sig.to_bytes())
            }
        }
    }

    pub fn algorithm_name(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ed25519-sha256",
            Self::Rsa(_) => "rsa-sha256",
        }
    }
}

/// Outcome of DKIM signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkimResult {
    Pass { domain: String, selector: String },
    Fail { reason: String },
    None,
    TempError,
    PermError(String),
}

/// RFC 6376 / RFC 8463 DKIM signer supporting `ed25519-sha256` and `rsa-sha256`
/// with `relaxed/relaxed` canonicalization.
///
/// Dual signing: attach a second key with [`DkimSigner::with_second_key`]
/// (conventionally Ed25519 selector `mailox` plus RSA selector `mailox-rsa`
/// for the same domain, so receivers that cannot verify Ed25519 still get a
/// valid RSA signature). [`DkimSigner::sign_message`] then prepends one
/// `DKIM-Signature` header per configured key, adding only the signatures
/// that are not already present.
#[derive(Debug, Clone)]
pub struct DkimSigner {
    pub domain: String,
    pub selector: String,
    pub headers: Vec<String>,
    pub key: DkimSigningKey,
    /// Optional second signing key with its own selector (dual signing).
    second: Option<(String, DkimSigningKey)>,
}

impl DkimSigner {
    pub fn new(
        domain: impl Into<String>,
        selector: impl Into<String>,
        key: impl Into<DkimSigningKey>,
    ) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            selector: selector.into(),
            headers: vec![
                "from".to_string(),
                "to".to_string(),
                "subject".to_string(),
                "date".to_string(),
                "message-id".to_string(),
            ],
            key: key.into(),
            second: None,
        }
    }

    /// Attach a second signing key under its own selector for dual signing
    /// (e.g. primary Ed25519 `mailox` + second RSA `mailox-rsa`).
    ///
    /// The second selector must differ from the primary selector; each
    /// selector needs its own DNS TXT record at
    /// `<selector>._domainkey.<domain>`.
    pub fn with_second_key(
        mut self,
        selector: impl Into<String>,
        key: impl Into<DkimSigningKey>,
    ) -> Result<Self, AuthError> {
        let selector = selector.into();
        if selector.trim().is_empty() {
            return Err(AuthError::InvalidDkim(
                "second DKIM selector must not be empty".to_string(),
            ));
        }
        if selector == self.selector {
            return Err(AuthError::InvalidDkim(format!(
                "second DKIM selector '{selector}' duplicates the primary selector"
            )));
        }
        self.second = Some((selector, key.into()));
        Ok(self)
    }

    /// All configured `(selector, algorithm)` pairs, primary first.
    pub fn identities(&self) -> Vec<(&str, &'static str)> {
        let mut out = vec![(self.selector.as_str(), self.key.algorithm_name())];
        if let Some((selector, key)) = &self.second {
            out.push((selector.as_str(), key.algorithm_name()));
        }
        out
    }

    /// Whether dual signing is configured (a second key is attached).
    pub fn is_dual(&self) -> bool {
        self.second.is_some()
    }

    /// Sign an RFC 5322 raw email message with the primary key and return
    /// the formatted `DKIM-Signature` header line.
    pub fn sign(&self, raw_message: &[u8]) -> Result<String, AuthError> {
        self.sign_with(&self.selector, &self.key, raw_message)
    }

    /// Sign with every configured key (primary + second, when attached) and
    /// return one `DKIM-Signature` header line per key, primary first.
    /// Signatures already present on the message are not filtered here;
    /// see [`DkimSigner::sign_message`] for the idempotent form.
    pub fn sign_all(&self, raw_message: &[u8]) -> Result<Vec<String>, AuthError> {
        let mut out = vec![self.sign(raw_message)?];
        if let Some((selector, key)) = &self.second {
            out.push(self.sign_with(selector, key, raw_message)?);
        }
        Ok(out)
    }

    fn sign_with(
        &self,
        selector: &str,
        key: &DkimSigningKey,
        raw_message: &[u8],
    ) -> Result<String, AuthError> {
        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let parsed_headers = parse_headers(headers_raw);

        let canon_body = canonicalize_body_relaxed(body_raw);
        let body_hash = B64.encode(Sha256::digest(&canon_body));

        let mut signed_names = Vec::new();
        let mut signing_input = Vec::new();

        for wanted in &self.headers {
            let wanted_lc = wanted.to_ascii_lowercase();
            if let Some((name, val)) = parsed_headers
                .iter()
                .rev()
                .find(|(n, _)| n.eq_ignore_ascii_case(&wanted_lc))
            {
                signed_names.push(wanted_lc);
                signing_input.extend_from_slice(canonicalize_header_relaxed(name, val).as_bytes());
                signing_input.extend_from_slice(b"\r\n");
            }
        }

        if signed_names.is_empty() {
            return Err(AuthError::InvalidDkim(
                "no signable headers found in message".to_string(),
            ));
        }

        let header_list = signed_names.join(":");
        let alg = key.algorithm_name();
        let dkim_value_without_b = format!(
            "v=1; a={alg}; c=relaxed/relaxed; d={}; s={}; h={}; bh={}; b=",
            self.domain, selector, header_list, body_hash
        );

        signing_input.extend_from_slice(
            canonicalize_header_relaxed("dkim-signature", &dkim_value_without_b).as_bytes(),
        );

        let sig_b64 = key.sign_canonical(&signing_input);

        Ok(format!("DKIM-Signature: {dkim_value_without_b}{sig_b64}"))
    }

    /// ARC signer reusing this DKIM identity (primary key/selector).
    /// ARC uses the same DNS key record shape, so forwarding can be
    /// sealed without provisioning a separate selector.
    pub fn to_arc_signer(&self, authserv_id: &str) -> crate::auth::ArcSigner {
        crate::auth::ArcSigner::new(
            self.domain.clone(),
            self.selector.clone(),
            authserv_id.to_string(),
            self.key.clone(),
        )
    }

    /// Whether this signer should sign mail from `sender` (exact domain or subdomain).
    pub fn covers_sender(&self, sender: &str) -> bool {
        let Some((_, domain)) = sender.rsplit_once('@') else {
            return false;
        };
        let domain = domain.trim().trim_end_matches('>').to_ascii_lowercase();
        domain == self.domain || domain.ends_with(&format!(".{}", self.domain))
    }

    fn has_signature(&self, raw_message: &[u8], selector: &str) -> bool {
        let (headers_raw, _) = split_headers_and_body(raw_message);
        parse_headers(headers_raw).iter().any(|(name, value)| {
            if !name.eq_ignore_ascii_case("dkim-signature") {
                return false;
            }
            let tags = parse_tag_list(value);
            tags.get("d")
                .is_some_and(|d| d.eq_ignore_ascii_case(&self.domain))
                && tags.get("s").is_some_and(|s| s == selector)
        })
    }

    /// Whether `raw_message` already carries every configured signature
    /// (primary, plus the second key's when dual signing is configured).
    /// A partially signed message (e.g. Ed25519 present, RSA missing)
    /// returns `false` so [`DkimSigner::sign_message`] can complete it.
    pub fn already_signed(&self, raw_message: &[u8]) -> bool {
        self.has_signature(raw_message, &self.selector)
            && self
                .second
                .as_ref()
                .is_none_or(|(selector, _)| self.has_signature(raw_message, selector))
    }

    /// Sign `raw_message` and return a new buffer with the missing
    /// `DKIM-Signature` header(s) prepended: one per configured key that is
    /// not already present, so re-signing never stacks duplicates and a
    /// partially signed message only gains the missing signature.
    pub fn sign_message(&self, raw_message: &[u8]) -> Result<Vec<u8>, AuthError> {
        let mut headers = Vec::new();
        if !self.has_signature(raw_message, &self.selector) {
            headers.push(self.sign(raw_message)?);
        }
        if let Some((selector, key)) = &self.second {
            if !self.has_signature(raw_message, selector) {
                headers.push(self.sign_with(selector, key, raw_message)?);
            }
        }
        if headers.is_empty() {
            return Ok(raw_message.to_vec());
        }
        let mut out = Vec::with_capacity(
            headers.iter().map(|h| h.len() + 2).sum::<usize>() + raw_message.len(),
        );
        for header in &headers {
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(raw_message);
        Ok(out)
    }
}

/// Verify the first `DKIM-Signature` header in an RFC 5322 message using
/// `DnsResolver`. Supports both `ed25519-sha256` and `rsa-sha256`.
/// For dual-signed mail use [`verify_dkim_all`].
pub async fn verify_dkim<R: DnsResolver + ?Sized>(resolver: &R, raw_message: &[u8]) -> DkimResult {
    verify_dkim_all(resolver, raw_message)
        .await
        .into_iter()
        .next()
        .unwrap_or(DkimResult::None)
}

/// Verify every `DKIM-Signature` header in an RFC 5322 message (dual
/// Ed25519 + RSA signing produces two), one result per header in message
/// order. Empty when the message carries no signature.
pub async fn verify_dkim_all<R: DnsResolver + ?Sized>(resolver: &R, raw_message: &[u8]) -> Vec<DkimResult> {
    let (headers_raw, body_raw) = split_headers_and_body(raw_message);
    let parsed_headers = parse_headers(headers_raw);

    let mut results = Vec::new();
    for (name, sig_val) in &parsed_headers {
        if name.eq_ignore_ascii_case("dkim-signature") {
            results.push(verify_one(resolver, &parsed_headers, body_raw, sig_val).await);
        }
    }
    results
}

async fn verify_one<R: DnsResolver + ?Sized>(
    resolver: &R,
    parsed_headers: &[(String, String)],
    body_raw: &[u8],
    sig_val: &str,
) -> DkimResult {
    let tags = parse_tag_list(sig_val);
    let alg = tags
        .get("a")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let Some(domain) = tags.get("d").map(|s| s.to_ascii_lowercase()) else {
        return DkimResult::PermError("missing d= tag".to_string());
    };
    let Some(selector) = tags.get("s").cloned() else {
        return DkimResult::PermError("missing s= tag".to_string());
    };
    let Some(bh_expected) = tags.get("bh") else {
        return DkimResult::PermError("missing bh= tag".to_string());
    };
    let Some(b_val) = tags.get("b") else {
        return DkimResult::PermError("missing b= tag".to_string());
    };
    let Some(h_val) = tags.get("h") else {
        return DkimResult::PermError("missing h= tag".to_string());
    };

    // Verify body hash
    let canon_body = canonicalize_body_relaxed(body_raw);
    let bh_actual = B64.encode(Sha256::digest(&canon_body));
    if bh_actual != bh_expected.replace(char::is_whitespace, "") {
        return DkimResult::Fail {
            reason: "body hash mismatch".to_string(),
        };
    }

    // Lookup public key from DNS: <selector>._domainkey.<domain>
    let query = format!("{selector}._domainkey.{domain}");
    let Ok(txt_records) = resolver.lookup_txt(&query).await else {
        return DkimResult::TempError;
    };
    let Some(pub_txt) = txt_records.first() else {
        return DkimResult::PermError(format!("no DKIM DNS record at {query}"));
    };
    let pub_tags = parse_tag_list(pub_txt);
    let Some(p_val) = pub_tags.get("p") else {
        return DkimResult::PermError("missing p= public key in DNS record".to_string());
    };

    let Ok(pk_bytes) = B64.decode(p_val.replace(char::is_whitespace, "")) else {
        return DkimResult::PermError("invalid base64 in p=".to_string());
    };

    // Reconstruct signing input
    let mut signing_input = Vec::new();
    for h_name in h_val.split(':').map(str::trim) {
        if let Some((name, val)) = parsed_headers
            .iter()
            .rev()
            .find(|(n, _)| n.eq_ignore_ascii_case(h_name))
        {
            signing_input.extend_from_slice(canonicalize_header_relaxed(name, val).as_bytes());
            signing_input.extend_from_slice(b"\r\n");
        }
    }

    let stripped_sig_header = strip_b_tag_value(sig_val);
    signing_input.extend_from_slice(
        canonicalize_header_relaxed("dkim-signature", &stripped_sig_header).as_bytes(),
    );

    let Ok(sig_bytes) = B64.decode(b_val.replace(char::is_whitespace, "")) else {
        return DkimResult::Fail {
            reason: "invalid base64 signature".to_string(),
        };
    };

    match alg.as_str() {
        "ed25519-sha256" => {
            let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
                return DkimResult::PermError("invalid Ed25519 public key length".to_string());
            };
            let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_arr) else {
                return DkimResult::PermError("malformed Ed25519 public key".to_string());
            };
            let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
                return DkimResult::Fail {
                    reason: "invalid Ed25519 signature length".to_string(),
                };
            };
            let sig = Signature::from_bytes(&sig_arr);
            let digest = Sha256::digest(&signing_input);
            match verifying_key.verify(&digest, &sig) {
                Ok(()) => DkimResult::Pass { domain, selector },
                Err(_) => DkimResult::Fail {
                    reason: "cryptographic signature verification failed".to_string(),
                },
            }
        }
        "rsa-sha256" => {
            let Ok(pub_key) = PublicKey::from_public_key_der(&pk_bytes) else {
                return DkimResult::PermError("malformed RSA SPKI public key".to_string());
            };
            let verifying_key = RsaVerifyingKey::<rsa::sha2::Sha256>::new(pub_key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()) else {
                return DkimResult::Fail {
                    reason: "invalid RSA signature length".to_string(),
                };
            };
            match verifying_key.verify(&signing_input, &sig) {
                Ok(()) => DkimResult::Pass { domain, selector },
                Err(_) => DkimResult::Fail {
                    reason: "RSA signature verification failed".to_string(),
                },
            }
        }
        other => DkimResult::PermError(format!("unsupported DKIM algorithm '{other}'")),
    }
}

/// Verify a base64 signature over canonicalized input against a DNS `p=`
/// public key. `Ok(true/false)` = cryptographic verdict; `Err` = malformed
/// key/signature material. Shared by DKIM and ARC verification.
pub(crate) fn verify_canonical(
    alg: &str,
    pk_bytes: &[u8],
    sig_b64: &str,
    input: &[u8],
) -> Result<bool, String> {
    let sig_bytes = B64
        .decode(sig_b64.replace(char::is_whitespace, ""))
        .map_err(|_| "invalid base64 signature".to_string())?;
    match alg {
        "ed25519-sha256" => {
            let pk_arr: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| "invalid Ed25519 public key length".to_string())?;
            let verifying_key = VerifyingKey::from_bytes(&pk_arr)
                .map_err(|_| "malformed Ed25519 public key".to_string())?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| "invalid Ed25519 signature length".to_string())?;
            let sig = Signature::from_bytes(&sig_arr);
            let digest = Sha256::digest(input);
            Ok(verifying_key.verify(&digest, &sig).is_ok())
        }
        "rsa-sha256" => {
            let pub_key = PublicKey::from_public_key_der(pk_bytes)
                .map_err(|_| "malformed RSA SPKI public key".to_string())?;
            let verifying_key = RsaVerifyingKey::<rsa::sha2::Sha256>::new(pub_key);
            let sig = rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice())
                .map_err(|_| "invalid RSA signature length".to_string())?;
            Ok(verifying_key.verify(input, &sig).is_ok())
        }
        other => Err(format!("unsupported algorithm '{other}'")),
    }
}

pub(crate) fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, b"")
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn parse_headers(raw: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(raw);
    let mut headers: Vec<(String, String)> = Vec::new();

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, val)) = headers.last_mut() {
                val.push(' ');
                val.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            headers.push((name.trim().to_string(), val.trim().to_string()));
        }
    }
    headers
}

pub(crate) fn canonicalize_header_relaxed(name: &str, value: &str) -> String {
    let lc_name = name.trim().to_ascii_lowercase();
    let collapsed: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    format!("{lc_name}:{collapsed}")
}

pub(crate) fn canonicalize_body_relaxed(body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            let l = l.trim_end_matches('\r');
            let mut out = String::new();
            let mut prev_ws = false;
            for ch in l.chars() {
                if ch == ' ' || ch == '\t' {
                    if !prev_ws {
                        out.push(' ');
                        prev_ws = true;
                    }
                } else {
                    out.push(ch);
                    prev_ws = false;
                }
            }
            out.trim_end_matches(' ').to_string()
        })
        .collect();

    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    if lines.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub(crate) fn parse_tag_list(input: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for part in input.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    map
}

pub(crate) fn strip_b_tag_value(sig_val: &str) -> String {
    let mut parts = Vec::new();
    for part in sig_val.split(';') {
        if let Some((k, _)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("b") {
                parts.push(format!("{k}="));
                continue;
            }
        }
        parts.push(part.to_string());
    }
    parts.join(";")
}
