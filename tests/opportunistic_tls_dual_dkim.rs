//! Opportunistic outbound TLS fallback (Postfix `may`) and dual
//! Ed25519 + RSA DKIM signing.
//!
//! Regression context: a remote MX with an expired certificate
//! (verifier.port25.com) used to defer mail forever because the configured
//! `tls_level = "mta_sts"` was treated as "verify every MX" and a
//! handshake/certificate failure had no plaintext fallback.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use mxwire::auth::{
    verify_dkim_all, DkimKeyPair, DkimResult, DkimSigner, MemoryDnsResolver, RsaDkimKeyPair,
};
use mxwire::client::{
    AuthCredentials, ClientConfigOptions, MxTarget, OutboundMessage, SmtpClient, StaticMxResolver,
};
use mxwire::proto::{ForwardPath, ReversePath};
use mxwire::tls::{
    build_client_config_with_roots, build_server_config_from_pem, EffectiveTlsPolicy, MtaStsPolicy,
    PolicyEngine, TlsError, TlsPolicyResolver, TlsPolicySource, TlsSecurityLevel, TlsaRecord,
};
use rustls::RootCertStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Fake remote MTA
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartTlsBehaviour {
    /// Advertise STARTTLS, reply 220, then speak garbage instead of TLS.
    GarbageHandshake,
    /// Advertise STARTTLS but refuse it with 454.
    Refuse,
    /// Advertise STARTTLS and upgrade with the configured server config
    /// (used with an expired leaf certificate).
    RealTls,
    /// Do not advertise STARTTLS at all.
    NotAdvertised,
}

#[derive(Debug, Default, Clone)]
struct ConnLog {
    commands: Vec<String>,
    data: String,
    tls: bool,
}

struct FakeMta {
    port: u16,
    logs: Arc<Mutex<Vec<ConnLog>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl FakeMta {
    async fn start(
        behaviour: StartTlsBehaviour,
        server_tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let logs_task = Arc::clone(&logs);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let log = handle_conn(stream, behaviour, server_tls.clone()).await;
                logs_task.lock().unwrap().push(log);
            }
        });
        Self { port, logs, handle }
    }

    fn target(&self) -> MxTarget {
        MxTarget::new("localhost", 10, self.port)
    }

    fn logs(&self) -> Vec<ConnLog> {
        self.logs.lock().unwrap().clone()
    }

    async fn stop(self) -> Vec<ConnLog> {
        // Give the accept loop a moment to record the last connection.
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.handle.abort();
        self.logs()
    }
}

async fn read_line<R: tokio::io::AsyncRead + Unpin>(reader: &mut BufReader<R>) -> Option<String> {
    let mut line = String::new();
    match tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await {
        Ok(Ok(0) | Err(_)) | Err(_) => None,
        Ok(Ok(_)) => Some(line.trim_end_matches(['\r', '\n']).to_string()),
    }
}

async fn smtp_session<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    log: &mut ConnLog,
    advertise_starttls: bool,
) -> bool {
    // Returns true if the client asked for STARTTLS.
    loop {
        let Some(line) = read_line(reader).await else {
            return false;
        };
        let upper = line.to_ascii_uppercase();
        log.commands.push(line);
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let reply = if advertise_starttls {
                "250-localhost\r\n250 STARTTLS\r\n"
            } else {
                "250 localhost\r\n"
            };
            let _ = reader.get_mut().write_all(reply.as_bytes()).await;
        } else if upper == "STARTTLS" {
            return true;
        } else if upper.starts_with("MAIL FROM") || upper.starts_with("RCPT TO") {
            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
        } else if upper == "DATA" {
            let _ = reader
                .get_mut()
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await;
            loop {
                let Some(data_line) = read_line(reader).await else {
                    return false;
                };
                if data_line == "." {
                    break;
                }
                log.data.push_str(&data_line);
                log.data.push('\n');
            }
            let _ = reader.get_mut().write_all(b"250 OK queued\r\n").await;
        } else if upper.starts_with("AUTH") {
            let _ = reader
                .get_mut()
                .write_all(b"235 Authentication successful\r\n")
                .await;
        } else if upper == "QUIT" {
            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
            return false;
        } else if upper == "RSET" {
            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
        } else {
            let _ = reader
                .get_mut()
                .write_all(b"502 Command not implemented\r\n")
                .await;
        }
    }
}

async fn handle_conn(
    stream: TcpStream,
    behaviour: StartTlsBehaviour,
    server_tls: Option<Arc<rustls::ServerConfig>>,
) -> ConnLog {
    let mut log = ConnLog::default();
    let mut reader = BufReader::new(stream);
    let _ = reader
        .get_mut()
        .write_all(b"220 localhost ESMTP fake\r\n")
        .await;
    let advertise = behaviour != StartTlsBehaviour::NotAdvertised;
    let wants_tls = smtp_session(&mut reader, &mut log, advertise).await;
    if !wants_tls {
        return log;
    }
    match behaviour {
        StartTlsBehaviour::Refuse => {
            let _ = reader
                .get_mut()
                .write_all(b"454 TLS not available\r\n")
                .await;
            // Client should hang up and retry in plaintext on a new conn.
            let _ = smtp_session(&mut reader, &mut log, false).await;
        }
        StartTlsBehaviour::GarbageHandshake => {
            let _ = reader.get_mut().write_all(b"220 Ready\r\n").await;
            let _ = reader
                .get_mut()
                .write_all(b"THIS IS NOT A TLS HANDSHAKE\r\n")
                .await;
            let _ = reader.get_mut().shutdown().await;
        }
        StartTlsBehaviour::RealTls => {
            let _ = reader.get_mut().write_all(b"220 Ready\r\n").await;
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls.expect("tls config"));
            // A rejected handshake (e.g. expired cert) just ends the conn.
            if let Ok(Ok(tls_stream)) =
                tokio::time::timeout(Duration::from_secs(5), acceptor.accept(reader.into_inner()))
                    .await
            {
                log.tls = true;
                let mut tls_reader = BufReader::new(tls_stream);
                let _ = smtp_session(&mut tls_reader, &mut log, false).await;
            }
        }
        StartTlsBehaviour::NotAdvertised => {}
    }
    log
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn message() -> OutboundMessage {
    OutboundMessage {
        mail_from: ReversePath::parse("<alice@example.com>").unwrap(),
        rcpt_to: vec![ForwardPath::parse("<bob@example.org>").unwrap()],
        raw_data: b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: hi\r\n\r\nhello\r\n"
            .to_vec(),
    }
}

fn client(level: TlsSecurityLevel) -> SmtpClient {
    SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mail.example.com".to_string(),
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        tls_level: level,
        auth: None,
    })
    .unwrap()
}

/// CA + expired leaf for `localhost`; client roots trust the CA, so the
/// *only* validation failure is expiry (the port25 scenario).
fn expired_leaf_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    leaf_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let chain_pem = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
    let server_tls =
        build_server_config_from_pem(chain_pem.as_bytes(), leaf_key.serialize_pem().as_bytes())
            .unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let client_tls = build_client_config_with_roots(roots).unwrap();
    (server_tls, client_tls)
}

fn client_with_roots(level: TlsSecurityLevel, client_tls: Arc<rustls::ClientConfig>) -> SmtpClient {
    SmtpClient::with_tls_config(
        ClientConfigOptions {
            ehlo_domain: "mail.example.com".to_string(),
            connect_timeout: Duration::from_secs(5),
            command_timeout: Duration::from_secs(5),
            tls_level: level,
            auth: None,
        },
        client_tls,
    )
}

// ---------------------------------------------------------------------------
// Opportunistic fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn may_broken_handshake_falls_back_to_plaintext_once() {
    let mta = FakeMta::start(StartTlsBehaviour::GarbageHandshake, None).await;
    let report = client(TlsSecurityLevel::May)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap();
    assert!(!report.tls_used);
    assert!(report.tls_fallback);
    assert_eq!(report.response_code, 250);

    let logs = mta.stop().await;
    assert_eq!(logs.len(), 2, "exactly one plaintext retry: {logs:?}");
    assert!(logs[0].commands.iter().any(|c| c == "STARTTLS"));
    assert_eq!(logs[0].data, "");
    // Fallback connection must not try STARTTLS again (bounded, no loop),
    // even though the fake MTA advertises it again.
    assert!(!logs[1].commands.iter().any(|c| c == "STARTTLS"));
    assert!(logs[1].data.contains("hello"));
}

#[tokio::test]
async fn may_starttls_refused_falls_back_to_plaintext() {
    let mta = FakeMta::start(StartTlsBehaviour::Refuse, None).await;
    let report = client(TlsSecurityLevel::May)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap();
    assert!(!report.tls_used);
    assert!(report.tls_fallback);
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 2);
    assert!(logs[1].data.contains("hello"));
}

#[tokio::test]
async fn dane_expired_certificate_falls_back_to_plaintext() {
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    // `dane` without TLSA records verifies PKIX, so the expired leaf fails
    // validation; opportunistic semantics then retry once in plaintext
    // instead of deferring forever.
    let report = client_with_roots(TlsSecurityLevel::Dane, client_tls)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap();
    assert!(!report.tls_used);
    assert!(report.tls_fallback);
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 2, "{logs:?}");
    assert!(logs[1].data.contains("hello"));
}

#[tokio::test]
async fn may_expired_certificate_still_delivers_over_unverified_tls() {
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    // Postfix `may` does not verify: encryption with an expired cert beats
    // plaintext, and must not defer.
    let report = client_with_roots(TlsSecurityLevel::May, client_tls)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap();
    assert!(report.tls_used);
    assert!(!report.tls_fallback);
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1);
    assert!(logs[0].tls);
    assert!(logs[0].data.contains("hello"));
}

#[tokio::test]
async fn verify_expired_certificate_defers_without_plaintext() {
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    let err = client_with_roots(TlsSecurityLevel::Verify, client_tls)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap_err();
    assert_ne!(err.to_string(), "");
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1, "no plaintext retry under verify: {logs:?}");
    assert_eq!(logs[0].data, "");
}

#[tokio::test]
async fn encrypt_broken_handshake_defers_without_plaintext() {
    let mta = FakeMta::start(StartTlsBehaviour::GarbageHandshake, None).await;
    let err = client(TlsSecurityLevel::Encrypt)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap_err();
    assert_ne!(err.to_string(), "");
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1, "explicit encrypt never falls back: {logs:?}");
    assert_eq!(logs[0].data, "");
}

#[tokio::test]
async fn mta_sts_enforce_policy_expired_certificate_defers() {
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    let policy = EffectiveTlsPolicy {
        domain: "example.org".to_string(),
        level: TlsSecurityLevel::MtaSts,
        require_tls: true,
        verify_cert: true,
        source: TlsPolicySource::MtaSts(
            MtaStsPolicy::parse("version: STSv1\nmode: enforce\nmx: localhost\nmax_age: 86400\n")
                .unwrap(),
        ),
    };
    let err = client_with_roots(TlsSecurityLevel::May, client_tls)
        .deliver_with_policy(&mta.target(), &message(), &policy)
        .await
        .unwrap_err();
    assert_ne!(err.to_string(), "");
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1, "MTA-STS enforce never falls back: {logs:?}");
    assert_eq!(logs[0].data, "");
}

#[tokio::test]
async fn auth_credentials_never_fall_back_to_plaintext() {
    let mta = FakeMta::start(StartTlsBehaviour::GarbageHandshake, None).await;
    let client = SmtpClient::new(ClientConfigOptions {
        ehlo_domain: "mail.example.com".to_string(),
        connect_timeout: Duration::from_secs(5),
        command_timeout: Duration::from_secs(5),
        tls_level: TlsSecurityLevel::May,
        auth: Some(AuthCredentials {
            username: "alice@example.com".to_string(),
            password: "secret".to_string(),
        }),
    })
    .unwrap();
    let err = client
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap_err();
    assert_ne!(err.to_string(), "");
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1, "no plaintext AUTH retry: {logs:?}");
    assert!(
        !logs[0]
            .commands
            .iter()
            .any(|c| c.to_ascii_uppercase().starts_with("AUTH")),
        "credentials must not be sent: {logs:?}"
    );
}

#[tokio::test]
async fn may_no_starttls_advertised_delivers_plaintext() {
    let mta = FakeMta::start(StartTlsBehaviour::NotAdvertised, None).await;
    let report = client(TlsSecurityLevel::May)
        .deliver_to_target(&mta.target(), &message())
        .await
        .unwrap();
    assert!(!report.tls_used);
    assert!(!report.tls_fallback);
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1);
    assert!(logs[0].data.contains("hello"));
}

// ---------------------------------------------------------------------------
// Policy engine semantics + deliver_via_mx wiring
// ---------------------------------------------------------------------------

struct StaticPolicyResolver {
    sts: Option<(String, MtaStsPolicy)>,
}

#[async_trait]
impl TlsPolicyResolver for StaticPolicyResolver {
    async fn lookup_tlsa(&self, _mx_host: &str, _port: u16) -> Result<Vec<TlsaRecord>, TlsError> {
        Ok(Vec::new())
    }

    async fn lookup_mta_sts(
        &self,
        _domain: &str,
    ) -> Result<Option<(String, MtaStsPolicy)>, TlsError> {
        Ok(self.sts.clone())
    }
}

#[tokio::test]
async fn policy_engine_default_mta_sts_without_policy_is_opportunistic() {
    let resolver = StaticPolicyResolver { sts: None };
    for default in [TlsSecurityLevel::MtaSts, TlsSecurityLevel::Dane] {
        let engine = PolicyEngine::new(default);
        let effective = engine
            .resolve(&resolver, "example.org", "mx.example.org", 25)
            .await
            .unwrap();
        assert_eq!(
            effective.level,
            TlsSecurityLevel::May,
            "default {default:?}"
        );
        assert!(!effective.require_tls);
        assert!(!effective.verify_cert);
    }
}

#[tokio::test]
async fn policy_engine_enforce_upgrades_and_testing_does_not_downgrade_verify() {
    let enforce =
        MtaStsPolicy::parse("version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 86400\n")
            .unwrap();
    let resolver = StaticPolicyResolver {
        sts: Some(("id1".to_string(), enforce)),
    };
    let engine = PolicyEngine::new(TlsSecurityLevel::MtaSts);
    let effective = engine
        .resolve(&resolver, "example.org", "mx.example.org", 25)
        .await
        .unwrap();
    assert_eq!(effective.level, TlsSecurityLevel::MtaSts);
    assert!(effective.require_tls);
    assert!(effective.verify_cert);

    let testing =
        MtaStsPolicy::parse("version: STSv1\nmode: testing\nmx: mx.example.org\nmax_age: 86400\n")
            .unwrap();
    let resolver = StaticPolicyResolver {
        sts: Some(("id2".to_string(), testing)),
    };
    let engine = PolicyEngine::new(TlsSecurityLevel::Verify);
    let effective = engine
        .resolve(&resolver, "example.org", "mx.example.org", 25)
        .await
        .unwrap();
    assert_eq!(effective.level, TlsSecurityLevel::Verify);
    assert!(effective.require_tls);
}

#[tokio::test]
async fn deliver_via_mx_mta_sts_config_no_published_policy_no_defer_loop() {
    // The live regression: config tls_level=mta_sts, recipient domain
    // publishes no MTA-STS/DANE, remote cert expired -> deliver (over
    // unverified TLS), do not defer.
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    let mut mx = StaticMxResolver::new();
    mx.add_route("example.org", vec![mta.target()]);
    let client = client_with_roots(TlsSecurityLevel::MtaSts, client_tls).with_tls_policy(
        Arc::new(PolicyEngine::new(TlsSecurityLevel::MtaSts)),
        Arc::new(StaticPolicyResolver { sts: None }),
    );
    let report = client
        .deliver_via_mx(&mx, "example.org", &message())
        .await
        .unwrap();
    assert!(report.tls_used);
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1);
    assert!(logs[0].data.contains("hello"));
}

#[tokio::test]
async fn deliver_via_mx_mta_sts_enforce_expired_certificate_defers() {
    let (server_tls, client_tls) = expired_leaf_tls();
    let mta = FakeMta::start(StartTlsBehaviour::RealTls, Some(server_tls)).await;
    let mut mx = StaticMxResolver::new();
    mx.add_route("example.org", vec![mta.target()]);
    let enforce =
        MtaStsPolicy::parse("version: STSv1\nmode: enforce\nmx: localhost\nmax_age: 86400\n")
            .unwrap();
    let client = client_with_roots(TlsSecurityLevel::MtaSts, client_tls).with_tls_policy(
        Arc::new(PolicyEngine::new(TlsSecurityLevel::MtaSts)),
        Arc::new(StaticPolicyResolver {
            sts: Some(("id1".to_string(), enforce)),
        }),
    );
    let err = client
        .deliver_via_mx(&mx, "example.org", &message())
        .await
        .unwrap_err();
    assert_ne!(err.to_string(), "");
    let logs = mta.stop().await;
    assert_eq!(logs.len(), 1, "enforce: no plaintext fallback: {logs:?}");
    assert_eq!(logs[0].data, "");
}

// ---------------------------------------------------------------------------
// Dual DKIM
// ---------------------------------------------------------------------------

const RAW: &[u8] = b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Dual\r\nDate: Fri, 25 Dec 2026 10:00:00 +0600\r\nMessage-ID: <1@example.com>\r\n\r\nhello dual\r\n";

async fn dual_signer() -> (DkimSigner, MemoryDnsResolver) {
    // Existing key formats: Ed25519 base64 seed, RSA PKCS#8 PEM.
    let ed = DkimKeyPair::generate();
    let ed_seed_b64 = ed.secret_base64();
    let ed_loaded = DkimKeyPair::from_secret_base64(&ed_seed_b64).unwrap();

    let rsa = RsaDkimKeyPair::generate(2048).unwrap();
    let rsa_pem = rsa.to_pkcs8_pem().unwrap();
    let rsa_loaded = RsaDkimKeyPair::from_key_material(&rsa_pem).unwrap();

    let dns = MemoryDnsResolver::new();
    dns.add_txt("mailox._domainkey.example.com", ed.dns_txt_record())
        .await;
    dns.add_txt(
        "mailox-rsa._domainkey.example.com",
        rsa.dns_txt_record().unwrap(),
    )
    .await;

    let signer = DkimSigner::new("example.com", "mailox", ed_loaded)
        .with_second_key("mailox-rsa", rsa_loaded)
        .unwrap();
    (signer, dns)
}

#[tokio::test]
async fn dual_dkim_both_signatures_verify() {
    let (signer, dns) = dual_signer().await;
    assert!(signer.is_dual());
    assert_eq!(
        signer.identities(),
        vec![("mailox", "ed25519-sha256"), ("mailox-rsa", "rsa-sha256")]
    );

    let signed_msg = signer.sign_message(RAW).unwrap();
    let text = String::from_utf8_lossy(&signed_msg);
    assert_eq!(text.matches("DKIM-Signature:").count(), 2, "{text}");
    assert!(text.contains("a=ed25519-sha256"));
    assert!(text.contains("s=mailox;"));
    assert!(text.contains("a=rsa-sha256"));
    assert!(text.contains("s=mailox-rsa;"));

    let results = verify_dkim_all(&dns, &signed_msg).await;
    assert_eq!(results.len(), 2);
    assert!(
        results.contains(&DkimResult::Pass {
            domain: "example.com".to_string(),
            selector: "mailox".to_string(),
        }),
        "{results:?}"
    );
    assert!(
        results.contains(&DkimResult::Pass {
            domain: "example.com".to_string(),
            selector: "mailox-rsa".to_string(),
        }),
        "{results:?}"
    );
}

#[tokio::test]
async fn dual_dkim_signing_is_idempotent_and_completes_partial() {
    let (signer, dns) = dual_signer().await;

    // Re-signing a fully signed message adds nothing.
    let signed_msg = signer.sign_message(RAW).unwrap();
    assert!(signer.already_signed(&signed_msg));
    let resigned = signer.sign_message(&signed_msg).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&resigned)
            .matches("DKIM-Signature:")
            .count(),
        2
    );

    // A message carrying only the Ed25519 signature gains only the RSA one.
    let partial: Vec<u8> = String::from_utf8_lossy(&signed_msg)
        .lines()
        .filter(|l| !l.contains("s=mailox-rsa"))
        .collect::<Vec<_>>()
        .join("\r\n")
        .into_bytes();
    let mut partial = partial;
    partial.extend_from_slice(b"\r\n");
    assert!(!signer.already_signed(&partial));
    let completed = signer.sign_message(&partial).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&completed)
            .matches("DKIM-Signature:")
            .count(),
        2
    );
    let results = verify_dkim_all(&dns, &completed).await;
    assert_eq!(results.len(), 2);
    assert!(
        results.iter().all(|r| matches!(r, DkimResult::Pass { .. })),
        "{results:?}"
    );
}

#[tokio::test]
async fn dual_dkim_rejects_duplicate_selector() {
    let ed = DkimKeyPair::generate();
    let rsa = RsaDkimKeyPair::generate(1024).unwrap();
    let err = DkimSigner::new("example.com", "mailox", ed)
        .with_second_key("mailox", rsa)
        .unwrap_err();
    assert!(err.to_string().contains("duplicates"), "{err}");
}
