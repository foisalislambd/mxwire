//! SPF (RFC 7208), DKIM (RFC 6376 / RFC 8463 Ed25519 + RSA-SHA256), ARC (RFC 8617), DMARC (RFC 7489),
//! and Argon2id/PostgreSQL SMTP authentication primitives.

mod arc;
mod auth_backend;
mod dkim;
mod dmarc;
mod dns;
mod error;
mod spf;

pub use auth_backend::{
    compute_cram_md5_digest, generate_cram_md5_challenge, hash_password_argon2id,
    parse_xoauth2_payload, verify_cram_md5_response, verify_password_argon2id, AuthBackend,
    InMemoryAuthBackend, PgAuthBackend, MAILBOX_AUTH_SCHEMA_SQL,
};
pub use dkim::{
    verify_dkim, verify_dkim_all, Canonicalization, DkimKeyPair, DkimResult, DkimSigner,
    DkimSigningKey, RsaDkimKeyPair,
};
pub use dmarc::{
    domains_aligned, evaluate_dmarc, AlignmentMode, DmarcEvaluation, DmarcPolicy, DmarcRecord,
};
pub use arc::{arc_instance_count, has_arc_headers, verify_arc, ArcResult, ArcSigner};
pub use dns::{DnsResolver, HickoryDnsResolver, MemoryDnsResolver};
pub use error::AuthError;
pub use spf::{evaluate_spf, SpfResult, MAX_SPF_DNS_LOOKUPS};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[tokio::test]
    async fn spf_evaluates_cidr_include_and_fail() {
        let dns = MemoryDnsResolver::new();
        dns.add_txt(
            "example.com",
            "v=spf1 ip4:192.0.2.0/24 include:spf.partner.test -all",
        )
        .await;
        dns.add_txt("spf.partner.test", "v=spf1 ip4:198.51.100.10 -all")
            .await;

        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                "example.com"
            )
            .await,
            SpfResult::Pass
        );
        assert_eq!(
            evaluate_spf(
                &dns,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
                "example.com"
            )
            .await,
            SpfResult::Fail
        );
    }

    #[tokio::test]
    async fn dkim_ed25519_sign_verify_and_tamper_detection() {
        let key = DkimKeyPair::generate();
        let dns = MemoryDnsResolver::new();
        dns.add_txt("mail._domainkey.example.com", key.dns_txt_record())
            .await;

        let raw = b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Hello\r\n\r\nHello world!\r\n";
        let signer = DkimSigner::new("example.com", "mail", key);
        let signed_msg = signer.sign_message(raw).unwrap();

        let verdict = verify_dkim(&dns, &signed_msg).await;
        assert_eq!(
            verdict,
            DkimResult::Pass {
                domain: "example.com".to_string(),
                selector: "mail".to_string()
            }
        );

        let mut tampered = signed_msg;
        tampered.extend_from_slice(b"TAMPERED");
        assert!(matches!(
            verify_dkim(&dns, &tampered).await,
            DkimResult::Fail { .. }
        ));
    }

    #[tokio::test]
    async fn dkim_rsa_sha256_sign_verify_and_tamper_detection() {
        // 1024-bit RSA for fast unit test execution; production CLI defaults to 2048-bit.
        let key = RsaDkimKeyPair::generate(1024).unwrap();
        let dns = MemoryDnsResolver::new();
        dns.add_txt("rsa1._domainkey.example.com", key.dns_txt_record().unwrap())
            .await;

        let raw = b"From: alice@example.com\r\nTo: bob@example.org\r\nSubject: RSA Test\r\n\r\nBody with  relaxed   spaces\r\n";
        let signer = DkimSigner::new("example.com", "rsa1", key);
        let signed_msg = signer.sign_message(raw).unwrap();
        assert!(String::from_utf8_lossy(&signed_msg).contains("a=rsa-sha256"));

        let verdict = verify_dkim(&dns, &signed_msg).await;
        assert_eq!(
            verdict,
            DkimResult::Pass {
                domain: "example.com".to_string(),
                selector: "rsa1".to_string()
            }
        );

        let mut tampered = signed_msg;
        tampered.extend_from_slice(b"EVIL");
        assert!(matches!(
            verify_dkim(&dns, &tampered).await,
            DkimResult::Fail { .. }
        ));
    }

    #[tokio::test]
    async fn dmarc_evaluates_relaxed_alignment_and_reject_policy() {
        let dns = MemoryDnsResolver::new();
        dns.add_txt(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; adkim=r; aspf=r; pct=100",
        )
        .await;

        let pass = evaluate_dmarc(
            &dns,
            "example.com",
            Some("mail.example.com"),
            SpfResult::Pass,
            &DkimResult::None,
        )
        .await
        .unwrap();
        assert!(pass.pass);
        assert!(pass.spf_aligned);

        let fail = evaluate_dmarc(
            &dns,
            "example.com",
            Some("evil.net"),
            SpfResult::Pass,
            &DkimResult::None,
        )
        .await
        .unwrap();
        assert!(!fail.pass);
        assert_eq!(fail.applied_policy, DmarcPolicy::Reject);
    }

    #[tokio::test]
    async fn argon2id_app_passwords_and_cram_md5_auth_backend() {
        let backend = InMemoryAuthBackend::new();
        backend
            .add_user("alice@example.com", "s3cr3t-pass", true)
            .await
            .unwrap();
        backend
            .add_app_password("alice@example.com", "app-token-999")
            .await
            .unwrap();

        assert!(backend
            .verify_password("alice@example.com", "s3cr3t-pass")
            .await
            .unwrap());
        assert!(backend
            .verify_password("ALICE@EXAMPLE.COM", "app-token-999")
            .await
            .unwrap());
        assert!(!backend
            .verify_password("alice@example.com", "wrong")
            .await
            .unwrap());

        let challenge = generate_cram_md5_challenge("mail.example.com");
        let digest = compute_cram_md5_digest(&challenge, "s3cr3t-pass");
        assert!(backend
            .verify_cram_md5("alice@example.com", &challenge, &digest)
            .await
            .unwrap());
        assert!(!backend
            .verify_cram_md5("alice@example.com", &challenge, "0000")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn xoauth2_payload_parse_and_backend_verification() {
        let payload = "user=alice@example.com\x01auth=Bearer secret-oauth-token\x01\x01";
        let (user, tok) = parse_xoauth2_payload(payload).unwrap();
        assert_eq!(user, "alice@example.com");
        assert_eq!(tok, "secret-oauth-token");
        assert!(parse_xoauth2_payload("user=alice@example.com\x01\x01").is_none());

        let backend = InMemoryAuthBackend::new();
        backend
            .add_user("alice@example.com", "pw", false)
            .await
            .unwrap();
        backend
            .add_oauth_token("alice@example.com", "secret-oauth-token")
            .await
            .unwrap();
        assert!(backend
            .verify_xoauth2("alice@example.com", "secret-oauth-token")
            .await
            .unwrap());
        assert!(!backend
            .verify_xoauth2("alice@example.com", "wrong-token")
            .await
            .unwrap());
    }
}
