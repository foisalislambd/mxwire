//! Async Tokio SMTP server supporting ports 25 (MTA), 465 (SMTPS), and 587 (Submission)
//! with STARTTLS/Implicit TLS, AUTH PLAIN/LOGIN/CRAM-MD5, virtual domain/alias/catch-all routing,
//! sliding-window rate limiting, anti-spam (`mxshield`), and delivery (`dovecrate` / queue) hooks.

mod config;
mod error;
mod greylist;
mod guard;
mod hooks;
mod metrics;
mod milter;
mod ratelimit;
mod routing;
#[allow(clippy::module_inception)]
mod server;
mod session;
mod srs;

pub use config::{
    BareNewlinePolicy, ConnectionLimits, ListenerConfig, ListenerMode, RateLimitConfig,
    ServerConfig, TrustedNetwork, TrustedProxy,
};
pub use error::ServerError;
pub use greylist::{GreylistConfig, GreylistVerdict, Greylister};
pub use guard::{
    ConnectionGuard, ConnectionGuardConfig, ConnectionRejectReason, IpConnectionPermit,
};
pub use hooks::{
    AuthBackendAdapter, Authenticator, EnvelopeContext, MailSink, MessageFilter,
    MessageFilterVerdict, MxShieldHttpFilter, NoopSpamFilter, QueueMailSink,
    RejectAllAuthenticator, SpamFilterHook, SpamVerdict,
};
pub use metrics::{MetricsSnapshot, ObservabilityServer, ServerMetrics};
pub use milter::{
    MilterClient, MILTER_VERSION, SMFIF_ADDHDRS, SMFIF_ADDRCPT, SMFIF_CHGBODY, SMFIF_CHGHDRS,
    SMFIF_DELRCPT, SMFIF_QUARANTINE,
};
pub use ratelimit::SlidingWindowRateLimiter;
pub use routing::{
    AcceptAllRecipientValidator, RecipientValidator, RecipientVerdict, RouteResolution,
    TransportMap, TransportTarget, VirtualRouter,
};
pub use server::SmtpServer;
pub use srs::{SrsConfig, SrsError, SrsRewriter};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn virtual_router_resolves_mailboxes_aliases_catchall_and_relay() {
        let router = VirtualRouter::new(true);
        router.add_mailbox("alice@example.com").await;
        router.add_mailbox("bob@example.com").await;
        router
            .add_alias(
                "team@example.com",
                vec![
                    "alice@example.com".to_string(),
                    "bob@example.com".to_string(),
                ],
            )
            .await;
        router
            .add_catch_all("example.com", vec!["alice@example.com".to_string()])
            .await;

        assert_eq!(
            router.resolve("alice@example.com", false).await,
            RouteResolution::Local(vec!["alice@example.com".to_string()])
        );
        assert_eq!(
            router.resolve("team@example.com", false).await,
            RouteResolution::Local(vec![
                "alice@example.com".to_string(),
                "bob@example.com".to_string()
            ])
        );
        assert_eq!(
            router.resolve("anything@example.com", false).await,
            RouteResolution::Local(vec!["alice@example.com".to_string()])
        );
        // External domain: rejected unauthenticated, relayed authenticated
        assert!(matches!(
            router.resolve("ext@other.org", false).await,
            RouteResolution::Reject(_)
        ));
        assert_eq!(
            router.resolve("ext@other.org", true).await,
            RouteResolution::Relay("ext@other.org".to_string())
        );
    }

    #[tokio::test]
    async fn sliding_window_rate_limiter_enforces_ip_and_user_quotas() {
        let limiter = SlidingWindowRateLimiter::new(RateLimitConfig {
            window: Duration::from_secs(60),
            max_messages_per_ip: 2,
            max_messages_per_user: 1,
        });
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(limiter.check_and_record(ip, Some("alice")).await.is_ok());
        // User limit (1) exceeded
        assert!(limiter.check_and_record(ip, Some("alice")).await.is_err());
        // Different user hits IP limit (2 -> ok, 3rd -> err)
        assert!(limiter.check_and_record(ip, None).await.is_err());
    }

    #[tokio::test]
    async fn transport_map_precedence_and_rules() {
        let map = TransportMap::new();
        map.add_rule(
            "*",
            TransportTarget::SmtpRelay {
                host: "relay.default".to_string(),
                port: 25,
            },
        )
        .await;
        map.add_rule(
            ".example.com",
            TransportTarget::SmtpRelay {
                host: "sub.relay".to_string(),
                port: 2525,
            },
        )
        .await;
        map.add_rule(
            "mail.example.com",
            TransportTarget::LocalLmtp("127.0.0.1:24".to_string()),
        )
        .await;
        map.add_rule("devnull@mail.example.com", TransportTarget::Discard)
            .await;
        map.add_rule(
            "blocked@other.org",
            TransportTarget::Error {
                code: 550,
                message: "Disabled".to_string(),
            },
        )
        .await;

        assert_eq!(
            map.lookup("devnull@mail.example.com").await,
            Some(TransportTarget::Discard)
        );
        assert_eq!(
            map.lookup("alice@mail.example.com").await,
            Some(TransportTarget::LocalLmtp("127.0.0.1:24".to_string()))
        );
        assert_eq!(
            map.lookup("bob@dept.example.com").await,
            Some(TransportTarget::SmtpRelay {
                host: "sub.relay".to_string(),
                port: 2525
            })
        );
        assert_eq!(
            map.lookup("blocked@other.org").await,
            Some(TransportTarget::Error {
                code: 550,
                message: "Disabled".to_string()
            })
        );
        assert_eq!(
            map.lookup("anyone@external.net").await,
            Some(TransportTarget::SmtpRelay {
                host: "relay.default".to_string(),
                port: 25
            })
        );
    }

    #[test]
    fn srs0_and_srs1_forward_reverse_expiry_and_key_rotation() {
        let fwd1 = SrsRewriter::new(SrsConfig::new("fwd1.example.org", "secret-one")).unwrap();
        let srs0 = fwd1.forward_at("alice@origin.example.com", 100).unwrap();
        assert!(srs0.starts_with("SRS0="));
        assert!(srs0.ends_with("@fwd1.example.org"));

        // Reverse succeeds within max_age_days (21)
        assert_eq!(
            fwd1.reverse_at(&srs0, 110).unwrap().as_deref(),
            Some("alice@origin.example.com")
        );
        // Expired timestamp rejected
        assert_eq!(fwd1.reverse_at(&srs0, 130), Err(SrsError::ExpiredTimestamp));
        // Tampered hash rejected
        let tampered = srs0.replacen("SRS0=", "SRS0=XXXX", 1);
        assert!(fwd1.reverse_at(&tampered, 105).is_err());

        // Key rotation: new secret + old secret in previous_secrets still verifies
        let mut rotated_cfg = SrsConfig::new("fwd1.example.org", "secret-two");
        rotated_cfg.previous_secrets.push("secret-one".to_string());
        let rotated = SrsRewriter::new(rotated_cfg).unwrap();
        assert_eq!(
            rotated.reverse_at(&srs0, 110).unwrap().as_deref(),
            Some("alice@origin.example.com")
        );

        // SRS1 double-forward and reverse back to SRS0
        let fwd2 = SrsRewriter::new(SrsConfig::new("fwd2.example.net", "secret-hop2")).unwrap();
        let srs1 = fwd2.forward_at(&srs0, 100).unwrap();
        assert!(srs1.starts_with("SRS1="));
        assert!(srs1.ends_with("@fwd2.example.net"));
        assert_eq!(
            fwd2.reverse_at(&srs1, 105).unwrap().as_deref(),
            Some(srs0.as_str())
        );

        // Null sender preserved
        assert_eq!(fwd1.forward("").unwrap(), "");
    }

    #[tokio::test]
    async fn greylister_defers_first_attempt_and_passes_retry_after_delay() {
        let gl = Greylister::new(GreylistConfig {
            min_delay: Duration::from_millis(30),
            retry_window: Duration::from_secs(60),
            whitelist_ttl: Duration::from_secs(3600),
        });
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

        assert!(matches!(
            gl.check(ip, "sender@ext.org", "alice@example.com").await,
            GreylistVerdict::Defer(_)
        ));
        // Too soon -> still deferred
        assert!(matches!(
            gl.check(ip, "sender@ext.org", "alice@example.com").await,
            GreylistVerdict::Defer(_)
        ));
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Retry after min_delay -> passes and is whitelisted
        assert_eq!(
            gl.check(ip, "sender@ext.org", "alice@example.com").await,
            GreylistVerdict::Pass
        );
        assert_eq!(
            gl.check(ip, "sender@ext.org", "alice@example.com").await,
            GreylistVerdict::Pass
        );
    }

    #[tokio::test]
    async fn forwarding_alias_keep_copy_resolves_local_and_external() {
        let router = VirtualRouter::new(true);
        router.add_mailbox("alice@example.com").await;
        router
            .add_alias(
                "alice@example.com",
                vec!["alice@remote.test".into(), "alice@example.com".into()],
            )
            .await;
        assert_eq!(
            router.resolve("alice@example.com", false).await,
            RouteResolution::Local(vec!["alice@example.com".into(), "alice@remote.test".into()])
        );
        // Without keep-copy only the external target resolves.
        router
            .add_alias("alice@example.com", vec!["alice@remote.test".into()])
            .await;
        assert_eq!(
            router.resolve("alice@example.com", false).await,
            RouteResolution::Local(vec!["alice@remote.test".into()])
        );
    }
}
