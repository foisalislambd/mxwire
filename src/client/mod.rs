//! Async outbound SMTP & LMTP (RFC 2033) delivery client with Hickory DNS MX/A/AAAA routing,
//! STARTTLS / Implicit TLS / MTA-STS / DANE enforcement, DKIM signing, sender-dependent relayhosts,
//! and RFC 3464 DSN bounce generation.

#[allow(clippy::module_inception)]
mod client;
mod delivery;
mod dsn;
mod error;
mod lmtp;
mod mx;

pub use client::{
    AuthCredentials, ClientConfigOptions, DeliveryReport, OutboundMessage, SmtpClient,
    SmtpConnectionPool,
};
pub use delivery::{
    RoutingDeliveryHandler, SharedArcSigner, SharedLocalDomains, SharedSrs, TRUSTED_RELAY_USER,
};
pub use dsn::{
    extract_enhanced_status, should_notify, DsnAction, DsnReport, QueueDsnBounceHandler,
};
pub use error::ClientError;
pub use lmtp::{LmtpClient, LmtpDeliveryReport, LmtpRecipientStatus};
pub use mx::{
    HickoryMxResolver, MxResolver, MxTarget, RelayHost, SenderRelayMap, StaticMxResolver,
};
