//! mxwire — Memory-safe Rust SMTP MTA, submission server, DKIM signer, MTA-STS/DANE client, and disk queue.

#![forbid(unsafe_code)]

pub mod auth;
pub mod client;
pub mod proto;
pub mod queue;
pub mod server;
pub mod tls;
