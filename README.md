# mxwire

[![Crates.io](https://img.shields.io/crates/v/mxwire.svg)](https://crates.io/crates/mxwire)
[![Docs.rs](https://docs.rs/mxwire/badge.svg)](https://docs.rs/mxwire)
[![CI](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/mxwire/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Current release: **0.2.6**. Apache-2.0 only.

**mxwire** is a fast, modern, async Rust SMTP Mail Transfer Agent (MTA) built with `#![forbid(unsafe_code)]`. It handles inbound MX reception, authenticated client submission, persistent disk-backed mail queuing with exponential backoff, outbound MX and LMTP delivery, DKIM signing (Ed25519 & RSA), ARC sealing/verification, SRS forwarding rewrites, and strict transport security via MTA-STS and DANE.

**Replaces:** Postfix (and the submission/queue/DKIM-signing parts of a classic Mailcow-style stack).

## Architecture

```text
                    ┌──────────────────────── mxwire ────────────────────────┐
  Internet MX ──25─▶│ SMTP listener ─▶ mxshield scan ─▶ routing ─▶ LMTP ─────┼─▶ dovecrate
  Mail clients ─587/465─▶ submission (AUTH+TLS) ─▶ DKIM sign ─▶ queue ───┼─▶ remote MX / relay
                    │                    persistent disk queue + backoff     │
  mailox panel ─────│ provisions mailboxes/aliases/app-passwords (PostgreSQL)│
                    │ observability HTTP :8081  /healthz  /metrics           │
                    └────────────────────────────────────────────────────────┘
```

## Role in the mailox suite

mxwire is the SMTP engine of [mailox](https://github.com/foisalislambd/mailox), a self-hosted mail server suite made of five focused Rust engines. mailox is the control plane (admin panel, webmail, provisioning, TLS); mxwire moves the mail. In a mailox deployment it:

- receives inbound mail on port 25 and hands local mail to [dovecrate](https://github.com/foisalislambd/dovecrate) over LMTP,
- accepts authenticated submission from mail clients on ports 587/465 and DKIM-signs it,
- asks [mxshield](https://github.com/foisalislambd/mxshield) to scan messages before accepting them,
- reads mailboxes, aliases and app passwords from the shared PostgreSQL database that mailox provisions (see [Integration with mailox](#integration-with-mailox)).

It also runs standalone as a general-purpose MTA with static config-file routing.

## Features

- **Full SMTP/ESMTP stack** — inbound MX (port 25), implicit TLS submission (465), STARTTLS submission (587); SASL PLAIN/LOGIN, PIPELINING, 8BITMIME, SMTPUTF8, CHUNKING/BDAT.
- **Reliable delivery & queue** — crash-safe filesystem queue with exponential backoff, bounce/DSN generation, per-sender relay (smarthost) routing, and direct LMTP handoff to local mail stores.
- **Transport security** — native Rustls TLS, MTA-STS policy fetching and enforcement, DANE TLSA verification, configurable outbound TLS level.
- **DKIM signing** — Ed25519 and RSA signing of authenticated submission, with a key-generation CLI that prints the DNS TXT record.
- **ARC (RFC 8617)** — inbound chains are verified and recorded in `Authentication-Results` (with SPF/DKIM results); mail forwarded onward (alias/Sieve redirect to an external domain) is ARC-sealed, reusing the DKIM identity unless a dedicated `[arc]` identity is configured.
- **SRS forwarding** — forwarded external senders are envelope-rewritten (`SRS0=`/`SRS1=`) for SPF alignment when `[srs]` is configured; bounces to SRS addresses are verified and reversed to the original sender at RCPT time.
- **Routing** — virtual domains, mailboxes, aliases, catch-alls and sender aliases; sender-login match enforcement so users can only send as themselves or a configured alias.
- **Routing maps** — Postfix-style transport maps (`smtp:`/`lmtp:`/`discard`/`error:`/`hold:` per address/domain/subdomain), sender-dependent and global relays with AUTH/TLS terms, `always_bcc`/`sender_bcc`/`recipient_bcc` envelope copies, and per-recipient-domain TLS policy maps — all consumed from the mailox-generated config and reloadable on `SIGHUP`.
- **Forged-header stripping** — inbound/submitted `X-MxShield-*` and `Authentication-Results` claiming our own authserv-id are stripped before scanning; genuine verdict/result headers are added by mxwire/mxshield afterwards.
- **Abuse controls** — sliding-window rate limits per IP and per user, connection limits, optional PROXY protocol support behind a trusted proxy.
- **Spam filtering hook** — optional HTTP scan via mxshield (`POST /v1/scan`); the verdict drives accept / add-header / quarantine / tempfail / reject.
- **Observability** — HTTP health and Prometheus metrics endpoint.

## Quick start

### Docker

```bash
docker pull ghcr.io/foisalislambd/mxwire:latest
docker run -d --name mxwire \
  -p 25:25 -p 465:465 -p 587:587 -p 127.0.0.1:8081:8081 \
  -v $(pwd)/mxwire.toml:/etc/mxwire/mxwire.toml:ro \
  -v mxwire-queue:/var/lib/mxwire/queue \
  ghcr.io/foisalislambd/mxwire:latest
curl http://localhost:8081/healthz
```

The image runs `mxwire serve --config /etc/mxwire/mxwire.toml` as an unprivileged user. If you do not mount a config, the bundled example config is used — fine for a first look, not for production. Set `[queue] data_dir = "/var/lib/mxwire/queue"` in your config so the queue lands on the volume, and mount your TLS certificate/key at the paths your `[tls]` section points to.

### Cargo

Available on [crates.io/crates/mxwire](https://crates.io/crates/mxwire) (Rust 1.88+):

```bash
cargo install mxwire
cp mxwire.example.toml mxwire.toml   # then edit hostname, TLS, routing
mxwire serve --config mxwire.toml
```

## Configuration

All configuration is one TOML file, passed with `--config`. Start from [`mxwire.example.toml`](mxwire.example.toml), which documents every option. The main sections:

| Section | What it controls |
| :--- | :--- |
| `[server]` | `hostname`, message/recipient/connection limits, timeouts, sender-login enforcement, `trusted_proxies` for PROXY protocol, `trusted_relay_networks` (mynetworks) |
| `[tls]` | `cert_path` / `key_path` PEM files for STARTTLS and implicit TLS |
| `[[listeners]]` | One entry per socket: `bind`, `mode` (`start_tls` / `implicit_tls`), `require_auth`, `require_tls_for_auth`, optional `proxy_protocol` |
| `[queue]` | `data_dir`, poll interval, delivery concurrency, retry backoff (`initial_retry_secs`, `max_retry_secs`, `backoff_multiplier`, `max_age_secs`, `max_attempts`) |
| `[outbound]` | `ehlo_domain`, timeouts, `tls_level` (`may` opportunistic with plaintext fallback; `dane`/`mta_sts` add per-domain enforcement where published; `encrypt`/`verify`/`dane_only`/`none` explicit), optional global `relay_host` smarthost (with `relay_username`/`relay_password`/`relay_implicit_tls`/`relay_tls_level`), `[[outbound.sender_relays]]` per-sender relays, and `[[outbound.tls_policies]]` per-recipient-domain TLS policy map |
| `[lmtp]` | Optional local delivery target (e.g. dovecrate) and its `local_domains` |
| `[auth]` | Optional PostgreSQL `database_url` for mailbox / app-password authentication |
| `[routing]` | `virtual_domains`, `mailboxes`, `aliases`, `catch_alls`, `sender_aliases`, `[[routing.transports]]` / `[routing.transport_map]`, `always_bcc`, `[routing.sender_bcc]`, `[routing.recipient_bcc]` |
| `[mxshield]` | Optional spam filter: `base_url`, `timeout_secs`, `fail_open` |
| `[dkim]` | Signing `domain`, `selector`, `algorithm` (`ed25519` / `rsa`), `key_path`, plus optional `second_selector`/`second_algorithm`/`second_key_path` for dual Ed25519 + RSA signing |
| `[arc]` | Optional ARC identity (`domain`/`selector`/`algorithm`/`key_path`), `authserv_id`, `verify_inbound`, `seal_forwarding`; absent = verify inbound + seal forwards with the DKIM identity |
| `[srs]` | SRS forwarding rewrite: `domain`, `secret`/`secret_path`, `previous_secrets` (rotation), `max_age_days` |
| `[rate_limit]` | Window and per-IP / per-user message caps |
| `[observability]` | Health/metrics HTTP `bind` |
| `[logging]` | Log `level` |

Minimal example:

```toml
[server]
hostname = "mail.example.com"

[tls]
cert_path = "/etc/mxwire/tls/fullchain.pem"
key_path = "/etc/mxwire/tls/privkey.pem"

[[listeners]]
bind = "0.0.0.0:25"
mode = "start_tls"
require_auth = false
require_tls_for_auth = true

[[listeners]]
bind = "0.0.0.0:587"
mode = "start_tls"
require_auth = true
require_tls_for_auth = true

[[listeners]]
bind = "0.0.0.0:465"
mode = "implicit_tls"
require_auth = true
require_tls_for_auth = true

[queue]
data_dir = "/var/lib/mxwire/queue"

[observability]
bind = "0.0.0.0:8081"
```

Routing, sender-alias, DKIM/ARC, SRS, BCC, transport-map and TLS-policy changes reload on `SIGHUP` without dropping listeners.

## Ports & protocols

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| `25` | SMTP (STARTTLS) | Inbound MX reception |
| `587` | SMTP submission (STARTTLS) | Authenticated client submission |
| `465` | SMTPS (implicit TLS) | Authenticated client submission |
| `8081` | HTTP | `GET /healthz`, `GET /metrics` (keep private) |

Outbound delivery goes to remote MX hosts on port 25, or to your configured relay/LMTP target.

## Integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack you normally do not configure mxwire by hand — mailox generates its config, certificates and DKIM keys, and provisions the data it reads:

- **Accounts & routing:** with `[auth] database_url` set, mxwire authenticates submission against the mailboxes and app passwords mailox creates in PostgreSQL, so new mailboxes and aliases work without editing mxwire's config (routing/DKIM reload on `SIGHUP`).
- **Local delivery:** mailox points `[lmtp]` at dovecrate, so accepted inbound mail is delivered straight into the mail store.
- **Forwarding:** alias/Sieve forwards to external domains are SRS-rewritten (`[srs]`) and ARC-sealed (`[arc]`, DKIM identity by default); transport/BCC/TLS-policy maps rendered by mailox into `[routing]`/`[outbound]` are enforced per recipient.
- **Spam scanning:** mailox points `[mxshield] base_url` at mxshield; mxwire POSTs the raw message to `/v1/scan` with envelope headers and applies the returned action.
- **Health:** mailox's watchdog polls `GET /healthz` on the observability port.

Standalone, the same pieces work with static `[routing]` config and no database.

## CLI

```bash
# Start the SMTP/submission server and outbound queue scheduler
mxwire serve --config mxwire.toml

# Inspect, flush, or delete messages in the persistent mail queue
mxwire queue list --dir /var/lib/mxwire/queue
mxwire queue flush --dir /var/lib/mxwire/queue
mxwire queue delete --dir /var/lib/mxwire/queue --id <MESSAGE-UUID>

# Generate a DKIM keypair (ed25519 or rsa) and print its DNS TXT record
mxwire dkim keygen --domain example.com --selector mail --alg ed25519

# Validate a domain's MTA-STS policy (live DNS/HTTPS or local file)
mxwire test-mta-sts --domain example.com
```

## Security

- `#![forbid(unsafe_code)]`; runs as an unprivileged user in Docker.
- AUTH only over TLS by default; sender-login match prevents spoofing other local users.
- MTA-STS + DANE verification on outbound delivery; DKIM signing of submission; ARC verification/sealing and SRS rewriting on forwards; forged `X-MxShield-*`/self `Authentication-Results` stripped at acceptance.
- Rate limits and connection caps per IP/user; PROXY headers only accepted from `trusted_proxies`. Peers in `trusted_relay_networks` (Postfix `mynetworks`, internal networks only) may relay without AUTH — this is how dovecrate submits Sieve vacation replies and forwarding redirects; their local senders are DKIM-signed like authenticated submission.
- Keep port 8081 and the config file (database URL, relay passwords, DKIM key) private; config `0600`.

## Documentation

Full guides live in [`docs/`](docs/README.md): [installation](docs/installation.md) · [configuration reference](docs/configuration-reference.md) · [protocols & API reference](docs/protocols-or-api-reference.md) · [integration with mailox](docs/integration-with-mailox.md) · [operations](docs/operations.md) · [troubleshooting](docs/troubleshooting.md) · [AI agent guide](docs/ai-agent-guide.md).

## Development

Requires Rust 1.88+ (see `rust-version` in `Cargo.toml`).

```bash
git clone https://github.com/foisalislambd/mxwire.git
cd mxwire
cargo build --release
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

`#![forbid(unsafe_code)]` is enforced. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The mailox suite

Mailox is built as five focused, standalone Rust engines that work together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or
<https://www.apache.org/licenses/LICENSE-2.0>).
