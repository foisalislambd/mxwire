# mxwire protocols & API reference

## Ports

| Port | Protocol | Exposure |
| :--- | :--- | :--- |
| `25` | SMTP + STARTTLS (inbound MX) | Public |
| `587` | SMTP submission + STARTTLS, AUTH required | Public |
| `465` | SMTPS (implicit TLS), AUTH required | Public |
| `8081` | HTTP `GET /healthz`, `GET /metrics` | Private only |

## SMTP surface

- Port 25: inbound MX, opportunistic STARTTLS, no AUTH. Unauthenticated mail claiming a local domain is rejected when `reject_unauthenticated_local_sender = true`.
- Ports 587/465: submission, AUTH (SASL PLAIN/LOGIN) required, TLS required for AUTH by default.
- ESMTP extensions include PIPELINING, 8BITMIME, SMTPUTF8 and CHUNKING/BDAT.
- Accepted local mail is delivered by LMTP to `[lmtp] target_addr`; remote mail enters the disk queue and is delivered to the recipient MX (MTA-STS/DANE checked) or the configured relay.

## mxshield scan contract (outbound call)

When `[mxshield]` is configured, mxwire POSTs the raw RFC 5322 message to `<base_url>/v1/scan` with `Ip`, `From`, `Rcpt`, `Helo` and `User` headers. The JSON verdict `action` (`accept`, `add_header`, `greylist`, `soft_reject`, `quarantine`, `reject`) is applied at SMTP time. `fail_open = true` accepts mail if mxshield is unreachable; `false` tempfails it.

## HTTP observability

| Endpoint | Purpose |
| :--- | :--- |
| `GET /healthz` | Liveness (used by the Docker healthcheck and mailox watchdog) |
| `GET /metrics` | Prometheus metrics |

Bind this port privately; it has no authentication.

## CLI

```bash
mxwire serve --config mxwire.toml
mxwire queue list|flush --dir <queue-dir>
mxwire queue delete --dir <queue-dir> --id <MESSAGE-UUID>
mxwire dkim keygen --domain example.com --selector mail --alg ed25519   # or rsa
mxwire test-mta-sts --domain example.com
```

See also: [configuration reference](configuration-reference.md) · [integration with mailox](integration-with-mailox.md)
