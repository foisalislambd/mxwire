# mxwire — AI agent guide

Exact, copy-pasteable instructions for an AI agent (or a human in a hurry) deploying, configuring and verifying mxwire v0.2.1. mxwire is the async Rust SMTP Mail Transfer Agent of the [mailox](https://github.com/foisalislambd/mailox) suite; it replaces Postfix (and the submission/queue/DKIM-signing parts of a classic Mailcow-style stack).

## Rules

- Prefer the Docker image `ghcr.io/foisalislambd/mxwire:latest`. Do not invent config keys — the full list is in [configuration-reference.md](configuration-reference.md).
- Never commit secrets (database URLs, tokens, passwords, private keys). Pass them via environment or a `0600` config file.
- Keep private ports private (see the port table in [protocols-or-api-reference.md](protocols-or-api-reference.md)).
- If the user runs the full mailox stack, do not hand-edit mxwire's config — mailox generates it; change settings in the mailox panel instead. See [integration-with-mailox.md](integration-with-mailox.md).

## Deploy (standalone, Docker)

```bash
docker pull ghcr.io/foisalislambd/mxwire:latest
docker run -d --name mxwire \
  -p 25:25 -p 465:465 -p 587:587 -p 127.0.0.1:8081:8081 \
  -v $(pwd)/mxwire.toml:/etc/mxwire/mxwire.toml:ro \
  -v mxwire-queue:/var/lib/mxwire/queue \
  ghcr.io/foisalislambd/mxwire:latest
curl http://localhost:8081/healthz
```

The image runs `mxwire serve --config /etc/mxwire/mxwire.toml` as an unprivileged user and ships the example config at that path, so it starts without a mount for a first look. For production mount your own config, set `[queue] data_dir = "/var/lib/mxwire/queue"`, and mount TLS cert/key at the `[tls]` paths.

## Configure

Configuration file: mxwire.toml (path passed with `--config`; start from `mxwire.example.toml`). Every key, default and environment variable: [configuration-reference.md](configuration-reference.md).

## Verify

```bash
curl -fsS http://localhost:8081/healthz
# SMTP banner + STARTTLS offer:
printf 'EHLO test.example\r\nQUIT\r\n' | nc -w 5 localhost 25
mxwire queue list --dir /var/lib/mxwire/queue
mxwire test-mta-sts --domain example.com
```

A healthy deployment passes every command above with exit code 0. If one fails, match the symptom in [troubleshooting.md](troubleshooting.md) before changing config.

## Operate

Health, metrics, logs and backup: [operations.md](operations.md).
