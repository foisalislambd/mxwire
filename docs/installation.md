# Installing mxwire

mxwire replaces Postfix (and the submission/queue/DKIM-signing parts of a classic Mailcow-style stack) in the [mailox](https://github.com/foisalislambd/mailox) suite, and also runs standalone. If you want the full mail server, install mailox itself — it deploys and configures mxwire for you. This page is for running mxwire on its own.

## Docker (recommended)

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

## Cargo

Available on [crates.io/crates/mxwire](https://crates.io/crates/mxwire) (Rust 1.88+):

```bash
cargo install mxwire
mxwire --help
```

## Build from source

```bash
git clone https://github.com/foisalislambd/mxwire.git
cd mxwire
cargo build --release --locked
./target/release/mxwire --help
```

## Next steps

- Configure it: [configuration reference](configuration-reference.md)
- Check ports and contracts: [protocols & API reference](protocols-or-api-reference.md)
- Running inside mailox instead: [integration with mailox](integration-with-mailox.md)
