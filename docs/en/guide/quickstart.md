# Quickstart & Deployment

Build `trojan-rs` locally or as a static `x86_64-unknown-linux-musl` binary, validate an existing configuration, and run via CLI or Docker.

## Requirements

- Rust `1.85+` (workspace uses `edition = "2024"`, `1.92` recommended)
- Default TLS provider is `aws-lc-rs` (requires `cmake` and a C compiler)
- Optional `ring` provider: `--no-default-features --features tls-ring`

## Local Build & Test

```bash
git clone https://github.com/corevx/trojan-rs.git
cd trojan-rs

# Run all unit & integration tests
cargo test --workspace

# Build release binary (thin LTO, strip, panic=abort)
cargo build --release

# Check version & validate configuration
./target/release/trojan-rs --version
./target/release/trojan-rs -c /path/to/config.yaml --check-config
```

Check compilation with the alternative `ring` provider:

```bash
cargo check -p transport-tls --no-default-features --features tls-ring
```

## Static `x86_64-unknown-linux-musl` Build

Build a zero-glibc `static-pie` binary inside `rust:1.92-alpine`:

```bash
docker run --rm --platform linux/amd64 \
  -v "$PWD:/src" \
  -w /src \
  rust:1.92-alpine sh -c '
    apk add --no-cache build-base cmake pkgconfig linux-headers musl-dev &&
    cargo build --release --locked -p trojan-rs --target x86_64-unknown-linux-musl
  '
```

Output path: `target/x86_64-unknown-linux-musl/release/trojan-rs` (~`7.0M`, `static-pie linked, stripped`).

## CLI Flags

```text
trojan-rs [OPTIONS]

Options:
  -c, --config <CONFIG>        Path to YAML or JSON config file (default: config.yaml)
      --check-config           Validate config and exit without starting
      --log-level <LOG_LEVEL>  Override log level (trace, debug, info, warn, error)
  -h, --help                   Print help
  -V, --version                Print version
```

::: tip CLI Difference vs `trojan-go`
`trojan-go` uses single-dash `-config` and `-version`. `trojan-rs` uses POSIX `-c` / `--config` and `--version`. Update `ExecStart` when migrating systemd units.
:::

## Minimal Server Config

```yaml
run-type: server
local-addr: 0.0.0.0
local-port: 27100
log-level: info
max-handshake-concurrency: 256
max-fallback-concurrency: 256

password:
  - "replace-with-strong-password"

ssl:
  cert: /etc/trojan-rs/fullchain.pem
  key: /etc/trojan-rs/privkey.pem
  sni: example.com
  fallback-addr: 127.0.0.1
  fallback-port: 80

websocket:
  enabled: false
  path: /ws
  host: example.com

reverse:
  enabled: true
  default-bind-host: 127.0.0.1
  idle-timeout: 60
  max-conns-per-port: 128
  users:
    - password: "replace-with-reverse-user-password"
      allow-ports:
        - "27061-27099"
      max-listeners: 4

shaping:
  frame-min: 4096
  frame-max: 16384
  keepalive-jitter: 0.2
```

Validate before starting:

```bash
trojan-rs --config /etc/trojan-rs/config.yaml --check-config
```

## Docker Build & Run

The multi-stage `Dockerfile` runs as non-root UID `10001` on `debian:bookworm-slim`:

```bash
# Default aws-lc-rs image
docker build -t trojan-rs:v0.1.0 .

# Optional ring backend
docker build --build-arg CARGO_FEATURES="--no-default-features --features tls-ring" \
  -t trojan-rs:v0.1.0-ring .

docker run --rm trojan-rs:v0.1.0 --version

docker run -d --name trojan-rs \
  -p 27100:27100 \
  -v /path/to/config.yaml:/etc/trojan-rs/config.yaml:ro \
  -v /path/to/fullchain.pem:/etc/trojan-rs/cert.pem:ro \
  -v /path/to/privkey.pem:/etc/trojan-rs/key.pem:ro \
  trojan-rs:v0.1.0 -c /etc/trojan-rs/config.yaml
```

## Graceful Shutdown & Cert Hot-Reload

- On `SIGTERM`/`SIGINT`, `trojan-rs` signals the dedicated accept thread to exit, drains connections, and releases both listener and `reverse` bound ports.
- `HotReloadCertResolver` checks certificate/key file SHA-256 digests every `ssl.cert-check-rate` seconds (default `60`) for zero-drop rotation.
