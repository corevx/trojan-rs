# trojan-rs

Protocol-compatible Rust implementation of `trojan-go` (`v1.1.0` + `v1.5.1` Tier 1 baseline), designed as a standalone sibling repository to `trojan-go` (Go V1 engine) and `frpbin` (`tg-ops`).

## Dual-Repo Relationship (`trojan-go` V1 vs `trojan-rs` V2)

| Dimension | `trojan-go` (`v1.5.1`, Go) | `trojan-rs` (`v0.1.0`, Rust) |
|---|---|---|
| Role | Full proxy ecosystem (uTLS, ShadowTLS v3, REALITY, gRPC, routing, `reverse`) | Minimal, memory-safe Tier 1 core (`server`, `client`, `cascade`, `reverse`) |
| Safety baseline | Go runtime + `v1.5.1` P0 hotfixes (`AddIP`, hash truncation, WS `WriteBuffers`/race) | `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`indexing`, `ZeroizeOnDrop`, `ConstantTimeEq` |
| TLS / Crypto | Go `crypto/tls` + uTLS | `tokio-rustls` + `aws-lc-rs` (optional `tls-ring`), hot-reload cert resolver, `cert_pin_sha256` (disables TLS 1.3 resumption) |
| WebSocket | `ws` + `ws_plain` (read accepts `TextFrame`/`BinaryFrame`) | `ws-lite`: zero-copy RFC 6455, non-UTF-8 `TextFrame` read compat for legacy `v1.1.0` `ws_plain`, coalesced `opBinary` writes, bounded `pending_ctrl` |
| Multiplexing | `smux v1` + `frameshape` | `smux-shaped`: `smux v1` (`0x04`) + `v2` (`0x05`) with `ChaCha20Rng` `frameshape`, single-buffer `[8B hdr \| payload]` writes (no 8B TLS record fingerprint) |
| Anti-probing / Fallback | `RewindConn`, `redirector.go` | 64 KiB `RewindStream`, incremental `HeaderScanner` (`DEAD` vs `GET` parity), 2.5s short sniff window, `relay_half_close` (preserves HTTP response after client FIN), dedicated `fallback_sem` |
| Config compatibility | `/etc/tg-ops/config.yaml` | Native YAML & JSON (`kebab-case` & `snake_case` aliases, `reverse.users` list or map) |
| Artifact footprint | `trojan-go:v1.5.1-test` (~53.6 MB Alpine) | `target/release/trojan-rs` (**5.0 MiB** darwin/arm64), `trojan-rs:v0.1.0-test` (~112 MB Debian slim) |

> See `trojan-go`'s V2 `README.md` / `README_cn.md` for the full dual-engine evolution diagram and Tier 1/2/3 roadmap.

## Workspace Layout

- `crates/trojan-proto`: Trojan wire header & UDP codec (`8192B` cap), `read_simplesocks_header` (no trailing CRLF), constant-time SHA-224 auth (`UserHash`/`Authenticator` with `ZeroizeOnDrop` and 8B prefix logging), `RewindStream` (64 KiB) + anti-probing `HeaderScanner`, `reverse` 5-frame control protocol, `PortRegistry` (ACL / exclusivity / optional `same_user_preempt` + 60s cross-IP alert), concurrent `IpQuotaTracker` (refcount init `1`), fuzz targets in `crates/trojan-proto/fuzz/`.
- `crates/ws-lite`: Zero-copy RFC 6455 handshake & frame codec (`v1.1.0` `ws_plain` non-UTF-8 `TextFrame` read compat, incremental anti-OOM reads, CRLF/NUL injection rejection, bounded `pending_ctrl = 32`).
- `crates/smux-shaped`: `smux v1`/`v2` multiplexer with `ChaCha20Rng` `frameshape`, odd/even `sid` parity enforcement, single-buffer coalesced writes, bounded `pending_fins`, and v1 stalled-stream keepalive guard.
- `crates/transport-tls`: `tokio-rustls` + `aws-lc-rs` (optional `--no-default-features --features tls-ring`), `HotReloadCertResolver` (digest-only snapshot + `Zeroizing` key reads), custom client verifier (`verify_tls=false`, `cert_pin_sha256`, IP/no-SAN self-signed certs), TLS/HTTP/Trojan demux, `relay_half_close`.
- `bins/trojan-rs`: Unified CLI binary (`server`, `client`, `cascade`) with `-c <config>`, `--check-config`, `--version`, and `SIGTERM`/`SIGINT` graceful shutdown.
- `scripts/docker-interop-test.sh`: Reproducible multi-container Docker cross-repo bidirectional interop suite (`trojan-go` ↔ `trojan-rs`).

## Local Build & Verification

```bash
cargo test --workspace
cargo build --release
./target/release/trojan-rs --version
./target/release/trojan-rs -c /path/to/config.yaml --check-config
```

Alternative `ring` TLS provider check:

```bash
cargo check -p transport-tls --no-default-features --features tls-ring
```

On environments with a slow git crates.io mirror override, pass `--offline --config 'source.tuna.registry="sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/"'` to `cargo`, and invoke clippy with `RUSTC_WORKSPACE_WRAPPER=$(which clippy-driver) RUSTFLAGS="-D warnings" cargo ... check --workspace --all-targets`.

## Docker Build & Run

Build the multi-stage production image (runs as non-root UID `10001`, supports `amd64`/`arm64`):

```bash
docker build -t trojan-rs:v0.1.0-test .
```

Optional build args:
- `--build-arg CARGO_MIRROR="sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/"` (use sparse mirror inside builder)
- `--build-arg CARGO_FEATURES="--no-default-features --features tls-ring"` (build with `ring` instead of `aws-lc-rs`)

Smoke-check and run with a `/etc/tg-ops/config.yaml`-compatible file:

```bash
docker run --rm trojan-rs:v0.1.0-test --version
docker run -d --name trojan-rs \
  -p 27100:27100 \
  -v /path/to/config.yaml:/etc/trojan-rs/config.yaml:ro \
  -v /path/to/fullchain.pem:/etc/trojan-rs/cert.pem:ro \
  -v /path/to/privkey.pem:/etc/trojan-rs/key.pem:ro \
  trojan-rs:v0.1.0-test -c /etc/trojan-rs/config.yaml
```

## Cross-Container Docker Interop Test (`trojan-go` ↔ `trojan-rs`)

Requires both `trojan-rs:v0.1.0-test` and `trojan-go:v1.5.1-test` images locally (override via `RS_IMAGE`, `GO_IMAGE`, `TROJAN_GO_DIR`):

```bash
./scripts/docker-interop-test.sh
```

Verified matrix (all containers and temporary Docker network are removed via `trap` on exit):
- **Direction A (`trojan-go` client → `trojan-rs` server)**: TLS Connect (32 KiB), WSS Connect (same-port demux), `ws_plain` Connect, TLS `reverse` + `frameshape` (64 KiB via visitor container), `ws_plain` `reverse` (32 KiB via visitor container), HTTP/1.1 fallback with TCP half-close (`GET /` and `DEAD /`), and debug-log audit (0 full 56B SHA-224 hashes, 0 plaintext passwords).
- **Direction B (`trojan-rs` client → `trojan-go` server)**: TLS `reverse` + `frameshape` (64 KiB via visitor container) and `ws_plain` `reverse` (32 KiB via visitor container).
