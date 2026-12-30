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

## Performance & Stress Benchmark (Linux `x86_64`)

Measured on `rain` (`Linux 5.15.0-171-generic x86_64`, `Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`, 4 vCPU, `15Gi` RAM / `4.2Gi` available, `ulimit -n 65535`, loopback `127.0.0.1`). Raw unedited output: `rain:/home/ubuntu/trojan-rs-test/bench-report-20261230.txt`.

- **Binaries**: `trojan-rs 0.1.0` (`x86_64-unknown-linux-musl` static-pie, `aws-lc-rs`, **`6.8M`**) vs `Trojan-Go v1.5.1-hotfix` (`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`, `CGO_ENABLED=0 amd64`, `19M`).
- **Methodology**: Same Go load generator (`ClientSessionCache: nil`, every connection performs a full TLS handshake) and identical `127.0.0.1` echo/sink/HTTP fallback upstreams.

### 1. TLS Connect Concurrency Ladder (C64 → C1000, 4 KiB echo, `hold=600ms`)

`trojan-rs` defaults to `max_handshake_concurrency: 256` (so C512/C1000 intentionally shed excess handshakes to cap memory/CPU). Both the default (`256`) and raised (`1024`) settings are shown:

| Target | C | OK / Err | Total (ms) | Setup (conn/s) | p50 / p95 / p99 / max (ms) | Idle / Peak RSS (kB) | VmHWM (kB) | Peak FDs | CPU (ms) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `go` | 64 | 64 / 0 | 707.0 | 598.1 | 81.30 / 104.93 / 105.25 / 105.68 | 15,576 / 22,288 | 23,048 | 66 | 190 |
| `go` | 256 | 256 / 0 | 986.1 | 663.1 | 220.69 / 346.42 / 357.83 / 373.37 | 14,344 / 25,748 | 26,260 | 165 | 720 |
| `go` | 512 | 512 / 0 | 1,355.2 | 678.0 | 567.56 / 696.21 / 735.20 / 741.79 | 14,844 / 37,704 | 38,524 | 623 | 1,480 |
| `go` | 1000 | 1000 / 0 | 2,096.1 | 668.4 | 973.66 / 1,378.35 / 1,412.59 / 1,483.44 | 14,388 / 49,428 | 49,452 | 1,027 | 2,740 |
| `rs` (cap 256) | 64 | 64 / 0 | 754.4 | 414.5 | 149.86 / 152.85 / 153.35 / 153.52 | 3,988 / 8,100 | 8,132 | 138 | 140 |
| `rs` (cap 256) | 256 | 256 / 0 | 1,800.1 | 213.3 | 232.66 / 1,153.43 / 1,155.44 / 1,174.04 | 3,864 / 11,612 | 11,612 | 316 | 490 |
| `rs` (cap 256) | 512 | 393 / 119 | 1,884.1 | 306.0 | 430.88 / 1,201.49 / 1,204.00 / 1,206.43 | 4,052 / 15,832 | 15,884 | 548 | 730 |
| `rs` (cap 256) | 1000 | 521 / 479 | 1,837.9 | 420.9 | 609.83 / 1,149.68 / 1,150.76 / 1,151.40 | 4,132 / 22,896 | 22,952 | 842 | 930 |
| `rs` (cap 1024) | 64 | 64 / 0 | 801.6 | 317.5 | 196.29 / 199.65 / 200.66 / 200.73 | 3,924 / 8,036 | 8,240 | 138 | 160 |
| `rs` (cap 1024) | 256 | 256 / 0 | 1,784.9 | 216.0 | 254.92 / 1,127.96 / 1,128.44 / 1,128.57 | 3,888 / 11,324 | 11,332 | 292 | 480 |
| `rs` (cap 1024) | 512 | 512 / 0 | 2,002.9 | 365.0 | 345.97 / 1,325.12 / 1,328.57 / 1,330.68 | 3,872 / 15,324 | 15,388 | 526 | 890 |
| `rs` (cap 1024) | 1000 | 1000 / 0 | 3,917.0 | 301.5 | 863.59 / 3,180.41 / 3,183.60 / 3,184.41 | 4,120 / 40,036 | 40,100 | 1,768 | 1,760 |

*Trade-off note*: `trojan-rs` consumes **3.5×–3.9× less idle RSS**, **2.0×–2.8× less peak RSS** (at C64–C512), and **36% less CPU** at C1000 (`1,760ms` vs `2,740ms`), while Go `crypto/tls` currently completes huge burst handshake waves faster (`p99 1.41s` vs `3.18s` at C1000).

### 2. Single-Stream & Multi-Stream Throughput + HoL Isolation

- **Single-stream TLS Connect (`128 MiB`)**:
  - `go`: `269.4ms`, `475.11 MB/s`, `rss=16,308kB`, `hwm=16,308kB`, `cpu=200ms`
  - `rs`: `215.4ms`, **`594.37 MB/s`**, **`rss=5,024kB`**, `hwm=5,120kB`, `cpu=220ms`
- **TLS `reverse` + `frameshape` (`4096–16384`, `keepalive-jitter: 0.2`)**:

| Stack | Single `64 MiB` | Multi `16×2 MiB` | Multi `64×2 MiB` | HoL (`64` probes during `64 MiB` bulk) |
|---|---|---|---|---|
| `go-cli → go-srv` (`smux v1`) | `208.87 MB/s` (`rss=19,768kB`, `hwm=19,768kB`, `cpu=230ms`) | `156.58 MB/s` (`rss=21,484kB`, `cpu=140ms`) | `185.42 MB/s` (`rss=25,104kB`, `cpu=460ms`) | `64/64`, `p50=15.32ms`, `p95=26.05ms`, `p99=30.62ms`, `max=34.41ms`, `hwm=26,444kB` |
| `rs-cli → rs-srv` (`smux v1`, `0x04`) | `189.51 MB/s` (`rss=5,100kB`, `hwm=15,656kB`, `cpu=170ms`) | `122.34 MB/s` (`rss=5,336kB`, `cpu=170ms`) | `108.79 MB/s` (`rss=5,368kB`, `cpu=730ms`) | `64/64`, **`p50=7.20ms`, `p95=13.41ms`, `p99=14.56ms`, `max=14.73ms`**, `hwm=19,156kB` |
| `rs-cli → rs-srv` (`smux v2`, `0x05`) | `135.18 MB/s` (`rss=5,136kB`, **`hwm=5,440kB`**, `cpu=240ms`) | `120.83 MB/s` (`rss=5,560kB`, `cpu=160ms`) | `110.64 MB/s` (`rss=5,980kB`, `cpu=460ms`) | `64/64`, `p50=7.81ms`, `p95=34.58ms`, `p99=34.76ms`, `max=34.96ms`, `hwm=18,596kB` |

*Trade-off note*: Go currently leads raw multi-stream `reverse` throughput (`185.42 MB/s` vs `108.79–110.64 MB/s`), while `trojan-rs` holds **~3.7×–4.7× lower steady RSS**, cuts `smux v2` single-stream `VmHWM` to `5,440kB`, and halves `smux v1` HoL interactive latency (`p99 14.56ms` vs `30.62ms`).

### 3. Anti-Probe + Slowloris Resilience (`80 GET` + `60 DEAD` + `60 Slowloris` + `64 legit TLS`)

| Target | Legit OK | p50 / p99 / max (ms) | `GET` fallback | `DEAD` fallback | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 228.15 / 339.68 / 341.85 | 2/80 | 3/60 | 23,840 / 24,724 | 610 |
| `rs` (cap 256) | 64/64 | 1,061.07 / 1,063.60 / 1,064.34 | **80/80** | **60/60** | 6,928 / 9,168 | **360** |
| `rs` (cap 1024) | 64/64 | **150.08 / 160.17 / 160.22** | **80/80** | **60/60** | **6,176 / 9,268** | 370 |

Go's `redirector.go` truncates most fallback HTTP responses upon client TCP half-close (`2/80` `GET`, `3/60` `DEAD`), whereas `trojan-rs` `relay_half_close` preserves **100%** (`80/80` and `60/60`). With default `max_handshake_concurrency: 256`, the 200 concurrent probes queue legitimate TLS handshakes (`p99=1,063.60ms`); with `1024`, legitimate `p99` drops to **`160.17ms`**.

### 4. Short-Connection Storm & Leak Check (`3000` TLS Connects, 8 workers, 1 KiB echo, 5s settle)

| Target | OK / Err | Elapsed (ms) | Rate (conn/s) | Before / After / 5s RSS (kB) | VmHWM (kB) | Before / After / 5s FDs | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,485.8 | 668.8 | 14,840 / 23,012 / 23,012 | 24,092 | 6 / 8 / 6 | 8,270 |
| `rs` | 3000 / 0 | **3,847.5** | **779.7** | **3,980 / 5,460 / 5,392** | **5,780** | 10 / 12 / 10 | **4,850** |

## Same-Config Full-Feature Compatibility Matrix (`M1–M5`)

Verified on `rain` (`Linux 5.15.0-171-generic x86_64`, `127.0.0.1:37300–37329`) by launching both `trojan-go v1.5.1-hotfix` (`c2ea300d...`) and `trojan-rs 0.1.0` (`3136f08a...`) with **byte-for-byte identical** YAML/JSON configuration files via `scripts/full-compat-test.sh`. Raw output: `rain:/home/ubuntu/trojan-rs-test/full-compat-report-20261230.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**).

### Config Compatibility Additions (`bins/trojan-rs`)

- `transport-plugin: { enabled: true, type: plaintext }` automatically maps to `ws_plain` (alongside `websocket.plain: true`)
- `websocket.hostname` aliased to `websocket.host`
- `reverse.users[].allow-ports` accepts bare integer ports and range strings (e.g. `[27061, "27062-27065"]`)
- `mux` section shaping fields (`frame-min`, `frame-max`, `keepalive-jitter`) merged into `shaping` when unset
- `log-level` accepts integers `0..=5` and strings; optional `ip-limit` wired to `IpQuotaTracker` (default `0` unlimited)
- `ssl` accepts `reuse-session`, `fingerprint`, `curves`, `cipher`, `prefer-server-cipher`, `key-log`
- Unsupported Tier 3 sections (`router`, `api`, `mysql`, `shadowsocks`, `shadowtls`, `reality`, etc.) are safely ignored with a `WARN` log

### Result Summary (`M1–M5`)

| Module | Scenario (identical config) | `trojan-go v1.5.1` | `trojan-rs v0.1.0` |
|---|---|---|---|
| **M1** | M1a kebab YAML + `mux` + `websocket.hostname` + `log-level: 1` + Tier 3 | `PASS` | `PASS` (+ `WARN` M1e) |
| **M1** | M1b snake_case JSON (`users` list) | `PASS` | `PASS` |
| **M1** | M1b-ext JSON `users` map + mixed integer/range `allow_ports` | — (`[]string` only) | `PASS` |
| **M2** | M2a TCP Connect IPv4 `127.0.0.1` | `PASS` | `PASS` |
| **M2** | M2b TCP Connect IPv6 `[::1]` | `PASS` | `PASS` |
| **M2** | M2c TCP Connect domain `localhost` | `PASS` | `PASS` |
| **M2** | M2d UDP Associate (`Cmd=0x03`, 16B + 1400B MTU × 5) | `PASS` | `PASS` |
| **M2** | M2e Mux (`0x7f` `MUX_CONN` + no-CRLF `simplesocks`, 8 streams) | `PASS` | `PASS` |
| **M3** | M3a same-port TLS + WSS + HTTPS fallback 3-way concurrent | `PASS` | `PASS` |
| **M3** | M3b `ws_plain` (`transport-plugin: plaintext`) Connect + Reverse | `PASS` | `PASS` |
| **M3** | M3c wrong WS path fallback | `PASS` | `PASS` |
| **M3** | M3d legacy `v1.1.0` non-UTF-8 `TextFrame(0x1)` raw binary echo | `PASS` | `PASS` |
| **M4** | M4a–c `Bind`/`Ping`-`Pong`/`Unbind`/Rebind/ACL (`<1024`, unauth, `CodeLimit`, `CodeInUse`) | `PASS` | `PASS` |
| **M4** | M4d client `SIGKILL` reclaims port & allows immediate rebind | `PASS` | `PASS` |
| **M4** | M4f `smux v2` (`0x05`) + cross-user guard + `same_user_preempt` | — (Rust ext) | `PASS` |
| **M5** | M5a anti-probe (`GET /`, `DEAD /`, 4 KiB header, wrong password, TCP half-close) | `DIFF` (`HALF_CLOSE=false`, `BAD_PW_FB=false`) | `PASS` (5/5 `true`) |
| **M5** | M5b `plain_http_response` static file (`remote_port=0`, `fallback_port=0`) | `DIFF` (did not bind) | `PASS` |
| **M5** | M5c no-SAN self-signed + IP SNI + `cert_pin_sha256` match | — (Rust check) | `PASS` |
| **M5** | M5d ACME cert hot-reload zero-drop on live `reverse` tunnel | — (Rust check) | `PASS` |
| **M5** | M5e `ip-limit=1` (2 conns same IP, close 1 blocks 2nd IP, close 2 admits) | — (Rust check) | `PASS` |
| **M5** | M5f log audit across all runs incl. `log-level: 0` (0 full 56B hash / 0 pw) | — (verified in Docker) | `PASS` |
| **M5** | M5g `SIGTERM` graceful shutdown releases listener + reverse ports | — (Rust check) | `PASS` |

Note on `M5` `DIFF` items: `trojan-go v1.5.1` reflects its known `redirector.go` EOF→Close truncation under client TCP half-close (`HALF_CLOSE_OK=false`, `BAD_PW_FB=false`) and its `tls/server.go` behavior when both `remote_port` and `fallback_port` are `0`. All 40 runnable cases passed with `0` failures.
