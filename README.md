# trojan-rs

Protocol-compatible Rust implementation of `trojan-go` (`v1.1.0` + `v1.5.1` Tier 1 baseline), designed as the successor engine to `corevx/trojan-go-next` (Go V1, deprecated at `v1.5.1`).

- **Repository**: [https://github.com/corevx/trojan-rs](https://github.com/corevx/trojan-rs)
- **Documentation**: [https://corevx.github.io/trojan-rs/](https://corevx.github.io/trojan-rs/)

## Dual-Repo Relationship (`trojan-go` V1 vs `trojan-rs` V2)

| Dimension | `trojan-go` (`v1.5.1`, Go) | `trojan-rs` (`v0.4.4`, Rust) |
|---|---|---|
| Role | Full proxy ecosystem (uTLS, ShadowTLS v3, REALITY, gRPC, routing, `reverse`) | Minimal, memory-safe Tier 1 core (`server`, `client`, `cascade`, `reverse`) |
| Safety baseline | Go runtime + `v1.5.1` P0 hotfixes (`AddIP`, hash truncation, WS `WriteBuffers`/race) | `#![forbid(unsafe_code)]`, zero `unwrap`/`expect`/`indexing`, `ZeroizeOnDrop`, `ConstantTimeEq` |
| TLS / Crypto | Go `crypto/tls` + uTLS | `tokio-rustls` + `aws-lc-rs` (optional `tls-ring`), hot-reload cert resolver, `cert_pin_sha256` (disables TLS 1.3 resumption) |
| WebSocket | `ws` + `ws_plain` (read accepts `TextFrame`/`BinaryFrame`) | `ws-lite`: zero-copy RFC 6455, non-UTF-8 `TextFrame` read compat for legacy `v1.1.0` `ws_plain`, coalesced `opBinary` writes, bounded `pending_ctrl` |
| Multiplexing | `smux v1` + `frameshape` | `smux-shaped`: `smux v1` (`0x04`) + `v2` (`0x05`) with `ChaCha20Rng` `frameshape`, single-buffer `[8B hdr \| payload]` writes (no 8B TLS record fingerprint) |
| Anti-probing / Fallback | `RewindConn`, `redirector.go` | 64 KiB `RewindStream`, incremental `HeaderScanner` (`DEAD` vs `GET` parity), 2.5s short sniff window, `relay_half_close` (preserves HTTP response after client FIN), dedicated `fallback_sem` |
| Config compatibility | `/etc/tg-ops/config.yaml` | Native YAML & JSON (`kebab-case` & `snake_case` aliases, `reverse.users` list or map) |
| Artifact footprint | `trojan-go:v1.5.1-test` (~53.6 MB Alpine) | `target/release/trojan-rs` (**5.0 MiB** darwin/arm64), `trojan-rs:v0.4.4-test` (~112 MB Debian slim) |

> See `trojan-go`'s V2 `README.md` / `README_cn.md` for the full dual-engine evolution diagram and Tier 1/2/3 roadmap.

## Workspace Layout

- `crates/trojan-proto`: Trojan wire header & UDP codec (`8192B` cap), `read_simplesocks_header` (no trailing CRLF), constant-time SHA-224 auth (`UserHash`/`Authenticator` with `ZeroizeOnDrop` and 8B prefix logging), `RewindStream` (64 KiB) + anti-probing `HeaderScanner`, `reverse` 5-frame control protocol, `PortRegistry` (ACL / exclusivity / optional `same_user_preempt` + 60s cross-IP alert), concurrent `IpQuotaTracker` (refcount init `1`), fuzz targets in `crates/trojan-proto/fuzz/`.
- `crates/ws-lite`: Zero-copy RFC 6455 handshake & frame codec (`v1.1.0` `ws_plain` non-UTF-8 `TextFrame` read compat, incremental anti-OOM reads, CRLF/NUL injection rejection, bounded `pending_ctrl = 32`).
- `crates/smux-shaped`: `smux v1`/`v2` multiplexer with `ChaCha20Rng` `frameshape`, odd/even `sid` parity enforcement, single-buffer coalesced writes, bounded `pending_fins`, and v1 stalled-stream keepalive guard.
- `crates/transport-tls`: `tokio-rustls` + `aws-lc-rs` (optional `--no-default-features --features tls-ring`), `HotReloadCertResolver` (digest-only snapshot + `Zeroizing` key reads), custom client verifier (`verify_tls=false`, `cert_pin_sha256`, IP/no-SAN self-signed certs), TLS/HTTP/Trojan demux, `relay_half_close`.
- `bins/trojan-rs`: Unified CLI binary (`server`, `client`, `cascade`) with `-c <config>`, `--check-config`, `--version`, `--log-level`, `plugin {sync,list,verify,clean}`, and `SIGTERM`/`SIGINT` graceful shutdown.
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
docker build -t trojan-rs:v0.4.4-test .
```

Optional build args:
- `--build-arg CARGO_MIRROR="sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/"` (use sparse mirror inside builder)
- `--build-arg CARGO_FEATURES="--no-default-features --features tls-ring"` (build with `ring` instead of `aws-lc-rs`)

Smoke-check and run with a `/etc/tg-ops/config.yaml`-compatible file:

```bash
docker run --rm trojan-rs:v0.4.4-test --version
docker run -d --name trojan-rs \
  -p 27100:27100 \
  -v /path/to/config.yaml:/etc/trojan-rs/config.yaml:ro \
  -v /path/to/fullchain.pem:/etc/trojan-rs/cert.pem:ro \
  -v /path/to/privkey.pem:/etc/trojan-rs/key.pem:ro \
  trojan-rs:v0.4.4-test -c /etc/trojan-rs/config.yaml
```

## Cross-Container Docker Interop Test (`trojan-go` ↔ `trojan-rs`)

Requires both `trojan-rs:v0.4.4-test` and `trojan-go:v1.5.1-test` images locally (override via `RS_IMAGE`, `GO_IMAGE`, `TROJAN_GO_DIR`):

```bash
./scripts/docker-interop-test.sh
```

Verified matrix (all containers and temporary Docker network are removed via `trap` on exit):
- **Direction A (`trojan-go` client → `trojan-rs` server)**: TLS Connect (32 KiB), WSS Connect (same-port demux), `ws_plain` Connect, TLS `reverse` + `frameshape` (64 KiB via visitor container), `ws_plain` `reverse` (32 KiB via visitor container), HTTP/1.1 fallback with TCP half-close (`GET /` and `DEAD /`), and debug-log audit (0 full 56B SHA-224 hashes, 0 plaintext passwords).
- **Direction B (`trojan-rs` client → `trojan-go` server)**: TLS `reverse` + `frameshape` (64 KiB via visitor container) and `ws_plain` `reverse` (32 KiB via visitor container).

## Performance & Stress Benchmark (Linux `x86_64`)

Measured on a dedicated Linux `x86_64` benchmark host (`Linux 5.15.0-171-generic x86_64`, `Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`, 4 vCPU, `15Gi` RAM / `4.1Gi` available, `ulimit -n 65535`, loopback `127.0.0.1`). Raw report IDs:
- **Optimized (`b669c4d`)**: `bench-report-20261230-opt.txt` (`trojan-rs 0.1.0`, `x86_64-unknown-linux-musl` static-pie, `aws-lc-rs`, **`7.0M`**, `sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`)
- **Baseline (`1b68bcc`)**: `bench-report-20261230.txt` (`trojan-rs 0.1.0`, `6.8M`)
- **Reference Go binary**: `Trojan-Go v1.5.1-hotfix` (`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`, `CGO_ENABLED=0 amd64`, `19M`, `sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`)
- **Methodology**: Same Go load generator (`ClientSessionCache: nil`, every connection performs a full TLS handshake) and identical `127.0.0.1` echo/sink/HTTP fallback upstreams.

### Hot-Path Optimizations (`b669c4d` → Round 2)

1. **Round 1 (`b669c4d`)**: single-read `accept_tls_or_fallback` / `demux_http_or_trojan`, lock-split `HotReloadCertResolver`, lock-free duplex `smux-shaped` `io_loop` + `into_split()`, dedicated OS accept thread (`listen(4096)`), `64 KiB` relay buffers.
2. **Round 2 (Zero-Copy + Lockless Wakeup + `mimalloc` + Fat LTO)**:
   - **`smux-shaped`**: replaced `rd_scratch` double-copy with direct `tokio_util::io::poll_read_buf` into `BytesMut`; pre-encoded `[8B hdr | payload]` frames outside the global `send_queue` mutex + stack-encoded `EncodedFrame::Inline` for `SYN`/`FIN`/`NOP`/`UPD` (zero heap allocation for control/window updates, zero `write_buf` copy in `io_loop`); replaced per-batch `Box::pin(Notify::notified_owned)` with an inline `io_waker: Option<Waker>` under `send_queue`.
   - **Connect & Relay (`bins/trojan-rs`)**: single-task lock-free duplex `relay_stream_and_split` (eliminates `tokio::io::split` `BiLock` on `TlsStream`), adaptive `8 KiB → 64 KiB` relay buffers (cuts short-connection memory churn by 8×), zero-alloc `SocketAddr` dial for IPv4/IPv6 targets.
   - **`ws-lite` & `transport-tls`**: direct `64 KiB` `poll_read_buf` in `WsStream`, 32-byte unrolled `u64` `mask_xor` (auto-vectorized), `ServerSessionMemoryCache(4096)` wired to `ssl.reuse-session`.
   - **Allocator & Build**: `mimalloc` global allocator on `target_env = "musl"` + `lto = "fat"` (static musl binary shrunk `7.0 MiB → 6.8 MiB`, `sha256=c144bdff501d13ac92bbcedb778a4bbe595d5fbfb1f4144592ca30cfb920135a`).

### Round 2 Side-by-Side Verification (`b669c4d` vs Round 2 on `rain`, same run)

| Metric | Round 1 (`b669c4d`, `7.0M`) | Round 2 (`6.8M`) | Change |
|---|---:|---:|---|
| D1 C1000 (`cap 1024`) `cpu_delta` | `1,700 ms` | **`1,430 ms`** | **-15.9% CPU** |
| D2 `reverse v1` (`0x04`) single `64 MiB` | `247.09 MB/s` | **`359.06 MB/s`** | **+45.3% throughput** |
| D2 `reverse v1` (`0x04`) `16×2 MiB` | `220.55 MB/s` | **`338.76 MB/s`** (`cpu 80ms`) | **+53.6% throughput** |
| D2 `reverse v1` (`0x04`) `64×2 MiB` | `252.82 MB/s` | **`308.50 MB/s`** (`cpu 270ms`) | **+22.0% throughput** |
| D2 `reverse v1` (`0x04`) HoL `p99` | `29.20 ms` | **`13.24 ms`** | **2.21× lower p99** |
| D2 `reverse v2` (`0x05`) single `64 MiB` | `201.23 MB/s` (`cpu 220ms`) | **`294.59 MB/s`** (`cpu 160ms`) | **+46.4% throughput, -27% CPU** |
| D2 `reverse v2` (`0x05`) `64×2 MiB` | `236.18 MB/s` (`cpu 430ms`) | **`332.88 MB/s`** (`cpu 280ms`) | **+40.9% throughput, -35% CPU** |
| D2 `reverse v2` (`0x05`) HoL `p99` | `10.36 ms` (`cpu 240ms`) | **`4.12 ms`** (`max 4.15ms`, `cpu 160ms`) | **2.51× lower p99, -33% CPU** |
| D3 Attack (`cap 256`) legit `p99` | `197.59 ms` | **`177.98 ms`** (`80/80`, `60/60`) | **-9.9% p99** |
| D4 3000-conn storm `cps` / `cpu` | `911.6` / `5,100 ms` | **`1,050.0`** (`PURGE_DELAY=0`) / **`4,340 ms`** | **+15.2% cps, -14.9% CPU**, zero FD leak (`14→14`) |

*Trade-off note*: `mimalloc` retains freed arena pages briefly after large bursts for reuse (higher post-burst RSS than `mallocng`); setting `MIMALLOC_PURGE_DELAY=0` keeps settled RSS low (`6.7 MiB` after 3000-conn storm) while delivering `1,050 conn/s`. M1–M5 same-config compatibility re-verified on `rain` (`full-compat-report-20261230-v2.txt`): **`PASS=40`, `DIFF=2`, `FAIL=0`**.

### Before (`1b68bcc`) vs After (`b669c4d`) Summary

| Metric | Baseline (`1b68bcc`) | Optimized (`b669c4d`) | Same-run `go` (`opt` run) | Change |
|---|---:|---:|---:|---|
| D1 `rs-cap-1024` C256 `p99` | `1,128.44 ms` | **`392.30 ms`** | `463.52 ms` | **2.88× faster** (faster than Go) |
| D1 `rs-cap-1024` C512 `p99` / `setup_cps` | `1,328.57 ms` / `365.0` | **`527.62 ms` / `958.4`** | `1,036.33 ms` / `478.3` | **2.52× lower p99, 2.63× cps** |
| D1 `rs-cap-1024` C1000 `p99` / total | `3,183.60 ms` / `3,917.0 ms` | **`1,442.52 ms` / `2,079.3 ms`** | `1,338.82 ms` / `2,038.1 ms` | **2.21× lower p99** (CPU `1,700ms` vs Go `2,760ms`) |
| D1 `rs-default-256` C1000 `ok / err` | `521 / 479` (`p99 1,150.76 ms`) | `273 / 727` (`p99 432.12 ms`) | `1000 / 0` (`p99 1,338.82 ms`) | Faster backlog shedding under fixed cap `256` |
| D2 `rs` `reverse v1` `16×2 MiB` | `122.34 MB/s` (`cpu 170ms`) | **`219.97 MB/s`** (`cpu 100ms`) | `112.20 MB/s` (`cpu 160ms`) | **+80%** throughput, **-41%** CPU |
| D2 `rs` `reverse v1` `64×2 MiB` | `108.79 MB/s` (`cpu 730ms`) | **`213.94 MB/s`** (`cpu 430ms`) | `119.21 MB/s` (`cpu 610ms`) | **+97%** throughput, **-41%** CPU |
| D2 `rs` `reverse v2` single `64 MiB` | `135.18 MB/s` | **`198.75 MB/s`** (`hwm 5,680kB`) | `116.29 MB/s` (`v1`) | **+47%** throughput |
| D2 `rs` `reverse v2` `64×2 MiB` | `110.64 MB/s` (`cpu 460ms`) | **`214.57 MB/s`** (`cpu 430ms`) | `119.21 MB/s` (`v1`) | **+94%** throughput |
| D2 `rs` `reverse v2` HoL `p99` | `34.76 ms` | **`7.20 ms`** (`max 7.44ms`) | `25.86 ms` (`v1`) | **4.83× lower p99** |
| D3 `rs-default-256` legit `p99` | `1,063.60 ms` | **`171.12 ms`** | `253.45 ms` | **6.22× lower p99** (`80/80`, `60/60` preserved) |
| D3 `rs-cap-1024` legit `p99` | `160.17 ms` | `285.58 ms` | `253.45 ms` | Slightly higher (still `80/80`, `60/60`, `cpu 450ms`) |
| D4 `rs` 3000-conn storm `cps` / `cpu` | `779.7` / `4,850 ms` | `770.6` / `5,070 ms` | `639.9` / `8,490 ms` | Flat, zero leak (`fds 15→17→15`) |

*Honesty note on host variance & trade-offs*: In the optimized run, `go` single-stream Connect (`475.11 → 346.60 MB/s`), `rs` single-stream Connect (`594.37 → 389.21 MB/s`), and `go` `reverse` (`208.87 → 116.29 MB/s` single, `185.42 → 119.21 MB/s` 64c) were all lower than the earlier baseline run, indicating modest run-to-run host jitter; same-run comparisons above are therefore side-by-side. Under the dedicated accept thread + `listen(4096)`, `rs-cap-1024` drains sockets eagerly so peak FDs/RSS at C1000 rose modestly (`1,768 → 1,974` FDs, `40,036 → 45,108 kB` peak RSS, still below Go's `48,540 kB`), and `rs-default-256` rejects excess burst handshakes faster (`273/727` at C1000 vs `521/479`).

### 1. TLS Connect Concurrency Ladder (C64 → C1000, 4 KiB echo, `hold=600ms`) — Optimized Run

`trojan-rs` defaults to `max_handshake_concurrency: 256` (so C512/C1000 intentionally shed excess handshakes to cap memory/CPU). Both the default (`256`) and raised (`1024`) settings are shown:

| Target | C | OK / Err | Total (ms) | Setup (conn/s) | p50 / p95 / p99 / max (ms) | Idle / Peak RSS (kB) | VmHWM (kB) | Peak FDs | CPU (ms) |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `go` | 64 | 64 / 0 | 751.7 | 421.9 | 141.92 / 145.24 / 145.60 / 150.53 | 14,360 / 22,808 | 22,808 | 82 | 190 |
| `go` | 256 | 256 / 0 | 1,112.7 | 499.4 | 287.02 / 441.83 / 463.52 / 466.25 | 14,392 / 25,408 | 25,616 | 173 | 750 |
| `go` | 512 | 512 / 0 | 1,670.4 | 478.3 | 643.81 / 952.53 / 1,036.33 / 1,062.94 | 14,396 / 34,148 | 34,148 | 428 | 1,430 |
| `go` | 1000 | 1000 / 0 | 2,038.1 | 695.4 | 915.44 / 1,295.09 / 1,338.82 / 1,397.17 | 14,900 / 48,540 | 48,552 | 1,045 | 2,760 |
| `rs` (cap 256) | 64 | 64 / 0 | 720.7 | 530.4 | 116.39 / 119.32 / 119.71 / 119.74 | 4,112 / 8,024 | 8,048 | 143 | 150 |
| `rs` (cap 256) | 256 | 256 / 0 | 985.7 | 663.8 | 298.38 / 364.48 / 378.72 / 383.80 | 4,240 / 16,028 | 16,040 | 527 | 470 |
| `rs` (cap 256) | 512 | 366 / 146 | 1,036.8 | 838.0 | 306.25 / 408.17 / 428.64 / 434.57 | 4,244 / 22,084 | 22,088 | 747 | 660 |
| `rs` (cap 256) | 1000 | 273 / 727 | 1,036.3 | 625.7 | 381.85 / 426.66 / 432.12 / 433.23 | 4,244 / 17,028 | 17,060 | 561 | 530 |
| `rs` (cap 1024) | 64 | 64 / 0 | 760.7 | 398.2 | 146.38 / 157.77 / 158.10 / 160.01 | 4,236 / 8,052 | 8,068 | 143 | 140 |
| `rs` (cap 1024) | 256 | 256 / 0 | 999.4 | 641.0 | 326.80 / 373.58 / 392.30 / 394.40 | 4,100 / 15,732 | 15,744 | 527 | 520 |
| `rs` (cap 1024) | 512 | 512 / 0 | 1,134.2 | 958.4 | 421.62 / 497.66 / 527.62 / 530.68 | 4,028 / 25,588 | 25,652 | 1,039 | 920 |
| `rs` (cap 1024) | 1000 | 1000 / 0 | 2,079.3 | 676.0 | 1,113.87 / 1,390.09 / 1,442.52 / 1,470.28 | 4,120 / 45,108 | 45,368 | 1,974 | 1,700 |

### 2. Single-Stream & Multi-Stream Throughput + HoL Isolation — Optimized Run

- **Single-stream TLS Connect (`128 MiB`)**:
  - `go`: `369.3ms`, `346.60 MB/s`, `rss=16,380kB`, `hwm=16,380kB`, `cpu=200ms`
  - `rs`: `328.9ms`, **`389.21 MB/s`**, **`rss=5,316kB`**, `hwm=5,316kB`, `cpu=230ms`
- **TLS `reverse` + `frameshape` (`4096–16384`, `keepalive-jitter: 0.2`)**:

| Stack | Single `64 MiB` | Multi `16×2 MiB` | Multi `64×2 MiB` | HoL (`64` probes during `64 MiB` bulk) |
|---|---|---|---|---|
| `go-cli → go-srv` (`smux v1`) | `116.29 MB/s` (`rss=20,056kB`, `hwm=20,056kB`, `cpu=250ms`) | `112.20 MB/s` (`rss=20,964kB`, `cpu=160ms`) | `119.21 MB/s` (`rss=26,764kB`, `cpu=610ms`) | `64/64`, `p50=14.38ms`, `p95=24.89ms`, `p99=25.86ms`, `max=25.92ms`, `hwm=27,684kB`, `cpu=330ms` |
| `rs-cli → rs-srv` (`smux v1`, `0x04`) | `188.93 MB/s` (`rss=5,328kB`, `hwm=17,108kB`, `cpu=190ms`) | **`219.97 MB/s`** (`rss=5,744kB`, `hwm=17,788kB`, **`cpu=100ms`**) | **`213.94 MB/s`** (`rss=5,484kB`, `hwm=22,720kB`, **`cpu=430ms`**) | `64/64`, `p50=9.17ms`, `p95=13.65ms`, `p99=15.84ms`, `max=20.93ms`, `hwm=22,720kB`, `cpu=220ms` |
| `rs-cli → rs-srv` (`smux v2`, `0x05`) | **`198.75 MB/s`** (`rss=5,432kB`, **`hwm=5,680kB`**, `cpu=250ms`) | `181.24 MB/s` (`rss=5,256kB`, `hwm=10,096kB`, `cpu=130ms`) | **`214.57 MB/s`** (`rss=7,224kB`, `hwm=22,256kB`, **`cpu=430ms`**) | `64/64`, **`p50=3.37ms`, `p95=6.88ms`, `p99=7.20ms`, `max=7.44ms`**, `hwm=22,256kB`, `cpu=240ms` |

### 3. Anti-Probe + Slowloris Resilience (`80 GET` + `60 DEAD` + `60 Slowloris` + `64 legit TLS`) — Optimized Run

| Target | Legit OK | p50 / p99 / max (ms) | `GET` fallback | `DEAD` fallback | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 209.17 / 253.45 / 255.17 | 6/80 | 1/60 | 25,848 / 27,836 | 630 |
| `rs` (cap 256) | 64/64 | **163.51 / 171.12 / 174.28** | **80/80** | **60/60** | **7,480 / 10,624** | **380** |
| `rs` (cap 1024) | 64/64 | 270.37 / 285.58 / 287.51 | **80/80** | **60/60** | 8,344 / 11,236 | 450 |

Go's `redirector.go` truncates most fallback HTTP responses upon client TCP half-close (`6/80` `GET`, `1/60` `DEAD`), whereas `trojan-rs` `relay_half_close` preserves **100%** (`80/80` and `60/60`).

### 4. Short-Connection Storm & Leak Check (`3000` TLS Connects, 8 workers, 1 KiB echo, 5s settle) — Optimized Run

| Target | OK / Err | Elapsed (ms) | Rate (conn/s) | Before / After / 5s RSS (kB) | VmHWM (kB) | Before / After / 5s FDs | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,688.2 | 639.9 | 15,040 / 22,596 / 22,596 | 23,968 | 7 / 7 / 7 | 8,490 |
| `rs` | 3000 / 0 | **3,893.3** | **770.6** | **4,096 / 5,464 / 5,372** | **5,792** | 15 / 17 / 15 | **5,070** |

## Same-Config Full-Feature Compatibility Matrix (`M1–M5`)

Verified on Linux `x86_64` (`127.0.0.1:37300–37329`) by launching both `trojan-go v1.5.1-hotfix` (`c2ea300d...`) and `trojan-rs 0.1.0` with **byte-for-byte identical** YAML/JSON configuration files via `scripts/full-compat-test.sh`.
- Initial report (`8a09c28`, `3136f08a...`): `full-compat-report-20261230.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**)
- Post-optimization re-verification (`b669c4d`, `a70c5372...`): `full-compat-report-20261230-opt.txt` (**`PASS=40`, `DIFF=2`, `FAIL=0`**, zero regression)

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
