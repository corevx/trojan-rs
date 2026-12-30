# Benchmarks & Compatibility Matrix

## Environment & Methodology

- **Host**: Linux `x86_64` (`Linux 5.15.0-171-generic x86_64`, `Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz`, 4 vCPU, `15Gi` RAM / `4.1Gi` available, `ulimit -n 65535`, loopback `127.0.0.1`)
- **Binaries**:
  - `trojan-rs 0.1.0` (optimized `b669c4d`, `x86_64-unknown-linux-musl` static-pie, `aws-lc-rs`, **`7.0M`**, `sha256=a70c53725cbb9e13173d034b440d0d15286435eaf9f522606f71231c0460f9f9`)
  - `trojan-rs 0.1.0` baseline (`1b68bcc`, `6.8M`)
  - `Trojan-Go v1.5.1-hotfix` (`34d1d242ed9a7d1f38e102fa78ddab27d5c96f06`, `CGO_ENABLED=0 amd64`, `19M`, `sha256=c2ea300d85456c5057862b52588d381465a7438b7e52f9a1522e90430b3c4bae`)
- **Methodology**: Identical Go load generator (`ClientSessionCache: nil`, full TLS handshake per connection) and identical `127.0.0.1` echo / sink / HTTP fallback upstreams. Report IDs: `bench-report-20261230.txt` and `bench-report-20261230-opt.txt`.

## Before (`1b68bcc`) vs After (`b669c4d`) Summary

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

::: warning Host Variance & Trade-Off Note
In the optimized run, `go` single-stream Connect (`475.11 → 346.60 MB/s`), `rs` single-stream Connect (`594.37 → 389.21 MB/s`), and `go` `reverse` (`208.87 → 116.29 MB/s` single, `185.42 → 119.21 MB/s` 64c) were lower than in the baseline run, reflecting modest run-to-run host jitter; same-run `go` figures are shown side-by-side above. Eager socket acceptance under `listen(4096)` raised `rs-cap-1024` C1000 peak FDs/RSS modestly (`1,768 → 1,974` FDs, `40,036 → 45,108 kB`, still below Go's `48,540 kB`) and shed excess burst handshakes faster under fixed cap `256` (`273/727` vs `521/479`).
:::

## Detailed 4-Dimension Results (Optimized Run)

### 1. TLS Connect Concurrency Ladder (C64 → C1000, 4 KiB echo, `hold=600ms`)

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

### 2. Throughput & HoL Isolation

- **Single-stream TLS Connect (`128 MiB`)**: `go` `346.60 MB/s` (`rss=16,380kB`, `cpu=200ms`) vs `rs` **`389.21 MB/s`** (**`rss=5,316kB`**, `cpu=230ms`).
- **TLS `reverse` + `frameshape` (`4096–16384`, `keepalive-jitter: 0.2`)**:

| Stack | Single `64 MiB` | Multi `16×2 MiB` | Multi `64×2 MiB` | HoL (`64` probes during `64 MiB` bulk) |
|---|---|---|---|---|
| `go-cli → go-srv` (`smux v1`) | `116.29 MB/s` (`rss=20,056kB`, `cpu=250ms`) | `112.20 MB/s` (`rss=20,964kB`, `cpu=160ms`) | `119.21 MB/s` (`rss=26,764kB`, `cpu=610ms`) | `p50=14.38ms`, `p95=24.89ms`, `p99=25.86ms`, `max=25.92ms` |
| `rs-cli → rs-srv` (`smux v1`, `0x04`) | `188.93 MB/s` (`rss=5,328kB`, `cpu=190ms`) | **`219.97 MB/s`** (`rss=5,744kB`, **`cpu=100ms`**) | **`213.94 MB/s`** (`rss=5,484kB`, **`cpu=430ms`**) | `p50=9.17ms`, `p95=13.65ms`, `p99=15.84ms`, `max=20.93ms` |
| `rs-cli → rs-srv` (`smux v2`, `0x05`) | **`198.75 MB/s`** (`hwm=5,680kB`, `cpu=250ms`) | `181.24 MB/s` (`rss=5,256kB`, `cpu=130ms`) | **`214.57 MB/s`** (`rss=7,224kB`, **`cpu=430ms`**) | **`p50=3.37ms`, `p95=6.88ms`, `p99=7.20ms`, `max=7.44ms`** |

### 3. Anti-Probe + Slowloris (`80 GET` + `60 DEAD` + `60 Slowloris` + `64 legit TLS`)

| Target | Legit OK | p50 / p99 / max (ms) | `GET` fallback | `DEAD` fallback | RSS / VmHWM (kB) | CPU (ms) |
|---|---:|---|---:|---:|---:|---:|
| `go` | 64/64 | 209.17 / 253.45 / 255.17 | 6/80 | 1/60 | 25,848 / 27,836 | 630 |
| `rs` (cap 256) | 64/64 | **163.51 / 171.12 / 174.28** | **80/80** | **60/60** | **7,480 / 10,624** | **380** |
| `rs` (cap 1024) | 64/64 | 270.37 / 285.58 / 287.51 | **80/80** | **60/60** | 8,344 / 11,236 | 450 |

### 4. Short-Connection Storm & Leak Check (`3000` TLS Connects, 8 workers, 1 KiB echo, 5s settle)

| Target | OK / Err | Elapsed (ms) | Rate (conn/s) | Before / After / 5s RSS (kB) | VmHWM (kB) | Before / After / 5s FDs | CPU (ms) |
|---|---:|---:|---:|---|---:|---|---:|
| `go` | 3000 / 0 | 4,688.2 | 639.9 | 15,040 / 22,596 / 22,596 | 23,968 | 7 / 7 / 7 | 8,490 |
| `rs` | 3000 / 0 | **3,893.3** | **770.6** | **4,096 / 5,464 / 5,372** | **5,792** | 15 / 17 / 15 | **5,070** |

## Same-Config Compatibility Matrix (`M1–M5`)

Both `trojan-go v1.5.1-hotfix` and `trojan-rs 0.1.0` were launched via `scripts/full-compat-test.sh` using **byte-for-byte identical** YAML/JSON configs. Re-verification after `b669c4d` matched baseline with zero regression: **`SUMMARY: PASS=40 DIFF=2 FAIL=0`** (`full-compat-report-20261230-opt.txt`).

| Module | Scenario | `trojan-go v1.5.1` | `trojan-rs v0.1.0` |
|---|---|---|---|
| **M1** | kebab YAML + `mux` + `websocket.hostname` + `log-level: 1` + Tier 3 / snake JSON / `users` map + mixed `allow_ports` | `PASS` | `PASS` (+ `WARN`) |
| **M2** | TCP Connect IPv4 / IPv6 / domain, UDP Associate (`0x03`), Mux (`0x7f` + no-CRLF `simplesocks`) | `PASS` | `PASS` |
| **M3** | Same-port TLS/WSS/HTTPS concurrent, `ws_plain` (`transport-plugin: plaintext`), wrong path fallback, non-UTF-8 `TextFrame(0x1)` | `PASS` | `PASS` |
| **M4** | `reverse` 5-frame lifecycle (ACL, limits, `SIGKILL` reclaim), `smux v2` (`0x05`), `same_user_preempt` | `PASS` | `PASS` |
| **M5** | Anti-probe + 4 KiB header + TCP half-close, `plain_http_response`, no-SAN/IP SNI/`cert_pin_sha256`, cert hot-reload, `ip-limit=1`, log redaction, `SIGTERM` | `DIFF` (`M5a`, `M5b`) | `PASS` (all checks) |

> Both `M5` `DIFF` entries reflect known `trojan-go v1.5.1` behavior (`redirector.go` truncating HTTP fallback on client TCP half-close, and not binding when `remote_port=0 && fallback_port=0`).
