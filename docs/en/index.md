---
layout: home

hero:
  name: trojan-rs
  text: Protocol-compatible Rust Trojan Engine
  tagline: Zero unsafe · 7.0 MiB static musl binary · Drop-in /etc/tg-ops/config.yaml compatibility · Full reverse tunnel & frameshape
  actions:
    - theme: brand
      text: Quickstart
      link: /en/guide/quickstart
    - theme: alt
      text: Migrate from trojan-go-next
      link: /en/guide/migration
    - theme: alt
      text: Benchmarks & Matrix
      link: /en/guide/benchmarks
    - theme: alt
      text: GitHub
      link: https://github.com/corevx/trojan-rs

features:
  - icon: "\U0001F6E1\uFE0F"
    title: "#![forbid(unsafe_code)] Baseline"
    details: Entire workspace forbids unsafe, unwrap, expect, and unchecked indexing; secrets and private keys use ZeroizeOnDrop, auth uses constant-time SHA-224 comparison, and logs never emit plaintext passwords or full 56B hashes.
  - icon: "\U0001F4E6"
    title: "7.0 MiB Static musl Binary"
    details: Linux x86_64-unknown-linux-musl static-pie artifact (default aws-lc-rs, optional tls-ring) with zero libc dependencies — 63% smaller than Go v1.5.1 (19 MiB).
  - icon: "\u26A1"
    title: "Low Memory & Lock-Free Duplex"
    details: ~4.1 MiB idle RSS (~3.5× lower than Go); single-task lock-free duplex smux io_loop plus a dedicated accept thread reaches 213.94–214.57 MB/s across 64 reverse streams with 7.20 ms v2 HoL p99.
  - icon: "\U0001F50C"
    title: "Drop-in /etc/tg-ops/config.yaml"
    details: Reads the exact same YAML/JSON (kebab-case and snake_case aliases); same-config M1–M5 verification passes 40/40 runnable cases (PASS=40, DIFF=2, FAIL=0).
  - icon: "\U0001F504"
    title: "Full reverse & Anti-Probe Fallback"
    details: Supports smux v1 (Cmd=0x04) & v2 (Cmd=0x05), frameshape, ACL / same_user_preempt, 64 KiB RewindStream, 2.5s sniff window, and half-close-preserving HTTP fallback.
  - icon: "\U0001F310"
    title: "TLS / WSS / ws_plain Demux"
    details: Same-port TLS demux for direct Trojan and WSS; dedicated ws_plain listener sharing the same PortRegistry; non-UTF-8 TextFrame(0x1) read compatibility for legacy v1.1.0 clients.
---

## Relationship to `trojan-go-next`

`corevx/trojan-go-next` (Go V1) is frozen at **`v1.5.1`** (including 3 P0 security hotfixes) and formally deprecated. **`corevx/trojan-rs`** is the protocol-compatible Rust successor.

| Dimension | `trojan-go-next` (`v1.5.1`, Go) | `trojan-rs` (`v0.1.0`, Rust) |
|---|---|---|
| Role | Deprecated Go V1 ecosystem | Minimal, memory-safe Tier 1 core (`server` / `client` / `cascade` / `reverse`) |
| Binary size (Linux `amd64`) | `19M` (`CGO_ENABLED=0`) | **`7.0M`** (`musl` static-pie, `aws-lc-rs`) |
| Idle / steady RSS | `14.4–26.8 MiB` | **`4.0–5.7 MiB`** |
| Multi-stream `reverse` `64×2 MiB` | `119.21 MB/s` (`cpu 610ms`) | **`213.94–214.57 MB/s`** (`cpu 430ms`) |
| Anti-probe half-close fallback | `6/80` `GET`, `1/60` `DEAD` | **`80/80` `GET`, `60/60` `DEAD`** |
| Same-config `M1–M5` matrix | `PASS` (2 known `DIFF`s) | **`PASS=40, DIFF=2, FAIL=0`** |
