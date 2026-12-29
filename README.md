# trojan-rs

Protocol-compatible Rust implementation of `trojan-go` (v1.1.0 + v1.5.0 Tier 1 baseline) designed to run side-by-side with `frpbin` and `trojan-go`.

## Workspace Layout

- `crates/trojan-proto`: Trojan wire header & UDP codec, constant-time SHA-224 auth with `SecretString`/`ZeroizeOnDrop`, `RewindStream` (64 KiB cap) anti-probing state machine, `reverse` 5-frame control protocol, `PortRegistry` ACL/exclusivity/preemption, concurrent IP quota tracker.
- `crates/ws-lite`: Zero-copy RFC 6455 WebSocket handshake and framer with `v1.1.0` `ws_plain` non-UTF-8 `TextFrame` read compatibility.
- `crates/smux-shaped`: `smux v1`/`v2` multiplexer with `frameshape` (ChaCha20Rng) and single-buffer frame writes.
- `crates/transport-tls`: `tokio-rustls` + `aws-lc-rs` (optional `tls-ring`), `HotReloadCertResolver`, custom client verifier (`verify_tls=false`, `cert_pin_sha256`, IP/no-SAN self-signed certs), half-close-preserving fallback relay.
- `bins/trojan-rs`: Unified binary (`server`, `client`, `cascade`) compatible with `/etc/tg-ops/config.yaml`.

## Safety & Build

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
```
