# p2pgate-rs

High-performance Rust port of [`p2pgate`](https://github.com/incognitums/p2pgate) (`v1.16.0`), implementing wire-compatible frame multiplexing, credit-based flow control, HKDF-SHA256 rolling slot derivation, SCRAM-SHA-256 mutual authentication, Ed25519 key management, SOCKS5/UDP/TCP relaying, local Web Console & Client PWA, temporary `p2pgate://` sharing, QR code generation, and stream compression (`zstd` / `gzip`).

## Benchmark vs Node.js `p2pgate` (256 MB Loopback)

| Metric | Node.js (`p2pgate`) | Rust (`p2pgate-rs`) | Improvement |
| :--- | :---: | :---: | :---: |
| **CLI Cold Start (`--help`, 10-run avg)** | `357.05 ms` | **`22.45 ms`** | **~15.9× faster** |
| **Setup + SCRAM-SHA-256 (`scrypt` N=16384)** | `404.72 ms` | **`112.53 ms`** | **~3.6× faster** |
| **Mux Throughput (1 ch, 16 KB frame)** | `123.4 MB/s` | **`536.3 MB/s`** | **~4.3× faster** |
| **Mux Throughput (4 ch parallel)** | — | **`539.7 MB/s`** | **Multi-channel scaling** |
| **Peak RAM (RSS during 256 MB transfer)** | `74.5 MB` | **`6.9 MB`** | **~10.8× less RAM** |
| **Release Binary Size** | Node.js runtime | **`1.99 MB`** | **Single standalone binary** |

## Project Layout

- `src/crypto.rs` & `src/keygen.rs`: HKDF-SHA256 rolling slot derivation (`p2pgate-v1-rolling-slot`), SCRAM-SHA-256 verifier/proof, and AES-256-GCM encrypted v2 Ed25519 key files.
- `src/auth.rs`, `src/auth_guard.rs`, `src/device_registry.rs`, `src/allowlist.rs`: Protocol v3 handshake with leftover-byte preservation, 3-tier brute-force lockout, `trusted_devices` parser, and IPv4 CIDR + DNS allowlist.
- `src/mux.rs`, `src/compress.rs`, `src/socks.rs`, `src/udp.rs`, `src/relay.rs`, `src/hosts.rs`, `src/target_probe.rs`: 10-byte header Mux framing (`16 KB` frame / `256 KB` window), Zstd/Gzip with zip-bomb guard, SOCKS5-over-Mux, 16-bit UDP framing, and target protocol probing.
- `src/server.rs`, `src/client.rs`, `src/audit_log.rs`, `src/master.rs`, `src/control.rs`: Server/Client lifecycle, JSONL audit log with secret redaction, master secret rotation, and Control IPC v2.
- `src/share.rs`, `src/qr.rs`, `src/file_server.rs`, `src/ui_server.rs`, `src/client_ui_server.rs`, `src/client_controller.rs`, `src/pwa_assets.rs`, `src/audit_view.rs`: `p2pgate://` share links, SVG/ANSI QR codes, HTTP Range file server, and local Server/Client PWA endpoints.
- `src/config_loader.rs`, `src/quickstart.rs`, `src/doctor.rs`, `src/i18n.rs`, `src/main.rs`: Configuration validation/redaction, quickstart generator, diagnostics, EN/TH localization, and CLI entrypoint.
- `PLAN_AND_SPEC.md` & `HANDOFF.md`: Full technical specification, 5-phase migration roadmap, and agent handoff log.

## Quick Start

```sh
# Build release binary
cargo build --release

# Run all 20 integration & cross-language tests
cargo test --release

# Verify wire-protocol primitives
./target/release/p2pgate-rs verify

# Run 256 MB loopback throughput benchmark
./target/release/p2pgate-rs bench --mb 256

# CLI commands
./target/release/p2pgate-rs --help
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
