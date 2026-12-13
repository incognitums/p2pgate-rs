# p2pgate-rs Product Roadmap

> **High-performance Rust port of `p2pgate` (`v1.16.0`) with Native Rust QUIC (`iroh`) and `HyperDHT` sidecar compatibility.**

---

## 1. Completed Milestones (Through `v0.1.5`, `2026-12-14`)

| Version | Status | Delivered Details |
|---|---|---|
| **`v0.1.0`** | Done | Wire-compatible Rust core (Phases 0–6: HKDF-SHA256 rolling slots, SCRAM-SHA-256, AES-256-GCM Ed25519 keys, 10-byte Mux, Zstd/Gzip, SOCKS5/UDP/TCP, Control IPC v2, Web UI/PWA), `--transport iroh`, `release-android` profile, GitHub Actions CI |
| **`v0.1.1`** | Done | Fixed `bind_server` UDP binding for cross-machine `iroh` QUIC hole punching while keeping `127.0.0.1`-only service ports |
| **`v0.1.2`** | Done | Tuned QUIC & Mux throughput (`IROH_CHANNEL_WINDOW = 2 MiB`, batched `Window` refills, `128 KB` relay buffer, `8–16 MiB` QUIC windows → `51.63 MB/s` 16 MiB test) + `[iroh] route=DIRECT|RELAY` diagnostics |
| **`v0.1.3`–`v0.1.4`** | Done | Switched npm distribution to zero-`postinstall` `@incognitums/p2pgate-rs-*` `optionalDependencies`, automated CI npm publish with `--provenance`, and added GitHub `curl` install docs |
| **`v0.1.5`** | Done | Derived CLI `VERSION` from `CARGO_PKG_VERSION` and documented `--transport` / `--remote` / `--remote-addr` in `--help` |
| **`v0.1.6`** | Done | Added `IrohRollingSlotServer` hourly rolling-slot rotation (`cur_key` + `next_key`) and `--profile release-android` CI build for smaller `linux-aarch64-musl` binaries |

---

## 2. Next / Maintenance

- Maintain `v0.1.x` stability and feed `p2pgate-rs` binaries into `p2pbeam` (`v0.6.20-slim`) and `p2ptalk`.

---

## 3. Future / Deferred Ideas

- **Standalone `p2ptalk` Transport Primitives:** Reuse `IrohQuicTransport` + SCRAM/Ed25519 identity + `MuxCarrier` directly as a library crate for `p2ptalk` messaging/file pipes.
- **macOS (`darwin-arm64` / `darwin-x64`) Prebuilt Targets:** Add Apple build matrix + `@incognitums/p2pgate-rs-darwin-*` optional packages if macOS demand grows.
- **Optional `--serve-dir` Mode:** Only pursue if `p2pbeam` ever requires offloading WebDAV/HTTP file serving into Rust.
