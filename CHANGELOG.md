# Changelog

All notable changes to `p2pgate-rs` are documented in this file.

## [0.1.0] - 2026-12-13

### Added
- **Wire-Compatible Rust Core (Phases 0–6):** Full Rust implementation compatible with `p2pgate v1.16.0` (HKDF-SHA256 rolling slots, SCRAM-SHA-256 auth, AES-256-GCM v2 Ed25519 keyfiles, 10-byte frame Mux with credit flow control, Zstd/Gzip compression, SOCKS5/UDP/TCP relaying, Control IPC v2, Local Web Console & Client PWA, `p2pgate://` share & QR, and `HyperDHT` sidecar bridge).
- **Native Rust QUIC Transport (`--transport iroh`):** Built-in `iroh` QUIC carrier with direct socket address hints (`--remote-addr`), integration tests (`iroh_quic_test`), and end-to-end compatibility with [`p2pbeam`](https://github.com/incognitums/p2pbeam).
- **Size-Optimized Android Profile (`release-android`):** Dedicated Cargo profile (`opt-level = "z"`, `panic = "abort"`, LTO, stripped) producing a `~5.57 MB` `aarch64-linux-android` binary (`libp2pgate_rs.so`).
- **npm Binary Distribution (`npm/`):** Zero-dependency `p2pgate-rs` npm wrapper downloading prebuilt GitHub Release binaries with SHA-256 checksum verification (`SHA256SUMS.txt`).
- **CI & Automated GitHub Releases:** Cross-platform test matrix (`ubuntu-latest`, `windows-latest`) and release builds (`windows-x86_64`, `linux-x86_64-musl`, `linux-aarch64-musl`) with `SHA256SUMS.txt`.
