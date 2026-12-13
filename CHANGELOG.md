# Changelog

All notable changes to `p2pgate-rs` are documented in this file.

## [0.1.6] - 2026-12-14

### Added
- **Hourly Rolling-Slot Rotation on `iroh` (`src/iroh_transport.rs`, `src/main.rs`):** Added `IrohRollingSlotServer` to accept QUIC connections concurrently on both `cur_key` (`slot`) and `next_key` (`slot + 1`) into `GateServerRuntime`, with automatic `15s` background promotion on `HH:00 UTC` boundaries so long-lived shares stay reachable across hours.

### Changed
- **Size-Optimized `linux-aarch64-musl` CI Binary (`.github/workflows/ci.yml`):** Built `aarch64-unknown-linux-musl` release binaries with `--profile release-android` (`opt-level = "z"`, `panic = "abort"`) for smaller Android `.so` bundling while keeping `x86_64` targets on `--release`.

## [0.1.5] - 2026-12-14

### Fixed
- **CLI Version & Help Output (`src/main.rs`):** Derived `VERSION` automatically from `CARGO_PKG_VERSION` (`1.16.0-rs.<version>`) and documented `--transport hyperdht|iroh`, `--remote`, and `--remote-addr` flags in `--help`.

## [0.1.4] - 2026-12-14

### Changed
- **Scoped Optional Platform Packages:** Moved the 3 platform `optionalDependencies` under `@incognitums/*` (`@incognitums/p2pgate-rs-linux-x64`, `@incognitums/p2pgate-rs-linux-arm64`, `@incognitums/p2pgate-rs-win32-x64`) while keeping the main CLI package as `p2pgate-rs`.
- **Idempotent CI npm Publishing:** Updated `.github/workflows/ci.yml` to skip already-published package versions before running `npm publish --provenance --access public`.

## [0.1.3] - 2026-12-14

### Changed
- **Zero-`postinstall` npm Distribution (`optionalDependencies`):** Replaced `npm/install.js` and `postinstall` with OS/CPU-specific optional packages (`p2pgate-rs-linux-x64`, `p2pgate-rs-linux-arm64`, `p2pgate-rs-win32-x64`) so `npm install -g p2pgate-rs` works under `--ignore-scripts` and eliminates install-script supply-chain warnings.
- **README Badges:** Added npm version, Socket.dev security, GitHub Release, and Apache-2.0 badges to `README.md` and `npm/README.md`.
- **CI Workflow:** Added `publish-npm` job in `.github/workflows/ci.yml` to stage platform packages and publish with `--provenance` when `NPM_TOKEN` is configured.

## [0.1.2] - 2026-12-14

### Performance & Diagnostics
- **Tuned `MuxCarrier` & `relay.rs` for High-Throughput QUIC (`src/mux.rs`, `src/relay.rs`):**
  - Added `IROH_CHANNEL_WINDOW` (`2 MiB`) for Rust↔Rust Iroh QUIC sessions while keeping default `CHANNEL_WINDOW` (`256 KiB`) and `MAX_FRAME` (`16 KiB`) wire-compatible with `p2pgate` JS.
  - Batched `FrameType::Window` credit acknowledgments (emitting at 25% of window or queue drain instead of per-16 KB frame), raised outbound queue (`512`), writer/reader batch buffers (`256 KiB`), and `pump_stream_to_mux` buffer (`128 KiB`).
- **Tuned Iroh QUIC Flow Control & Route Diagnostics (`src/iroh_transport.rs`, `src/client.rs`, `src/server.rs`):**
  - Configured `QuicTransportConfig` with `8 MiB` stream receive window and `16 MiB` connection receive/send windows.
  - Added `[iroh] client/server route=DIRECT|RELAY remote=... rtt=...ms` logging on `stderr`, plus background upgrade logging when a connection transitions from `RELAY` to `DIRECT`.
- **Throughput Test (`tests/iroh_quic_test.rs`):** Added `test_iroh_quic_16mib_throughput` verifying 16 MiB SHA-256 integrity and throughput over `IrohQuicTransport + MuxCarrier`.

## [0.1.1] - 2026-12-13

### Fixed
- **Cross-Machine `iroh` QUIC Hole Punching (`src/iroh_transport.rs`):** Removed the `Ipv4Addr::LOCALHOST` bind restriction on the `iroh` QUIC UDP server endpoint (`bind_server`) so LAN/WAN hole punching works across devices while keeping all service ports (`localPort` / `targetHost` / Web UI) strictly `127.0.0.1`-only.
- **Direct Address Hint Selection (`bound_socket_addr_str`):** Preferred non-loopback IPv4/IPv6 addresses for `irohDirectAddr` before falling back to loopback.

## [0.1.0] - 2026-12-13

### Added
- **Wire-Compatible Rust Core (Phases 0–6):** Full Rust implementation compatible with `p2pgate v1.16.0` (HKDF-SHA256 rolling slots, SCRAM-SHA-256 auth, AES-256-GCM v2 Ed25519 keyfiles, 10-byte frame Mux with credit flow control, Zstd/Gzip compression, SOCKS5/UDP/TCP relaying, Control IPC v2, Local Web Console & Client PWA, `p2pgate://` share & QR, and `HyperDHT` sidecar bridge).
- **Native Rust QUIC Transport (`--transport iroh`):** Built-in `iroh` QUIC carrier with direct socket address hints (`--remote-addr`), integration tests (`iroh_quic_test`), and end-to-end compatibility with [`p2pbeam`](https://github.com/incognitums/p2pbeam).
- **Size-Optimized Android Profile (`release-android`):** Dedicated Cargo profile (`opt-level = "z"`, `panic = "abort"`, LTO, stripped) producing a `~5.57 MB` `aarch64-linux-android` binary (`libp2pgate_rs.so`).
- **npm Binary Distribution (`npm/`):** Zero-dependency `p2pgate-rs` npm wrapper downloading prebuilt GitHub Release binaries with SHA-256 checksum verification (`SHA256SUMS.txt`).
- **CI & Automated GitHub Releases:** Cross-platform test matrix (`ubuntu-latest`, `windows-latest`) and release builds (`windows-x86_64`, `linux-x86_64-musl`, `linux-aarch64-musl`) with `SHA256SUMS.txt`.
