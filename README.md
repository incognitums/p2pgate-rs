# p2pgate-rs

[![npm version](https://img.shields.io/npm/v/p2pgate-rs.svg)](https://www.npmjs.com/package/p2pgate-rs)
[![Socket Badge](https://socket.dev/api/badge/npm/package/p2pgate-rs)](https://socket.dev/npm/package/p2pgate-rs)
[![GitHub Release](https://img.shields.io/github/v/release/incognitums/p2pgate-rs)](https://github.com/incognitums/p2pgate-rs/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

High-performance Rust implementation of [`p2pgate`](https://github.com/incognitums/p2pgate) (`v1.16.0`), providing **Native Rust QUIC (`iroh`)** and **HyperDHT sidecar** transports with wire-compatible frame multiplexing, credit-based flow control, HKDF-SHA256 rolling slot derivation, SCRAM-SHA-256 mutual authentication, Ed25519 key management, SOCKS5/UDP/TCP relaying, local Web Console & Client PWA, temporary `p2pgate://` sharing, QR code generation, and stream compression (`zstd` / `gzip`).

---

## Transports

1. **Native Rust QUIC (`--transport iroh`):** Zero Node.js dependency at runtime, peer-to-peer NAT traversal via `iroh` with optional direct socket address hints (`--remote-addr`) for LAN/VPN low-latency paths.
2. **HyperDHT Sidecar (default / `p2pgate v1.16.0` wire-compatible):** Interoperates directly with Node.js `p2pgate` servers and clients over `HyperDHT`. Set `HYPERDHT_MODULE` or run inside a workspace with `hyperdht` installed.

## Benchmark vs Node.js `p2pgate` (256 MB Loopback)

| Metric | Node.js (`p2pgate`) | Rust (`p2pgate-rs`) | Improvement |
| :--- | :---: | :---: | :---: |
| **CLI Cold Start (`--help`, 10-run avg)** | `357.05 ms` | **`22.45 ms`** | **~15.9× faster** |
| **Setup + SCRAM-SHA-256 (`scrypt` N=16384)** | `404.72 ms` | **`112.53 ms`** | **~3.6× faster** |
| **Mux Throughput (1 ch, 16 KB frame)** | `123.4 MB/s` | **`536.3 MB/s`** | **~4.3× faster** |
| **Mux Throughput (4 ch parallel)** | — | **`539.7 MB/s`** | **Multi-channel scaling** |
| **Peak RAM (RSS during 256 MB transfer)** | `74.5 MB` | **`6.9 MB`** | **~10.8× less RAM** |
| **Release Binary Size** | Node.js runtime | **`~5.57 MB`** *(Android `release-android` w/ Iroh QUIC; `1.99 MB` pre-Iroh)* | **Single standalone binary** |

---

## Installation

### Via npm (Linux `x64`/`arm64`, Windows `x64`)
Installs the matching prebuilt platform package via `optionalDependencies` with **zero `postinstall` scripts** (compatible with `npm install --ignore-scripts`):

```sh
npm install -g p2pgate-rs
```

### Prebuilt Binaries (GitHub Releases via `curl`)

Download the latest binary directly from [GitHub Releases](https://github.com/incognitums/p2pgate-rs/releases) (`releases/latest/download/...`) without Node.js or Cargo:

#### Linux (`x86_64` — PC / Server / Synology NAS / Docker)
```sh
curl -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/p2pgate-rs-linux-x86_64-musl \
  -o /usr/local/bin/p2pgate-rs && chmod +x /usr/local/bin/p2pgate-rs
p2pgate-rs verify
```
*(Prefix with `sudo` if not running as `root`.)*

#### Linux (`arm64` / `aarch64` — Raspberry Pi / ARM Servers)
```sh
curl -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/p2pgate-rs-linux-aarch64-musl \
  -o /usr/local/bin/p2pgate-rs && chmod +x /usr/local/bin/p2pgate-rs
p2pgate-rs verify
```

#### Linux SHA-256 Verification (Optional)
```sh
curl -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/SHA256SUMS.txt
sha256sum /usr/local/bin/p2pgate-rs
```

#### Windows (`x86_64` — PowerShell with built-in `curl.exe`)
```powershell
$binDir = "$env:USERPROFILE\.local\bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
curl.exe -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/p2pgate-rs-windows-x86_64.exe `
  -o "$binDir\p2pgate-rs.exe"
# Add to User PATH (once, then reopen terminal)
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$binDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$binDir", "User")
}
& "$binDir\p2pgate-rs.exe" verify
```

Or download into the current folder from **Command Prompt (`cmd`)**:
```cmd
curl -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/p2pgate-rs-windows-x86_64.exe -o p2pgate-rs.exe
```

Optional Windows SHA-256 verification:
```powershell
curl.exe -fsSL https://github.com/incognitums/p2pgate-rs/releases/latest/download/SHA256SUMS.txt
Get-FileHash "$env:USERPROFILE\.local\bin\p2pgate-rs.exe" -Algorithm SHA256
```

### Build from Source (Cargo)

```sh
# Standard desktop / server release
cargo build --release

# Size-optimized Android arm64-v8a build (~5.57 MB stripped binary)
cargo build --profile release-android --target aarch64-linux-android

# Run integration & cross-language tests
cargo test --release
```

*(Note: Cross-language Node.js tests automatically look for a sibling `../p2pgate` directory or `P2PGATE_NODE_DIR` environment variable, and skip cleanly if absent.)*

---

## Quick Start

```sh
# Verify wire-protocol primitives
p2pgate-rs verify

# Run 256 MB loopback throughput benchmark
p2pgate-rs bench --mb 256

# Start server with Native Rust QUIC (iroh)
p2pgate-rs server --transport iroh

# Connect client via Iroh Endpoint ID + optional direct address
p2pgate-rs client --transport iroh --remote <ENDPOINT_ID> --remote-addr <IP:PORT>

# Use with p2pbeam (P2P file sharing & Air-Drive)
p2pbeam share ./folder --transport iroh
```

---

## Project Layout

- `src/iroh_transport.rs`: Native Rust QUIC (`iroh`) transport adapter bridging QUIC bi-streams to `MuxCarrier` and supporting `--remote-addr` direct hints.
- `src/dht_bridge.rs`: `HyperDHT` sidecar bridge for backward compatibility with `p2pgate` v1.16.0 peers.
- `src/crypto.rs` & `src/keygen.rs`: HKDF-SHA256 rolling slot derivation (`p2pgate-v1-rolling-slot`), SCRAM-SHA-256 verifier/proof, and AES-256-GCM encrypted v2 Ed25519 key files.
- `src/auth.rs`, `src/auth_guard.rs`, `src/device_registry.rs`, `src/allowlist.rs`: Protocol v3 handshake with leftover-byte preservation, 3-tier brute-force lockout, `trusted_devices` parser, and IPv4 CIDR + DNS allowlist.
- `src/mux.rs`, `src/compress.rs`, `src/socks.rs`, `src/udp.rs`, `src/relay.rs`, `src/hosts.rs`, `src/target_probe.rs`: 10-byte header Mux framing (`16 KB` frame / `256 KB` window), Zstd/Gzip with zip-bomb guard, SOCKS5-over-Mux, 16-bit UDP framing, and target protocol probing.
- `src/server.rs`, `src/client.rs`, `src/audit_log.rs`, `src/master.rs`, `src/control.rs`: Server/Client lifecycle, JSONL audit log with secret redaction, master secret rotation, and Control IPC v2.
- `src/share.rs`, `src/qr.rs`, `src/file_server.rs`, `src/ui_server.rs`, `src/client_ui_server.rs`, `src/client_controller.rs`, `src/pwa_assets.rs`, `src/audit_view.rs`: `p2pgate://` share links, SVG/ANSI QR codes, HTTP Range file server, and local Server/Client PWA endpoints.
- `npm/`: Zero-dependency npm wrapper (`p2pgate-rs`) with SHA-256 verified binary installer.
- `PLAN_AND_SPEC.md`: Technical specification and wire-protocol constants.

## License

Apache-2.0 — see [LICENSE](LICENSE).
