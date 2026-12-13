# p2pgate-rs

Prebuilt binary installer for [`p2pgate-rs`](https://github.com/incognitums/p2pgate-rs) — high-performance Rust port of `p2pgate` with **Native Rust QUIC (`--transport iroh`)** and **HyperDHT sidecar** transports.

## Install

```sh
npm install -g p2pgate-rs
```

Supported platforms:
- Linux `x64` (`p2pgate-rs-linux-x86_64-musl`)
- Linux `arm64` (`p2pgate-rs-linux-aarch64-musl`)
- Windows `x64` (`p2pgate-rs-windows-x86_64.exe`)

The `postinstall` script downloads the matching release binary from GitHub Releases and verifies its SHA-256 checksum against `SHA256SUMS.txt`.

## Usage

```sh
p2pgate-rs --help
p2pgate-rs verify
p2pgate-rs server --transport iroh
```

Use alongside [`p2pbeam`](https://github.com/incognitums/p2pbeam):

```sh
p2pbeam share ./folder --transport iroh
```
