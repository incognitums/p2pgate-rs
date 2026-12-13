# p2pgate-rs

[![npm version](https://img.shields.io/npm/v/p2pgate-rs.svg)](https://www.npmjs.com/package/p2pgate-rs)
[![Socket Badge](https://socket.dev/api/badge/npm/package/p2pgate-rs)](https://socket.dev/npm/package/p2pgate-rs)

Prebuilt binary installer for [`p2pgate-rs`](https://github.com/incognitums/p2pgate-rs) — high-performance Rust port of `p2pgate` with **Native Rust QUIC (`--transport iroh`)** and **HyperDHT sidecar** transports.

## Install

```sh
npm install -g p2pgate-rs
```

Supported platforms:
- Linux `x64` (`p2pgate-rs-linux-x86_64-musl`)
- Linux `arm64` (`p2pgate-rs-linux-aarch64-musl`)
- Windows `x64` (`p2pgate-rs-windows-x86_64.exe`)

Prebuilt platform packages are resolved via `optionalDependencies` (`@incognitums/p2pgate-rs-linux-x64`, `@incognitums/p2pgate-rs-linux-arm64`, `@incognitums/p2pgate-rs-win32-x64`) with **zero `postinstall` scripts** — works even with `npm install --ignore-scripts`.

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
