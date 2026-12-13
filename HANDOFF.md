# p2pgate-rs — Central Agent Handoff & Progress Log

> **อัปเดตล่าสุด:** 2026-12-13 (Branch: `main` — merged `feat/iroh-quic-transport`)
> **ตำแหน่งโปรเจกต์:** `D:\tunnel\p2pgate-rs`
> **โปรเจกต์อ้างอิง (Source of Truth):** `D:\tunnel\p2pgate` (`v1.16.0`)
> **โปรเจกต์ที่เรียกใช้งานปลายทาง:** `D:\tunnel\p2pbeam` (ผ่าน `P2PGATE_BIN` / `--transport iroh`)

---

## 0. คำสั่งเริ่มต้นสำหรับ Agent ตัวถัดไป (Copy-Paste Prompt)

```text
ทำงานต่อในโปรเจกต์ Rust: D:\tunnel\p2pgate-rs (Branch: main, ผ่าน 26/26 integration tests + HyperDHT Sidecar + Native Rust QUIC iroh CLI & p2pbeam WebDAV E2E แล้ว)
1. อ่าน D:\tunnel\p2pgate-rs\HANDOFF.md และ D:\tunnel\p2pgate-rs\PLAN_AND_SPEC.md ก่อน
2. รัน cargo test --release --test iroh_quic_test เพื่อตรวจความพร้อม
3. งานถัดไป: เพิ่มการรองรับ --transport iroh ใน client-console.js / UI ของ p2pbeam หรือทดสอบข้ามเครือข่ายจริงผ่าน iroh relay/P2P
```

---

## 1. สถานะปัจจุบัน (Current Status)

- **เฟสปัจจุบัน:** **ครบ Phase 0–6 + Phase 7 Native Rust QUIC (`iroh`)** และ merge เข้า `main` เรียบร้อยแล้ว (`16c51bf`)
- **คอมไพล์และทดสอบล่าสุด:**
  - Integration tests ผ่านครบ **26/26 tests** (`phase1..6`: 25/25 + `iroh_quic_test`: 1/1 ใน `--release` mode)
  - ทดสอบ CLI `server --transport iroh` และ `client --transport iroh --remote <id> --remote-addr <ip:port> --pin-stdin` บน Windows ผ่าน round-trip (`CLI_IROH_ECHO:HELLO_CLI_IROH_QUIC_2026`)
  - อัปเดต `D:\tunnel\p2pbeam` ให้รองรับ `--transport iroh` ครบทุกคำสั่ง (`test-cli.js` 23/23 passed) และทดสอบ `startQuickShare` + `p2pbeam pair` ดึงไฟล์ `/dav/hello-iroh.txt` ผ่าน QUIC ได้ `HTTP 200` สำเร็จ
  - ทดสอบ P2P ข้ามเครื่อง **Google Colab Linux x86_64 ↔ Windows** ผ่าน HyperDHT สำเร็จ และทดสอบดึงไฟล์ `/dav/hello-rust.txt` ผ่าน `p2pbeam` + `P2PGATE_BIN` ได้ `HTTP 200` สำเร็จ
- **การทดสอบล่าสุด:**
  - `p2pgate-rs.exe --version` → `p2pgate 1.16.0-rs.0.1.0`
  - `p2pgate-rs.exe verify` → **PASS** (`HEADER_BYTES=10, MAX_FRAME=16384, CHANNEL_WINDOW=262144`)
  - `p2pgate-rs.exe bench --mb 256` → **PASS**:
    - Raw TCP Baseline: `0.148 s` (**1,734.1 MB/s**)
    - Rust Mux (1 ch, 16 KB frame): `0.514 s` (**498.3 MB/s**) — เทียบกับ Node.js `p2pgate/src/mux.js` ที่ทำได้ `1.632 s` (**156.9 MB/s**) = **เร็วขึ้น 3.18×**
    - Rust Mux (4 ch parallel): `0.502 s` (**509.7 MB/s**) = **เร็วขึ้น 3.25×**
    - Rust Mux + Zstd (level 1, random bytes): `3.793 s` (**67.5 MB/s**)

---

## 2. รายการไฟล์ที่มีอยู่ใน `D:\tunnel\p2pgate-rs`

| ไฟล์ | สถานะ | รายละเอียด |
| :--- | :--- | :--- |
| `Cargo.toml` | Active | Dependencies: `tokio`, `bytes`, `serde`, `serde_json`, `hkdf`, `hmac`, `sha2`, `hex`, `rand`, `zstd`, `flate2`, `scrypt`, `ed25519-dalek`, `aes-gcm`, `subtle`, `qrcode`, `base64` |
| `src/mux.rs` | Done | 10-byte Big-Endian Mux framing, Credit window 256 KB, `spawn_with_leftover`, Half-close `shutdown_write` / `reset`, `PING/PONG` keepalive (30s) และล้าง stale half-close channel |
| `src/compress.rs` | Done | Zstd/Gzip + Zip-bomb guard + `sample_compressible` (`32 KiB` / `60 ms` / `<= 0.90`) และ `pick_algorithm` |
| `src/dht_bridge.rs` | Done | HyperDHT Sidecar Bridge (`server` current/next slot seeds, `client` current/prev slot pubkeys, `pause`/`resume` duplex pump, Windows `CREATE_NO_WINDOW` `0x08000000`, `build_server_runtime_from_config`) |
| `src/main.rs` | Done | Native CLI รองรับ `--version`, `verify`, `bench`, `server`, `client`, `setup`, `keygen`, `doctor`, `config`, `master`, `hosts`, `audit`, `share-link` |
| `tests/phase6_full_e2e_test.rs` | Done | Full E2E tests (5/5 passing): auto compression & zip-bomb guard, 8-stream `FIN` half-close, `TwoStep` & lockout, live Rust ↔ Node.js handshake/Mux, CLI `server`/`client` process test |
| `PLAN_AND_SPEC.md` | Active | แผนงาน 5 เฟสและสเปกโปรโตคอลฉบับเต็ม |
| `HANDOFF.md` | Active | เอกสารส่งต่องานส่วนกลางฉบับนี้ |

---

## 3. ตารางติดตามการพอร์ต 34 โมดูล (`p2pgate/src/*.js` → `p2pgate-rs/src/*.rs`)

| โมดูลต้นทาง (`p2pgate/src/`) | ปลายทางใน Rust | เฟส | สถานะ | หมายเหตุสำคัญ |
| :--- | :--- | :---: | :---: | :--- |
| `mux.js` | `src/mux.rs` | P0/P2 | ✅ Done | ครบทั้ง `spawn_with_leftover`, `shutdown_write` (`FIN`), `reset`, keepalive `PING/PONG` และ `MUX_BUSY` (`OPEN_ERR`) |
| `crypto-utils.js` | `src/crypto.rs` | P0/P1 | ✅ Done | ครบทั้ง HKDF slot, `scrypt` SCRAM verifier/proof, `classifyCredential`, constant-time compare |
| `compress.js` | `src/compress.rs` | P0/P2 | ✅ Done | ครบทั้ง Zstd/Gzip, Zip-bomb guard, `sample_compressible` (`32 KiB` / `60 ms`) และ `pick_algorithm` |
| `keygen.js` | `src/keygen.rs` | P1 | ✅ Done | Ed25519 keypair + AES-256-GCM encrypted key file v2 (ทดสอบแลกเปลี่ยนกับ Node.js ผ่านแล้ว) |
| `auth.js` | `src/auth.rs` | P1 | ✅ Done | `read_control_line`, `peek_control_line` (เก็บ `leftover`), client/server SCRAM handshake v3 |
| `auth-guard.js` | `src/auth_guard.rs` | P1 | ✅ Done | Rate-limit / lockout 3 ระดับ (15m / 6h / permanent) + JSON state persistence |
| `device-registry.js` | `src/device_registry.rs` | P1 | ✅ Done | Parser ไฟล์ `trusted_devices` (`trusted`, `scram`, `expires=`) + policy evaluator |
| `allowlist.js` | `src/allowlist.rs` | P1 | ✅ Done | IPv4 CIDR matching + DNS all-A-record verification |
| `socks.js` | `src/socks.rs` | P2 | ✅ Done | SOCKS5 CONNECT (no-auth, IPv4 + Domain) + `src/relay.rs` SOCKS5-over-Mux + `FIN` half-close |
| `udp.js` | `src/udp.rs` | P2 | ✅ Done | `[u16 BE len][payload]` max 1200 bytes + stateful decoder |
| `target-probe.js` | `src/target_probe.rs` | P2 | ✅ Done | Async TCP banner/HTTP probe (`ssh`, `http`, `unknown`) |
| `hosts.js` | `src/hosts.rs` | P2 | ✅ Done | Atomic CRUD สำหรับ `~/.p2pgate/hosts.json` |
| `audit-log.js` | `src/audit_log.rs` | P3 | ✅ Done | JSONL audit writer + redaction (`pin|password|secret|token...`) + size rotation |
| `server.js` | `src/server.rs` + `src/dht_bridge.rs` | P3/P6 | ✅ Done | `GateServerRuntime` + Loopback Bridge + HyperDHT Sidecar Bridge |
| `client.js` | `src/client.rs` + `src/dht_bridge.rs` | P3/P6 | ✅ Done | `GateClientConfig` + `establish_authenticated_tunnel` + `spawn_with_leftover` + HyperDHT Client Sidecar |
| `master.js` | `src/master.rs` | P3 | ✅ Done | Master secret rotation, SHA-256 12-char fingerprint, atomic backup |
| `control.js` | `src/control.rs` | P3 | ✅ Done | Control IPC v2 server + constant-time token verification |
| `share.js` | `src/share.rs` | P4 | ✅ Done | `p2pgate://` base64url link encoder/decoder + TTL expiry validation |
| `qr.js` | `src/qr.rs` | P4 | ✅ Done | Terminal UTF-8 half-block QR & crisp SVG QR generator |
| `file-server.js` | `src/file_server.rs` | P4 | ✅ Done | Read-only HTTP file server, HTTP Range (`206`), path-traversal guard |
| `ui-http.js` | `src/ui_http.rs` | P4 | ✅ Done | HTTP/1.1 parser/writer, constant-time Bearer token auth |
| `ui-server.js` | `src/ui_server.rs` | P4 | ✅ Done | Local Server Console Web UI + CSRF `X-P2PGate-UI` guard |
| `client-ui-server.js` | `src/client_ui_server.rs` | P4 | ✅ Done | Client PWA Web UI (`/api/connect`, `/api/disconnect`, `/api/reconnect`) |
| `client-controller.js` | `src/client_controller.rs` | P4 | ✅ Done | Client UI tunnel state controller + background target probe |
| `pwa-assets.js` | `src/pwa_assets.rs` | P4 | ✅ Done | Pure-Rust RGBA PNG 192/512 generator, SVG icon, manifest & Service Worker |
| `audit-view.js` | `src/audit_view.rs` | P4 | ✅ Done | Trailing JSONL audit reader + `failures_only` filter |
| `config-loader.js` + `config-tools.js` | `src/config_loader.rs` | P5 | ✅ Done | Load/validate `config.json`, atomic save, secret redaction & summary |
| `i18n.js` | `src/i18n.rs` | P5 | ✅ Done | Bilingual EN / TH detection & translation helper |
| `iroh` QUIC P2P | `src/iroh_transport.rs` | P7 | ✅ Done | Native Rust QUIC (`p2pgate/quic/1`), `QuicBiStream`, SCRAM auth + `MuxCarrier`, CLI `--transport iroh` |
| `setup-wizard.js` + `quickstart.js` | `src/quickstart.rs` | P5 | ✅ Done | One-shot server/client password config generator + `quickstart.txt` |
| `doctor.js` | `src/doctor.rs` | P5 | ✅ Done | Environment, key, port, and AuthGuard diagnostics (`--json` supported) |
| `cli.js` | `src/main.rs` | P5/P6 | ✅ Done | Native CLI (`--version`, `server`, `client`, `setup`, `keygen`, `doctor`, `config`, `master`, `hosts`, `audit`, `share-link`, `verify`, `bench`) |
| `self-test.js` | `tests/phase1..6_*.rs` | P1–P6 | ✅ Done | 25/25 integration & cross-language tests passing via `cargo test --release` |

---

## 4. ข้อควรระวังทางวิศวกรรม (Engineering Guardrails สำหรับ Agent)

1. **ห้ามทำ Byte หล่นหลัง Auth Handshake:** ใน `readControlLine` และ `peekControlLine` ต้องคืน `leftover: Bytes` และส่งต่อเข้า `MuxCarrier::spawn_with_leftover` เสมอ (รวมถึงฝั่ง Node.js `p2pgate/src/auth.js` ที่เรียก `stream.pause()` หลังอ่านบรรทัด ต้องเรียก `stream.resume()` ก่อนอ่านบรรทัดถัดไปหรือส่งต่อให้ `MuxCarrier`)
2. **ลำดับการตรวจ Credential (`classifyCredential`):** ต้องเช็ก `len >= 12` (โหมด `pwd`) **ก่อน** เช็ก `5+5` มีขีดคั่น (โหมด `pin`) เสมอ เพื่อไม่ให้รหัสผ่าน 12+ ตัวอักษรที่มีขีดกลางถูกแปลงเป็นตัวพิมพ์ใหญ่
3. **HyperDHT Compatibility:** ห้ามแก้รูปแบบ Seed ของ `derive_slot_seed` (`HKDF-SHA256` + `p2pgate-v1-rolling-slot` + `slot:<u64>`) เพราะต้องได้ Ed25519 Public Key ตัวเดียวกับ `HyperDHT.keyPair(seed)` เป๊ะๆ และบน Windows ต้องตั้ง `.creation_flags(0x08000000)` (`CREATE_NO_WINDOW`) ให้โปรเซสลูกของ sidecar เมื่อเรียกแบบ detached
4. **อัปเดตเอกสารนี้ทุกครั้ง:** เมื่อจบแต่ละงาน ให้บันทึกผล Benchmark / Test และอัปเดตสถานะในตารางข้อ 3 ทันที

---

## 5. บันทึกความคืบหน้า (Work Log)

### 2026-12-13 — Session 1 (Initialization & Phase 0 Benchmark)
- สร้างโปรเจกต์ `D:\tunnel\p2pgate-rs` แยกจาก `D:\tunnel\p2pgate`
- พอร์ต `src/mux.rs`, `src/crypto.rs`, `src/compress.rs` และ `src/main.rs` (`verify`, `bench`)
- ผลทดสอบ 256 MB Loopback: Rust Mux เร็วกว่า Node.js Mux **3.18×** (498.3 MB/s vs 156.9 MB/s)
- จัดทำ `PLAN_AND_SPEC.md` และ `HANDOFF.md` ส่วนกลางสำหรับส่งต่อให้ Agent ถัดไป

### 2026-12-13 — Session 2 (Phase 1 & Phase 2 Implementation + Cross-Language Tests)
- พอร์ตโมดูล Phase 1 ครบชุด: `src/crypto.rs`, `src/keygen.rs`, `src/auth.rs`, `src/auth_guard.rs`, `src/device_registry.rs`, `src/allowlist.rs` และแยกโครงสร้าง `src/lib.rs`
- พอร์ตโมดูล Phase 2 ครบชุด: `src/socks.rs`, `src/udp.rs`, `src/hosts.rs`, `src/target_probe.rs` และ `src/relay.rs` (bidirectional TCP/Mux pump + SOCKS5-over-Mux)
- รัน `cargo test --release` ผ่านครบทั้งหมด **9/9 tests** รวมถึง Cross-Language Test แลกเปลี่ยนไฟล์กุญแจเข้ารหัส v2 และตรวจ SCRAM-SHA-256 ร่วมกับ `D:\tunnel\p2pgate` (Node.js) จริง

### 2026-12-13 — Session 3 (Phase 3 Server/Client Lifecycle, Audit Log, Master & Control IPC)
- พอร์ตโมดูล Phase 3 ครบชุด: `src/audit_log.rs`, `src/master.rs`, `src/control.rs`, `src/server.rs` และ `src/client.rs`
- เพิ่ม `meta: OpenRequest` บน `MuxChannel` ใน `src/mux.rs` เพื่อรองรับ Multi-target routing (`webdav`, `ssh`, `socks:<host>:<port>`) บน MuxCarrier เดียวกัน
- รัน `cargo test --release` ผ่านครบทั้งหมด **13/13 tests** (`tests/phase3_lifecycle_test.rs` 4/4 tests: Audit redaction/rotation, Master rotation, Control IPC v2, End-to-End Client ↔ Server SCRAM + Mux + SOCKS5)

### 2026-12-13 — Session 4 (Phase 4 Web/PWA/Share/QR & Phase 5 CLI/Config/Doctor Completion)
- พอร์ตโมดูล Phase 4 ครบชุด: `src/share.rs`, `src/qr.rs`, `src/file_server.rs`, `src/audit_view.rs`, `src/ui_http.rs`, `src/pwa_assets.rs`, `src/ui_server.rs`, `src/client_controller.rs`, `src/client_ui_server.rs`
- พอร์ตโมดูล Phase 5 ครบชุด: `src/config_loader.rs`, `src/i18n.rs`, `src/quickstart.rs`, `src/doctor.rs` และรวมคำสั่ง CLI ครบชุดใน `src/main.rs`
- รัน `cargo test --release` ผ่านครบทั้งหมด **20/20 integration tests** และ `p2pgate-rs.exe verify` **PASS**
- ทดสอบเปรียบเทียบความเร็ว Head-to-Head กับ `D:\tunnel\p2pgate` (Node.js) บนเครื่องจริง:
  - **CLI Cold Start (`--help` เฉลี่ย 10 รอบ):** Rust `22.45 ms` vs Node.js `357.05 ms` (**เร็วขึ้น ~15.9×**)
  - **Setup + SCRAM-SHA-256 (`scrypt` N=16384):** Rust `112.53 ms` vs Node.js `404.72 ms` (**เร็วขึ้น ~3.6×**)
  - **Mux Throughput (256 MB, 16 KB frame, 256 KB window):** Rust `536.3 MB/s` (1 ch) / `539.7 MB/s` (4 ch) vs Node.js `123.4 MB/s` (**เร็วขึ้น ~4.3×**)
  - **Peak RAM (RSS) ระหว่างโอน 256 MB:** Rust `6.9 MB` vs Node.js `74.5 MB` (**ประหยัด RAM ~10.8×**, ขนาดไฟล์ไบนารีเดี่ยว `1.99 MB`)

### 2026-12-13 — Session 5 (Phase 6 Full E2E, HyperDHT Sidecar Bridge, Colab Linux P2P & p2pbeam WebDAV)
- แตก Branch `feat/full-test-and-bridge` และเก็บตก `src/mux.rs` (`FIN` half-close, `reset`, `PING/PONG` keepalive, `spawn_with_leftover`) และ `src/compress.rs` (`sample_compressible` 32 KiB, `pick_algorithm`)
- เพิ่ม `src/dht_bridge.rs` (HyperDHT Sidecar Bridge + Windows `CREATE_NO_WINDOW`) และคำสั่ง CLI `--version`, `server`, `client` ใน `src/main.rs`
- เพิ่มชุดทดสอบ `tests/phase6_full_e2e_test.rs` — ผ่าน **5/5 tests** (`25/25` รวมทั้งโปรเจกต์)
- ทดสอบ P2P ข้ามเครือข่ายจริงผ่าน HyperDHT ระหว่าง **Google Colab Linux x86_64 (Server) ↔ Windows (Client)** สำเร็จ (round-trip echo ผ่าน NAT สำเร็จ) และปิด Colab session เรียบร้อย
- ทดสอบเชื่อมกับ `p2pbeam` (`P2PGATE_BIN=p2pgate-rs.exe`) บนโฟลเดอร์ `stateDir` และพอร์ตแยก (`19894` / `19895`) ดึงไฟล์ `/dav/hello-rust.txt` ได้ `HTTP 200` สำเร็จ

### 2026-12-13 — Session 6 (Native Rust QUIC P2P Transport with `iroh` on `feat/iroh-quic-transport`)
- เพิ่ม dependency `iroh = "1"` ใน `Cargo.toml` และสร้าง `src/iroh_transport.rs` (ALPN `p2pgate/quic/1`, rolling slot `SecretKey` / `EndpointId`, `QuicBiStream` implements `AsyncRead`/`AsyncWrite`, `accept_authenticated_mux_session`, `connect_authenticated_mux_carrier`, `spawn_runtime_accept_loop`)
- เพิ่ม `start_client_tunnel_with_carrier` ใน `src/client.rs` และเชื่อม `--transport iroh` / `P2PGATE_TRANSPORT=iroh` ในคำสั่ง CLI `server` และ `client` ของ `src/main.rs` (ลบ unused import ออกเรียบร้อย)
- เพิ่มการรองรับ direct socket address (`endpoint_addr_with_socket`, `bound_socket_addr_str` ใน `src/iroh_transport.rs` และฟิลด์ `irohDirectAddr` + แฟล็ก `--remote-addr` / `--addr` ใน `src/main.rs`)
- เพิ่ม integration test `tests/iroh_quic_test.rs` (**1/1 passed**), `cargo test --test phase6_full_e2e_test` (**5/5 passed**), และทดสอบรันโปรเซส CLI `server --transport iroh` + `client --transport iroh --remote <id> --remote-addr <ip:port> --pin-stdin` จนได้ round-trip `CLI_IROH_ECHO:HELLO_CLI_IROH_QUIC_2026` สำเร็จ

### 2026-12-13 — Session 7 (Merge `feat/iroh-quic-transport` to `main` & `p2pbeam` `--transport iroh` Integration)
- รัน `cargo test --release --test iroh_quic_test` (**1/1 passed**) และ `cargo test --release --test phase6_full_e2e_test` (**5/5 passed**) แล้ว merge `feat/iroh-quic-transport` เข้า `main` แบบ fast-forward (`16c51bf`)
- อัปเดต `D:\tunnel\p2pbeam` (`lib/p2pgate-bridge.js`, `lib/pairing.js`, `lib/share.js`, `console-server.js`, `cli.js`, `test-cli.js`) ให้รองรับ `--transport iroh`, `--remote`, `--remote-addr` และ `httpHealth` ที่รองรับ `/` และ `/dav/`
- ยืนยัน `node test-cli.js` (**23/23 checks passed**) และทดสอบ end-to-end `startQuickShare` + `p2pbeam pair` ดาวน์โหลด `/dav/hello-iroh.txt` ผ่าน `p2pgate-rs.exe` (`--transport iroh`) ได้ `HTTP 200` สำเร็จ
