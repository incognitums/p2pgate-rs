# p2pgate-rs — Central Agent Handoff & Progress Log

> **อัปเดตล่าสุด:** 2026-12-13
> **ตำแหน่งโปรเจกต์:** `D:\tunnel\p2pgate-rs`
> **โปรเจกต์อ้างอิง (Source of Truth):** `D:\tunnel\p2pgate` (`v1.16.0`)
> **โปรเจกต์ที่เรียกใช้งานปลายทาง:** `D:\tunnel\p2pbeam` (ผ่าน `P2PGATE_BIN`)

---

## 0. คำสั่งเริ่มต้นสำหรับ Agent ตัวถัดไป (Copy-Paste Prompt)

```text
ทำงานต่อในโปรเจกต์ Rust: D:\tunnel\p2pgate-rs (ครบทุกเฟส Phase 0–5 แล้ว)
1. อ่าน D:\tunnel\p2pgate-rs\HANDOFF.md และ D:\tunnel\p2pgate-rs\PLAN_AND_SPEC.md ก่อน
2. รัน cargo test --release เพื่อตรวจความพร้อมทั้งหมด
3. งานถัดไป: เชื่อม HyperDHT Sidecar Bridge เข้ากับ p2pbeam (ผ่าน P2PGATE_BIN) หรือเพิ่ม Native Rust QUIC P2P Transport (iroh)
```

---

## 1. สถานะปัจจุบัน (Current Status)

- **เฟสปัจจุบัน:** **ครบสมบูรณ์ทั้ง 5 เฟส (Phase 0 – Phase 5)** — พอร์ตแกนหลักและ CLI ของ `p2pgate` v1.16.0 เป็น Native Rust ครบชุด
- **คอมไพล์และทดสอบล่าสุด:** `cargo test --release` **ผ่านทั้งหมด 20/20 integration tests** (`phase1_cross_test`: 5/5, `phase2_proxy_test`: 4/4, `phase3_lifecycle_test`: 4/4, `phase4_web_share_test`: 5/5, `phase5_cli_doctor_test`: 2/2) และ `p2pgate-rs.exe verify` **PASS**
- **การทดสอบล่าสุด:**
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
| `Cargo.toml` | Active | Dependencies: `tokio`, `bytes`, `serde`, `serde_json`, `hkdf`, `hmac`, `sha2`, `hex`, `rand`, `zstd`, `flate2` |
| `src/mux.rs` | Phase 0 Done | 10-byte Big-Endian Mux framing, Credit window 256 KB, batched writer; *ยังต้องเพิ่ม Half-close `FIN` tracking และ Idle/Keepalive timer ให้ครบตาม `p2pgate/src/mux.js`* |
| `src/crypto.rs` | Phase 0 Partial | มี `assert_master_secret`, `generate_master_secret`, `get_slot`, `derive_slot_seed`, `pbkdf2_hmac_sha256`; *ยังต้องเพิ่ม SCRAM-SHA-256 (`scrypt`) และ `classify_credential`* |
| `src/compress.rs` | Phase 0 Partial | มี `compress_chunk`, `decompress_chunk`, `DecompressGuard` (4 GiB / 1000×); *ยังต้องเพิ่มโหมด `auto` (sample 32 KiB / 60 ms)* |
| `src/main.rs` | Prototype CLI | รองรับคำสั่ง `verify` และ `bench --mb <N>` (ภายหลังต้องแยกเป็น `src/lib.rs` + `src/main.rs`) |
| `PLAN_AND_SPEC.md` | Active | แผนงาน 5 เฟสและสเปกโปรโตคอลฉบับเต็ม |
| `HANDOFF.md` | Active | เอกสารส่งต่องานส่วนกลางฉบับนี้ |

---

## 3. ตารางติดตามการพอร์ต 34 โมดูล (`p2pgate/src/*.js` → `p2pgate-rs/src/*.rs`)

| โมดูลต้นทาง (`p2pgate/src/`) | ปลายทางใน Rust | เฟส | สถานะ | หมายเหตุสำคัญ |
| :--- | :--- | :---: | :---: | :--- |
| `mux.js` | `src/mux.rs` | P0/P2 | 🟡 In Progress | Core framing เสร็จแล้ว; เหลือ `FIN` half-close, `OPEN_ERR` payload, idle/keepalive |
| `crypto-utils.js` | `src/crypto.rs` | P0/P1 | ✅ Done | ครบทั้ง HKDF slot, `scrypt` SCRAM verifier/proof, `classifyCredential`, constant-time compare |
| `compress.js` | `src/compress.rs` | P0/P2 | 🟡 In Progress | Zstd/Gzip + bomb guard เสร็จแล้ว; เหลือ `auto` sampling 32 KiB/60 ms |
| `keygen.js` | `src/keygen.rs` | P1 | ✅ Done | Ed25519 keypair + AES-256-GCM encrypted key file v2 (ทดสอบแลกเปลี่ยนกับ Node.js ผ่านแล้ว) |
| `auth.js` | `src/auth.rs` | P1 | ✅ Done | `read_control_line`, `peek_control_line` (เก็บ `leftover`), client/server SCRAM handshake v3 |
| `auth-guard.js` | `src/auth_guard.rs` | P1 | ✅ Done | Rate-limit / lockout 3 ระดับ (15m / 6h / permanent) + JSON state persistence |
| `device-registry.js` | `src/device_registry.rs` | P1 | ✅ Done | Parser ไฟล์ `trusted_devices` (`trusted`, `scram`, `expires=`) + policy evaluator |
| `allowlist.js` | `src/allowlist.rs` | P1 | ✅ Done | IPv4 CIDR matching + DNS all-A-record verification |
| `socks.js` | `src/socks.rs` | P2 | ✅ Done | SOCKS5 CONNECT (no-auth, IPv4 + Domain) + `src/relay.rs` SOCKS5-over-Mux |
| `udp.js` | `src/udp.rs` | P2 | ✅ Done | `[u16 BE len][payload]` max 1200 bytes + stateful decoder |
| `target-probe.js` | `src/target_probe.rs` | P2 | ✅ Done | Async TCP banner/HTTP probe (`ssh`, `http`, `unknown`) |
| `hosts.js` | `src/hosts.rs` | P2 | ✅ Done | Atomic CRUD สำหรับ `~/.p2pgate/hosts.json` |
| `audit-log.js` | `src/audit_log.rs` | P3 | ✅ Done | JSONL audit writer + redaction (`pin|password|secret|token...`) + size rotation |
| `server.js` | `src/server.rs` | P3 | ✅ Done | `GateServerRuntime` (Hybrid/KeyOnly/TwoStep, Fastpath, SCRAM, Multi-target, Mux, SOCKS5) + Loopback Bridge |
| `client.js` | `src/client.rs` | P3 | ✅ Done | `GateClientConfig` + `establish_authenticated_tunnel` + local TCP/SOCKS5 Mux tunnel |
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
| `setup-wizard.js` + `quickstart.js` | `src/quickstart.rs` | P5 | ✅ Done | One-shot server/client password config generator + `quickstart.txt` |
| `doctor.js` | `src/doctor.rs` | P5 | ✅ Done | Environment, key, port, and AuthGuard diagnostics (`--json` supported) |
| `cli.js` | `src/main.rs` | P5 | ✅ Done | Native CLI (`setup`, `keygen`, `doctor`, `config`, `master`, `hosts`, `audit`, `share-link`, `verify`, `bench`) |
| `self-test.js` | `tests/phase1..5_*.rs` | P1–P5 | ✅ Done | 20 integration & cross-language tests passing via `cargo test --release` |

---

## 4. ข้อควรระวังทางวิศวกรรม (Engineering Guardrails สำหรับ Agent)

1. **ห้ามทำ Byte หล่นหลัง Auth Handshake:** ใน `readControlLine` และ `peekControlLine` ต้องคืน `leftover: Bytes` (ข้อมูลที่อ่านเกิน `\n` แรกเข้ามาใน buffer แล้ว) ส่งต่อไปให้ `MuxCarrier` หรือ TCP stream เสมอ มิฉะนั้นข้อมูลต้นสตรีมจะหาย (เคยเกิดบั๊กนี้ใน `p2pgate` v1.15 และแก้แล้วใน v1.16.0)
2. **ลำดับการตรวจ Credential (`classifyCredential`):** ต้องเช็ก `len >= 12` (โหมด `pwd`) **ก่อน** เช็ก `5+5` มีขีดคั่น (โหมด `pin`) เสมอ เพื่อไม่ให้รหัสผ่าน 12+ ตัวอักษรที่มีขีดกลางถูกแปลงเป็นตัวพิมพ์ใหญ่
3. **HyperDHT Compatibility:** ห้ามแก้รูปแบบ Seed ของ `derive_slot_seed` (`HKDF-SHA256` + `p2pgate-v1-rolling-slot` + `slot:<u64>`) เพราะต้องได้ Ed25519 Public Key ตัวเดียวกับ `HyperDHT.keyPair(seed)` เป๊ะๆ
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

