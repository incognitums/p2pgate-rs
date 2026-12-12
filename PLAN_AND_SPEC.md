# p2pgate-rs — Migration Plan & Technical Specification

> **สถานะเอกสาร:** Baseline v0.1.0 (อัปเดตล่าสุด: 2026-12-13)
> **โปรเจกต์ต้นทาง:** `D:\tunnel\p2pgate` (`p2pgate` v1.16.0, Apache-2.0)
> **โปรเจกต์ปลายทาง:** `D:\tunnel\p2pgate-rs`
> **ผู้รับผิดชอบ:** incognitums & AI Agents

---

## 1. เป้าหมายและขอบเขต (Objectives & Architecture)

พอร์ต `p2pgate` (v1.16.0) จาก Node.js เป็น Native Rust Binary (`p2pgate-rs`) เพื่อเพิ่ม Throughput ลดการใช้ RAM และได้ไฟล์ Executable เดี่ยวที่รันข้ามแพลตฟอร์มได้ (Windows `.exe`, Linux `musl`, Android/Termux `aarch64`) โดย **รักษาความเข้ากันได้ระดับโปรโตคอล (Wire-Protocol Compatibility)** กับ `p2pgate` v1.16.0 และ `p2pbeam`

### สถาปัตยกรรม 2 ชั้น (Transport vs Data Plane)
1. **Data Plane & Control Plane (Rust 100%):**
   - เข้ารหัส/ถอดรหัสเฟรม Mux 10 ไบต์, Sliding-window Flow Control 256 KB
   - SCRAM-SHA-256 Mutual Authentication (`AUTH_VERSION = 3`), Ed25519 Keypair, Device Registry & CIDR Allowlist
   - Zstd / Gzip Stream Compression + Zip-bomb Guard
   - TCP Port Forwarding, SOCKS5 Proxy, UDP-over-Mux, Temporary Share (`p2pgate://`), Local Web Console & Client PWA
2. **P2P Rendezvous Layer (`HyperDHT` Bridge → Native Rust P2P):**
   - **ระยะเปลี่ยนผ่าน (Phase 1–3):** เชื่อมต่อกับ `HyperDHT` (`hyperdht@6.36.0`) ผ่าน Local Loopback / Node Sidecar Bridge เพื่อรักษาความเข้ากันได้กับ Peer เดิม (`p2pbeam` และ `p2pgate` v1.x)
   - **ระยะสมบูรณ์ (Phase 5+):** เพิ่ม Native Rust QUIC P2P Transport (เช่น `iroh`) สำหรับโหมดไร้ Node.js 100%

---

## 2. ข้อกำหนดทางเทคนิค (Wire-Protocol Specification)

ทุกโมดูลใน `p2pgate-rs` **ต้อง** ตรงกับค่าคงที่และรูปแบบข้อมูลของ `D:\tunnel\p2pgate\src\*` ดังนี้:

### 2.1 Cryptography & Key Management (`src/crypto.rs`, `src/keygen.rs`)
- **Master Secret:** 32 random bytes เข้ารหัสเป็น 64 lowercase hex characters (`^[0-9a-f]{64}$`), ต้องมี byte ไม่ซ้ำกันอย่างน้อย 8 ค่า
- **Rolling Slot Derivation:**
  - `SLOT_MS = 3_600_000` (1 ชั่วโมง UTC: `slot = floor(timestamp_ms / 3_600_000)`)
  - `HKDF-SHA256`: `salt = b"p2pgate-v1-rolling-slot"`, `ikm = hex_decode(masterSecret)`, `info = format!("slot:{}", slot)`, `len = 32`
  - Seed 32 ไบต์นี้ใช้สร้าง Ed25519 Keypair สำหรับ HyperDHT
- **Credential Classification (`classifyCredential`):**
  1. `trimmed.len() >= 12` → โหมด `pwd` (รักษาตัวพิมพ์เล็ก-ใหญ่ตรงตามจริง, **ต้องตรวจเงื่อนไขนี้ก่อนเสมอ**)
  2. `trimmed.len() == 10` → โหมด `pin` (แปลงเป็นตัวพิมพ์ใหญ่ทั้งหมด)
  3. `trimmed.len() == 11` และตรงรูปแบบ `^[A-Za-z0-9]{5}-[A-Za-z0-9]{5}$` → โหมด `pin` (ตัด `-` ออกแล้วแปลงเป็นตัวพิมพ์ใหญ่)
  - Session PIN Alphabet: `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` (32 ตัวอักษร ตัด `0, 1, I, O`)
- **SCRAM-SHA-256 Parameters:**
  - KDF: `scrypt(N = 16384, r = 8, p = 1, dkLen = 32)`
  - `clientKey = HMAC-SHA256(saltedPassword, b"p2pgate-client")`
  - `storedKey = SHA256(clientKey)`
  - `serverKey = HMAC-SHA256(saltedPassword, b"p2pgate-server")`
  - `authMessage = "{serverNonceHex}:{clientNonceHex}:{clientPublicKeyHex}"`
  - `clientSignature = HMAC-SHA256(storedKey, authMessage)`
  - `clientProof = clientKey XOR clientSignature`
  - `serverSignature = HMAC-SHA256(serverKey, authMessage)`
- **Client Key File (`~/.p2pgate/client-key.json`):**
  - รองรับทั้งแบบ Plaintext JSON (`publicKey`, `secretKey` หรือ `seed`) และแบบ Encrypted v2 (`version: 2, encrypted: true, kdf: "scrypt", cipher: "aes-256-gcm", kdfParams: { saltHex }, ivHex, tagHex, ciphertextHex`)

### 2.2 Auth Control Protocol (`src/auth.rs`)
- **Constants:** `AUTH_VERSION = 3`, `AUTH_TIMEOUT_MS = 10_000`, `MAX_CONTROL_BYTES = 4096`, `DEFAULT_MUX_PEEK_MS = 200`, `MAX_MUX_UPGRADE_BYTES = 512`
- **Framing:** Newline-delimited JSON (`UTF-8` + `\n`), **ต้อง** เก็บ `leftover` bytes หลัง `\n` แรกไว้ส่งต่อให้ Mux หรือ Raw TCP Pipeline เสมอ (ห้ามทำ byte หล่น)
- **Statuses:** `DECLINED`, `FASTPATH_READY`, `CHALLENGE_REQUIRED`, `READY`
- **Device Registry (`trusted_devices`):**
  - Verification Modes: `hybrid` (default), `key-only`, `two-step`
  - Profiles: `trusted` (ต้องระบุ `expires=<ISO-8601>` หรือ `--permanent`), `scram`
- **SOCKS5 Allowlist (`allowlist.js`):**
  - รูปแบบ: `ip:port`, `cidr:*`, `cidr:port` (IPv4 เท่านั้นใน config; หาก client ส่ง domain มา ให้ server resolve DNS IPv4 ทั้งหมดและตรวจว่า **ทุก IP** ผ่าน allowlist)

### 2.3 Multiplexer Wire Format (`src/mux.rs`)
- **Constants:** `MUX_VERSION = 1`, `DEFAULT_MAX_CHANNELS = 128`, `MAX_CARRIERS = 64`, `MAX_TOTAL_CHANNELS = 512`, `MAX_FRAME = 16 * 1024`, `HEADER_BYTES = 10`, `CHANNEL_WINDOW = 256 * 1024`, `MAX_QUEUED = 64 * 1024`, `MAX_CHANNEL_QUEUE = 1024 * 1024`
- **10-Byte Header (Big-Endian):**
  - Byte `0`: `type` (`1=OPEN`, `2=OPEN_OK`, `3=OPEN_ERR`, `4=DATA`, `5=WINDOW`, `6=CLOSE`, `7=RESET`, `8=PING`, `9=PONG`)
  - Byte `1`: `flags` (`0x01=FIN`, `0x02=RESET`)
  - Bytes `2..6`: `channel_id` (`u32 BE`)
  - Bytes `6..10`: `payload_length` (`u32 BE`, ห้ามเกิน `16384`)
- **Flow Control:** แต่ละแชนเนลเริ่มด้วยเครดิต `262,144` ไบต์ เมื่อฝั่งรับอ่าน `DATA` ยาว `N` ไบต์ จะส่งเฟรม `WINDOW` (`payload = u32 BE(N)`) กลับเพื่อเติมเครดิต

### 2.4 Compression & UDP Framing (`src/compress.rs`, `src/udp.rs`)
- **Compression:** รองรับ `zstd` และ `gzip` (opt-in ทั้งสองฝั่ง), โหมด `auto` สุ่มตรวจ `32 KiB / 60 ms` (อัตราส่วน `<= 0.9`), ป้องกัน Zip-bomb ที่ `maxOutputBytes = 4 GiB` และ `maxRatio = 1000x` (เมื่อ input >= `256 KiB`)
- **UDP-over-Stream (`udp.js`):** `[length: u16 BE][datagram payload]` โดย `MAX_DATAGRAM = 1200` ไบต์ (ห้ามส่ง datagram ว่างหรือเกิน 1200 ไบต์)

### 2.5 Temporary Share Link (`src/share.rs`)
- รูปแบบ: `p2pgate://<base64url(JSON)>`
- JSON fields: `{ "v": 1, "s": "<64-hex-secret>", "p": "<password>", "t": "<target>", "port": <u16>, "e": <expiresAtMs> }`

---

## 3. แผนงานแบ่ง 5 เฟส (5-Phase Execution Roadmap)

### Phase 0: Data-Plane & Benchmark Prototype — **[COMPLETED]**
- [x] สร้างโปรเจกต์แยก `D:\tunnel\p2pgate-rs`
- [x] พอร์ต Mux framing 10 ไบต์ + Flow Control (`src/mux.rs`)
- [x] พอร์ต HKDF-SHA256 rolling slot (`src/crypto.rs`) และ Zstd/Gzip + Zip-bomb guard (`src/compress.rs`)
- [x] ทดสอบ Benchmark 256 MB Loopback: Rust Mux ทำได้ **498.3 MB/s** (1 ch) และ **509.7 MB/s** (4 ch) เร็วกว่า Node.js Mux (**156.9 MB/s**) **~3.2 เท่า**

### Phase 1: Crypto, Keygen, Auth Handshake & Cross-Test — **[COMPLETED]**
- [x] เพิ่ม `scrypt`, `ed25519-dalek`, `aes-gcm`, `subtle` ใน `Cargo.toml`
- [x] พอร์ต `deriveScramVerifier`, `verifyScramProof`, `computeServerSignature`, `classifyCredential` ใน `src/crypto.rs`
- [x] พอร์ต `src/keygen.rs` (อ่าน/สร้าง/เข้ารหัส `client-key.json` v2 ตรงกับ `p2pgate/src/keygen.js`)
- [x] พอร์ต `src/auth.rs`, `src/auth_guard.rs`, `src/device_registry.rs`, `src/allowlist.rs`
- [x] **Gate Test:** `tests/phase1_cross_test.rs` ทดสอบข้ามภาษาระหว่าง Rust ↔ Node.js `p2pgate` ผ่านครบ 5/5 tests

### Phase 2: Proxy Engines (TCP Forwarder, SOCKS5, UDP-over-Mux, Hosts) — **[COMPLETED]**
- [x] พอร์ต `src/socks.rs` (SOCKS5 CONNECT IPv4/Domain + DNS Allowlist validation)
- [x] พอร์ต `src/udp.rs` (16-bit framed datagram relay ผ่าน Mux channel)
- [x] พอร์ต `src/hosts.rs` และ `src/target_probe.rs` (Multi-target routing + health probe)
- [x] เชื่อม `MuxCarrier` เข้ากับ TCP Socket Forwarding จริงใน `src/relay.rs`
- [x] **Gate Test:** `tests/phase2_proxy_test.rs` ทดสอบ SOCKS5-over-Mux end-to-end, UDP framing, Hosts CRUD และ Target Probe ผ่านครบ 4/4 tests

### Phase 3: Server/Client Lifecycle, Audit Log & P2P Bridge — **[COMPLETED]**
- [x] พอร์ต `src/audit_log.rs` (JSONL log + sensitive-key redaction + auto-rotation ตาม `maxBytes`)
- [x] พอร์ต `src/server.js` → `src/server.rs` และ `src/client.js` → `src/client.rs`
- [x] พอร์ต `src/master.rs` และ `src/control.rs` (Local IPC control v2 + token)
- [x] เพิ่ม Loopback Bridge Server/Client ใน `src/server.rs` & `src/client.rs` พร้อม Multi-target routing + SOCKS5-over-Mux
- [x] **Gate Test:** `tests/phase3_lifecycle_test.rs` ทดสอบครบทั้ง 4/4 tests ผ่าน

### Phase 4: Web Console, Client PWA, File Share & QR — **[COMPLETED]**
- [x] พอร์ต `src/share.rs` (`p2pgate://` link encoder/decoder + TTL expiry validation)
- [x] พอร์ต `src/qr.rs` (UTF-8 half-block ANSI QR & crisp SVG QR generator)
- [x] พอร์ต `src/file_server.rs`, `src/ui_http.rs`, `src/ui_server.rs`, `src/client_ui_server.rs`, `src/client_controller.rs`, `src/pwa_assets.rs`, `src/audit_view.rs`
- [x] ฝัง Static Web/PWA Assets และตัวสร้างไอคอน PNG 192×192 / 512×512 ลงในไบนารีโดยตรง
- [x] **Gate Test:** `tests/phase4_web_share_test.rs` ทดสอบครบทั้ง 5/5 tests ผ่าน

### Phase 5: CLI, Setup Wizard, Doctor & Cross-Platform Release — **[COMPLETED]**
- [x] พอร์ต `src/config_loader.rs` (รวม `redact_config_json` และ `summarize_config`) และ `src/i18n.rs` (EN/TH)
- [x] พอร์ต `src/quickstart.rs` และ `src/doctor.rs`
- [x] พอร์ต CLI ครบชุดใน `src/main.rs` (`setup`, `keygen`, `doctor`, `config validate|show`, `master show|reset`, `hosts list|remove`, `audit`, `share-link`, `verify`, `bench`)
- [x] พอร์ตชุดทดสอบเป็น Integration Tests ครบทั้ง 5 ไฟล์ (`tests/phase1..5_*.rs`) ผ่าน **20/20 tests**

