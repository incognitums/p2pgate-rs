use crate::config_loader::GateConfigFile;
use crate::crypto::{derive_slot_seed, get_slot};
use crate::keygen::GateKeyPair;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

const DHT_SIDECAR_JS: &str = r#"
'use strict';
const net = require('node:net');
const path = require('node:path');

function loadHyperDHT() {
  const candidates = [
    process.env.HYPERDHT_MODULE,
    path.resolve(process.cwd(), 'node_modules', 'hyperdht'),
    path.resolve(process.cwd(), '..', 'p2pgate', 'node_modules', 'hyperdht'),
    path.resolve(process.cwd(), '..', 'p2pbeam', 'node_modules', 'hyperdht'),
    'D:/tunnel/p2pgate/node_modules/hyperdht',
    'D:/tunnel/p2pbeam/node_modules/hyperdht',
    'hyperdht'
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      return require(c);
    } catch {}
  }
  throw new Error('Cannot locate hyperdht module (set HYPERDHT_MODULE or install hyperdht)');
}

const HyperDHT = loadHyperDHT();
const mode = process.argv[2];

function pumpDuplex(a, b) {
  a.on('error', () => { if (!b.destroyed) b.destroy(); });
  b.on('error', () => { if (!a.destroyed) a.destroy(); });
  a.pipe(b);
  b.pipe(a);
  if (typeof a.resume === 'function') a.resume();
  if (typeof b.resume === 'function') b.resume();
}

async function runServer() {
  const bridgePort = Number(process.argv[3]);
  const seeds = process.argv.slice(4).filter(Boolean);
  const dht = new HyperDHT();
  const servers = [];

  for (const seedHex of seeds) {
    const kp = HyperDHT.keyPair(Buffer.from(seedHex, 'hex'));
    const srv = dht.createServer((conn) => {
      if (typeof conn.pause === 'function') conn.pause();
      const remoteHex = Buffer.from(conn.remotePublicKey).toString('hex');
      const local = net.connect({ host: '127.0.0.1', port: bridgePort }, () => {
        local.setNoDelay(true);
        local.write(remoteHex + '\n');
        pumpDuplex(conn, local);
      });
      local.on('error', () => { if (!conn.destroyed) conn.destroy(); });
    });
    await srv.listen(kp);
    servers.push({ srv, pub: Buffer.from(kp.publicKey).toString('hex') });
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    mode: 'server',
    publicKeys: servers.map((s) => s.pub)
  }) + '\n');

  const cleanup = async () => {
    for (const s of servers) { try { await s.srv.close(); } catch {} }
    try { await dht.destroy(); } catch {}
    process.exit(0);
  };
  process.on('SIGTERM', cleanup);
  process.on('SIGINT', cleanup);
  process.stdin.resume();
  process.stdin.on('close', cleanup);
}

async function runClient() {
  const clientSeedHex = process.argv[3];
  const serverPubHexes = process.argv.slice(4).filter(Boolean);
  const dht = new HyperDHT();
  const keyPair = HyperDHT.keyPair(Buffer.from(clientSeedHex, 'hex'));

  const localServer = net.createServer((localSock) => {
    localSock.setNoDelay(true);
    localSock.pause();
    let connected = false;
    let tried = 0;

    const tryNext = () => {
      if (connected || tried >= serverPubHexes.length) {
        if (!connected && !localSock.destroyed) localSock.destroy();
        return;
      }
      const targetPub = Buffer.from(serverPubHexes[tried++], 'hex');
      const conn = dht.connect(targetPub, { keyPair });
      if (typeof conn.pause === 'function') conn.pause();
      const timer = setTimeout(() => {
        if (!connected) {
          conn.destroy();
          tryNext();
        }
      }, 10000);

      conn.once('open', () => {
        clearTimeout(timer);
        if (connected) { conn.destroy(); return; }
        connected = true;
        pumpDuplex(localSock, conn);
      });
      conn.once('error', () => {
        clearTimeout(timer);
        if (!connected) tryNext();
      });
      conn.once('close', () => {
        clearTimeout(timer);
        if (!connected) tryNext();
      });
    };

    tryNext();
  });

  await new Promise((resolve) => localServer.listen(0, '127.0.0.1', resolve));
  const addr = localServer.address();
  process.stdout.write(JSON.stringify({
    ok: true,
    mode: 'client',
    proxyPort: addr.port,
    clientPublicKey: Buffer.from(keyPair.publicKey).toString('hex')
  }) + '\n');

  const cleanup = async () => {
    try { localServer.close(); } catch {}
    try { await dht.destroy(); } catch {}
    process.exit(0);
  };
  process.on('SIGTERM', cleanup);
  process.on('SIGINT', cleanup);
  process.stdin.resume();
  process.stdin.on('close', cleanup);
}

if (mode === 'server') {
  runServer().catch((e) => { console.error(e.message || e); process.exit(1); });
} else if (mode === 'client') {
  runClient().catch((e) => { console.error(e.message || e); process.exit(1); });
} else {
  console.error('usage: sidecar.js <server|client> ...');
  process.exit(2);
}
"#;

fn write_sidecar_script() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join("p2pgate-rs-sidecar");
    std::fs::create_dir_all(&dir).map_err(|e| format!("create sidecar dir: {}", e))?;
    let script_path = dir.join("hyperdht-sidecar.js");
    let need_write = match std::fs::read_to_string(&script_path) {
        Ok(existing) => existing != DHT_SIDECAR_JS,
        Err(_) => true,
    };
    if need_write {
        std::fs::write(&script_path, DHT_SIDECAR_JS)
            .map_err(|e| format!("write sidecar script: {}", e))?;
    }
    Ok(script_path)
}

fn spawn_drain_task<R: tokio::io::AsyncRead + Unpin + Send + 'static>(mut stream: R) {
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });
}

pub fn current_and_next_slot_seeds(master_secret: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let slot = get_slot(now_ms);
    let cur = derive_slot_seed(master_secret, slot)?;
    let nxt = derive_slot_seed(master_secret, slot + 1)?;
    Ok((cur, nxt))
}

pub fn current_and_prev_slot_pubkeys(master_secret: &str) -> Result<(String, String), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let slot = get_slot(now_ms);
    let cur_seed = derive_slot_seed(master_secret, slot)?;
    let prev_seed = derive_slot_seed(master_secret, slot.saturating_sub(1))?;
    let cur_pub = GateKeyPair::from_seed(cur_seed).public_key_hex();
    let prev_pub = GateKeyPair::from_seed(prev_seed).public_key_hex();
    Ok((cur_pub, prev_pub))
}

pub struct HyperDhtSidecar {
    child: Arc<Mutex<Option<Child>>>,
    pub public_keys: Vec<String>,
    pub proxy_port: Option<u16>,
}

impl HyperDhtSidecar {
    pub async fn start_server(bridge_port: u16, master_secret: &str) -> Result<Self, String> {
        let script = write_sidecar_script()?;
        let (cur_seed, next_seed) = current_and_next_slot_seeds(master_secret)?;
        let node_bin = std::env::var("NODE_BIN").unwrap_or_else(|_| "node".into());

        let mut cmd = Command::new(&node_bin);
        cmd.arg(&script)
            .arg("server")
            .arg(bridge_port.to_string())
            .arg(hex::encode(cur_seed))
            .arg(hex::encode(next_seed))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn hyperdht server sidecar ({}): {}", node_bin, e))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "sidecar stdout unavailable".to_string())?;
        if let Some(stderr) = child.stderr.take() {
            spawn_drain_task(stderr);
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read sidecar handshake: {}", e))?;

        if line.trim().is_empty() {
            let _ = child.kill().await;
            return Err("hyperdht sidecar exited before announcing public keys".into());
        }

        let parsed: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("invalid sidecar JSON ({}): {}", line.trim(), e))?;
        let public_keys = parsed
            .get("publicKeys")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        spawn_drain_task(reader.into_inner());

        Ok(Self {
            child: Arc::new(Mutex::new(Some(child))),
            public_keys,
            proxy_port: None,
        })
    }

    pub async fn start_client(client_seed_hex: &str, master_secret: &str) -> Result<Self, String> {
        let script = write_sidecar_script()?;
        let (cur_pub, prev_pub) = current_and_prev_slot_pubkeys(master_secret)?;
        let node_bin = std::env::var("NODE_BIN").unwrap_or_else(|_| "node".into());

        let mut cmd = Command::new(&node_bin);
        cmd.arg(&script)
            .arg("client")
            .arg(client_seed_hex)
            .arg(&cur_pub)
            .arg(&prev_pub)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn hyperdht client sidecar ({}): {}", node_bin, e))?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "sidecar stdout unavailable".to_string())?;
        if let Some(stderr) = child.stderr.take() {
            spawn_drain_task(stderr);
        }

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read sidecar client handshake: {}", e))?;

        if line.trim().is_empty() {
            let _ = child.kill().await;
            return Err("hyperdht client sidecar exited unexpectedly".into());
        }

        let parsed: serde_json::Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("invalid sidecar JSON ({}): {}", line.trim(), e))?;
        let proxy_port = parsed
            .get("proxyPort")
            .and_then(|v| v.as_u64())
            .map(|p| p as u16)
            .ok_or_else(|| "sidecar missing proxyPort".to_string())?;

        spawn_drain_task(reader.into_inner());

        Ok(Self {
            child: Arc::new(Mutex::new(Some(child))),
            public_keys: vec![cur_pub, prev_pub],
            proxy_port: Some(proxy_port),
        })
    }

    pub async fn shutdown(&self) {
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

pub fn build_server_runtime_from_config(
    cfg: &GateConfigFile,
    config_path: &Path,
    override_port: Option<u16>,
) -> Result<Arc<crate::server::GateServerRuntime>, String> {
    use crate::allowlist::parse_allow_entry;
    use crate::audit_log::AuditLog;
    use crate::auth_guard::AuthGuard;
    use crate::crypto::SerializedScramVerifier;
    use crate::device_registry::{DeviceRegistry, VerificationMode};
    use crate::keygen::expand_home;
    use crate::server::{GateServerConfig, GateServerRuntime, TargetDef};
    use std::collections::HashMap;

    let target_port = override_port.unwrap_or(cfg.target_port);
    let mut targets = HashMap::new();
    if let Some(ref map) = cfg.targets {
        for (name, entry) in map {
            targets.insert(
                name.clone(),
                TargetDef {
                    name: name.clone(),
                    host: entry.host.clone(),
                    port: entry.port,
                    allow: entry.allow.clone(),
                },
            );
        }
    }
    let default_target = cfg
        .default_target
        .clone()
        .unwrap_or_else(|| "default".to_string());
    targets.entry(default_target.clone()).or_insert(TargetDef {
        name: default_target.clone(),
        host: cfg.target_host.clone(),
        port: target_port,
        allow: None,
    });

    let verif_mode = VerificationMode::parse(Some(&cfg.verification_mode))?;
    let password_only_mode = cfg.auth_mode.trim().eq_ignore_ascii_case("password");

    let unattended_verifier: Option<SerializedScramVerifier> = match &cfg.auth_pin.unattended {
        Some(v) if !v.is_null() => Some(
            serde_json::from_value(v.clone())
                .map_err(|e| format!("invalid authPin.unattended verifier: {}", e))?,
        ),
        _ => None,
    };

    let mut socks_allow = Vec::new();
    for raw in &cfg.socks.allow {
        socks_allow.push(parse_allow_entry(raw)?);
    }

    let cfg_dir = config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(crate::config_loader::default_config_dir);

    let trusted_path = cfg
        .trusted_devices_file
        .as_deref()
        .map(expand_home)
        .unwrap_or_else(|| cfg_dir.join("trusted_devices"));
    let mut registry = DeviceRegistry::new(trusted_path, verif_mode, &cfg.allowed_client_keys);
    let _ = registry.load_file();

    let guard_path = cfg_dir.join("lockout-state.json");
    let mut guard = AuthGuard::new(guard_path);
    let _ = guard.load_from_disk();

    let audit_path = cfg
        .audit_log
        .path
        .as_deref()
        .map(expand_home)
        .unwrap_or_else(|| cfg_dir.join("audit.log"));
    let audit = AuditLog::new(cfg.audit_log.enabled, audit_path, cfg.audit_log.max_bytes);
    let _ = audit.init();

    let srv_cfg = GateServerConfig {
        targets,
        default_target,
        verification_mode: verif_mode,
        password_only_mode,
        unattended_verifier,
        interactive: false,
        allow_mux: true,
        max_channels: crate::mux::DEFAULT_MAX_CHANNELS,
        mux_peek_ms: crate::auth::DEFAULT_MUX_PEEK_MS,
        auth_timeout_ms: 10_000,
        socks_enabled: cfg.socks.enabled,
        socks_allow,
    };

    GateServerRuntime::new(srv_cfg, registry, guard, audit)
}
