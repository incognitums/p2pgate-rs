use crate::crypto::{is_hex_64, sha256_bytes};
use rand::RngCore;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;

pub const CONTROL_VERSION: u32 = 2;
pub const MAX_CONTROL_BYTES: usize = 4096;
pub const CONTROL_TIMEOUT_MS: u64 = 5000;

pub fn default_control_token_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".p2pgate").join("control.token")
}

pub fn default_control_endpoint() -> String {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| ".".to_string());
    let digest = sha256_bytes(home.as_bytes());
    let prefix = &hex::encode(digest)[..12];
    if cfg!(windows) {
        format!(r"\\.\pipe\p2pgate-control-{}", prefix)
    } else {
        PathBuf::from(&home)
            .join(".p2pgate")
            .join("control.sock")
            .to_string_lossy()
            .into_owned()
    }
}

pub fn verify_control_token(received: &str, expected: &str) -> bool {
    let a = sha256_bytes(received.as_bytes());
    let b = sha256_bytes(expected.as_bytes());
    a.ct_eq(&b).into()
}

pub fn create_control_token(path: &Path) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = hex::encode(raw);
    fs::write(path, format!("{}\n", token))
        .map_err(|e| format!("write token {}: {}", path.display(), e))?;
    Ok(token)
}

pub fn read_control_token(path: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("control token not found ({}): {}", path.display(), e))?;
    let token = raw.trim().to_ascii_lowercase();
    if !is_hex_64(&token) {
        return Err(format!("control token is malformed: {}", path.display()));
    }
    Ok(token)
}

pub fn remove_control_token(path: &Path) {
    let _ = fs::remove_file(path);
}

pub struct ControlServerHandle {
    pub port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ControlServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for ControlServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a loopback TCP control IPC server speaking `CONTROL_VERSION = 2` JSON lines.
pub async fn start_loopback_control_server<F>(
    port: u16,
    token: String,
    handler: F,
) -> Result<ControlServerHandle, String>
where
    F: Fn(Value) -> Value + Send + Sync + 'static,
{
    if !is_hex_64(&token) {
        return Err("control server token must be 64 hex chars".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("bind control server: {}", e))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut socket, _)) = accepted else { continue };
                    let expected_token = token.clone();
                    let h = handler.clone();
                    tokio::spawn(async move {
                        let res = timeout(Duration::from_millis(CONTROL_TIMEOUT_MS), async {
                            let (reader, mut writer) = socket.split();
                            let mut buf_reader = BufReader::new(reader);
                            let mut line = String::new();
                            let n = buf_reader.read_line(&mut line).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            if line.len() > MAX_CONTROL_BYTES {
                                let err = serde_json::json!({
                                    "ok": false,
                                    "error": "REQUEST_TOO_LARGE",
                                    "message": "control request exceeds 4096 bytes"
                                });
                                let _ = writer.write_all(format!("{}\n", err).as_bytes()).await;
                                return;
                            }
                            let parsed: Value = match serde_json::from_str(line.trim()) {
                                Ok(v) => v,
                                Err(_) => {
                                    let err = serde_json::json!({
                                        "ok": false,
                                        "error": "INVALID_REQUEST",
                                        "message": "control request is not valid JSON"
                                    });
                                    let _ = writer.write_all(format!("{}\n", err).as_bytes()).await;
                                    return;
                                }
                            };
                            if parsed.get("v").and_then(|v| v.as_u64()) != Some(CONTROL_VERSION as u64) {
                                let err = serde_json::json!({
                                    "ok": false,
                                    "error": "UNSUPPORTED_VERSION",
                                    "message": "unsupported control protocol version"
                                });
                                let _ = writer.write_all(format!("{}\n", err).as_bytes()).await;
                                return;
                            }
                            let got_tok = parsed.get("token").and_then(|v| v.as_str()).unwrap_or("");
                            if !verify_control_token(got_tok, &expected_token) {
                                let err = serde_json::json!({
                                    "ok": false,
                                    "error": "UNAUTHORIZED",
                                    "message": "invalid control token"
                                });
                                let _ = writer.write_all(format!("{}\n", err).as_bytes()).await;
                                return;
                            }
                            let reply = (h)(parsed);
                            let _ = writer.write_all(format!("{}\n", reply).as_bytes()).await;
                        }).await;
                        let _ = res;
                    });
                }
            }
        }
    });

    Ok(ControlServerHandle {
        port: local_port,
        shutdown_tx: Some(shutdown_tx),
    })
}
