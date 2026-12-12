use crate::share::{decode_share_link, DecodedShare};
use crate::target_probe::{probe_target, ProbeKind};
use serde_json::Value;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct ClientSessionInfo {
    pub target: String,
    pub port: u16,
    pub remote_port: u16,
    pub expires_at: u64,
    pub started_at: u64,
    pub kind: Option<ProbeKind>,
}

pub struct ClientController {
    state: Mutex<ControllerInner>,
}

struct ControllerInner {
    state: String,
    info: Option<ClientSessionInfo>,
    error: Option<(String, String)>,
    last_link: Option<String>,
}

pub type StartTunnelFn = Arc<
    dyn Fn(DecodedShare, u16) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, String>> + Send>>
        + Send
        + Sync,
>;

impl ClientController {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ControllerInner {
                state: "idle".into(),
                info: None,
                error: None,
                last_link: None,
            }),
        })
    }

    pub async fn status_json(&self) -> Value {
        let guard = self.state.lock().await;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let mut obj = serde_json::json!({
            "state": guard.state,
            "reconnectable": guard.last_link.is_some(),
        });

        if let Some(ref info) = guard.info {
            obj["target"] = Value::String(info.target.clone());
            obj["port"] = Value::from(info.port);
            obj["remotePort"] = Value::from(info.remote_port);
            obj["expiresAt"] = Value::from(info.expires_at);
            obj["uptimeMs"] = Value::from(now_ms.saturating_sub(info.started_at));
            obj["openUrl"] = Value::String(format!("http://127.0.0.1:{}/", info.port));
            if let Some(kind) = info.kind {
                obj["kind"] = Value::String(kind.as_str().into());
            } else {
                obj["kind"] = Value::Null;
            }
        }
        if let Some((ref code, ref msg)) = guard.error {
            obj["error"] = serde_json::json!({ "code": code, "message": msg });
        }
        obj
    }

    pub async fn connect_with<F>(
        self: &Arc<Self>,
        link: &str,
        base_local_port: u16,
        starter: F,
    ) -> Result<Value, (String, String)>
    where
        F: FnOnce(DecodedShare, u16) -> Result<u16, String>,
    {
        {
            let mut guard = self.state.lock().await;
            if guard.state == "connecting" {
                return Err(("CLIENT_BUSY".into(), "a connection is already starting".into()));
            }
            guard.state = "connecting".into();
            guard.error = None;
            guard.info = None;
        }

        let share = match decode_share_link(link, None) {
            Ok(s) => s,
            Err(e) => {
                let mut guard = self.state.lock().await;
                guard.state = "error".into();
                guard.error = Some((e.code.into(), e.message.clone()));
                return Err((e.code.into(), e.message));
            }
        };

        let bound_port = match starter(share.clone(), base_local_port) {
            Ok(p) => p,
            Err(msg) => {
                let mut guard = self.state.lock().await;
                guard.state = "error".into();
                guard.error = Some(("CONNECT_FAILED".into(), msg.clone()));
                return Err(("CONNECT_FAILED".into(), msg));
            }
        };

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        {
            let mut guard = self.state.lock().await;
            guard.last_link = Some(link.to_string());
            guard.state = "ready".into();
            guard.info = Some(ClientSessionInfo {
                target: share.target,
                port: bound_port,
                remote_port: share.port,
                expires_at: share.expires_at,
                started_at: now_ms,
                kind: None,
            });
        }

        // Probe target protocol in background
        let ctrl_clone = self.clone();
        tokio::spawn(async move {
            let kind = probe_target(bound_port, 2000, 200).await;
            let mut guard = ctrl_clone.state.lock().await;
            if let Some(ref mut info) = guard.info {
                if info.port == bound_port {
                    info.kind = Some(kind);
                }
            }
        });

        Ok(self.status_json().await)
    }

    pub async fn disconnect(&self) -> Value {
        let mut guard = self.state.lock().await;
        guard.state = "idle".into();
        guard.info = None;
        guard.error = None;
        drop(guard);
        self.status_json().await
    }

    pub async fn last_link(&self) -> Option<String> {
        self.state.lock().await.last_link.clone()
    }
}
