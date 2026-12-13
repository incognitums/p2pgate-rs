use crate::allowlist::AllowEntry;
use crate::audit_log::AuditLog;
use crate::auth::{
    decode_control, encode_control, peek_control_line, server_challenge_handshake, AuthError,
    ServerChallengeConfig, AUTH_VERSION, DEFAULT_MUX_PEEK_MS, MAX_MUX_UPGRADE_BYTES,
    STATUS_DECLINED, STATUS_FASTPATH_READY,
};
use crate::auth_guard::AuthGuard;
use crate::crypto::{
    derive_scram_verifier, generate_session_pin, parse_scram_verifier, ParsedScramVerifier,
    SerializedScramVerifier,
};
use crate::device_registry::{DeviceRegistry, PolicyDecision, VerificationMode};
use crate::mux::{MuxCarrier, CHANNEL_WINDOW, DEFAULT_MAX_CHANNELS, MUX_VERSION};
use crate::relay::{pump_stream_to_mux, serve_socks_mux_channel};
use bytes::Bytes;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex, RwLock};

#[derive(Debug, Clone)]
pub struct TargetDef {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub allow: Option<Vec<String>>,
}

#[derive(Clone)]
pub struct GateServerConfig {
    pub targets: HashMap<String, TargetDef>,
    pub default_target: String,
    pub verification_mode: VerificationMode,
    pub password_only_mode: bool,
    pub unattended_verifier: Option<SerializedScramVerifier>,
    pub interactive: bool,
    pub allow_mux: bool,
    pub max_channels: usize,
    pub mux_peek_ms: u64,
    pub auth_timeout_ms: u64,
    pub socks_enabled: bool,
    pub socks_allow: Vec<AllowEntry>,
}

pub struct GateServerRuntime {
    pub cfg: GateServerConfig,
    pub registry: RwLock<DeviceRegistry>,
    pub auth_guard: Mutex<AuthGuard>,
    pub audit_log: AuditLog,
    pub session_pin: RwLock<String>,
    pub pin_verifier: RwLock<ParsedScramVerifier>,
    pub pwd_verifier: Option<ParsedScramVerifier>,
}

impl GateServerRuntime {
    pub fn new(
        cfg: GateServerConfig,
        registry: DeviceRegistry,
        auth_guard: AuthGuard,
        audit_log: AuditLog,
    ) -> Result<Arc<Self>, String> {
        let pin = generate_session_pin();
        let raw_pin_v = derive_scram_verifier(&pin, None)?;
        let pin_v = parse_scram_verifier(&raw_pin_v.to_serialized())?;

        let pwd_v = match &cfg.unattended_verifier {
            Some(s) => Some(parse_scram_verifier(s)?),
            None => None,
        };

        if cfg.password_only_mode && pwd_v.is_none() {
            return Err("authMode=password requires unattended verifier".into());
        }

        Ok(Arc::new(Self {
            cfg,
            registry: RwLock::new(registry),
            auth_guard: Mutex::new(auth_guard),
            audit_log,
            session_pin: RwLock::new(pin),
            pin_verifier: RwLock::new(pin_v),
            pwd_verifier: pwd_v,
        }))
    }

    pub async fn current_pin(&self) -> String {
        self.session_pin.read().await.clone()
    }

    pub async fn rotate_pin(&self) -> Result<String, String> {
        let next_pin = generate_session_pin();
        let raw = derive_scram_verifier(&next_pin, None)?;
        let parsed = parse_scram_verifier(&raw.to_serialized())?;
        *self.session_pin.write().await = next_pin.clone();
        *self.pin_verifier.write().await = parsed;
        Ok(next_pin)
    }

    fn resolve_target(&self, requested: Option<&str>, remote_hex: &str) -> Result<TargetDef, (&'static str, String)> {
        let name = requested
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.cfg.default_target);

        let Some(target) = self.cfg.targets.get(name) else {
            return Err(("TARGET_UNKNOWN", format!("unknown target \"{}\"", name)));
        };

        if let Some(ref allow_list) = target.allow {
            let wanted = remote_hex.to_ascii_lowercase();
            let ok = allow_list
                .iter()
                .any(|entry| entry == "*" || entry.to_ascii_lowercase() == wanted);
            if !ok {
                return Err((
                    "TARGET_FORBIDDEN",
                    format!("target \"{}\" is not allowed for this client", name),
                ));
            }
        }
        Ok(target.clone())
    }

    /// Handles one authenticated transport stream (loopback TCP or HyperDHT bridge stream)
    /// identified by `remote_public_key_hex` using default `CHANNEL_WINDOW`.
    pub async fn handle_stream<S>(self: &Arc<Self>, stream: S, remote_public_key_hex: &str) -> Result<(), AuthError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.handle_stream_with_window(stream, remote_public_key_hex, CHANNEL_WINDOW)
            .await
    }

    /// Handles one authenticated transport stream using a custom `MuxCarrier` `channel_window`.
    pub async fn handle_stream_with_window<S>(
        self: &Arc<Self>,
        mut stream: S,
        remote_public_key_hex: &str,
        channel_window: usize,
    ) -> Result<(), AuthError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let remote_hex = remote_public_key_hex.trim().to_ascii_lowercase();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        {
            let mut guard = self.auth_guard.lock().await;
            let status = guard.get_status(&remote_hex, now_ms);
            if status.locked {
                let mut msg = serde_json::json!({
                    "v": AUTH_VERSION,
                    "status": STATUS_DECLINED,
                    "reason": "locked",
                });
                if let Some(rem) = status.remaining_ms {
                    msg["retryAfterMs"] = Value::from(rem);
                }
                if status.permanent {
                    msg["permanent"] = Value::from(true);
                }
                if let Ok(bytes) = encode_control(&msg) {
                    let _ = stream.write_all(&bytes).await;
                }
                return Err(AuthError::new("LOCKED_OUT", "client is locked out"));
            }
        }

        let decision = {
            let reg = self.registry.read().await;
            if self.cfg.password_only_mode {
                if self.pwd_verifier.is_none() {
                    PolicyDecision::Decline("password_unavailable")
                } else {
                    match reg.evaluate(&remote_hex, now_ms, self.cfg.interactive, true) {
                        PolicyDecision::Fastpath => PolicyDecision::Fastpath,
                        _ => PolicyDecision::Challenge,
                    }
                }
            } else {
                reg.evaluate(
                    &remote_hex,
                    now_ms,
                    self.cfg.interactive,
                    self.pwd_verifier.is_some(),
                )
            }
        };

        match decision {
            PolicyDecision::Decline(reason) => {
                let mut fields = Map::new();
                fields.insert("key".into(), Value::String(remote_hex));
                fields.insert("reason".into(), Value::String(reason.into()));
                let _ = self.audit_log.record("auth.declined", "server", &fields);

                let msg = serde_json::json!({
                    "v": AUTH_VERSION,
                    "status": STATUS_DECLINED,
                    "reason": reason,
                });
                if let Ok(bytes) = encode_control(&msg) {
                    let _ = stream.write_all(&bytes).await;
                }
                return Err(AuthError::new("STATUS_DECLINED", format!("declined: {}", reason)).with_reason(reason));
            }
            PolicyDecision::Fastpath => {
                let peek_ms = if self.cfg.mux_peek_ms > 0 {
                    self.cfg.mux_peek_ms
                } else {
                    DEFAULT_MUX_PEEK_MS
                };
                let adv_mux = self.cfg.allow_mux && peek_ms > 0;
                let mut ready = serde_json::Map::new();
                ready.insert("v".into(), Value::from(AUTH_VERSION));
                ready.insert("status".into(), Value::from(STATUS_FASTPATH_READY));
                if adv_mux {
                    ready.insert(
                        "mux".into(),
                        serde_json::json!({ "version": MUX_VERSION, "maxChannels": self.cfg.max_channels }),
                    );
                }
                ready.insert("target".into(), Value::from(true));

                let encoded = encode_control(&Value::Object(ready))?;
                stream
                    .write_all(&encoded)
                    .await
                    .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

                let peek = peek_control_line(&mut stream, peek_ms, MAX_MUX_UPGRADE_BYTES).await;
                let parsed_req = peek
                    .line
                    .as_deref()
                    .and_then(|l| decode_control(l).ok())
                    .filter(|v| v.get("v").and_then(|x| x.as_u64()) == Some(AUTH_VERSION as u64));

                let upgraded_mux = adv_mux
                    && parsed_req
                        .as_ref()
                        .and_then(|v| v.get("mux"))
                        .and_then(|m| m.get("version"))
                        .and_then(|ver| ver.as_u64())
                        == Some(MUX_VERSION as u64);

                let mut fields = Map::new();
                fields.insert("key".into(), Value::String(remote_hex.clone()));
                fields.insert("mux".into(), Value::Bool(upgraded_mux));
                let _ = self.audit_log.record("auth.fastpath", "server", &fields);

                if upgraded_mux {
                    let ack = encode_control(&serde_json::json!({
                        "v": AUTH_VERSION,
                        "mux": { "version": MUX_VERSION, "maxChannels": self.cfg.max_channels }
                    }))?;
                    stream
                        .write_all(&ack)
                        .await
                        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;
                    self.run_mux_session_with_window(stream, peek.leftover, channel_window).await;
                    return Ok(());
                }

                let req_target = parsed_req
                    .as_ref()
                    .and_then(|v| v.get("target"))
                    .and_then(|t| t.as_str());

                let target = match self.resolve_target(req_target, &remote_hex) {
                    Ok(t) => t,
                    Err((code, message)) => {
                        let err_msg = encode_control(&serde_json::json!({
                            "v": AUTH_VERSION,
                            "error": code,
                            "message": message
                        }))?;
                        let _ = stream.write_all(&err_msg).await;
                        return Err(AuthError::new(code, message));
                    }
                };

                let initial_bytes = if req_target.is_some() {
                    let ack = encode_control(&serde_json::json!({
                        "v": AUTH_VERSION,
                        "target": { "name": target.name, "host": target.host, "port": target.port }
                    }))?;
                    stream
                        .write_all(&ack)
                        .await
                        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;
                    peek.leftover
                } else {
                    // Non-mux legacy client: forward all peeked bytes untouched!
                    peek.raw
                };

                self.forward_raw_to_target(stream, &target, initial_bytes).await;
                Ok(())
            }
            PolicyDecision::Challenge => {
                let pin_v = self.pin_verifier.read().await.clone();
                let ch_cfg = ServerChallengeConfig {
                    pin_verifier: pin_v,
                    pwd_verifier: self.pwd_verifier.clone(),
                    allow_mux: self.cfg.allow_mux,
                    max_channels: self.cfg.max_channels,
                    compress_algorithms: vec![],
                    auth_timeout_ms: self.cfg.auth_timeout_ms,
                };

                match server_challenge_handshake(&mut stream, &remote_hex, &ch_cfg).await {
                    Ok(outcome) => {
                        {
                            let mut guard = self.auth_guard.lock().await;
                            let _ = guard.record_success(&remote_hex, now_ms);
                            let _ = guard.save_to_disk();
                        }
                        let mut fields = Map::new();
                        fields.insert("key".into(), Value::String(remote_hex.clone()));
                        fields.insert("mux".into(), Value::Bool(outcome.mux_enabled));
                        let _ = self.audit_log.record("auth.success", "server", &fields);

                        if outcome.mux_enabled {
                            self.run_mux_session_with_window(stream, outcome.leftover, channel_window).await;
                            return Ok(());
                        }

                        let target = match self.resolve_target(outcome.target_name.as_deref(), &remote_hex) {
                            Ok(t) => t,
                            Err((code, message)) => return Err(AuthError::new(code, message)),
                        };
                        self.forward_raw_to_target(stream, &target, outcome.leftover).await;
                        Ok(())
                    }
                    Err(e) => {
                        let fail_status = {
                            let mut guard = self.auth_guard.lock().await;
                            let st = guard.record_failure(&remote_hex, now_ms);
                            let _ = guard.save_to_disk();
                            st
                        };
                        if fail_status.failures == 3 || fail_status.failures == 6 {
                            let _ = self.rotate_pin().await;
                        }
                        let mut fields = Map::new();
                        fields.insert("key".into(), Value::String(remote_hex));
                        fields.insert("failures".into(), Value::from(fail_status.failures as u64));
                        let _ = self.audit_log.record("auth.failure", "server", &fields);
                        Err(e)
                    }
                }
            }
        }
    }

    async fn run_mux_session_with_window<S>(
        self: &Arc<Self>,
        stream: S,
        leftover: Bytes,
        channel_window: usize,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (_carrier, Some(mut accept_rx)) =
            MuxCarrier::spawn_with_window(stream, true, leftover, channel_window)
        else {
            return;
        };
        while let Some(mut ch) = accept_rx.recv().await {
            let rt = self.clone();
            tokio::spawn(async move {
                let target_spec = ch.meta.target.clone().unwrap_or_default();
                if target_spec.starts_with("socks:") {
                    if !rt.cfg.socks_enabled {
                        let _ = ch.close().await;
                        return;
                    }
                    let req = crate::mux::OpenRequest {
                        target: Some(target_spec),
                        compress: ch.meta.compress.clone(),
                    };
                    let _ = serve_socks_mux_channel(ch, req, &rt.cfg.socks_allow).await;
                    return;
                }

                let target_name = if target_spec.is_empty() {
                    rt.cfg.default_target.as_str()
                } else {
                    target_spec.as_str()
                };
                let Some(tdef) = rt.cfg.targets.get(target_name).cloned() else {
                    let _ = ch.close().await;
                    return;
                };
                let Ok(dst) = TcpStream::connect((tdef.host.as_str(), tdef.port)).await else {
                    let _ = ch.close().await;
                    return;
                };
                let _ = dst.set_nodelay(true);
                let _ = pump_stream_to_mux(dst, ch, Bytes::new()).await;
            });
        }
    }

    async fn forward_raw_to_target<S>(&self, mut stream: S, target: &TargetDef, initial: Bytes)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Ok(mut dst) = TcpStream::connect((target.host.as_str(), target.port)).await else {
            return;
        };
        let _ = dst.set_nodelay(true);
        if !initial.is_empty() && dst.write_all(&initial).await.is_err() {
            return;
        }
        let (mut s_read, mut s_write) = tokio::io::split(&mut stream);
        let (mut d_read, mut d_write) = dst.split();

        let c2s = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match s_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if d_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = d_write.shutdown().await;
        };

        let s2c = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match d_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = s_write.shutdown().await;
        };

        tokio::join!(c2s, s2c);
    }
}

pub struct LoopbackServerHandle {
    pub port: u16,
    pub runtime: Arc<GateServerRuntime>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LoopbackServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a loopback TCP bridge server (accepts `[64-hex clientPubKey]\n` header followed by
/// standard p2pgate v3 auth + mux/target session) for local testing or HyperDHT sidecar bridging.
pub async fn start_loopback_bridge_server(
    listen_port: u16,
    runtime: Arc<GateServerRuntime>,
) -> Result<LoopbackServerHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", listen_port))
        .await
        .map_err(|e| format!("bind loopback bridge: {}", e))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let rt_accept = runtime.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { continue };
                    let _ = sock.set_nodelay(true);
                    let rt = rt_accept.clone();
                    tokio::spawn(async move {
                        if let Ok(hdr) = crate::auth::read_control_line(&mut sock, 5000, 256).await {
                            let _ = rt.handle_stream(sock, &hdr.line).await;
                        }
                    });
                }
            }
        }
    });

    Ok(LoopbackServerHandle {
        port: local_port,
        runtime,
        shutdown_tx: Some(shutdown_tx),
    })
}

pub fn default_single_target_config(target_port: u16) -> GateServerConfig {
    let mut targets = HashMap::new();
    targets.insert(
        "default".into(),
        TargetDef {
            name: "default".into(),
            host: "127.0.0.1".into(),
            port: target_port,
            allow: None,
        },
    );
    GateServerConfig {
        targets,
        default_target: "default".into(),
        verification_mode: VerificationMode::Hybrid,
        password_only_mode: false,
        unattended_verifier: None,
        interactive: false,
        allow_mux: true,
        max_channels: DEFAULT_MAX_CHANNELS,
        mux_peek_ms: DEFAULT_MUX_PEEK_MS,
        auth_timeout_ms: 10_000,
        socks_enabled: false,
        socks_allow: vec![],
    }
}
