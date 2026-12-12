use crate::crypto::{
    build_auth_message, classify_credential, compute_scram_proof, compute_server_signature,
    derive_scram_verifier, is_hex_64, timing_safe_equal_hex, verify_scram_proof, CredentialMode,
    ParsedScramVerifier,
};
use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

pub const AUTH_VERSION: u32 = 3;
pub const AUTH_TIMEOUT_MS: u64 = 10_000;
pub const MAX_CONTROL_BYTES: usize = 4096;
pub const DEFAULT_MUX_PEEK_MS: u64 = 200;
pub const MAX_MUX_UPGRADE_BYTES: usize = 512;

pub const STATUS_DECLINED: &str = "DECLINED";
pub const STATUS_FASTPATH_READY: &str = "FASTPATH_READY";
pub const STATUS_CHALLENGE_REQUIRED: &str = "CHALLENGE_REQUIRED";
pub const STATUS_READY: &str = "READY";

#[derive(Debug, Clone)]
pub struct AuthError {
    pub code: &'static str,
    pub message: String,
    pub reason: Option<String>,
}

impl AuthError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for AuthError {}

pub fn encode_control<T: Serialize>(msg: &T) -> Result<Vec<u8>, AuthError> {
    let mut s = serde_json::to_string(msg)
        .map_err(|e| AuthError::new("AUTH_PROTOCOL", format!("serialize control: {}", e)))?;
    s.push('\n');
    Ok(s.into_bytes())
}

pub fn decode_control(line: &str) -> Result<Value, AuthError> {
    let parsed: Value = serde_json::from_str(line)
        .map_err(|_| AuthError::new("AUTH_PROTOCOL", "auth message is not valid JSON"))?;
    if !parsed.is_object() {
        return Err(AuthError::new("AUTH_PROTOCOL", "auth message must be an object"));
    }
    Ok(parsed)
}

#[derive(Debug, Clone)]
pub struct ControlLineRead {
    pub line: String,
    pub leftover: Bytes,
}

/// Reads one newline-delimited control message and preserves any bytes that
/// arrived after the newline so they can be forwarded as raw tunnel/mux data.
pub async fn read_control_line<S>(
    stream: &mut S,
    timeout_ms: u64,
    max_bytes: usize,
) -> Result<ControlLineRead, AuthError>
where
    S: AsyncRead + Unpin,
{
    let fut = async {
        let mut buf = BytesMut::with_capacity(512);
        let mut tmp = [0u8; 1024];
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line_bytes = buf.split_to(pos);
                buf.advance(1);
                let mut line = String::from_utf8(line_bytes.to_vec())
                    .map_err(|_| AuthError::new("AUTH_PROTOCOL", "invalid UTF-8 in control line"))?;
                if line.ends_with('\r') {
                    line.pop();
                }
                return Ok(ControlLineRead {
                    line,
                    leftover: buf.freeze(),
                });
            }

            if buf.len() > max_bytes {
                return Err(AuthError::new(
                    "AUTH_MESSAGE_TOO_LARGE",
                    "auth message is too large",
                ));
            }

            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", format!("read error: {}", e)))?;
            if n == 0 {
                return Err(AuthError::new("AUTH_STREAM_CLOSED", "auth stream closed"));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    };

    timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .map_err(|_| {
            AuthError::new(
                "AUTH_TIMEOUT",
                format!("auth message timed out after {}ms", timeout_ms),
            )
        })?
}

#[derive(Debug, Clone)]
pub struct PeekLineResult {
    pub line: Option<String>,
    pub leftover: Bytes,
    pub raw: Bytes,
}

/// Non-failing peek for fast-path mux/target upgrade. If timeout or non-line payload
/// arrives, returns `line: None` along with all `raw` bytes so nothing is dropped.
pub async fn peek_control_line<S>(
    stream: &mut S,
    timeout_ms: u64,
    max_bytes: usize,
) -> PeekLineResult
where
    S: AsyncRead + Unpin,
{
    let mut buf = BytesMut::with_capacity(max_bytes);
    let mut tmp = [0u8; 512];

    let _ = timeout(Duration::from_millis(timeout_ms), async {
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                if pos > max_bytes {
                    return;
                }
                break;
            }
            if buf.len() >= max_bytes {
                return;
            }
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    })
    .await;

    let raw = buf.clone().freeze();
    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        if pos <= max_bytes {
            let line_bytes = buf.split_to(pos);
            buf.advance(1);
            if let Ok(mut line) = String::from_utf8(line_bytes.to_vec()) {
                if line.ends_with('\r') {
                    line.pop();
                }
                return PeekLineResult {
                    line: Some(line),
                    leftover: buf.freeze(),
                    raw,
                };
            }
        }
    }

    PeekLineResult {
        line: None,
        leftover: raw.clone(),
        raw,
    }
}

#[derive(Debug, Clone)]
pub struct ClientHandshakeOptions {
    pub credential: Option<String>,
    pub target: Option<String>,
    pub mux: bool,
    pub max_channels: usize,
    pub compress_algorithms: Option<Vec<String>>,
    pub auth_timeout_ms: u64,
}

impl Default for ClientHandshakeOptions {
    fn default() -> Self {
        Self {
            credential: None,
            target: None,
            mux: true,
            max_channels: 128,
            compress_algorithms: None,
            auth_timeout_ms: AUTH_TIMEOUT_MS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientHandshakeOutcome {
    pub fastpath: bool,
    pub mux_enabled: bool,
    pub target_name: Option<String>,
    pub compress_algorithm: Option<String>,
    pub leftover: Bytes,
}

/// Executes the client-side v3 authentication handshake over an encrypted stream.
pub async fn client_authenticate<S>(
    stream: &mut S,
    client_public_key_hex: &str,
    opts: &ClientHandshakeOptions,
) -> Result<ClientHandshakeOutcome, AuthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let status_read = read_control_line(stream, opts.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
    let status_val = decode_control(&status_read.line)?;

    let v = status_val.get("v").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let status = status_val
        .get("status")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    if v != AUTH_VERSION || status.is_empty() {
        return Err(AuthError::new(
            "AUTH_PROTOCOL",
            "protocol version mismatch (expected v3)",
        ));
    }

    if status == STATUS_DECLINED {
        let reason = status_val
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("declined");
        let code = if reason == "locked" {
            "LOCKED_OUT"
        } else {
            "STATUS_DECLINED"
        };
        return Err(AuthError::new(code, format!("server declined: {}", reason)).with_reason(reason));
    }

    if status == STATUS_FASTPATH_READY {
        let server_mux = status_val.get("mux").is_some();
        let server_target = status_val.get("target").and_then(|x| x.as_bool()).unwrap_or(false);
        let wants_mux = opts.mux && server_mux;
        let wants_target = opts.target.is_some() && server_target;

        if wants_mux || wants_target {
            let mut req = serde_json::Map::new();
            req.insert("v".into(), Value::from(AUTH_VERSION));
            if wants_mux {
                req.insert(
                    "mux".into(),
                    serde_json::json!({ "version": 1, "maxChannels": opts.max_channels }),
                );
            } else if let Some(ref t) = opts.target {
                req.insert("target".into(), Value::from(t.clone()));
            }
            let encoded = encode_control(&Value::Object(req))?;
            stream
                .write_all(&encoded)
                .await
                .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

            let ack_read = read_control_line(stream, opts.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
            let ack = decode_control(&ack_read.line)?;
            if let Some(err_code) = ack.get("error").and_then(|x| x.as_str()) {
                return Err(AuthError::new(
                    "TARGET_UNKNOWN",
                    ack.get("message")
                        .and_then(|x| x.as_str())
                        .unwrap_or(err_code),
                ));
            }
            return Ok(ClientHandshakeOutcome {
                fastpath: true,
                mux_enabled: wants_mux && ack.get("mux").is_some(),
                target_name: opts.target.clone(),
                compress_algorithm: ack
                    .get("compress")
                    .and_then(|c| c.get("algorithm"))
                    .and_then(|a| a.as_str())
                    .map(|s| s.to_string()),
                leftover: ack_read.leftover,
            });
        }

        return Ok(ClientHandshakeOutcome {
            fastpath: true,
            mux_enabled: false,
            target_name: None,
            compress_algorithm: None,
            leftover: status_read.leftover,
        });
    }

    if status != STATUS_CHALLENGE_REQUIRED {
        return Err(AuthError::new("AUTH_PROTOCOL", "unknown server auth status"));
    }

    let ready_bytes = encode_control(&serde_json::json!({
        "v": AUTH_VERSION,
        "status": STATUS_READY
    }))?;
    stream
        .write_all(&ready_bytes)
        .await
        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

    let challenge_read = read_control_line(stream, opts.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
    let challenge = decode_control(&challenge_read.line)?;

    if challenge.get("status").and_then(|x| x.as_str()) == Some(STATUS_DECLINED) {
        let reason = challenge
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("declined");
        return Err(AuthError::new("STATUS_DECLINED", format!("declined: {}", reason)).with_reason(reason));
    }

    let server_nonce_hex = challenge
        .get("nonce")
        .and_then(|x| x.as_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_64(s))
        .ok_or_else(|| AuthError::new("AUTH_PROTOCOL", "invalid server challenge nonce"))?;

    let pin_salt_hex = challenge
        .get("pinSalt")
        .and_then(|x| x.as_str())
        .ok_or_else(|| AuthError::new("AUTH_PROTOCOL", "missing pinSalt"))?;
    let pwd_salt_opt = challenge.get("pwdSalt").and_then(|x| x.as_str());

    let raw_cred = opts
        .credential
        .as_deref()
        .ok_or_else(|| AuthError::new("PIN_REQUIRED", "credential is required for challenge"))?;
    let classified = classify_credential(raw_cred)
        .map_err(|e| AuthError::new("CREDENTIAL_INVALID", e))?;

    let salt_hex = match classified.mode {
        CredentialMode::Pin => pin_salt_hex,
        CredentialMode::Pwd => pwd_salt_opt
            .ok_or_else(|| AuthError::new("AUTH_FAILED", "server has no unattended password configured"))?,
    };
    let salt_bytes = hex::decode(salt_hex)
        .map_err(|_| AuthError::new("AUTH_PROTOCOL", "invalid salt hex from server"))?;

    let verifier = derive_scram_verifier(&classified.secret, Some(&salt_bytes))
        .map_err(|e| AuthError::new("AUTH_PROTOCOL", e))?;

    let mut client_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_nonce);
    let client_nonce_hex = hex::encode(client_nonce);

    let auth_message = build_auth_message(
        &server_nonce_hex,
        &client_nonce_hex,
        &client_public_key_hex.to_ascii_lowercase(),
    );
    let proof = compute_scram_proof(&verifier.client_key, &verifier.stored_key, &auth_message);

    let mut proof_msg = serde_json::Map::new();
    proof_msg.insert("v".into(), Value::from(AUTH_VERSION));
    proof_msg.insert(
        "mode".into(),
        Value::from(match classified.mode {
            CredentialMode::Pin => "pin",
            CredentialMode::Pwd => "pwd",
        }),
    );
    proof_msg.insert("clientNonce".into(), Value::from(client_nonce_hex));
    proof_msg.insert("proof".into(), Value::from(hex::encode(proof)));

    if let Some(ref t) = opts.target {
        proof_msg.insert("target".into(), Value::from(t.clone()));
    }
    if opts.mux {
        proof_msg.insert(
            "mux".into(),
            serde_json::json!({ "version": 1, "maxChannels": opts.max_channels }),
        );
    }
    if let Some(ref algos) = opts.compress_algorithms {
        proof_msg.insert(
            "compress".into(),
            serde_json::json!({ "version": 1, "algorithms": algos }),
        );
    }

    let proof_bytes = encode_control(&Value::Object(proof_msg))?;
    stream
        .write_all(&proof_bytes)
        .await
        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

    let result_read = read_control_line(stream, opts.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
    let result = decode_control(&result_read.line)?;

    if result.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        let err_code = result
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("AUTH_FAILED");
        return Err(AuthError::new("AUTH_FAILED", format!("server rejected proof: {}", err_code)));
    }

    let server_sig_hex = result
        .get("serverSig")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let expected_sig_hex = hex::encode(compute_server_signature(&verifier.server_key, &auth_message));
    if !timing_safe_equal_hex(&expected_sig_hex, server_sig_hex) {
        return Err(AuthError::new(
            "SERVER_SIG_INVALID",
            "server signature verification failed",
        ));
    }

    Ok(ClientHandshakeOutcome {
        fastpath: false,
        mux_enabled: result.get("mux").is_some(),
        target_name: result
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(|n| n.as_str())
            .map(|s| s.to_string()),
        compress_algorithm: result
            .get("compress")
            .and_then(|c| c.get("algorithm"))
            .and_then(|a| a.as_str())
            .map(|s| s.to_string()),
        leftover: result_read.leftover,
    })
}

#[derive(Debug, Clone)]
pub struct ServerChallengeConfig {
    pub pin_verifier: ParsedScramVerifier,
    pub pwd_verifier: Option<ParsedScramVerifier>,
    pub allow_mux: bool,
    pub max_channels: usize,
    pub compress_algorithms: Vec<String>,
    pub auth_timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ServerHandshakeOutcome {
    pub mode: CredentialMode,
    pub mux_enabled: bool,
    pub target_name: Option<String>,
    pub compress_algorithm: Option<String>,
    pub leftover: Bytes,
}

/// Executes server-side SCRAM challenge-response handshake (`CHALLENGE_REQUIRED` -> `READY` -> `nonce` -> `proof` -> `serverSig`).
pub async fn server_challenge_handshake<S>(
    stream: &mut S,
    client_public_key_hex: &str,
    cfg: &ServerChallengeConfig,
) -> Result<ServerHandshakeOutcome, AuthError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req_bytes = encode_control(&serde_json::json!({
        "v": AUTH_VERSION,
        "status": STATUS_CHALLENGE_REQUIRED
    }))?;
    stream
        .write_all(&req_bytes)
        .await
        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

    let ready_read = read_control_line(stream, cfg.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
    let ready = decode_control(&ready_read.line)?;
    if ready.get("v").and_then(|x| x.as_u64()) != Some(AUTH_VERSION as u64)
        || ready.get("status").and_then(|x| x.as_str()) != Some(STATUS_READY)
    {
        let declined = encode_control(&serde_json::json!({
            "v": AUTH_VERSION,
            "status": STATUS_DECLINED,
            "reason": "bad_ready"
        }))?;
        let _ = stream.write_all(&declined).await;
        return Err(AuthError::new("AUTH_PROTOCOL", "expected READY control message"));
    }

    let mut server_nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_nonce);
    let server_nonce_hex = hex::encode(server_nonce);

    let challenge_bytes = encode_control(&serde_json::json!({
        "v": AUTH_VERSION,
        "nonce": server_nonce_hex,
        "pinSalt": cfg.pin_verifier.salt_hex,
        "pwdSalt": cfg.pwd_verifier.as_ref().map(|p| p.salt_hex.clone()),
    }))?;
    stream
        .write_all(&challenge_bytes)
        .await
        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

    let proof_read = read_control_line(stream, cfg.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
    let resp = decode_control(&proof_read.line)?;

    let mode_str = resp.get("mode").and_then(|x| x.as_str()).unwrap_or("");
    let mode = match mode_str {
        "pin" => CredentialMode::Pin,
        "pwd" => CredentialMode::Pwd,
        _ => {
            let fail = encode_control(&serde_json::json!({ "v": AUTH_VERSION, "ok": false, "error": "AUTH_FAILED" }))?;
            let _ = stream.write_all(&fail).await;
            return Err(AuthError::new("AUTH_PROTOCOL", "invalid auth mode"));
        }
    };

    let client_nonce_hex = resp
        .get("clientNonce")
        .and_then(|x| x.as_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_64(s))
        .ok_or_else(|| AuthError::new("AUTH_PROTOCOL", "invalid clientNonce"))?;

    let proof_hex = resp
        .get("proof")
        .and_then(|x| x.as_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| is_hex_64(s))
        .ok_or_else(|| AuthError::new("AUTH_PROTOCOL", "invalid proof hex"))?;
    let proof_bytes = hex::decode(&proof_hex).unwrap();

    let verifier = match mode {
        CredentialMode::Pin => Some(&cfg.pin_verifier),
        CredentialMode::Pwd => cfg.pwd_verifier.as_ref(),
    };

    let Some(v) = verifier else {
        let fail = encode_control(&serde_json::json!({ "v": AUTH_VERSION, "ok": false, "error": "AUTH_FAILED" }))?;
        let _ = stream.write_all(&fail).await;
        return Err(AuthError::new("AUTH_FAILED", "requested auth mode unavailable"));
    };

    let auth_message = build_auth_message(
        &server_nonce_hex,
        &client_nonce_hex,
        &client_public_key_hex.to_ascii_lowercase(),
    );

    if !verify_scram_proof(&proof_bytes, &v.stored_key, &auth_message) {
        let err_code = if mode == CredentialMode::Pin {
            "PIN_ROTATED_OR_INVALID"
        } else {
            "AUTH_FAILED"
        };
        let fail = encode_control(&serde_json::json!({ "v": AUTH_VERSION, "ok": false, "error": err_code }))?;
        let _ = stream.write_all(&fail).await;
        return Err(AuthError::new("AUTH_FAILED", "SCRAM proof verification failed"));
    }

    let server_sig = compute_server_signature(&v.server_key, &auth_message);
    let wants_mux = cfg.allow_mux && resp.get("mux").is_some();
    let target_name = resp
        .get("target")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());

    let mut ok_msg = serde_json::Map::new();
    ok_msg.insert("v".into(), Value::from(AUTH_VERSION));
    ok_msg.insert("ok".into(), Value::from(true));
    ok_msg.insert("serverSig".into(), Value::from(hex::encode(server_sig)));

    if wants_mux {
        ok_msg.insert(
            "mux".into(),
            serde_json::json!({ "version": 1, "maxChannels": cfg.max_channels }),
        );
    }
    if let Some(ref t) = target_name {
        ok_msg.insert("target".into(), serde_json::json!({ "name": t }));
    }

    let ok_bytes = encode_control(&Value::Object(ok_msg))?;
    stream
        .write_all(&ok_bytes)
        .await
        .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e.to_string()))?;

    Ok(ServerHandshakeOutcome {
        mode,
        mux_enabled: wants_mux,
        target_name,
        compress_algorithm: None,
        leftover: proof_read.leftover,
    })
}
