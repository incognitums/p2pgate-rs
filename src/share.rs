use crate::crypto::is_hex_64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SHARE_VERSION: u32 = 1;
pub const SHARE_PREFIX: &str = "p2pgate://";
pub const SHARE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const DEFAULT_TTL_MS: u64 = 30 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareError {
    pub code: &'static str,
    pub message: String,
}

impl ShareError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for ShareError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharePayload {
    pub v: u32,
    pub s: String,
    pub p: String,
    pub t: String,
    pub port: u16,
    pub e: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedShare {
    pub version: u32,
    pub secret: String,
    pub password: String,
    pub target: String,
    pub port: u16,
    pub expires_at: u64,
}

pub fn generate_share_password(length: usize) -> String {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(length);
    for b in bytes {
        out.push(SHARE_ALPHABET[(b as usize) % SHARE_ALPHABET.len()] as char);
    }
    out
}

pub fn encode_share_link(
    secret: &str,
    password: &str,
    target: &str,
    port: u16,
    expires_at: u64,
) -> Result<String, ShareError> {
    let payload = SharePayload {
        v: SHARE_VERSION,
        s: secret.to_ascii_lowercase(),
        p: password.to_string(),
        t: target.to_string(),
        port,
        e: expires_at,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| ShareError::new("SHARE_ENCODE_FAILED", e.to_string()))?;
    Ok(format!("{}{}", SHARE_PREFIX, URL_SAFE_NO_PAD.encode(json)))
}

pub fn decode_share_link(link: &str, now_ms_override: Option<u64>) -> Result<DecodedShare, ShareError> {
    let trimmed = link.trim();
    let Some(start) = trimmed.find(SHARE_PREFIX) else {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link must start with p2pgate://",
        ));
    };
    let mut text = &trimmed[start..];
    if let Some(ws) = text.find(char::is_whitespace) {
        text = &text[..ws];
    }
    text = text.trim_end_matches(&['"', '\'', '<', '>'][..]);

    let encoded = &text[SHARE_PREFIX.len()..];
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ShareError::new("SHARE_LINK_INVALID", "share link is not valid base64url"))?;
    let body: SharePayload = serde_json::from_slice(&raw)
        .map_err(|_| ShareError::new("SHARE_LINK_INVALID", "share link is not valid JSON"))?;

    if body.v != SHARE_VERSION {
        return Err(ShareError::new(
            "SHARE_LINK_VERSION",
            "unsupported share link version",
        ));
    }
    if !is_hex_64(&body.s) {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link has an invalid secret",
        ));
    }
    if body.p.len() < 8 || body.p.len() > 128 {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link has an invalid password",
        ));
    }
    if body.t.is_empty()
        || body.t.len() > 32
        || !body
            .t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link has an invalid target",
        ));
    }
    if body.port == 0 {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link has an invalid port",
        ));
    }
    if body.e == 0 {
        return Err(ShareError::new(
            "SHARE_LINK_INVALID",
            "share link has an invalid expiry",
        ));
    }

    let now_ms = now_ms_override.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    });
    if now_ms > body.e {
        return Err(ShareError::new(
            "SHARE_LINK_EXPIRED",
            "share link has expired",
        ));
    }

    Ok(DecodedShare {
        version: body.v,
        secret: body.s.to_ascii_lowercase(),
        password: body.p,
        target: body.t,
        port: body.port,
        expires_at: body.e,
    })
}
