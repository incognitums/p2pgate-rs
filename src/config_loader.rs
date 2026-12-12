use crate::crypto::is_hex_64;
use crate::master::fingerprint;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetConfigEntry {
    #[serde(default = "default_localhost")]
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub allow: Option<Vec<String>>,
}

fn default_localhost() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_audit_bytes")]
    pub max_bytes: u64,
}

fn default_true() -> bool {
    true
}

fn default_audit_bytes() -> u64 {
    5 * 1024 * 1024
}

impl Default for AuditLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: None,
            max_bytes: default_audit_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SocksConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthPinConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub unattended: Option<Value>,
}

impl Default for AuthPinConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            unattended: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateConfigFile {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub master_secret: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default = "default_localhost")]
    pub target_host: String,
    #[serde(default = "default_port")]
    pub target_port: u16,
    #[serde(default = "default_port")]
    pub local_port: u16,
    #[serde(default)]
    pub client_key_path: Option<String>,
    #[serde(default)]
    pub allowed_client_keys: Vec<String>,
    #[serde(default = "default_verif_mode")]
    pub verification_mode: String,
    #[serde(default)]
    pub trusted_devices_file: Option<String>,
    #[serde(default)]
    pub audit_log: AuditLogConfig,
    #[serde(default)]
    pub targets: Option<BTreeMap<String, TargetConfigEntry>>,
    #[serde(default)]
    pub default_target: Option<String>,
    #[serde(default)]
    pub socks: SocksConfig,
    #[serde(default)]
    pub socks5_port: Option<u16>,
    #[serde(default)]
    pub auth_pin: AuthPinConfig,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_mode() -> String {
    "server".into()
}
fn default_auth_mode() -> String {
    "password".into()
}
fn default_port() -> u16 {
    8022
}
fn default_verif_mode() -> String {
    "hybrid".into()
}

pub fn default_config_dir() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".p2pgate")
}

pub fn default_config_path() -> PathBuf {
    default_config_dir().join("config.json")
}

pub fn load_and_validate_config(path: &Path) -> Result<GateConfigFile, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("cannot read config {}: {}", path.display(), e))?;
    let mut cfg: GateConfigFile = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("invalid JSON in {}: {}", path.display(), e))?;

    cfg.mode = cfg.mode.trim().to_ascii_lowercase();
    if cfg.mode != "server" && cfg.mode != "client" {
        return Err("mode must be 'server' or 'client'".into());
    }

    cfg.master_secret = cfg.master_secret.trim().to_ascii_lowercase();
    if !is_hex_64(&cfg.master_secret) {
        return Err("masterSecret must be 64 hexadecimal characters".into());
    }

    if cfg.target_host.trim() != "127.0.0.1" {
        return Err("targetHost must be 127.0.0.1".into());
    }
    if cfg.target_port == 0 {
        return Err("targetPort must be between 1 and 65535".into());
    }

    Ok(cfg)
}

pub fn save_config(path: &Path, cfg: &GateConfigFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())? + "\n";
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

pub fn redact_config_json(cfg: &GateConfigFile) -> Value {
    let mut val = serde_json::to_value(cfg).unwrap_or(Value::Null);
    if let Some(obj) = val.as_object_mut() {
        if !cfg.master_secret.is_empty() {
            obj.insert(
                "masterSecret".into(),
                Value::String(format!("<redacted sha256:{}>", fingerprint(&cfg.master_secret))),
            );
        }
        if let Some(pin_obj) = obj.get_mut("authPin").and_then(|v| v.as_object_mut()) {
            let marker = if cfg.auth_pin.unattended.is_some() {
                Value::String("<scram-verifier:set>".into())
            } else {
                Value::Null
            };
            pin_obj.insert("unattended".into(), marker);
        }
    }
    val
}

pub fn summarize_config(cfg: &GateConfigFile) -> Value {
    let targets: Vec<String> = cfg
        .targets
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    serde_json::json!({
        "mode": cfg.mode,
        "authMode": cfg.auth_mode,
        "verificationMode": cfg.verification_mode,
        "targetPort": cfg.target_port,
        "defaultTarget": cfg.default_target,
        "targets": targets,
        "socks": {
            "enabled": cfg.socks.enabled,
            "allowEntries": cfg.socks.allow.len(),
        },
        "masterSecretFingerprint": fingerprint(&cfg.master_secret),
    })
}
