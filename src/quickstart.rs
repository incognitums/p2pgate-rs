use crate::config_loader::{
    default_config_dir, AuditLogConfig, AuthPinConfig, GateConfigFile, SocksConfig,
};
use crate::crypto::{derive_scram_verifier, generate_master_secret, SESSION_PIN_ALPHABET};
use crate::keygen::default_client_key_path;
use rand::RngCore;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const CONNECTION_PASSWORD_LENGTH: usize = 24;

pub fn generate_connection_password(length: usize) -> String {
    let mut buf = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(length);
    for b in buf {
        out.push(SESSION_PIN_ALPHABET[(b as usize) % SESSION_PIN_ALPHABET.len()] as char);
    }
    out
}

pub struct GeneratedServerSetup {
    pub password: String,
    pub master_secret: String,
    pub config: GateConfigFile,
}

pub fn create_server_password_config(target_port: u16, local_port: u16) -> Result<GeneratedServerSetup, String> {
    let password = generate_connection_password(CONNECTION_PASSWORD_LENGTH);
    let verifier = derive_scram_verifier(&password, None)?;
    let master_secret = generate_master_secret();
    let cfg_dir = default_config_dir();

    let verifier_json = serde_json::to_value(verifier.to_serialized()).map_err(|e| e.to_string())?;

    let config = GateConfigFile {
        mode: "server".into(),
        master_secret: master_secret.clone(),
        auth_mode: "password".into(),
        target_host: "127.0.0.1".into(),
        target_port,
        local_port,
        client_key_path: Some(default_client_key_path().to_string_lossy().into_owned()),
        allowed_client_keys: Vec::new(),
        verification_mode: "hybrid".into(),
        trusted_devices_file: Some(cfg_dir.join("trusted_devices").to_string_lossy().into_owned()),
        audit_log: AuditLogConfig {
            enabled: true,
            path: Some(cfg_dir.join("audit.log").to_string_lossy().into_owned()),
            max_bytes: 5 * 1024 * 1024,
        },
        targets: None,
        default_target: None,
        socks: SocksConfig::default(),
        socks5_port: None,
        auth_pin: AuthPinConfig {
            enabled: true,
            unattended: Some(verifier_json),
        },
        extra: serde_json::Map::new(),
    };

    Ok(GeneratedServerSetup {
        password,
        master_secret,
        config,
    })
}

pub fn create_client_password_config(master_secret: &str, local_port: u16) -> GateConfigFile {
    let cfg_dir = default_config_dir();
    GateConfigFile {
        mode: "client".into(),
        master_secret: master_secret.trim().to_ascii_lowercase(),
        auth_mode: "password".into(),
        target_host: "127.0.0.1".into(),
        target_port: 8022,
        local_port,
        client_key_path: Some(default_client_key_path().to_string_lossy().into_owned()),
        allowed_client_keys: Vec::new(),
        verification_mode: "hybrid".into(),
        trusted_devices_file: Some(cfg_dir.join("trusted_devices").to_string_lossy().into_owned()),
        audit_log: AuditLogConfig {
            enabled: true,
            path: Some(cfg_dir.join("audit.log").to_string_lossy().into_owned()),
            max_bytes: 5 * 1024 * 1024,
        },
        targets: Some(BTreeMap::new()),
        default_target: None,
        socks: SocksConfig::default(),
        socks5_port: None,
        auth_pin: AuthPinConfig {
            enabled: true,
            unattended: None,
        },
        extra: serde_json::Map::new(),
    }
}

pub fn write_quickstart_file(
    out_path: &Path,
    config_path: &Path,
    master_secret: &str,
    password: &str,
    target_port: u16,
) -> Result<PathBuf, String> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let content = format!(
        "p2pgate quickstart credentials\n\nconfig: {}\nmasterSecret: {}\npassword: {}\ntargetPort: {}\n\nClient:\n  p2pgate connect -s {} -p <password>\n\nKeep this file private. Delete it after copying the credentials.\n",
        config_path.display(),
        master_secret,
        password,
        target_port,
        master_secret
    );
    fs::write(out_path, content).map_err(|e| e.to_string())?;
    Ok(out_path.to_path_buf())
}
