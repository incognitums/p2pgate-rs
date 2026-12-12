use crate::crypto::{assert_master_secret, generate_master_secret, sha256_bytes};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn fingerprint(secret: &str) -> String {
    if secret.is_empty() {
        return String::new();
    }
    let digest = sha256_bytes(secret.as_bytes());
    hex::encode(&digest[..6]) // 12 hex chars matching p2pgate/src/master.js
}

#[derive(Debug, Clone)]
pub struct RotateMasterOutcome {
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub dry_run: bool,
    pub previous_fingerprint: String,
    pub fingerprint: String,
    pub master_secret: String,
}

pub fn rotate_master_secret(
    config_path: &Path,
    custom_secret: Option<&str>,
    backup: bool,
    dry_run: bool,
) -> Result<RotateMasterOutcome, String> {
    let raw = fs::read_to_string(config_path)
        .map_err(|e| format!("read config {}: {}", config_path.display(), e))?;
    let mut cfg: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("parse config {}: {}", config_path.display(), e))?;

    let current_secret = cfg
        .get("masterSecret")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let next_secret = match custom_secret {
        Some(s) => assert_master_secret(s)?,
        None => generate_master_secret(),
    };

    if next_secret == current_secret {
        return Err("the new masterSecret must differ from the current one".into());
    }

    let mut backup_path = None;
    if !dry_run {
        if backup {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let bp = PathBuf::from(format!("{}.bak-{}", config_path.display(), stamp));
            fs::copy(config_path, &bp)
                .map_err(|e| format!("backup config to {}: {}", bp.display(), e))?;
            backup_path = Some(bp);
        }

        let Some(obj) = cfg.as_object_mut() else {
            return Err("config root must be a JSON object".into());
        };
        obj.insert("masterSecret".into(), Value::String(next_secret.clone()));
        let formatted = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())? + "\n";
        let tmp = config_path.with_extension(format!("{}.tmp", std::process::id()));
        fs::write(&tmp, formatted).map_err(|e| e.to_string())?;
        fs::rename(&tmp, config_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
    }

    Ok(RotateMasterOutcome {
        config_path: config_path.to_path_buf(),
        backup_path,
        dry_run,
        previous_fingerprint: fingerprint(&current_secret),
        fingerprint: fingerprint(&next_secret),
        master_secret: next_secret,
    })
}
