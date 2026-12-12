use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_STRING_LENGTH: usize = 256;

pub fn default_audit_log_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".p2pgate").join("audit.log")
}

fn is_forbidden_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const FORBIDDEN: [&str; 8] = [
        "pin",
        "password",
        "passphrase",
        "secret",
        "seed",
        "verifier",
        "token",
        "private",
    ];
    FORBIDDEN.iter().any(|word| lower.contains(word))
}

fn truncate_str(s: &str) -> String {
    if s.chars().count() > MAX_STRING_LENGTH {
        let prefix: String = s.chars().take(MAX_STRING_LENGTH).collect();
        format!("{}...", prefix)
    } else {
        s.to_string()
    }
}

pub fn sanitize_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    let mut safe = Map::new();
    for (key, value) in fields {
        if key == "source" || key == "event" || key == "ts" {
            continue;
        }
        if is_forbidden_key(key) {
            continue;
        }
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {
                safe.insert(key.clone(), value.clone());
            }
            Value::String(s) => {
                safe.insert(key.clone(), Value::String(truncate_str(s)));
            }
            Value::Array(arr) => {
                let filtered: Vec<Value> = arr
                    .iter()
                    .filter(|v| v.is_string() || v.is_number())
                    .take(20)
                    .map(|v| match v {
                        Value::String(s) => Value::String(truncate_str(s)),
                        other => other.clone(),
                    })
                    .collect();
                safe.insert(key.clone(), Value::Array(filtered));
            }
            Value::Object(_) => {}
        }
    }
    safe
}

pub struct AuditLog {
    pub enabled: bool,
    pub file_path: PathBuf,
    pub max_bytes: u64,
    lock: Mutex<()>,
}

impl AuditLog {
    pub fn new(enabled: bool, file_path: PathBuf, max_bytes: u64) -> Self {
        Self {
            enabled,
            file_path,
            max_bytes: if max_bytes > 0 {
                max_bytes
            } else {
                DEFAULT_AUDIT_MAX_BYTES
            },
            lock: Mutex::new(()),
        }
    }

    pub fn init(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let _guard = self.lock.lock().map_err(|_| "audit lock poisoned".to_string())?;
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
            .map_err(|e| format!("open {}: {}", self.file_path.display(), e))?;
        self.rotate_if_needed_locked()?;
        Ok(())
    }

    fn rotate_if_needed_locked(&self) -> Result<(), String> {
        let Ok(meta) = fs::metadata(&self.file_path) else {
            return Ok(());
        };
        if meta.len() < self.max_bytes {
            return Ok(());
        }
        let rotated = PathBuf::from(format!("{}.1", self.file_path.display()));
        let _ = fs::remove_file(&rotated);
        fs::rename(&self.file_path, &rotated)
            .map_err(|e| format!("rotate {}: {}", self.file_path.display(), e))?;
        Ok(())
    }

    pub fn record(&self, event: &str, source: &str, fields: &Map<String, Value>) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let _guard = self.lock.lock().map_err(|_| "audit lock poisoned".to_string())?;
        if let Some(parent) = self.file_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        self.rotate_if_needed_locked()?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut entry = Map::new();
        entry.insert("ts".into(), Value::String(format!("{}Z", now_ms)));
        entry.insert("event".into(), Value::String(truncate_str(event)));
        entry.insert("source".into(), Value::String(truncate_str(source)));
        for (k, v) in sanitize_fields(fields) {
            entry.insert(k, v);
        }

        let line = serde_json::to_string(&Value::Object(entry)).map_err(|e| e.to_string())? + "\n";
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file_path)
            .map_err(|e| e.to_string())?;
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }
}
