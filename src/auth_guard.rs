use crate::crypto::is_hex_64;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ClientLockRecord {
    #[serde(default)]
    pub failure_times: Vec<u64>,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub suspended_until: u64,
    #[serde(default)]
    pub level: u32,
    #[serde(default)]
    pub last_failure_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockoutStateFile {
    pub version: u32,
    pub clients: HashMap<String, ClientLockRecord>,
}

impl Default for LockoutStateFile {
    fn default() -> Self {
        Self {
            version: 1,
            clients: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientLockStatus {
    pub key: String,
    pub failures: usize,
    pub locked: bool,
    pub permanent: bool,
    pub suspended_until: u64,
    pub remaining_ms: Option<u64>,
    pub level: u32,
    pub revoked: bool,
    pub reason: String,
}

pub struct AuthGuard {
    pub state_path: PathBuf,
    pub max_concurrent: usize,
    pub window_ms: u64,
    pub state: LockoutStateFile,
    pub active_keys: HashSet<String>,
    pub active_total: usize,
}

impl AuthGuard {
    pub fn new(state_path: PathBuf) -> Self {
        Self {
            state_path,
            max_concurrent: 3,
            window_ms: WINDOW_MS,
            state: LockoutStateFile::default(),
            active_keys: HashSet::new(),
            active_total: 0,
        }
    }

    pub fn load_from_disk(&mut self) -> Result<(), String> {
        if !self.state_path.exists() {
            self.state = LockoutStateFile::default();
            return Ok(());
        }
        let raw = fs::read_to_string(&self.state_path).map_err(|e| e.to_string())?;
        let parsed: LockoutStateFile = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .unwrap_or_default();
        let mut clients = HashMap::new();
        for (k, rec) in parsed.clients {
            if is_hex_64(&k) {
                clients.insert(k.to_ascii_lowercase(), rec);
            }
        }
        self.state = LockoutStateFile {
            version: 1,
            clients,
        };
        Ok(())
    }

    pub fn save_to_disk(&self) -> Result<(), String> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&self.state).map_err(|e| e.to_string())? + "\n";
        fs::write(&self.state_path, json).map_err(|e| e.to_string())
    }

    pub fn get_status(&mut self, key_hex: &str, now_ms: u64) -> ClientLockStatus {
        let key = key_hex.to_ascii_lowercase();
        let Some(rec) = self.state.clients.get_mut(&key) else {
            return ClientLockStatus {
                key,
                failures: 0,
                locked: false,
                permanent: false,
                suspended_until: 0,
                remaining_ms: Some(0),
                level: 0,
                revoked: false,
                reason: String::new(),
            };
        };
        rec.failure_times
            .retain(|&t| t > now_ms.saturating_sub(self.window_ms) && t <= now_ms);
        let failures = rec.failure_times.len();
        let permanent = rec.suspended;
        let locked = permanent || rec.suspended_until > now_ms;
        let remaining_ms = if permanent {
            None
        } else {
            Some(rec.suspended_until.saturating_sub(now_ms))
        };

        ClientLockStatus {
            key,
            failures,
            locked,
            permanent,
            suspended_until: rec.suspended_until,
            remaining_ms,
            level: rec.level,
            revoked: rec.revoked,
            reason: rec.reason.clone(),
        }
    }

    pub fn record_failure(&mut self, key_hex: &str, now_ms: u64) -> ClientLockStatus {
        let key = key_hex.to_ascii_lowercase();
        let rec = self.state.clients.entry(key.clone()).or_default();
        rec.failure_times
            .retain(|&t| t > now_ms.saturating_sub(self.window_ms) && t <= now_ms);
        let prev = rec.failure_times.len();
        rec.failure_times.push(now_ms);
        let count = rec.failure_times.len();

        if prev < 10 && count >= 10 {
            rec.level = 10;
            rec.suspended = true;
            rec.suspended_until = 0;
        } else if prev < 6 && count >= 6 {
            rec.level = 6;
            rec.suspended = false;
            rec.suspended_until = now_ms + 6 * 60 * 60 * 1000;
        } else if prev < 3 && count >= 3 {
            rec.level = 3;
            rec.suspended = false;
            rec.suspended_until = now_ms + 15 * 60 * 1000;
        }

        rec.last_failure_at = now_ms;
        rec.updated_at = now_ms;
        self.get_status(&key, now_ms)
    }

    pub fn record_success(&mut self, key_hex: &str, now_ms: u64) -> bool {
        let status = self.get_status(key_hex, now_ms);
        if status.locked {
            return false;
        }
        self.state.clients.remove(&key_hex.to_ascii_lowercase());
        true
    }

    pub fn revoke(&mut self, key_hex: &str, reason: &str, now_ms: u64) -> ClientLockStatus {
        let key = key_hex.to_ascii_lowercase();
        let rec = self.state.clients.entry(key.clone()).or_default();
        rec.suspended = true;
        rec.suspended_until = 0;
        rec.revoked = true;
        rec.reason = reason.to_string();
        rec.updated_at = now_ms;
        self.get_status(&key, now_ms)
    }

    pub fn unlock(&mut self, key_hex: &str) -> bool {
        self.state
            .clients
            .remove(&key_hex.to_ascii_lowercase())
            .is_some()
    }

    pub fn default_state_path() -> PathBuf {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        home.join(".p2pgate").join("lockout-state.json")
    }
}

pub fn load_guard_from(path: &Path) -> Result<AuthGuard, String> {
    let mut g = AuthGuard::new(path.to_path_buf());
    g.load_from_disk()?;
    Ok(g)
}
