use crate::auth_guard::AuthGuard;
use crate::config_loader::{load_and_validate_config, summarize_config};
use crate::keygen::{default_client_key_path, expand_home, load_client_key};
use serde::Serialize;
use serde_json::Value;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub level: &'static str,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
    pub summary: Option<Value>,
}

pub fn run_doctor(config_path: &Path) -> DoctorReport {
    let mut checks = Vec::new();
    let mut has_error = false;

    let mut add = |level: &'static str, title: &str, detail: String| {
        if level == "error" {
            has_error = true;
        }
        checks.push(DoctorCheck {
            level,
            title: title.to_string(),
            detail,
        });
    };

    let cfg = match load_and_validate_config(config_path) {
        Ok(c) => {
            add(
                "ok",
                "Config loaded and valid",
                format!("path: {} (mode={})", config_path.display(), c.mode),
            );
            Some(c)
        }
        Err(e) => {
            add("error", "Config invalid or missing", e);
            None
        }
    };

    let key_path = cfg
        .as_ref()
        .and_then(|c| c.client_key_path.as_deref())
        .map(expand_home)
        .unwrap_or_else(default_client_key_path);

    if key_path.exists() {
        match load_client_key(&key_path, None) {
            Ok(loaded) => add(
                "ok",
                "Client key valid (plaintext)",
                format!("publicKey: {}", loaded.public_key),
            ),
            Err(e) if e.contains("passphrase") => add(
                "ok",
                "Client key present (encrypted v2)",
                format!("path: {}", key_path.display()),
            ),
            Err(e) => add("error", "Client key invalid", e),
        }
    } else {
        add(
            "warn",
            "Client key not generated yet",
            format!("path: {}", key_path.display()),
        );
    }

    if let Some(ref c) = cfg {
        if c.mode == "server" {
            let addr = format!("127.0.0.1:{}", c.target_port);
            match TcpStream::connect_timeout(
                &addr.parse().unwrap(),
                Duration::from_millis(500),
            ) {
                Ok(_) => add("ok", "Server target port reachable", addr),
                Err(e) => add(
                    "warn",
                    "Server target port not listening",
                    format!("{} ({})", addr, e),
                ),
            }
        } else {
            let addr = format!("127.0.0.1:{}", c.local_port);
            match TcpListener::bind(&addr) {
                Ok(_) => add("ok", "Client localPort available", addr),
                Err(e) => add(
                    "warn",
                    "Client localPort in use",
                    format!("{} ({})", addr, e),
                ),
            }
        }
    }

    let lockout_path = AuthGuard::default_state_path();
    let mut guard = AuthGuard::new(lockout_path);
    if guard.load_from_disk().is_ok() {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let locked_count = guard
            .state
            .clients
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .filter(|k| guard.get_status(k, now_ms).locked)
            .count();
        add(
            "ok",
            "AuthGuard lockout state readable",
            format!("activeLockouts={}", locked_count),
        );
    }

    let summary = cfg.as_ref().map(summarize_config);
    DoctorReport {
        ok: !has_error,
        checks,
        summary,
    }
}
