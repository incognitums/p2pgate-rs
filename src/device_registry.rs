use crate::crypto::is_hex_64;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationMode {
    Hybrid,
    KeyOnly,
    TwoStep,
}

impl VerificationMode {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("hybrid").trim().to_ascii_lowercase().as_str() {
            "" | "hybrid" => Ok(Self::Hybrid),
            "key-only" => Ok(Self::KeyOnly),
            "two-step" => Ok(Self::TwoStep),
            other => Err(format!(
                "verificationMode must be hybrid, key-only, or two-step (got {})",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceProfile {
    Trusted,
    Scram,
}

#[derive(Debug, Clone)]
pub struct DeviceEntry {
    pub key: String,
    pub profile: DeviceProfile,
    pub label: String,
    pub expires_text: String,
    pub expires_at_ms: Option<u64>,
    pub from_file: bool,
    pub permissions_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Fastpath,
    Challenge,
    Decline(&'static str),
}

pub fn parse_device_line(line: &str) -> Result<Option<DeviceEntry>, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if is_hex_64(parts[0]) {
        let key = parts[0].to_ascii_lowercase();
        let label = parts[1..].join(" ");
        return Ok(Some(DeviceEntry {
            key,
            profile: DeviceProfile::Scram,
            label,
            expires_text: String::new(),
            expires_at_ms: None,
            from_file: true,
            permissions_ok: true,
        }));
    }

    if parts.len() < 2 || !is_hex_64(parts[1]) {
        return Err("invalid or missing 64-char public key".into());
    }

    let options_token = parts[0];
    let key = parts[1].to_ascii_lowercase();
    let label = parts[2..].join(" ");

    let mut profile = DeviceProfile::Scram;
    let mut profile_seen = false;
    let mut expires_text = String::new();
    let mut expires_at_ms = None;

    for raw_tok in options_token.split(',') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if tok == "trusted" || tok == "scram" {
            if profile_seen {
                return Err("duplicate profile option".into());
            }
            profile = if tok == "trusted" {
                DeviceProfile::Trusted
            } else {
                DeviceProfile::Scram
            };
            profile_seen = true;
            continue;
        }
        if let Some(exp) = tok.strip_prefix("expires=") {
            if expires_at_ms.is_some() {
                return Err("duplicate expires option".into());
            }
            expires_text = exp.to_string();
            expires_at_ms = Some(parse_iso_timestamp_ms(exp)?);
            continue;
        }
        return Err(format!("unknown option: {}", tok));
    }

    Ok(Some(DeviceEntry {
        key,
        profile,
        label,
        expires_text,
        expires_at_ms,
        from_file: true,
        permissions_ok: true,
    }))
}

pub fn parse_iso_timestamp_ms(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    let base = trimmed
        .strip_suffix('Z')
        .ok_or_else(|| "expires must end with Z (UTC ISO-8601)".to_string())?;
    let (date_part, time_part) = base
        .split_once('T')
        .ok_or_else(|| "invalid ISO timestamp".to_string())?;
    let d: Vec<i64> = date_part
        .split('-')
        .map(|p| p.parse::<i64>().map_err(|_| "invalid date".to_string()))
        .collect::<Result<_, _>>()?;
    let t_clean = time_part.split('.').next().unwrap_or(time_part);
    let t: Vec<i64> = t_clean
        .split(':')
        .map(|p| p.parse::<i64>().map_err(|_| "invalid time".to_string()))
        .collect::<Result<_, _>>()?;
    if d.len() != 3 || t.len() != 3 {
        return Err("invalid ISO timestamp components".into());
    }
    let days = days_from_civil(d[0], d[1] as u32, d[2] as u32);
    let secs = days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2];
    if secs < 0 {
        return Err("timestamp before 1970".into());
    }
    Ok((secs as u64) * 1000)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

pub fn evaluate_device_policy(
    entry: Option<&DeviceEntry>,
    mode: VerificationMode,
    now_ms: u64,
    interactive: bool,
    has_fallback: bool,
) -> PolicyDecision {
    let Some(e) = entry else {
        return PolicyDecision::Decline("unlisted");
    };
    let active = e.expires_at_ms.map(|exp| exp > now_ms).unwrap_or(true);
    if !active {
        return PolicyDecision::Decline("expired");
    }

    match mode {
        VerificationMode::KeyOnly => {
            if e.from_file && !e.permissions_ok {
                return PolicyDecision::Decline("insecure_registry");
            }
            PolicyDecision::Fastpath
        }
        VerificationMode::TwoStep => {
            if !interactive && !has_fallback {
                return PolicyDecision::Decline("interactive_unavailable");
            }
            PolicyDecision::Challenge
        }
        VerificationMode::Hybrid => {
            if e.profile == DeviceProfile::Trusted && e.permissions_ok {
                return PolicyDecision::Fastpath;
            }
            if !interactive && !has_fallback {
                return PolicyDecision::Decline("interactive_unavailable");
            }
            PolicyDecision::Challenge
        }
    }
}

pub struct DeviceRegistry {
    pub file_path: PathBuf,
    pub verification_mode: VerificationMode,
    pub entries: HashMap<String, DeviceEntry>,
}

impl DeviceRegistry {
    pub fn new(file_path: PathBuf, verification_mode: VerificationMode, config_keys: &[String]) -> Self {
        let mut entries = HashMap::new();
        for k in config_keys {
            if is_hex_64(k.trim()) {
                let norm = k.trim().to_ascii_lowercase();
                entries.insert(
                    norm.clone(),
                    DeviceEntry {
                        key: norm,
                        profile: DeviceProfile::Scram,
                        label: String::new(),
                        expires_text: String::new(),
                        expires_at_ms: None,
                        from_file: false,
                        permissions_ok: true,
                    },
                );
            }
        }
        Self {
            file_path,
            verification_mode,
            entries,
        }
    }

    pub fn load_file(&mut self) -> Result<(), String> {
        if !self.file_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(&self.file_path).map_err(|e| e.to_string())?;
        for (idx, line) in raw.lines().enumerate() {
            match parse_device_line(line) {
                Ok(Some(entry)) => {
                    self.entries.insert(entry.key.clone(), entry);
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(format!("trusted_devices line {}: {}", idx + 1, e));
                }
            }
        }
        Ok(())
    }

    pub fn evaluate(&self, key_hex: &str, now_ms: u64, interactive: bool, has_fallback: bool) -> PolicyDecision {
        let norm = key_hex.trim().to_ascii_lowercase();
        evaluate_device_policy(
            self.entries.get(&norm),
            self.verification_mode,
            now_ms,
            interactive,
            has_fallback,
        )
    }
}
