use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRecord {
    pub master_secret: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    #[serde(default)]
    pub socks5_port: Option<u16>,
    #[serde(default = "default_target_port")]
    pub target_port: u16,
    #[serde(default)]
    pub saved_at: Option<String>,
}

fn default_local_port() -> u16 {
    8022
}

fn default_target_port() -> u16 {
    8022
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsFile {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub hosts: BTreeMap<String, HostRecord>,
}

fn default_version() -> u32 {
    1
}

impl Default for HostsFile {
    fn default() -> Self {
        Self {
            version: 1,
            hosts: BTreeMap::new(),
        }
    }
}

pub fn default_hosts_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".p2pgate").join("hosts.json")
}

pub fn assert_alias(alias: &str) -> Result<String, String> {
    let clean = alias.trim().trim_start_matches('@');
    if clean.is_empty()
        || clean.len() > 32
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("alias must be 1-32 chars: A-Z a-z 0-9 _ -".into());
    }
    Ok(clean.to_string())
}

pub fn read_hosts_file(path: &Path) -> Result<HostsFile, String> {
    if !path.exists() {
        return Ok(HostsFile::default());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let parsed: HostsFile = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("invalid JSON in {}: {}", path.display(), e))?;
    Ok(HostsFile {
        version: 1,
        hosts: parsed.hosts,
    })
}

pub fn write_hosts_file(data: &HostsFile, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let payload = serde_json::to_string_pretty(&HostsFile {
        version: 1,
        hosts: data.hosts.clone(),
    })
    .map_err(|e| e.to_string())?
        + "\n";
    fs::write(&tmp, payload).map_err(|e| format!("write temp {}: {}", tmp.display(), e))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {}", tmp.display(), path.display(), e)
    })
}

pub fn set_host(alias: &str, mut record: HostRecord, path: &Path) -> Result<HostRecord, String> {
    let key = assert_alias(alias)?;
    let mut file = read_hosts_file(path)?;
    if record.saved_at.is_none() {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        record.saved_at = Some(format!("{}Z", secs));
    }
    file.hosts.insert(key, record.clone());
    write_hosts_file(&file, path)?;
    Ok(record)
}

pub fn get_host(alias: &str, path: &Path) -> Result<HostRecord, String> {
    let key = assert_alias(alias)?;
    let file = read_hosts_file(path)?;
    file.hosts
        .get(&key)
        .cloned()
        .ok_or_else(|| format!("unknown host alias \"{}\"", key))
}

pub fn delete_host(alias: &str, path: &Path) -> Result<(), String> {
    let key = assert_alias(alias)?;
    let mut file = read_hosts_file(path)?;
    if file.hosts.remove(&key).is_none() {
        return Err(format!("unknown host alias \"{}\"", key));
    }
    write_hosts_file(&file, path)
}
