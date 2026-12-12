use crate::crypto::{is_hex_64, scrypt_derive_32};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MIN_PASSPHRASE_LENGTH: usize = 12;

#[derive(Debug, Clone)]
pub struct GateKeyPair {
    pub seed: [u8; 32],
    pub public_key: [u8; 32],
}

impl GateKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let public_key = signing.verifying_key().to_bytes();
        Self { seed, public_key }
    }

    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, String> {
        let norm = seed_hex.trim().to_ascii_lowercase();
        if !is_hex_64(&norm) {
            return Err("seed must be 64 hex characters".into());
        }
        let bytes = hex::decode(&norm).map_err(|e| e.to_string())?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        Ok(Self::from_seed(seed))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key)
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    #[serde(rename = "N")]
    pub n: u32,
    pub r: u32,
    pub p: u32,
    pub keylen: usize,
    pub salt_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyFileRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kdf_params: Option<KdfParams>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iv_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ciphertext_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedClientKey {
    pub key_pair: GateKeyPair,
    pub seed_hex: String,
    pub public_key: String,
    pub created_at: Option<String>,
    pub encrypted: bool,
    pub path: PathBuf,
}

pub fn default_client_key_path() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".p2pgate").join("client-key.json")
}

pub fn expand_home(input: &str) -> PathBuf {
    let trimmed = input.trim();
    if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            let mut p = PathBuf::from(home);
            if trimmed.len() > 2 {
                p.push(&trimmed[2..]);
            }
            return p;
        }
    }
    PathBuf::from(trimmed)
}

pub fn encrypt_key_record(
    seed_hex: &str,
    public_key: &str,
    created_at: Option<String>,
    passphrase: &str,
) -> Result<KeyFileRecord, String> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LENGTH {
        return Err(format!(
            "client key passphrase must be at least {} characters",
            MIN_PASSPHRASE_LENGTH
        ));
    }
    let seed_bytes = hex::decode(seed_hex.trim()).map_err(|e| e.to_string())?;
    if seed_bytes.len() != 32 {
        return Err("seed must be 32 bytes".into());
    }

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut iv);

    let key_bytes = scrypt_derive_32(passphrase.as_bytes(), &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&iv);
    let combined = cipher
        .encrypt(nonce, seed_bytes.as_slice())
        .map_err(|e| format!("aes-256-gcm encrypt: {}", e))?;

    if combined.len() < 16 {
        return Err("unexpected ciphertext length".into());
    }
    let split = combined.len() - 16;
    let ciphertext = &combined[..split];
    let tag = &combined[split..];

    Ok(KeyFileRecord {
        version: Some(2),
        encrypted: Some(true),
        public_key: public_key.to_ascii_lowercase(),
        created_at,
        seed: None,
        kdf: Some("scrypt".into()),
        kdf_params: Some(KdfParams {
            n: 16384,
            r: 8,
            p: 1,
            keylen: 32,
            salt_hex: hex::encode(salt),
        }),
        cipher: Some("aes-256-gcm".into()),
        iv_hex: Some(hex::encode(iv)),
        tag_hex: Some(hex::encode(tag)),
        ciphertext_hex: Some(hex::encode(ciphertext)),
    })
}

pub fn decrypt_key_record(record: &KeyFileRecord, passphrase: &str) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("client key passphrase is required".into());
    }
    if record.version != Some(2)
        || record.kdf.as_deref() != Some("scrypt")
        || record.cipher.as_deref() != Some("aes-256-gcm")
    {
        return Err("encrypted client key file is malformed".into());
    }
    let kdf = record
        .kdf_params
        .as_ref()
        .ok_or_else(|| "missing kdfParams".to_string())?;
    let salt = hex::decode(kdf.salt_hex.trim()).map_err(|_| "invalid saltHex".to_string())?;
    let iv = hex::decode(record.iv_hex.as_deref().unwrap_or("").trim())
        .map_err(|_| "invalid ivHex".to_string())?;
    let tag = hex::decode(record.tag_hex.as_deref().unwrap_or("").trim())
        .map_err(|_| "invalid tagHex".to_string())?;
    let ciphertext = hex::decode(record.ciphertext_hex.as_deref().unwrap_or("").trim())
        .map_err(|_| "invalid ciphertextHex".to_string())?;

    if salt.len() != 16 || iv.len() != 12 || tag.len() != 16 || ciphertext.len() != 32 {
        return Err("encrypted client key field lengths are invalid".into());
    }

    let params = scrypt::Params::new(
        (kdf.n as f64).log2() as u8,
        kdf.r,
        kdf.p,
        kdf.keylen,
    )
    .map_err(|e| format!("invalid scrypt params: {}", e))?;
    let mut key_bytes = [0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), &salt, &params, &mut key_bytes)
        .map_err(|e| format!("scrypt failed: {}", e))?;

    let cipher = Aes256Gcm::new_from_slice(&key_bytes).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&iv);
    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let plain = cipher
        .decrypt(nonce, combined.as_slice())
        .map_err(|_| "client key passphrase is incorrect or the key file is damaged".to_string())?;
    if plain.len() != 32 {
        return Err("invalid decrypted seed length".into());
    }
    Ok(hex::encode(plain))
}

pub fn generate_client_key(key_path: &Path, passphrase: Option<&str>) -> Result<LoadedClientKey, String> {
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let kp = GateKeyPair::from_seed(seed);
    let seed_hex = kp.seed_hex();
    let public_key = kp.public_key_hex();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let created_at = Some(format!("{}Z", now_secs));

    let (record, encrypted) = match passphrase {
        Some(pass) => (
            encrypt_key_record(&seed_hex, &public_key, created_at.clone(), pass)?,
            true,
        ),
        None => (
            KeyFileRecord {
                version: None,
                encrypted: None,
                public_key: public_key.clone(),
                created_at: created_at.clone(),
                seed: Some(seed_hex.clone()),
                kdf: None,
                kdf_params: None,
                cipher: None,
                iv_hex: None,
                tag_hex: None,
                ciphertext_hex: None,
            },
            false,
        ),
    };

    let json = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
    fs::write(key_path, json).map_err(|e| format!("write {}: {}", key_path.display(), e))?;

    Ok(LoadedClientKey {
        key_pair: kp,
        seed_hex,
        public_key,
        created_at,
        encrypted,
        path: key_path.to_path_buf(),
    })
}

pub fn load_client_key(key_path: &Path, passphrase: Option<&str>) -> Result<LoadedClientKey, String> {
    let raw = fs::read_to_string(key_path)
        .map_err(|e| format!("client key file not found ({}): {}", key_path.display(), e))?;
    let clean = raw.trim_start_matches('\u{feff}');
    let record: KeyFileRecord = serde_json::from_str(clean)
        .map_err(|e| format!("client key file is not valid JSON: {}", e))?;

    let pub_hex = record.public_key.trim().to_ascii_lowercase();
    if !is_hex_64(&pub_hex) {
        return Err("client key file must contain a 64-character hex publicKey".into());
    }

    let encrypted = record.encrypted == Some(true);
    let seed_hex = if encrypted {
        decrypt_key_record(&record, passphrase.unwrap_or(""))?
    } else {
        let s = record.seed.as_deref().unwrap_or("").trim().to_ascii_lowercase();
        if !is_hex_64(&s) {
            return Err("client key file must contain 64-character hex seed".into());
        }
        s
    };

    let kp = GateKeyPair::from_seed_hex(&seed_hex)?;
    if kp.public_key_hex() != pub_hex {
        return Err("client key file is inconsistent (public key does not match seed)".into());
    }

    Ok(LoadedClientKey {
        key_pair: kp,
        seed_hex,
        public_key: pub_hex,
        created_at: record.created_at,
        encrypted,
        path: key_path.to_path_buf(),
    })
}

