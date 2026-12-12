use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SLOT_MS: u64 = 3_600_000;
pub const HKDF_SALT: &[u8] = b"p2pgate-v1-rolling-slot";
pub const SESSION_PIN_LENGTH: usize = 10;
pub const SESSION_PIN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub const SCRYPT_LOG_N: u8 = 14; // 2^14 = 16384
pub const SCRYPT_R: u32 = 8;
pub const SCRYPT_P: u32 = 1;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialMode {
    Pin,
    Pwd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedCredential {
    pub mode: CredentialMode,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerializedScramVerifier {
    pub salt_hex: String,
    pub stored_key_hex: String,
    pub server_key_hex: String,
}

#[derive(Debug, Clone)]
pub struct ScramVerifier {
    pub salt: Vec<u8>,
    pub salt_hex: String,
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
    pub stored_key_hex: String,
    pub server_key_hex: String,
}

impl ScramVerifier {
    pub fn to_serialized(&self) -> SerializedScramVerifier {
        SerializedScramVerifier {
            salt_hex: self.salt_hex.clone(),
            stored_key_hex: self.stored_key_hex.clone(),
            server_key_hex: self.server_key_hex.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedScramVerifier {
    pub salt: Vec<u8>,
    pub salt_hex: String,
    pub stored_key: [u8; 32],
    pub stored_key_hex: String,
    pub server_key: [u8; 32],
    pub server_key_hex: String,
}

pub fn is_hex_64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn assert_master_secret(value: &str) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase();
    if !is_hex_64(&normalized) {
        return Err("masterSecret must be exactly 64 hexadecimal characters (32 random bytes)".into());
    }
    let bytes = hex::decode(&normalized).map_err(|e| e.to_string())?;
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for b in bytes {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    if distinct < 8 {
        return Err("masterSecret looks weak (too many repeated bytes)".into());
    }
    Ok(normalized)
}

pub fn generate_master_secret() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn get_slot(timestamp_ms: u64) -> u64 {
    timestamp_ms / SLOT_MS
}

pub fn derive_slot_seed(master_secret: &str, slot: u64) -> Result<[u8; 32], String> {
    let normalized = assert_master_secret(master_secret)?;
    let ikm = hex::decode(normalized).map_err(|e| e.to_string())?;
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let info = format!("slot:{}", slot);
    let mut okm = [0u8; 32];
    hk.expand(info.as_bytes(), &mut okm)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    Ok(okm)
}

pub fn generate_session_pin() -> String {
    let mut rng = rand::thread_rng();
    let mut buf = [0u8; SESSION_PIN_LENGTH];
    rng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(SESSION_PIN_LENGTH);
    for b in buf {
        let idx = (b as usize) % SESSION_PIN_ALPHABET.len();
        out.push(SESSION_PIN_ALPHABET[idx] as char);
    }
    out
}

pub fn format_session_pin(pin: &str) -> String {
    if pin.len() != SESSION_PIN_LENGTH {
        return pin.to_string();
    }
    format!("{}-{}", &pin[..5], &pin[5..])
}

/// v1.2 credential classification:
///   - >= 12 chars -> unattended password, case-sensitive and not stripped (MUST check first!)
///   - 10 chars -> session PIN, uppercased
///   - 5+5 chars with one hyphen -> session PIN, hyphen removed and uppercased
pub fn classify_credential(input: &str) -> Result<ClassifiedCredential, String> {
    let trimmed = input.trim();
    let char_count = trimmed.chars().count();

    if char_count >= 12 {
        return Ok(ClassifiedCredential {
            mode: CredentialMode::Pwd,
            secret: trimmed.to_string(),
        });
    }

    if trimmed.len() == 10 && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(ClassifiedCredential {
            mode: CredentialMode::Pin,
            secret: trimmed.to_ascii_uppercase(),
        });
    }

    if trimmed.len() == 11 {
        let bytes = trimmed.as_bytes();
        if bytes[5] == b'-'
            && bytes[..5].iter().all(|b| b.is_ascii_alphanumeric())
            && bytes[6..].iter().all(|b| b.is_ascii_alphanumeric())
        {
            let mut joined = String::with_capacity(10);
            joined.push_str(&trimmed[..5].to_ascii_uppercase());
            joined.push_str(&trimmed[6..].to_ascii_uppercase());
            return Ok(ClassifiedCredential {
                mode: CredentialMode::Pin,
                secret: joined,
            });
        }
    }

    Err("credential must be a 10-character PIN or a password of at least 12 characters".into())
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn xor_32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = left[i] ^ right[i];
    }
    out
}

pub fn timing_safe_equal_hex(left: &str, right: &str) -> bool {
    if !is_hex_64(left) || !is_hex_64(right) {
        return false;
    }
    let Ok(a) = hex::decode(left) else { return false };
    let Ok(b) = hex::decode(right) else { return false };
    a.ct_eq(&b).into()
}

pub fn scrypt_derive_32(password: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    let params = ScryptParams::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32)
        .map_err(|e| format!("scrypt params: {}", e))?;
    let mut dk = [0u8; 32];
    scrypt(password, salt, &params, &mut dk)
        .map_err(|e| format!("scrypt derive: {}", e))?;
    Ok(dk)
}

pub fn derive_scram_verifier(secret: &str, salt: Option<&[u8]>) -> Result<ScramVerifier, String> {
    if secret.is_empty() {
        return Err("credential must be a non-empty string".into());
    }
    let salt_vec = match salt {
        Some(s) => {
            if s.len() < 16 || s.len() > 64 {
                return Err("SCRAM salt must be 16-64 bytes".into());
            }
            s.to_vec()
        }
        None => {
            let mut buf = vec![0u8; 16];
            rand::thread_rng().fill_bytes(&mut buf);
            buf
        }
    };

    let salted_password = scrypt_derive_32(secret.as_bytes(), &salt_vec)?;
    let client_key = hmac_sha256(&salted_password, b"p2pgate-client");
    let stored_key = sha256_bytes(&client_key);
    let server_key = hmac_sha256(&salted_password, b"p2pgate-server");

    Ok(ScramVerifier {
        salt_hex: hex::encode(&salt_vec),
        salt: salt_vec,
        client_key,
        stored_key,
        server_key,
        stored_key_hex: hex::encode(stored_key),
        server_key_hex: hex::encode(server_key),
    })
}

pub fn parse_scram_verifier(raw: &SerializedScramVerifier) -> Result<ParsedScramVerifier, String> {
    let salt = hex::decode(raw.salt_hex.trim()).map_err(|_| "SCRAM saltHex is invalid".to_string())?;
    if salt.len() < 16 || salt.len() > 64 {
        return Err("SCRAM salt must be 16-64 bytes".into());
    }
    if !is_hex_64(raw.stored_key_hex.trim()) || !is_hex_64(raw.server_key_hex.trim()) {
        return Err("SCRAM keys must be 32-byte hex strings".into());
    }
    let stored_vec = hex::decode(raw.stored_key_hex.trim()).map_err(|e| e.to_string())?;
    let server_vec = hex::decode(raw.server_key_hex.trim()).map_err(|e| e.to_string())?;
    let mut stored_key = [0u8; 32];
    let mut server_key = [0u8; 32];
    stored_key.copy_from_slice(&stored_vec);
    server_key.copy_from_slice(&server_vec);

    Ok(ParsedScramVerifier {
        salt_hex: hex::encode(&salt),
        salt,
        stored_key,
        stored_key_hex: raw.stored_key_hex.trim().to_ascii_lowercase(),
        server_key,
        server_key_hex: raw.server_key_hex.trim().to_ascii_lowercase(),
    })
}

pub fn build_auth_message(server_nonce_hex: &str, client_nonce_hex: &str, client_public_key_hex: &str) -> String {
    format!("{}:{}:{}", server_nonce_hex, client_nonce_hex, client_public_key_hex)
}

pub fn compute_scram_proof(client_key: &[u8; 32], stored_key: &[u8; 32], auth_message: &str) -> [u8; 32] {
    let client_signature = hmac_sha256(stored_key, auth_message.as_bytes());
    xor_32(client_key, &client_signature)
}

pub fn compute_server_signature(server_key: &[u8; 32], auth_message: &str) -> [u8; 32] {
    hmac_sha256(server_key, auth_message.as_bytes())
}

pub fn verify_scram_proof(proof: &[u8], stored_key: &[u8; 32], auth_message: &str) -> bool {
    if proof.len() != 32 {
        return false;
    }
    let mut proof_arr = [0u8; 32];
    proof_arr.copy_from_slice(proof);
    let client_signature = hmac_sha256(stored_key, auth_message.as_bytes());
    let candidate_client_key = xor_32(&proof_arr, &client_signature);
    let candidate_stored_key = sha256_bytes(&candidate_client_key);
    candidate_stored_key.ct_eq(stored_key).into()
}
