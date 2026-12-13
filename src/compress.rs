use flate2::read::{GzDecoder, GzEncoder};
use flate2::Compression;
use std::io::Read;

pub const COMPRESS_VERSION: u8 = 1;
pub const DEFAULT_LEVEL: i32 = 1;
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_RATIO: u64 = 1000;
pub const DEFAULT_MIN_RATIO_BYTES: u64 = 256 * 1024;
pub const SAMPLE_BYTES: usize = 32 * 1024;
pub const SAMPLE_MS: u64 = 60;
pub const SAMPLE_MIN_RATIO: f64 = 0.9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    None,
    Zstd,
    Gzip,
}

impl Algorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Algorithm::None => "none",
            Algorithm::Zstd => "zstd",
            Algorithm::Gzip => "gzip",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "zstd" => Some(Self::Zstd),
            "gzip" | "deflate" | "gz" => Some(Self::Gzip),
            "none" | "off" => Some(Self::None),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressMode {
    Off,
    Always,
    Auto,
}

#[derive(Debug, Clone, Copy)]
pub struct DecompressGuard {
    pub max_output_bytes: u64,
    pub max_ratio: u64,
    pub min_ratio_bytes: u64,
}

impl Default for DecompressGuard {
    fn default() -> Self {
        Self {
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_ratio: DEFAULT_MAX_RATIO,
            min_ratio_bytes: DEFAULT_MIN_RATIO_BYTES,
        }
    }
}

/// Decides whether a byte sample (`SAMPLE_BYTES = 32 KiB`, `SAMPLE_MS = 60 ms`) is worth
/// compressing. Returns true when the sample shrinks by at least 10% (`<= 0.90`); short
/// samples (< 1024 bytes) are treated as compressible for interactive latency.
pub fn sample_compressible(sample: &[u8]) -> bool {
    if sample.len() < 1024 {
        return true;
    }
    let slice = &sample[..sample.len().min(SAMPLE_BYTES)];
    match compress_chunk(Algorithm::Zstd, slice, DEFAULT_LEVEL) {
        Ok(packed) => (packed.len() as f64) <= (slice.len() as f64) * SAMPLE_MIN_RATIO,
        Err(_) => true,
    }
}

/// Picks the first mutually supported compression algorithm in client preference order.
pub fn pick_algorithm(requested: &[String], allowed: &[Algorithm]) -> Option<Algorithm> {
    let allow_list: &[Algorithm] = if allowed.is_empty() {
        &[Algorithm::Zstd, Algorithm::Gzip]
    } else {
        allowed
    };

    for name in requested {
        if let Some(alg) = Algorithm::from_name(name) {
            if alg != Algorithm::None && allow_list.contains(&alg) {
                return Some(alg);
            }
        }
    }
    None
}

pub fn compress_chunk(algo: Algorithm, data: &[u8], level: i32) -> Result<Vec<u8>, String> {
    match algo {
        Algorithm::None => Ok(data.to_vec()),
        Algorithm::Zstd => zstd::stream::encode_all(data, level.clamp(1, 19))
            .map_err(|e| format!("zstd compress: {}", e)),
        Algorithm::Gzip => {
            let lvl = Compression::new(level.clamp(1, 9) as u32);
            let mut enc = GzEncoder::new(data, lvl);
            let mut out = Vec::with_capacity(data.len() / 2 + 32);
            enc.read_to_end(&mut out)
                .map_err(|e| format!("gzip compress: {}", e))?;
            Ok(out)
        }
    }
}

pub fn decompress_chunk(
    algo: Algorithm,
    data: &[u8],
    guard: DecompressGuard,
) -> Result<Vec<u8>, String> {
    let out = match algo {
        Algorithm::None => data.to_vec(),
        Algorithm::Zstd => {
            zstd::stream::decode_all(data).map_err(|e| format!("zstd decompress: {}", e))?
        }
        Algorithm::Gzip => {
            let mut dec = GzDecoder::new(data);
            let mut buf = Vec::with_capacity(data.len() * 2);
            dec.read_to_end(&mut buf)
                .map_err(|e| format!("gzip decompress: {}", e))?;
            buf
        }
    };

    let in_len = data.len() as u64;
    let out_len = out.len() as u64;
    if out_len > guard.max_output_bytes {
        return Err(format!(
            "decompressed output {} exceeds limit {}",
            out_len, guard.max_output_bytes
        ));
    }
    if in_len >= guard.min_ratio_bytes && out_len > in_len.saturating_mul(guard.max_ratio) {
        return Err(format!(
            "compression ratio {}x exceeds guard {}x",
            out_len / in_len.max(1),
            guard.max_ratio
        ));
    }
    Ok(out)
}
