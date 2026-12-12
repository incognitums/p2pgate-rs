use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const DEFAULT_TAIL_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone)]
pub struct AuditQueryOptions {
    pub limit: usize,
    pub failures_only: bool,
    pub max_bytes: u64,
}

impl Default for AuditQueryOptions {
    fn default() -> Self {
        Self {
            limit: 20,
            failures_only: false,
            max_bytes: DEFAULT_TAIL_BYTES,
        }
    }
}

/// Reads the trailing window of an audit JSONL file and returns parsed events, newest last.
pub fn read_audit_events(file_path: &Path, opts: &AuditQueryOptions) -> Result<Vec<Value>, String> {
    if !file_path.exists() {
        return Ok(Vec::new());
    }
    let mut file = File::open(file_path).map_err(|e| format!("open {}: {}", file_path.display(), e))?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    if size == 0 {
        return Ok(Vec::new());
    }

    let max_bytes = if opts.max_bytes > 0 {
        opts.max_bytes
    } else {
        DEFAULT_TAIL_BYTES
    };
    let start = size.saturating_sub(max_bytes);
    let len = (size - start) as usize;
    file.seek(SeekFrom::Start(start)).map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);

    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !val.is_object() {
            continue;
        }
        if opts.failures_only {
            let ev_name = val.get("event").and_then(|v| v.as_str()).unwrap_or("");
            let is_fail = ["failure", "declined", "revoked", "locked", "timeout"]
                .iter()
                .any(|kw| ev_name.contains(kw));
            if !is_fail {
                continue;
            }
        }
        events.push(val);
    }

    let limit = if opts.limit > 0 { opts.limit } else { 20 };
    if events.len() > limit {
        events.drain(0..(events.len() - limit));
    }
    Ok(events)
}
