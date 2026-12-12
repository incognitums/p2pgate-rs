use crate::ui_http::{read_http_request, write_http_response};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub fn content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}

pub fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut val = (bytes as f64) / 1024.0;
    let mut idx = 0usize;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 10.0 {
        format!("{:.0} {}", val, UNITS[idx])
    } else {
        format!("{:.1} {}", val, UNITS[idx])
    }
}

pub fn parse_range(header: &str, size: u64) -> Option<(u64, u64)> {
    let rest = header.trim().strip_prefix("bytes=")?;
    let (s_str, e_str) = rest.split_once('-')?;
    if s_str.is_empty() && e_str.is_empty() {
        return None;
    }
    if size == 0 {
        return None;
    }
    let (start, end) = if s_str.is_empty() {
        let suffix: u64 = e_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        (size.saturating_sub(suffix), size - 1)
    } else {
        let s: u64 = s_str.parse().ok()?;
        let e: u64 = if e_str.is_empty() {
            size - 1
        } else {
            e_str.parse::<u64>().ok()?.min(size - 1)
        };
        (s, e)
    };
    if start > end || start >= size {
        return None;
    }
    Some((start, end))
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or(())?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or(())?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn percent_encode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn render_dir_html(dir: &Path, url_path: &str) -> Result<String, String> {
    let read_dir = fs::read_dir(dir).map_err(|e| e.to_string())?;
    let mut entries: Vec<(bool, String, u64)> = Vec::new();
    for item in read_dir.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let Ok(meta) = item.metadata() else { continue };
        entries.push((meta.is_dir(), name, meta.len()));
    }
    entries.sort_by(|a, b| match (a.0, b.0) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.1.cmp(&b.1),
    });

    let mut rows = String::new();
    if url_path != "/" {
        rows.push_str(r#"<li><a href="../">../</a></li>"#);
    }
    for (is_dir, name, size) in &entries {
        let href = format!(
            "{}{}",
            percent_encode_segment(name),
            if *is_dir { "/" } else { "" }
        );
        let disp = format!("{}{}", escape_html(name), if *is_dir { "/" } else { "" });
        if *is_dir {
            rows.push_str(&format!(r#"<li><a href="{}">{}</a></li>"#, href, disp));
        } else {
            rows.push_str(&format!(
                r#"<li><a href="{}">{}</a><span class="meta">{}</span></li>"#,
                href,
                disp,
                human_size(*size)
            ));
        }
    }
    if rows.is_empty() {
        rows.push_str(r#"<li class="empty">empty directory</li>"#);
    }

    Ok(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><style>:root{{color-scheme:light dark}}body{{font:16px/1.45 system-ui,sans-serif;margin:1.25rem;max-width:60rem}}h1{{font-size:1.15rem;margin:0 0 1rem}}ul{{list-style:none;padding:0;margin:0}}li{{display:flex;gap:.75rem;align-items:baseline;padding:.45rem 0;border-bottom:1px solid #8883}}a{{color:#3b82f6;text-decoration:none;overflow-wrap:anywhere}}.meta{{color:#8a8a8a;font-size:.85rem;margin-left:auto;white-space:nowrap}}.empty{{color:#8a8a8a}}</style></head><body><h1>{title}</h1><ul>{rows}</ul></body></html>"#,
        title = escape_html(url_path),
        rows = rows
    ))
}

pub struct FileServerHandle {
    pub root: PathBuf,
    pub port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl FileServerHandle {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for FileServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_file_server(root_input: &Path, port: u16) -> Result<FileServerHandle, String> {
    let root = fs::canonicalize(root_input)
        .map_err(|e| format!("invalid file server root {}: {}", root_input.display(), e))?;
    if !root.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }

    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("bind file server: {}", e))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let root_shared = root.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { continue };
                    let root_dir = root_shared.clone();
                    tokio::spawn(async move {
                        let Ok(req) = read_http_request(&mut sock, 4096).await else { return };
                        let head_only = req.method == "HEAD";
                        if req.method != "GET" && !head_only {
                            let _ = write_http_response(
                                &mut sock,
                                405,
                                "text/plain; charset=utf-8",
                                &[("Allow", "GET, HEAD")],
                                b"method not allowed",
                                false,
                            ).await;
                            return;
                        }

                        let Ok(decoded_path) = percent_decode(&req.path) else {
                            let _ = write_http_response(&mut sock, 400, "text/plain; charset=utf-8", &[], b"bad request", head_only).await;
                            return;
                        };
                        if decoded_path.contains('\0') {
                            let _ = write_http_response(&mut sock, 400, "text/plain; charset=utf-8", &[], b"bad request", head_only).await;
                            return;
                        }

                        let rel = decoded_path.trim_start_matches('/');
                        let joined = root_dir.join(rel);
                        let Ok(canonical) = fs::canonicalize(&joined) else {
                            let _ = write_http_response(&mut sock, 404, "text/plain; charset=utf-8", &[], b"not found", head_only).await;
                            return;
                        };
                        if !canonical.starts_with(&root_dir) {
                            let _ = write_http_response(&mut sock, 403, "text/plain; charset=utf-8", &[], b"forbidden", head_only).await;
                            return;
                        }

                        if canonical.is_dir() {
                            if !decoded_path.ends_with('/') {
                                let loc = format!("{}/", decoded_path);
                                let _ = write_http_response(
                                    &mut sock,
                                    301,
                                    "text/plain; charset=utf-8",
                                    &[("Location", &loc)],
                                    b"moved",
                                    head_only,
                                ).await;
                                return;
                            }
                            match render_dir_html(&canonical, &decoded_path) {
                                Ok(html) => {
                                    let _ = write_http_response(
                                        &mut sock,
                                        200,
                                        "text/html; charset=utf-8",
                                        &[("X-Content-Type-Options", "nosniff")],
                                        html.as_bytes(),
                                        head_only,
                                    ).await;
                                }
                                Err(_) => {
                                    let _ = write_http_response(&mut sock, 500, "text/plain; charset=utf-8", &[], b"internal error", head_only).await;
                                }
                            }
                            return;
                        }

                        let Ok(meta) = fs::metadata(&canonical) else {
                            let _ = write_http_response(&mut sock, 404, "text/plain; charset=utf-8", &[], b"not found", head_only).await;
                            return;
                        };
                        let size = meta.len();
                        let ctype = content_type(&canonical);

                        if let Some(range_hdr) = req.headers.get("range") {
                            if let Some((start, end)) = parse_range(range_hdr, size) {
                                let slice_len = (end - start + 1) as usize;
                                if let Ok(mut file) = fs::File::open(&canonical) {
                                    if file.seek(SeekFrom::Start(start)).is_ok() {
                                        let mut buf = vec![0u8; slice_len];
                                        if file.read_exact(&mut buf).is_ok() {
                                            let cr = format!("bytes {}-{}/{}", start, end, size);
                                            let _ = write_http_response(
                                                &mut sock,
                                                206,
                                                ctype,
                                                &[
                                                    ("Content-Range", &cr),
                                                    ("Accept-Ranges", "bytes"),
                                                    ("X-Content-Type-Options", "nosniff"),
                                                ],
                                                &buf,
                                                head_only,
                                            ).await;
                                            return;
                                        }
                                    }
                                }
                            }
                        }

                        let Ok(data) = fs::read(&canonical) else {
                            let _ = write_http_response(&mut sock, 500, "text/plain; charset=utf-8", &[], b"read failed", head_only).await;
                            return;
                        };
                        let _ = write_http_response(
                            &mut sock,
                            200,
                            ctype,
                            &[
                                ("Accept-Ranges", "bytes"),
                                ("X-Content-Type-Options", "nosniff"),
                                ("Cache-Control", "no-store"),
                            ],
                            &data,
                            head_only,
                        ).await;
                    });
                }
            }
        }
    });

    Ok(FileServerHandle {
        root,
        port: local_port,
        shutdown_tx: Some(shutdown_tx),
    })
}
