use crate::pwa_assets::{make_icon_png, make_manifest, make_service_worker, ICON_SVG};
use crate::ui_http::{load_or_create_token, read_http_request, safe_equal, write_http_response};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SERVER_UI_HTML: &str = r##"<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>p2pgate</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<meta name="theme-color" content="#0b1220">
<style>
:root{color-scheme:dark;--bg:#0b1220;--card:#121b2e;--line:#22304d;--fg:#e8eefc;--muted:#93a4c4}
body{margin:0;font:16px/1.45 system-ui,sans-serif;background:var(--bg);color:var(--fg);padding:1rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:.85rem}
</style></head><body>
<header><h1>p2pgate (Rust)</h1></header>
<main id="app" class="card">Server Console Ready</main>
<script src="/app.js"></script>
</body></html>"##;

const SERVER_APP_JS: &str = "'use strict'; console.log('p2pgate-rs server ui loaded');";

pub struct UiServerHandle {
    pub port: u16,
    pub token: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl UiServerHandle {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#t={}", self.port, self.token)
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for UiServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts the local Server Console Web UI / PWA on `127.0.0.1:<port>`.
pub async fn start_ui_server<F>(
    port: u16,
    token_path: Option<&Path>,
    command_handler: F,
) -> Result<UiServerHandle, String>
where
    F: Fn(Value) -> Value + Send + Sync + 'static,
{
    let token = load_or_create_token(token_path);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("bind ui server: {}", e))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let handler = Arc::new(command_handler);
    let tok_shared = Arc::new(token.clone());
    let manifest_bytes = Arc::new(make_manifest("p2pgate", "p2pgate server status").into_bytes());
    let sw_bytes = Arc::new(
        make_service_worker(
            "p2pgate-ui-v5",
            &[
                "/",
                "/app.js",
                "/manifest.webmanifest",
                "/icon.svg",
                "/icon-192.png",
                "/icon-512.png",
            ],
        )
        .into_bytes(),
    );
    let icon_192 = Arc::new(make_icon_png(192));
    let icon_512 = Arc::new(make_icon_png(512));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { continue };
                    let h = handler.clone();
                    let tok = tok_shared.clone();
                    let mf = manifest_bytes.clone();
                    let sw = sw_bytes.clone();
                    let i192 = icon_192.clone();
                    let i512 = icon_512.clone();

                    tokio::spawn(async move {
                        let Ok(req) = read_http_request(&mut sock, 8192).await else { return };
                        let head_only = req.method == "HEAD";
                        let authed = req
                            .bearer_token()
                            .map(|b| safe_equal(b, &tok))
                            .unwrap_or(false);

                        match req.path.as_str() {
                            "/" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "text/html; charset=utf-8",
                                    &[("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")],
                                    SERVER_UI_HTML.as_bytes(),
                                    head_only,
                                ).await;
                            }
                            "/app.js" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "text/javascript; charset=utf-8",
                                    &[("Cache-Control", "no-store")],
                                    SERVER_APP_JS.as_bytes(),
                                    head_only,
                                ).await;
                            }
                            "/manifest.webmanifest" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "application/manifest+json; charset=utf-8",
                                    &[],
                                    &mf,
                                    head_only,
                                ).await;
                            }
                            "/sw.js" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "text/javascript; charset=utf-8",
                                    &[("Cache-Control", "no-store")],
                                    &sw,
                                    head_only,
                                ).await;
                            }
                            "/icon.svg" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "image/svg+xml",
                                    &[],
                                    ICON_SVG.as_bytes(),
                                    head_only,
                                ).await;
                            }
                            "/icon-192.png" => {
                                let _ = write_http_response(&mut sock, 200, "image/png", &[], &i192, head_only).await;
                            }
                            "/icon-512.png" => {
                                let _ = write_http_response(&mut sock, 200, "image/png", &[], &i512, head_only).await;
                            }
                            "/api/status" => {
                                if !authed {
                                    let _ = write_http_response(
                                        &mut sock,
                                        401,
                                        "application/json; charset=utf-8",
                                        &[],
                                        br#"{"ok":false,"error":"UNAUTHORIZED"}"#,
                                        head_only,
                                    ).await;
                                    return;
                                }
                                let reply = (h)(serde_json::json!({ "cmd": "status" }));
                                let payload = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{}".to_vec());
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "application/json; charset=utf-8",
                                    &[("Cache-Control", "no-store")],
                                    &payload,
                                    head_only,
                                ).await;
                            }
                            "/api/command" | "/api/share" | "/api/share-file" | "/api/share/revoke" => {
                                if req.method != "POST" {
                                    let _ = write_http_response(
                                        &mut sock,
                                        405,
                                        "application/json; charset=utf-8",
                                        &[("Allow", "POST")],
                                        br#"{"ok":false,"error":"METHOD_NOT_ALLOWED"}"#,
                                        false,
                                    ).await;
                                    return;
                                }
                                if !authed {
                                    let _ = write_http_response(
                                        &mut sock,
                                        401,
                                        "application/json; charset=utf-8",
                                        &[],
                                        br#"{"ok":false,"error":"UNAUTHORIZED"}"#,
                                        false,
                                    ).await;
                                    return;
                                }
                                if req.headers.get("x-p2pgate-ui").map(|s| s.as_str()) != Some("1") {
                                    let _ = write_http_response(
                                        &mut sock,
                                        403,
                                        "application/json; charset=utf-8",
                                        &[],
                                        br#"{"ok":false,"error":"FORBIDDEN"}"#,
                                        false,
                                    ).await;
                                    return;
                                }
                                let mut body = match req.json_body() {
                                    Ok(v) => v,
                                    Err(_) => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            400,
                                            "application/json; charset=utf-8",
                                            &[],
                                            br#"{"ok":false,"error":"BAD_REQUEST"}"#,
                                            false,
                                        ).await;
                                        return;
                                    }
                                };
                                if let Some(obj) = body.as_object_mut() {
                                    obj.insert("_route".into(), Value::String(req.path.clone()));
                                }
                                let reply = (h)(body);
                                let payload = serde_json::to_vec(&reply).unwrap_or_else(|_| b"{}".to_vec());
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "application/json; charset=utf-8",
                                    &[("Cache-Control", "no-store")],
                                    &payload,
                                    false,
                                ).await;
                            }
                            _ => {
                                let _ = write_http_response(
                                    &mut sock,
                                    404,
                                    "text/plain; charset=utf-8",
                                    &[],
                                    b"not found",
                                    head_only,
                                ).await;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(UiServerHandle {
        port: local_port,
        token,
        shutdown_tx: Some(shutdown_tx),
    })
}
