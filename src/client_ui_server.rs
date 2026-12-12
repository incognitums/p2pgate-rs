use crate::client_controller::ClientController;
use crate::pwa_assets::{make_icon_png, make_manifest, make_service_worker, ICON_SVG};
use crate::share::DecodedShare;
use crate::ui_http::{load_or_create_token, read_http_request, safe_equal, write_http_response};
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const CLIENT_UI_HTML: &str = r##"<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>p2pgate client</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<meta name="theme-color" content="#0b1220">
</head><body>
<header><h1>p2pgate client (Rust)</h1></header>
<main id="app">Client PWA Ready</main>
<script src="/app.js"></script>
</body></html>"##;

const CLIENT_APP_JS: &str = "'use strict'; console.log('p2pgate-rs client pwa loaded');";

pub struct ClientUiHandle {
    pub port: u16,
    pub token: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ClientUiHandle {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#t={}", self.port, self.token)
    }

    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for ClientUiHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts the Client PWA HTTP server on `127.0.0.1:<port>`.
pub async fn start_client_ui_server<F>(
    port: u16,
    token_path: Option<&Path>,
    controller: Arc<ClientController>,
    base_local_port: u16,
    starter: F,
) -> Result<ClientUiHandle, String>
where
    F: Fn(DecodedShare, u16) -> Result<u16, String> + Send + Sync + 'static,
{
    let token = load_or_create_token(token_path);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("bind client ui server: {}", e))?;
    let local_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let tok_shared = Arc::new(token.clone());
    let starter_shared = Arc::new(starter);
    let manifest_bytes = Arc::new(
        make_manifest(
            "p2pgate client",
            "p2pgate client — scan a share QR to open a tunnel",
        )
        .into_bytes(),
    );
    let sw_bytes = Arc::new(
        make_service_worker(
            "p2pgate-client-v1",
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
                    let ctrl = controller.clone();
                    let tok = tok_shared.clone();
                    let st = starter_shared.clone();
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
                                    &[("Cache-Control", "no-store")],
                                    CLIENT_UI_HTML.as_bytes(),
                                    head_only,
                                ).await;
                            }
                            "/app.js" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "text/javascript; charset=utf-8",
                                    &[],
                                    CLIENT_APP_JS.as_bytes(),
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
                                    &[],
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
                                        br#"{"ok":false,"error":{"code":"UNAUTHORIZED"}}"#,
                                        head_only,
                                    ).await;
                                    return;
                                }
                                let st_json = ctrl.status_json().await;
                                let payload = serde_json::to_vec(&serde_json::json!({
                                    "ok": true,
                                    "status": st_json
                                }))
                                .unwrap_or_default();
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "application/json; charset=utf-8",
                                    &[("Cache-Control", "no-store")],
                                    &payload,
                                    head_only,
                                ).await;
                            }
                            "/api/connect" | "/api/disconnect" | "/api/reconnect" => {
                                if req.method != "POST" {
                                    let _ = write_http_response(
                                        &mut sock,
                                        405,
                                        "application/json; charset=utf-8",
                                        &[("Allow", "POST")],
                                        br#"{"ok":false}"#,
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
                                        br#"{"ok":false,"error":{"code":"FORBIDDEN"}}"#,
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
                                        br#"{"ok":false,"error":{"code":"UNAUTHORIZED"}}"#,
                                        false,
                                    ).await;
                                    return;
                                }

                                if req.path == "/api/disconnect" {
                                    let st_json = ctrl.disconnect().await;
                                    let payload = serde_json::to_vec(&serde_json::json!({
                                        "ok": true,
                                        "status": st_json
                                    }))
                                    .unwrap_or_default();
                                    let _ = write_http_response(
                                        &mut sock,
                                        200,
                                        "application/json; charset=utf-8",
                                        &[],
                                        &payload,
                                        false,
                                    ).await;
                                    return;
                                }

                                let link = if req.path == "/api/reconnect" {
                                    ctrl.last_link().await.unwrap_or_default()
                                } else {
                                    req.json_body()
                                        .ok()
                                        .and_then(|v| v.get("link").and_then(|l| l.as_str()).map(|s| s.to_string()))
                                        .unwrap_or_default()
                                };

                                let res = ctrl
                                    .connect_with(&link, base_local_port, |share, port| (st)(share, port))
                                    .await;
                                match res {
                                    Ok(st_json) => {
                                        let payload = serde_json::to_vec(&serde_json::json!({
                                            "ok": true,
                                            "status": st_json
                                        }))
                                        .unwrap_or_default();
                                        let _ = write_http_response(
                                            &mut sock,
                                            200,
                                            "application/json; charset=utf-8",
                                            &[],
                                            &payload,
                                            false,
                                        ).await;
                                    }
                                    Err((code, message)) => {
                                        let payload = serde_json::to_vec(&serde_json::json!({
                                            "ok": false,
                                            "error": { "code": code, "message": message }
                                        }))
                                        .unwrap_or_default();
                                        let _ = write_http_response(
                                            &mut sock,
                                            200,
                                            "application/json; charset=utf-8",
                                            &[],
                                            &payload,
                                            false,
                                        ).await;
                                    }
                                }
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

    Ok(ClientUiHandle {
        port: local_port,
        token,
        shutdown_tx: Some(shutdown_tx),
    })
}
