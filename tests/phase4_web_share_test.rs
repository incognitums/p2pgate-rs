use p2pgate_rs::audit_log::AuditLog;
use p2pgate_rs::audit_view::{read_audit_events, AuditQueryOptions};
use p2pgate_rs::client_controller::ClientController;
use p2pgate_rs::client_ui_server::start_client_ui_server;
use p2pgate_rs::crypto::generate_master_secret;
use p2pgate_rs::file_server::start_file_server;
use p2pgate_rs::pwa_assets::make_icon_png;
use p2pgate_rs::qr::{qr_ansi_utf8, qr_svg};
use p2pgate_rs::share::{decode_share_link, encode_share_link, generate_share_password};
use p2pgate_rs::ui_server::start_ui_server;
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn test_share_link_encode_decode_and_expiry() {
    let secret = generate_master_secret();
    let pass = generate_share_password(24);
    let expires = 2_000_000_000_000u64;

    let link = encode_share_link(&secret, &pass, "files", 18080, expires).unwrap();
    assert!(link.starts_with("p2pgate://"));

    // Tolerate chat/scanner wrapper text around link
    let wrapped = format!("p2pgate share 18080\n\"{}\"", link);
    let decoded = decode_share_link(&wrapped, Some(1_700_000_000_000)).unwrap();
    assert_eq!(decoded.secret, secret);
    assert_eq!(decoded.password, pass);
    assert_eq!(decoded.target, "files");
    assert_eq!(decoded.port, 18080);

    // Expired link must fail with SHARE_LINK_EXPIRED
    let err = decode_share_link(&link, Some(expires + 1)).unwrap_err();
    assert_eq!(err.code, "SHARE_LINK_EXPIRED");
}

#[test]
fn test_qr_svg_and_ansi_and_png_icon() {
    let svg = qr_svg("p2pgate://test-link-12345").unwrap();
    assert!(svg.starts_with("<svg "));
    assert!(svg.contains("shape-rendering=\"crispEdges\""));

    let ansi = qr_ansi_utf8("p2pgate://test-link-12345").unwrap();
    assert!(ansi.contains('█') || ansi.contains('▀') || ansi.contains('▄'));

    let png = make_icon_png(192);
    assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
}

#[test]
fn test_audit_view_tail_and_filter() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_audit_view_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let log_path = tmp_dir.join("audit.log");

    let audit = AuditLog::new(true, log_path.clone(), 1024 * 1024);
    audit.init().unwrap();
    audit.record("auth.success", "server", &Map::new()).unwrap();
    audit.record("auth.failure", "server", &Map::new()).unwrap();
    audit.record("auth.declined", "server", &Map::new()).unwrap();

    let all = read_audit_events(
        &log_path,
        &AuditQueryOptions {
            limit: 10,
            failures_only: false,
            max_bytes: 65536,
        },
    )
    .unwrap();
    assert_eq!(all.len(), 3);

    let fails = read_audit_events(
        &log_path,
        &AuditQueryOptions {
            limit: 10,
            failures_only: true,
            max_bytes: 65536,
        },
    )
    .unwrap();
    assert_eq!(fails.len(), 2);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

async fn send_raw_http(port: u16, req: &str) -> String {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn test_file_server_range_and_traversal_guard() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_filesrv_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("hello.txt"), b"0123456789ABCDEF").unwrap();

    let mut srv = start_file_server(&tmp_dir, 0).await.unwrap();

    // 1. Directory listing
    let dir_resp = send_raw_http(srv.port, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(dir_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(dir_resp.contains("hello.txt"));

    // 2. Partial Range GET (bytes=4-9 -> "456789")
    let range_resp = send_raw_http(
        srv.port,
        "GET /hello.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nRange: bytes=4-9\r\n\r\n",
    )
    .await;
    assert!(range_resp.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(range_resp.ends_with("456789"));

    // 3. Path traversal must be rejected (403 or 404)
    let trav_resp = send_raw_http(
        srv.port,
        "GET /../../Windows/win.ini HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    assert!(
        trav_resp.starts_with("HTTP/1.1 403") || trav_resp.starts_with("HTTP/1.1 404"),
        "unexpected traversal response: {}",
        trav_resp.lines().next().unwrap_or("")
    );

    srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_server_ui_and_client_pwa_endpoints() {
    // 1. Server Console UI
    let mut ui = start_ui_server(0, None, |cmd| {
        let name = cmd.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
        serde_json::json!({ "ok": true, "mode": "server", "cmd": name })
    })
    .await
    .unwrap();

    let unauth = send_raw_http(ui.port, "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    let authed_req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
        ui.token
    );
    let ok_resp = send_raw_http(ui.port, &authed_req).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ok_resp.contains("\"mode\":\"server\""));

    // 2. Client PWA UI + Controller
    let ctrl = ClientController::new();
    let mut cli_ui = start_client_ui_server(0, None, ctrl, 0, |_share, _port| Ok(19022))
        .await
        .unwrap();

    let secret = generate_master_secret();
    let link = encode_share_link(&secret, "TESTSHAREKEY1234", "files", 18080, 2_500_000_000_000).unwrap();
    let body = serde_json::json!({ "link": link }).to_string();
    let conn_req = format!(
        "POST /api/connect HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nX-P2PGate-UI: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        cli_ui.token,
        body.len(),
        body
    );
    let conn_resp = send_raw_http(cli_ui.port, &conn_req).await;
    assert!(conn_resp.starts_with("HTTP/1.1 200 OK"));
    let json_part = conn_resp.split("\r\n\r\n").nth(1).unwrap_or("{}");
    let parsed: Value = serde_json::from_str(json_part).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["status"]["state"], "ready");
    assert_eq!(parsed["status"]["port"], 19022);

    cli_ui.shutdown();
    ui.shutdown();
}
