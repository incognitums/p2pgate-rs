use p2pgate_rs::allowlist::parse_allow_entry;
use p2pgate_rs::audit_log::AuditLog;
use p2pgate_rs::auth_guard::AuthGuard;
use p2pgate_rs::client::{start_loopback_client_tunnel, GateClientConfig};
use p2pgate_rs::control::{create_control_token, start_loopback_control_server, CONTROL_VERSION};
use p2pgate_rs::crypto::generate_master_secret;
use p2pgate_rs::device_registry::{DeviceRegistry, VerificationMode};
use p2pgate_rs::keygen::GateKeyPair;
use p2pgate_rs::master::rotate_master_secret;
use p2pgate_rs::server::{
    default_single_target_config, start_loopback_bridge_server, GateServerRuntime, TargetDef,
};
use serde_json::{Map, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn test_audit_log_redaction_and_rotation() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_audit_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let log_path = tmp_dir.join("audit.log");

    let audit = AuditLog::new(true, log_path.clone(), 200);
    audit.init().unwrap();

    let mut fields = Map::new();
    fields.insert("clientKey".into(), Value::String("abc123".into()));
    fields.insert("secretToken".into(), Value::String("SHOULD_BE_STRIPPED".into()));
    fields.insert("password".into(), Value::String("ALSO_STRIPPED".into()));
    audit.record("auth.success", "server", &fields).unwrap();

    let content = std::fs::read_to_string(&log_path).unwrap();
    assert!(content.contains("abc123"));
    assert!(!content.contains("SHOULD_BE_STRIPPED"));
    assert!(!content.contains("ALSO_STRIPPED"));

    // Trigger rotation by writing more entries past 200 bytes
    for i in 0..5 {
        let mut f = Map::new();
        f.insert("iter".into(), Value::from(i));
        f.insert("note".into(), Value::String("x".repeat(60)));
        audit.record("test.rotate", "server", &f).unwrap();
    }
    let rotated = std::path::PathBuf::from(format!("{}.1", log_path.display()));
    assert!(rotated.exists());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_master_secret_rotation_with_backup() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_master_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let cfg_path = tmp_dir.join("config.json");

    let initial_secret = generate_master_secret();
    let initial_cfg = serde_json::json!({
        "mode": "server",
        "masterSecret": initial_secret,
        "targetPort": 8022
    });
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&initial_cfg).unwrap()).unwrap();

    let out = rotate_master_secret(&cfg_path, None, true, false).unwrap();
    assert_ne!(out.master_secret, initial_secret);
    assert!(out.backup_path.unwrap().exists());

    let updated_raw = std::fs::read_to_string(&cfg_path).unwrap();
    let updated_json: Value = serde_json::from_str(&updated_raw).unwrap();
    assert_eq!(
        updated_json["masterSecret"].as_str().unwrap(),
        out.master_secret
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_control_ipc_server_v2() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_ctrl_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let token_path = tmp_dir.join("control.token");
    let token = create_control_token(&token_path).unwrap();

    let mut srv = start_loopback_control_server(0, token.clone(), |req| {
        let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
        serde_json::json!({ "ok": true, "echoCmd": cmd })
    })
    .await
    .unwrap();

    // 1. Unauthorized request must fail
    let mut bad_sock = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
    bad_sock
        .write_all(b"{\"v\":2,\"token\":\"wrong\",\"cmd\":\"status\"}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(&mut bad_sock);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp_bad: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(resp_bad["ok"], false);
    assert_eq!(resp_bad["error"], "UNAUTHORIZED");

    // 2. Authorized request must succeed
    let mut ok_sock = TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
    let req = serde_json::json!({ "v": CONTROL_VERSION, "token": token, "cmd": "status" });
    ok_sock
        .write_all(format!("{}\n", req).as_bytes())
        .await
        .unwrap();
    let mut reader2 = BufReader::new(&mut ok_sock);
    let mut line2 = String::new();
    reader2.read_line(&mut line2).await.unwrap();
    let resp_ok: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp_ok["ok"], true);
    assert_eq!(resp_ok["echoCmd"], "status");

    srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_full_client_server_scram_mux_and_socks5_lifecycle() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_e2e_lifecycle");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Start mock backend service (e.g., SSH / WebDAV target)
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    // 2. Configure Server Runtime (Hybrid mode, requires Session PIN for SCRAM client)
    let client_kp = GateKeyPair::from_seed([7u8; 32]);
    let client_pub = client_kp.public_key_hex();

    let mut srv_cfg = default_single_target_config(backend_port);
    srv_cfg.interactive = true;
    srv_cfg.targets.insert(
        "webdav".into(),
        TargetDef {
            name: "webdav".into(),
            host: "127.0.0.1".into(),
            port: backend_port,
            allow: Some(vec![client_pub.clone()]),
        },
    );
    srv_cfg.socks_enabled = true;
    srv_cfg.socks_allow = vec![parse_allow_entry(&format!("127.0.0.1:{}", backend_port)).unwrap()];

    let registry = DeviceRegistry::new(
        tmp_dir.join("trusted_devices"),
        VerificationMode::Hybrid,
        std::slice::from_ref(&client_pub),
    );
    let guard = AuthGuard::new(tmp_dir.join("lockout.json"));
    let audit = AuditLog::new(true, tmp_dir.join("audit.log"), 1024 * 1024);
    let runtime = GateServerRuntime::new(srv_cfg, registry, guard, audit).unwrap();
    let pin = runtime.current_pin().await;

    let mut bridge_srv = start_loopback_bridge_server(0, runtime).await.unwrap();

    // 3. Connect Client Tunnel with Session PIN + target="webdav" + SOCKS5
    let mut cli_cfg = GateClientConfig::new(client_kp);
    cli_cfg.credential = Some(pin);
    cli_cfg.target = Some("webdav".into());

    let mut cli_tunnel = start_loopback_client_tunnel(0, Some(0), bridge_srv.port, cli_cfg)
        .await
        .unwrap();

    // 4. Test direct TCP tunnel forwarding
    let mut app_tcp = TcpStream::connect(("127.0.0.1", cli_tunnel.local_port))
        .await
        .unwrap();
    app_tcp.write_all(b"E2E_RUST_SERVER_CLIENT_OK").await.unwrap();
    let mut reply = vec![0u8; 25];
    app_tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"E2E_RUST_SERVER_CLIENT_OK");

    // 5. Test SOCKS5 proxy over the exact same MuxCarrier
    let socks_port = cli_tunnel.socks_port.unwrap();
    let mut socks_app = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    socks_app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut m_rep = [0u8; 2];
    socks_app.read_exact(&mut m_rep).await.unwrap();
    assert_eq!(m_rep, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&backend_port.to_be_bytes());
    socks_app.write_all(&req).await.unwrap();
    let mut s_rep = [0u8; 10];
    socks_app.read_exact(&mut s_rep).await.unwrap();
    assert_eq!(s_rep[0..2], [0x05, 0x00]);

    socks_app.write_all(b"SOCKS5_ON_PHASE3_MUX").await.unwrap();
    let mut s_echo = vec![0u8; 20];
    socks_app.read_exact(&mut s_echo).await.unwrap();
    assert_eq!(&s_echo, b"SOCKS5_ON_PHASE3_MUX");

    cli_tunnel.shutdown();
    bridge_srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
