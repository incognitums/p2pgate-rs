use p2pgate_rs::allowlist::parse_allow_entry;
use p2pgate_rs::audit_log::AuditLog;
use p2pgate_rs::auth::{client_authenticate, ClientHandshakeOptions};
use p2pgate_rs::auth_guard::AuthGuard;
use p2pgate_rs::client::{start_loopback_client_tunnel, GateClientConfig};
use p2pgate_rs::compress::{
    compress_chunk, decompress_chunk, pick_algorithm, sample_compressible, Algorithm,
    DecompressGuard,
};
use p2pgate_rs::crypto::{
    derive_scram_verifier, generate_master_secret, parse_scram_verifier,
};
use p2pgate_rs::device_registry::{DeviceRegistry, VerificationMode};
use p2pgate_rs::keygen::GateKeyPair;
use p2pgate_rs::mux::{MuxCarrier, OpenRequest};
use p2pgate_rs::server::{
    default_single_target_config, start_loopback_bridge_server, GateServerRuntime,
};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn test_compress_auto_sampling_and_algorithm_negotiation() {
    // 1. Repetitive text sample (32 KiB) -> compressible (<= 0.90)
    let text_sample = b"GET /dav/notes.md HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: p2pbeam\r\n\r\n"
        .repeat(600);
    assert!(sample_compressible(&text_sample));

    // 2. High-entropy incompressible sample (LCG pseudo-random bytes) -> NOT compressible
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut random_sample = vec![0u8; 32 * 1024];
    for b in &mut random_sample {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (state >> 56) as u8;
    }
    assert!(!sample_compressible(&random_sample));

    // 3. Algorithm negotiation respects client priority and server allowlist
    let req = vec!["zstd".into(), "gzip".into()];
    assert_eq!(pick_algorithm(&req, &[Algorithm::Gzip]), Some(Algorithm::Gzip));
    assert_eq!(
        pick_algorithm(&req, &[Algorithm::Zstd, Algorithm::Gzip]),
        Some(Algorithm::Zstd)
    );
    assert_eq!(pick_algorithm(&req, &[Algorithm::None]), None);

    // 4. Zip-bomb guard trips when ratio > max_ratio
    let compressible = vec![0u8; 512 * 1024];
    let packed = compress_chunk(Algorithm::Zstd, &compressible, 3).unwrap();
    let strict_guard = DecompressGuard {
        max_output_bytes: 10 * 1024 * 1024,
        max_ratio: 10,
        min_ratio_bytes: 16,
    };
    assert!(decompress_chunk(Algorithm::Zstd, &packed, strict_guard).is_err());
}

#[tokio::test]
async fn test_mux_half_close_fin_and_concurrent_streams() {
    // Backend server that reads until client sends FIN (EOF), then sends full response!
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut collected = Vec::new();
                s.read_to_end(&mut collected).await.unwrap();
                let mut reply = b"ACK_AFTER_FIN:".to_vec();
                reply.extend_from_slice(&collected);
                s.write_all(&reply).await.unwrap();
                s.shutdown().await.unwrap();
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_phase6_halfclose");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let client_kp = GateKeyPair::from_seed([21u8; 32]);
    let client_pub = client_kp.public_key_hex();

    let mut srv_cfg = default_single_target_config(backend_port);
    srv_cfg.verification_mode = VerificationMode::KeyOnly;
    let registry = DeviceRegistry::new(
        tmp_dir.join("trusted_devices"),
        VerificationMode::KeyOnly,
        std::slice::from_ref(&client_pub),
    );
    let runtime = GateServerRuntime::new(
        srv_cfg,
        registry,
        AuthGuard::new(tmp_dir.join("lockout.json")),
        AuditLog::new(false, tmp_dir.join("audit.log"), 1024 * 1024),
    )
    .unwrap();

    let mut bridge_srv = start_loopback_bridge_server(0, runtime).await.unwrap();
    let mut cli_tunnel = start_loopback_client_tunnel(
        0,
        None,
        bridge_srv.port,
        GateClientConfig::new(client_kp),
    )
    .await
    .unwrap();

    // Run 8 concurrent streams that all shutdown_write (FIN) before reading response
    let mut tasks = Vec::new();
    for idx in 0..8u32 {
        let port = cli_tunnel.local_port;
        tasks.push(tokio::spawn(async move {
            let mut app = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let msg = format!("stream-payload-{}", idx);
            app.write_all(msg.as_bytes()).await.unwrap();
            app.shutdown().await.unwrap(); // half-close write side!

            let mut response = Vec::new();
            app.read_to_end(&mut response).await.unwrap();
            assert_eq!(
                String::from_utf8(response).unwrap(),
                format!("ACK_AFTER_FIN:{}", msg)
            );
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    cli_tunnel.shutdown();
    bridge_srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_verification_modes_and_lockout_enforcement() {
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_phase6_modes");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });

    // Mode: TwoStep requires BOTH trusted_devices entry AND valid Session PIN!
    let trusted_kp = GateKeyPair::from_seed([31u8; 32]);
    let trusted_pub = trusted_kp.public_key_hex();
    let untrusted_kp = GateKeyPair::from_seed([32u8; 32]);

    let td_path = tmp_dir.join("trusted_devices");
    std::fs::write(
        &td_path,
        format!("trusted,expires=2099-12-31T23:59:59Z {} laptop\n", trusted_pub),
    )
    .unwrap();

    let mut srv_cfg = default_single_target_config(backend_port);
    srv_cfg.verification_mode = VerificationMode::TwoStep;
    srv_cfg.interactive = true;

    let mut registry = DeviceRegistry::new(
        td_path,
        VerificationMode::TwoStep,
        std::slice::from_ref(&trusted_pub),
    );
    registry.load_file().unwrap();

    let runtime = GateServerRuntime::new(
        srv_cfg,
        registry,
        AuthGuard::new(tmp_dir.join("lockout.json")),
        AuditLog::new(false, tmp_dir.join("audit.log"), 1024 * 1024),
    )
    .unwrap();
    let pin = runtime.current_pin().await;
    let mut bridge_srv = start_loopback_bridge_server(0, runtime).await.unwrap();

    // 1. Untrusted client must be declined immediately
    let res_untrusted = start_loopback_client_tunnel(
        0,
        None,
        bridge_srv.port,
        GateClientConfig::new(untrusted_kp),
    )
    .await;
    assert!(res_untrusted.is_err());

    // 2. Trusted client with wrong PIN fails 3 times -> gets locked out!
    for _ in 0..3 {
        let mut bad_cfg = GateClientConfig::new(trusted_kp.clone());
        bad_cfg.credential = Some("WRONGPIN99".into());
        let r = start_loopback_client_tunnel(0, None, bridge_srv.port, bad_cfg).await;
        assert!(r.is_err());
    }
    let mut locked_cfg = GateClientConfig::new(trusted_kp.clone());
    locked_cfg.credential = Some(pin);
    let r_locked = start_loopback_client_tunnel(0, None, bridge_srv.port, locked_cfg).await;
    assert!(r_locked.is_err());

    bridge_srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_live_cross_language_rust_client_to_nodejs_server_and_vice_versa() {
    let p2pgate_dir = std::env::var_os("P2PGATE_NODE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../p2pgate"));
    if !p2pgate_dir.exists() {
        return;
    }
    let p2pgate_js = p2pgate_dir.to_string_lossy().replace('\\', "/");

    // 1. Live Rust Client -> Node.js Server (full v3 SCRAM handshake + MuxCarrier)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let password = "CrossLangLivePassword#2026";
    let verifier = derive_scram_verifier(password, None).unwrap();
    let client_kp = GateKeyPair::from_seed([44u8; 32]);
    let client_pub = client_kp.public_key_hex();

    let node_script = format!(
        r#"
        const net = require('node:net');
        const crypto = require('node:crypto');
        const c = require('{p2pgate_js}/src/crypto-utils');
        const {{ AUTH_VERSION, AUTH_STATUS, encodeControl, decodeControl, readControlLine }} = require('{p2pgate_js}/src/auth');
        const {{ FrameParser, encodeFrame, TYPE }} = require('{p2pgate_js}/src/mux');

        const sock = net.connect({{ host: '127.0.0.1', port: {port} }}, async () => {{
          try {{
            sock.write(encodeControl({{ v: AUTH_VERSION, status: AUTH_STATUS.CHALLENGE_REQUIRED }}));
            const readyLine = await readControlLine(sock, 5000, 4096);
            sock.resume();
            const readyMsg = decodeControl(readyLine.line);
            if (readyMsg.status !== AUTH_STATUS.READY) throw new Error('expected READY');

            const sNonce = crypto.randomBytes(32).toString('hex');
            sock.write(encodeControl({{
              v: AUTH_VERSION,
              nonce: sNonce,
              pinSalt: {salt_hex:?},
              pwdSalt: {salt_hex:?}
            }}));

            const proofLine = await readControlLine(sock, 5000, 4096);
            const msg = decodeControl(proofLine.line);
            const authMsg = c.buildAuthMessage(sNonce, msg.clientNonce, {client_pub:?});
            const ok = c.verifyScramProof(
              Buffer.from(msg.proof, 'hex'),
              Buffer.from({stored_key_hex:?}, 'hex'),
              authMsg
            );
            if (!ok) throw new Error('SCRAM verify failed');
            const sSig = c.computeServerSignature(Buffer.from({server_key_hex:?}, 'hex'), authMsg).toString('hex');
            sock.write(encodeControl({{
              v: AUTH_VERSION,
              ok: true,
              serverSig: sSig,
              mux: {{ version: 1, maxChannels: 128 }}
            }}));

            const parser = new FrameParser((frame) => {{
              if (frame.type === TYPE.OPEN) {{
                sock.write(encodeFrame(TYPE.OPEN_OK, 0, frame.channelId, Buffer.from('{{"ok":true}}')));
              }} else if (frame.type === TYPE.DATA) {{
                const reply = Buffer.from('NODE_MUX_ECHO:' + frame.payload.toString('utf8'));
                sock.write(encodeFrame(TYPE.DATA, 0, frame.channelId, reply));
                sock.write(encodeFrame(TYPE.CLOSE, 0, frame.channelId));
              }}
            }});
            if (proofLine.leftover && proofLine.leftover.length > 0) parser.push(proofLine.leftover);
            sock.on('data', (chunk) => parser.push(chunk));
            sock.resume();
          }} catch (e) {{
            console.error(e);
            process.exit(1);
          }}
        }});
        "#,
        port = port,
        salt_hex = verifier.salt_hex,
        client_pub = client_pub,
        stored_key_hex = verifier.stored_key_hex,
        server_key_hex = verifier.server_key_hex,
    );

    let mut node_child = Command::new("node")
        .args(["-e", &node_script])
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node live server");

    let (mut stream, _) = listener.accept().await.unwrap();
    let opts = ClientHandshakeOptions {
        credential: Some(password.into()),
        target: Some("ssh".into()),
        mux: true,
        max_channels: 128,
        compress_algorithms: None,
        auth_timeout_ms: 5000,
    };
    let outcome = client_authenticate(&mut stream, &client_pub, &opts)
        .await
        .unwrap();
    assert!(outcome.mux_enabled);

    let (carrier, _) = MuxCarrier::spawn(stream, false);
    let mut ch = carrier
        .open_channel(OpenRequest {
            target: Some("ssh".into()),
            compress: None,
        })
        .await
        .unwrap();
    ch.write_all(b"RUST_TO_NODE_MUX_OK").await.unwrap();
    let reply = ch.recv().await.unwrap();
    assert_eq!(&reply[..], b"NODE_MUX_ECHO:RUST_TO_NODE_MUX_OK");
    ch.close().await.unwrap();

    let _ = node_child.kill();
    let _ = node_child.wait();

    // 2. Live Node.js Client -> Rust Server (GateServerRuntime + Node.js MuxCarrier)
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_phase6_node2rust");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = backend.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await {
                let mut out = b"RUST_SRV_ECHO:".to_vec();
                out.extend_from_slice(&b[..n]);
                let _ = s.write_all(&out).await;
            }
        }
    });

    let mut srv_cfg = default_single_target_config(backend_port);
    srv_cfg.verification_mode = VerificationMode::KeyOnly;
    let registry = DeviceRegistry::new(
        tmp_dir.join("trusted_devices"),
        VerificationMode::KeyOnly,
        std::slice::from_ref(&client_pub),
    );
    let runtime = GateServerRuntime::new(
        srv_cfg,
        registry,
        AuthGuard::new(tmp_dir.join("lockout.json")),
        AuditLog::new(false, tmp_dir.join("audit.log"), 1024 * 1024),
    )
    .unwrap();
    let mut bridge_srv = start_loopback_bridge_server(0, runtime).await.unwrap();

    let node_cli_script = format!(
        r#"
        const net = require('node:net');
        const assert = require('node:assert/strict');
        const {{ AUTH_VERSION, AUTH_STATUS, encodeControl, decodeControl, readControlLine }} = require('{p2pgate_js}/src/auth');
        const {{ MuxCarrier }} = require('{p2pgate_js}/src/mux');

        const sock = net.connect({{ host: '127.0.0.1', port: {bridge_port} }}, async () => {{
          sock.setNoDelay(true);
          try {{
            sock.write({client_pub:?} + '\n');
            const first = await readControlLine(sock, {{ timeoutMs: 5000, maxBytes: 4096 }});
            sock.resume();
            const st = decodeControl(first.line);
            assert.equal(st.status, AUTH_STATUS.FASTPATH_READY);
            sock.write(encodeControl({{ v: AUTH_VERSION, mux: {{ version: 1, maxChannels: 128 }} }}));
            const ackLine = await readControlLine(sock, {{ timeoutMs: 5000, maxBytes: 4096 }});
            sock.resume();
            const ack = decodeControl(ackLine.line);
            assert.equal(ack.mux.version, 1);

            const carrier = new MuxCarrier(sock, {{ leftover: ackLine.leftover }});
            sock.resume();
            const ch = await carrier.openChannel({{ target: 'default' }});
            ch.write(Buffer.from('NODE_TO_RUST_MUX_OK'));
            ch.on('data', (chunk) => {{
              assert.equal(chunk.toString('utf8'), 'RUST_SRV_ECHO:NODE_TO_RUST_MUX_OK');
              process.exit(0);
            }});
          }} catch (e) {{
            console.error(e);
            process.exit(1);
          }}
        }});
        "#,
        bridge_port = bridge_srv.port,
        client_pub = client_pub,
    );

    let cli_out = tokio::process::Command::new("node")
        .args(["-e", &node_cli_script])
        .output()
        .await
        .expect("run node client to rust server");
    assert!(
        cli_out.status.success(),
        "Node client -> Rust server failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );

    bridge_srv.shutdown();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = parse_scram_verifier(&verifier.to_serialized());
    let _ = parse_allow_entry("127.0.0.1:22");
    let _ = generate_master_secret();
    let _ = SystemTime::now().duration_since(UNIX_EPOCH);
}

#[test]
fn test_cli_server_and_client_subcommands_loopback_mode() {
    let bin = env!("CARGO_BIN_EXE_p2pgate-rs");
    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_phase6_cli_procs");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Verify --version output matches p2pbeam expectation
    let ver_out = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    let ver_str = String::from_utf8_lossy(&ver_out.stdout);
    assert!(ver_str.trim().starts_with("p2pgate 1.16.0-rs"));

    // 2. Start an echo TCP backend
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let backend_port = std_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = std_listener.accept() {
            let mut buf = [0u8; 64];
            if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    // 3. Setup server config via CLI
    let srv_cfg_path = tmp_dir.join("server.json");
    let setup_out = Command::new(bin)
        .args([
            "setup",
            "--config",
            srv_cfg_path.to_str().unwrap(),
            "--port",
            &backend_port.to_string(),
        ])
        .output()
        .unwrap();
    assert!(setup_out.status.success());
    let setup_json: serde_json::Value = serde_json::from_slice(&setup_out.stdout).unwrap();
    let master_secret = setup_json["masterSecret"].as_str().unwrap().to_string();
    let password = setup_json["password"].as_str().unwrap().to_string();

    // 4. Spawn `p2pgate-rs server --no-dht`
    let token_path = tmp_dir.join("control.token");
    let mut srv_proc = Command::new(bin)
        .args([
            "server",
            "--config",
            srv_cfg_path.to_str().unwrap(),
            "--no-dht",
            "--control-token",
            token_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut srv_reader = BufReader::new(srv_proc.stdout.take().unwrap());
    let mut srv_line = String::new();
    srv_reader.read_line(&mut srv_line).unwrap();
    let srv_info: serde_json::Value = serde_json::from_str(srv_line.trim()).unwrap();
    assert_eq!(srv_info["ok"], true);
    let bridge_port = srv_info["bridgePort"].as_u64().unwrap() as u16;

    // 5. Prepare client config & key, then spawn `p2pgate-rs client --no-dht --pin-stdin`
    let cli_key_path = tmp_dir.join("client-key.json");
    let cli_cfg_path = tmp_dir.join("client.json");
    let cli_cfg_json = serde_json::json!({
        "mode": "client",
        "masterSecret": master_secret,
        "clientKeyPath": cli_key_path.to_str().unwrap(),
        "localPort": 0
    });
    std::fs::write(
        &cli_cfg_path,
        serde_json::to_string_pretty(&cli_cfg_json).unwrap(),
    )
    .unwrap();

    let mut cli_proc = Command::new(bin)
        .args([
            "client",
            "--config",
            cli_cfg_path.to_str().unwrap(),
            "--no-dht",
            "--bridge-port",
            &bridge_port.to_string(),
            "--pin-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = cli_proc.stdin.take().unwrap();
        writeln!(stdin, "{}", password).unwrap();
    }

    let mut cli_reader = BufReader::new(cli_proc.stdout.take().unwrap());
    let mut cli_line = String::new();
    cli_reader.read_line(&mut cli_line).unwrap();
    let cli_info: serde_json::Value = serde_json::from_str(cli_line.trim()).unwrap();
    assert_eq!(cli_info["ok"], true);
    let local_port = cli_info["localPort"].as_u64().unwrap() as u16;

    // 6. Send real TCP bytes through the spawned CLI client -> CLI server -> backend
    std::thread::sleep(Duration::from_millis(50));
    let mut app = std::net::TcpStream::connect(("127.0.0.1", local_port)).unwrap();
    app.write_all(b"CLI_PROCESS_E2E_SUCCESS").unwrap();
    let mut reply = [0u8; 23];
    std::io::Read::read_exact(&mut app, &mut reply).unwrap();
    assert_eq!(&reply, b"CLI_PROCESS_E2E_SUCCESS");

    let _ = cli_proc.kill();
    let _ = cli_proc.wait();
    let _ = srv_proc.kill();
    let _ = srv_proc.wait();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
