use iroh::SecretKey;
use p2pgate_rs::auth::ServerChallengeConfig;
use p2pgate_rs::client::GateClientConfig;
use p2pgate_rs::crypto::{derive_scram_verifier, parse_scram_verifier};
use p2pgate_rs::iroh_transport::IrohQuicTransport;
use p2pgate_rs::keygen::GateKeyPair;
use p2pgate_rs::mux::OpenRequest;
use std::time::Duration;

#[tokio::test]
async fn test_iroh_quic_bistream_scram_auth_and_mux_roundtrip() {
    let srv_key = SecretKey::generate();
    let server_ep = IrohQuicTransport::bind_server_with_key(srv_key)
        .await
        .expect("bind iroh server");
    let server_addr = server_ep.addr().await;

    let password = "QUIC-SCRAM-PASSWORD-2026";
    let verifier_raw = derive_scram_verifier(password, None).expect("derive scram verifier");
    let parsed_verifier = parse_scram_verifier(&verifier_raw.to_serialized()).expect("parse verifier");

    let challenge_cfg = ServerChallengeConfig {
        pin_verifier: parsed_verifier.clone(),
        pwd_verifier: Some(parsed_verifier),
        allow_mux: true,
        max_channels: 16,
        compress_algorithms: vec![],
        auth_timeout_ms: 10_000,
    };

    let server_task = tokio::spawn(async move {
        let (client_pub, _srv_carrier, mut accept_rx) = server_ep
            .accept_authenticated_mux_session(&challenge_cfg)
            .await
            .expect("server accept authenticated mux session");

        let mut ch = tokio::time::timeout(Duration::from_secs(10), accept_rx.recv())
            .await
            .expect("wait mux channel timeout")
            .expect("mux channel stream closed");

        assert_eq!(ch.meta.target.as_deref(), Some("webdav"));

        let chunk = ch.recv().await.expect("server read mux channel");
        let received = String::from_utf8_lossy(&chunk).to_string();
        let reply = format!("IROH_QUIC_MUX_ECHO:{}", received);
        ch.write_all(reply.as_bytes())
            .await
            .expect("server write mux channel");
        ch.shutdown_write().await.expect("server shutdown write");

        tokio::time::sleep(Duration::from_millis(200)).await;
        server_ep.close().await;
        client_pub
    });

    let client_kp = GateKeyPair::from_seed([0x5au8; 32]);
    let client_seed_hex = client_kp.seed_hex();
    let client_ep = IrohQuicTransport::bind_client(&client_seed_hex)
        .await
        .expect("bind iroh client");

    let mut client_cfg = GateClientConfig::new(client_kp.clone());
    client_cfg.credential = Some(password.to_string());
    client_cfg.target = Some("webdav".to_string());
    client_cfg.mux = true;
    client_cfg.auth_timeout_ms = 10_000;

    let client_carrier = client_ep
        .connect_authenticated_mux_carrier(server_addr, &client_cfg)
        .await
        .expect("client connect authenticated mux carrier");

    let mut ch = client_carrier
        .open_channel(OpenRequest {
            target: Some("webdav".to_string()),
            compress: None,
        })
        .await
        .expect("open mux channel over quic");

    let payload = b"HELLO_NATIVE_RUST_QUIC_IROH_2026";
    ch.write_all(payload)
        .await
        .expect("client write mux channel");

    let reply_chunk = tokio::time::timeout(Duration::from_secs(10), ch.recv())
        .await
        .expect("client recv timeout")
        .expect("client expected echo chunk");

    assert_eq!(
        String::from_utf8_lossy(&reply_chunk),
        "IROH_QUIC_MUX_ECHO:HELLO_NATIVE_RUST_QUIC_IROH_2026"
    );

    client_ep.close().await;

    let authed_client_pub = server_task.await.expect("server task join");
    assert_eq!(authed_client_pub, client_kp.public_key_hex());
}

#[tokio::test]
async fn test_iroh_quic_16mib_throughput() {
    use sha2::{Digest, Sha256};

    const TOTAL_BYTES: usize = 16 * 1024 * 1024;
    let payload: Vec<u8> = (0..TOTAL_BYTES).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let expected_sha = Sha256::digest(&payload).to_vec();

    let srv_key = SecretKey::generate();
    let server_ep = IrohQuicTransport::bind_server_with_key(srv_key)
        .await
        .expect("bind iroh server");
    let server_addr = server_ep.addr().await;

    let password = "QUIC-THROUGHPUT-2026";
    let verifier_raw = derive_scram_verifier(password, None).expect("derive scram verifier");
    let parsed_verifier = parse_scram_verifier(&verifier_raw.to_serialized()).expect("parse verifier");

    let challenge_cfg = ServerChallengeConfig {
        pin_verifier: parsed_verifier.clone(),
        pwd_verifier: Some(parsed_verifier),
        allow_mux: true,
        max_channels: 16,
        compress_algorithms: vec![],
        auth_timeout_ms: 10_000,
    };

    let srv_payload = payload.clone();
    let server_task = tokio::spawn(async move {
        let (_client_pub, _srv_carrier, mut accept_rx) = server_ep
            .accept_authenticated_mux_session(&challenge_cfg)
            .await
            .expect("server accept authenticated mux session");

        let mut ch = tokio::time::timeout(Duration::from_secs(10), accept_rx.recv())
            .await
            .expect("wait mux channel timeout")
            .expect("mux channel closed");

        ch.write_all(&srv_payload)
            .await
            .expect("server stream 16 MiB");
        ch.shutdown_write().await.expect("server shutdown write");

        tokio::time::sleep(Duration::from_millis(300)).await;
        server_ep.close().await;
    });

    let client_kp = GateKeyPair::from_seed([0x7bu8; 32]);
    let client_ep = IrohQuicTransport::bind_client(&client_kp.seed_hex())
        .await
        .expect("bind iroh client");

    let mut client_cfg = GateClientConfig::new(client_kp);
    client_cfg.credential = Some(password.to_string());
    client_cfg.target = Some("webdav".to_string());
    client_cfg.mux = true;
    client_cfg.auth_timeout_ms = 10_000;

    let client_carrier = client_ep
        .connect_authenticated_mux_carrier(server_addr, &client_cfg)
        .await
        .expect("client connect authenticated mux carrier");

    let mut ch = client_carrier
        .open_channel(OpenRequest {
            target: Some("webdav".to_string()),
            compress: None,
        })
        .await
        .expect("open mux channel over quic");

    let started = std::time::Instant::now();
    let mut hasher = Sha256::new();
    let mut received = 0usize;
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(15), ch.recv())
        .await
        .expect("client recv chunk timeout")
    {
        hasher.update(&chunk);
        received += chunk.len();
    }
    let elapsed = started.elapsed();
    let mb_per_sec = (received as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64().max(0.0001);
    eprintln!(
        "[bench] iroh_quic_16mib: received={} bytes in {:.3}s ({:.2} MB/s)",
        received,
        elapsed.as_secs_f64(),
        mb_per_sec
    );

    assert_eq!(received, TOTAL_BYTES);
    assert_eq!(hasher.finalize().to_vec(), expected_sha);

    client_ep.close().await;
    server_task.await.expect("server task join");
}

#[tokio::test]
async fn test_iroh_rolling_slot_dual_endpoints_and_hourly_rotation() {
    use p2pgate_rs::audit_log::AuditLog;
    use p2pgate_rs::auth_guard::AuthGuard;
    use p2pgate_rs::crypto::{derive_slot_seed, generate_master_secret};
    use p2pgate_rs::device_registry::{DeviceRegistry, VerificationMode};
    use p2pgate_rs::iroh_transport::{
        current_and_next_slot_endpoint_ids, IrohRollingSlotServer,
    };
    use p2pgate_rs::server::{default_single_target_config, GateServerRuntime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Local 127.0.0.1 TCP echo backend
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind backend");
    let backend_port = backend.local_addr().unwrap().port();
    let backend_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock.write_all(b"SLOT_ECHO:").await;
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_iroh_rolling_slot_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");

    let client_kp = GateKeyPair::from_seed([0x9cu8; 32]);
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
    .expect("create server runtime");

    let master_secret = generate_master_secret();
    let (expected_cur_id, expected_next_id) =
        current_and_next_slot_endpoint_ids(&master_secret).expect("derive cur/next ids");
    assert_ne!(expected_cur_id, expected_next_id);

    let rolling_srv = IrohRollingSlotServer::bind(&master_secret, runtime.clone(), 10_000)
        .await
        .expect("bind rolling slot server");

    let initial_slot = rolling_srv.current_slot().await;
    let cur_ep = rolling_srv.current_endpoint().await;
    let next_ep = rolling_srv.next_endpoint().await;

    assert_eq!(cur_ep.endpoint_id_hex(), expected_cur_id);
    assert_eq!(next_ep.endpoint_id_hex(), expected_next_id);

    let cur_addr = cur_ep.addr().await;
    let next_addr = next_ep.addr().await;

    let client_ep = IrohQuicTransport::bind_client(&client_kp.seed_hex())
        .await
        .expect("bind client endpoint");
    let mut client_cfg = GateClientConfig::new(client_kp.clone());
    client_cfg.mux = true;
    client_cfg.auth_timeout_ms = 10_000;

    // 1. Connect using current rolling slot EndpointId (cur_key)
    let carrier_cur = client_ep
        .connect_authenticated_mux_carrier(cur_addr, &client_cfg)
        .await
        .expect("connect to cur_key endpoint");
    let mut ch_cur = carrier_cur
        .open_channel(OpenRequest {
            target: None,
            compress: None,
        })
        .await
        .expect("open channel on cur_key");
    ch_cur.write_all(b"VIA_CUR_SLOT").await.expect("write cur");
    let resp_cur = tokio::time::timeout(Duration::from_secs(10), ch_cur.recv())
        .await
        .expect("recv cur timeout")
        .expect("recv cur chunk");
    assert_eq!(String::from_utf8_lossy(&resp_cur), "SLOT_ECHO:VIA_CUR_SLOT");

    // 2. Connect concurrently using next rolling slot EndpointId (next_key)
    let carrier_next = client_ep
        .connect_authenticated_mux_carrier(next_addr, &client_cfg)
        .await
        .expect("connect to next_key endpoint");
    let mut ch_next = carrier_next
        .open_channel(OpenRequest {
            target: None,
            compress: None,
        })
        .await
        .expect("open channel on next_key");
    ch_next
        .write_all(b"VIA_NEXT_SLOT")
        .await
        .expect("write next");
    let resp_next = tokio::time::timeout(Duration::from_secs(10), ch_next.recv())
        .await
        .expect("recv next timeout")
        .expect("recv next chunk");
    assert_eq!(
        String::from_utf8_lossy(&resp_next),
        "SLOT_ECHO:VIA_NEXT_SLOT"
    );

    // 3. Simulate crossing an hourly UTC boundary (slot -> slot + 1):
    //    old next_key is promoted to cur_key, and slot + 2 is bound as the new next_key.
    let rotated = rolling_srv
        .rotate_to_slot(initial_slot + 1)
        .await
        .expect("rotate slot");
    assert!(rotated);
    assert_eq!(rolling_srv.current_slot().await, initial_slot + 1);

    let promoted_cur_ep = rolling_srv.current_endpoint().await;
    let new_next_ep = rolling_srv.next_endpoint().await;
    assert_eq!(promoted_cur_ep.endpoint_id_hex(), expected_next_id);

    let slot_plus_2_seed =
        derive_slot_seed(&master_secret, initial_slot + 2).expect("derive slot+2 seed");
    let expected_slot2_id = GateKeyPair::from_seed(slot_plus_2_seed).public_key_hex();
    assert_eq!(new_next_ep.endpoint_id_hex(), expected_slot2_id);

    let new_next_addr = new_next_ep.addr().await;
    let carrier_slot2 = client_ep
        .connect_authenticated_mux_carrier(new_next_addr, &client_cfg)
        .await
        .expect("connect to rotated slot+2 endpoint");
    let mut ch_slot2 = carrier_slot2
        .open_channel(OpenRequest {
            target: None,
            compress: None,
        })
        .await
        .expect("open channel on rotated slot+2");
    ch_slot2
        .write_all(b"VIA_ROTATED_SLOT_2")
        .await
        .expect("write slot2");
    let resp_slot2 = tokio::time::timeout(Duration::from_secs(10), ch_slot2.recv())
        .await
        .expect("recv slot2 timeout")
        .expect("recv slot2 chunk");
    assert_eq!(
        String::from_utf8_lossy(&resp_slot2),
        "SLOT_ECHO:VIA_ROTATED_SLOT_2"
    );

    client_ep.close().await;
    rolling_srv.shutdown().await;
    backend_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
