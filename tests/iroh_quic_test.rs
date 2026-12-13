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
