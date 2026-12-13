use p2pgate_rs::allowlist::{is_ip_allowed, parse_allow_entry};
use p2pgate_rs::auth::{
    client_authenticate, peek_control_line, read_control_line, server_challenge_handshake,
    ClientHandshakeOptions, ServerChallengeConfig,
};
use p2pgate_rs::auth_guard::AuthGuard;
use p2pgate_rs::crypto::{
    build_auth_message, classify_credential, compute_scram_proof, derive_scram_verifier,
    derive_slot_seed, generate_master_secret, parse_scram_verifier, verify_scram_proof,
    CredentialMode,
};
use p2pgate_rs::device_registry::{
    evaluate_device_policy, parse_device_line, PolicyDecision, VerificationMode,
};
use p2pgate_rs::keygen::{generate_client_key, load_client_key, GateKeyPair};
use std::path::Path;
use std::process::Command;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn test_credential_classification_precedence() {
    // 12+ chars with hyphens MUST be classified as Pwd (case-sensitive)
    let pwd = classify_credential("AbCdE-12345-XyZ").unwrap();
    assert_eq!(pwd.mode, CredentialMode::Pwd);
    assert_eq!(pwd.secret, "AbCdE-12345-XyZ");

    // 5+5 hyphenated PIN -> uppercased without hyphen
    let pin_hyph = classify_credential("ab34k-9mnpq").unwrap();
    assert_eq!(pin_hyph.mode, CredentialMode::Pin);
    assert_eq!(pin_hyph.secret, "AB34K9MNPQ");

    // 10-char PIN -> uppercased
    let pin10 = classify_credential("ab34k9mnpq").unwrap();
    assert_eq!(pin10.mode, CredentialMode::Pin);
    assert_eq!(pin10.secret, "AB34K9MNPQ");
}

#[test]
fn test_allowlist_cidr_matching() {
    let entries = vec![
        parse_allow_entry("127.0.0.1:8080").unwrap(),
        parse_allow_entry("192.168.1.0/24:*").unwrap(),
    ];
    assert!(is_ip_allowed("127.0.0.1", 8080, &entries));
    assert!(!is_ip_allowed("127.0.0.1", 9000, &entries));
    assert!(is_ip_allowed("192.168.1.42", 443, &entries));
    assert!(!is_ip_allowed("192.168.2.42", 443, &entries));
}

#[test]
fn test_device_registry_and_auth_guard() {
    let key = "a".repeat(64);
    let line = format!("trusted,expires=2099-12-31T23:59:59Z {} laptop", key);
    let entry = parse_device_line(&line).unwrap().unwrap();
    assert_eq!(
        evaluate_device_policy(Some(&entry), VerificationMode::Hybrid, 1_700_000_000_000, false, false),
        PolicyDecision::Fastpath
    );
    assert_eq!(
        evaluate_device_policy(Some(&entry), VerificationMode::TwoStep, 1_700_000_000_000, false, false),
        PolicyDecision::Decline("interactive_unavailable")
    );

    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_guard_test");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let state_path = tmp_dir.join("lockout.json");
    let _ = std::fs::remove_file(&state_path);

    let mut guard = AuthGuard::new(state_path.clone());
    let base_now = 1_700_000_000_000u64;
    for i in 0..3 {
        guard.record_failure(&key, base_now + i * 1000);
    }
    let st = guard.get_status(&key, base_now + 3000);
    assert!(st.locked);
    assert_eq!(st.level, 3);
    assert!(guard.unlock(&key));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_leftover_preservation_and_live_scram_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let pin = "K7M9P2X4Q8";
    let verifier = derive_scram_verifier(pin, None).unwrap();
    let parsed_verifier = parse_scram_verifier(&verifier.to_serialized()).unwrap();
    let client_pub = "b".repeat(64);
    let client_pub_srv = client_pub.clone();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let cfg = ServerChallengeConfig {
            pin_verifier: parsed_verifier,
            pwd_verifier: None,
            allow_mux: true,
            max_channels: 128,
            compress_algorithms: vec![],
            auth_timeout_ms: 5000,
        };
        let out = server_challenge_handshake(&mut sock, &client_pub_srv, &cfg)
            .await
            .unwrap();
        assert!(out.mux_enabled);
        assert_eq!(out.target_name.as_deref(), Some("ssh"));

        // Read trailing payload sent immediately after handshake
        let mut tail = vec![0u8; 11];
        if !out.leftover.is_empty() {
            tail[..out.leftover.len()].copy_from_slice(&out.leftover);
        }
        if out.leftover.len() < 11 {
            sock.read_exact(&mut tail[out.leftover.len()..]).await.unwrap();
        }
        assert_eq!(&tail, b"HELLO_WORLD");
    });

    let mut cli_sock = TcpStream::connect(addr).await.unwrap();
    let opts = ClientHandshakeOptions {
        credential: Some("K7M9P-2X4Q8".into()),
        target: Some("ssh".into()),
        mux: true,
        max_channels: 128,
        compress_algorithms: None,
        auth_timeout_ms: 5000,
    };
    let cli_out = client_authenticate(&mut cli_sock, &client_pub, &opts)
        .await
        .unwrap();
    assert!(cli_out.mux_enabled);
    cli_sock.write_all(b"HELLO_WORLD").await.unwrap();
    srv.await.unwrap();

    // Also test read_control_line & peek_control_line leftover preservation directly
    let (mut a, mut b) = tokio::io::duplex(256);
    a.write_all(b"{\"v\":3}\nEXTRA_BYTES").await.unwrap();
    let line_res = read_control_line(&mut b, 1000, 1024).await.unwrap();
    assert_eq!(line_res.line, "{\"v\":3}");
    assert_eq!(&line_res.leftover[..], b"EXTRA_BYTES");

    let (mut c, mut d) = tokio::io::duplex(256);
    c.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    let peek = peek_control_line(&mut d, 100, 512).await;
    assert_eq!(peek.line.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
    assert_eq!(&peek.raw[..], b"SSH-2.0-OpenSSH_9.6\r\n");
}

#[test]
fn test_cross_language_compatibility_with_nodejs_p2pgate() {
    let p2pgate_dir = std::env::var_os("P2PGATE_NODE_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../p2pgate"));
    if !p2pgate_dir.exists() {
        return; // Skip if sibling repo not present
    }
    let p2pgate_js = p2pgate_dir.to_string_lossy().replace('\\', "/");

    let tmp_dir = std::env::temp_dir().join("p2pgate_rs_cross_node");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Rust generates encrypted v2 key + HKDF slot seed + SCRAM proof
    let rust_key_path = tmp_dir.join("rust-key.json");
    let passphrase = "SuperSecretPassphrase#2026";
    let loaded_rust = generate_client_key(&rust_key_path, Some(passphrase)).unwrap();

    let master_secret = generate_master_secret();
    let slot = 499_200u64;
    let slot_seed = derive_slot_seed(&master_secret, slot).unwrap();
    let slot_kp = GateKeyPair::from_seed(slot_seed);

    let secret_pwd = "MyCrossLangPassword#99";
    let rust_verifier = derive_scram_verifier(secret_pwd, None).unwrap();
    let srv_nonce = "11".repeat(32);
    let cli_nonce = "22".repeat(32);
    let auth_msg = build_auth_message(&srv_nonce, &cli_nonce, &loaded_rust.public_key);
    let rust_proof = compute_scram_proof(&rust_verifier.client_key, &rust_verifier.stored_key, &auth_msg);

    // 2. Ask Node.js p2pgate to:
    //    (a) derive the same slot public key via HyperDHT.keyPair(deriveSlotSeed(...))
    //    (b) load & decrypt Rust's encrypted v2 key file
    //    (c) verify Rust's SCRAM proof
    //    (d) generate a Node.js encrypted v2 key file for Rust to load!
    let node_key_path = tmp_dir.join("node-key.json");
    let node_script = format!(
        r#"
        const assert = require('node:assert/strict');
        const c = require('{p2pgate_js}/src/crypto-utils');
        const k = require('{p2pgate_js}/src/keygen');
        (async () => {{
          const pubHex = c.deriveServerPublicKeyHex({master_secret:?}, {slot});
          assert.equal(pubHex, {expected_slot_pub:?}, 'slot public key mismatch');

          const loadedFromRust = await k.loadClientKey({rust_key_path:?}, {{ passphrase: {passphrase:?} }});
          assert.equal(loadedFromRust.publicKey, {rust_pub:?}, 'rust->node encrypted key mismatch');

          const ok = c.verifyScramProof(
            Buffer.from({rust_proof_hex:?}, 'hex'),
            Buffer.from({stored_key_hex:?}, 'hex'),
            {auth_msg:?}
          );
          assert.equal(ok, true, 'rust->node SCRAM proof failed');

          const nodeGen = await k.generateClientKey({node_key_path:?}, {{ passphrase: {passphrase:?} }});
          console.log(JSON.stringify({{ nodePub: nodeGen.publicKey }}));
        }})().catch((e) => {{ console.error(e); process.exit(1); }});
        "#,
        master_secret = master_secret,
        slot = slot,
        expected_slot_pub = slot_kp.public_key_hex(),
        rust_key_path = rust_key_path.to_string_lossy(),
        passphrase = passphrase,
        rust_pub = loaded_rust.public_key,
        rust_proof_hex = hex::encode(rust_proof),
        stored_key_hex = rust_verifier.stored_key_hex,
        auth_msg = auth_msg,
        node_key_path = node_key_path.to_string_lossy(),
    );

    let output = Command::new("node")
        .args(["-e", &node_script])
        .output()
        .expect("run node cross-test");
    assert!(
        output.status.success(),
        "Node cross-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(stdout_str.trim()).unwrap();
    let expected_node_pub = parsed["nodePub"].as_str().unwrap();

    // 3. Rust loads & decrypts the key file generated by Node.js
    let loaded_from_node = load_client_key(&node_key_path, Some(passphrase)).unwrap();
    assert_eq!(loaded_from_node.public_key, expected_node_pub);
    assert!(loaded_from_node.encrypted);

    // Also verify Rust's verify_scram_proof agrees
    assert!(verify_scram_proof(
        &rust_proof,
        &rust_verifier.stored_key,
        &auth_msg
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
