use bytes::Bytes;
use p2pgate_rs::audit_log::default_audit_log_path;
use p2pgate_rs::audit_view::{read_audit_events, AuditQueryOptions};
use p2pgate_rs::client::{
    start_client_tunnel_with_carrier, start_loopback_client_tunnel, GateClientConfig,
};
use p2pgate_rs::compress;
use p2pgate_rs::config_loader::{
    default_config_path, load_and_validate_config, redact_config_json, save_config,
    summarize_config,
};
use p2pgate_rs::control::{
    create_control_token, default_control_token_path, remove_control_token,
    start_loopback_control_server,
};
use p2pgate_rs::crypto;
use p2pgate_rs::dht_bridge::{build_server_runtime_from_config, HyperDhtSidecar};
use p2pgate_rs::doctor::run_doctor;
use p2pgate_rs::hosts::{default_hosts_path, delete_host, read_hosts_file};
use p2pgate_rs::iroh_transport::{
    current_and_prev_slot_endpoint_ids, endpoint_addr_with_socket, IrohQuicTransport,
    IrohRollingSlotServer,
};
use p2pgate_rs::keygen::{
    default_client_key_path, expand_home, generate_client_key, load_client_key,
};
use p2pgate_rs::master::{fingerprint, rotate_master_secret};
use p2pgate_rs::mux::{MuxCarrier, OpenRequest, CHANNEL_WINDOW, HEADER_BYTES, MAX_FRAME};
use p2pgate_rs::qr::qr_ansi_utf8;
use p2pgate_rs::quickstart::{create_server_password_config, write_quickstart_file};
use p2pgate_rs::server::start_loopback_bridge_server;
use p2pgate_rs::share::{encode_share_link, generate_share_password, DEFAULT_TTL_MS};
use rand::RngCore;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub const VERSION: &str = concat!("1.16.0-rs.", env!("CARGO_PKG_VERSION"));

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn resolve_cfg_path(args: &[String]) -> PathBuf {
    flag_value(args, "--config")
        .map(|s| expand_home(&s))
        .unwrap_or_else(default_config_path)
}

async fn bench_mux(
    total_bytes: u64,
    channels: usize,
    zstd_level: Option<i32>,
) -> Result<(f64, f64), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind: {}", e))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let received = Arc::new(AtomicU64::new(0));
    let recv_srv = received.clone();

    let srv_handle = tokio::spawn(async move {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let _ = socket.set_nodelay(true);
        let (_carrier, Some(mut accept_rx)) = MuxCarrier::spawn(socket, true) else {
            return;
        };
        while let Some(mut ch) = accept_rx.recv().await {
            let r = recv_srv.clone();
            tokio::spawn(async move {
                while let Some(chunk) = ch.recv().await {
                    if zstd_level.is_some() {
                        if let Ok(raw) = compress::decompress_chunk(
                            compress::Algorithm::Zstd,
                            &chunk,
                            compress::DecompressGuard::default(),
                        ) {
                            r.fetch_add(raw.len() as u64, Ordering::Relaxed);
                        }
                    } else {
                        r.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                }
            });
        }
    });

    let client_sock = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {}", e))?;
    let _ = client_sock.set_nodelay(true);
    let (carrier, _) = MuxCarrier::spawn(client_sock, false);

    let mut payload_raw = vec![0u8; 64 * 1024];
    rand::thread_rng().fill_bytes(&mut payload_raw);
    let payload_bytes = Bytes::from(payload_raw);

    let per_channel = total_bytes / (channels as u64);
    let start = Instant::now();

    let mut handles = Vec::with_capacity(channels);
    for _ in 0..channels {
        let c = carrier.clone();
        let data = payload_bytes.clone();
        handles.push(tokio::spawn(async move {
            let mut ch = c
                .open_channel(OpenRequest {
                    target: Some("sink".into()),
                    compress: zstd_level.map(|_| "zstd".into()),
                })
                .await
                .expect("open_channel");
            let mut sent = 0u64;
            while sent < per_channel {
                let remain = (per_channel - sent) as usize;
                let slice = if remain >= data.len() {
                    data.clone()
                } else {
                    data.slice(0..remain)
                };
                if let Some(lvl) = zstd_level {
                    for part in slice.chunks(12 * 1024) {
                        let comp = compress::compress_chunk(compress::Algorithm::Zstd, part, lvl)
                            .expect("zstd compress");
                        ch.write_bytes(Bytes::from(comp)).await.expect("write");
                    }
                } else {
                    ch.write_bytes(slice.clone()).await.expect("write");
                }
                sent += slice.len() as u64;
            }
            ch.close().await.expect("close");
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    while received.load(Ordering::Relaxed) < per_channel * (channels as u64) {
        tokio::task::yield_now().await;
    }

    let elapsed = start.elapsed().as_secs_f64();
    let mb = (per_channel * (channels as u64)) as f64 / (1024.0 * 1024.0);
    srv_handle.abort();
    Ok((elapsed, mb / elapsed))
}

async fn bench_raw_tcp(total_bytes: u64) -> Result<(f64, f64), String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind: {}", e))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;

    let srv = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let _ = s.set_nodelay(true);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let mut client = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {}", e))?;
    let _ = client.set_nodelay(true);

    let mut payload = vec![0u8; 64 * 1024];
    rand::thread_rng().fill_bytes(&mut payload);

    let start = Instant::now();
    let mut sent = 0u64;
    while sent < total_bytes {
        let n = ((total_bytes - sent) as usize).min(payload.len());
        client
            .write_all(&payload[..n])
            .await
            .map_err(|e| e.to_string())?;
        sent += n as u64;
    }
    client.shutdown().await.map_err(|e| e.to_string())?;
    let _ = srv.await;

    let elapsed = start.elapsed().as_secs_f64();
    let mb = (total_bytes as f64) / (1024.0 * 1024.0);
    Ok((elapsed, mb / elapsed))
}

fn run_verify() -> Result<(), String> {
    let secret = crypto::generate_master_secret();
    crypto::assert_master_secret(&secret)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis() as u64;
    let slot = crypto::get_slot(now_ms);
    let seed = crypto::derive_slot_seed(&secret, slot)?;

    let pin = crypto::generate_session_pin();
    let formatted = crypto::format_session_pin(&pin);
    let classified_pin = crypto::classify_credential(&formatted)?;
    if classified_pin.mode != crypto::CredentialMode::Pin || classified_pin.secret != pin {
        return Err("PIN classification round-trip mismatch".into());
    }

    let classified_pwd = crypto::classify_credential("abcde-12345-xyz")?;
    if classified_pwd.mode != crypto::CredentialMode::Pwd {
        return Err("12+ char password with hyphens must classify as Pwd".into());
    }

    let verifier = crypto::derive_scram_verifier(&pin, None)?;
    let auth_msg =
        crypto::build_auth_message(&"a".repeat(64), &"b".repeat(64), &"c".repeat(64));
    let proof = crypto::compute_scram_proof(&verifier.client_key, &verifier.stored_key, &auth_msg);
    if !crypto::verify_scram_proof(&proof, &verifier.stored_key, &auth_msg) {
        return Err("SCRAM proof verification failed".into());
    }

    let sample = b"p2pgate-rs wire protocol verification payload repeated for zstd/gzip check";
    let z = compress::compress_chunk(compress::Algorithm::Zstd, sample, 1)?;
    let z_out = compress::decompress_chunk(
        compress::Algorithm::Zstd,
        &z,
        compress::DecompressGuard::default(),
    )?;
    if z_out != sample {
        return Err("zstd round-trip mismatch".into());
    }

    let g = compress::compress_chunk(compress::Algorithm::Gzip, sample, 1)?;
    let g_out = compress::decompress_chunk(
        compress::Algorithm::Gzip,
        &g,
        compress::DecompressGuard::default(),
    )?;
    if g_out != sample {
        return Err("gzip round-trip mismatch".into());
    }

    println!(
        "OK: p2pgate-rs protocol check passed (HEADER_BYTES={}, MAX_FRAME={}, CHANNEL_WINDOW={}, slot={}, seed_prefix={})",
        HEADER_BYTES,
        MAX_FRAME,
        CHANNEL_WINDOW,
        slot,
        &hex::encode(seed)[..16]
    );
    Ok(())
}

fn print_help() {
    println!(
        r#"p2pgate-rs v{} — Native Rust P2P TCP/UDP/SOCKS5/Share Gateway

Usage:
  p2pgate-rs --version
  p2pgate-rs verify
  p2pgate-rs bench [--mb 256]
  p2pgate-rs server [--config <path>] [--port <targetPort>] [--transport hyperdht|iroh] [--bridge-port <port>] [--no-dht]
  p2pgate-rs client [--config <path>] [--target <name>] [--port <localPort>] [--socks5 <port>] [--transport hyperdht|iroh] [--remote <endpointId>] [--remote-addr <ip:port>] [--bridge-port <port>] [--pin-stdin] [--no-dht]
  p2pgate-rs setup [--config <path>] [--port <targetPort>]
  p2pgate-rs keygen [--key <path>] [--force] [--passphrase <pass>]
  p2pgate-rs doctor [--config <path>] [--json]
  p2pgate-rs config validate [--config <path>] [--json]
  p2pgate-rs config show [--config <path>] [--json]
  p2pgate-rs master show [--config <path>] [--reveal] [--json]
  p2pgate-rs master reset [--config <path>] [--dry-run] [--json]
  p2pgate-rs hosts list|remove <alias>
  p2pgate-rs audit [--tail 20] [--failures] [--json]
  p2pgate-rs share-link --port <port> [--target share] [--qr]"#,
        VERSION
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "help" | "--help" | "-h" => print_help(),
        "--version" | "-v" | "version" => {
            println!("p2pgate {}", VERSION);
        }
        "verify" => {
            if let Err(e) = run_verify() {
                eprintln!("VERIFY FAILED: {}", e);
                std::process::exit(1);
            }
        }
        "bench" => {
            let mb: u64 = flag_value(&args, "--mb")
                .and_then(|v| v.parse().ok())
                .unwrap_or(256);
            let total_bytes = mb * 1024 * 1024;

            println!("=== p2pgate-rs Loopback Data-Plane Benchmark ({} MB) ===", mb);
            if let Ok((sec, mbps)) = bench_raw_tcp(total_bytes).await {
                println!("1) Raw TCP Baseline           : {:>6.3} s | {:>8.1} MB/s", sec, mbps);
            }
            if let Ok((sec, mbps)) = bench_mux(total_bytes, 1, None).await {
                println!("2) Rust Mux (1 ch, 16KB frame): {:>6.3} s | {:>8.1} MB/s", sec, mbps);
            }
            if let Ok((sec, mbps)) = bench_mux(total_bytes, 4, None).await {
                println!("3) Rust Mux (4 ch parallel)   : {:>6.3} s | {:>8.1} MB/s", sec, mbps);
            }
            if let Ok((sec, mbps)) = bench_mux(total_bytes, 1, Some(1)).await {
                println!("4) Rust Mux + Zstd (level 1)  : {:>6.3} s | {:>8.1} MB/s", sec, mbps);
            }
        }
        "server" => {
            let cfg_path = resolve_cfg_path(&args);
            let override_port: Option<u16> = flag_value(&args, "--port").and_then(|v| v.parse().ok());
            let bridge_port: u16 = flag_value(&args, "--bridge-port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let transport_mode = flag_value(&args, "--transport")
                .or_else(|| std::env::var("P2PGATE_TRANSPORT").ok())
                .unwrap_or_else(|| "hyperdht".to_string())
                .to_ascii_lowercase();
            let use_iroh = transport_mode == "iroh" || transport_mode == "quic";
            let no_dht = has_flag(&args, "--no-dht") || use_iroh;

            let cfg = match load_and_validate_config(&cfg_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("CONFIG ERROR: {}", e);
                    std::process::exit(1);
                }
            };

            let runtime = match build_server_runtime_from_config(&cfg, &cfg_path, override_port) {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("SERVER INIT ERROR: {}", e);
                    std::process::exit(1);
                }
            };

            let mut bridge_srv = match start_loopback_bridge_server(bridge_port, runtime.clone()).await {
                Ok(srv) => srv,
                Err(e) => {
                    eprintln!("BRIDGE ERROR: {}", e);
                    std::process::exit(1);
                }
            };

            let token_path = flag_value(&args, "--control-token")
                .map(|s| expand_home(&s))
                .unwrap_or_else(default_control_token_path);
            let ctrl_token = create_control_token(&token_path).unwrap_or_else(|_| crypto::generate_master_secret());
            let rt_ctrl = runtime.clone();
            let mut ctrl_srv = start_loopback_control_server(0, ctrl_token, move |req| {
                let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
                match cmd {
                    "ping" => serde_json::json!({ "ok": true, "pong": true }),
                    "status" => serde_json::json!({
                        "ok": true,
                        "defaultTarget": rt_ctrl.cfg.default_target,
                        "verificationMode": format!("{:?}", rt_ctrl.cfg.verification_mode),
                    }),
                    _ => serde_json::json!({ "ok": false, "error": "UNKNOWN_CMD" }),
                }
            })
            .await
            .ok();

            let sidecar = if no_dht {
                None
            } else {
                match HyperDhtSidecar::start_server(bridge_srv.port, &cfg.master_secret).await {
                    Ok(sc) => Some(sc),
                    Err(e) => {
                        eprintln!("HYPERDHT SIDECAR ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            };

            let iroh_srv = if use_iroh {
                match IrohRollingSlotServer::bind(
                    &cfg.master_secret,
                    runtime.clone(),
                    runtime.cfg.auth_timeout_ms,
                )
                .await
                {
                    Ok(srv) => Some(srv),
                    Err(e) => {
                        eprintln!("IROH QUIC ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };

            let (iroh_id, iroh_direct_addr) = match &iroh_srv {
                Some(srv) => {
                    let cur_ep = srv.current_endpoint().await;
                    (
                        Some(cur_ep.endpoint_id_hex()),
                        cur_ep.bound_socket_addr_str().await,
                    )
                }
                None => (None, None),
            };

            let pin = runtime.current_pin().await;
            let info = serde_json::json!({
                "ok": true,
                "mode": "server",
                "transport": if use_iroh { "iroh" } else { "hyperdht" },
                "bridgePort": bridge_srv.port,
                "controlPort": ctrl_srv.as_ref().map(|c| c.port),
                "sessionPin": pin,
                "irohEndpointId": iroh_id,
                "irohDirectAddr": iroh_direct_addr,
                "publicKeys": sidecar.as_ref().map(|s| s.public_keys.clone()).unwrap_or_default(),
            });
            println!("{}", serde_json::to_string(&info).unwrap());

            let _ = tokio::signal::ctrl_c().await;
            if let Some(srv) = iroh_srv {
                srv.shutdown().await;
            }
            if let Some(sc) = sidecar {
                sc.shutdown().await;
            }
            if let Some(mut c) = ctrl_srv.take() {
                c.shutdown();
            }
            remove_control_token(&token_path);
            bridge_srv.shutdown();
        }
        "client" => {
            let cfg_path = resolve_cfg_path(&args);
            let cfg = match load_and_validate_config(&cfg_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("CONFIG ERROR: {}", e);
                    std::process::exit(1);
                }
            };

            let local_port: u16 = flag_value(&args, "--port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(cfg.local_port);
            let socks_port: Option<u16> = flag_value(&args, "--socks5")
                .and_then(|v| v.parse().ok())
                .or(cfg.socks5_port);
            let target = flag_value(&args, "--target").or_else(|| cfg.default_target.clone());
            let explicit_bridge_port: Option<u16> =
                flag_value(&args, "--bridge-port").and_then(|v| v.parse().ok());
            let transport_mode = flag_value(&args, "--transport")
                .or_else(|| std::env::var("P2PGATE_TRANSPORT").ok())
                .unwrap_or_else(|| "hyperdht".to_string())
                .to_ascii_lowercase();
            let use_iroh = transport_mode == "iroh" || transport_mode == "quic";
            let remote_endpoint = flag_value(&args, "--remote")
                .or_else(|| flag_value(&args, "--endpoint-id"));
            let remote_socket_addr = flag_value(&args, "--remote-addr")
                .or_else(|| flag_value(&args, "--addr"));
            let no_dht = has_flag(&args, "--no-dht");
            let pin_stdin = has_flag(&args, "--pin-stdin");

            let credential = if pin_stdin {
                let mut stdin = BufReader::new(tokio::io::stdin());
                let mut line = String::new();
                let _ = stdin.read_line(&mut line).await;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            } else {
                std::env::var("P2PGATE_PIN").ok().filter(|s| !s.trim().is_empty())
            };

            let key_path = cfg
                .client_key_path
                .as_deref()
                .map(expand_home)
                .unwrap_or_else(default_client_key_path);
            let key_pass = std::env::var("P2PGATE_KEY_PASSPHRASE").ok();
            let kp = if key_path.exists() {
                match load_client_key(&key_path, key_pass.as_deref()) {
                    Ok(loaded) => loaded.key_pair,
                    Err(e) => {
                        eprintln!("KEY LOAD ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            } else {
                match generate_client_key(&key_path, key_pass.as_deref()) {
                    Ok(gen) => gen.key_pair,
                    Err(e) => {
                        eprintln!("KEYGEN ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            };

            let mut cli_cfg = GateClientConfig::new(kp.clone());
            cli_cfg.credential = credential;
            cli_cfg.target = target.clone();

            if use_iroh {
                let ep = match IrohQuicTransport::bind_client(&kp.seed_hex()).await {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("IROH QUIC CLIENT ERROR: {}", e);
                        std::process::exit(1);
                    }
                };
                let remote_hex = match remote_endpoint {
                    Some(id) => id,
                    None => match current_and_prev_slot_endpoint_ids(&cfg.master_secret) {
                        Ok((cur, _prev)) => cur,
                        Err(e) => {
                            eprintln!("IROH SLOT ID ERROR: {}", e);
                            std::process::exit(1);
                        }
                    },
                };
                let remote_addr =
                    match endpoint_addr_with_socket(&remote_hex, remote_socket_addr.as_deref()) {
                        Ok(a) => a,
                        Err(e) => {
                            eprintln!("IROH ENDPOINT ADDR ERROR: {}", e);
                            std::process::exit(1);
                        }
                    };
                let carrier = match ep.connect_authenticated_mux_carrier(remote_addr, &cli_cfg).await {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("IROH QUIC CONNECT ERROR: {}", e);
                        std::process::exit(1);
                    }
                };
                let mut handle = match start_client_tunnel_with_carrier(
                    local_port,
                    socks_port,
                    target.clone(),
                    carrier,
                )
                .await
                {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("TUNNEL ERROR: {}", e);
                        std::process::exit(1);
                    }
                };
                let info = serde_json::json!({
                    "ok": true,
                    "mode": "client",
                    "transport": "iroh",
                    "localPort": handle.local_port,
                    "socksPort": handle.socks_port,
                    "target": target,
                });
                println!("{}", serde_json::to_string(&info).unwrap());

                let _ = tokio::signal::ctrl_c().await;
                handle.shutdown();
                ep.close().await;
            } else {
                let (sidecar, target_bridge_port) = if no_dht {
                    let Some(bp) = explicit_bridge_port else {
                        eprintln!("--no-dht requires --bridge-port <port>");
                        std::process::exit(1);
                    };
                    (None, bp)
                } else {
                    std::env::set_var("P2PGATE_RAW_DHT_PROXY", "1");
                    match HyperDhtSidecar::start_client(&kp.seed_hex(), &cfg.master_secret).await {
                        Ok(sc) => {
                            let bp = sc.proxy_port.unwrap();
                            (Some(sc), bp)
                        }
                        Err(e) => {
                            eprintln!("HYPERDHT SIDECAR ERROR: {}", e);
                            std::process::exit(1);
                        }
                    }
                };

                let mut handle = match start_loopback_client_tunnel(
                    local_port,
                    socks_port,
                    target_bridge_port,
                    cli_cfg,
                )
                .await
                {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("TUNNEL ERROR: {}", e);
                        std::process::exit(1);
                    }
                };

                let info = serde_json::json!({
                    "ok": true,
                    "mode": "client",
                    "transport": "hyperdht",
                    "localPort": handle.local_port,
                    "socksPort": handle.socks_port,
                    "target": target,
                });
                println!("{}", serde_json::to_string(&info).unwrap());

                let _ = tokio::signal::ctrl_c().await;
                handle.shutdown();
                if let Some(sc) = sidecar {
                    sc.shutdown().await;
                }
            }
        }
        "setup" => {
            let cfg_path = resolve_cfg_path(&args);
            let target_port: u16 = flag_value(&args, "--port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8022);
            match create_server_password_config(target_port, 8022) {
                Ok(setup) => {
                    if let Err(e) = save_config(&cfg_path, &setup.config) {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                    let qs_path = cfg_path.with_file_name("quickstart.txt");
                    let _ = write_quickstart_file(
                        &qs_path,
                        &cfg_path,
                        &setup.master_secret,
                        &setup.password,
                        target_port,
                    );
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "configPath": cfg_path,
                            "quickstartPath": qs_path,
                            "masterSecret": setup.master_secret,
                            "password": setup.password,
                            "targetPort": target_port,
                        }))
                        .unwrap()
                    );
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "keygen" => {
            let key_path = flag_value(&args, "--key")
                .map(|s| expand_home(&s))
                .unwrap_or_else(default_client_key_path);
            let pass = flag_value(&args, "--passphrase");
            let force = has_flag(&args, "--force");

            if key_path.exists() && !force {
                match load_client_key(&key_path, pass.as_deref()) {
                    Ok(loaded) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": true,
                                "existing": true,
                                "path": loaded.path,
                                "publicKey": loaded.public_key,
                                "encrypted": loaded.encrypted,
                            }))
                            .unwrap()
                        );
                        return;
                    }
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                }
            }

            match generate_client_key(&key_path, pass.as_deref()) {
                Ok(gen) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "existing": false,
                            "path": gen.path,
                            "publicKey": gen.public_key,
                            "encrypted": gen.encrypted,
                        }))
                        .unwrap()
                    );
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "doctor" => {
            let cfg_path = resolve_cfg_path(&args);
            let report = run_doctor(&cfg_path);
            if has_flag(&args, "--json") {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            } else {
                for chk in &report.checks {
                    let icon = match chk.level {
                        "ok" => "[OK]",
                        "warn" => "[WARN]",
                        _ => "[ERR]",
                    };
                    println!("{} {} — {}", icon, chk.title, chk.detail);
                }
            }
            if !report.ok {
                std::process::exit(1);
            }
        }
        "config" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("validate");
            let cfg_path = resolve_cfg_path(&args);
            match load_and_validate_config(&cfg_path) {
                Ok(cfg) => match sub {
                    "validate" => {
                        println!("{}", serde_json::to_string_pretty(&summarize_config(&cfg)).unwrap());
                    }
                    "show" => {
                        println!("{}", serde_json::to_string_pretty(&redact_config_json(&cfg)).unwrap());
                    }
                    _ => {
                        eprintln!("Unknown config subcommand: {}", sub);
                        std::process::exit(1);
                    }
                },
                Err(e) => {
                    eprintln!("CONFIG ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "master" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("show");
            let cfg_path = resolve_cfg_path(&args);
            match sub {
                "show" => match load_and_validate_config(&cfg_path) {
                    Ok(cfg) => {
                        let reveal = has_flag(&args, "--reveal");
                        let out = if reveal {
                            serde_json::json!({
                                "fingerprint": fingerprint(&cfg.master_secret),
                                "masterSecret": cfg.master_secret,
                            })
                        } else {
                            serde_json::json!({
                                "fingerprint": fingerprint(&cfg.master_secret),
                            })
                        };
                        println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    }
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                },
                "reset" => {
                    let dry_run = has_flag(&args, "--dry-run");
                    match rotate_master_secret(&cfg_path, None, true, dry_run) {
                        Ok(res) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": true,
                                    "dryRun": res.dry_run,
                                    "previousFingerprint": res.previous_fingerprint,
                                    "fingerprint": res.fingerprint,
                                    "backupPath": res.backup_path,
                                }))
                                .unwrap()
                            );
                        }
                        Err(e) => {
                            eprintln!("ERROR: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    eprintln!("Unknown master subcommand: {}", sub);
                    std::process::exit(1);
                }
            }
        }
        "hosts" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            let path = default_hosts_path();
            match sub {
                "list" => match read_hosts_file(&path) {
                    Ok(f) => println!("{}", serde_json::to_string_pretty(&f).unwrap()),
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                },
                "remove" => {
                    let alias = args.get(3).map(|s| s.as_str()).unwrap_or("");
                    if let Err(e) = delete_host(alias, &path) {
                        eprintln!("ERROR: {}", e);
                        std::process::exit(1);
                    }
                    println!("{{\"ok\":true}}");
                }
                _ => {
                    eprintln!("Unknown hosts subcommand: {}", sub);
                    std::process::exit(1);
                }
            }
        }
        "audit" => {
            let limit: usize = flag_value(&args, "--tail")
                .and_then(|v| v.parse().ok())
                .unwrap_or(20);
            let failures_only = has_flag(&args, "--failures");
            let path = default_audit_log_path();
            match read_audit_events(
                &path,
                &AuditQueryOptions {
                    limit,
                    failures_only,
                    max_bytes: 256 * 1024,
                },
            ) {
                Ok(events) => println!("{}", serde_json::to_string_pretty(&events).unwrap()),
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "share-link" => {
            let port: u16 = flag_value(&args, "--port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8022);
            let target = flag_value(&args, "--target").unwrap_or_else(|| "share".into());
            let secret = crypto::generate_master_secret();
            let password = generate_share_password(24);
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let link = encode_share_link(&secret, &password, &target, port, now_ms + DEFAULT_TTL_MS)
                .unwrap();
            println!("{}", link);
            if has_flag(&args, "--qr") {
                if let Ok(ansi) = qr_ansi_utf8(&link) {
                    println!("{}", ansi);
                }
            }
        }
        _ => {
            eprintln!("Unknown command: {}", cmd);
            print_help();
            std::process::exit(1);
        }
    }
}
