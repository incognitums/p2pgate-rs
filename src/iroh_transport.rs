//! Native Rust QUIC P2P transport using `iroh`, wired into SCRAM auth and `MuxCarrier`.
//!
//! Maps `p2pgate` rolling-slot seeds onto `iroh` `SecretKey` / `EndpointId` identities,
//! negotiates connections under ALPN `p2pgate/quic/1`, executes the v3 SCRAM-SHA-256
//! handshake over QUIC bidirectional streams, and upgrades authenticated streams into
//! multiplexed `MuxCarrier` sessions with leftover byte preservation.

use crate::auth::{
    read_control_line, server_challenge_handshake, AuthError, ServerChallengeConfig,
    MAX_CONTROL_BYTES,
};
use crate::client::{
    establish_authenticated_tunnel_with_window, EstablishedTunnel, GateClientConfig,
};
use crate::crypto::{derive_slot_seed, get_slot};
use crate::keygen::GateKeyPair;
use crate::mux::{MuxCarrier, MuxChannel, IROH_CHANNEL_WINDOW};
use bytes::Bytes;
use iroh::endpoint::{presets, Connection, QuicTransportConfig, VarInt};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Application-Layer Protocol Negotiation identifier for `p2pgate` QUIC tunnels.
pub const P2PGATE_QUIC_ALPN: &[u8] = b"p2pgate/quic/1";

fn tuned_quic_transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(8 * 1024 * 1024))
        .receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .send_window(16 * 1024 * 1024)
        .build()
}

fn format_selected_path(conn: &Connection) -> Option<(bool, String)> {
    let paths = conn.paths();
    let selected = paths.iter().find(|p| p.is_selected()).or_else(|| paths.iter().next())?;
    let kind = if selected.is_ip() {
        "DIRECT"
    } else if selected.is_relay() {
        "RELAY"
    } else {
        "UNKNOWN"
    };
    let rtt_ms = selected.rtt().as_secs_f64() * 1000.0;
    Some((
        selected.is_ip(),
        format!(
            "route={} remote={} rtt={:.1}ms",
            kind,
            selected.remote_addr(),
            rtt_ms
        ),
    ))
}

fn log_connection_path(role: &'static str, conn: &Connection) {
    if let Some((was_ip, desc)) = format_selected_path(conn) {
        eprintln!("[iroh] {} {}", role, desc);
        if !was_ip {
            let conn_watch = conn.clone();
            tokio::spawn(async move {
                for _ in 0..5 {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if conn_watch.close_reason().is_some() {
                        break;
                    }
                    if let Some((is_ip_now, desc_now)) = format_selected_path(&conn_watch) {
                        if is_ip_now {
                            eprintln!("[iroh] {} upgraded {}", role, desc_now);
                            break;
                        }
                    }
                }
            });
        }
    }
}

/// Converts a 32-byte slot seed into an `iroh::SecretKey`.
pub fn iroh_secret_key_from_seed(seed: [u8; 32]) -> SecretKey {
    SecretKey::from_bytes(&seed)
}

/// Derives the current and next rolling-slot `SecretKey` values from `master_secret`.
pub fn current_and_next_slot_secret_keys(master_secret: &str) -> Result<(SecretKey, SecretKey), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let slot = get_slot(now_ms);
    let cur_seed = derive_slot_seed(master_secret, slot)?;
    let next_seed = derive_slot_seed(master_secret, slot + 1)?;
    Ok((
        iroh_secret_key_from_seed(cur_seed),
        iroh_secret_key_from_seed(next_seed),
    ))
}

/// Derives the current and previous rolling-slot `EndpointId` strings for dialing peers.
pub fn current_and_prev_slot_endpoint_ids(master_secret: &str) -> Result<(String, String), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let slot = get_slot(now_ms);
    let cur_seed = derive_slot_seed(master_secret, slot)?;
    let prev_seed = derive_slot_seed(master_secret, slot.saturating_sub(1))?;
    let cur_id = GateKeyPair::from_seed(cur_seed).public_key_hex();
    let prev_id = GateKeyPair::from_seed(prev_seed).public_key_hex();
    Ok((cur_id, prev_id))
}

/// Parses a hex-encoded `EndpointId` (64-char Ed25519 public key) into an `EndpointAddr`,
/// optionally attaching a direct `SocketAddr` (e.g. `127.0.0.1:12345`) for direct/local reachability.
pub fn endpoint_addr_from_hex(id_hex: &str) -> Result<EndpointAddr, String> {
    endpoint_addr_with_socket(id_hex, None)
}

/// Parses a hex-encoded `EndpointId` and an optional `SocketAddr` string into an `EndpointAddr`.
pub fn endpoint_addr_with_socket(
    id_hex: &str,
    socket_addr_opt: Option<&str>,
) -> Result<EndpointAddr, String> {
    let id: EndpointId = id_hex
        .trim()
        .parse()
        .map_err(|e| format!("invalid iroh EndpointId '{}': {}", id_hex, e))?;
    let mut addr = EndpointAddr::from(id);
    if let Some(raw_sock) = socket_addr_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let sock: std::net::SocketAddr = raw_sock
            .parse()
            .map_err(|e| format!("invalid socket address '{}': {}", raw_sock, e))?;
        addr = addr.with_ip_addr(sock);
    }
    Ok(addr)
}

/// Duplex stream wrapper bridging `iroh` QUIC `SendStream` and `RecvStream`
/// to `tokio::io::AsyncRead` + `AsyncWrite` for reuse with `auth` and `MuxCarrier`.
pub struct QuicBiStream {
    pub send: iroh::endpoint::SendStream,
    pub recv: iroh::endpoint::RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(
            self.send
                .finish()
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
        )
    }
}

/// Native QUIC P2P endpoint wrapper for server (accepting) and client (dialing) modes.
pub struct IrohQuicTransport {
    pub endpoint: Endpoint,
}

impl IrohQuicTransport {
    /// Binds a server endpoint using the current slot `SecretKey` and `P2PGATE_QUIC_ALPN`.
    pub async fn bind_server(master_secret: &str) -> Result<Self, String> {
        let (cur_key, _next_key) = current_and_next_slot_secret_keys(master_secret)?;
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(cur_key)
            .alpns(vec![P2PGATE_QUIC_ALPN.to_vec()])
            .transport_config(tuned_quic_transport_config())
            .bind()
            .await
            .map_err(|e| format!("bind iroh server endpoint: {}", e))?;
        Ok(Self { endpoint })
    }

    /// Binds a server endpoint with an explicit `SecretKey` (useful for deterministic/local tests).
    pub async fn bind_server_with_key(secret_key: SecretKey) -> Result<Self, String> {
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(secret_key)
            .alpns(vec![P2PGATE_QUIC_ALPN.to_vec()])
            .transport_config(tuned_quic_transport_config())
            .bind()
            .await
            .map_err(|e| format!("bind iroh server endpoint with key: {}", e))?;
        Ok(Self { endpoint })
    }

    /// Binds a client endpoint with a local `SecretKey` derived from `client_seed_hex`.
    pub async fn bind_client(client_seed_hex: &str) -> Result<Self, String> {
        let seed_bytes = hex::decode(client_seed_hex.trim())
            .map_err(|e| format!("invalid client seed hex: {}", e))?;
        if seed_bytes.len() != 32 {
            return Err(format!(
                "client seed must be 32 bytes, got {}",
                seed_bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&seed_bytes);
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(iroh_secret_key_from_seed(arr))
            .transport_config(tuned_quic_transport_config())
            .bind()
            .await
            .map_err(|e| format!("bind iroh client endpoint: {}", e))?;
        Ok(Self { endpoint })
    }

    /// Returns the local `EndpointAddr` with discovered direct/relay addresses after waiting
    /// briefly for online address discovery if available.
    pub async fn addr(&self) -> EndpointAddr {
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            self.endpoint.online(),
        )
        .await;
        self.endpoint.addr()
    }

    /// Returns a direct IPv4/IPv6 socket address string from the endpoint's current addresses.
    pub async fn bound_socket_addr_str(&self) -> Option<String> {
        let ep_addr = self.addr().await;
        let ip_addrs: Vec<std::net::SocketAddr> = ep_addr.ip_addrs().copied().collect();
        ip_addrs
            .iter()
            .copied()
            .find(|s| s.is_ipv4() && !s.ip().is_unspecified() && !s.ip().is_loopback())
            .or_else(|| {
                ip_addrs
                    .iter()
                    .copied()
                    .find(|s| s.is_ipv6() && !s.ip().is_unspecified() && !s.ip().is_loopback())
            })
            .or_else(|| {
                ip_addrs
                    .iter()
                    .copied()
                    .find(|s| !s.ip().is_unspecified())
            })
            .or_else(|| {
                ip_addrs.into_iter().map(|s| {
                    let port = s.port();
                    if s.is_ipv6() {
                        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
                    } else {
                        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port))
                    }
                }).next()
            })
            .map(|s| s.to_string())
    }

    /// Accepts one incoming QUIC bidirectional stream from a connected peer.
    pub async fn accept_bi_stream(&self) -> Result<(EndpointId, QuicBiStream), String> {
        let incoming = self
            .endpoint
            .accept()
            .await
            .ok_or_else(|| "iroh endpoint closed while accepting".to_string())?;
        let conn = incoming
            .await
            .map_err(|e| format!("iroh incoming connection failed: {}", e))?;
        let remote_id = conn.remote_id();
        let (send, recv) = conn
            .accept_bi()
            .await
            .map_err(|e| format!("iroh accept_bi failed: {}", e))?;
        Ok((remote_id, QuicBiStream { send, recv }))
    }

    /// Connects to a remote `EndpointAddr` and opens a QUIC bidirectional stream.
    pub async fn open_bi_stream(
        &self,
        remote_addr: EndpointAddr,
        initial_payload: Bytes,
    ) -> Result<QuicBiStream, String> {
        let conn = self
            .endpoint
            .connect(remote_addr, P2PGATE_QUIC_ALPN)
            .await
            .map_err(|e| format!("iroh connect failed: {}", e))?;
        log_connection_path("client", &conn);
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| format!("iroh open_bi failed: {}", e))?;
        if !initial_payload.is_empty() {
            send.write_all(&initial_payload)
                .await
                .map_err(|e| format!("write initial payload to quic stream: {}", e))?;
        }
        Ok(QuicBiStream { send, recv })
    }

    /// Accepts one incoming QUIC bidirectional stream, reads the client's public key line,
    /// runs the server-side SCRAM handshake, and spawns a `MuxCarrier` preserving `leftover`.
    pub async fn accept_authenticated_mux_session(
        &self,
        challenge_cfg: &ServerChallengeConfig,
    ) -> Result<(String, MuxCarrier, mpsc::Receiver<MuxChannel>), AuthError> {
        let (_remote_id, mut stream) = self
            .accept_bi_stream()
            .await
            .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e))?;

        let pub_line = read_control_line(&mut stream, challenge_cfg.auth_timeout_ms, MAX_CONTROL_BYTES).await?;
        let client_pub_hex = pub_line.line.trim().to_ascii_lowercase();
        if client_pub_hex.is_empty() {
            return Err(AuthError::new("AUTH_PROTOCOL", "missing client public key line"));
        }

        let outcome = server_challenge_handshake(&mut stream, &client_pub_hex, challenge_cfg).await?;
        if !outcome.mux_enabled {
            return Err(AuthError::new(
                "AUTH_PROTOCOL",
                "client did not negotiate mux over QUIC transport",
            ));
        }

        let (carrier, accept_rx_opt) =
            MuxCarrier::spawn_with_window(stream, true, outcome.leftover, IROH_CHANNEL_WINDOW);
        let accept_rx = accept_rx_opt
            .ok_or_else(|| AuthError::new("AUTH_PROTOCOL", "server mux accept channel missing"))?;

        Ok((client_pub_hex, carrier, accept_rx))
    }

    /// Dials a remote `EndpointAddr` over QUIC, sends `<client_pub_hex>\n`, completes SCRAM
    /// client authentication, and returns a multiplexed `MuxCarrier`.
    pub async fn connect_authenticated_mux_carrier(
        &self,
        remote_addr: EndpointAddr,
        client_cfg: &GateClientConfig,
    ) -> Result<MuxCarrier, AuthError> {
        let pub_hex = client_cfg.key_pair.public_key_hex();
        let initial = Bytes::from(format!("{}\n", pub_hex));
        let stream = self
            .open_bi_stream(remote_addr, initial)
            .await
            .map_err(|e| AuthError::new("AUTH_STREAM_CLOSED", e))?;

        let tunnel =
            establish_authenticated_tunnel_with_window(stream, client_cfg, IROH_CHANNEL_WINDOW)
                .await?;
        match tunnel {
            EstablishedTunnel::Mux(carrier) => Ok(carrier),
            EstablishedTunnel::Raw => Err(AuthError::new(
                "AUTH_PROTOCOL",
                "expected multiplexed tunnel over QUIC transport",
            )),
        }
    }

    /// Returns the hex-encoded `EndpointId` of this local endpoint.
    pub fn endpoint_id_hex(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Spawns a background loop that accepts incoming QUIC connections and bidirectional streams
    /// and dispatches each stream into `GateServerRuntime::handle_stream`.
    pub fn spawn_runtime_accept_loop(
        self: Arc<Self>,
        runtime: Arc<crate::server::GateServerRuntime>,
        auth_timeout_ms: u64,
    ) -> tokio::task::JoinHandle<()> {
        let ep = self.clone();
        tokio::spawn(async move {
            while let Some(incoming) = ep.endpoint.accept().await {
                let rt = runtime.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    log_connection_path("server", &conn);
                    let fallback_remote = conn.remote_id().to_string();
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let rt_inner = rt.clone();
                        let fallback_id = fallback_remote.clone();
                        tokio::spawn(async move {
                            let mut stream = QuicBiStream { send, recv };
                            let pub_line = match read_control_line(
                                &mut stream,
                                auth_timeout_ms,
                                MAX_CONTROL_BYTES,
                            )
                            .await
                            {
                                Ok(l) => l,
                                Err(_) => return,
                            };
                            let client_pub = if pub_line.line.trim().is_empty() {
                                fallback_id
                            } else {
                                pub_line.line.trim().to_ascii_lowercase()
                            };
                            let _ = rt_inner
                                .handle_stream_with_window(stream, &client_pub, IROH_CHANNEL_WINDOW)
                                .await;
                        });
                    }
                });
            }
        })
    }

    /// Gracefully closes the underlying `iroh::Endpoint`.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}
