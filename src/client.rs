use crate::auth::{client_authenticate, AuthError, ClientHandshakeOptions};
use crate::keygen::GateKeyPair;
use crate::mux::{MuxCarrier, OpenRequest, CHANNEL_WINDOW, DEFAULT_MAX_CHANNELS};
use crate::relay::{handle_local_socks_client, pump_stream_to_mux};
use bytes::Bytes;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

#[derive(Debug, Clone)]
pub struct GateClientConfig {
    pub key_pair: GateKeyPair,
    pub credential: Option<String>,
    pub target: Option<String>,
    pub mux: bool,
    pub max_channels: usize,
    pub auth_timeout_ms: u64,
}

impl GateClientConfig {
    pub fn new(key_pair: GateKeyPair) -> Self {
        Self {
            key_pair,
            credential: None,
            target: None,
            mux: true,
            max_channels: DEFAULT_MAX_CHANNELS,
            auth_timeout_ms: 10_000,
        }
    }
}

pub enum EstablishedTunnel {
    Mux(MuxCarrier),
    Raw,
}

/// Performs client-side v3 authentication over an established transport stream and returns
/// either a multiplexed `MuxCarrier` (configured with `CHANNEL_WINDOW`) or raw stream mode.
pub async fn establish_authenticated_tunnel<S>(
    stream: S,
    cfg: &GateClientConfig,
) -> Result<EstablishedTunnel, AuthError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    establish_authenticated_tunnel_with_window(stream, cfg, CHANNEL_WINDOW).await
}

/// Performs client-side v3 authentication over an established transport stream and returns
/// either a multiplexed `MuxCarrier` configured with `channel_window` or raw stream mode.
pub async fn establish_authenticated_tunnel_with_window<S>(
    mut stream: S,
    cfg: &GateClientConfig,
    channel_window: usize,
) -> Result<EstablishedTunnel, AuthError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let opts = ClientHandshakeOptions {
        credential: cfg.credential.clone(),
        target: cfg.target.clone(),
        mux: cfg.mux,
        max_channels: cfg.max_channels,
        compress_algorithms: None,
        auth_timeout_ms: cfg.auth_timeout_ms,
    };

    let pub_hex = cfg.key_pair.public_key_hex();
    let outcome = client_authenticate(&mut stream, &pub_hex, &opts).await?;
    if outcome.mux_enabled {
        let (carrier, _) =
            MuxCarrier::spawn_with_window(stream, false, outcome.leftover, channel_window);
        Ok(EstablishedTunnel::Mux(carrier))
    } else {
        Ok(EstablishedTunnel::Raw)
    }
}

pub struct LoopbackClientHandle {
    pub local_port: u16,
    pub socks_port: Option<u16>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl LoopbackClientHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LoopbackClientHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a local TCP port-forwarder (and optional SOCKS5 proxy) backed by an already-established
/// `MuxCarrier` (for loopback bridge or native QUIC transport).
pub async fn start_client_tunnel_with_carrier(
    local_port: u16,
    socks_port: Option<u16>,
    target_name: Option<String>,
    carrier: MuxCarrier,
) -> Result<LoopbackClientHandle, String> {
    let carrier_shared = Arc::new(Mutex::new(carrier));
    let tcp_listener = TcpListener::bind(("127.0.0.1", local_port))
        .await
        .map_err(|e| format!("bind local port {}: {}", local_port, e))?;
    let bound_local_port = tcp_listener.local_addr().map_err(|e| e.to_string())?.port();

    let socks_listener = match socks_port {
        Some(sp) => Some(
            TcpListener::bind(("127.0.0.1", sp))
                .await
                .map_err(|e| format!("bind socks port {}: {}", sp, e))?,
        ),
        None => None,
    };
    let bound_socks_port = socks_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port());

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = tcp_listener.accept() => {
                    let Ok((local_sock, _)) = accepted else { continue };
                    let _ = local_sock.set_nodelay(true);
                    let c_lock = carrier_shared.clone();
                    let t_name = target_name.clone();
                    tokio::spawn(async move {
                        let carrier = c_lock.lock().await.clone();
                        let Ok(ch) = carrier.open_channel(OpenRequest {
                            target: t_name,
                            compress: None,
                        }).await else {
                            return;
                        };
                        let _ = pump_stream_to_mux(local_sock, ch, Bytes::new()).await;
                    });
                }
                socks_acc = async {
                    match &socks_listener {
                        Some(sl) => sl.accept().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Ok((socks_sock, _)) = socks_acc else { continue };
                    let _ = socks_sock.set_nodelay(true);
                    let c_lock = carrier_shared.clone();
                    tokio::spawn(async move {
                        let carrier = c_lock.lock().await.clone();
                        let _ = handle_local_socks_client(socks_sock, &carrier).await;
                    });
                }
            }
        }
    });

    Ok(LoopbackClientHandle {
        local_port: bound_local_port,
        socks_port: bound_socks_port,
        shutdown_tx: Some(shutdown_tx),
    })
}

/// Starts a local TCP port-forwarder (and optional SOCKS5 proxy) backed by a shared
/// `MuxCarrier` connected to a loopback bridge server (`127.0.0.1:bridge_port`).
pub async fn start_loopback_client_tunnel(
    local_port: u16,
    socks_port: Option<u16>,
    bridge_port: u16,
    cfg: GateClientConfig,
) -> Result<LoopbackClientHandle, String> {
    let mut bridge_sock = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .map_err(|e| format!("connect bridge: {}", e))?;
    let _ = bridge_sock.set_nodelay(true);

    if std::env::var("P2PGATE_RAW_DHT_PROXY").as_deref() != Ok("1") {
        let pub_line = format!("{}\n", cfg.key_pair.public_key_hex());
        bridge_sock
            .write_all(pub_line.as_bytes())
            .await
            .map_err(|e| format!("write bridge header: {}", e))?;
    }

    let tunnel = establish_authenticated_tunnel(bridge_sock, &cfg)
        .await
        .map_err(|e| e.to_string())?;

    let EstablishedTunnel::Mux(carrier) = tunnel else {
        return Err("loopback client tunnel requires mux carrier".into());
    };

    start_client_tunnel_with_carrier(local_port, socks_port, cfg.target.clone(), carrier).await
}
