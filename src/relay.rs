use crate::allowlist::{resolve_allowed_host, AllowEntry};
use crate::mux::{MuxChannel, OpenRequest};
use crate::socks::{read_socks_request, write_reply, SocksReply};
use bytes::Bytes;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Bidirectional pump between a local TCP/Async stream and a `MuxChannel` with proper
/// TCP half-close (`shutdown_write` / `FIN`) support in both directions.
pub async fn pump_stream_to_mux<S>(
    mut stream: S,
    mut channel: MuxChannel,
    initial_leftover: Bytes,
) -> io::Result<(u64, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !initial_leftover.is_empty() {
        stream.write_all(&initial_leftover).await?;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut tx_bytes = 0u64;
    let mut rx_bytes = initial_leftover.len() as u64;
    let mut buf = vec![0u8; 128 * 1024];
    let mut local_eof = false;
    let mut remote_eof = false;

    while !(local_eof && remote_eof) {
        tokio::select! {
            read_res = reader.read(&mut buf), if !local_eof => {
                match read_res {
                    Ok(0) => {
                        local_eof = true;
                        let _ = channel.shutdown_write().await;
                    }
                    Ok(n) => {
                        tx_bytes += n as u64;
                        if let Err(e) = channel.write_all(&buf[..n]).await {
                            let _ = channel.reset().await;
                            return Err(e);
                        }
                    }
                    Err(e) => {
                        let _ = channel.reset().await;
                        return Err(e);
                    }
                }
            }
            mux_chunk = channel.recv(), if !remote_eof => {
                match mux_chunk {
                    Some(data) => {
                        rx_bytes += data.len() as u64;
                        if let Err(e) = writer.write_all(&data).await {
                            let _ = channel.reset().await;
                            return Err(e);
                        }
                    }
                    None => {
                        remote_eof = true;
                        let _ = writer.shutdown().await;
                    }
                }
            }
        }
    }

    Ok((tx_bytes, rx_bytes))
}

/// Server-side handler for an accepted SOCKS5 Mux channel: validates against `allowlist`
/// (including full DNS resolution check), connects to target TCP, and pumps traffic.
pub async fn serve_socks_mux_channel(
    mut channel: MuxChannel,
    req: OpenRequest,
    allowlist: &[AllowEntry],
) -> io::Result<(u64, u64)> {
    let target_spec = req.target.unwrap_or_default();
    let Some(host_port) = target_spec.strip_prefix("socks:") else {
        let _ = channel.reset().await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a socks channel",
        ));
    };
    let Some((host, port_str)) = host_port.rsplit_once(':') else {
        let _ = channel.reset().await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid socks target",
        ));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socks port"))?;

    let Some(resolved_ip) = resolve_allowed_host(host, port, allowlist).await else {
        let _ = channel.reset().await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS_DENIED",
        ));
    };

    let target_stream = TcpStream::connect((resolved_ip.as_str(), port)).await?;
    let _ = target_stream.set_nodelay(true);
    pump_stream_to_mux(target_stream, channel, Bytes::new()).await
}

/// Client-side SOCKS5 acceptor over an existing `MuxCarrier`.
pub async fn handle_local_socks_client(
    mut local_sock: TcpStream,
    carrier: &crate::mux::MuxCarrier,
) -> io::Result<(u64, u64)> {
    let req = match read_socks_request(&mut local_sock, 15_000).await {
        Ok(r) => r,
        Err(e) => {
            write_reply(&mut local_sock, e.reply_code).await;
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.message));
        }
    };

    let open_req = OpenRequest {
        target: Some(format!("socks:{}:{}", req.host, req.port)),
        compress: None,
    };
    let channel = match carrier.open_channel(open_req).await {
        Ok(ch) => ch,
        Err(e) => {
            write_reply(&mut local_sock, SocksReply::NotAllowed).await;
            return Err(e);
        }
    };

    write_reply(&mut local_sock, SocksReply::Succeeded).await;
    pump_stream_to_mux(local_sock, channel, Bytes::new()).await
}
