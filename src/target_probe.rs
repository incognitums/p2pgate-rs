use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    Ssh,
    Http,
    Unknown,
}

impl ProbeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Http => "http",
            Self::Unknown => "unknown",
        }
    }
}

/// Probes 127.0.0.1:<port> to detect unsolicited SSH banner or HTTP/1.x response.
pub async fn probe_target(port: u16, timeout_ms: u64, banner_wait_ms: u64) -> ProbeKind {
    let fut = async {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)).await else {
            return ProbeKind::Unknown;
        };
        let _ = stream.set_nodelay(true);

        let mut buf = [0u8; 2048];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(banner_wait_ms), stream.read(&mut buf)).await {
            if n > 0 {
                let head = String::from_utf8_lossy(&buf[..n]);
                if head.starts_with("SSH-") {
                    return ProbeKind::Ssh;
                }
                if head.starts_with("HTTP/1.0 ") || head.starts_with("HTTP/1.1 ") {
                    return ProbeKind::Http;
                }
            }
        } else {
            sleep(Duration::from_millis(1)).await;
        }

        if stream
            .write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nUser-Agent: p2pgate-probe\r\n\r\n")
            .await
            .is_err()
        {
            return ProbeKind::Unknown;
        }

        if let Ok(n) = stream.read(&mut buf).await {
            if n > 0 {
                let head = String::from_utf8_lossy(&buf[..n]);
                if head.starts_with("SSH-") {
                    return ProbeKind::Ssh;
                }
                if head.starts_with("HTTP/1.0 ") || head.starts_with("HTTP/1.1 ") {
                    return ProbeKind::Http;
                }
            }
        }

        ProbeKind::Unknown
    };

    timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .unwrap_or(ProbeKind::Unknown)
}
