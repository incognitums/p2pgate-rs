use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

pub const SOCKS_VERSION: u8 = 5;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksReply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    HostUnreachable = 0x04,
    CommandNotSupported = 0x07,
    AddressNotSupported = 0x08,
}

#[derive(Debug, Clone)]
pub struct SocksError {
    pub message: String,
    pub reply_code: SocksReply,
}

impl SocksError {
    pub fn new(message: impl Into<String>, reply_code: SocksReply) -> Self {
        Self {
            message: message.into(),
            reply_code,
        }
    }
}

impl std::fmt::Display for SocksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SocksError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksConnectRequest {
    pub host: String,
    pub port: u16,
}

pub fn encode_reply(code: SocksReply) -> [u8; 10] {
    [SOCKS_VERSION, code as u8, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

pub async fn write_reply<W: AsyncWrite + Unpin>(stream: &mut W, code: SocksReply) {
    let _ = stream.write_all(&encode_reply(code)).await;
}

/// Server-side SOCKS5 handshake helper (no-auth, CONNECT only, IPv4 or Domain).
pub async fn read_socks_request<S>(stream: &mut S, timeout_ms: u64) -> Result<SocksConnectRequest, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        let mut greeting = [0u8; 2];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|_| SocksError::new("SOCKS client closed connection", SocksReply::GeneralFailure))?;

        if greeting[0] != SOCKS_VERSION {
            return Err(SocksError::new("unsupported SOCKS version", SocksReply::GeneralFailure));
        }

        let method_count = greeting[1] as usize;
        let mut methods = vec![0u8; method_count];
        if method_count > 0 {
            stream
                .read_exact(&mut methods)
                .await
                .map_err(|_| SocksError::new("SOCKS client closed connection", SocksReply::GeneralFailure))?;
        }

        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[SOCKS_VERSION, 0xff]).await;
            return Err(SocksError::new(
                "client did not offer no-auth method",
                SocksReply::NotAllowed,
            ));
        }

        stream
            .write_all(&[SOCKS_VERSION, 0x00])
            .await
            .map_err(|_| SocksError::new("SOCKS write failed", SocksReply::GeneralFailure))?;

        let mut header = [0u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|_| SocksError::new("SOCKS client closed connection", SocksReply::GeneralFailure))?;

        if header[0] != SOCKS_VERSION {
            return Err(SocksError::new("invalid SOCKS request version", SocksReply::GeneralFailure));
        }

        let command = header[1];
        let address_type = header[3];

        if command != 0x01 {
            return Err(SocksError::new(
                "only CONNECT is supported",
                SocksReply::CommandNotSupported,
            ));
        }

        let host = match address_type {
            0x01 => {
                let mut raw = [0u8; 4];
                stream
                    .read_exact(&mut raw)
                    .await
                    .map_err(|_| SocksError::new("SOCKS read IPv4 failed", SocksReply::GeneralFailure))?;
                format!("{}.{}.{}.{}", raw[0], raw[1], raw[2], raw[3])
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream
                    .read_exact(&mut len_buf)
                    .await
                    .map_err(|_| SocksError::new("SOCKS read domain len failed", SocksReply::GeneralFailure))?;
                let mut raw = vec![0u8; len_buf[0] as usize];
                stream
                    .read_exact(&mut raw)
                    .await
                    .map_err(|_| SocksError::new("SOCKS read domain failed", SocksReply::GeneralFailure))?;
                String::from_utf8(raw)
                    .map_err(|_| SocksError::new("invalid UTF-8 domain", SocksReply::GeneralFailure))?
            }
            _ => {
                return Err(SocksError::new(
                    "only IPv4 and domain addresses are supported",
                    SocksReply::AddressNotSupported,
                ));
            }
        };

        let mut port_raw = [0u8; 2];
        stream
            .read_exact(&mut port_raw)
            .await
            .map_err(|_| SocksError::new("SOCKS read port failed", SocksReply::GeneralFailure))?;
        let port = u16::from_be_bytes(port_raw);

        if port == 0 || host.is_empty() {
            return Err(SocksError::new("invalid destination", SocksReply::GeneralFailure));
        }

        Ok(SocksConnectRequest { host, port })
    };

    timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .map_err(|_| SocksError::new("SOCKS handshake timed out", SocksReply::GeneralFailure))?
}
