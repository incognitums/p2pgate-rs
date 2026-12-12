use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

pub const MUX_VERSION: u8 = 1;
pub const DEFAULT_MAX_CHANNELS: usize = 128;
pub const MAX_CARRIERS: usize = 64;
pub const MAX_TOTAL_CHANNELS: usize = 512;
pub const MAX_FRAME: usize = 16 * 1024;
pub const HEADER_BYTES: usize = 10;
pub const CHANNEL_WINDOW: usize = 256 * 1024;
pub const MAX_QUEUED: usize = 64 * 1024;
pub const MAX_CHANNEL_QUEUE: usize = 1024 * 1024;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Open = 1,
    OpenOk = 2,
    OpenErr = 3,
    Data = 4,
    Window = 5,
    Close = 6,
    Reset = 7,
    Ping = 8,
    Pong = 9,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Open),
            2 => Some(Self::OpenOk),
            3 => Some(Self::OpenErr),
            4 => Some(Self::Data),
            5 => Some(Self::Window),
            6 => Some(Self::Close),
            7 => Some(Self::Reset),
            8 => Some(Self::Ping),
            9 => Some(Self::Pong),
            _ => None,
        }
    }
}

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_RESET: u8 = 0x02;

#[derive(Debug, Clone)]
pub struct MuxFrame {
    pub frame_type: FrameType,
    pub flags: u8,
    pub channel_id: u32,
    pub payload: Bytes,
}

pub fn encode_frame_into(dst: &mut BytesMut, frame_type: FrameType, flags: u8, channel_id: u32, payload: &[u8]) -> Result<(), io::Error> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mux frame exceeds {} bytes", MAX_FRAME),
        ));
    }
    dst.reserve(HEADER_BYTES + payload.len());
    dst.put_u8(frame_type as u8);
    dst.put_u8(flags);
    dst.put_u32(channel_id);
    dst.put_u32(payload.len() as u32);
    dst.put_slice(payload);
    Ok(())
}

pub fn decode_next_frame(buf: &mut BytesMut) -> Result<Option<MuxFrame>, io::Error> {
    if buf.len() < HEADER_BYTES {
        return Ok(None);
    }
    let raw_type = buf[0];
    let flags = buf[1];
    let channel_id = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
    let length = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]) as usize;

    if length > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid mux frame length {}", length),
        ));
    }
    if buf.len() < HEADER_BYTES + length {
        return Ok(None);
    }

    let frame_type = FrameType::from_u8(raw_type).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown mux frame type {}", raw_type),
        )
    })?;

    buf.advance(HEADER_BYTES);
    let payload = buf.split_to(length).freeze();
    Ok(Some(MuxFrame {
        frame_type,
        flags,
        channel_id,
        payload,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OpenRequest {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub compress: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OpenReply {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

pub struct OutboundFrame {
    pub frame_type: FrameType,
    pub flags: u8,
    pub channel_id: u32,
    pub payload: Bytes,
}

pub struct MuxChannel {
    pub id: u32,
    pub meta: OpenRequest,
    tx_out: mpsc::Sender<OutboundFrame>,
    rx_in: mpsc::Receiver<Bytes>,
    credit_out: Arc<Semaphore>,
    closed: Arc<Notify>,
}

impl MuxChannel {
    pub async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let chunk_len = data.len().min(MAX_FRAME);
            let permit = self
                .credit_out
                .acquire_many(chunk_len as u32)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))?;
            permit.forget();

            let slice = Bytes::copy_from_slice(&data[..chunk_len]);
            self.tx_out
                .send(OutboundFrame {
                    frame_type: FrameType::Data,
                    flags: 0,
                    channel_id: self.id,
                    payload: slice,
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed"))?;

            data = &data[chunk_len..];
        }
        Ok(())
    }

    pub async fn write_bytes(&self, mut data: Bytes) -> io::Result<()> {
        while !data.is_empty() {
            let chunk_len = data.len().min(MAX_FRAME);
            let permit = self
                .credit_out
                .acquire_many(chunk_len as u32)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))?;
            permit.forget();

            let slice = data.split_to(chunk_len);
            self.tx_out
                .send(OutboundFrame {
                    frame_type: FrameType::Data,
                    flags: 0,
                    channel_id: self.id,
                    payload: slice,
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed"))?;
        }
        Ok(())
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        let chunk = self.rx_in.recv().await?;
        let len = chunk.len() as u32;
        if len > 0 {
            let _ = self
                .tx_out
                .send(OutboundFrame {
                    frame_type: FrameType::Window,
                    flags: 0,
                    channel_id: self.id,
                    payload: Bytes::copy_from_slice(&len.to_be_bytes()),
                })
                .await;
        }
        Some(chunk)
    }

    pub async fn close(&self) -> io::Result<()> {
        let _ = self
            .tx_out
            .send(OutboundFrame {
                frame_type: FrameType::Close,
                flags: 0,
                channel_id: self.id,
                payload: Bytes::new(),
            })
            .await;
        self.closed.notify_waiters();
        Ok(())
    }
}

struct ChannelEntry {
    tx_in: mpsc::Sender<Bytes>,
    credit_out: Arc<Semaphore>,
}

enum CarrierCmd {
    Open {
        id: u32,
        req: OpenRequest,
        reply: oneshot::Sender<io::Result<MuxChannel>>,
    },
}

#[derive(Clone)]
pub struct MuxCarrier {
    tx_out: mpsc::Sender<OutboundFrame>,
    tx_cmd: mpsc::Sender<CarrierCmd>,
    next_id: Arc<std::sync::atomic::AtomicU32>,
}

impl MuxCarrier {
    pub fn spawn<S>(stream: S, is_server: bool) -> (Self, Option<mpsc::Receiver<MuxChannel>>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx_out, mut rx_out) = mpsc::channel::<OutboundFrame>(256);
        let (tx_cmd, mut rx_cmd) = mpsc::channel::<CarrierCmd>(64);
        let (tx_accept, rx_accept) = if is_server {
            let (tx, rx) = mpsc::channel::<MuxChannel>(64);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        // Writer task: batches available frames into a single write_all syscall for zero-syscall-overhead throughput
        tokio::spawn(async move {
            let mut batch = BytesMut::with_capacity(128 * 1024);
            while let Some(frame) = rx_out.recv().await {
                if encode_frame_into(&mut batch, frame.frame_type, frame.flags, frame.channel_id, &frame.payload).is_err() {
                    break;
                }
                while batch.len() < 64 * 1024 {
                    match rx_out.try_recv() {
                        Ok(next) => {
                            if encode_frame_into(&mut batch, next.frame_type, next.flags, next.channel_id, &next.payload).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if writer.write_all(&batch).await.is_err() {
                    break;
                }
                batch.clear();
            }
            let _ = writer.shutdown().await;
        });

        let tx_out_clone = tx_out.clone();
        tokio::spawn(async move {
            let mut read_buf = BytesMut::with_capacity(128 * 1024);
            let mut channels: HashMap<u32, ChannelEntry> = HashMap::new();
            let mut pending_open: HashMap<u32, oneshot::Sender<io::Result<MuxChannel>>> = HashMap::new();

            loop {
                tokio::select! {
                    Some(cmd) = rx_cmd.recv() => {
                        match cmd {
                            CarrierCmd::Open { id, req, reply } => {
                                let payload = Bytes::from(serde_json::to_vec(&req).unwrap_or_else(|_| b"{}".to_vec()));
                                pending_open.insert(id, reply);
                                if tx_out_clone.send(OutboundFrame {
                                    frame_type: FrameType::Open,
                                    flags: 0,
                                    channel_id: id,
                                    payload,
                                }).await.is_err() {
                                    if let Some(tx) = pending_open.remove(&id) {
                                        let _ = tx.send(Err(io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed")));
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    read_res = reader.read_buf(&mut read_buf) => {
                        let Ok(n) = read_res else { break };
                        if n == 0 {
                            break;
                        }
                        loop {
                            let frame = match decode_next_frame(&mut read_buf) {
                                Ok(Some(f)) => f,
                                Ok(None) => break,
                                Err(_) => return,
                            };
                            match frame.frame_type {
                                FrameType::Open => {
                                    if let Some(ref accept_tx) = tx_accept {
                                        let (tx_in, rx_in) = mpsc::channel::<Bytes>(64);
                                        let credit_out = Arc::new(Semaphore::new(CHANNEL_WINDOW));
                                        channels.insert(frame.channel_id, ChannelEntry {
                                            tx_in,
                                            credit_out: credit_out.clone(),
                                        });
                                        let ch = MuxChannel {
                                            id: frame.channel_id,
                                            meta: serde_json::from_slice(&frame.payload).unwrap_or_default(),
                                            tx_out: tx_out_clone.clone(),
                                            rx_in,
                                            credit_out,
                                            closed: Arc::new(Notify::new()),
                                        };
                                        let reply_bytes = Bytes::from_static(br#"{"ok":true}"#);
                                        let _ = tx_out_clone.send(OutboundFrame {
                                            frame_type: FrameType::OpenOk,
                                            flags: 0,
                                            channel_id: frame.channel_id,
                                            payload: reply_bytes,
                                        }).await;
                                        let _ = accept_tx.send(ch).await;
                                    }
                                }
                                FrameType::OpenOk => {
                                    if let Some(reply) = pending_open.remove(&frame.channel_id) {
                                        let (tx_in, rx_in) = mpsc::channel::<Bytes>(64);
                                        let credit_out = Arc::new(Semaphore::new(CHANNEL_WINDOW));
                                        channels.insert(frame.channel_id, ChannelEntry {
                                            tx_in,
                                            credit_out: credit_out.clone(),
                                        });
                                        let ch = MuxChannel {
                                            id: frame.channel_id,
                                            meta: OpenRequest::default(),
                                            tx_out: tx_out_clone.clone(),
                                            rx_in,
                                            credit_out,
                                            closed: Arc::new(Notify::new()),
                                        };
                                        let _ = reply.send(Ok(ch));
                                    }
                                }
                                FrameType::OpenErr => {
                                    if let Some(reply) = pending_open.remove(&frame.channel_id) {
                                        let _ = reply.send(Err(io::Error::new(io::ErrorKind::ConnectionRefused, "channel rejected")));
                                    }
                                }
                                FrameType::Data => {
                                    if let Some(entry) = channels.get(&frame.channel_id) {
                                        let _ = entry.tx_in.send(frame.payload).await;
                                    }
                                }
                                FrameType::Window => {
                                    if frame.payload.len() >= 4 {
                                        let inc = u32::from_be_bytes([
                                            frame.payload[0],
                                            frame.payload[1],
                                            frame.payload[2],
                                            frame.payload[3],
                                        ]) as usize;
                                        if let Some(entry) = channels.get(&frame.channel_id) {
                                            let avail = entry.credit_out.available_permits();
                                            let add = inc.min(CHANNEL_WINDOW.saturating_sub(avail));
                                            if add > 0 {
                                                entry.credit_out.add_permits(add);
                                            }
                                        }
                                    }
                                }
                                FrameType::Close | FrameType::Reset => {
                                    channels.remove(&frame.channel_id);
                                }
                                FrameType::Ping => {
                                    let _ = tx_out_clone.send(OutboundFrame {
                                        frame_type: FrameType::Pong,
                                        flags: 0,
                                        channel_id: 0,
                                        payload: frame.payload,
                                    }).await;
                                }
                                FrameType::Pong => {}
                            }
                        }
                    }
                }
            }
        });

        (
            Self {
                tx_out,
                tx_cmd,
                next_id: Arc::new(std::sync::atomic::AtomicU32::new(1)),
            },
            rx_accept,
        )
    }

    pub async fn open_channel(&self, req: OpenRequest) -> io::Result<MuxChannel> {
        let id = self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.tx_cmd
            .send(CarrierCmd::Open { id, req, reply: tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier dropped"))?
    }

    pub async fn ping(&self) -> io::Result<()> {
        self.tx_out
            .send(OutboundFrame {
                frame_type: FrameType::Ping,
                flags: 0,
                channel_id: 0,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed"))
    }
}

