use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

pub const MUX_VERSION: u8 = 1;
pub const DEFAULT_MAX_CHANNELS: usize = 128;
pub const MAX_CARRIERS: usize = 64;
pub const MAX_TOTAL_CHANNELS: usize = 512;
pub const MAX_FRAME: usize = 16 * 1024;
pub const HEADER_BYTES: usize = 10;
pub const CHANNEL_WINDOW: usize = 256 * 1024;
pub const IROH_CHANNEL_WINDOW: usize = 2 * 1024 * 1024;
pub const MAX_QUEUED: usize = 64 * 1024;
pub const MAX_CHANNEL_QUEUE: usize = 1024 * 1024;
pub const MUX_IDLE_MS: u64 = 5 * 60 * 1000;
pub const KEEPALIVE_MS: u64 = 30 * 1000;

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

pub fn encode_frame_into(
    dst: &mut BytesMut,
    frame_type: FrameType,
    flags: u8,
    channel_id: u32,
    payload: &[u8],
) -> Result<(), io::Error> {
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
    tx_cmd: mpsc::Sender<CarrierCmd>,
    rx_in: mpsc::Receiver<Bytes>,
    credit_out: Arc<Semaphore>,
    closed: Arc<Notify>,
    local_ended: bool,
    pending_window_ack: u32,
    window_refill_threshold: u32,
}

impl MuxChannel {
    pub async fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        if self.local_ended {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "channel write side is closed",
            ));
        }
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
        if self.local_ended {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "channel write side is closed",
            ));
        }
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
            self.pending_window_ack = self.pending_window_ack.saturating_add(len);
            if self.pending_window_ack >= self.window_refill_threshold || self.rx_in.is_empty() {
                let ack = self.pending_window_ack;
                self.pending_window_ack = 0;
                let _ = self
                    .tx_out
                    .send(OutboundFrame {
                        frame_type: FrameType::Window,
                        flags: 0,
                        channel_id: self.id,
                        payload: Bytes::copy_from_slice(&ack.to_be_bytes()),
                    })
                    .await;
            }
        }
        Some(chunk)
    }

    /// Half-closes the write direction (sends `CLOSE` / FIN) while keeping the read stream open
    /// so the remote peer can still send remaining response data.
    pub async fn shutdown_write(&mut self) -> io::Result<()> {
        if self.local_ended {
            return Ok(());
        }
        self.local_ended = true;
        let _ = self
            .tx_out
            .send(OutboundFrame {
                frame_type: FrameType::Close,
                flags: 0,
                channel_id: self.id,
                payload: Bytes::new(),
            })
            .await;
        let _ = self.tx_cmd.send(CarrierCmd::LocalClose { id: self.id }).await;
        Ok(())
    }

    /// Aborts both directions immediately with `RESET`.
    pub async fn reset(&mut self) -> io::Result<()> {
        self.local_ended = true;
        let _ = self
            .tx_out
            .send(OutboundFrame {
                frame_type: FrameType::Reset,
                flags: FLAG_RESET,
                channel_id: self.id,
                payload: Bytes::new(),
            })
            .await;
        let _ = self.tx_cmd.send(CarrierCmd::Reset { id: self.id }).await;
        self.closed.notify_waiters();
        Ok(())
    }

    pub async fn close(&mut self) -> io::Result<()> {
        self.shutdown_write().await?;
        self.closed.notify_waiters();
        Ok(())
    }
}

struct ChannelEntry {
    tx_in: Option<mpsc::Sender<Bytes>>,
    credit_out: Arc<Semaphore>,
    local_ended: bool,
    remote_ended: bool,
    half_closed_at: Option<Instant>,
}

enum CarrierCmd {
    Open {
        id: u32,
        req: OpenRequest,
        reply: oneshot::Sender<io::Result<MuxChannel>>,
    },
    LocalClose {
        id: u32,
    },
    Reset {
        id: u32,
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
        Self::spawn_with_leftover(stream, is_server, Bytes::new())
    }

    pub fn spawn_with_leftover<S>(
        stream: S,
        is_server: bool,
        initial_leftover: Bytes,
    ) -> (Self, Option<mpsc::Receiver<MuxChannel>>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_with_window(stream, is_server, initial_leftover, CHANNEL_WINDOW)
    }

    pub fn spawn_with_window<S>(
        stream: S,
        is_server: bool,
        initial_leftover: Bytes,
        channel_window: usize,
    ) -> (Self, Option<mpsc::Receiver<MuxChannel>>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let win = channel_window.max(CHANNEL_WINDOW);
        let rx_in_cap = (win / MAX_FRAME).clamp(64, 256);
        let refill_threshold = (win / 4).max(MAX_FRAME) as u32;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx_out, mut rx_out) = mpsc::channel::<OutboundFrame>(512);
        let (tx_cmd, mut rx_cmd) = mpsc::channel::<CarrierCmd>(64);
        let (tx_accept, rx_accept) = if is_server {
            let (tx, rx) = mpsc::channel::<MuxChannel>(64);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        // Writer task: batches available frames into a single write_all syscall
        tokio::spawn(async move {
            let mut batch = BytesMut::with_capacity(256 * 1024);
            while let Some(frame) = rx_out.recv().await {
                if encode_frame_into(
                    &mut batch,
                    frame.frame_type,
                    frame.flags,
                    frame.channel_id,
                    &frame.payload,
                )
                .is_err()
                {
                    break;
                }
                while batch.len() < 256 * 1024 {
                    match rx_out.try_recv() {
                        Ok(next) => {
                            if encode_frame_into(
                                &mut batch,
                                next.frame_type,
                                next.flags,
                                next.channel_id,
                                &next.payload,
                            )
                            .is_err()
                            {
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
        let tx_cmd_clone = tx_cmd.clone();
        tokio::spawn(async move {
            let mut read_buf = BytesMut::with_capacity(256 * 1024);
            if !initial_leftover.is_empty() {
                read_buf.extend_from_slice(&initial_leftover);
            }
            let mut channels: HashMap<u32, ChannelEntry> = HashMap::new();
            let mut pending_open: HashMap<u32, oneshot::Sender<io::Result<MuxChannel>>> =
                HashMap::new();
            let mut keepalive_tick = tokio::time::interval(Duration::from_millis(KEEPALIVE_MS));
            keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            keepalive_tick.tick().await; // consume initial immediate tick

            loop {
                while !read_buf.is_empty() {
                    let frame = match decode_next_frame(&mut read_buf) {
                        Ok(Some(f)) => f,
                        Ok(None) => break,
                        Err(_) => return,
                    };
                    match frame.frame_type {
                        FrameType::Open => {
                            if let Some(ref accept_tx) = tx_accept {
                                if channels.len() >= DEFAULT_MAX_CHANNELS {
                                    let err_bytes = Bytes::from_static(br#"{"ok":false,"error":"MUX_BUSY","message":"too many channels"}"#);
                                    let _ = tx_out_clone.send(OutboundFrame {
                                        frame_type: FrameType::OpenErr,
                                        flags: 0,
                                        channel_id: frame.channel_id,
                                        payload: err_bytes,
                                    }).await;
                                    continue;
                                }
                                let (tx_in, rx_in) = mpsc::channel::<Bytes>(rx_in_cap);
                                let credit_out = Arc::new(Semaphore::new(win));
                                channels.insert(frame.channel_id, ChannelEntry {
                                    tx_in: Some(tx_in),
                                    credit_out: credit_out.clone(),
                                    local_ended: false,
                                    remote_ended: false,
                                    half_closed_at: None,
                                });
                                let ch = MuxChannel {
                                    id: frame.channel_id,
                                    meta: serde_json::from_slice(&frame.payload).unwrap_or_default(),
                                    tx_out: tx_out_clone.clone(),
                                    tx_cmd: tx_cmd_clone.clone(),
                                    rx_in,
                                    credit_out,
                                    closed: Arc::new(Notify::new()),
                                    local_ended: false,
                                    pending_window_ack: 0,
                                    window_refill_threshold: refill_threshold,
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
                                let (tx_in, rx_in) = mpsc::channel::<Bytes>(rx_in_cap);
                                let credit_out = Arc::new(Semaphore::new(win));
                                channels.insert(frame.channel_id, ChannelEntry {
                                    tx_in: Some(tx_in),
                                    credit_out: credit_out.clone(),
                                    local_ended: false,
                                    remote_ended: false,
                                    half_closed_at: None,
                                });
                                let ch = MuxChannel {
                                    id: frame.channel_id,
                                    meta: OpenRequest::default(),
                                    tx_out: tx_out_clone.clone(),
                                    tx_cmd: tx_cmd_clone.clone(),
                                    rx_in,
                                    credit_out,
                                    closed: Arc::new(Notify::new()),
                                    local_ended: false,
                                    pending_window_ack: 0,
                                    window_refill_threshold: refill_threshold,
                                };
                                let _ = reply.send(Ok(ch));
                            }
                        }
                        FrameType::OpenErr => {
                            if let Some(reply) = pending_open.remove(&frame.channel_id) {
                                let parsed: OpenReply = serde_json::from_slice(&frame.payload).unwrap_or_default();
                                let msg = parsed.message.unwrap_or_else(|| "channel rejected".into());
                                let _ = reply.send(Err(io::Error::new(io::ErrorKind::ConnectionRefused, msg)));
                            }
                        }
                        FrameType::Data => {
                            if let Some(entry) = channels.get(&frame.channel_id) {
                                if let Some(ref tx_in) = entry.tx_in {
                                    let _ = tx_in.send(frame.payload).await;
                                }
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
                                    let add = inc.min(win.saturating_sub(avail));
                                    if add > 0 {
                                        entry.credit_out.add_permits(add);
                                    }
                                }
                            }
                        }
                        FrameType::Close => {
                            let mut remove = false;
                            if let Some(entry) = channels.get_mut(&frame.channel_id) {
                                entry.tx_in.take();
                                entry.remote_ended = true;
                                if entry.half_closed_at.is_none() {
                                    entry.half_closed_at = Some(Instant::now());
                                }
                                if entry.local_ended {
                                    remove = true;
                                }
                            }
                            if remove {
                                channels.remove(&frame.channel_id);
                            }
                        }
                        FrameType::Reset => {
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

                tokio::select! {
                    _ = keepalive_tick.tick() => {
                        // Clean up stale half-closed channels older than 60s
                        let now = Instant::now();
                        channels.retain(|_, entry| {
                            if let Some(t) = entry.half_closed_at {
                                now.duration_since(t) < Duration::from_secs(60)
                            } else {
                                true
                            }
                        });
                        if tx_out_clone.send(OutboundFrame {
                            frame_type: FrameType::Ping,
                            flags: 0,
                            channel_id: 0,
                            payload: Bytes::new(),
                        }).await.is_err() {
                            break;
                        }
                    }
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
                            CarrierCmd::LocalClose { id } => {
                                let mut remove = false;
                                if let Some(entry) = channels.get_mut(&id) {
                                    entry.local_ended = true;
                                    if entry.half_closed_at.is_none() {
                                        entry.half_closed_at = Some(Instant::now());
                                    }
                                    if entry.remote_ended {
                                        remove = true;
                                    }
                                }
                                if remove {
                                    channels.remove(&id);
                                }
                            }
                            CarrierCmd::Reset { id } => {
                                channels.remove(&id);
                            }
                        }
                    }
                    read_res = reader.read_buf(&mut read_buf) => {
                        let Ok(n) = read_res else { break };
                        if n == 0 {
                            break;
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
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.tx_cmd
            .send(CarrierCmd::Open {
                id,
                req,
                reply: tx,
            })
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
