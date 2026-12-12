use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::io;

pub const MAX_DATAGRAM: usize = 1200;
pub const MAX_FRAME: usize = MAX_DATAGRAM + 2;

pub fn encode_udp_frame(payload: &[u8]) -> Result<Bytes, io::Error> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty datagrams are not forwarded",
        ));
    }
    if payload.len() > MAX_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("datagram exceeds {} bytes", MAX_DATAGRAM),
        ));
    }
    let mut buf = BytesMut::with_capacity(2 + payload.len());
    buf.put_u16(payload.len() as u16);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

#[derive(Default)]
pub struct UdpFrameDecoder {
    pending: BytesMut,
}

impl UdpFrameDecoder {
    pub fn new() -> Self {
        Self {
            pending: BytesMut::with_capacity(MAX_FRAME * 2),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        if !chunk.is_empty() {
            self.pending.extend_from_slice(chunk);
        }
    }

    pub fn next_datagram(&mut self) -> Result<Option<Bytes>, io::Error> {
        if self.pending.len() < 2 {
            return Ok(None);
        }
        let len = u16::from_be_bytes([self.pending[0], self.pending[1]]) as usize;
        if len == 0 || len > MAX_DATAGRAM {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid datagram length {}", len),
            ));
        }
        if self.pending.len() < 2 + len {
            return Ok(None);
        }
        self.pending.advance(2);
        Ok(Some(self.pending.split_to(len).freeze()))
    }
}
