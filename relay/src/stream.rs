//! WebSocket boundaries are independent of MQTT packet boundaries. Stream
//! through the mask into a charged MQTT buffer, including across fragments.
use crate::packet::LIMIT;
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc::Sender},
};

pub fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub struct Input<R> {
    pub reader: R,
    pub ws: bool,
    control: Sender<Control>,
    queues: Arc<Semaphore>,
    budget: Arc<Semaphore>,
    mask: [u8; 4],
    offset: usize,
    left: usize,
    fragment: Option<usize>,
}
pub struct Control {
    pub op: u8,
    pub bytes: Vec<u8>,
    _charge: OwnedSemaphorePermit,
}
pub struct Packet(pub u8, pub Vec<u8>, pub OwnedSemaphorePermit);

impl<R: AsyncRead + Unpin> Input<R> {
    pub fn new(
        reader: R,
        ws: bool,
        control: Sender<Control>,
        budget: Arc<Semaphore>,
        queues: Arc<Semaphore>,
    ) -> Self {
        Self {
            reader,
            ws,
            control,
            queues,
            budget,
            mask: [0; 4],
            offset: 0,
            left: 0,
            fragment: None,
        }
    }
    pub fn reply(&self, op: u8, bytes: Vec<u8>) -> io::Result<()> {
        let charge = self
            .queues
            .clone()
            .try_acquire_many_owned(bytes.len() as u32 + 64)
            .map_err(|_| invalid())?;
        self.control
            .try_send(Control {
                op,
                bytes,
                _charge: charge,
            })
            .map_err(|_| invalid())
    }
    async fn header(&mut self) -> io::Result<()> {
        let flags = self.reader.read_u8().await?;
        let size = self.reader.read_u8().await?;
        let end = flags & 128 != 0;
        let op = flags & 15;
        if flags & 112 != 0 || size < 128 {
            return Err(invalid());
        }
        let n = match size & 127 {
            126 => {
                let n = self.reader.read_u16().await? as usize;
                if n < 126 {
                    return Err(invalid());
                }
                n
            }
            127 => {
                let n = self.reader.read_u64().await?;
                if !(65536..=LIMIT as u64).contains(&n) {
                    return Err(invalid());
                }
                n as usize
            }
            n => n as usize,
        };
        self.reader.read_exact(&mut self.mask).await?;
        match op {
            8..=10 if end && n <= 125 => {
                let mut data = vec![0; n];
                self.reader.read_exact(&mut data).await?;
                unmask(&mut data, self.mask, 0);
                if op == 8 {
                    if n == 1 {
                        return Err(invalid());
                    }
                    if n >= 2 {
                        let code = u16::from_be_bytes([data[0], data[1]]);
                        if !matches!(code,1000..=1003|1007..=1014|3000..=4999)
                            || std::str::from_utf8(&data[2..]).is_err()
                        {
                            return Err(invalid());
                        }
                    }
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                if op == 9 {
                    self.reply(10, data)?;
                }
            }
            0 | 2 if (op == 0) == self.fragment.is_some() => {
                let total = self.fragment.unwrap_or_default() + n;
                if total > LIMIT {
                    return Err(invalid());
                }
                self.fragment = (!end).then_some(total);
                self.left = n;
                self.offset = 0;
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
    async fn fill(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        if !self.ws {
            self.reader.read_exact(bytes).await?;
            return Ok(());
        }
        while !bytes.is_empty() {
            while self.left == 0 {
                self.header().await?;
            }
            let n = bytes.len().min(self.left);
            let (part, rest) = bytes.split_at_mut(n);
            self.reader.read_exact(part).await?;
            unmask(part, self.mask, self.offset);
            self.left -= n;
            self.offset += n;
            bytes = rest;
        }
        Ok(())
    }
    pub async fn packet(&mut self, limit: usize) -> io::Result<Packet> {
        let mut b = [0];
        self.fill(&mut b).await?;
        let first = b[0];
        let mut len = 0;
        for i in 0..4 {
            self.fill(&mut b).await?;
            len |= usize::from(b[0] & 127) << (7 * i);
            if len + 2 + i > limit {
                return Err(invalid());
            }
            if b[0] < 128 {
                if i > 0 && b[0] == 0 {
                    return Err(invalid());
                }
                let charge = self
                    .budget
                    .clone()
                    .acquire_many_owned(len as u32)
                    .await
                    .map_err(|_| invalid())?;
                let mut body = vec![0; len];
                self.fill(&mut body).await?;
                return Ok(Packet(first, body, charge));
            }
        }
        Err(invalid())
    }
}

fn unmask(bytes: &mut [u8], mask: [u8; 4], offset: usize) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b ^= mask[(offset + i) % 4]
    }
}
pub fn header(op: u8, n: usize) -> Vec<u8> {
    let mut b = vec![128 | op];
    match n {
        0..=125 => b.push(n as u8),
        126..=65535 => {
            b.push(126);
            b.extend((n as u16).to_be_bytes())
        }
        _ => {
            b.push(127);
            b.extend((n as u64).to_be_bytes())
        }
    }
    b
}
