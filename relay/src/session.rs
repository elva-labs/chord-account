use crate::{
    packet::{self, Packet},
    policy::State,
    router::{Delivery, Generation, Key, Session},
    stream::{self, Control, Input, invalid},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Mutex,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::{Instant, timeout},
};

const STALL: Duration = Duration::from_secs(30);

async fn write<W: AsyncWrite + Unpin>(w: &mut W, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = timeout(STALL, w.write(buf)).await??;
        if n == 0 {
            return Err(invalid());
        }
        buf = &buf[n..];
    }
    Ok(())
}

pub async fn send<W: AsyncWrite + Unpin>(
    w: &mut W,
    ws: bool,
    op: u8,
    prefix: &[u8],
    body: &[u8],
) -> io::Result<()> {
    if ws {
        write(w, &stream::header(op, prefix.len() + body.len())).await?;
    }
    write(w, prefix).await?;
    write(w, body).await?;
    timeout(STALL, w.flush()).await??;
    Ok(())
}

struct Reader<'a> {
    state: &'a Mutex<State>,
    key: Key,
    generation: Generation,
    acks: mpsc::Sender<u16>,
    inbound: Mutex<HashSet<u16>>,
}

impl Reader<'_> {
    async fn run<R: AsyncRead + Unpin>(&self, input: &mut Input<R>) -> io::Result<bool> {
        let mut recent = std::collections::VecDeque::<(Instant, usize)>::new();
        let mut bytes = 0;
        loop {
            let stream::Packet(first, body, _permit) =
                timeout(Duration::from_secs(90), input.packet(packet::LIMIT)).await??;
            let (a, d) = self.key;
            let p = packet::decode(first, &body, a, d).ok_or_else(invalid)?;
            let mut state = self.state.lock().unwrap();
            let router = &mut state.router;
            if !router.current(self.key, self.generation) {
                return Err(invalid());
            }
            let reply = match p {
                Packet::Ping => vec![0xd0, 0],
                Packet::Disconnect { will } => return Ok(will),
                Packet::Ack(id) => {
                    self.acks.try_send(id).map_err(|_| invalid())?;
                    continue;
                }
                Packet::Subscribe(id, filter) => {
                    let granted =
                        filter.is_some_and(|all| router.subscribe(self.key, self.generation, all));
                    packet::ack(0x90, id, if granted { 1 } else { 0x87 })
                }
                Packet::Publish { id, topic, frame } => {
                    let now = Instant::now();
                    while recent
                        .front()
                        .is_some_and(|(t, _)| now.duration_since(*t) >= Duration::from_secs(1))
                    {
                        bytes -= recent.pop_front().unwrap().1;
                    }
                    bytes += frame.len();
                    if recent.len() >= 100 || bytes > 512 * 1024 {
                        return Err(invalid());
                    }
                    recent.push_back((now, frame.len()));
                    if let Some(id) = id {
                        let mut inbound = self.inbound.lock().unwrap();
                        if inbound.contains(&id) && first & 8 != 0 {
                            // The original PUBACK is still queued.
                            continue;
                        }
                        if inbound.len() == 100 || !inbound.insert(id) {
                            return Err(invalid());
                        }
                    }
                    if let Some(topic) = topic {
                        router.route(topic, frame.into(), id.is_some());
                    } else if id.is_none() {
                        return Err(invalid());
                    }
                    let Some(id) = id else { continue };
                    packet::ack(0x40, id, if topic.is_some() { 0 } else { 0x87 })
                }
            };
            input.reply(2, reply)?;
        }
    }
}

async fn writer<W: AsyncWrite + Unpin>(
    w: &mut W,
    ws: bool,
    queue: &mut mpsc::Receiver<Delivery>,
    mut controls: mpsc::Receiver<Control>,
    mut acks: mpsc::Receiver<u16>,
    inbound: &Mutex<HashSet<u16>>,
) -> io::Result<()> {
    let mut outstanding = HashMap::new();
    let mut next = 0u16;
    let mut progress = Instant::now();
    loop {
        tokio::select! {
            biased;
            Some(id) = acks.recv() => {
                outstanding.remove(&id).ok_or_else(invalid)?;
                progress = Instant::now();
            }
            _ = tokio::time::sleep_until(progress + STALL), if !outstanding.is_empty() => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Some(control) = controls.recv() => {
                let (op,data)=(control.op,&control.bytes);
                send(w,ws,op,data,&[]).await?;
                if let (2,[0x40,_,a,b,_]) = (op,data.as_slice()) {
                    inbound.lock().unwrap().remove(&u16::from_be_bytes([*a,*b]));
                }
            }
            Some(d) = queue.recv(), if outstanding.len() < 100 => {
                let id = d.reliable.then(|| loop {
                    next = next.wrapping_add(1).max(1);
                    if !outstanding.contains_key(&next) { break next }
                });
                let prefix = packet::prefix(d.topic,d.bytes.len(),id);
                send(w,ws,2,&prefix,&d.bytes).await?;
                if let Some(id) = id {
                    if outstanding.is_empty() { progress = Instant::now() }
                    outstanding.insert(id,d);
                }
            }
        }
    }
}

pub async fn run<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut input: Input<R>,
    mut w: W,
    controls: mpsc::Receiver<Control>,
    mut session: Session,
    state: &Mutex<State>,
) {
    let ws = input.ws;
    let (acks, rx) = mpsc::channel(100);
    let reader = Reader {
        state,
        key: session.key,
        generation: session.generation,
        acks,
        inbound: Mutex::default(),
    };
    let mut close_ws = false;
    let mut reason = None;
    let traffic = async {
        send(&mut w, ws, 2, &packet::connack(0), &[]).await?;
        tokio::select! {
            result = reader.run(&mut input) => result,
            result = writer(&mut w,ws,&mut session.queue,controls,rx,&reader.inbound) => result.map(|_|true),
        }
    };
    let will = tokio::select! {
        biased;
        _ = session.stop.changed() => {
            reason = Some(*session.stop.borrow());
            true
        }
        _ = crate::policy::deadline(state,session.key,session.generation) => {
            reason = Some(*session.stop.borrow());
            true
        }
        result = traffic => match result {
            Ok(will) => { close_ws = ws; will }
            Err(e) => {
                close_ws = ws && e.kind() == io::ErrorKind::ConnectionAborted;
                true
            }
        }
    };
    state
        .lock()
        .unwrap()
        .router
        .finish(session.key, session.generation, will);
    let _ = timeout(Duration::from_millis(300), async {
        if let Some(code) = reason {
            send(&mut w, ws, 2, &[0xe0, 2, code, 0], &[]).await?;
        }
        if close_ws {
            send(&mut w, true, 8, &[], &[]).await?;
        }
        w.shutdown().await
    })
    .await;
    // End waits for both TLS halves to be released.
    drop(input);
    drop(w);
    drop(session.done);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{Grant, Router};
    use chord_account_wire::{FrameHeader, FrameKind, NO_SESSION, Topic};
    use tokio::io::AsyncReadExt;

    #[tokio::test(start_paused = true)]
    async fn stalled_write_is_bounded() {
        let (mut w, _unread) = tokio::io::duplex(1);
        let start = Instant::now();
        assert_eq!(
            send(&mut w, false, 2, &[1, 2], &[])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(start.elapsed(), STALL);
    }

    #[tokio::test(start_paused = true)]
    async fn qos_window_waits_for_matching_acks() {
        let mut router = Router::default();
        let key = (NO_SESSION, NO_SESSION);
        let g = router.begin(key).unwrap();
        let header = FrameHeader {
            kind: FrameKind::Gone,
            session: NO_SESSION,
            counter: 1,
        };
        let mut s = router
            .install(
                key,
                g,
                Grant {
                    auth_time: 0,
                    expiry: u64::MAX,
                    version: "1".into(),
                    checked: Instant::now(),
                },
                header,
            )
            .unwrap();
        router.subscribe(key, g, true);
        let topic = Topic::All {
            account: key.0,
            from: key.1,
        };
        for _ in 0..101 {
            router.route(topic, header.to_bytes().into(), true)
        }
        let (mut w, mut r) = tokio::io::duplex(16384);
        let (_controls, rx) = mpsc::channel(100);
        let (acks, ack_rx) = mpsc::channel(100);
        let task = tokio::spawn(async move {
            writer(&mut w, false, &mut s.queue, rx, ack_rx, &Mutex::default()).await
        });
        for id in 1..=101 {
            if id == 101 {
                assert!(timeout(Duration::from_secs(1), r.read_u8()).await.is_err());
                acks.send(17).await.unwrap();
            }
            let expected = [
                packet::prefix(topic, 26, Some(id)),
                header.to_bytes().to_vec(),
            ]
            .concat();
            let mut bytes = vec![0; expected.len()];
            r.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, expected);
        }
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
