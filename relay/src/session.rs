use crate::{
    packet::{self, Packet},
    policy::State,
    router::{Delivery, Generation, Key, Session},
    stream::{self, Control, Input, invalid},
};
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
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
    let mut packet = if ws {
        stream::header(op, prefix.len() + body.len())
    } else {
        Vec::new()
    };
    packet.extend_from_slice(prefix);
    if body.len() <= 4096 {
        packet.extend_from_slice(body);
        write(w, &packet).await?;
    } else {
        write(w, &packet).await?;
        write(w, body).await?;
    }
    timeout(STALL, w.flush()).await??;
    Ok(())
}

// Two token buckets for each resource. Each clock records when its
// bucket will be full again. Only the current frame waits in memory.
struct Pace([Instant; 4]);
impl Pace {
    async fn wait(&mut self, bytes: usize) {
        let cost = |rate| Duration::from_nanos((bytes as u64 * 1_000_000_000).div_ceil(rate));
        let charges = [
            Duration::from_millis(10),
            cost(512 << 10),
            Duration::from_micros(2500),
            cost(2 << 20),
        ];
        let capacities = [6500, 6500, 250, 250];
        let now = Instant::now();
        let mut ready = now;
        for ((full, cost), ms) in self.0.iter().zip(charges).zip(capacities) {
            let available = Duration::from_millis(ms) - cost;
            ready = ready.max(
                now + full
                    .saturating_duration_since(now)
                    .saturating_sub(available),
            );
        }
        if ready > now {
            crate::stats::count(&crate::stats::PACED);
            tokio::time::sleep_until(ready).await;
        }
        let now = Instant::now();
        for (full, cost) in self.0.iter_mut().zip(charges) {
            *full = (*full).max(now) + cost;
        }
    }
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
        let mut pace = Pace([Instant::now(); 4]);
        loop {
            let stream::Packet(first, body, _permit) =
                timeout(Duration::from_secs(90), input.packet(packet::LIMIT)).await??;
            let (a, d) = self.key;
            let p = packet::decode(first, &body, a, d).ok_or_else(invalid)?;
            // The final read after a write error only looks for DISCONNECT.
            if self.acks.is_closed() {
                if let Packet::Disconnect { will } = p {
                    return Ok(will);
                }
                continue;
            }
            if let Packet::Publish { frame, .. } = &p {
                pace.wait(frame.len()).await;
            }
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
    writing: &AtomicBool,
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
                writing.store(true,Ordering::Relaxed);
                send(w,ws,op,data,&[]).await?;
                writing.store(false,Ordering::Relaxed);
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
                writing.store(true,Ordering::Relaxed);
                send(w,ws,2,&prefix,&d.bytes).await?;
                writing.store(false,Ordering::Relaxed);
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
    let writing = AtomicBool::new(false);
    let traffic = async {
        writing.store(true, Ordering::Relaxed);
        send(&mut w, ws, 2, &packet::connack(0), &[]).await?;
        writing.store(false, Ordering::Relaxed);
        let read = reader.run(&mut input);
        tokio::pin!(read);
        tokio::select! {
            biased;
            result = &mut read => result,
            result = writer(&mut w,ws,&mut session.queue,controls,rx,&reader.inbound,&writing) => {
                // Preserve a clean DISCONNECT already buffered by TLS.
                match timeout(Duration::from_millis(10),&mut read).await{
                    Ok(Ok(will))=>Ok(will),
                    _=>result.map(|_|true),
                }
            }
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
                // The reader can find the session removed before this task
                // sees the stop, which is set by then and says why.
                let stopped = *session.stop.borrow();
                if stopped == 0 {
                    crate::stats::count(&crate::stats::LOSS);
                    close_ws = ws && e.kind() == io::ErrorKind::ConnectionAborted;
                } else {
                    reason = Some(stopped);
                }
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
        if writing.load(Ordering::Relaxed) {
            return Ok(());
        }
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
        let g = router.begin(key);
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
            writer(
                &mut w,
                false,
                &mut s.queue,
                rx,
                ack_rx,
                &Mutex::default(),
                &AtomicBool::new(false),
            )
            .await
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
    #[tokio::test]
    async fn packet_ids_wrap_over_one_held() {
        let mut router = Router::default();
        let key = (NO_SESSION, NO_SESSION);
        let g = router.begin(key);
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
        let (mut w, mut r) = tokio::io::duplex(65536);
        let (_c, rx) = mpsc::channel(100);
        let (acks, ack_rx) = mpsc::channel(100);
        tokio::spawn(async move {
            let _ = writer(
                &mut w,
                false,
                &mut s.queue,
                rx,
                ack_rx,
                &Mutex::default(),
                &AtomicBool::new(false),
            )
            .await;
        });
        let n = packet::prefix(topic, 26, Some(1)).len();
        for i in 0..70000u32 {
            router.route(topic, header.to_bytes().into(), true);
            let mut b = vec![0; n + 26];
            r.read_exact(&mut b).await.unwrap();
            let id = u16::from_be_bytes([b[n - 3], b[n - 2]]);
            if i != 4 {
                acks.send(id).await.unwrap()
            }
            assert_ne!(id, 0);
            if i > 4 {
                assert_ne!(id, 5)
            }
            if i == 65535 {
                assert_eq!(id, 1)
            }
        }
    }
    #[test]
    fn reliable_overflow_disconnects_the_reader() {
        let mut router = Router::default();
        let key = (NO_SESSION, NO_SESSION);
        let g = router.begin(key);
        let header = FrameHeader {
            kind: FrameKind::Gone,
            session: NO_SESSION,
            counter: 1,
        };
        let s = router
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
        let mut n = 0;
        while *s.stop.borrow() == 0 && n < 802 {
            router.route(
                Topic::All {
                    account: key.0,
                    from: key.1,
                },
                header.to_bytes().into(),
                true,
            );
            n += 1
        }
        assert_eq!(n, 801);
        assert_eq!(*s.stop.borrow(), 0x97);
    }

    #[tokio::test]
    async fn small_frames_use_one_write_on_each_carrier() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        #[derive(Default)]
        struct Recorder(Vec<Vec<u8>>);
        impl AsyncWrite for Recorder {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.push(bytes.to_vec());
                Poll::Ready(Ok(bytes.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        for ws in [false, true] {
            let mut w = Recorder::default();
            let prefix = packet::prefix(
                Topic::All {
                    account: NO_SESSION,
                    from: NO_SESSION,
                },
                100,
                None,
            );
            send(&mut w, ws, 2, &prefix, &[42; 100]).await.unwrap();
            let mut expected = if ws {
                stream::header(2, prefix.len() + 100)
            } else {
                Vec::new()
            };
            expected.extend(prefix);
            expected.extend([42; 100]);
            assert_eq!(w.0, [expected]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn burst_credit_is_bounded_and_refills_at_the_sustained_rate() {
        for (count, len) in [(850, 200), (85, 52428)] {
            let start = Instant::now();
            let mut pace = Pace([start; 4]);
            for _ in 0..count {
                pace.wait(len).await
            }
            assert!(
                (Duration::from_millis(1990)..Duration::from_millis(2050))
                    .contains(&start.elapsed())
            );
        }
    }
    #[tokio::test]
    async fn clean_disconnect_behind_other_packets() {
        use std::{
            pin::Pin,
            sync::Arc,
            task::{Context, Poll},
        };
        use tokio::{
            io::AsyncWriteExt,
            sync::{Semaphore, oneshot},
        };
        struct Breaks(usize, Option<oneshot::Sender<()>>);
        impl AsyncWrite for Breaks {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                b: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.0 == 0 {
                    if let Some(t) = self.1.take() {
                        let _ = t.send(());
                    }
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                self.0 -= 1;
                Poll::Ready(Ok(b.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let bytes = |a: u8| chord_account_wire::Fixed([a; 16]);
        for (what, tail) in [
            ("alone", vec![224u8, 0]),
            ("after a PUBACK", vec![64, 2, 0, 1, 224, 0]),
            ("after a PINGREQ", vec![192, 0, 224, 0]),
        ] {
            let state = Mutex::new(State::default());
            let (a, d, seer) = (bytes(1), bytes(2), bytes(3));
            let header = FrameHeader {
                kind: FrameKind::Gone,
                session: NO_SESSION,
                counter: 7,
            };
            let grant = || Grant {
                auth_time: 0,
                expiry: u64::MAX,
                version: "1".into(),
                checked: Instant::now(),
            };
            let (s, mut see) = {
                let mut st = state.lock().unwrap();
                let r = &mut st.router;
                let g = r.begin((a, d));
                let s = r.install((a, d), g, grant(), header).unwrap();
                r.subscribe((a, d), g, true);
                let g2 = r.begin((a, seer));
                let see = r.install((a, seer), g2, grant(), header).unwrap();
                r.route(
                    Topic::All {
                        account: a,
                        from: seer,
                    },
                    header.to_bytes().into(),
                    true,
                );
                r.route(
                    Topic::All {
                        account: a,
                        from: seer,
                    },
                    header.to_bytes().into(),
                    true,
                );
                r.subscribe((a, seer), g2, true);
                (s, see)
            };
            let (tx, broke) = oneshot::channel();
            let (mut client, reader) = tokio::io::duplex(64);
            tokio::spawn(async move {
                broke.await.unwrap();
                client.write_all(&tail).await.unwrap();
            });
            let (ctx, crx) = mpsc::channel(100);
            let budget = Arc::new(Semaphore::new(1 << 20));
            run(
                Input::new(reader, false, ctx, budget.clone(), budget),
                Breaks(2, Some(tx)),
                crx,
                s,
                &state,
            )
            .await;
            assert!(see.queue.try_recv().is_err(), "{what}");
        }
    }

    #[tokio::test]
    async fn a_packet_read_during_a_takeover_still_gets_the_reason() {
        use std::{
            pin::Pin,
            sync::Arc,
            task::{Context, Poll},
        };
        use tokio::{io::ReadBuf, sync::Semaphore};
        // Takes the device over from inside the read that brings a PINGREQ,
        // after this turn has already looked for a stop.
        struct Replaced<'a>(&'a Mutex<State>, Key, bool);
        impl AsyncRead for Replaced<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.2 {
                    return Poll::Pending;
                }
                self.2 = true;
                self.0.lock().unwrap().router.remove(self.1, 0x8e, true);
                buf.put_slice(&[0xc0, 0]);
                Poll::Ready(Ok(()))
            }
        }
        let state = Mutex::new(State::default());
        let key = (NO_SESSION, NO_SESSION);
        let session = {
            let router = &mut state.lock().unwrap().router;
            let g = router.begin(key);
            let grant = Grant {
                auth_time: 0,
                expiry: u64::MAX,
                version: "1".into(),
                checked: Instant::now(),
            };
            let will = FrameHeader {
                kind: FrameKind::Gone,
                session: NO_SESSION,
                counter: 1,
            };
            router.install(key, g, grant, will).unwrap()
        };
        let (controls, rx) = mpsc::channel(100);
        let budget = Arc::new(Semaphore::new(1 << 20));
        let (w, mut client) = tokio::io::duplex(64);
        run(
            Input::new(
                tokio::io::BufReader::new(Replaced(&state, key, false)),
                false,
                controls,
                budget.clone(),
                budget,
            ),
            w,
            rx,
            session,
            &state,
        )
        .await;
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        assert_eq!(
            sent,
            [packet::connack(0).as_slice(), &[0xe0, 2, 0x8e, 0]].concat()
        );
    }
}
