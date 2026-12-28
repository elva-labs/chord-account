//! One scheduler owns the delivery ledger. Socket tasks only report events.
//! The dev worker supplies fresh credentials through a private pipe.
mod accounting;
use accounting::Totals;
use chord_account_wire::*;
use rumqttc::{
    AsyncClient, ConnectionError, Event, LastWill, MqttOptions, Packet, Publish, PublishOptions,
    QoS, StateError, TlsConfiguration, Transport,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    io::BufRead,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::mpsc, task::JoinSet, time::Instant};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
struct Plan {
    stage: String,
    host: String,
    version: String,
    // The low bit selects the carrier and flipping it selects the other device.
    peers: Vec<(Id, Id)>,
    streams: usize,
    seconds: u64,
    echo_limit: u64,
    setup_limit: u64,
}

#[derive(Deserialize)]
struct Credential {
    index: usize,
    password: String,
    issued: u64,
}

enum Message {
    Ready(usize, AsyncClient, Duration),
    Frame(usize, Publish),
    Closed(usize, u64, u16),
}

struct Endpoint {
    port: u16,
    tls: [TlsConfiguration; 2],
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn socket(
    plan: &Plan,
    ep: &Endpoint,
    c: Credential,
    generation: u64,
    tx: mpsc::Sender<Message>,
) -> Result<impl Future<Output = Result<()>> + use<>> {
    let i = c.index;
    let (account, from) = plan.peers[i];
    let tls = ep.tls[i % 2].clone();
    let mut options = if i.is_multiple_of(2) {
        let mut o = MqttOptions::new(from.to_string(), (plan.host.clone(), ep.port));
        o.set_transport(Transport::tls_with_config(tls));
        o
    } else {
        MqttOptions::websocket_with_tls_config(
            from.to_string(),
            format!("wss://{}:{}{WEBSOCKET_PATH}", plan.host, ep.port),
            tls,
        )
        .map_err(|_| "carrier")?
    };
    options
        .set_clean_start(true)
        .set_keep_alive(KEEP_ALIVE_SECONDS)
        .set_session_expiry_interval(Some(0))
        .set_max_packet_size(Some(245760))
        // The client sets aside a slot for each publish that may wait for its
        // acknowledgement: 16 MB a connection at the default of 65,535. Only
        // one publish a connection is acknowledged at all.
        .set_outgoing_inflight_upper_limit(10)
        .set_credentials(format!("?v={}", plan.version), c.password)
        .set_last_will(LastWill::new(
            Topic::All { account, from }.to_string(),
            will(generation),
            QoS::AtLeastOnce,
            false,
            None,
        ));
    let foreign = plan.peers[i ^ 2];
    Ok(async move {
        let start = Instant::now();
        let (client, mut events) = AsyncClient::builder(options).capacity(100).build();
        let q = QoS::AtLeastOnce;
        for filter in [device_filter(&account, &from), all_filter(&account)] {
            client.subscribe(filter, q).await.map_err(|_| "subscribe")?;
        }
        // A QoS 1 publish addressed to a device in another account.
        let other = Topic::Device {
            account: foreign.0,
            to: foreign.1,
            from,
        };
        let here = FrameHeader {
            kind: FrameKind::Here,
            session: NO_SESSION,
            counter: generation,
        };
        client
            .publish(
                other.to_string(),
                here.to_bytes().to_vec(),
                PublishOptions::new(q),
            )
            .await
            .map_err(|_| "publish")?;
        let mut subscriptions = 0;
        let mut refused = false;
        let mut ready = false;
        let code = loop {
            match events.poll().await {
                Ok(Event::Incoming(Packet::SubAck(s)))
                    if s.return_codes == [rumqttc::SubscribeReasonCode::Success(q)] =>
                {
                    subscriptions += 1
                }
                Ok(Event::Incoming(Packet::SubAck(_))) => return Err("subscribe"),
                Ok(Event::Incoming(Packet::PubAck(a)))
                    if a.reason == rumqttc::PubAckReason::NotAuthorized =>
                {
                    refused = true
                }
                Ok(Event::Incoming(Packet::PubAck(_))) => return Err("isolation"),
                Ok(Event::Incoming(Packet::Publish(p))) => {
                    tx.send(Message::Frame(i, p)).await.map_err(|_| "closed")?
                }
                Ok(Event::Incoming(Packet::Disconnect(d))) => break d.reason_code as u16,
                Err(ConnectionError::MqttState(StateError::ServerDisconnect {
                    reason_code,
                    ..
                })) => break reason_code as u16,
                Err(ConnectionError::ConnectionRefused(
                    rumqttc::ConnectReturnCode::NotAuthorized,
                )) => break 135,
                Err(ConnectionError::ConnectionRefused(
                    rumqttc::ConnectReturnCode::ServerUnavailable,
                )) => break 136,
                Err(error) => break ended(&error),
                _ => {}
            }
            if !ready && subscriptions == 2 && refused {
                tx.send(Message::Ready(i, client.clone(), start.elapsed()))
                    .await
                    .map_err(|_| "closed")?;
                ready = true;
            }
        };
        tx.send(Message::Closed(i, generation, code))
            .await
            .map_err(|_| "closed")
    })
}

/// How a connection ended without an MQTT reason, numbered past the last one.
fn ended(error: &ConnectionError) -> u16 {
    match error {
        ConnectionError::RequestsDone => 257,
        ConnectionError::Io(_) | ConnectionError::MqttState(StateError::Io(_)) => 258,
        ConnectionError::MqttState(StateError::ConnectionAborted) => 259,
        ConnectionError::MqttState(StateError::AwaitPingResp) => 260,
        ConnectionError::MqttState(_) => 261,
        ConnectionError::Tls(_) => 262,
        ConnectionError::Timeout(_) => 263,
        ConnectionError::Websocket(_) | ConnectionError::ResponseValidation(_) => 264,
        _ => 256,
    }
}

fn will(generation: u64) -> Vec<u8> {
    FrameHeader {
        kind: FrameKind::Gone,
        session: NO_SESSION,
        counter: generation,
    }
    .to_bytes()
    .to_vec()
}

struct Expected {
    payload: Vec<u8>,
    sent: Instant,
    echo: Option<Instant>,
}

#[derive(Default)]
struct Peer {
    client: Option<AsyncClient>,
    // The replaced connection, until it has read that it was taken over. It
    // ends without a reason once nothing holds its client.
    leaving: Option<AsyncClient>,
    issued: u64,
    connecting: Option<Instant>,
    replacing: Option<u64>,
    generation: u64,
    counter: u64,
}

struct Run<'a> {
    plan: &'a Plan,
    peers: Vec<Peer>,
    pending: HashMap<(usize, Topic, u64), Expected>,
    totals: Totals,
    opened: usize,
    ramp: Instant,
    steady: Option<Instant>,
    #[cfg(test)]
    fault: Option<&'static str>,
}

impl<'a> Run<'a> {
    fn new(plan: &'a Plan) -> Self {
        Self {
            plan,
            peers: (0..plan.peers.len()).map(|_| Peer::default()).collect(),
            pending: HashMap::new(),
            totals: Totals::default(),
            opened: 0,
            ramp: Instant::now(),
            steady: None,
            #[cfg(test)]
            fault: None,
        }
    }

    fn send(&mut self, i: usize, size: usize, echo: Option<Instant>) -> Result<()> {
        let (account, from) = self.plan.peers[i];
        let to = self.plan.peers[i ^ 1].1;
        let topic = Topic::Device { account, from, to };
        // Cap published frame bytes independently of the host transfer sampler.
        if self.totals.sent_bytes + size as u64 > 40_000_000_000 {
            return Err("transfer");
        }
        let peer = &mut self.peers[i];
        peer.counter += 1;
        let counter = peer.counter;
        let header = FrameHeader {
            kind: FrameKind::Data,
            session: account,
            counter,
        };
        let mut payload = header.to_bytes().to_vec();
        payload.resize(size, counter as u8);
        let sent = Instant::now();
        peer.client
            .as_ref()
            .ok_or("lost")?
            .try_publish(
                topic.to_string(),
                payload.clone(),
                PublishOptions::new(QoS::AtMostOnce),
            )
            .map_err(|_| "backpressure")?;
        self.totals.sent += 1;
        self.totals.sent_bytes += size as u64;
        self.pending.insert(
            (i ^ 1, topic, counter),
            Expected {
                payload,
                sent,
                echo,
            },
        );
        Ok(())
    }

    fn receive(&mut self, i: usize, p: Publish) -> Result<()> {
        let topic = std::str::from_utf8(&p.topic)
            .ok()
            .and_then(Topic::parse)
            .ok_or("isolation")?;
        let (h, _) = FrameHeader::parse(&p.payload).map_err(|_| "frame")?;
        let key = (i, topic, h.counter);
        let expected = self.pending.remove(&key).ok_or("isolation")?;
        if expected.payload != p.payload || p.retain {
            return Err("corruption");
        }
        if h.kind == FrameKind::Gone {
            return if p.qos == QoS::AtLeastOnce {
                Ok(())
            } else {
                Err("will")
            };
        }
        if p.qos != QoS::AtMostOnce {
            return Err("qos");
        }
        self.totals.received += 1;
        self.totals.received_bytes += p.payload.len() as u64;
        let delay = expected.sent.elapsed();
        self.totals.delivery.record(delay);
        if delay >= Duration::from_secs(2) {
            return Err("slow");
        }
        if let Some(start) = expected.echo {
            self.totals
                .echo
                .record(start - self.steady.unwrap(), i / 2, start.elapsed());
        } else {
            self.send(i, 112, Some(expected.sent))?;
        }
        Ok(())
    }

    fn traffic(&mut self, step: usize, waiting: Option<&Credential>) -> Result<()> {
        // Ten request/echo pairs a second. Offset streams over ten scheduler ticks.
        for stream in (step % 10..self.plan.streams).step_by(10) {
            let i = 2 * stream;
            if waiting.is_some_and(|c| c.index / 2 == stream)
                || self.peers[i..i + 2].iter().any(|p| p.connecting.is_some())
            {
                continue;
            }
            let burst = (step / 10 + stream) % 100;
            let due = (step / 10 + 1) as u64 + u64::from(burst == 50);
            for _ in 0..due.saturating_sub(self.peers[i].counter).min(2) {
                let size = match self.peers[i].counter % 6000 {
                    0..=2 if stream % 25 == 0 => MAX_FRAME_BYTES,
                    _ if burst == 50 => 2048,
                    _ => 160,
                };
                self.send(i, size, None)?;
            }
        }
        Ok(())
    }

    fn connect(
        &mut self,
        c: Credential,
        ep: &Endpoint,
        tx: mpsc::Sender<Message>,
        sockets: &mut JoinSet<Result<()>>,
    ) -> Result<()> {
        if now().abs_diff(c.issued) > 30 {
            return Err("credential");
        }
        let i = c.index;
        let p = &mut self.peers[i];
        if p.client.is_some() {
            p.replacing = Some(p.generation);
            let (account, from) = self.plan.peers[i];
            self.pending.insert(
                (i ^ 1, Topic::All { account, from }, p.generation),
                Expected {
                    payload: will(p.generation),
                    sent: Instant::now(),
                    echo: None,
                },
            );
        }
        p.generation += 1;
        p.connecting = Some(Instant::now());
        p.issued = c.issued;
        sockets.spawn(socket(self.plan, ep, c, p.generation, tx)?);
        Ok(())
    }

    async fn event(&mut self, msg: Message) -> Result<()> {
        match msg {
            Message::Closed(i, g, code) => {
                *self.totals.reasons.entry(code).or_default() += 1;
                if code != 142 || self.peers[i].replacing.take() != Some(g) {
                    return Err("disconnect");
                }
                self.peers[i].leaving = None;
            }
            Message::Ready(i, client, elapsed) => {
                if elapsed >= Duration::from_secs(30) {
                    return Err("setup");
                }
                self.totals
                    .connect
                    .record(self.ramp.elapsed(), i / 2, elapsed);
                self.totals.refused += 1;
                let p = &mut self.peers[i];
                if let Some(old) = p.client.replace(client) {
                    if p.replacing.is_some() {
                        p.leaving = Some(old);
                    }
                    self.totals.renewals += 1;
                    let (account, from) = self.plan.peers[i];
                    if let Some(will) = self.pending.get_mut(&(
                        i ^ 1,
                        Topic::All { account, from },
                        p.generation - 1,
                    )) {
                        will.sent = Instant::now();
                    }
                } else {
                    self.opened += 1
                }
                p.connecting = None;
            }
            Message::Frame(i, p) => {
                #[cfg(test)]
                if let Some(fault) = self.fault.take() {
                    match fault {
                        "loss" => return Ok(()),
                        "duplicate" => self.receive(i, p.clone())?,
                        "corrupt" => {
                            let mut damaged = p;
                            let mut data = damaged.payload.to_vec();
                            *data.last_mut().unwrap() ^= 1;
                            damaged.payload = data.into();
                            return self.receive(i, damaged);
                        }
                        "wrong" => return self.receive(i ^ 2, p),
                        "slow" => tokio::time::sleep(Duration::from_millis(2050)).await,
                        _ => unreachable!(),
                    }
                }
                self.receive(i, p)?;
            }
        }
        Ok(())
    }

    fn check_progress(&self) -> Result<()> {
        let now = now();
        if self
            .peers
            .iter()
            .any(|p| p.connecting.is_some_and(|t| t.elapsed().as_secs() >= 30))
        {
            return Err("setup");
        }
        if self
            .peers
            .iter()
            .any(|p| p.issued > 0 && now >= p.issued + 780)
        {
            return Err("expiry");
        }
        if self.pending.iter().any(|((i, topic, _), e)| {
            let admitting =
                matches!(topic, Topic::All { .. }) && self.peers[i ^ 1].connecting.is_some();
            !admitting && e.sent.elapsed().as_secs() >= 2
        }) {
            return Err("loss");
        }
        Ok(())
    }

    async fn drive(
        &mut self,
        ep: Endpoint,
        mut passwords: mpsc::Receiver<Credential>,
    ) -> Result<()> {
        let (tx, mut rx) = mpsc::channel(4096);
        let mut sockets = JoinSet::new();
        let mut next = Instant::now();
        let mut waiting = None;
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut scheduled = 0;
        let target = self.plan.seconds * 10;
        let mut check = Instant::now();
        loop {
            tokio::select! {
                Some(result) = sockets.join_next() => {
                    result.map_err(|_| "socket")??;
                    continue;
                }
                Some(c) = passwords.recv(), if waiting.is_none() => {
                    if c.index >= self.peers.len() { return Err("credential") }
                    waiting = Some(c);
                    continue;
                }
                Some(msg) = rx.recv() => {
                    self.event(msg).await?;
                    if self.opened == self.peers.len() && self.steady.is_none() {
                        self.steady = Some(Instant::now());
                        println!("ready");
                    }
                    continue;
                }
                _ = tick.tick() => {}
            }
            if Instant::now() >= check {
                self.check_progress()?;
                check = Instant::now() + Duration::from_millis(250);
            }
            let elapsed = self.steady.map(|t| t.elapsed()).unwrap_or_default();
            if elapsed.as_secs() >= self.plan.seconds {
                if elapsed >= Duration::from_secs(self.plan.seconds) + Duration::from_millis(2100) {
                    if self.peers.iter().any(|p| p.connecting.is_some()) || !self.pending.is_empty()
                    {
                        continue;
                    }
                    if self.peers.iter().any(|p| p.replacing.is_some()) {
                        return Err("takeover");
                    }
                    return self.totals.check(
                        self.plan.streams,
                        target,
                        self.plan.echo_limit,
                        self.plan.setup_limit,
                    );
                }
                continue;
            }
            // Drain both directions before a takeover removes the old subscriptions.
            if let Some(c) = &waiting
                && Instant::now() >= next
                && !self.pending.keys().any(|(j, _, _)| j / 2 == c.index / 2)
                && self.peers[c.index ^ 1].connecting.is_none()
            {
                self.connect(waiting.take().unwrap(), &ep, tx.clone(), &mut sockets)?;
                next = Instant::now()
                    + Duration::from_millis(match self.opened {
                        0..60 => 1000,
                        60..120 => 500,
                        _ => 300,
                    });
            }
            if self.steady.is_some() {
                let due = (elapsed.as_millis() / 10) as usize;
                if due > scheduled + 10 {
                    return Err("scheduler");
                }
                while scheduled <= due {
                    self.traffic(scheduled, waiting.as_ref())?;
                    scheduled += 1;
                }
            }
        }
    }
}

/// The crate, file and line of a panic. Its message may quote what was
/// received, and stays out of the report.
fn place(file: &str, line: u32) -> String {
    let parts: Vec<_> = file.split(['/', '\\']).collect();
    format!(
        "{}:{line}",
        parts[parts.len().saturating_sub(4)..].join("/")
    )
}

fn main() {
    std::panic::set_hook(Box::new(|panic| {
        let at = panic.location().map(|l| place(l.file(), l.line()));
        println!("{}", serde_json::json!({"result": "client", "at": at}));
        std::process::exit(1)
    }));
    let mut lines = std::io::stdin().lock().lines();
    let plan: Plan = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    drop(lines);
    assert!(
        plan.stage == "dev"
            && plan.host.starts_with("link-1.")
            && matches!(
                (plan.peers.len(), plan.streams),
                (500, 25) | (1900, 40) | (1900, 95)
            )
            && (1..=86400).contains(&plan.seconds)
    );
    let (tx, rx) = mpsc::channel(4);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if tx
                .blocking_send(serde_json::from_str(&line.unwrap()).unwrap())
                .is_err()
            {
                break;
            }
        }
    });
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut raw = TlsConfiguration::try_default_rustls().unwrap();
    let ws = raw.clone();
    if let TlsConfiguration::Rustls(c) = &mut raw {
        std::sync::Arc::make_mut(c).alpn_protocols = vec![ALPN.as_bytes().to_vec()];
    }
    let mut run = Run::new(&plan);
    let result = tokio::runtime::Runtime::new().unwrap().block_on(run.drive(
        Endpoint {
            port: RELAY_PORT,
            tls: [raw, ws],
        },
        rx,
    ));
    println!("{}", run.totals.report(result));
    if result.is_err() {
        std::process::exit(1)
    }
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use relay::check::*;

    #[test]
    fn a_panic_names_its_crate_file_and_line() {
        assert_eq!(
            place("/root/.cargo/registry/src/index/dep-1.2.3/src/state.rs", 7),
            "index/dep-1.2.3/src/state.rs:7"
        );
        assert_eq!(place("main.rs", 7), "main.rs:7");
    }

    #[tokio::test]
    async fn a_replaced_client_is_held_until_its_connection_ends() {
        let plan = Plan {
            stage: "dev".into(),
            host: "localhost".into(),
            version: "1.0.0".into(),
            peers: (0..2).map(|i| (Fixed([1; 16]), Fixed([i; 16]))).collect(),
            streams: 1,
            seconds: 1,
            echo_limit: 1,
            setup_limit: 1,
        };
        let client = || {
            AsyncClient::builder(MqttOptions::new("a", ("localhost", 1)))
                .capacity(1)
                .build()
        };
        let mut run = Run::new(&plan);
        let (old, _events) = client();
        let (new, _events) = client();
        run.peers[0].client = Some(old);
        run.peers[0].generation = 2;
        run.peers[0].replacing = Some(1);
        run.event(Message::Ready(0, new, Duration::ZERO))
            .await
            .unwrap();
        assert!(run.peers[0].leaving.is_some());
        run.event(Message::Closed(0, 1, 142)).await.unwrap();
        assert!(run.peers[0].leaving.is_none());
    }

    struct CheckHere;
    impl Check for CheckHere {
        async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
            if r.password == "cold" {
                tokio::time::sleep(Duration::from_millis(2500)).await;
            }
            Some(Admission {
                revision: 1,
                grant: (matches!(r.password, "valid" | "cold")).then_some(Identity {
                    account: Fixed([1 + r.device.0[0] / 2; 16]),
                    auth_time: 1,
                    expiry: u64::MAX,
                }),
            })
        }
        async fn recheck(&self, r: Recheck<'_>) -> Option<Decisions> {
            Some(Decisions {
                revision: 1,
                minimum_version: "1".into(),
                decisions: vec![Some(true); r.entries.len()],
            })
        }
    }

    async fn local(fault: Option<&'static str>) -> Result<()> {
        let lab = support::Lab::start(CheckHere).await;
        let ep = Endpoint {
            port: lab.port,
            tls: [
                TlsConfiguration::Rustls(lab.config(true)),
                TlsConfiguration::Rustls(lab.config(false)),
            ],
        };
        let plan = Plan {
            stage: "dev".into(),
            host: "localhost".into(),
            version: "1.0.0".into(),
            peers: (0..4)
                .map(|i| (Fixed([1 + i / 2; 16]), Fixed([i; 16])))
                .collect(),
            streams: 2,
            seconds: if fault == Some("cold") { 10 } else { 3 },
            echo_limit: 500,
            setup_limit: 3000,
        };
        let (tx, rx) = mpsc::channel(8);
        for index in [0, 1, 2, 3] {
            tx.send(Credential {
                index,
                password: "valid".into(),
                issued: now(),
            })
            .await
            .unwrap();
        }
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(4250)).await;
            let _ = tx
                .send(Credential {
                    index: 0,
                    password: if fault == Some("cold") {
                        "cold"
                    } else {
                        "valid"
                    }
                    .into(),
                    issued: now(),
                })
                .await;
        });
        let mut run = Run::new(&plan);
        run.fault = fault.filter(|f| *f != "cold");
        let verdict = tokio::time::timeout(Duration::from_secs(20), run.drive(ep, rx))
            .await
            .unwrap();
        if verdict.is_ok() {
            assert_eq!(run.totals.renewals, 1);
            assert_eq!(run.totals.refused, 5);
            assert_eq!(run.totals.sent_bytes, run.totals.received_bytes);
        }
        verdict
    }

    #[tokio::test]
    async fn live() {
        assert_eq!(local(None).await, Ok(()))
    }
    #[tokio::test]
    async fn wrong() {
        assert_eq!(local(Some("wrong")).await, Err("isolation"))
    }
    #[tokio::test]
    async fn lost() {
        assert_eq!(local(Some("loss")).await, Err("loss"))
    }
    #[tokio::test]
    async fn slow() {
        assert_eq!(local(Some("slow")).await, Err("slow"))
    }

    #[tokio::test]
    async fn cold_renewal() {
        assert_eq!(local(Some("cold")).await, Ok(()))
    }
    #[tokio::test]
    async fn duplicate() {
        assert_eq!(local(Some("duplicate")).await, Err("isolation"))
    }
    #[tokio::test]
    async fn corrupt() {
        assert_eq!(local(Some("corrupt")).await, Err("corruption"))
    }
}
