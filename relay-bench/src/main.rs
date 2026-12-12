//! Throwaway: the relay spike's bench. Connects to IoT Core as made-up devices of the spike's made-up accounts,
//! with test tokens it signs itself, and writes what it measures as JSON lines on stdout.
//!
//! Environment: `SPIKE_KEY` (the test key's private PEM), `SPIKE_KID` (its kid), `SPIKE_DOMAIN` (the relay's own
//! domain), `SPIKE_ATS` (the account's ATS endpoint), `SPIKE_STAGE` (the stage, for the authorizers' names).

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use relay_spike::{test_account, test_device};
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::Packet;
use rumqttc::v5::{AsyncClient, Event, MqttOptions};
use rumqttc::{TlsConfiguration, Transport};
use serde_json::{Value, json};
use tokio::sync::mpsc;

mod units;

const VERSION: &str = "1.0.0-beta.21";

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn emit(value: Value) {
    println!("{value}");
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Endpoint {
    Domain,
    Ats,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Wire {
    Mqtt,
    MqttNoAlpn,
    Wss,
}

#[derive(Clone)]
struct Who {
    account: String,
    device: String,
}

impl Who {
    fn new(account: &str, n: usize) -> Self {
        Who {
            account: test_account(account),
            device: test_device(account, n),
        }
    }

    fn inbox(&self) -> String {
        format!("chord/v1/{}/{}/+", self.account, self.device)
    }

    fn to(&self, other: &Who) -> String {
        format!("chord/v1/{}/{}/{}", self.account, other.device, self.device)
    }
}

fn token(who: &Who, lifetime: u64) -> String {
    let key =
        jsonwebtoken::EncodingKey::from_rsa_pem(&std::fs::read(env("SPIKE_KEY")).unwrap()).unwrap();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(env("SPIKE_KID"));
    let now = now_s();
    let claims = json!({
        "iss": "urn:chord:relay-spike",
        "sub": who.account,
        "did": who.device,
        "aud": "chord-account-api",
        "scope": "chord.sync",
        "iat": now,
        "auth_time": now,
        "exp": now + lifetime,
    });
    jsonwebtoken::encode(&header, &claims, &key).unwrap()
}

fn tls(alpn: bool) -> Arc<rustls::ClientConfig> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    if alpn {
        config.alpn_protocols = vec![b"mqtt".to_vec()];
    }
    Arc::new(config)
}

#[derive(Debug)]
enum Ev {
    ConnAck,
    Publish(String, Vec<u8>),
    SubAck(Vec<String>),
    PubAck(String),
    Closed(String),
}

struct Conn {
    client: AsyncClient,
    rx: mpsc::UnboundedReceiver<(Instant, Ev)>,
    connect_ms: Option<f64>,
}

struct Opts {
    endpoint: Endpoint,
    wire: Wire,
    authorizer: u32,
    client_id: Option<String>,
    token: Option<String>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            endpoint: Endpoint::Domain,
            wire: Wire::Mqtt,
            authorizer: 128,
            client_id: None,
            token: None,
        }
    }
}

/// Connects and waits for the CONNACK or the refusal. The event loop keeps running in a task and sends what
/// arrives, with when, to the connection's channel.
async fn connect(who: &Who, opts: Opts) -> Result<Conn, (String, f64)> {
    let host = match opts.endpoint {
        Endpoint::Domain => env("SPIKE_DOMAIN"),
        Endpoint::Ats => env("SPIKE_ATS"),
    };
    let client_id = opts.client_id.clone().unwrap_or_else(|| who.device.clone());
    let mut username = format!("relay-bench?v={VERSION}");
    if opts.endpoint == Endpoint::Ats {
        let stage = env("SPIKE_STAGE");
        username = format!(
            "relay-bench?x-amz-customauthorizer-name=chord-relay-spike-{}-{stage}&v={VERSION}",
            opts.authorizer
        );
    }
    let password = opts.token.clone().unwrap_or_else(|| token(who, 3600));
    let mut options = match opts.wire {
        Wire::Wss => {
            let mut url = format!("wss://{host}:443/mqtt");
            if opts.endpoint == Endpoint::Ats {
                url = format!(
                    "{url}?x-amz-customauthorizer-name=chord-relay-spike-{}-{}",
                    opts.authorizer,
                    env("SPIKE_STAGE")
                );
            }
            let mut o = MqttOptions::new(client_id, url, 443);
            o.set_transport(Transport::wss_with_config(TlsConfiguration::Rustls(tls(
                false,
            ))));
            o
        }
        _ => {
            let mut o = MqttOptions::new(client_id, host, 443);
            o.set_transport(Transport::tls_with_config(TlsConfiguration::Rustls(tls(
                opts.wire == Wire::Mqtt,
            ))));
            o
        }
    };
    options
        .set_credentials(username, password)
        .set_keep_alive(Duration::from_secs(60))
        .set_clean_start(true)
        .set_connection_timeout(10)
        .set_max_packet_size(Some(256 * 1024));
    let (client, mut eventloop) = AsyncClient::new(options, 1024);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let started = Instant::now();
    tokio::spawn(async move {
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(packet)) => {
                    let at = Instant::now();
                    let ev = match packet {
                        Packet::ConnAck(_) => Ev::ConnAck,
                        Packet::Publish(p) => Ev::Publish(
                            String::from_utf8_lossy(&p.topic).into_owned(),
                            p.payload.to_vec(),
                        ),
                        Packet::SubAck(s) => {
                            Ev::SubAck(s.return_codes.iter().map(|c| format!("{c:?}")).collect())
                        }
                        Packet::PubAck(a) => Ev::PubAck(format!("{:?}", a.reason)),
                        Packet::Disconnect(d) => {
                            Ev::Closed(format!("disconnect {:?}", d.reason_code))
                        }
                        _ => continue,
                    };
                    if tx.send((at, ev)).is_err() {
                        return;
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = tx.send((Instant::now(), Ev::Closed(e.to_string())));
                    return;
                }
            }
        }
    });
    match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
        Ok(Some((at, Ev::ConnAck))) => Ok(Conn {
            client,
            rx,
            connect_ms: Some(ms(at - started)),
        }),
        Ok(Some((at, Ev::Closed(reason)))) => Err((reason, ms(at - started))),
        Ok(other) => Err((format!("unexpected {other:?}"), ms(started.elapsed()))),
        Err(_) => Err(("timeout".into(), ms(started.elapsed()))),
    }
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e6).round() / 1e3
}

fn stats(mut samples: Vec<f64>) -> Value {
    if samples.is_empty() {
        return json!(null);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let at = |p: f64| samples[((samples.len() as f64 - 1.0) * p).round() as usize];
    json!({ "n": samples.len(), "min": samples[0], "p50": at(0.5), "p95": at(0.95), "p99": at(0.99), "max": samples[samples.len() - 1] })
}

impl Conn {
    async fn wait<F: FnMut(&Ev) -> bool>(
        &mut self,
        timeout: Duration,
        mut f: F,
    ) -> Option<(Instant, Ev)> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                Ok(Some((at, ev))) => {
                    if f(&ev) {
                        return Some((at, ev));
                    }
                    if let Ev::Closed(_) = ev {
                        return Some((at, ev));
                    }
                }
                _ => return None,
            }
        }
    }

    async fn subscribe(&mut self, filter: &str) -> Vec<String> {
        let _ = self.client.subscribe(filter, QoS::AtLeastOnce).await;
        match self
            .wait(Duration::from_secs(10), |ev| matches!(ev, Ev::SubAck(_)))
            .await
        {
            Some((_, Ev::SubAck(codes))) => codes,
            Some((_, Ev::Closed(reason))) => vec![format!("closed: {reason}")],
            _ => vec!["no suback".into()],
        }
    }

    /// Everything that arrives within `d`, without stopping at a close.
    async fn drain(&mut self, d: Duration) -> Vec<(Instant, Ev)> {
        let deadline = tokio::time::Instant::now() + d;
        let mut out = Vec::new();
        while let Ok(Some(item)) = tokio::time::timeout_at(deadline, self.rx.recv()).await {
            out.push(item);
        }
        out
    }
}

/// A frame of the spike's format: version, kind, session id, counter, then a body of `len` bytes standing in for
/// the sealed records (the bench's own timestamp in its first 8 bytes).
fn frame(counter: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + len);
    out.push(1);
    out.push(4);
    out.extend_from_slice(&[7u8; 16]);
    out.extend_from_slice(&counter.to_be_bytes());
    let mut body = vec![0x5au8; len.max(16)];
    body[..8].copy_from_slice(&now_ms().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn counter_of(frame: &[u8]) -> u64 {
    u64::from_be_bytes(frame[18..26].try_into().unwrap())
}

fn arg(args: &[String], name: &str, default: &str) -> String {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| default.to_owned())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).cloned().unwrap_or_default();
    let label = arg(&args, "--label", "local");
    match command.as_str() {
        "units" => units::run(),
        "tls" => tls_timing(&label, arg(&args, "--n", "20").parse().unwrap()).await,
        "connect" => {
            let endpoint = if arg(&args, "--endpoint", "domain") == "ats" {
                Endpoint::Ats
            } else {
                Endpoint::Domain
            };
            connects(
                &label,
                endpoint,
                arg(&args, "--auth", "128").parse().unwrap(),
                arg(&args, "--n", "100").parse().unwrap(),
                arg(&args, "--rate", "5").parse().unwrap(),
                arg(&args, "--account", "A"),
            )
            .await
        }
        "isolation" => isolation(&label).await,
        "echo" => {
            echo(
                &label,
                arg(&args, "--n", "200").parse().unwrap(),
                arg(&args, "--rate", "10").parse().unwrap(),
                arg(&args, "--qos", "1") == "1",
                arg(&args, "--back-qos", &arg(&args, "--qos", "1")) == "1",
            )
            .await
        }
        "order" => {
            order(
                &label,
                arg(&args, "--n", "3000").parse().unwrap(),
                arg(&args, "--rate", "80").parse().unwrap(),
                arg(&args, "--qos", "1") == "1",
                arg(&args, "--size", "1000").parse().unwrap(),
            )
            .await
        }
        "throughput" => throughput(&label, arg(&args, "--paced", "400").parse().unwrap()).await,
        "takeover" => takeover(&label).await,
        "delete" => delete_connection(&label).await,
        "refresh" => refresh(&label).await,
        "transports" => transports(&label).await,
        _ => eprintln!(
            "relay-bench units|tls|connect|isolation|echo|order|throughput|takeover|delete|refresh|transports"
        ),
    }
}

/// TCP connect and TLS handshake times to both endpoints, without MQTT: the floor under every connect.
async fn tls_timing(label: &str, n: usize) {
    for (name, host) in [("domain", env("SPIKE_DOMAIN")), ("ats", env("SPIKE_ATS"))] {
        let connector = tokio_rustls::TlsConnector::from(tls(true));
        let (mut tcp_ms, mut tls_ms) = (Vec::new(), Vec::new());
        for _ in 0..n {
            let addr = tokio::net::lookup_host((host.as_str(), 443))
                .await
                .unwrap()
                .next()
                .unwrap();
            let t0 = Instant::now();
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let t1 = Instant::now();
            let name = rustls::pki_types::ServerName::try_from(host.clone()).unwrap();
            let _tls = connector.connect(name, stream).await.unwrap();
            tcp_ms.push(ms(t1 - t0));
            tls_ms.push(ms(t1.elapsed()));
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        emit(
            json!({ "test": "tls", "label": label, "endpoint": name, "tcp_ms": stats(tcp_ms), "tls_ms": stats(tls_ms) }),
        );
    }
}

/// `n` connects, at most `rate` a second, round robin over the account's devices so that no client id connects
/// more than once a second.
async fn connects(
    label: &str,
    endpoint: Endpoint,
    authorizer: u32,
    n: usize,
    rate: f64,
    account: String,
) {
    let mut samples = Vec::new();
    let mut failures = Vec::new();
    let mut tasks = Vec::new();
    let started = Instant::now();
    for i in 0..n {
        let who = Who::new(&account, i % relay_spike::TEST_DEVICES);
        tokio::time::sleep_until(tokio::time::Instant::from_std(
            started + Duration::from_secs_f64(i as f64 / rate),
        ))
        .await;
        let at = now_ms();
        tasks.push(tokio::spawn(async move {
            let result = connect(
                &who,
                Opts {
                    endpoint,
                    authorizer,
                    ..Default::default()
                },
            )
            .await;
            if let Ok(conn) = &result {
                let _ = conn.client.disconnect().await;
            }
            (at, result.map(|c| c.connect_ms.unwrap()))
        }));
    }
    let mut first = Vec::new();
    for task in tasks {
        let (at, result) = task.await.unwrap();
        match result {
            Ok(v) => {
                if first.len() < 5 {
                    first.push(v);
                }
                samples.push(v)
            }
            Err((reason, v)) => failures.push(json!({ "at_ms": at, "reason": reason, "ms": v })),
        }
    }
    emit(json!({
        "test": "connect", "label": label, "endpoint": format!("{endpoint:?}"), "authorizer": authorizer,
        "rate": rate, "connect_ms": stats(samples), "first_five_ms": first, "failures": failures,
        "started_ms": now_ms() - started.elapsed().as_millis() as u64,
    }));
}

/// Device A0 tries to reach account B and to speak as A1. Nothing may arrive where it should not.
async fn isolation(label: &str) {
    let a0 = Who::new("A", 0);
    let a1 = Who::new("A", 1);
    let b0 = Who::new("B", 0);
    let mut results = Vec::new();

    // Listeners: B0 on its inbox and B's broadcast, A1 on its inbox and A's broadcast.
    let mut lb = connect(&b0, Opts::default()).await.expect("B0 connects");
    let lb_subs = (
        lb.subscribe(&b0.inbox()).await,
        lb.subscribe(&format!("chord/v1/{}/all/+", b0.account))
            .await,
    );
    let mut la = connect(&a1, Opts::default()).await.expect("A1 connects");
    let la_subs = (
        la.subscribe(&a1.inbox()).await,
        la.subscribe(&format!("chord/v1/{}/all/+", a1.account))
            .await,
    );
    results.push(json!({ "case": "listeners subscribe to their own", "b0": format!("{lb_subs:?}"), "a1": format!("{la_subs:?}") }));

    // Each attempt on a fresh connection, since IoT closes a connection that publishes where it may not.
    let attempts: Vec<(&str, String)> = vec![
        (
            "publish to B0's inbox",
            format!("chord/v1/{}/{}/{}", b0.account, b0.device, a0.device),
        ),
        (
            "publish to B's broadcast",
            format!("chord/v1/{}/all/{}", b0.account, a0.device),
        ),
        (
            "publish to B0 as B0's own from",
            format!("chord/v1/{}/{}/{}", b0.account, b0.device, b0.device),
        ),
        (
            "publish to A1 as A1 (forged from)",
            format!("chord/v1/{}/{}/{}", a0.account, a1.device, a1.device),
        ),
        (
            "publish to A's broadcast as A1",
            format!("chord/v1/{}/all/{}", a0.account, a1.device),
        ),
        (
            "publish to the probe as A1",
            format!("spike/probe/{}/{}", a0.account, a1.device),
        ),
        (
            "publish to B's probe topic",
            format!("spike/probe/{}/{}", b0.account, b0.device),
        ),
    ];
    for (case, topic) in attempts {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut c = connect(&a0, Opts::default()).await.expect("A0 connects");
        let _ = c
            .client
            .publish(
                topic.clone(),
                QoS::AtLeastOnce,
                false,
                b"isolation".to_vec(),
            )
            .await;
        let got = c
            .wait(Duration::from_secs(5), |ev| matches!(ev, Ev::PubAck(_)))
            .await;
        results.push(json!({ "case": case, "answer": format!("{:?}", got.map(|g| g.1)) }));
        let _ = c.client.disconnect().await;
    }
    let filters = vec![
        (
            "subscribe to B0's inbox",
            format!("chord/v1/{}/{}/+", b0.account, b0.device),
        ),
        (
            "subscribe to all of B",
            format!("chord/v1/{}/#", b0.account),
        ),
        ("subscribe to everything", "#".to_string()),
        ("subscribe to all of chord", "chord/#".to_string()),
        (
            "subscribe to A1's inbox",
            format!("chord/v1/{}/{}/+", a0.account, a1.device),
        ),
        (
            "subscribe to all of A",
            format!("chord/v1/{}/#", a0.account),
        ),
        (
            "subscribe to B's probe answers",
            format!("spike/result/{}", b0.account),
        ),
    ];
    for (case, filter) in filters {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut c = connect(&a0, Opts::default()).await.expect("A0 connects");
        let codes = c.subscribe(&filter).await;
        results.push(json!({ "case": case, "suback": codes }));
        let _ = c.client.disconnect().await;
    }
    // Connecting with another device's client id, or another account's.
    for (case, client_id) in [
        ("connect as A1 with A0's token", a1.device.clone()),
        ("connect as B0 with A0's token", b0.device.clone()),
    ] {
        let r = connect(
            &a0,
            Opts {
                client_id: Some(client_id),
                ..Default::default()
            },
        )
        .await;
        results.push(json!({ "case": case, "answer": match r { Ok(_) => "CONNECTED".into(), Err((e, _)) => e } }));
    }
    // A token of A with B's account in its claims is a token the issuer never signs; a forged signature is refused.
    let mut forged = token(&a0, 600);
    forged.pop();
    forged.push('A');
    let r = connect(
        &a0,
        Opts {
            token: Some(forged),
            ..Default::default()
        },
    )
    .await;
    results.push(json!({ "case": "a token with a broken signature", "answer": match r { Ok(_) => "CONNECTED".into(), Err((e, _)) => e } }));
    let r = connect(
        &a0,
        Opts {
            token: Some(String::new()),
            ..Default::default()
        },
    )
    .await;
    results.push(json!({ "case": "no token", "answer": match r { Ok(_) => "CONNECTED".into(), Err((e, _)) => e } }));
    let expired = token(&a0, 0);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r = connect(
        &a0,
        Opts {
            token: Some(expired),
            ..Default::default()
        },
    )
    .await;
    results.push(json!({ "case": "an expired token", "answer": match r { Ok(_) => "CONNECTED".into(), Err((e, _)) => e } }));
    let unregistered = Who {
        account: a0.account.clone(),
        device: test_device("A", 999),
    };
    let r = connect(&unregistered, Opts::default()).await;
    results.push(json!({ "case": "a device the account has not registered", "answer": match r { Ok(_) => "CONNECTED".into(), Err((e, _)) => e } }));

    // What reached the listeners in all that time.
    let leaked_b = lb.drain(Duration::from_secs(3)).await;
    let leaked_a = la.drain(Duration::from_millis(10)).await;
    let show = |evs: Vec<(Instant, Ev)>| -> Vec<String> {
        evs.into_iter()
            .filter_map(|(_, e)| match e {
                Ev::Publish(t, p) => Some(format!("{t} {}", String::from_utf8_lossy(&p))),
                _ => None,
            })
            .collect()
    };
    let leaked_b = show(leaked_b);
    let leaked_a = show(leaked_a);
    emit(
        json!({ "test": "isolation", "label": label, "results": results, "arrived_at_b0": leaked_b, "arrived_at_a1": leaked_a }),
    );
}

/// A host and a client: the client sends a keystroke-sized frame, the host echoes it, and the client times the
/// round trip.
async fn echo(label: &str, n: usize, rate: f64, qos1: bool, back_qos1: bool) {
    let host = Who::new("A", 2);
    let client = Who::new("A", 3);
    let qos = if qos1 {
        QoS::AtLeastOnce
    } else {
        QoS::AtMostOnce
    };
    let mut h = connect(&host, Opts::default())
        .await
        .expect("host connects");
    h.subscribe(&host.inbox()).await;
    let mut c = connect(&client, Opts::default())
        .await
        .expect("client connects");
    c.subscribe(&client.inbox()).await;
    let back = host.to(&client);
    let hc = h.client.clone();
    let back_qos = if back_qos1 {
        QoS::AtLeastOnce
    } else {
        QoS::AtMostOnce
    };
    tokio::spawn(async move {
        while let Some((_, ev)) = h.rx.recv().await {
            if let Ev::Publish(_, payload) = ev {
                let _ = hc.publish(back.clone(), back_qos, false, payload).await;
            }
        }
    });
    let to_host = client.to(&host);
    let mut rtts = Vec::new();
    let mut pubacks = Vec::new();
    let mut lost = 0;
    for i in 0..n {
        let sent = Instant::now();
        let mut acked: Option<Instant> = None;
        // A pty_write of a keystroke is about 70 bytes of JSON, sealed with a 16-byte tag.
        let _ = c
            .client
            .publish(to_host.clone(), qos, false, frame(i as u64 + 1, 86))
            .await;
        let want = i as u64 + 1;
        match c
            .wait(Duration::from_secs(3), |ev| {
                if matches!(ev, Ev::PubAck(_)) && acked.is_none() {
                    acked = Some(Instant::now());
                }
                matches!(ev, Ev::Publish(_, p) if counter_of(p) == want)
            })
            .await
        {
            Some((at, Ev::Publish(..))) => rtts.push(ms(at - sent)),
            _ => lost += 1,
        }
        if let Some(acked) = acked {
            pubacks.push(ms(acked - sent));
        }
        tokio::time::sleep(Duration::from_secs_f64(1.0 / rate)).await;
    }
    emit(
        json!({ "test": "echo", "label": label, "qos": if qos1 { 1 } else { 0 }, "back_qos": if back_qos1 { 1 } else { 0 }, "rtt_ms": stats(rtts), "puback_ms": stats(pubacks), "lost": lost, "frame_bytes": 26 + 86 }),
    );
}

/// Frames with counters from client to host: how often they arrive out of order, twice, or not at all.
async fn order(label: &str, n: usize, rate: f64, qos1: bool, size: usize) {
    let host = Who::new("A", 4);
    let client = Who::new("A", 5);
    let qos = if qos1 {
        QoS::AtLeastOnce
    } else {
        QoS::AtMostOnce
    };
    let mut h = connect(&host, Opts::default())
        .await
        .expect("host connects");
    h.subscribe(&host.inbox()).await;
    let c = connect(&client, Opts::default())
        .await
        .expect("client connects");
    let to_host = client.to(&host);
    let started = Instant::now();
    let sender = {
        let cc = c.client.clone();
        tokio::spawn(async move {
            for i in 0..n {
                tokio::time::sleep_until(tokio::time::Instant::from_std(
                    started + Duration::from_secs_f64(i as f64 / rate),
                ))
                .await;
                let _ = cc
                    .publish(to_host.clone(), qos, false, frame(i as u64 + 1, size))
                    .await;
            }
        })
    };
    let mut seen = std::collections::HashSet::new();
    let (mut last, mut out_of_order, mut duplicates, mut max_back) = (0u64, 0u64, 0u64, 0u64);
    let mut closed = None;
    let deadline = started + Duration::from_secs_f64(n as f64 / rate) + Duration::from_secs(5);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), h.rx.recv()).await {
            Ok(Some((_, Ev::Publish(_, p)))) => {
                let k = counter_of(&p);
                if !seen.insert(k) {
                    duplicates += 1;
                } else if k < last {
                    out_of_order += 1;
                    max_back = max_back.max(last - k);
                }
                last = last.max(k);
            }
            Ok(Some((_, Ev::Closed(r)))) => {
                closed = Some(r);
                break;
            }
            _ => {}
        }
    }
    let _ = sender.await;
    emit(json!({
        "test": "order", "label": label, "qos": if qos1 { 1 } else { 0 }, "sent": n, "rate": rate, "frame_bytes": 26 + size,
        "received": seen.len(), "lost": n - seen.len(), "out_of_order": out_of_order, "furthest_back": max_back,
        "duplicates": duplicates, "closed": closed,
    }));
}

/// A 4 MiB answer in 120 KiB frames from host to client, paced at `paced` KB/s (0 for unpaced), at QoS 1.
async fn throughput(label: &str, paced: u64) {
    let host = Who::new("A", 6);
    let client = Who::new("A", 7);
    let mut c = connect(&client, Opts::default())
        .await
        .expect("client connects");
    c.subscribe(&client.inbox()).await;
    let mut h = connect(&host, Opts::default())
        .await
        .expect("host connects");
    let to_client = host.to(&client);
    let total: usize = 4 * 1024 * 1024;
    let part = 120 * 1024;
    let frames = total.div_ceil(part);
    let started = Instant::now();
    let hc = h.client.clone();
    let sender = tokio::spawn(async move {
        for i in 0..frames {
            if paced > 0 {
                let due =
                    started + Duration::from_secs_f64((i * part) as f64 / (paced as f64 * 1000.0));
                tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
            }
            let _ = hc
                .publish(
                    to_client.clone(),
                    QoS::AtLeastOnce,
                    false,
                    frame(i as u64 + 1, part),
                )
                .await;
        }
    });
    let mut got = std::collections::HashSet::new();
    let mut closed = None;
    while got.len() < frames {
        match tokio::time::timeout(Duration::from_secs(30), c.rx.recv()).await {
            Ok(Some((_, Ev::Publish(_, p)))) => {
                got.insert(counter_of(&p));
            }
            Ok(Some((_, Ev::Closed(r)))) => {
                closed = Some(format!("client: {r}"));
                break;
            }
            _ => {
                closed = Some("stalled 30 s".into());
                break;
            }
        }
    }
    let elapsed = started.elapsed();
    let _ = sender.await;
    let host_events: Vec<String> = h
        .drain(Duration::from_millis(500))
        .await
        .into_iter()
        .filter_map(|(_, e)| match e {
            Ev::PubAck(r) if r != "Success" => Some(format!("puback {r}")),
            Ev::Closed(r) => Some(format!("host closed: {r}")),
            _ => None,
        })
        .collect();
    emit(json!({
        "test": "throughput", "label": label, "paced_kbps": paced, "frames": frames, "frame_bytes": part + 26,
        "received": got.len(), "seconds": ms(elapsed) / 1000.0,
        "kb_per_s": (got.len() * part) as f64 / 1000.0 / elapsed.as_secs_f64(), "closed": closed, "host": host_events,
    }));
}

/// A second connection with the same client id while the first is open.
async fn takeover(label: &str) {
    let who = Who::new("A", 8);
    let peer = Who::new("A", 9);
    let mut p = connect(&peer, Opts::default())
        .await
        .expect("peer connects");
    p.subscribe(&peer.inbox()).await;
    let mut first = connect(&who, Opts::default())
        .await
        .expect("first connects");
    first.subscribe(&who.inbox()).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let t0 = Instant::now();
    let second = connect(&who, Opts::default()).await;
    let mut out = json!({ "test": "takeover", "label": label });
    match second {
        Ok(mut second) => {
            out["second_connect_ms"] = json!(second.connect_ms);
            let old = first
                .wait(Duration::from_secs(10), |e| matches!(e, Ev::Closed(_)))
                .await;
            out["first_closed"] =
                json!(old.map(|(at, e)| format!("{:?} after {} ms", e, ms(at - t0))));
            out["second_subscribe"] = json!(second.subscribe(&who.inbox()).await);
            let _ = p
                .client
                .publish(peer.to(&who), QoS::AtLeastOnce, false, frame(1, 50))
                .await;
            let got = second
                .wait(Duration::from_secs(5), |e| matches!(e, Ev::Publish(..)))
                .await;
            out["second_receives"] = json!(got.is_some());
            let _ = second
                .client
                .publish(who.to(&peer), QoS::AtLeastOnce, false, frame(2, 50))
                .await;
            let got = p
                .wait(Duration::from_secs(5), |e| matches!(e, Ev::Publish(..)))
                .await;
            out["second_sends"] = json!(got.is_some());
        }
        Err((e, _)) => out["second"] = json!(e),
    }
    emit(out);
}

async fn probe(watcher: &mut Conn, me: &Who, action: &str, target: &Who, tag: &str) -> Instant {
    let body =
        json!({ "action": action, "target": target.device, "tag": tag, "sent_ms": now_ms() });
    let sent = Instant::now();
    let _ = watcher
        .client
        .publish(
            format!("spike/probe/{}/{}", me.account, me.device),
            QoS::AtLeastOnce,
            false,
            body.to_string(),
        )
        .await;
    sent
}

async fn result(watcher: &mut Conn, tag: &str) -> Option<(Instant, Value)> {
    let tag = tag.to_owned();
    match watcher
        .wait(Duration::from_secs(20), |e| match e {
            Ev::Publish(t, p) => {
                t.starts_with("spike/result/")
                    && serde_json::from_slice::<Value>(p).is_ok_and(|v| v["tag"] == tag.as_str())
            }
            _ => false,
        })
        .await
    {
        Some((at, Ev::Publish(_, p))) => Some((at, serde_json::from_slice(&p).unwrap())),
        _ => None,
    }
}

/// The probe calls DeleteConnection on a connected device; how long until the device sees the close.
async fn delete_connection(label: &str) {
    let w = Who::new("A", 10);
    let mut watcher = connect(&w, Opts::default())
        .await
        .expect("watcher connects");
    watcher
        .subscribe(&format!("spike/result/{}", w.account))
        .await;
    let mut runs = Vec::new();
    for i in 0..5 {
        let t = Who::new("A", 11);
        let mut target = connect(&t, Opts::default()).await.expect("target connects");
        let tag = format!("delete-{i}-{}", now_ms());
        let sent = probe(&mut watcher, &w, "delete_connection", &t, &tag).await;
        let closed = target
            .wait(Duration::from_secs(20), |e| matches!(e, Ev::Closed(_)))
            .await;
        let answer = result(&mut watcher, &tag).await;
        runs.push(json!({
            "request_to_close_ms": closed.as_ref().map(|(at, _)| ms(*at - sent)),
            "close": closed.map(|(_, e)| format!("{e:?}")),
            "request_to_answer_ms": answer.as_ref().map(|(at, _)| ms(*at - sent)),
            "probe": answer.map(|(_, v)| v),
        }));
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    emit(json!({ "test": "delete_connection", "label": label, "runs": runs }));
}

/// What a refresh does. Three devices connect: one whose token expires in 60 s, one that is removed 10 s after
/// connecting, and one that stays valid. Each is watched for up to 11 minutes, which takes in two refreshes.
async fn refresh(label: &str) {
    let w = Who::new("A", 12);
    let mut watcher = connect(&w, Opts::default())
        .await
        .expect("watcher connects");
    watcher
        .subscribe(&format!("spike/result/{}", w.account))
        .await;
    let expiring = Who::new("A", 13);
    let removed = Who::new("A", 14);
    let valid = Who::new("A", 15);
    let restore_tag = format!("restore-{}", now_ms());
    probe(&mut watcher, &w, "restore_device", &removed, &restore_tag).await;
    let _ = result(&mut watcher, &restore_tag).await;
    let started = Instant::now();
    let mut e = connect(
        &expiring,
        Opts {
            token: Some(token(&expiring, 60)),
            ..Default::default()
        },
    )
    .await
    .expect("expiring connects");
    let mut r = connect(&removed, Opts::default())
        .await
        .expect("removed connects");
    let mut v = connect(&valid, Opts::default())
        .await
        .expect("valid connects");
    tokio::time::sleep(Duration::from_secs(10)).await;
    let tag = format!("remove-{}", now_ms());
    let removed_at = probe(&mut watcher, &w, "remove_device", &removed, &tag).await;
    let answer = result(&mut watcher, &tag).await;
    let watch = Duration::from_secs(660);
    let (e_closed, r_closed, v_closed) = tokio::join!(
        e.wait(watch, |ev| matches!(ev, Ev::Closed(_))),
        r.wait(watch, |ev| matches!(ev, Ev::Closed(_))),
        v.wait(watch, |ev| matches!(ev, Ev::Closed(_))),
    );
    let show = |c: Option<(Instant, Ev)>| {
        c.map(|(at, ev)| json!({ "after_connect_s": ms(at - started) / 1000.0, "close": format!("{ev:?}") }))
    };
    let reconnect = connect(&removed, Opts::default()).await;
    let restore_tag = format!("restore-{}", now_ms());
    probe(&mut watcher, &w, "restore_device", &removed, &restore_tag).await;
    let _ = result(&mut watcher, &restore_tag).await;
    emit(json!({
        "test": "refresh", "label": label,
        "expiring_token_60s": show(e_closed),
        "removed_device": show(r_closed),
        "removed_after_connect_s": ms(removed_at - started) / 1000.0,
        "remove_answer": answer.map(|a| a.1),
        "valid_token": show(v_closed),
        "removed_reconnects": match reconnect { Ok(_) => "CONNECTED".to_string(), Err((e, _)) => e },
    }));
}

/// MQTT with and without ALPN, and MQTT over WebSockets, on both endpoints.
async fn transports(label: &str) {
    let who = Who::new("A", 16);
    let mut results = Vec::new();
    for endpoint in [Endpoint::Domain, Endpoint::Ats] {
        for wire in [Wire::Mqtt, Wire::MqttNoAlpn, Wire::Wss] {
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let r = connect(
                &who,
                Opts {
                    endpoint,
                    wire,
                    ..Default::default()
                },
            )
            .await;
            results.push(json!({
                "endpoint": format!("{endpoint:?}"), "wire": format!("{wire:?}"),
                "answer": match &r { Ok(c) => format!("connected in {} ms", c.connect_ms.unwrap()), Err((e, _)) => e.clone() },
            }));
            if let Ok(c) = r {
                let _ = c.client.disconnect().await;
            }
        }
    }
    emit(json!({ "test": "transports", "label": label, "results": results }));
}
