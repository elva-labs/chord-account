use chord_account_wire::*;
use relay::{check::*, packet, server::Server};
use rumqttc::{
    AsyncClient, Event, LastWill, MqttOptions, Packet, PublishOptions, QoS, TlsConfiguration,
    Transport,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{self, ClientConfig, RootCertStore, pki_types::PrivatePkcs8KeyDer},
};
const A: Id = Fixed([1; 16]);
const D: Id = Fixed([2; 16]);
const SECRET: &str = "01234567890123456789012345678901";

struct Fake;
impl Check for Fake {
    async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
        if r.password == "slow" {
            tokio::time::sleep(Duration::from_millis(5500)).await;
        }
        (r.password != "offline").then_some(Admission {
            revision: 1,
            grant: (r.password == "valid").then_some(Identity {
                account: A,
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
struct Lab {
    port: u16,
    command_port: u16,
    roots: RootCertStore,
}
impl Lab {
    async fn new() -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
        let server = Server::new(
            Fake,
            "localhost".into(),
            vec![SECRET.into()],
            vec![cert.cert.der().clone()],
            key,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let commands = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let command_port = commands.local_addr().unwrap().port();
        tokio::spawn(server.serve(listener, commands));
        Self {
            port,
            roots,
            command_port,
        }
    }
    fn config(&self, raw: bool) -> Arc<ClientConfig> {
        let mut c = ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(self.roots.clone())
        .with_no_client_auth();
        if raw {
            c.alpn_protocols.push(b"mqtt".to_vec())
        }
        Arc::new(c)
    }
    async fn tls(&self, raw: bool) -> TlsStream<TcpStream> {
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        TlsConnector::from(self.config(raw))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }
    async fn command(&self, secret: &str, body: &str) -> String {
        let tcp = TcpStream::connect(("127.0.0.1", self.command_port))
            .await
            .unwrap();
        let mut io = TlsConnector::from(self.config(false))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        io.write_all(format!("POST /command HTTP/1.1\r\nHost: localhost\r\nX-Relay-Secret: {secret}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        let mut response = String::new();
        io.read_to_string(&mut response).await.unwrap();
        response
    }
}

fn frame(kind: FrameKind) -> Vec<u8> {
    FrameHeader {
        kind,
        session: NO_SESSION,
        counter: 42,
    }
    .to_bytes()
    .to_vec()
}
fn topic(d: Id) -> String {
    Topic::All {
        account: A,
        from: d,
    }
    .to_string()
}

#[tokio::test]
async fn mqtt_client_on_both_carriers() {
    let lab = Lab::new().await;
    for (raw, d) in [(true, D), (false, A)] {
        let tls = TlsConfiguration::Rustls(lab.config(raw));
        let mut options = if raw {
            let mut o = MqttOptions::new(d.to_string(), ("localhost", lab.port));
            o.set_transport(Transport::tls_with_config(tls));
            o
        } else {
            MqttOptions::websocket_with_tls_config(
                d.to_string(),
                format!("wss://localhost:{}/mqtt", lab.port),
                tls,
            )
            .unwrap()
        };
        options
            .set_clean_start(true)
            .set_keep_alive(60)
            .set_session_expiry_interval(Some(0))
            .set_max_packet_size(Some(245760))
            .set_credentials("?v=1.0.0", "valid")
            .set_last_will(LastWill::new(
                topic(d),
                frame(FrameKind::Gone),
                QoS::AtLeastOnce,
                false,
                None,
            ));
        let (client, mut events) = AsyncClient::builder(options).capacity(10).build();
        let q = QoS::AtLeastOnce;
        for f in [device_filter(&A, &d), all_filter(&A), device_filter(&A, &d)] {
            client.subscribe(f, q).await.unwrap();
        }
        timeout(Duration::from_secs(5), async {
            let (mut subs, mut ack, mut echo) = (0, false, false);
            while subs < 3 || !ack || !echo {
                match events.poll().await.unwrap() {
                    Event::Incoming(Packet::SubAck(s)) => {
                        assert_eq!(
                            s.return_codes,
                            vec![rumqttc::SubscribeReasonCode::Success(q)]
                        );
                        subs += 1;
                        if subs == 3 {
                            client
                                .publish(topic(d), frame(FrameKind::Here), PublishOptions::new(q))
                                .await
                                .unwrap();
                        }
                    }
                    Event::Incoming(Packet::PubAck(s)) => {
                        assert_eq!(s.reason, rumqttc::PubAckReason::Success);
                        ack = true
                    }
                    Event::Incoming(Packet::Publish(p)) => {
                        assert_eq!(p.payload.as_ref(), frame(FrameKind::Here));
                        echo = true
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap()
    }
}

fn field(b: &[u8]) -> Vec<u8> {
    let mut out = (b.len() as u16).to_be_bytes().to_vec();
    out.extend(b);
    out
}
fn connect(d: Id, token: &str) -> Vec<u8> {
    let body = [
        b"\x00\x04MQTT\x05\xce\0\x3c\x0a\x11\0\0\0\0\x27\0\x03\xc0\0".to_vec(),
        field(d.to_string().as_bytes()),
        vec![0],
        field(topic(d).as_bytes()),
        field(&frame(FrameKind::Gone)),
        field(b"?v=1.0.0"),
        field(token.as_bytes()),
    ]
    .concat();
    assert!((128..256).contains(&body.len()));
    [vec![16, body.len() as u8 | 128, 1], body].concat()
}
async fn expect(io: &mut TlsStream<TcpStream>, bytes: &[u8]) {
    let mut b = vec![0; bytes.len()];
    timeout(Duration::from_secs(5), io.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b, bytes)
}
async fn open(lab: &Lab, d: Id) -> TlsStream<TcpStream> {
    let mut io = lab.tls(true).await;
    io.write_all(&connect(d, "valid")).await.unwrap();
    expect(&mut io, &packet::connack(0)).await;
    io
}
#[tokio::test]
async fn refusal_and_command_secret() {
    let lab = Lab::new().await;
    for (d, token, code) in [(A, "offline", 0x88), (Fixed([4; 16]), "bad", 0x87)] {
        let mut io = lab.tls(true).await;
        io.write_all(&connect(d, token)).await.unwrap();
        expect(&mut io, &packet::connack(code)).await;
    }
    let mut io = open(&lab, D).await;
    let end = format!(r#"{{"op":"end","account":"{A}","devices":["{D}"]}}"#);
    assert!(
        lab.command(&"x".repeat(32), &end)
            .await
            .starts_with("HTTP/1.1 403")
    );
    io.write_all(&[192, 0]).await.unwrap();
    expect(&mut io, &[208, 0]).await;
    assert!(lab.command(SECRET, &end).await.starts_with("HTTP/1.1 200"));
    expect(&mut io, &[224, 2, 135, 0]).await;
}

#[tokio::test]
async fn wills() {
    let lab = Lab::new().await;
    let mut observer = open(&lab, A).await;
    let filter = field(all_filter(&A).as_bytes());
    observer
        .write_all(&[vec![130, filter.len() as u8 + 4, 0, 9, 0], filter, vec![1]].concat())
        .await
        .unwrap();
    expect(&mut observer, &[144, 4, 0, 9, 0, 1]).await;
    for (n, mode) in [None, Some(4), Some(0)].into_iter().enumerate() {
        let d = Fixed([n as u8 + 3; 16]);
        let mut io = open(&lab, d).await;
        if let Some(code) = mode {
            io.write_all(&[224, 2, code, 0]).await.unwrap();
        }
        drop(io);
        if mode == Some(0) {
            assert!(
                timeout(Duration::from_millis(150), observer.read_u8())
                    .await
                    .is_err()
            );
        } else {
            let id = (n + 1) as u16;
            let h = packet::prefix(
                Topic::All {
                    account: A,
                    from: d,
                },
                26,
                Some(id),
            );
            expect(&mut observer, &[h, frame(FrameKind::Gone)].concat()).await;
            observer.write_all(&[64, 2, 0, id as u8]).await.unwrap();
        }
    }
}

#[tokio::test]
async fn takeover_stops_the_old_socket() {
    let lab = Lab::new().await;
    let mut first = open(&lab, D).await;
    tokio::time::sleep(Duration::from_millis(1010)).await;
    let mut second = open(&lab, D).await;
    expect(&mut first, &[224, 2, 142, 0]).await;
    second.write_all(&[192, 0]).await.unwrap();
    expect(&mut second, &[208, 0]).await;
}

#[tokio::test]
async fn unauthorized_packets_and_no_subscribers() {
    let lab = Lab::new().await;
    let mut io = open(&lab, D).await;
    let filter = field(format!("chord/v1/{A}/#").as_bytes());
    io.write_all(&[vec![130, filter.len() as u8 + 4, 0, 9, 0], filter, vec![1]].concat())
        .await
        .unwrap();
    expect(&mut io, &[144, 4, 0, 9, 0, 135]).await;
    for (name, flag, props, reason) in [
        (topic(A), 0x32, vec![0], 135),
        (format!("{}/x", topic(D)), 0x32, vec![0], 135),
        (topic(D), 0x33, vec![0], 135),
        (topic(D), 0x32, vec![3, 0x23, 0, 1], 135),
        (topic(D), 0x3a, vec![0], 0),
    ] {
        let body = [
            field(name.as_bytes()),
            vec![0, 7],
            props,
            frame(FrameKind::Here),
        ]
        .concat();
        io.write_all(&[vec![flag, body.len() as u8], body].concat())
            .await
            .unwrap();
        expect(&mut io, &[64, 3, 0, 7, reason]).await;
    }
    let body = [field(topic(A).as_bytes()), vec![0], frame(FrameKind::Data)].concat();
    io.write_all(&[vec![48, body.len() as u8], body].concat())
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_secs(2), io.read_u8())
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn status_and_hints() {
    let lab = Lab::new().await;
    let mut io = open(&lab, D).await;
    let mut http = lab.tls(false).await;
    http.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    http.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200") && response.ends_with("\r\n\r\n"));
    for (filter, extra, topic, kind, n) in [
        (
            all_filter(&A),
            r#""position":19"#.to_string(),
            Topic::Server { account: A },
            FrameKind::Feed,
            19,
        ),
        (
            device_filter(&A, &D),
            format!(r#""device":"{D}""#),
            Topic::ServerTo { account: A, to: D },
            FrameKind::Mail,
            0,
        ),
    ] {
        let filter = field(filter.as_bytes());
        io.write_all(&[vec![130, filter.len() as u8 + 4, 0, 9, 0], filter, vec![1]].concat())
            .await
            .unwrap();
        expect(&mut io, &[144, 4, 0, 9, 0, 1]).await;
        let body = format!(r#"{{"op":"hint","account":"{A}",{extra}}}"#);
        assert!(lab.command(SECRET, &body).await.starts_with("HTTP/1.1 200"));
        let h = FrameHeader {
            kind,
            session: NO_SESSION,
            counter: n,
        }
        .to_bytes();
        expect(
            &mut io,
            &[packet::prefix(topic, 26, None), h.to_vec()].concat(),
        )
        .await;
    }
}

#[tokio::test]
async fn junk_tokens_cannot_spend_the_device_rate() {
    let lab = Lab::new().await;
    for _ in 0..4 {
        let mut io = lab.tls(true).await;
        io.write_all(&connect(D, "bad")).await.unwrap();
        expect(&mut io, &packet::connack(0x87)).await;
    }
    let _valid = open(&lab, D).await;
}

#[tokio::test]
async fn client_load_cannot_take_command_slots() {
    let lab = Lab::new().await;
    let mut held = Vec::new();
    for _ in 0..10 {
        held.push(TcpStream::connect(("127.0.0.1", lab.port)).await.unwrap());
    }
    let end = format!(r#"{{"op":"end","account":"{A}","devices":["{D}"]}}"#);
    assert!(lab.command(SECRET, &end).await.starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn commands_only_on_the_command_port() {
    let lab = Lab::new().await;
    let mut io = open(&lab, D).await;
    let body = format!(r#"{{"op":"end","account":"{A}","devices":["{D}"]}}"#);
    let mut http = lab.tls(false).await;
    http.write_all(format!("POST /command HTTP/1.1\r\nHost: localhost\r\nX-Relay-Secret: {SECRET}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    expect(&mut http, b"HTTP/1.1 404").await;
    io.write_all(&[192, 0]).await.unwrap();
    expect(&mut io, &[208, 0]).await;
}

#[tokio::test]
async fn slow_check_after_slow_connect_returns_unavailable() {
    let lab = Lab::new().await;
    let mut io = lab.tls(true).await;
    tokio::time::sleep(Duration::from_millis(1400)).await;
    io.write_all(&connect(D, "slow")).await.unwrap();
    let mut reply = [0; 5];
    timeout(Duration::from_secs(5), io.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.to_vec(), packet::connack(0x88));
}

async fn subscribe(io: &mut TlsStream<TcpStream>) {
    let filter = field(all_filter(&A).as_bytes());
    io.write_all(&[vec![130, filter.len() as u8 + 4, 0, 9, 0], filter, vec![1]].concat())
        .await
        .unwrap();
    expect(io, &[144, 4, 0, 9, 0, 1]).await;
}

#[tokio::test]
async fn backlog_is_paced_and_a_stalled_socket_does_not_block_a_peer() {
    let lab = Lab::new().await;
    let mut slow = open(&lab, A).await;
    socket2::SockRef::from(slow.get_ref().0)
        .set_recv_buffer_size(4096)
        .unwrap();
    subscribe(&mut slow).await;
    let mut fast = open(&lab, D).await;
    subscribe(&mut fast).await;
    let mut sender = open(&lab, Fixed([3; 16])).await;
    for (n, len) in [(105, 200), (14, 40960), (6, 122880)] {
        let mut body = frame(FrameKind::Data);
        body.resize(len, 0);
        let packet = [
            packet::prefix(
                Topic::All {
                    account: A,
                    from: Fixed([3; 16]),
                },
                len,
                None,
            ),
            body,
        ]
        .concat();
        let start = tokio::time::Instant::now();
        let write = async {
            for _ in 0..n {
                sender.write_all(&packet).await.unwrap()
            }
            sender.write_all(&[192, 0]).await.unwrap();
            expect(&mut sender, &[208, 0]).await;
        };
        let read = async {
            for _ in 0..n {
                expect(&mut fast, &packet).await;
            }
        };
        tokio::join!(write, read);
        assert!(start.elapsed() < Duration::from_secs(3));
    }
    slow.write_all(&[224, 2, 0, 0]).await.unwrap();
    slow.shutdown().await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), fast.read_u8())
            .await
            .is_err()
    );
}

#[cfg(unix)]
#[test]
fn low_descriptor_limit_refuses_startup() {
    let result = std::process::Command::new("sh")
        .args([
            "-c",
            r#"ulimit -Sn 24 && exec "$1""#,
            "relay",
            env!("CARGO_BIN_EXE_relay"),
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(result.stderr, b"relay failure nofile_below_4096\n");
}

#[cfg(unix)]
#[test]
fn accept_recovers_after_descriptor_exhaustion() {
    // Limit only the child test process, leaving the parallel tests alone.
    if std::env::var_os("RELAY_TEST_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "accept_recovers_after_descriptor_exhaustion"])
            .env("RELAY_TEST_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let lab = Lab::new().await;
            let mut active = open(&lab, A).await;
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            let (_, hard) = rlimit::Resource::NOFILE.get().unwrap();
            rlimit::Resource::NOFILE.set(64, hard).unwrap();
            let mut files = Vec::new();
            while let Ok(f) = std::fs::File::open("/dev/null") {
                files.push(f)
            }
            let stream = socket
                .connect(([127, 0, 0, 1], lab.port).into())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(220)).await;
            drop(files);
            // The kernel may discard the connection that hit EMFILE.
            drop(stream);
            active.write_all(&[192, 0]).await.unwrap();
            expect(&mut active, &[208, 0]).await;
            let _fresh = timeout(Duration::from_secs(3), open(&lab, D))
                .await
                .unwrap();
        });
}

#[tokio::test]
async fn liveness_after_stalls() {
    let lab = Lab::new().await;
    for seconds in [3, 6, 10] {
        let device = Fixed([seconds; 16]);
        let mut io = open(&lab, device).await;
        let filter = field(device_filter(&A, &device).as_bytes());
        let sub = [vec![130, filter.len() as u8 + 4, 0, 9, 0], filter, vec![1]].concat();
        io.write_all(&sub).await.unwrap();
        let ack = [144, 4, 0, 9, 0, 1];
        expect(&mut io, &ack).await;
        let mut body = frame(FrameKind::Data);
        body.resize(200, 0);
        let one = [
            packet::prefix(
                Topic::All {
                    account: A,
                    from: device,
                },
                200,
                None,
            ),
            body,
        ]
        .concat();
        let mut backlog = one.repeat(80 * seconds as usize);
        backlog.extend([192, 0]);
        backlog.extend(sub);
        let start = tokio::time::Instant::now();
        io.write_all(&backlog).await.unwrap();
        io.flush().await.unwrap();
        let (mut r, mut w) = tokio::io::split(io);
        let sending = async {
            let mut interval = tokio::time::interval(Duration::from_micros(12500));
            loop {
                interval.tick().await;
                w.write_all(&one).await.unwrap();
            }
        };
        let replies = async {
            let mut ping = [0; 2];
            r.read_exact(&mut ping).await.unwrap();
            assert_eq!(ping, [208, 0]);
            let elapsed = start.elapsed();
            let mut reply = [0; 6];
            r.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, ack);
            println!(
                "{seconds}s stall: PINGRESP {elapsed:?}, SUBACK {:?}",
                start.elapsed()
            );
            assert!(start.elapsed() < Duration::from_secs(3));
        };
        tokio::select! {_=sending=>unreachable!(),_=replies=>{}}
    }
}

#[tokio::test]
async fn command_handshake_and_headers_share_a_second() {
    let lab = Lab::new().await;
    let mut silent = TcpStream::connect(("127.0.0.1", lab.command_port))
        .await
        .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", lab.command_port))
        .await
        .unwrap();
    let mut io = TlsConnector::from(lab.config(false))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    io.write_all(b"POST /command HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    timeout(Duration::from_millis(1800), async {
        assert!(silent.read_u8().await.is_err());
        assert!(io.read_u8().await.is_err());
    })
    .await
    .unwrap();
}
