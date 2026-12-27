use chord_account_wire::*;
use relay::{check::*, server::Server};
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
pub const SECRET: &str = "01234567890123456789012345678901";

pub struct Lab {
    pub port: u16,
    pub command_port: u16,
    pub cert: rustls::pki_types::CertificateDer<'static>,
}
impl Lab {
    pub async fn start(check: impl Check) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into();
        let server = Server::new(
            check,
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
            cert: cert.cert.der().clone(),
            command_port,
        }
    }
    pub fn config(&self, raw: bool) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        let mut c = ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        if raw {
            c.alpn_protocols.push(b"mqtt".to_vec())
        }
        Arc::new(c)
    }
    pub async fn tls(&self, raw: bool) -> TlsStream<TcpStream> {
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        TlsConnector::from(self.config(raw))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }
    pub async fn command(&self, secret: &str, body: &str) -> String {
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

pub fn frame(kind: FrameKind) -> Vec<u8> {
    FrameHeader {
        kind,
        session: NO_SESSION,
        counter: 42,
    }
    .to_bytes()
    .to_vec()
}
pub fn field(b: &[u8]) -> Vec<u8> {
    let mut out = (b.len() as u16).to_be_bytes().to_vec();
    out.extend(b);
    out
}
pub fn request(account: Id, d: Id, token: &str) -> Vec<u8> {
    let body = [
        b"\x00\x04MQTT\x05\xce\0\x3c\x0a\x11\0\0\0\0\x27\0\x03\xc0\0".to_vec(),
        field(d.to_string().as_bytes()),
        vec![0],
        field(Topic::All { account, from: d }.to_string().as_bytes()),
        field(&frame(FrameKind::Gone)),
        field(b"?v=1.4.0"),
        field(token.as_bytes()),
    ]
    .concat();
    assert!((128..16384).contains(&body.len()));
    [
        vec![16, body.len() as u8 | 128, (body.len() >> 7) as u8],
        body,
    ]
    .concat()
}
pub async fn expect(io: &mut TlsStream<TcpStream>, bytes: &[u8]) {
    let mut b = vec![0; bytes.len()];
    timeout(Duration::from_secs(5), io.read_exact(&mut b))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b, bytes)
}
