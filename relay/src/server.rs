use crate::{
    check::Check,
    http, packet,
    policy::Broker,
    session,
    stream::{Input, Packet, invalid},
};
use std::{collections::HashMap, io, net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{BufReader, split},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    time::{Instant, timeout},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer},
        version::TLS13,
    },
};

pub struct Server<C> {
    broker: Arc<Broker<C>>,
    tls: TlsAcceptor,
    host: String,
    secrets: Vec<String>,
    partial: Arc<Semaphore>,
}

#[derive(Default)]
struct Rate {
    recent: std::collections::VecDeque<Instant>,
    last: Option<Instant>,
}
impl Rate {
    fn allow(&mut self, limit: usize) -> bool {
        let now = Instant::now();
        self.last = Some(now);
        while self
            .recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(1))
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= limit {
            return false;
        }
        self.recent.push_back(now);
        true
    }
}

#[cfg(target_os = "linux")]
fn memory_ok() -> bool {
    // Unified cgroup v2 accounts for the service including socket memory.
    let path = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
    if let Some(path) = path.filter(|p| p.ends_with(".service")) {
        return std::fs::read_to_string(format!("/sys/fs/cgroup{path}/memory.current"))
            .ok()
            .and_then(|n| n.trim().parse::<u64>().ok())
            .is_some_and(|n| n < 600 << 20);
    }
    // Outside a dedicated service the cgroup can include unrelated processes.
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .is_some_and(|kib| kib < 600 * 1024)
}
#[cfg(not(target_os = "linux"))]
fn memory_ok() -> bool {
    true
}

impl<C: Check> Server<C> {
    pub fn new(
        check: C,
        host: String,
        secrets: Vec<String>,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Arc<Self>> {
        if secrets.is_empty() || secrets.len() > 2 || secrets.iter().any(|s| s.len() < 32) {
            return Err(invalid());
        }
        let mut config = ServerConfig::builder_with_provider(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| invalid())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| invalid())?;
        config.alpn_protocols = vec![b"mqtt".to_vec(), b"http/1.1".to_vec()];
        config.send_tls13_tickets = 0;
        Ok(Arc::new(Self {
            broker: Broker::new(check),
            tls: TlsAcceptor::from(Arc::new(config)),
            host,
            secrets,
            partial: Arc::new(Semaphore::new(64 << 20)),
        }))
    }
    async fn socket(
        &self,
        tcp: TcpStream,
        pending: tokio::sync::OwnedSemaphorePermit,
    ) -> io::Result<()> {
        let sock = socket2::SockRef::from(&tcp);
        sock.set_recv_buffer_size(32768)?;
        sock.set_send_buffer_size(32768)?;
        tcp.set_nodelay(true)?;
        let handshake = async {
            let mut tls = self.tls.accept(tcp).await?;
            let conn = &mut tls.get_mut().1;
            conn.set_buffer_limit(Some(32768));
            if !conn
                .server_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(&self.host))
            {
                return Err(invalid());
            }
            let ws = conn.alpn_protocol() != Some(b"mqtt");
            let mut tls = BufReader::with_capacity(1024, tls);
            if ws && !http::handle(&mut tls, &self.secrets, &self.broker.state).await? {
                return Ok(None);
            }
            let (reader, mut writer) = split(tls);
            let (tx, mut rx) = mpsc::channel(100);
            let queues = self.broker.state.lock().unwrap().router.global.clone();
            let mut input = Input::new(reader, ws, tx, self.partial.clone(), queues);
            let Packet(first, body, _charge) = {
                let read = input.packet(packet::CONNECT_LIMIT);
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        result = &mut read => break result?,
                        Some(control) = rx.recv() => {
                            session::send(&mut writer,ws,control.op,&control.bytes,&[]).await?;
                        }
                    }
                }
            };
            if first != 16 {
                return Err(invalid());
            }
            let connect = packet::connect(&body).ok_or_else(invalid)?;
            let result = if memory_ok() {
                self.broker.admit(connect).await
            } else {
                Err(0x88)
            };
            drop(body);
            match result {
                Ok(s) => Ok(Some((input, writer, rx, s))),
                Err(reason) => {
                    session::send(&mut writer, ws, 2, &packet::connack(reason), &[]).await?;
                    Ok(None)
                }
            }
        };
        let ready = timeout(Duration::from_secs(5), handshake).await??;
        drop(pending);
        if let Some((input, writer, rx, s)) = ready {
            session::run(input, writer, rx, s, &self.broker.state).await;
        }
        Ok(())
    }
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let slots = Arc::new(Semaphore::new(2000));
        let pending = Arc::new(Semaphore::new(32));
        let mut global = Rate::default();
        let mut sources = HashMap::<IpAddr, Rate>::new();
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        let maintenance = self.broker.clone().maintain();
        tokio::pin!(maintenance);
        loop {
            let (tcp, address) = tokio::select! {
                _ = &mut maintenance => return Err(invalid()),
                _ = cleanup.tick() => {
                    sources.retain(|_,r| r.last.is_some_and(|t| t.elapsed() < Duration::from_secs(60)));
                    continue
                }
                incoming = listener.accept() => incoming?,
            };
            if !global.allow(40)
                || !sources
                    .entry(address.ip().to_canonical())
                    .or_default()
                    .allow(5)
            {
                continue;
            }
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(permit) = pending.clone().try_acquire_owned() else {
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                let _ = server.socket(tcp, permit).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn sliding_socket_limits() {
        for limit in [5, 40] {
            let mut rate = Rate::default();
            for _ in 0..limit {
                assert!(rate.allow(limit))
            }
            tokio::time::advance(Duration::from_millis(999)).await;
            assert!(!rate.allow(limit));
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(rate.allow(limit));
        }
    }
}
