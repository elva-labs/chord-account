use crate::{
    check::Check,
    http, packet,
    policy::Broker,
    session, stats,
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
    reader: Option<String>,
    controls: Arc<Semaphore>,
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

/// What a cgroup holds that the kernel cannot simply take back. Only a
/// cgroup with a memory limit is this service's own.
#[cfg(any(target_os = "linux", test))]
fn cgroup_bytes(max: &str, current: &str, stat: &str) -> Option<u64> {
    max.trim().parse::<u64>().ok()?;
    let cache = stat
        .lines()
        .find_map(|l| l.strip_prefix("inactive_file ")?.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Some(current.trim().parse::<u64>().ok()?.saturating_sub(cache))
}

#[cfg(target_os = "linux")]
pub(crate) fn memory_bytes() -> Option<u64> {
    // Unified cgroup v2 accounts for the service including socket memory.
    let path = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
    if let Some(path) = path {
        let read = |name| std::fs::read_to_string(format!("/sys/fs/cgroup{path}/{name}")).ok();
        if let (Some(max), Some(current), Some(stat)) = (
            read("memory.max"),
            read("memory.current"),
            read("memory.stat"),
        ) && let Some(bytes) = cgroup_bytes(&max, &current, &stat)
        {
            return Some(bytes);
        }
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
        .and_then(|kib| kib.checked_mul(1024))
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn memory_bytes() -> Option<u64> {
    None
}
pub(crate) fn memory_ok() -> bool {
    memory_bytes().map_or(!cfg!(target_os = "linux"), |n| n < 600 << 20)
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
            reader: None,
            controls: Arc::new(Semaphore::new(16 << 20)),
            partial: Arc::new(Semaphore::new(64 << 20)),
        }))
    }
    pub fn enable_stats(server: &mut Arc<Self>, secret: String) -> io::Result<()> {
        let server = Arc::get_mut(server).ok_or_else(invalid)?;
        if secret.len() < 32 || server.secrets.contains(&secret) {
            return Err(invalid());
        }
        server.reader = Some(secret);
        Ok(())
    }
    async fn socket(
        &self,
        tcp: TcpStream,
        pending: [tokio::sync::OwnedSemaphorePermit; 2],
        commands: bool,
    ) -> io::Result<()> {
        let sock = socket2::SockRef::from(&tcp);
        sock.set_recv_buffer_size(32768)?;
        sock.set_send_buffer_size(32768)?;
        tcp.set_nodelay(true)?;
        let deadline = Instant::now() + Duration::from_secs(if commands { 1 } else { 5 });
        let handshake = async {
            let mut tls = tokio::time::timeout_at(deadline, self.tls.accept(tcp)).await??;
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
            if commands && !ws {
                return Err(invalid());
            }
            if ws
                && !http::handle(
                    &mut tls,
                    commands.then_some(self.secrets.as_slice()),
                    self.reader.as_deref(),
                    &self.broker.state,
                    deadline,
                )
                .await?
            {
                return Ok(None);
            }
            let (reader, mut writer) = split(tls);
            let (tx, mut rx) = mpsc::channel(100);
            let queues = self.controls.clone();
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
            Ok(Some((input, writer, rx, body, _charge)))
        };
        let Some((input, mut writer, rx, body, charge)) =
            timeout(Duration::from_secs(5), handshake).await??
        else {
            return Ok(());
        };
        let connect = packet::connect(&body).ok_or_else(invalid)?;
        let result = if memory_ok() {
            self.broker.admit(connect).await
        } else {
            stats::count(&stats::MEMORY_STOP);
            Err(0x88)
        };
        drop(body);
        drop(charge);
        match result {
            Ok(s) => {
                stats::count(&stats::ADMITTED);
                drop(pending);
                session::run(input, writer, rx, s, &self.broker.state).await;
            }
            Err(reason) => {
                if reason == 0x87 {
                    stats::count(&stats::DENIED)
                }
                timeout(
                    Duration::from_secs(1),
                    session::send(&mut writer, input.ws, 2, &packet::connack(reason), &[]),
                )
                .await??;
            }
        }
        Ok(())
    }

    async fn listen(self: Arc<Self>, listener: TcpListener, commands: bool) -> io::Result<()> {
        let mut limits = Limits::new(commands);
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        loop {
            let incoming = tokio::select! {
                _=cleanup.tick()=>{limits.cleanup();continue}
                result=listener.accept()=>result,
            };
            let Ok((tcp, address)) = incoming else {
                stats::count(&stats::ACCEPT_ERROR);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Some((slot, pending)) = limits.acquire(address.ip()) else {
                continue;
            };
            let server = self.clone();
            tokio::spawn(async move {
                let _slot = slot;
                if server.socket(tcp, pending, commands).await.is_err() {
                    stats::count(&stats::SOCKET_ERROR)
                }
            });
        }
    }
    pub async fn serve(
        self: Arc<Self>,
        clients: TcpListener,
        commands: TcpListener,
    ) -> io::Result<()> {
        let report = async {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let (open, queued) = {
                    let state = self.broker.state.lock().unwrap();
                    (
                        state.router.peers.len(),
                        crate::router::GLOBAL - state.router.global.available_permits(),
                    )
                };
                stats::report(std::io::stderr(), open, queued, memory_bytes())
            }
        };
        tokio::select! {
            result=self.clone().listen(clients,false)=>result,
            result=self.clone().listen(commands,true)=>result,
            _=self.broker.clone().maintain()=>Err(invalid()),
            _=report=>Err(invalid()),
        }
    }
}

struct Limits {
    slots: Arc<Semaphore>,
    pending: Arc<Semaphore>,
    global: Rate,
    sources: HashMap<IpAddr, (Rate, Arc<Semaphore>)>,
    rate: usize,
    per_source: usize,
    per_pending: usize,
}
type Permit = tokio::sync::OwnedSemaphorePermit;
impl Limits {
    fn new(commands: bool) -> Self {
        let (slots, pending, rate, per_source, per_pending) = if commands {
            (512, 512, 256, 32, 16)
        } else {
            (crate::policy::MAX_PEERS + 512, 512, 50, 5, 8)
        };
        Self {
            slots: Arc::new(Semaphore::new(slots)),
            pending: Arc::new(Semaphore::new(pending)),
            global: Rate::default(),
            sources: HashMap::new(),
            rate,
            per_source,
            per_pending,
        }
    }
    fn cleanup(&mut self) {
        self.sources.retain(|_, (r, _)| {
            r.last
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        });
    }
    fn acquire(&mut self, ip: IpAddr) -> Option<(Permit, [Permit; 2])> {
        let key = match ip.to_canonical() {
            IpAddr::V6(v) => IpAddr::V6((u128::from(v) & (u128::MAX << 64)).into()),
            v => v,
        };
        // Store new sources only when accepted, bounding the map by the global rate.
        let mut fresh = None;
        let (rate, local) = self.sources.get_mut(&key).unwrap_or_else(|| {
            fresh.insert((Rate::default(), Arc::new(Semaphore::new(self.per_pending))))
        });
        let Ok(local) = local.clone().try_acquire_owned() else {
            stats::count(&stats::SOURCE_LIMIT);
            return None;
        };
        if !rate.allow(self.per_source) {
            stats::count(&stats::SOURCE_LIMIT);
            return None;
        }
        let slots = (
            self.slots.clone().try_acquire_owned(),
            self.pending.clone().try_acquire_owned(),
        );
        let (Ok(slot), Ok(pending)) = slots else {
            stats::count(&stats::CAPACITY);
            return None;
        };
        if !self.global.allow(self.rate) {
            stats::count(&stats::CAPACITY);
            return None;
        }
        // Rejected traffic must not keep an old address in the table forever.
        rate.last = Some(Instant::now());
        if let Some(source) = fresh {
            self.sources.insert(key, source);
        }
        Some((slot, [pending, local]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn sliding_socket_limits() {
        for limit in [5, 50] {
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

    #[tokio::test(start_paused = true)]
    async fn saturated_sources_leave_global_slots_and_commands_free() {
        let mut clients = Limits::new(false);
        let mut commands = Limits::new(true);
        let ip = IpAddr::from([127, 0, 0, 1]);
        let second = IpAddr::from([127, 0, 0, 2]);
        let mut held = Vec::new();
        for _ in 0..2 {
            for addr in [ip, second] {
                for _ in 0..200 {
                    if let Some(p) = clients.acquire(addr) {
                        held.push(p)
                    }
                }
            }
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert_eq!(held.len(), 16);
        assert!(clients.acquire(ip).is_none());
        for n in 3..53 {
            held.push(clients.acquire([127, 0, 0, n].into()).unwrap())
        }
        assert!(clients.acquire([127, 0, 0, 53].into()).is_none());
        assert!(commands.acquire(ip).is_some());
        tokio::time::advance(Duration::from_secs(61)).await;
        clients.cleanup();
        assert!(clients.sources.is_empty());
    }
    #[tokio::test]
    async fn ipv6_rate_is_per_prefix() {
        let mut limits = Limits::new(false);
        for n in 1..=6 {
            let ip = format!("2001:db8:0:1::{n}").parse().unwrap();
            assert_eq!(limits.acquire(ip).is_some(), n <= 5);
        }
        assert!(limits.acquire("2001:db8:0:2::1".parse().unwrap()).is_some());
    }

    #[test]
    fn only_a_limited_cgroup_counts_and_without_its_file_cache() {
        let stat = "anon 5\ninactive_file 300\nactive_file 20\n";
        assert_eq!(cgroup_bytes("734003200\n", "1000\n", stat), Some(700));
        assert_eq!(cgroup_bytes("734003200\n", "1000\n", ""), Some(1000));
        assert_eq!(cgroup_bytes("max\n", "1000\n", stat), None);
    }

    #[tokio::test(start_paused = true)]
    async fn command_sources_cannot_take_all_slots_or_rate() {
        let mut limits = Limits::new(true);
        let mut held = vec![];
        for n in 0..4 {
            for _ in 0..40 {
                if let Some(p) = limits.acquire([127, 0, 0, n].into()) {
                    held.push(p)
                }
            }
        }
        assert_eq!(held.len(), 64);
        assert_eq!(limits.slots.available_permits(), 448);
        assert!(limits.acquire([127, 0, 0, 5].into()).is_some());
        assert_eq!(limits.rate, 256);
    }
}
