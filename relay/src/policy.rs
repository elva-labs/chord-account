use crate::{check::*, packet::Connect, router::*, stats, version};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep, timeout};

pub const MAX_PEERS: usize = 2000;
/// From here on the health answer says the server is filling up.
pub const FILLING: usize = MAX_PEERS * 7 / 10;

#[derive(Default)]
pub struct State {
    pub router: Router,
    pub rechecks: u64,
    pub failed_rechecks: u64,
    pub recheck_ms: u64,
    pub entries: u64,
    revision: u64,
    last: Option<Instant>,
}
impl State {
    fn capacity(&self, key: Key) -> Result<(), u8> {
        if self.router.peers.len() >= MAX_PEERS && !self.router.peers.contains_key(&key) {
            stats::count(&stats::CAPACITY);
            return Err(0x88);
        }
        Ok(())
    }

    pub fn healthy(&self) -> bool {
        self.last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(90))
    }
    fn accept(&mut self, revision: u64, complete: bool) -> bool {
        if revision < self.revision {
            return false;
        }
        self.revision = revision;
        if complete {
            self.last = Some(Instant::now());
        }
        true
    }
}
pub struct Broker<C> {
    pub state: Mutex<State>,
    check: C,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn expiry_reason(grant: &Grant) -> Option<&'static std::sync::atomic::AtomicU64> {
    if grant.expiry <= now() {
        Some(&stats::CREDENTIAL_EXPIRED)
    } else if grant.checked.elapsed() >= Duration::from_secs(300) {
        Some(&stats::GRACE_EXPIRED)
    } else {
        None
    }
}

// Each socket owns its timer. A renewal can only move the grace deadline
// later, so the timer can read the new deadline on its next wakeup.
pub(crate) async fn deadline(state: &Mutex<State>, key: Key, g: Generation) {
    loop {
        let delay = {
            let mut s = state.lock().unwrap();
            let Some(p) = s.router.peers.get(&key).filter(|p| p.generation == g) else {
                return;
            };
            let expiry = Duration::from_secs(p.grant.expiry).saturating_sub(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default(),
            );
            let grace = Duration::from_secs(300).saturating_sub(p.grant.checked.elapsed());
            let delay = expiry.min(grace);
            if delay.is_zero() {
                stats::count(if expiry.is_zero() {
                    &stats::CREDENTIAL_EXPIRED
                } else {
                    &stats::GRACE_EXPIRED
                });
                s.router.remove(key, 0x87, true);
                return;
            }
            delay
        };
        sleep(delay).await;
    }
}

// Cancellation of a handshake must also retire its pending generation.
struct Pending<'a>(&'a Mutex<State>, Key, Generation);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let Pending(state, (_, device), generation) = self;
        state.lock().unwrap().router.cancel(*device, *generation);
    }
}

impl<C: Check> Broker<C> {
    pub fn new(check: C) -> Arc<Self> {
        Arc::new(Self {
            check,
            state: Mutex::default(),
        })
    }
    pub async fn admit(&self, c: Connect<'_>) -> Result<Session, u8> {
        let key = (c.account, c.device);
        let g = {
            let mut state = self.state.lock().unwrap();
            state.capacity(key)?;
            state.router.begin(key)
        };
        let _pending = Pending(&self.state, key, g);
        let checked = Instant::now();
        let response = timeout(
            Duration::from_secs(4),
            self.check.admit(Admit {
                device: c.device,
                password: c.password,
                version: c.version,
            }),
        )
        .await;
        crate::stats::CHECK_MS.fetch_add(
            checked.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        let response = response.ok().flatten().ok_or_else(|| {
            stats::count(&stats::CHECK_UNAVAILABLE);
            0x88
        })?;
        let mut state = self.state.lock().unwrap();
        state.router.pending(key, g)?;
        if !state.accept(response.revision, true) {
            stats::count(&stats::STALE_REVISION);
            return Err(0x88);
        }
        let identity = response
            .grant
            .filter(|i| i.account == c.account && i.expiry > now())
            .ok_or(0x87)?;
        let grant = Grant {
            version: c.version.into(),
            auth_time: identity.auth_time,
            expiry: identity.expiry,
            checked,
        };
        state.capacity(key)?;
        state.router.install(key, g, grant, c.will)
    }
    fn snapshot(&self) -> Vec<(Entry, Generation)> {
        self.state
            .lock()
            .unwrap()
            .router
            .peers
            .iter()
            .map(|(&(account, device), peer)| {
                (
                    Entry {
                        account,
                        device,
                        auth_time: peer.grant.auth_time,
                    },
                    peer.generation,
                )
            })
            .collect()
    }
    fn failed_recheck(&self) {
        stats::count(&stats::RECHECK_FAILED);
        self.state.lock().unwrap().failed_rechecks += 1;
    }
    async fn batch(&self, batch: &[(Entry, Generation)]) {
        if !self.attempt(batch).await {
            self.failed_recheck();
            sleep(Duration::from_secs(4)).await;
            if !self.attempt(batch).await {
                self.failed_recheck();
            }
        }
    }
    async fn attempt(&self, batch: &[(Entry, Generation)]) -> bool {
        let checked = Instant::now();
        let entries: Vec<_> = batch.iter().map(|b| b.0).collect();
        let response = timeout(
            Duration::from_secs(5),
            self.check.recheck(Recheck { entries: &entries }),
        )
        .await;
        {
            let mut s = self.state.lock().unwrap();
            s.rechecks += 1;
            s.recheck_ms += checked.elapsed().as_millis() as u64;
            s.entries += batch.len() as u64;
        }
        stats::count(&stats::RECHECK_COUNT);
        stats::RECHECK_MS.fetch_add(
            checked.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        let Ok(Some(result)) = response else {
            return false;
        };
        if result.decisions.len() != batch.len()
            || version::parse(&result.minimum_version).is_none()
        {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        if !batch.is_empty()
            && !batch
                .iter()
                .any(|(e, g)| state.router.current((e.account, e.device), *g))
        {
            return true;
        }
        let complete = result.decisions.iter().all(Option::is_some);
        if !state.accept(result.revision, complete) {
            return false;
        }
        for ((entry, g), allowed) in batch.iter().zip(result.decisions) {
            let key = (entry.account, entry.device);
            let Some(p) = state
                .router
                .peers
                .get_mut(&key)
                .filter(|p| p.generation == *g)
            else {
                continue;
            };
            let reason = expiry_reason(&p.grant).or_else(|| {
                if allowed == Some(false) {
                    Some(&stats::POLICY_DENIED)
                } else if !version::at_least(&p.grant.version, &result.minimum_version) {
                    Some(&stats::VERSION_DENIED)
                } else {
                    None
                }
            });
            if let Some(reason) = reason {
                stats::count(reason);
                state.router.remove(key, 0x87, true);
            } else if allowed == Some(true) {
                p.grant.checked = p.grant.checked.max(checked)
            }
        }
        complete
    }
    pub async fn maintain(self: Arc<Self>) {
        loop {
            let start = Instant::now();
            let entries = self.snapshot();
            let count = entries.len().div_ceil(100).max(1);
            if entries.is_empty() {
                self.batch(&[]).await;
            }
            for (i, batch) in entries.chunks(100).enumerate() {
                tokio::time::sleep_until(start + Duration::from_secs(60) * i as u32 / count as u32)
                    .await;
                let broker = self.clone();
                let batch = batch.to_vec();
                tokio::spawn(async move { broker.batch(&batch).await });
            }
            tokio::time::sleep_until(start + Duration::from_secs(60)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chord_account_wire::{Fixed, FrameHeader, FrameKind, Id, NO_SESSION};
    use tokio::sync::Notify;
    const A: Id = Fixed([1; 16]);
    const D: Id = Fixed([2; 16]);

    #[derive(Default)]
    struct Fake {
        response: Mutex<Option<Decisions>>,
        calls: Mutex<usize>,
        started: Notify,
        resume: Notify,
    }
    impl Check for Fake {
        async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
            *self.calls.lock().unwrap() += 1;
            if r.password == "junk" {
                return Some(Admission {
                    revision: 2,
                    grant: None,
                });
            }
            if r.password == "pending" {
                self.started.notify_one();
                self.resume.notified().await
            }
            Some(Admission {
                revision: 2,
                grant: Some(Identity {
                    account: A,
                    auth_time: 10,
                    expiry: now() + 900,
                }),
            })
        }
        async fn recheck(&self, _: Recheck<'_>) -> Option<Decisions> {
            self.response.lock().unwrap().take()
        }
    }
    fn connect(password: &str) -> Connect<'_> {
        Connect {
            account: A,
            device: D,
            version: "1.0.0-beta.3",
            password,
            will: FrameHeader {
                kind: FrameKind::Gone,
                session: NO_SESSION,
                counter: 1,
            },
        }
    }
    fn answer(b: &Broker<Fake>, revision: u64, allowed: Option<bool>, minimum: &str) {
        *b.check.response.lock().unwrap() = Some(Decisions {
            revision,
            minimum_version: minimum.into(),
            decisions: vec![allowed],
        });
    }
    #[tokio::test(start_paused = true)]
    async fn retries_count_as_failed_rechecks() {
        let b = Broker::new(Fake::default());
        b.batch(&[]).await;
        assert_eq!(b.state.lock().unwrap().failed_rechecks, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn full_broker_allows_takeover_only() {
        let b = Broker::new(Fake::default());
        let mut sessions = vec![b.admit(connect("valid")).await.unwrap()];
        for n in 1..MAX_PEERS {
            let key = (Fixed((n as u128).to_be_bytes()), D);
            let mut s = b.state.lock().unwrap();
            let g = s.router.begin(key);
            sessions.push(
                s.router
                    .install(
                        key,
                        g,
                        Grant {
                            auth_time: 1,
                            expiry: now() + 900,
                            version: "1".into(),
                            checked: Instant::now(),
                        },
                        connect("valid").will,
                    )
                    .unwrap(),
            );
        }
        for _ in 0..50 {
            let mut extra = connect("valid");
            extra.device = A;
            assert!(matches!(b.admit(extra).await, Err(0x88)));
        }
        assert_eq!(*b.check.calls.lock().unwrap(), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(b.admit(connect("valid")).await.is_ok());
        assert_eq!(*sessions[0].stop.borrow(), 0x8e);
    }

    #[tokio::test]
    async fn end_during_admit() {
        let b = Broker::new(Fake::default());
        let other = b.clone();
        let pending = tokio::spawn(async move { other.admit(connect("pending")).await });
        b.check.started.notified().await;
        let json = format!(r#"{{"op":"end","account":"{A}","devices":["{D}"]}}"#);
        assert_eq!(crate::http::command(json.as_bytes(), &b.state).await, 200);
        b.check.resume.notify_one();
        assert!(matches!(pending.await.unwrap(), Err(0x87)));
        assert!(b.snapshot().is_empty())
    }
    #[tokio::test(start_paused = true)]
    async fn outage_and_missing_result_do_not_renew() {
        let b = Broker::new(Fake::default());
        let s = b.admit(connect("valid")).await.unwrap();
        let snapshot = b.snapshot();
        tokio::time::advance(Duration::from_secs(299)).await;
        b.attempt(&snapshot).await;
        assert!(!b.state.lock().unwrap().healthy());
        answer(&b, 2, None, "1.0.0-beta.1");
        assert!(!b.attempt(&snapshot).await);
        assert!(!b.state.lock().unwrap().healthy());
        assert_eq!(*s.stop.borrow(), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        deadline(&b.state, s.key, s.generation).await;
        assert_eq!(*s.stop.borrow(), 0x87);
    }
    #[tokio::test(start_paused = true)]
    async fn stale_batches_cannot_kick_replacements() {
        let b = Broker::new(Fake::default());
        let old = b.admit(connect("valid")).await.unwrap();
        let snapshot = b.snapshot();
        tokio::time::advance(Duration::from_secs(1)).await;
        let new = b.admit(connect("valid")).await.unwrap();
        assert_eq!(*old.stop.borrow(), 0x8e);
        answer(&b, 2, Some(false), "0");
        b.attempt(&snapshot).await;
        let current = b.snapshot();
        answer(&b, 1, Some(false), "0");
        b.attempt(&current).await;
        assert_eq!(*new.stop.borrow(), 0);
        answer(&b, 3, Some(true), "1.0.0-beta.4");
        b.attempt(&current).await;
        assert_eq!(*new.stop.borrow(), 0x87);
    }
    #[tokio::test]
    async fn expiry_and_explicit_denial() {
        for deny in [true, false] {
            let b = Broker::new(Fake::default());
            let s = b.admit(connect("valid")).await.unwrap();
            if deny {
                answer(&b, 2, Some(false), "0");
                b.attempt(&b.snapshot()).await;
            } else {
                b.state
                    .lock()
                    .unwrap()
                    .router
                    .peers
                    .get_mut(&(A, D))
                    .unwrap()
                    .grant
                    .expiry = now();
                deadline(&b.state, s.key, s.generation).await;
            }
            assert_eq!(*s.stop.borrow(), 0x87);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn health_after_one_failed_recheck() {
        struct Once(std::sync::atomic::AtomicUsize);
        impl Check for Once {
            async fn admit(&self, _: Admit<'_>) -> Option<Admission> {
                None
            }
            async fn recheck(&self, r: Recheck<'_>) -> Option<Decisions> {
                let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (n != 2).then(|| Decisions {
                    revision: 1,
                    minimum_version: "1".into(),
                    decisions: vec![Some(true); r.entries.len()],
                })
            }
        }
        let b = Broker::new(Once(0.into()));
        tokio::spawn(b.clone().maintain());
        let mut bad = vec![];
        for t in 0..300 {
            sleep(Duration::from_secs(1)).await;
            if !b.state.lock().unwrap().healthy() {
                bad.push(t)
            }
        }
        assert!(bad.is_empty());
    }
    // The check reads the removal, waits, then answers from what it read.
    #[tokio::test(flavor = "multi_thread")]
    async fn end_races_admission() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        struct Table(Vec<AtomicBool>);
        impl Check for Table {
            async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
                let n = u16::from_be_bytes([r.device.0[0], r.device.0[1]]) as usize;
                let gone = self.0[n].load(SeqCst);
                for _ in 0..n % 7 {
                    tokio::task::yield_now().await
                }
                Some(Admission {
                    revision: 1,
                    grant: (!gone).then_some(Identity {
                        account: A,
                        auth_time: 1,
                        expiry: u64::MAX,
                    }),
                })
            }
            async fn recheck(&self, _: Recheck<'_>) -> Option<Decisions> {
                None
            }
        }
        let mut left = 0;
        for round in 0..200 {
            let b = Broker::new(Table((0..20).map(|_| false.into()).collect()));
            let mut tasks = vec![];
            for n in 0..20u16 {
                let mut d = [9; 16];
                d[..2].copy_from_slice(&n.to_be_bytes());
                let d: Id = Fixed(d);
                let c = b.clone();
                tasks.push(tokio::spawn(async move {
                    let mut c0 = connect("x");
                    c0.device = d;
                    c.admit(c0).await.is_ok()
                }));
                let e = b.clone();
                tasks.push(tokio::spawn(async move {
                    for _ in 0..(n + round) % 9 {
                        tokio::task::yield_now().await
                    }
                    e.check.0[n as usize].store(true, SeqCst);
                    e.state.lock().unwrap().router.end((A, d));
                    false
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            left += b.snapshot().len();
        }

        assert_eq!(left, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn newer_grant_supersedes_only_older_pending_admissions() {
        let b = Broker::new(Fake::default());
        let c = b.clone();
        let pending = tokio::spawn(async move { c.admit(connect("pending")).await });
        b.check.started.notified().await;
        let s = b.admit(connect("valid")).await.unwrap();
        b.check.resume.notify_one();
        assert!(matches!(pending.await.unwrap(), Err(0x88)));
        assert!(matches!(b.admit(connect("valid")).await, Err(0x88)));
        assert_eq!(*s.stop.borrow(), 0);
    }
    #[tokio::test(start_paused = true)]
    async fn admission_latency_counts_against_grace() {
        let b = Broker::new(Fake::default());
        let c = b.clone();
        let start = Instant::now();
        let pending = tokio::spawn(async move { c.admit(connect("pending")).await });
        b.check.started.notified().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        b.check.resume.notify_one();
        let s = pending.await.unwrap().unwrap();
        deadline(&b.state, s.key, s.generation).await;
        assert_eq!(start.elapsed(), Duration::from_secs(300));
    }

    #[tokio::test]
    async fn end_never_inserts_disconnect_inside_a_publish() {
        use tokio::io::AsyncReadExt;
        use tokio::sync::{Semaphore, mpsc};
        let b = Broker::new(Fake::default());
        let s = b.admit(connect("valid")).await.unwrap();
        let topic = chord_account_wire::Topic::All {
            account: A,
            from: D,
        };
        {
            let mut state = b.state.lock().unwrap();
            state.router.subscribe(s.key, s.generation, true);
            state.router.route(topic, vec![42; 8192].into(), false);
        }
        let (w, mut output) = tokio::io::duplex(128);
        let (reader, _client) = tokio::io::duplex(128);
        let (tx, rx) = mpsc::channel(100);
        let budget = Arc::new(Semaphore::new(65536));
        let input = crate::stream::Input::new(reader, false, tx, budget.clone(), budget);
        let c = b.clone();
        let task =
            tokio::spawn(async move { crate::session::run(input, w, rx, s, &c.state).await });
        let mut bytes = vec![0; 128];
        output.read_exact(&mut bytes).await.unwrap();
        b.state.lock().unwrap().router.end((A, D));
        output.read_to_end(&mut bytes).await.unwrap();
        task.await.unwrap();
        let expected = [
            crate::packet::connack(0),
            crate::packet::prefix(topic, 8192, None),
            vec![42; 8192],
        ]
        .concat();
        assert!(bytes.len() < expected.len() && expected.starts_with(&bytes));
    }

    #[tokio::test]
    async fn junk_does_not_cancel_an_in_progress_admission() {
        let b = Broker::new(Fake::default());
        let c = b.clone();
        let pending = tokio::spawn(async move { c.admit(connect("pending")).await });
        b.check.started.notified().await;
        for _ in 0..5 {
            assert!(matches!(b.admit(connect("junk")).await, Err(0x87)));
        }
        b.check.resume.notify_one();
        assert!(pending.await.unwrap().is_ok());
    }
}
