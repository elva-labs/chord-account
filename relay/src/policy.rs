use crate::{check::*, packet::Connect, router::*, version};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep, timeout};

pub struct State {
    pub router: Router,
    revision: u64,
    last: Option<Instant>,
}
impl State {
    pub fn healthy(&self) -> bool {
        self.last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(90))
    }
    fn accept(&mut self, revision: u64) -> bool {
        if revision < self.revision {
            return false;
        }
        self.revision = revision;
        self.last = Some(Instant::now());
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
fn expired(grant: &Grant) -> bool {
    grant.expiry <= now() || grant.checked.elapsed() >= Duration::from_secs(300)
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
            state: Mutex::new(State {
                router: Router::default(),
                revision: 0,
                last: None,
            }),
        })
    }
    pub async fn admit(&self, c: Connect<'_>) -> Result<Session, u8> {
        let key = (c.account, c.device);
        let g = self.state.lock().unwrap().router.begin(key).ok_or(0x88)?;
        let _pending = Pending(&self.state, key, g);
        let response = self
            .check
            .admit(Admit {
                device: c.device,
                password: c.password,
                version: c.version,
            })
            .await
            .ok_or(0x88)?;
        let mut state = self.state.lock().unwrap();
        if !state.router.pending(key, g) {
            return Err(0x87);
        }
        if !state.accept(response.revision) {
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
            checked: Instant::now(),
        };
        state.router.install(key, g, grant, c.will).ok_or(0x87)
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
    async fn batch(&self, batch: &[(Entry, Generation)]) {
        let entries: Vec<_> = batch.iter().map(|b| b.0).collect();
        let Ok(Some(result)) = timeout(
            Duration::from_secs(5),
            self.check.recheck(Recheck { entries: &entries }),
        )
        .await
        else {
            return;
        };
        if result.decisions.len() != batch.len()
            || version::parse(&result.minimum_version).is_none()
        {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if !batch.is_empty()
            && !batch
                .iter()
                .any(|(e, g)| state.router.current((e.account, e.device), *g))
        {
            return;
        }
        if !state.accept(result.revision) {
            return;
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
            if expired(&p.grant)
                || allowed == Some(false)
                || !version::at_least(&p.grant.version, &result.minimum_version)
            {
                state.router.remove(key, 0x87, true);
            } else if allowed == Some(true) {
                p.grant.checked = Instant::now()
            }
        }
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
        started: Notify,
        resume: Notify,
    }
    impl Check for Fake {
        async fn admit(&self, r: Admit<'_>) -> Option<Admission> {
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
        b.batch(&snapshot).await;
        assert!(!b.state.lock().unwrap().healthy());
        answer(&b, 2, None, "1.0.0-beta.1");
        b.batch(&snapshot).await;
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
        b.batch(&snapshot).await;
        let current = b.snapshot();
        answer(&b, 1, Some(false), "0");
        b.batch(&current).await;
        assert_eq!(*new.stop.borrow(), 0);
        answer(&b, 3, Some(true), "1.0.0-beta.4");
        b.batch(&current).await;
        assert_eq!(*new.stop.borrow(), 0x87);
    }
    #[tokio::test]
    async fn expiry_and_explicit_denial() {
        for deny in [true, false] {
            let b = Broker::new(Fake::default());
            let s = b.admit(connect("valid")).await.unwrap();
            if deny {
                answer(&b, 2, Some(false), "0");
                b.batch(&b.snapshot()).await;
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
}
