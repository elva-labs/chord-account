//! All membership changes and fan-out run under one short lock. No socket
//! operation, check, or wait for queue space holds that lock.
use chord_account_wire::{FrameHeader, Id, Topic};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    time::Instant,
};

const ACCOUNT: usize = 16 << 20;
pub const GLOBAL: usize = 128 << 20;
const RESERVE: usize = 16 << 20;
const SMALL: usize = 256 << 10;

pub type Key = (Id, Id);
pub type Generation = u64;

pub struct Delivery {
    pub topic: Topic,
    pub bytes: Arc<[u8]>,
    pub reliable: bool,
    _charges: [OwnedSemaphorePermit; 4],
}

pub struct Session {
    pub key: Key,
    pub generation: Generation,
    pub queue: mpsc::Receiver<Delivery>,
    pub stop: watch::Receiver<u8>,
    pub done: watch::Sender<()>,
}

struct Sink {
    all: bool,
    direct: bool,
    account: Arc<Semaphore>,
    frames: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    queue: mpsc::Sender<Delivery>,
    stop: watch::Sender<u8>,
    done: watch::Receiver<()>,
}
impl Sink {
    fn channel(key: Key, generation: Generation, account: Arc<Semaphore>) -> (Self, Session) {
        let (tx, queue) = mpsc::channel(800);
        let (stop_tx, stop) = watch::channel(0);
        let (done, done_rx) = watch::channel(());
        (
            Self {
                account,
                all: false,
                direct: false,
                frames: Arc::new(Semaphore::new(800)),
                bytes: Arc::new(Semaphore::new(4096000)),
                queue: tx,
                stop: stop_tx,
                done: done_rx,
            },
            Session {
                key,
                generation,
                queue,
                stop,
                done,
            },
        )
    }

    fn enqueue(
        &self,
        global: &Arc<Semaphore>,
        topic: Topic,
        bytes: &Arc<[u8]>,
        reliable: bool,
    ) -> Option<()> {
        let len = bytes.len() as u32;
        // The last 16 MiB can only serve the first 256 KiB of each
        // account, including reliable deliveries and in-flight frames.
        let charge = bytes.len() + 192;
        if global.available_permits() < RESERVE + charge
            && ACCOUNT - self.account.available_permits() + charge > SMALL
        {
            return None;
        }
        // Reserve capacity for reliable traffic. Control packets have their own lane.
        if !reliable
            && topic.from().is_some()
            && (self.frames.available_permits() <= 100
                || self.bytes.available_permits() < bytes.len() + 256 * 1024
                || self.account.available_permits() < bytes.len() + (2 << 20))
        {
            return None;
        }
        let charges = [
            self.frames.clone().try_acquire_owned().ok()?,
            self.bytes.clone().try_acquire_many_owned(len).ok()?,
            self.account
                .clone()
                .try_acquire_many_owned(len + 192)
                .ok()?,
            global.clone().try_acquire_many_owned(len + 192).ok()?,
        ];
        self.queue
            .try_send(Delivery {
                topic,
                bytes: bytes.clone(),
                reliable,
                _charges: charges,
            })
            .ok()
    }
}

pub struct Grant {
    pub auth_time: u64,
    pub expiry: u64,
    pub version: String,
    pub checked: Instant,
}
pub struct Peer {
    pub generation: Generation,
    pub grant: Grant,
    will: FrameHeader,
    sink: Sink,
}
pub struct Router {
    pub peers: BTreeMap<Key, Peer>,
    pub(crate) global: Arc<Semaphore>,
    next: Generation,
    pending: HashMap<(Id, Generation), (Id, bool)>,
    budgets: HashMap<Id, std::sync::Weak<Semaphore>>,
    recent: HashMap<Key, Instant>,
}
impl Default for Router {
    fn default() -> Self {
        Self {
            peers: BTreeMap::new(),
            global: Arc::new(Semaphore::new(GLOBAL)),
            next: 0,
            pending: HashMap::new(),
            budgets: HashMap::new(),
            recent: HashMap::new(),
        }
    }
}

impl Router {
    // The account in a will is untrusted until admit returns. A kick for D
    // invalidates any unfinished check for D, across claimed accounts.
    pub fn begin(&mut self, key: Key) -> Generation {
        self.next += 1;
        self.pending.insert((key.1, self.next), (key.0, false));
        self.next
    }
    pub fn pending(&self, key: Key, g: Generation) -> Result<(), u8> {
        match self.pending.get(&(key.1, g)) {
            Some((a, false)) if *a == key.0 => Ok(()),
            Some((_, true)) => {
                crate::stats::count(&crate::stats::SUPERSEDED);
                Err(0x88)
            }
            _ => Err(0x87),
        }
    }
    pub fn cancel(&mut self, d: Id, g: Generation) -> bool {
        self.pending.remove(&(d, g)).is_some()
    }
    pub fn install(
        &mut self,
        key: Key,
        g: Generation,
        grant: Grant,
        will: FrameHeader,
    ) -> Result<Session, u8> {
        self.pending(key, g)?;
        self.cancel(key.1, g);
        self.recent
            .retain(|_, t| t.elapsed() < Duration::from_secs(1));
        if self.recent.contains_key(&key) {
            crate::stats::count(&crate::stats::DEVICE_RATE);
            return Err(0x88);
        }
        if !self.peers.contains_key(&key) && self.account(key.0).count() >= 24 {
            return Err(0x87);
        }
        self.recent.insert(key, Instant::now());
        for (&(d, older), (a, replaced)) in &mut self.pending {
            if older < g && (*a, d) == key {
                *replaced = true
            }
        }
        self.remove(key, 0x8e, true);
        self.budgets.retain(|_, v| v.strong_count() > 0);
        let budget = self
            .budgets
            .get(&key.0)
            .and_then(|v| v.upgrade())
            .unwrap_or_else(|| Arc::new(Semaphore::new(ACCOUNT)));
        self.budgets.insert(key.0, Arc::downgrade(&budget));
        let (sink, session) = Sink::channel(key, g, budget);
        self.peers.insert(
            key,
            Peer {
                generation: g,
                grant,
                will,
                sink,
            },
        );
        Ok(session)
    }
    pub fn finish_probe(&mut self, key: Key, g: Generation) {
        self.finish(key, g, false);
        self.recent.remove(&key);
    }
    pub fn probe_key(&self) -> Option<Key> {
        (0..=self.peers.len() + self.pending.len() + self.recent.len())
            .map(|n| ((n as u128).to_be_bytes().into(), [0; 16].into()))
            .find(|key| {
                self.account(key.0).next().is_none()
                    && !self.recent.contains_key(key)
                    && !self.pending.values().any(|(a, _)| *a == key.0)
            })
    }
    fn account(&self, a: Id) -> impl Iterator<Item = (&Key, &Peer)> {
        self.peers
            .range((a, [0; 16].into())..=(a, [255; 16].into()))
    }
    pub fn current(&self, key: Key, g: Generation) -> bool {
        self.peers.get(&key).is_some_and(|p| p.generation == g)
    }
    pub fn subscribe(&mut self, key: Key, g: Generation, all: bool) -> bool {
        let Some(p) = self.peers.get_mut(&key).filter(|p| p.generation == g) else {
            return false;
        };
        if all {
            p.sink.all = true
        } else {
            p.sink.direct = true
        }
        true
    }
    pub fn finish(&mut self, key: Key, g: Generation, will: bool) {
        if self.current(key, g) {
            self.remove(key, 0, will);
        }
    }
    pub fn end(&mut self, key: Key) -> Option<watch::Receiver<()>> {
        self.pending.retain(|&(d, _), _| d != key.1);
        if self.peers.contains_key(&key) {
            crate::stats::count(&crate::stats::END_COMMAND)
        }
        self.remove(key, 0x87, true)
    }
    pub fn remove(&mut self, key: Key, reason: u8, will: bool) -> Option<watch::Receiver<()>> {
        let peer = self.peers.remove(&key)?;
        if reason == 0x8e {
            crate::stats::count(&crate::stats::TAKEOVER)
        }
        peer.sink.stop.send_replace(reason);
        if will {
            self.route(
                Topic::All {
                    account: key.0,
                    from: key.1,
                },
                peer.will.to_bytes().into(),
                true,
            );
        }
        Some(peer.sink.done)
    }
    pub fn route(&self, topic: Topic, bytes: Arc<[u8]>, reliable: bool) {
        for ((_, device), p) in self.account(topic.account()) {
            let selected = match topic {
                Topic::All { .. } | Topic::Server { .. } => p.sink.all,
                Topic::Device { to, .. } | Topic::ServerTo { to, .. } => {
                    p.sink.direct && *device == to
                }
            };
            if selected
                && p.sink
                    .enqueue(&self.global, topic, &bytes, reliable)
                    .is_none()
            {
                if !reliable {
                    crate::stats::count(&crate::stats::DROPPED);
                    continue;
                }
                crate::stats::count(&crate::stats::OVERFLOW);
                // An exhausted reader must reconnect instead of silently losing QoS 1.
                p.sink.stop.send_replace(0x97);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chord_account_wire::{Fixed, FrameKind, NO_SESSION};
    const A: Id = Fixed([1; 16]);
    const B: Id = Fixed([2; 16]);
    const D: Id = Fixed([3; 16]);
    fn add(r: &mut Router, k: Key) -> Session {
        let g = r.begin(k);
        let s = r
            .install(
                k,
                g,
                Grant {
                    auth_time: 1,
                    expiry: 100,
                    checked: Instant::now(),
                    version: "1".into(),
                },
                FrameHeader {
                    kind: FrameKind::Gone,
                    session: NO_SESSION,
                    counter: g,
                },
            )
            .unwrap();
        assert!(r.subscribe(k, g, true));
        s
    }
    #[tokio::test(start_paused = true)]
    async fn takeover_is_scoped_and_cleanup_is_generation_safe() {
        let mut r = Router::default();
        let old = add(&mut r, (A, D));
        let mut other = add(&mut r, (B, D));
        let mut witness = add(&mut r, (A, B));
        tokio::time::advance(Duration::from_secs(1)).await;
        let new = add(&mut r, (A, D));
        assert_eq!(*old.stop.borrow(), 0x8e);
        r.finish(old.key, old.generation, true);
        assert!(r.current(new.key, new.generation));
        let w = witness.queue.try_recv().unwrap();
        assert_eq!(
            FrameHeader::parse(&w.bytes).unwrap().0.counter,
            old.generation
        );
        assert!(witness.queue.try_recv().is_err() && other.queue.try_recv().is_err());
    }
    #[test]
    fn stalled_reader_does_not_block_others() {
        let mut r = Router::default();
        let mut slow = add(&mut r, (A, D));
        let mut fast = add(&mut r, (A, B));
        let t = Topic::All {
            account: A,
            from: B,
        };
        let frame: Arc<[u8]> = vec![0; 122880].into();
        for _ in 0..900 {
            r.route(t, frame.clone(), false);
            assert!(fast.queue.try_recv().is_ok())
        }
        assert!(slow.queue.len() < 34);
        r.route(t, frame, true);
        assert!(slow.queue.try_recv().is_ok());
        assert_eq!(*slow.stop.borrow(), 0);
    }

    #[test]
    fn direct_routes_require_the_matching_subscription_and_account() {
        let mut r = Router::default();
        let mut target = add(&mut r, (A, D));
        let mut other = add(&mut r, (B, D));
        let topic = Topic::Device {
            account: A,
            to: D,
            from: B,
        };
        r.subscribe(other.key, other.generation, false);
        r.route(topic, vec![1; 26].into(), true);
        assert!(target.queue.try_recv().is_err());
        for _ in 0..2 {
            r.subscribe(target.key, target.generation, false);
        }
        r.route(topic, vec![2; 26].into(), true);
        assert_eq!(target.queue.try_recv().unwrap().topic, topic);
        assert!(target.queue.try_recv().is_err());
        assert!(other.queue.try_recv().is_err());
    }

    #[test]
    fn two_stalled_accounts_cannot_starve_a_third() {
        let mut r = Router::default();
        let mut held = Vec::new();
        let payload: Arc<[u8]> = vec![0; 122880].into();
        for a in [A, B] {
            for d in 1..=22 {
                held.push(add(&mut r, (a, Fixed([d; 16]))));
            }
            for _ in 0..40 {
                r.route(
                    Topic::All {
                        account: a,
                        from: D,
                    },
                    payload.clone(),
                    false,
                )
            }
        }
        assert!((96 << 20..102 << 20).contains(&r.global.available_permits()));
        let mut fast = add(&mut r, (D, A));
        for _ in 0..10 {
            r.route(
                Topic::All {
                    account: D,
                    from: A,
                },
                payload.clone(),
                false,
            );
            assert!(fast.queue.try_recv().is_ok());
        }
    }

    #[test]
    fn reliable_flood_leaves_room_for_light_accounts() {
        let mut r = Router::default();
        let mut held = Vec::new();
        let payload: Arc<[u8]> = vec![0; 122880].into();
        for n in 10..18 {
            let a = Fixed([n; 16]);
            for d in 1..=9 {
                held.push(add(&mut r, (a, Fixed([d; 16]))));
            }
            for _ in 0..25 {
                r.route(
                    Topic::All {
                        account: a,
                        from: D,
                    },
                    payload.clone(),
                    true,
                );
            }
            assert!(ACCOUNT - r.budgets[&a].upgrade().unwrap().available_permits() <= 16 << 20);
        }
        assert!(r.global.available_permits() < RESERVE + payload.len() + 192);
        let mut light = add(&mut r, (A, D));
        for reliable in [true, false] {
            r.route(
                Topic::All {
                    account: A,
                    from: B,
                },
                payload.clone(),
                reliable,
            );
        }
        assert_eq!(*light.stop.borrow(), 0);
        assert_eq!(light.queue.len(), 2);
        assert!(light.queue.try_recv().unwrap().reliable);
    }
}
