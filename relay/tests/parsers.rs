use chord_account_wire::*;
use relay::{
    packet::{Packet, *},
    stream::{Control, Input},
};
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc};

const A: Id = Fixed([1; 16]);
const D: Id = Fixed([2; 16]);

fn publish(name: &str, n: usize, flag: u8, prop: u8) -> bool {
    let mut b = (name.len() as u16).to_be_bytes().to_vec();
    b.extend(name.as_bytes());
    b.extend([0, 5, prop]);
    let frame = FrameHeader {
        kind: FrameKind::Here,
        session: NO_SESSION,
        counter: 1,
    }
    .to_bytes();
    b.extend(frame);
    b.resize(b.len() + n - 26, 0);
    matches!(
        decode(flag, &b, A, D),
        Some(Packet::Publish {
            id: Some(5),
            topic: Some(_),
            ..
        })
    )
}

#[test]
fn permissions_and_bounds() {
    let name = format!("chord/v1/{A}/all/{D}");
    for n in [25, 26, 122880, 122881] {
        assert_eq!(publish(&name, n, 0x32, 0), (26..=122880).contains(&n))
    }
    assert!(publish(&name, 26, 0x3a, 0));
    for bad in [
        format!("{name}/"),
        format!("{name}/x"),
        format!("chord/v1/{D}/all/{D}"),
        format!("chord/v1/{A}/all/{A}"),
        format!("chord/v1/{A}/all/server"),
    ] {
        assert!(!publish(&bad, 26, 0x32, 0));
    }
    assert!(!publish(&name, 26, 0x33, 0));
    assert!(!publish(&name, 26, 0x32, 3));
}

fn input(bytes: &[u8], ws: bool) -> (Input<&[u8]>, mpsc::Receiver<Control>) {
    let (tx, rx) = mpsc::channel(8);
    (
        Input::new(
            bytes,
            ws,
            tx,
            Arc::new(Semaphore::new(LIMIT)),
            Arc::new(Semaphore::new(LIMIT)),
        ),
        rx,
    )
}
fn masked(flags: u8, b: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, 128 | b.len() as u8, 1, 2, 3, 4];
    out.extend(b.iter().enumerate().map(|(i, x)| x ^ (1 + i as u8 % 4)));
    out
}
#[tokio::test]
async fn fragments_and_multiple_packets() {
    let data = [
        masked(2, &[192]),
        masked(137, b"ping"),
        masked(128, &[0, 192, 0]),
    ]
    .concat();
    let (mut r, mut rx) = input(&data, true);
    for _ in 0..2 {
        assert_eq!(r.packet(LIMIT).await.unwrap().0, 192)
    }
    assert_eq!(rx.recv().await.unwrap().bytes, b"ping");
    for bad in [
        vec![130, 2, 192, 0],
        masked(129, &[192, 0]),
        masked(128, &[]),
        vec![130, 255, 255, 255, 255, 255, 255, 255, 255, 255],
    ] {
        assert!(input(&bad, true).0.packet(LIMIT).await.is_err());
    }
}
#[tokio::test]
async fn lengths_and_arbitrary_inputs() {
    for bad in [
        &[16, 128, 0][..],
        &[16, 255, 255, 255, 255],
        &[16, 255, 127],
    ] {
        assert!(input(bad, false).0.packet(CONNECT_LIMIT).await.is_err())
    }
    let mut seed = 19u32;
    for i in 0..4096 {
        let mut data = vec![0; i % 121];
        for b in &mut data {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *b = seed as u8
        }
        connect(&data);
        decode([0x30, 0x32, 0x82, 0x40, 0xe0][i % 5], &data, A, D);
        let framed = masked(130, &data);
        let raw = input(&data, false).0.packet(LIMIT).await.ok();
        let ws = input(&framed, true).0.packet(LIMIT).await.ok();
        assert_eq!(raw.map(|p| (p.0, p.1)), ws.map(|p| (p.0, p.1)));
        let _ = input(&data, true).0.packet(LIMIT).await;
    }
}

#[tokio::test]
async fn legal_and_oversized_packets() {
    for limit in [CONNECT_LIMIT, LIMIT] {
        for size in [limit, limit + 1] {
            let mut bytes = vec![48];
            let mut n = size - if limit == LIMIT { 4 } else { 3 };
            while n >= 128 {
                bytes.push(n as u8 | 128);
                n >>= 7
            }
            bytes.push(n as u8);
            bytes.resize(size, 0);
            assert_eq!(
                input(&bytes, false).0.packet(limit).await.is_ok(),
                size == limit
            );
        }
    }
}

#[test]
fn connect_mutations() {
    fn field(bytes: &[u8]) -> Vec<u8> {
        [(bytes.len() as u16).to_be_bytes().to_vec(), bytes.to_vec()].concat()
    }
    let will = FrameHeader {
        kind: FrameKind::Gone,
        session: NO_SESSION,
        counter: 1,
    }
    .to_bytes();
    let mut body = [
        b"\x00\x04MQTT\x05\xce\0\x3c\x05\x27\0\x03\xc0\0".to_vec(),
        field(D.to_string().as_bytes()),
        vec![0],
        field(format!("chord/v1/{A}/all/{D}").as_bytes()),
        field(&will),
        field(b"?v=1"),
        field(b"valid"),
    ]
    .concat();
    assert!(connect(&body).is_some());
    for i in 0..body.len() {
        assert!(connect(&body[..i]).is_none());
        body[i] ^= 255;
        if let Some(c) = connect(&body) {
            assert_eq!(c.device, D);
            assert_eq!(c.account, A);
            assert_eq!(c.will.kind, FrameKind::Gone);
            assert_eq!(c.will.session, NO_SESSION);
        }
        body[i] ^= 255;
    }
}

#[tokio::test(start_paused = true)]
async fn partial_input_waits_for_capacity_within_the_packet_deadline() {
    use tokio::time::{Duration, timeout};
    let budget = Arc::new(Semaphore::new(4));
    let (tx, _rx) = mpsc::channel(1);
    let packet = [48, 4, 1, 2, 3, 4];
    let make = || {
        Input::new(
            packet.as_slice(),
            false,
            tx.clone(),
            budget.clone(),
            Arc::new(Semaphore::new(1024)),
        )
    };
    let held = make().packet(LIMIT).await.unwrap();
    let mut next = make();
    let waiting = next.packet(LIMIT);
    tokio::pin!(waiting);
    assert!(timeout(Duration::from_secs(1), &mut waiting).await.is_err());
    drop(held);
    let ready = waiting.await.unwrap();
    assert_eq!(ready.1, [1, 2, 3, 4]);
    assert!(
        timeout(Duration::from_secs(90), make().packet(LIMIT))
            .await
            .is_err()
    );
    drop(ready);
    assert_eq!(budget.available_permits(), 4);
}
