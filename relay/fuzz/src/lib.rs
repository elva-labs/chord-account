#[path = "../../src/packet.rs"]
pub mod packet;
#[path = "../../src/stream.rs"]
pub mod stream;
use std::sync::Arc;
use stream::Input;
use tokio::sync::{Semaphore, mpsc};
pub fn exercise(bytes: &[u8], ws: bool) {
    let (tx, _rx) = mpsc::channel(100);
    let budget = Arc::new(Semaphore::new(packet::LIMIT));
    let mut input = Input::new(
        bytes,
        ws,
        tx,
        budget,
        Arc::new(Semaphore::new(packet::LIMIT)),
    );
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(async {
            while let Ok(p) = input.packet(packet::LIMIT).await {
                if p.0 == 16 {
                    packet::connect(&p.1);
                } else {
                    packet::decode(p.0, &p.1, [0; 16].into(), [1; 16].into());
                }
            }
        });
}
