//! A separate process runs the relay's TLS listeners and maintenance loop.
//! Loopback carries check requests to the function and controls the test clock.
use super::*;
use relay::check::{Admission, Admit, Check, Decisions, Recheck};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{advance, pause, resume, timeout},
};

struct Callback(SocketAddr);

impl Callback {
    async fn call<T: DeserializeOwned>(&self, op: &str, mut request: Value) -> Option<T> {
        request["op"] = json!(op);
        let mut stream = TcpStream::connect(self.0).await.ok()?;
        stream
            .write_all(request.to_string().as_bytes())
            .await
            .ok()?;
        stream.shutdown().await.ok()?;
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.ok()?;
        serde_json::from_slice(&reply).ok()
    }
}

impl Check for Callback {
    async fn admit(&self, request: Admit<'_>) -> Option<Admission> {
        self.call("admit", json!(request)).await
    }
    async fn recheck(&self, request: Recheck<'_>) -> Option<Decisions> {
        self.call("recheck", json!(request)).await
    }
}

async fn broker(address: SocketAddr) {
    let mut control = TcpStream::connect(address).await.unwrap();
    let lab = lab::Lab::start(Callback(address)).await;
    control.write_u16(lab.port).await.unwrap();
    control.write_u16(lab.command_port).await.unwrap();
    control.write_u16(lab.cert.len() as u16).await.unwrap();
    control.write_all(&lab.cert).await.unwrap();
    // Resume before waiting for network I/O so Tokio cannot auto-advance
    // through the check deadline or the MQTT idle timeout.
    control.read_u8().await.unwrap();
    pause();
    advance(Duration::from_secs(60)).await;
    resume();
    control.read_u8().await.unwrap();
}

struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn removal_over_tls() {
    const CHILD: &str = "CHORD_TEST_CHECK_ADDRESS";
    if let Ok(address) = std::env::var(CHILD) {
        return broker(address.parse().unwrap()).await;
    }
    let Some(account) =
        relay_account(&[("CHORD_RELAY_OWN_HOST", "link-1.account.example.com")]).await
    else {
        return;
    };
    let (a, b, c) = (device(1), device(2), device(3));
    account.first_machine(a).await;
    account.register(b).await;
    account.register(c).await;
    select(&account.app, "own").await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "check::live::removal_over_tls"])
            .env(CHILD, listener.local_addr().unwrap().to_string())
            .spawn()
            .unwrap(),
    );
    timeout(Duration::from_secs(12), async {
        let (mut control, _) = listener.accept().await.unwrap();
        let port = control.read_u16().await.unwrap();
        let command_port = control.read_u16().await.unwrap();
        let mut cert = vec![0; control.read_u16().await.unwrap() as usize];
        control.read_exact(&mut cert).await.unwrap();
        let server = lab::Lab {
            port,
            command_port,
            cert: cert.into(),
        };

        // Hold one successful admission until the command has closed the socket.
        let checked = tokio::sync::Notify::new();
        let release = tokio::sync::Notify::new();
        let refused = tokio::sync::Notify::new();
        let checks = async {
            let mut admits = 0;
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).await.unwrap();
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                let answer = post(&account.app, &request, 200).await;
                if request["op"] == "admit" {
                    admits += 1;
                    if admits == 2 {
                        assert!(answer["grant"].is_object());
                        checked.notify_one();
                        release.notified().await;
                    }
                } else if !request["entries"].as_array().unwrap().is_empty() {
                    assert_eq!(request["entries"][0]["device"], json!(c));
                    assert_eq!(answer["decisions"], json!([false]));
                    refused.notify_one();
                }
                stream
                    .write_all(answer.to_string().as_bytes())
                    .await
                    .unwrap();
            }
        };
        let exercise = async {
            let connect = |id| {
                lab::request(
                    account.id,
                    id,
                    &access_token(account.id, id, |claims| {
                        claims["exp"] = json!(4_000_000_000_u64)
                    }),
                )
            };
            let remove = async |id| {
                assert_eq!(
                    account
                        .call(a, "DELETE", &format!("/v1/devices/{id}"), None)
                        .await
                        .status,
                    204
                );
                let end = account
                    .relay
                    .commands()
                    .into_iter()
                    .rev()
                    .find(|cmd| cmd["op"] == "end")
                    .unwrap();
                assert_eq!(end, json!({"op":"end","account":account.id,"devices":[id]}));
                end
            };
            let mut live = server.tls(true).await;
            live.write_all(&connect(b)).await.unwrap();
            lab::expect(&mut live, &relay::packet::connack(0)).await;
            let mut late = server.tls(true).await;
            late.write_all(&connect(b)).await.unwrap();
            checked.notified().await;
            timeout(Duration::from_secs(3), async {
                let end = remove(b).await;
                assert!(
                    server
                        .command(lab::SECRET, &end.to_string())
                        .await
                        .starts_with("HTTP/1.1 200")
                );
                lab::expect(&mut live, &[224, 2, 135, 0]).await;
            })
            .await
            .unwrap();
            release.notify_one();
            lab::expect(&mut late, &relay::packet::connack(0x87)).await;

            let mut missed = server.tls(true).await;
            missed.write_all(&connect(c)).await.unwrap();
            lab::expect(&mut missed, &relay::packet::connack(0)).await;
            // Lose this command. A PING proves the socket is still open.
            drop(remove(c).await);
            missed.write_all(&[192, 0]).await.unwrap();
            lab::expect(&mut missed, &[208, 0]).await;
            control.write_u8(1).await.unwrap();
            refused.notified().await;
            lab::expect(&mut missed, &[224, 2, 135, 0]).await;
            control.write_u8(2).await.unwrap();
        };
        tokio::select! { _=checks=>unreachable!(), _=exercise=>{} }
    })
    .await
    .unwrap();
    assert!(child.0.wait().unwrap().success());
}
