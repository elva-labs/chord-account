//! POST /command with X-Relay-Secret and JSON. End uses op "end", account
//! and devices (up to 24 IDs). Hint uses op "hint", account and either
//! position (feed) or device (mail). All responses have empty bodies.
use crate::{
    policy::State,
    router::{Grant, Router},
    stream::invalid,
};
use base64::{Engine, prelude::BASE64_STANDARD};
use chord_account_wire::{FrameHeader, FrameKind, Id, NO_SESSION, Topic};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use std::{io, sync::Mutex, time::Duration};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    time::{Instant, timeout},
};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    End {
        account: Id,
        devices: Vec<Id>,
    },
    Hint {
        account: Id,
        device: Option<Id>,
        position: Option<u64>,
    },
}

fn hint(kind: FrameKind, counter: u64) -> FrameHeader {
    FrameHeader {
        kind,
        session: NO_SESSION,
        counter,
    }
}

pub(crate) async fn command(body: &[u8], state: &Mutex<State>) -> u16 {
    match serde_json::from_slice(body) {
        Ok(Command::End { account, devices }) if devices.len() <= 24 => {
            let waiting: Vec<_> = {
                let mut s = state.lock().unwrap();
                devices
                    .into_iter()
                    .filter_map(|d| s.router.end((account, d)))
                    .collect()
            };
            let closed = async {
                for mut rx in waiting {
                    let _ = rx.changed().await;
                }
            };
            if timeout(Duration::from_millis(850), closed).await.is_err() {
                return 503;
            }
        }
        Ok(Command::Hint {
            account,
            device,
            position,
        }) => {
            let (topic, h) = match (device, position) {
                (None, Some(n)) => (Topic::Server { account }, hint(FrameKind::Feed, n)),
                (Some(to), None) => (Topic::ServerTo { account, to }, hint(FrameKind::Mail, 0)),
                _ => return 400,
            };
            state
                .lock()
                .unwrap()
                .router
                .route(topic, h.to_bytes().into(), false)
        }
        _ => return 400,
    }
    200
}

// Hold the live router lock and select an unused account for the entire probe.
fn loopback(r: &mut Router) -> bool {
    let Some(key) = r.probe_key() else {
        return false;
    };
    let g = r.begin(key);
    let grant = Grant {
        auth_time: 0,
        expiry: u64::MAX,
        checked: Instant::now(),
        version: String::new(),
    };
    let Ok(mut s) = r.install(key, g, grant, hint(FrameKind::Gone, 0)) else {
        return false;
    };
    r.subscribe(key, g, true);
    let frame = hint(FrameKind::Feed, 1).to_bytes();
    r.route(Topic::Server { account: key.0 }, frame.into(), false);
    r.finish_probe(key, g);
    s.queue.try_recv().is_ok_and(|d| *d.bytes == frame)
}

/// The health answer is public, so it says only that the server is filling up
/// and never how many are connected.
fn occupancy(open: usize) -> &'static str {
    if open >= crate::policy::FILLING {
        "X-Relay-Filling: 1\r\n"
    } else {
        ""
    }
}

enum Action {
    Upgrade(String),
    Status(u16),
    Command(usize),
    Stats,
}
fn parse(bytes: &[u8], secrets: &[String], reader: Option<&str>) -> io::Result<Action> {
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut slots);
    if request.parse(bytes).map_err(|_| invalid())? != httparse::Status::Complete(bytes.len())
        || request.version != Some(1)
    {
        return Err(invalid());
    }
    let header = |name: &str| -> io::Result<Option<&str>> {
        let mut values = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let value = values
            .next()
            .map(|h| std::str::from_utf8(h.value).map_err(|_| invalid()))
            .transpose()?;
        if values.next().is_some() {
            return Err(invalid());
        }
        Ok(value)
    };
    if header("host")?.is_none_or(str::is_empty) || header("transfer-encoding")?.is_some() {
        return Err(invalid());
    }
    let len = header("content-length")?
        .unwrap_or("0")
        .parse::<usize>()
        .map_err(|_| invalid())?;
    match (request.method, request.path) {
        (Some("GET"), Some("/health")) if len == 0 => Ok(Action::Status(200)),
        (Some("GET"), Some("/stats")) if len == 0 => {
            let supplied = header("x-relay-secret")?.unwrap_or_default();
            if reader.is_some_and(|s| bool::from(s.as_bytes().ct_eq(supplied.as_bytes()))) {
                return Ok(Action::Stats);
            }
            Ok(Action::Status(403))
        }
        (Some("POST"), Some("/command")) => {
            let supplied = header("x-relay-secret")?.unwrap_or_default();
            let mut valid = subtle::Choice::from(0);
            for secret in secrets {
                // Keep the comparison length independent of the supplied value.
                let mut candidate = vec![0; secret.len()];
                let n = supplied.len().min(secret.len());
                candidate[..n].copy_from_slice(&supplied.as_bytes()[..n]);
                valid |= secret.as_bytes().ct_eq(&candidate) & secret.len().ct_eq(&supplied.len());
            }
            if !bool::from(valid) {
                return Ok(Action::Status(403));
            }
            if len == 0 || len > 8192 {
                return Ok(Action::Status(400));
            }
            Ok(Action::Command(len))
        }
        (Some("GET"), Some("/mqtt")) if len == 0 => {
            let key = header("sec-websocket-key")?.ok_or_else(invalid)?;
            if !header("upgrade")?.is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
                || !header("connection")?.is_some_and(|s| {
                    s.split(',')
                        .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
                })
                || header("sec-websocket-version")? != Some("13")
                || !header("sec-websocket-protocol")?
                    .is_some_and(|s| s.split(',').any(|v| v.trim() == "mqtt"))
                || key.len() != 24
                || BASE64_STANDARD.decode(key).map_err(|_| invalid())?.len() != 16
            {
                return Err(invalid());
            }
            // RFC 6455 handshake only.
            let digest = Sha1::new()
                .chain_update(key)
                .chain_update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .finalize();
            Ok(Action::Upgrade(BASE64_STANDARD.encode(digest)))
        }
        _ => Ok(Action::Status(404)),
    }
}

pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut BufReader<S>,
    secrets: Option<&[String]>,
    reader: Option<&str>,
    state: &Mutex<State>,
    deadline: Instant,
) -> io::Result<bool> {
    let mut bytes = Vec::with_capacity(8192);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == 8192 {
            return Err(invalid());
        }
        let buf = tokio::time::timeout_at(deadline, io.fill_buf()).await??;
        if buf.is_empty() {
            return Err(invalid());
        }
        let n = buf
            .iter()
            .position(|b| *b == 10)
            .map_or(buf.len(), |i| i + 1)
            .min(8192 - bytes.len());
        bytes.extend_from_slice(&buf[..n]);
        io.consume(n);
    }
    let mut body = String::new();
    let mut filling = "";
    let status = match parse(&bytes, secrets.unwrap_or_default(), secrets.and(reader))? {
        Action::Stats => {
            body = crate::stats::snapshot(state)?;
            200
        }
        Action::Upgrade(_) | Action::Status(200) if secrets.is_some() => 404,
        Action::Status(403) if secrets.is_none() => 404,
        Action::Status(403) => {
            crate::stats::count(&crate::stats::COMMAND_DENIED);
            403
        }
        Action::Upgrade(accept) => {
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Protocol: mqtt\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            io.write_all(response.as_bytes()).await?;
            io.flush().await?;
            return Ok(true);
        }
        Action::Status(200) => {
            let memory_ok = super::server::memory_ok();
            let mut live = state.lock().unwrap();
            if !memory_ok {
                507
            } else if !live.healthy() {
                504
            } else if loopback(&mut live.router) {
                filling = occupancy(live.router.peers.len());
                200
            } else {
                503
            }
        }
        Action::Status(code) => code,
        Action::Command(n) => {
            bytes.resize(n, 0);
            tokio::time::timeout_at(deadline, io.read_exact(&mut bytes)).await??;
            command(&bytes, state).await
        }
    };
    io.write_all(
        format!("HTTP/1.1 {status} \r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n{filling}\r\n{body}",body.len()).as_bytes(),
    )
    .await?;
    io.shutdown().await?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_ambiguous_request_framing() {
        for header in [
            "Content-Length: 1\r\nContent-Length: 1",
            "Transfer-Encoding: chunked",
            "Content-Length : 1",
            "X-Relay-Secret: a\r\nX-Relay-Secret: b",
            "X-Relay-Secret: a\r\n b",
        ] {
            let request = format!("POST /command HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n");
            assert!(parse(request.as_bytes(), &[], None).is_err());
        }
    }
    #[test]
    fn stats_and_commands_have_separate_permissions() {
        let keys = ["command".to_string()];
        let get = b"GET /stats HTTP/1.1\r\nHost: local\r\nX-Relay-Secret: reader\r\n\r\n";
        let post=b"POST /command HTTP/1.1\r\nHost: local\r\nX-Relay-Secret: reader\r\nContent-Length: 1\r\n\r\n";
        assert!(matches!(
            parse(get, &keys, Some("reader")),
            Ok(Action::Stats)
        ));
        assert!(matches!(parse(get, &keys, None), Ok(Action::Status(403))));
        assert!(matches!(
            parse(post, &keys, Some("reader")),
            Ok(Action::Status(403))
        ));
    }
    #[test]
    fn health_tells_when_seven_in_ten_places_are_taken() {
        assert_eq!(occupancy(1399), "");
        assert_eq!(occupancy(1400), "X-Relay-Filling: 1\r\n");
    }
    #[test]
    fn probe_charges_live_queue_and_removes_subscription() {
        let mut r = Router::default();
        let all = r.global.clone().try_acquire_many_owned(128 << 20).unwrap();
        assert!(!loopback(&mut r));
        drop(all);
        assert!(loopback(&mut r));
        assert!(r.peers.is_empty());
    }
}
