//! Frames and 5 KB units for traffic of the shapes Chord's protocol sends, with and without batching and zstd.
//!
//! The lines are made to the shapes Chord's core serialises (`integrated_event`, `pty_output`, the `hello` answer,
//! `file_read`, `git_diff`, `read_media`); their content is stand-in text of realistic compressibility, read from
//! Rust sources on this machine.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::{RngExt, SeedableRng};
use serde_json::json;

const UNIT: usize = 5 * 1024;
const HEADER: usize = 26;
const TAG: usize = 16;
const FRAME_MAX: usize = 120 * 1024;
const BATCH_BYTES: usize = 4800;

/// One record as it would be sent, at a time in milliseconds from the start.
struct Rec {
    at: u64,
    /// The record as today's JSON line.
    line: Vec<u8>,
    /// The record as the relay would carry it: a pty's raw bytes in place of base64 inside JSON.
    raw: Vec<u8>,
}

fn source_text(bytes: usize) -> String {
    let mut out = String::new();
    let roots = [std::env::var("HOME").unwrap_or_default() + "/.cargo/registry/src"];
    let mut stack: Vec<std::path::PathBuf> = roots.iter().map(Into::into).collect();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                out.push_str(&text);
                if out.len() >= bytes {
                    out.truncate(bytes);
                    while !out.is_char_boundary(out.len()) {
                        out.pop();
                    }
                    return out;
                }
            }
        }
    }
    out
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn event(name: &str, payload: serde_json::Value, seq: u64) -> Vec<u8> {
    format!(r#"{{"event":"{name}","payload":{payload},"seq":{seq}}}"#).into_bytes()
}

fn pty(at: u64, data: &[u8], offset: u64) -> Rec {
    let line = format!(
        r#"{{"event":"pty_output","payload":{{"id":"pty-3","data":"{}","offset":{offset}}}}}"#,
        STANDARD.encode(data)
    );
    let mut raw = Vec::new();
    raw.push(5u8);
    raw.extend_from_slice(b"pty-3");
    raw.extend_from_slice(&offset.to_be_bytes());
    raw.extend_from_slice(data);
    Rec {
        at,
        line: record(1, line.as_bytes()),
        raw: record(2, &raw),
    }
}

fn line(at: u64, line: Vec<u8>) -> Rec {
    let r = record(1, &line);
    Rec {
        at,
        line: r.clone(),
        raw: r,
    }
}

/// The frames a sender makes of the records, each frame's plaintext size.
fn frames(recs: &[Rec], raw: bool, batch: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut open: Option<(u64, Vec<u8>)> = None;
    let flush = |open: &mut Option<(u64, Vec<u8>)>, out: &mut Vec<Vec<u8>>| {
        if let Some((_, buf)) = open.take() {
            for part in buf.chunks(FRAME_MAX) {
                out.push(part.to_vec());
            }
        }
    };
    for r in recs {
        let bytes = if raw { &r.raw } else { &r.line };
        if !batch {
            for part in bytes.chunks(FRAME_MAX) {
                out.push(part.to_vec());
            }
            continue;
        }
        if let Some((start, _)) = &open
            && r.at >= start + batch_ms()
        {
            flush(&mut open, &mut out);
        }
        let entry = open.get_or_insert((r.at, Vec::new()));
        entry.1.extend_from_slice(bytes);
        if entry.1.len() >= BATCH_BYTES {
            flush(&mut open, &mut out);
        }
    }
    flush(&mut open, &mut out);
    out
}

/// The longest a sender holds records back, `SPIKE_BATCH_MS` or 25.
fn batch_ms() -> u64 {
    std::env::var("SPIKE_BATCH_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25)
}

fn units(size: usize) -> usize {
    size.div_ceil(UNIT).max(1)
}

fn sealed(plain: &[u8], zstd: bool) -> usize {
    let body = if zstd && plain.len() > 512 {
        let packed = zstd::bulk::compress(plain, 3).unwrap();
        // Compressed only when it saves a unit.
        if units(packed.len() + 1 + HEADER + TAG) < units(plain.len() + 1 + HEADER + TAG) {
            packed.len()
        } else {
            plain.len()
        }
    } else {
        plain.len()
    };
    1 + body + HEADER + TAG
}

fn measure(name: &str, recs: &[Rec], seconds: f64) {
    let mut variants = serde_json::Map::new();
    for (key, raw, batch, zstd) in [
        ("lines_each_frame", false, false, false),
        ("records_each_frame", true, false, false),
        ("batched", true, true, false),
        ("batched_zstd", true, true, true),
    ] {
        let fs = frames(recs, raw, batch);
        let sizes: Vec<usize> = fs.iter().map(|f| sealed(f, zstd)).collect();
        let u: usize = sizes.iter().map(|s| units(*s)).sum();
        let bytes: usize = sizes.iter().sum();
        variants.insert(
            key.into(),
            json!({
                "frames": fs.len(), "units": u, "bytes": bytes,
                "units_per_frame": (u as f64 / fs.len() as f64 * 100.0).round() / 100.0,
                "frames_per_s": if seconds > 0.0 { (fs.len() as f64 / seconds * 10.0).round() / 10.0 } else { 0.0 },
            }),
        );
    }
    let line_bytes: usize = recs.iter().map(|r| r.line.len() - 5).sum();
    println!(
        "{}",
        json!({ "test": "units", "scenario": name, "records": recs.len(), "line_bytes": line_bytes, "seconds": seconds, "variants": variants })
    );
}

pub fn run() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    let text = source_text(6 * 1024 * 1024);
    let words: Vec<&str> = text
        .split_whitespace()
        .filter(|w| w.len() < 14)
        .take(200_000)
        .collect();

    // A streaming reply: one integrated_event per model delta, 30 a second on average, for 60 s.
    let mut recs = Vec::new();
    let mut at = 0f64;
    let mut seq = 48_000;
    while at < 60_000.0 {
        at += -33.0 * (1.0 - rng.random::<f64>()).ln();
        let n = rng.random_range(1..4);
        let delta: Vec<&str> = (0..n)
            .map(|_| words[rng.random_range(0..words.len())])
            .collect();
        let payload = json!({ "id": "7c1e9a52b0d44e0f", "type": "text", "block": "msg_01XyZ4kQ:0", "parent": null, "text": format!(" {}", delta.join(" ")), "done": false });
        seq += 1;
        recs.push(line(at as u64, event("integrated_event", payload, seq)));
    }
    measure("streaming reply, 60 s at 30 deltas/s", &recs, 60.0);

    // `yes` for 10 s: the pty reader's 64 KiB reads, as fast as the 400 KB/s pace lets them go.
    let chunk: Vec<u8> = b"y\n".repeat(32 * 1024);
    let recs: Vec<Rec> = (0..61u64)
        .map(|i| pty(i * 164, &chunk, i * 65536))
        .collect();
    measure("terminal under yes, 4 MB", &recs, 10.0);

    // A build log: 20 reads a second of 200 B to 4 KB of compiler output, for 60 s.
    let mut recs = Vec::new();
    let mut offset = 0u64;
    for i in 0..1200u64 {
        let mut chunk = String::new();
        let target = rng.random_range(200..4096);
        while chunk.len() < target {
            let w = words[rng.random_range(0..words.len())];
            chunk.push_str(&format!("   Compiling {w} v{}.{}.{} (registry+https://github.com/rust-lang/crates.io-index)\r\n", rng.random_range(0..3), rng.random_range(0..40), rng.random_range(0..12)));
        }
        recs.push(pty(i * 50, chunk.as_bytes(), offset));
        offset += chunk.len() as u64;
    }
    measure("build log, 60 s", &recs, 60.0);

    // The hello answer a desktop gets when it is not resumed, with ten sessions running, then resumed.
    let sessions: Vec<_> = (0..5).map(|i| json!({ "id": format!("{:016x}", rng.random::<u64>()), "kind": "integrated", "sessionId": format!("{:08x}-1c2d-4e5f-8a9b-{:012x}", rng.random::<u32>(), i), "state": "running", "about": { "agent": "claude", "project": "/home/ada/src/chord", "cwd": "/home/ada/src/chord", "title": "Fix the reconnect after sleep in the relay transport", "model": "claude-opus-5-5", "startedBy": "studio" } })).collect();
    let ptys: Vec<_> = (0..5).map(|i| json!({ "id": format!("pty-{i}"), "start": 0, "end": 18_432 * (i + 1), "about": { "agent": "shell", "project": "/home/ada/src/chord", "cwd": "/home/ada/src/chord/src-tauri", "title": "cargo watch" }, "startedBy": "studio", "startedAt": 1_733_990_000_000u64, "shell": "/bin/zsh" })).collect();
    let hello = json!({ "id": 1, "result": { "protocol": 1, "version": "1.0.0-beta.21", "instance": "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "seq": 48213, "resumed": false, "clients": [{ "client": "c-1a2b", "label": "studio", "since": 1_733_990_000_000u64 }], "sessions": { "integrated": sessions, "ptys": ptys, "stopped": [] } } });
    measure(
        "hello answer, ten sessions, not resumed",
        &[line(0, hello.to_string().into_bytes())],
        0.0,
    );
    let resumed = json!({ "id": 1, "result": { "protocol": 1, "version": "1.0.0-beta.21", "instance": "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "seq": 48213, "resumed": true, "clients": [{ "client": "c-1a2b", "label": "studio", "since": 1_733_990_000_000u64 }] } });
    measure(
        "hello answer, resumed",
        &[line(0, resumed.to_string().into_bytes())],
        0.0,
    );

    // A 4 MiB source file read.
    let file = &text[..4 * 1024 * 1024];
    let answer = json!({ "id": 9, "result": { "text": file, "stamp": "3f2a9c" } });
    measure(
        "file_read of 4 MiB",
        &[line(0, answer.to_string().into_bytes())],
        0.0,
    );

    // A 4,000-line diff.
    let lines: Vec<_> = text.lines().take(4000).enumerate().map(|(i, l)| {
        let kind = ["ctx", "ctx", "add", "del"][i % 4];
        json!({ "kind": kind, "text": l, "old": if kind == "add" { None } else { Some(i) }, "new": if kind == "del" { None } else { Some(i) } })
    }).collect();
    let diff =
        json!({ "id": 12, "result": { "lines": lines, "binary": false, "truncated": false } });
    measure(
        "git_diff of 4,000 lines",
        &[line(0, diff.to_string().into_bytes())],
        0.0,
    );

    // An 8 MiB image, already compressed, base64 in one answer.
    let image: Vec<u8> = (0..8 * 1024 * 1024).map(|_| rng.random::<u8>()).collect();
    let media = json!({ "id": 14, "result": { "mime": "image/png", "data": STANDARD.encode(&image), "size": image.len() } });
    measure(
        "read_media of an 8 MiB image",
        &[line(0, media.to_string().into_bytes())],
        0.0,
    );

    // Keystrokes: pty_write of one character and its answer, typed at 5 a second for 60 s.
    let mut recs = Vec::new();
    for i in 0..300u64 {
        recs.push(line(
            i * 200,
            format!(r#"{{"id":{i},"method":"pty_write","params":{{"id":"pty-3","data":"l"}}}}"#)
                .into_bytes(),
        ));
    }
    measure("typing, 5 keys/s for 60 s (one direction)", &recs, 60.0);
}
