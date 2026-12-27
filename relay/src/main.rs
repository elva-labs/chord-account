//! RELAY_HOST is the expected SNI name. CERT_FILE and KEY_FILE hold PEM.
//! CHECK_URL is the verified HTTPS endpoint. CHECK_SECRET_FILE holds its
//! header value. COMMAND_SECRET_FILE accepts one value per line, up to two
//! during rotation. Each secret is at least 32 bytes.
//! Run in a dedicated Linux cgroup v2 service with MemoryMax=700M.
use relay::{check::Https, server::Server};
use std::{env, fs, process::ExitCode};
use subtle::ConstantTimeEq;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

async fn run() -> Option<()> {
    let read = |name| env::var(name).ok();
    let secrets = |name| fs::read_to_string(read(name)?).ok();
    let outbound = secrets("CHECK_SECRET_FILE")?;
    let inbound: Vec<String> = secrets("COMMAND_SECRET_FILE")?
        .lines()
        .map(String::from)
        .collect();
    if inbound
        .iter()
        .any(|s| bool::from(s.as_bytes().ct_eq(outbound.trim().as_bytes())))
    {
        return None;
    }
    let check = Https::new(&read("CHECK_URL")?, outbound.trim())?;
    let certs = CertificateDer::pem_file_iter(read("CERT_FILE")?)
        .ok()?
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let key = PrivateKeyDer::from_pem_file(read("KEY_FILE")?).ok()?;
    let server = Server::new(check, read("RELAY_HOST")?, inbound, certs, key).ok()?;
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", 443)).await.ok()?;
    server.serve(listener).await.ok()
}

#[tokio::main]
async fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("relay panic")));
    match run().await {
        Some(()) => ExitCode::SUCCESS,
        None => ExitCode::FAILURE,
    }
}
