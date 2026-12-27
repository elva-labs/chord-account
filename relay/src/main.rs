//! RELAY_HOST is the expected SNI name. CERT_FILE and KEY_FILE hold PEM.
//! CHECK_URL is the verified HTTPS endpoint. CHECK_SECRET_FILE holds its
//! header value. COMMAND_SECRET_FILE accepts one value per line, up to two
//! during rotation. Each secret is at least 32 bytes.
//! Run in a dedicated Linux cgroup v2 service with MemoryMax=700M.
use relay::{check::Https, server::Server};
use std::{env, fs, process::ExitCode};
use subtle::ConstantTimeEq;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

async fn run() -> Result<(), &'static str> {
    if rlimit::Resource::NOFILE.get().map_err(|_| "nofile_read")?.0 < 4096 {
        return Err("nofile_below_4096");
    }
    let read = |name| env::var(name).map_err(|_| name);
    let secrets = |name| fs::read_to_string(read(name)?).map_err(|_| name);
    let outbound = secrets("CHECK_SECRET_FILE")?;
    let inbound: Vec<String> = secrets("COMMAND_SECRET_FILE")?
        .lines()
        .map(String::from)
        .collect();
    if inbound
        .iter()
        .any(|s| bool::from(s.as_bytes().ct_eq(outbound.trim().as_bytes())))
    {
        return Err("duplicate_secret");
    }
    let check = Https::new(&read("CHECK_URL")?, outbound.trim()).ok_or("check_config")?;
    let certs = CertificateDer::pem_file_iter(read("CERT_FILE")?)
        .map_err(|_| "cert_file")?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "cert_pem")?;
    let key = PrivateKeyDer::from_pem_file(read("KEY_FILE")?).map_err(|_| "key_file")?;
    let server = Server::new(check, read("RELAY_HOST")?, inbound, certs, key)
        .map_err(|_| "server_config")?;
    let clients = tokio::net::TcpListener::bind(("0.0.0.0", 443))
        .await
        .map_err(|_| "client_bind")?;
    let commands = tokio::net::TcpListener::bind(("0.0.0.0", 8443))
        .await
        .map_err(|_| "command_bind")?;
    server
        .serve(clients, commands)
        .await
        .map_err(|_| "listener")
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("relay panic");
        std::process::exit(1)
    }));
    let result = tokio::runtime::Runtime::new()
        .map_err(|_| "runtime")
        .and_then(|rt| rt.block_on(run()));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("relay failure {reason}");
            ExitCode::FAILURE
        }
    }
}
