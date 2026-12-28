//! RELAY_HOST is the expected SNI name. CERT_FILE and KEY_FILE hold PEM.
//! CHECK_URL is the verified HTTPS endpoint. CHECK_SECRET_FILE holds its
//! header value. COMMAND_SECRET_FILE accepts one value per line, up to two
//! during rotation. STATS_SECRET_FILE enables the read-only load sampler.
//! Each secret is at least 32 bytes.
//! Run in a dedicated Linux cgroup v2 service with MemoryMax=700M.
use relay::{check::Https, server::Server};
use std::io::Write;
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
    let mut server = Server::new(check, read("RELAY_HOST")?, inbound, certs, key)
        .map_err(|_| "server_config")?;
    if env::var_os("STATS_SECRET_FILE").is_some() {
        let reader = secrets("STATS_SECRET_FILE")?.trim().to_owned();
        if bool::from(reader.as_bytes().ct_eq(outbound.trim().as_bytes())) {
            return Err("duplicate_secret");
        }
        Server::enable_stats(&mut server, reader).map_err(|_| "stats_config")?;
    }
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

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            let file = location
                .file()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("unknown");
            let _ = writeln!(std::io::stderr(), "relay panic {file}:{}", location.line());
        } else {
            let _ = writeln!(std::io::stderr(), "relay panic unknown");
        }
        std::process::exit(1)
    }));
}
fn main() -> ExitCode {
    install_panic_hook();
    let result = tokio::runtime::Runtime::new()
        .map_err(|_| "runtime")
        .and_then(|rt| rt.block_on(run()));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = writeln!(std::io::stderr(), "relay failure {reason}");
            ExitCode::FAILURE
        }
    }
}

#[test]
fn panic_reports_location_without_payload() {
    if env::var_os("RELAY_PANIC_CHILD").is_some() {
        install_panic_hook();
        panic!("payload must stay private");
    }
    let result = std::process::Command::new(env::current_exe().unwrap())
        .args(["--exact", "panic_reports_location_without_payload"])
        .env("RELAY_PANIC_CHILD", "1")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    let line = String::from_utf8(result.stderr).unwrap();
    assert!(
        line.trim()
            .strip_prefix("relay panic main.rs:")
            .unwrap()
            .parse::<u32>()
            .is_ok()
    );
}
