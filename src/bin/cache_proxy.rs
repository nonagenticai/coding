//! `coding-cache-proxy` — the storage-only signing proxy native sidecar of a job Pod.
//!
//! It reads its configuration only from its own container environment, listens on a loopback
//! address, and serves the closed policy in [`coding::cache_proxy`]. It never runs job code and
//! never reads the job spec.

use std::process::ExitCode;
use std::time::Duration;

use coding::cache_proxy::{DEFAULT_LISTEN, ENV_HOST, ENV_LISTEN, ProxyConfig};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    if let Some(first) = arguments.next() {
        match first.as_str() {
            "--version" | "-V" => {
                println!("coding-cache-proxy {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--healthcheck" => {
                return if healthcheck().await {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                };
            }
            "--help" | "-h" => {
                println!(
                    "coding-cache-proxy {version}\n\n\
                     In a Pod: reads its fixed environment and serves the loopback cache proxy.\n\n\
                     Usage:\n  \
                     coding-cache-proxy               run the proxy\n  \
                     coding-cache-proxy --healthcheck  probe GET /healthz and exit 0 when answered\n  \
                     coding-cache-proxy --version      print the version\n",
                    version = env!("CARGO_PKG_VERSION"),
                );
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("coding-cache-proxy: unexpected argument");
                return ExitCode::from(2);
            }
        }
    }

    let Ok(config) = ProxyConfig::from_env() else {
        eprintln!("coding-cache-proxy: invalid configuration");
        return ExitCode::from(2);
    };
    let Ok(listener) = tokio::net::TcpListener::bind(config.listen).await else {
        eprintln!("coding-cache-proxy: could not bind the listen address");
        return ExitCode::FAILURE;
    };
    let app = coding::cache_proxy::router(config);
    if axum::serve(listener, app).await.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn healthcheck() -> bool {
    let listen = std::env::var(ENV_LISTEN).unwrap_or_else(|_| DEFAULT_LISTEN.to_owned());
    let Ok(address) = listen.parse::<std::net::SocketAddr>() else {
        return false;
    };
    let host = std::env::var(ENV_HOST).unwrap_or(listen);
    let request = format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let connect = tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(address));
    let Ok(Ok(mut stream)) = connect.await else {
        return false;
    };
    if tokio::time::timeout(
        Duration::from_millis(500),
        stream.write_all(request.as_bytes()),
    )
    .await
    .is_err()
    {
        return false;
    }
    let mut response = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_millis(1000),
        stream.read_to_end(&mut response),
    );
    if !matches!(read.await, Ok(Ok(_))) {
        return false;
    }
    let text = String::from_utf8_lossy(&response);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1));
    proxy_answered(status)
}

/// Liveness only asks whether the proxy loop answers. `/healthz` itself reports readiness: a
/// missing optional credential Secret makes it answer 503, and the runner then runs uncached.
/// Treating that degraded answer as alive keeps the native sidecar's liveness probe from
/// restarting (and spamming) while the Secret is unprovisioned.
fn proxy_answered(status: Option<&str>) -> bool {
    matches!(status, Some("200" | "503"))
}

#[cfg(test)]
mod tests {
    use super::proxy_answered;

    #[test]
    fn liveness_accepts_ready_and_degraded_responses() {
        assert!(proxy_answered(Some("200")));
        assert!(
            proxy_answered(Some("503")),
            "an unprovisioned optional credential Secret is degraded, not dead"
        );
        assert!(!proxy_answered(Some("500")));
        assert!(!proxy_answered(None));
    }
}
