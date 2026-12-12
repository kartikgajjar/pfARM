//! `pfarm serve`: TLS listener on a current-thread tokio runtime.

use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::web::{self, AppState, ClientIp};

const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// hyper starts this timer whenever it waits for the next request head, so it also closes an
/// idle keep-alive connection after 10 s and frees its slot in the connection limit.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

pub fn run(config: &Config) -> Result<(), String> {
    let hash = crate::cred::read_hash_file(&config.hash_file)?;
    let mut names = vec!["localhost".to_string()];
    if !config.listen.ip().is_unspecified() {
        names.push(config.listen.ip().to_string());
    }
    let identity = crate::tls::load_or_create(&config.state_dir, &names)?;
    let tls = crate::tls::server_config(&identity)?;
    let traffic = crate::traffic::Traffic::new(crate::traffic::TrafficConfig {
        helper_socket: config.helper_socket.clone(),
        leases_file: config.leases_file.clone(),
        query_log: config.query_log.clone(),
        history_dir: config.state_dir.join("history"),
        wan_if: config.wan_if.clone(),
        lan_if: config.lan_if.clone(),
        apps_file: crate::apps::DEFAULT_OVERRIDE.into(),
    });
    let state = AppState::new(hash)
        .with_devices(crate::devices::DevicesState::new(
            config.leases_file.clone(),
            config.query_log.clone(),
        ))
        .with_traffic(traffic.clone())?;
    state.set_helper_socket(&config.helper_socket);
    let app = web::router(state);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    runtime.block_on(async move {
        let listener = TcpListener::bind(config.listen)
            .await
            .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;
        eprintln!("pfarm: serving https on {}", config.listen);
        // The one background task: the Traffic sampler, every 60 s.
        tokio::spawn(crate::traffic::run_sampler(traffic));
        accept_loop(listener, TlsAcceptor::from(tls), app).await
    })
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
) -> Result<(), String> {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let permit = limit
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| format!("accept: {e}"))?;
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Transient (for example out of file descriptors): back off briefly.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone().layer(axum::Extension(ClientIp(peer.ip())));
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
            else {
                return;
            };
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
                .await;
        });
    }
}
