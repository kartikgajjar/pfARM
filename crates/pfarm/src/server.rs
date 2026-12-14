//! `pfarm serve`: TLS listener on a current-thread tokio runtime.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::web::{self, AppState, ClientIp};

const MAX_CONNECTIONS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// hyper starts this timer whenever it waits for the next request head, so it also closes an
/// idle keep-alive connection after 10 s and frees its slot in the connection limit.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// From a complete request head to the end of its response (a stalled body, an unread response).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PER_ADDRESS: usize = 8;

pub fn run(config: &Config) -> Result<(), String> {
    let hash = crate::cred::read_hash_file(&config.hash_file)?;
    let names = crate::tls::router_names(config.listen.ip());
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
        display_utc_offset: config.display_utc_offset,
    });
    let identity = crate::identity::IdentityState::open(
        config.state_dir.join("identity"),
        &config.leases_file,
        config.identity_keep_days,
        config.identity_history_days,
        crate::identity::now_secs(),
        // F13, G1: neighbours on the WAN interface (or off the LAN interface) are not device
        // evidence, in every source and in the first-start seed.
        &crate::identity::collect::NeighFilter {
            wan_if: config.wan_if.clone(),
            lan_if: config.lan_if.clone(),
        },
    );
    let state = AppState::new(hash)
        .with_devices(crate::devices::DevicesState::new(
            config.leases_file.clone(),
            config.query_log.clone(),
        ))
        .with_traffic(traffic.clone())?
        .with_hash_file(config.hash_file.clone())?
        .with_identity(identity.clone())?;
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
        // Background tasks: the Traffic sampler, every 60 s.
        tokio::spawn(crate::traffic::run_sampler(traffic));
        // The second one: the identity collectors, every 30 s, their I/O on the blocking pool.
        let leases_file = config.leases_file.clone();
        tokio::spawn(crate::traffic::every(
            crate::identity::IDENTITY_TICK,
            move || identity.tick(&leases_file, crate::identity::now_secs()),
        ));
        accept_loop(listener, TlsAcceptor::from(tls), app, Limits::DEFAULT).await
    })
}

/// The limits of one listener; tests use shorter values.
#[derive(Clone, Copy)]
struct Limits {
    max_connections: usize,
    per_address: usize,
    handshake: Duration,
    header: Duration,
    request: Duration,
}

impl Limits {
    const DEFAULT: Limits = Limits {
        max_connections: MAX_CONNECTIONS,
        per_address: MAX_PER_ADDRESS,
        handshake: HANDSHAKE_TIMEOUT,
        header: HEADER_TIMEOUT,
        request: REQUEST_TIMEOUT,
    };
}

/// Open connections per client address; a guard releases its slot when dropped, however the
/// connection ends.
#[derive(Clone)]
struct PerAddress {
    max: usize,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct AddressSlot {
    ip: IpAddr,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl PerAddress {
    fn new(max: usize) -> Self {
        PerAddress {
            max,
            open: Arc::default(),
        }
    }

    fn acquire(&self, ip: IpAddr) -> Option<AddressSlot> {
        let ip = ip.to_canonical();
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let n = open.entry(ip).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(AddressSlot {
            ip,
            open: self.open.clone(),
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// Counts the requests of one connection that have a head but no finished response yet.
type Inflight = Arc<watch::Sender<usize>>;

struct InflightGuard(Inflight);

impl InflightGuard {
    fn new(gate: &Inflight) -> Self {
        gate.send_modify(|n| *n += 1);
        InflightGuard(gate.clone())
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

type BodyData = <axum::body::Body as hyper::body::Body>::Data;
type BodyError = <axum::body::Body as hyper::body::Body>::Error;

/// A response body that keeps its request counted until hyper drops it (end of response, or
/// the connection going away).
struct GuardedBody {
    inner: axum::body::Body,
    _guard: InflightGuard,
}

impl hyper::body::Body for GuardedBody {
    type Data = BodyData;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// The service of one connection: counts each request from its head to the end of its response.
struct Tracked {
    inner: TowerToHyperService<axum::Router>,
    gate: Inflight,
}

type TrackedFuture =
    Pin<Box<dyn Future<Output = Result<Response<axum::body::Body>, Infallible>> + Send>>;

impl hyper::service::Service<Request<Incoming>> for Tracked {
    type Response = Response<axum::body::Body>;
    type Error = Infallible;
    type Future = TrackedFuture;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        let guard = InflightGuard::new(&self.gate);
        let fut = self.inner.call(req);
        Box::pin(async move {
            let resp = fut.await?;
            Ok(resp.map(|inner| {
                axum::body::Body::new(GuardedBody {
                    inner,
                    _guard: guard,
                })
            }))
        })
    }
}

/// Returns when one request has been in flight for `limit` without finishing.
async fn request_deadline(mut rx: watch::Receiver<usize>, limit: Duration) {
    loop {
        let closed = rx.wait_for(|n| *n > 0).await.is_err();
        if closed {
            return std::future::pending().await;
        }
        let expired = tokio::time::timeout(limit, rx.wait_for(|n| *n == 0))
            .await
            .is_err();
        if expired {
            return;
        }
    }
}

/// Serves HTTP/1 on `io` until it ends, hyper gives up, or a request outlives `limits.request`.
async fn serve_http<IO>(io: IO, app: axum::Router, limits: Limits)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (tx, rx) = watch::channel(0usize);
    let service = Tracked {
        inner: TowerToHyperService::new(app),
        gate: Arc::new(tx),
    };
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header)
        .serve_connection(TokioIo::new(io), service);
    let mut conn = std::pin::pin!(conn);
    let mut deadline = std::pin::pin!(request_deadline(rx, limits.request));
    std::future::poll_fn(|cx| {
        if conn.as_mut().poll(cx).is_ready() || deadline.as_mut().poll(cx).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
    limits: Limits,
) -> Result<(), String> {
    let limit = Arc::new(Semaphore::new(limits.max_connections));
    let per_address = PerAddress::new(limits.per_address);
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
        // Before the TLS handshake: a client at its limit is closed at once.
        let Some(slot) = per_address.acquire(peer.ip()) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let app = app.clone().layer(axum::Extension(ClientIp(peer.ip())));
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            let Ok(Ok(tls)) = tokio::time::timeout(limits.handshake, acceptor.accept(stream)).await
            else {
                return;
            };
            serve_http(tls, app, limits).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn address_slots_are_per_address_and_released_on_drop() {
        let reg = PerAddress::new(8);
        let a = ip("192.0.2.10");
        let held: Vec<_> = (0..8).map(|_| reg.acquire(a).unwrap()).collect();
        assert!(reg.acquire(a).is_none(), "ninth from one address");
        let other = reg.acquire(ip("198.51.100.7"));
        assert!(other.is_some(), "another address is still served");
        let mut held = held;
        drop(held.pop());
        assert!(reg.acquire(a).is_some(), "a slot is free after a drop");
        drop(held);
        drop(other);
        assert!(reg.open.lock().unwrap().is_empty());
    }

    #[test]
    fn mapped_v4_address_counts_with_the_plain_one() {
        let reg = PerAddress::new(1);
        let _slot = reg.acquire(ip("192.0.2.10")).unwrap();
        assert!(reg.acquire(ip("::ffff:192.0.2.10")).is_none());
    }

    fn echo_app() -> axum::Router {
        axum::Router::new().route(
            "/echo",
            axum::routing::post(|body: String| async move { body }),
        )
    }

    fn short(request_ms: u64) -> Limits {
        Limits {
            request: Duration::from_millis(request_ms),
            ..Limits::DEFAULT
        }
    }

    /// One read without tokio's io-util: Ok(0) is end of stream.
    async fn read_some(s: &TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            s.readable().await?;
            match s.try_read(buf) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                other => return other,
            }
        }
    }

    async fn send(s: &TcpStream, mut data: &[u8]) {
        while !data.is_empty() {
            s.writable().await.unwrap();
            match s.try_write(data) {
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("write: {e}"),
            }
        }
    }

    /// A client socket and the task serving its peer end with `serve_http`.
    async fn served(limits: Limits) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, tokio::spawn(serve_http(server, echo_app(), limits)))
    }

    #[tokio::test]
    async fn stalled_request_body_is_disconnected() {
        let (client, task) = served(short(200)).await;
        send(
            &client,
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc",
        )
        .await;
        // The body never finishes: the server must close the connection by itself.
        let mut buf = [0u8; 512];
        let end = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match read_some(&client, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(end.is_ok(), "server closed the stalled connection");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn finished_request_is_answered_and_keep_alive_stays_open() {
        let (client, task) = served(short(200)).await;
        send(
            &client,
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
        )
        .await;
        let mut seen = Vec::new();
        let mut chunk = [0u8; 512];
        while !seen.ends_with(b"abc") {
            let n = read_some(&client, &mut chunk).await.unwrap();
            assert!(n > 0, "closed before the response ended");
            seen.extend_from_slice(&chunk[..n]);
        }
        assert!(seen.starts_with(b"HTTP/1.1 200"));
        // Idle after the response: the request limit no longer applies.
        let idle =
            tokio::time::timeout(Duration::from_millis(600), read_some(&client, &mut chunk)).await;
        assert!(idle.is_err(), "idle keep-alive connection was closed early");
        task.abort();
    }

    #[tokio::test]
    async fn ninth_connection_from_one_address_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let id = crate::tls::load_or_create(dir.path(), &["localhost".to_string()]).unwrap();
        let acceptor = TlsAcceptor::from(crate::tls::server_config(&id).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(accept_loop(listener, acceptor, echo_app(), Limits::DEFAULT));

        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(TcpStream::connect(addr).await.unwrap());
        }
        let mut buf = [0u8; 8];
        let ninth = TcpStream::connect(addr).await.unwrap();
        let refused = tokio::time::timeout(Duration::from_secs(5), read_some(&ninth, &mut buf))
            .await
            .expect("ninth connection was closed at once");
        assert!(matches!(refused, Ok(0) | Err(_)));

        // A slot is freed when a connection ends; the next connection is then kept open.
        drop(held.pop());
        let mut accepted = false;
        for _ in 0..50 {
            let next = TcpStream::connect(addr).await.unwrap();
            let r =
                tokio::time::timeout(Duration::from_millis(100), read_some(&next, &mut buf)).await;
            if r.is_err() {
                accepted = true;
                break;
            }
        }
        assert!(accepted, "slot was not freed");
        task.abort();
    }
}
