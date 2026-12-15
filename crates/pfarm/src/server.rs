//! `pfarm serve`: TLS listener on a current-thread tokio runtime.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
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

/// Longest request head the plain HTTP path reads.
const PLAIN_HEAD_MAX: usize = 4096;

/// Reads the plain request head (up to the blank line, at most `PLAIN_HEAD_MAX` bytes in total).
/// None: the peer closed, failed, or sent a longer head. No body is read.
async fn read_plain_head(stream: &TcpStream) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; PLAIN_HEAD_MAX];
    let mut len = 0;
    loop {
        stream.readable().await.ok()?;
        match stream.try_read(&mut buf[len..]) {
            Ok(0) => return None,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
        if buf[..len].windows(4).any(|w| w == b"\r\n\r\n") {
            buf.truncate(len);
            return Some(buf);
        }
        if len == PLAIN_HEAD_MAX {
            return None;
        }
    }
}

/// The value of the first Host header of a request head, whitespace around it removed.
fn host_header(head: &[u8]) -> Option<&[u8]> {
    // The first line is the request line.
    // Lines end with CRLF only, so a lone CR or LF stays inside the value and fails the check.
    let mut lines = Vec::new();
    let mut from = 0;
    for i in 0..head.len().saturating_sub(1) {
        if &head[i..i + 2] == b"\r\n" {
            lines.push(&head[from..i]);
            from = i + 2;
        }
    }
    lines.push(&head[from..]);
    lines.into_iter().skip(1).find_map(|line| {
        let colon = line.iter().position(|&b| b == b':')?;
        if !line[..colon].eq_ignore_ascii_case(b"host") {
            return None;
        }
        let value = &line[colon + 1..];
        let start = value.iter().position(|b| !matches!(b, b' ' | b'\t'));
        let end = value.iter().rposition(|b| !matches!(b, b' ' | b'\t'));
        Some(match (start, end) {
            (Some(s), Some(e)) => &value[s..=e],
            _ => &value[..0],
        })
    })
}

/// A Host value that may go into `Location`: 1 to 255 bytes of letters, digits, `.`, `-`, `:`, `[`, `]`.
fn host_allowed(host: &[u8]) -> bool {
    (1..=255).contains(&host.len())
        && host
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// The reply to a plain HTTP request head: a 301 to `https://<host>/`, with the Host value when it
/// is allowed and the listen address otherwise; a bare 400 when neither is usable.
fn plain_reply(head: &[u8], listen: Option<SocketAddr>) -> Vec<u8> {
    let host = host_header(head)
        .filter(|h| host_allowed(h))
        .map(|h| String::from_utf8_lossy(h).into_owned())
        .or_else(|| {
            listen
                .filter(|a| !a.ip().is_unspecified())
                .map(|a| a.to_string())
        });
    match host {
        Some(host) => format!(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{host}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        None => "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string(),
    }
    .into_bytes()
}

/// Writes all of `data` (tokio's io-util feature is not enabled).
async fn write_all(stream: &TcpStream, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Most bytes the plain path reads and discards after its reply.
const PLAIN_DRAIN_MAX: usize = 64 * 1024;

/// After the plain reply: shuts down the write side (FIN), then reads and discards what the client
/// still sends (a request body) until EOF or `PLAIN_DRAIN_MAX` bytes, so the close does not reset
/// the connection and lose the reply. The caller bounds it by the deadline and drops the stream.
async fn shutdown_and_drain(stream: &mut TcpStream) {
    use tokio::io::AsyncWrite;
    if std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown(cx))
        .await
        .is_err()
    {
        return;
    }
    let mut buf = vec![0u8; 4096];
    let mut total = 0;
    while total < PLAIN_DRAIN_MAX {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut buf) {
            Ok(0) => return,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
}

/// What the first byte of a connection says.
enum Start {
    Tls,
    Plain(Vec<u8>),
    Close,
}

/// Looks at the first byte without consuming it, then (for plain HTTP) reads the request head,
/// all before `deadline`.
async fn classify(stream: &TcpStream, deadline: tokio::time::Instant) -> Start {
    let mut first = [0u8; 1];
    match tokio::time::timeout_at(deadline, stream.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return Start::Close,
    }
    match first[0] {
        0x16 => Start::Tls,
        b'A'..=b'Z' => match tokio::time::timeout_at(deadline, read_plain_head(stream)).await {
            Ok(Some(head)) => Start::Plain(head),
            _ => Start::Close,
        },
        _ => Start::Close,
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: axum::Router,
    limits: Limits,
) -> Result<(), String> {
    let listen = listener.local_addr().ok();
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
            // One deadline for the peek, the TLS accept and the whole plain path.
            let deadline = tokio::time::Instant::now() + limits.handshake;
            let mut stream = stream;
            match classify(&stream, deadline).await {
                Start::Tls => {
                    let Ok(Ok(tls)) =
                        tokio::time::timeout_at(deadline, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    serve_http(tls, app, limits).await;
                }
                Start::Plain(head) => {
                    let reply = plain_reply(&head, listen);
                    if let Ok(Ok(())) =
                        tokio::time::timeout_at(deadline, write_all(&stream, &reply)).await
                    {
                        let _ = tokio::time::timeout_at(deadline, shutdown_and_drain(&mut stream))
                            .await;
                    }
                }
                Start::Close => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

        // A slot is freed when a connection ends. The freed slot is shown by an answer: a plain
        // request on a kept connection gets the 301, a refused one reads EOF (or a reset) with no
        // bytes. No read window decides it; the whole retry is bounded by 5 s.
        drop(held.pop());
        let answered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let next = TcpStream::connect(addr).await.unwrap();
                try_send(&next, b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n").await;
                let seen = read_until_close(&next).await;
                if seen.starts_with(b"HTTP/1.1 301") {
                    return;
                }
                assert!(seen.is_empty(), "unexpected reply {seen:?}");
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(answered.is_ok(), "freed slot never answered within 5 s");
        task.abort();
    }

    /// Like `send`, but a refused connection may fail the write: errors end it quietly.
    async fn try_send(s: &TcpStream, mut data: &[u8]) {
        while !data.is_empty() {
            if s.writable().await.is_err() {
                return;
            }
            match s.try_write(data) {
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
    }

    /// Everything read until EOF or an error (a reset), with no time limit of its own.
    async fn read_until_close(s: &TcpStream) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            match read_some(s, &mut chunk).await {
                Ok(0) | Err(_) => return seen,
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// A running `accept_loop` on 127.0.0.1:0 with its certificate (PEM).
    async fn listening(limits: Limits) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
        let dir = tempfile::tempdir().unwrap();
        let id = crate::tls::load_or_create(dir.path(), &["localhost".to_string()]).unwrap();
        let acceptor = TlsAcceptor::from(crate::tls::server_config(&id).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = accept_loop(listener, acceptor, echo_app(), limits).await;
        });
        (addr, id.cert_pem, task)
    }

    /// Everything the server sends until it closes (a reset counts as a close).
    async fn read_to_close(s: &TcpStream, within: Duration) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut chunk = [0u8; 512];
        let end = tokio::time::timeout(within, async {
            loop {
                match read_some(s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        assert!(end.is_ok(), "server did not close in time");
        seen
    }

    fn handshake_ms(ms: u64) -> Limits {
        Limits {
            handshake: Duration::from_millis(ms),
            ..Limits::DEFAULT
        }
    }

    const TLS_REPLY_400: &[u8] =
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    #[tokio::test]
    async fn plain_http_request_is_redirected_to_https_and_closed() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        let client = TcpStream::connect(addr).await.unwrap();
        send(
            &client,
            b"GET /login HTTP/1.1\r\nhOsT:  192.0.2.1:8443 \r\nAccept: */*\r\n\r\n",
        )
        .await;
        let seen = read_to_close(&client, Duration::from_secs(5)).await;
        assert_eq!(
            seen,
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://192.0.2.1:8443/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        task.abort();
    }

    #[tokio::test]
    async fn plain_request_without_host_uses_the_listen_address() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        let client = TcpStream::connect(addr).await.unwrap();
        send(&client, b"GET / HTTP/1.0\r\n\r\n").await;
        let seen = String::from_utf8(read_to_close(&client, Duration::from_secs(5)).await).unwrap();
        assert!(seen.starts_with("HTTP/1.1 301 Moved Permanently\r\n"));
        assert!(seen.contains(&format!("Location: https://{addr}/\r\n")));
        task.abort();
    }

    #[test]
    fn unusable_host_never_reaches_location() {
        let listen: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let long = "a".repeat(256);
        let bad: Vec<Vec<u8>> = vec![
            b"GET / HTTP/1.1\r\nHost: evil.example\nSet-Cookie: x=1\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: evil.example\rX: y\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: evil.example/path\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: user@evil.example\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: evil.example x\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost:\r\n\r\n".to_vec(),
            format!("GET / HTTP/1.1\r\nHost: {long}\r\n\r\n").into_bytes(),
        ];
        for head in bad {
            let reply = String::from_utf8(plain_reply(&head, Some(listen))).unwrap();
            assert_eq!(
                reply,
                "HTTP/1.1 301 Moved Permanently\r\nLocation: https://127.0.0.1:8443/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "head {:?}",
                String::from_utf8_lossy(&head)
            );
        }
        // 255 bytes are still fine.
        let edge = "a".repeat(255);
        let head = format!("GET / HTTP/1.1\r\nHost: {edge}\r\n\r\n");
        let reply = String::from_utf8(plain_reply(head.as_bytes(), Some(listen))).unwrap();
        assert!(reply.contains(&format!("Location: https://{edge}/\r\n")));
    }

    #[test]
    fn unspecified_listen_address_without_usable_host_gets_a_bare_400() {
        let any4: SocketAddr = "0.0.0.0:8443".parse().unwrap();
        let any6: SocketAddr = "[::]:8443".parse().unwrap();
        for listen in [any4, any6] {
            for head in [
                &b"GET / HTTP/1.1\r\n\r\n"[..],
                b"GET / HTTP/1.1\r\nHost: a/b\r\n\r\n",
            ] {
                assert_eq!(plain_reply(head, Some(listen)), TLS_REPLY_400);
            }
            // A usable Host still redirects.
            let ok = plain_reply(
                b"GET / HTTP/1.1\r\nHost: 203.0.113.5:8443\r\n\r\n",
                Some(listen),
            );
            assert!(ok.starts_with(b"HTTP/1.1 301 "));
        }
        assert_eq!(plain_reply(b"GET / HTTP/1.1\r\n\r\n", None), TLS_REPLY_400);
    }

    #[test]
    fn ipv6_listen_address_is_bracketed() {
        let listen: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
        let reply =
            String::from_utf8(plain_reply(b"GET / HTTP/1.1\r\n\r\n", Some(listen))).unwrap();
        assert!(reply.contains("Location: https://[2001:db8::1]:8443/\r\n"));
        let host = plain_reply(b"GET / HTTP/1.1\r\nHost: [2001:db8::2]:8443\r\n\r\n", None);
        assert!(String::from_utf8(host)
            .unwrap()
            .contains("Location: https://[2001:db8::2]:8443/\r\n"));
    }

    #[tokio::test]
    async fn tls_client_still_reaches_the_app_after_the_peek() {
        use tokio_rustls::rustls::pki_types::pem::PemObject;
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::rustls::{crypto::ring, ClientConfig, RootCertStore};

        let (addr, cert_pem, task) = listening(Limits::DEFAULT).await;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        // rustls deprecates `crypto::ring::default_provider` (no post-quantum key exchange); the
        // server uses the same ring provider, and this test client only needs to reach it.
        #[allow(deprecated)]
        let provider = ring::default_provider();
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let request: &[u8] =
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
        let mut sent = 0;
        while sent < request.len() {
            sent += std::future::poll_fn(|cx| Pin::new(&mut tls).poll_write(cx, &request[sent..]))
                .await
                .unwrap();
        }
        let mut out = Vec::new();
        let read = async {
            loop {
                let mut chunk = [0u8; 512];
                let mut buf = ReadBuf::new(&mut chunk);
                let got = std::future::poll_fn(|cx| Pin::new(&mut tls).poll_read(cx, &mut buf))
                    .await
                    .map(|()| buf.filled().len());
                match got {
                    Ok(n) if n > 0 => out.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), read).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 200"), "got {text:?}");
        assert!(text.ends_with("abc"));
        task.abort();
    }

    #[tokio::test]
    async fn other_first_bytes_are_closed_without_a_reply() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        for first in [
            &b"get / HTTP/1.1\r\n\r\n"[..],
            b"\x00\x01\x02",
            b"\x17\x03\x03",
        ] {
            let client = TcpStream::connect(addr).await.unwrap();
            send(&client, first).await;
            assert!(read_to_close(&client, Duration::from_secs(5))
                .await
                .is_empty());
        }
        task.abort();
    }

    #[tokio::test]
    async fn silent_or_unfinished_plain_client_is_closed_within_the_handshake_limit() {
        let (addr, _, task) = listening(handshake_ms(300)).await;
        // The close is bounded by the limit plus 1 s.
        let within = Duration::from_millis(300 + 1000);
        // Sends nothing.
        let silent = TcpStream::connect(addr).await.unwrap();
        assert!(read_to_close(&silent, within).await.is_empty());
        // Starts a head and never ends it.
        let slow = TcpStream::connect(addr).await.unwrap();
        send(&slow, b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n").await;
        assert!(read_to_close(&slow, within).await.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn late_tls_start_then_stall_is_closed_within_one_handshake_limit() {
        // The TLS accept after the peek runs under the deadline taken before the peek: a client
        // that sends 0x16 after 0.7 of the limit and stalls is closed about one limit from
        // connect, not two.
        let limit = Duration::from_millis(1000);
        let (addr, _, task) = listening(handshake_ms(1000)).await;
        let start = tokio::time::Instant::now();
        let client = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(limit * 7 / 10).await;
        send(&client, &[0x16]).await;
        let left = (limit * 3 / 2).saturating_sub(start.elapsed());
        assert!(read_to_close(&client, left).await.is_empty());
        assert!(start.elapsed() < limit * 3 / 2, "closed after 1.5 limits");
        task.abort();
    }

    #[tokio::test]
    async fn plain_post_with_a_body_gets_the_whole_redirect_then_eof() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        let client = TcpStream::connect(addr).await.unwrap();
        let mut request =
            b"POST /login HTTP/1.1\r\nHost: 192.0.2.1:8443\r\nContent-Length: 16384\r\n\r\n"
                .to_vec();
        request.resize(request.len() + 16384, b'a');
        send(&client, &request).await;
        // Read until the reply is complete, then the next read must be EOF (Ok(0)), not a reset.
        let expected: &[u8] = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://192.0.2.1:8443/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut seen = Vec::new();
        let mut chunk = [0u8; 512];
        let end = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match read_some(&client, &mut chunk).await {
                    Ok(0) => return Ok(()),
                    Ok(n) => seen.extend_from_slice(&chunk[..n]),
                    Err(e) => return Err(e),
                }
            }
        })
        .await
        .expect("server did not close in time");
        assert_eq!(seen, expected);
        assert!(end.is_ok(), "reset instead of EOF: {end:?}");
        task.abort();
    }

    #[tokio::test]
    async fn head_longer_than_the_limit_is_closed_without_a_redirect() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        // No blank line within 4096 bytes.
        let mut long = b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\nX: ".to_vec();
        long.resize(PLAIN_HEAD_MAX, b'a');
        long.extend_from_slice(b"\r\n\r\n");
        let client = TcpStream::connect(addr).await.unwrap();
        send(&client, &long).await;
        assert!(read_to_close(&client, Duration::from_secs(5))
            .await
            .is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn plain_connections_hold_the_per_address_slot() {
        let (addr, _, task) = listening(Limits::DEFAULT).await;
        let mut held = Vec::new();
        for _ in 0..8 {
            let c = TcpStream::connect(addr).await.unwrap();
            send(&c, b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n").await;
            held.push(c);
        }
        let ninth = TcpStream::connect(addr).await.unwrap();
        send(&ninth, b"GET / HTTP/1.1\r\n\r\n").await;
        assert!(read_to_close(&ninth, Duration::from_secs(5))
            .await
            .is_empty());
        task.abort();
    }
}
