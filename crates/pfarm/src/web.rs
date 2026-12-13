//! The HTTP side: login, sessions, pages and security headers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use askama::Template;
use axum::extract::rejection::FormRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::map_response;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Form, Router};
use serde::Deserialize;

pub const SESSION_COOKIE: &str = "pfarm_session";
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
pub const MAX_FAILURES: usize = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 64;
const MAX_TRACKED_CLIENTS: usize = 1024;

pub const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'";
const STYLE: &str = include_str!("../static/style.css");

/// Address of the peer, added to every request of a connection by the server.
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

/// The CSRF token of the session a page is rendered for. Every page behind the login carries
/// one (`base.html` puts it in the Log out form); `web.rs` sets it when it renders the page.
/// A form sends it back in the hidden field `csrf`; a POST handler gives it to `check_post`.
/// Default is empty: a page rendered without going through `render_session` has no usable
/// token, and the tests that render every page behind the login fail.
#[derive(Clone, Default)]
pub struct Csrf(String);

impl std::fmt::Display for Csrf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The token is a secret: debug output never shows it.
impl std::fmt::Debug for Csrf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Csrf(..)")
    }
}

/// A page behind the login. Its template extends `base.html` with the Log out form, so it has
/// a `csrf` field; `render_session` fills it from the session.
pub trait SessionPage: Template {
    fn csrf_mut(&mut self) -> &mut Csrf;
}

/// One session: its expiry and its CSRF token. Both secrets live only here.
struct Session {
    expiry: Instant,
    csrf: String,
}

/// Result of checking a POST's CSRF token against the session table.
#[derive(Debug, PartialEq, Eq)]
enum TokenCheck {
    NoSession,
    Mismatch,
    Ok,
}

/// Session table. Time is passed in so expiry is tested without waiting.
#[derive(Default)]
struct Sessions {
    entries: HashMap<String, Session>,
}

impl Sessions {
    fn create(&mut self, id: String, csrf: String, now: Instant) {
        self.entries.retain(|_, s| s.expiry > now);
        if self.entries.len() >= MAX_SESSIONS {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, s)| s.expiry)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            id,
            Session {
                expiry: now + SESSION_TTL,
                csrf,
            },
        );
    }

    /// The live session `id`; an expired one is removed (with its token).
    fn live(&mut self, id: &str, now: Instant) -> Option<&Session> {
        let expired = self.entries.get(id)?.expiry <= now;
        if expired {
            self.entries.remove(id);
            return None;
        }
        self.entries.get(id)
    }

    fn is_valid(&mut self, id: &str, now: Instant) -> bool {
        self.live(id, now).is_some()
    }

    /// The CSRF token of a live session, for rendering its pages.
    fn token(&mut self, id: &str, now: Instant) -> Option<Csrf> {
        self.live(id, now).map(|s| Csrf(s.csrf.clone()))
    }

    /// Compares `given` with the token of session `id` in constant time.
    fn check_token(&mut self, id: &str, given: Option<&str>, now: Instant) -> TokenCheck {
        let Some(session) = self.live(id, now) else {
            return TokenCheck::NoSession;
        };
        match given {
            Some(given) if ct_eq(given.as_bytes(), session.csrf.as_bytes()) => TokenCheck::Ok,
            _ => TokenCheck::Mismatch,
        }
    }

    fn end(&mut self, id: &str) {
        self.entries.remove(id);
    }
}

/// Equality without an early return: the time depends only on the lengths, which are public
/// (a token is always 64 hex characters).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Host and port of an authority (`host`, `host:port`, `[v6]`, `[v6]:port`), the host in
/// lower case, the port 443 when absent (the console serves HTTPS only). None when malformed.
fn authority(text: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let v6 = !inside.is_empty()
            && inside
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
        if !v6 {
            return None;
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (format!("[{inside}]"), port)
    } else {
        let (host, port) = match text.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (text, None),
        };
        let name = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !name {
            return None;
        }
        (host.to_string(), port)
    };
    let port = match port {
        None => 443,
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    Some((host.to_ascii_lowercase(), port))
}

/// True when the request may be a cross-site one: an `Origin` header is present and does not
/// name `https://` and the host and port of the `Host` header (`Origin: null` included), or a
/// `Sec-Fetch-Site` header is present with a value other than `same-origin` or `none`.
/// Requests without those headers pass. Forwarded headers are not read.
fn cross_site(headers: &HeaderMap) -> bool {
    let fetch_site: Vec<_> = headers.get_all("sec-fetch-site").iter().collect();
    match fetch_site.as_slice() {
        [] => {}
        [v] if *v == "same-origin" || *v == "none" => {}
        _ => return true,
    }
    let origins: Vec<_> = headers.get_all(ORIGIN).iter().collect();
    let origin = match origins.as_slice() {
        [] => return false,
        [o] => *o,
        _ => return true,
    };
    let hosts: Vec<_> = headers.get_all(HOST).iter().collect();
    let [host] = hosts.as_slice() else {
        return true;
    };
    let (Ok(origin), Ok(host)) = (origin.to_str(), host.to_str()) else {
        return true;
    };
    let Some(origin) = origin.strip_prefix("https://") else {
        return true;
    };
    match (authority(origin), authority(host)) {
        (Some(o), Some(h)) => o != h,
        _ => true,
    }
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, "Request refused.").into_response()
}

/// Failed-login counter per client address, over a sliding window.
#[derive(Default)]
struct Limiter {
    failures: HashMap<IpAddr, VecDeque<Instant>>,
}

impl Limiter {
    /// Counts one attempt for `ip` before it is verified, under the caller's lock, so parallel
    /// requests cannot all pass. Returns false (blocked) when the client is over the limit, or
    /// when the table is full and `ip` is new (fail closed).
    fn reserve(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.reserve_with(ip, now, MAX_TRACKED_CLIENTS)
    }

    fn reserve_with(&mut self, ip: IpAddr, now: Instant, capacity: usize) -> bool {
        if self.failures.len() >= capacity {
            self.failures.retain(|_, q| {
                q.retain(|t| now.saturating_duration_since(*t) < FAILURE_WINDOW);
                !q.is_empty()
            });
        }
        if self.failures.len() >= capacity && !self.failures.contains_key(&ip) {
            return false;
        }
        let q = self.failures.entry(ip).or_default();
        q.retain(|t| now.saturating_duration_since(*t) < FAILURE_WINDOW);
        if q.len() >= MAX_FAILURES {
            return false;
        }
        q.push_back(now);
        true
    }

    /// A successful login gives its reserved attempt back.
    fn release(&mut self, ip: IpAddr) {
        if let Some(q) = self.failures.get_mut(&ip) {
            q.pop_back();
            if q.is_empty() {
                self.failures.remove(&ip);
            }
        }
    }
}

struct Inner {
    hash: String,
    sessions: Mutex<Sessions>,
    limiter: Mutex<Limiter>,
    /// One secret check at a time: bounds the memory Argon2 uses.
    check_gate: tokio::sync::Semaphore,
    devices: crate::devices::DevicesState,
    /// Root of the OS files the Health page reads (`/`; a fixture tree in tests).
    sysroot: std::path::PathBuf,
    rules: crate::rules::RulesSource,
    traffic: crate::traffic::Traffic,
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    /// `hash` is the Argon2id PHC string of the admin secret.
    pub fn new(hash: String) -> AppState {
        AppState(Arc::new(Inner {
            hash,
            sessions: Mutex::default(),
            limiter: Mutex::default(),
            check_gate: tokio::sync::Semaphore::new(1),
            devices: crate::devices::DevicesState::new(
                crate::devices::DEFAULT_LEASES_FILE.into(),
                crate::devices::DEFAULT_QUERY_LOG.into(),
            ),
            sysroot: std::path::PathBuf::from("/"),
            rules: crate::rules::RulesSource::default(),
            traffic: crate::traffic::Traffic::new(Default::default()),
        }))
    }

    /// Sets the Devices page sources. Call before the state is cloned.
    pub fn with_devices(mut self, devices: crate::devices::DevicesState) -> AppState {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.devices = devices;
        }
        self
    }

    /// Sets the Traffic page state (shared with the sampler). Fails, instead of doing nothing,
    /// when the state is already shared (cloned).
    pub fn with_traffic(mut self, traffic: crate::traffic::Traffic) -> Result<AppState, String> {
        match Arc::get_mut(&mut self.0) {
            Some(inner) => {
                inner.traffic = traffic;
                Ok(self)
            }
            None => Err("internal: Traffic state set after the app state was shared".to_string()),
        }
    }

    /// Like `new`, with the Health page reading below `sysroot`.
    #[cfg(test)]
    pub fn with_sysroot(hash: String, sysroot: std::path::PathBuf) -> AppState {
        AppState(Arc::new(Inner {
            hash,
            sessions: Mutex::default(),
            limiter: Mutex::default(),
            check_gate: tokio::sync::Semaphore::new(1),
            devices: crate::devices::DevicesState::new(
                crate::devices::DEFAULT_LEASES_FILE.into(),
                crate::devices::DEFAULT_QUERY_LOG.into(),
            ),
            sysroot,
            rules: crate::rules::RulesSource::default(),
            traffic: crate::traffic::Traffic::new(Default::default()),
        }))
    }

    pub fn set_helper_socket(&self, path: &std::path::Path) {
        self.0.rules.set_socket(path);
    }

    #[cfg(test)]
    pub fn seed_rules(&self, json: &str) {
        let _ = self
            .0
            .rules
            .fetch_with(Instant::now(), || Ok(json.to_string()));
    }

    fn sessions(&self) -> MutexGuard<'_, Sessions> {
        self.0
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn limiter(&self) -> MutexGuard<'_, Limiter> {
        self.0
            .limiter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn has_session(&self, headers: &HeaderMap) -> bool {
        match session_id(headers) {
            Some(id) => self.sessions().is_valid(&id, Instant::now()),
            None => false,
        }
    }

    /// The CSRF token of the request's session; None without a valid session.
    fn session_token(&self, headers: &HeaderMap) -> Option<Csrf> {
        let id = session_id(headers)?;
        self.sessions().token(&id, Instant::now())
    }

    /// Call at the top of every POST handler except `/login`. Refuses, in this order: a
    /// cross-site request (403), a request without a valid session (redirect to /login), a
    /// request whose `token` (the form's `csrf` field) is missing or not the session's (403).
    /// On success gives the session id, for handlers that act on the session.
    pub fn check_post(&self, headers: &HeaderMap, token: Option<&str>) -> Result<String, Response> {
        if cross_site(headers) {
            return Err(forbidden());
        }
        let Some(id) = session_id(headers) else {
            return Err(Redirect::to("/login").into_response());
        };
        match self.sessions().check_token(&id, token, Instant::now()) {
            TokenCheck::Ok => Ok(id),
            TokenCheck::NoSession => Err(Redirect::to("/login").into_response()),
            TokenCheck::Mismatch => Err(forbidden()),
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::to("/health") }))
        .route("/login", get(login_form).post(login_submit))
        .route("/logout", post(logout))
        .route("/health", get(health))
        .route("/rules", get(rules))
        .route("/devices", get(devices))
        .route("/traffic", get(traffic))
        .route("/trends", get(trends))
        .route("/static/style.css", get(style))
        .layer(DefaultBodyLimit::max(4096))
        .layer(map_response(security_headers))
        .with_state(state)
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    error: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesPage {
    view: crate::rules::RulesView,
    csrf: Csrf,
}

impl SessionPage for RulesPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::health::HealthPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::devices::DevicesPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::traffic::TrafficPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::trends::TrendsPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

fn render_html(status: StatusCode, rendered: askama::Result<String>) -> Response {
    match rendered {
        Ok(body) => (status, [(CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The login page, the one page outside the session.
fn render_login(status: StatusCode, page: &LoginPage) -> Response {
    render_html(status, page.render())
}

/// The one way a page behind the login is rendered: with the token of the session that asked.
fn render_session<T: SessionPage>(token: Csrf, mut page: T) -> Response {
    *page.csrf_mut() = token;
    render_html(StatusCode::OK, page.render())
}

/// A page behind the login: redirects to /login without a valid session.
fn protected<T: SessionPage>(state: &AppState, headers: &HeaderMap, page: T) -> Response {
    match state.session_token(headers) {
        Some(token) => render_session(token, page),
        None => Redirect::to("/login").into_response(),
    }
}

async fn health(State(s): State<AppState>, h: HeaderMap) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    match crate::health::page(&s.0.sysroot).await {
        Some(page) => protected(&s, &h, page),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn rules(State(s): State<AppState>, h: HeaderMap) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    // The helper call blocks (up to 5 s), so it runs off the async threads.
    let source = s.clone();
    let answer = tokio::task::spawn_blocking(move || source.0.rules.fetch())
        .await
        .unwrap_or_else(|_| Err("the helper request failed".to_string()));
    let view = crate::rules::view_of(answer);
    let page = RulesPage {
        view,
        csrf: Csrf::default(),
    };
    protected(&s, &h, page)
}

async fn devices(State(s): State<AppState>, h: HeaderMap) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let devices = s.0.devices.clone();
    match tokio::task::spawn_blocking(move || devices.page()).await {
        Ok(page) => protected(&s, &h, page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn traffic(State(s): State<AppState>, h: HeaderMap, uri: axum::http::Uri) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let device = crate::traffic::device_param(uri.query());
    let traffic = s.0.traffic.clone();
    match tokio::task::spawn_blocking(move || traffic.page(device)).await {
        Ok(page) => protected(&s, &h, page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn trends(State(s): State<AppState>, h: HeaderMap, uri: axum::http::Uri) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let device = crate::traffic::device_param(uri.query());
    let traffic = s.0.traffic.clone();
    match tokio::task::spawn_blocking(move || traffic.trends(device)).await {
        Ok(page) => protected(&s, &h, page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn style() -> Response {
    ([(CONTENT_TYPE, "text/css; charset=utf-8")], STYLE).into_response()
}

async fn login_form() -> Response {
    render_login(StatusCode::OK, &LoginPage { error: None })
}

#[derive(Deserialize)]
struct LoginForm {
    #[serde(rename = "password")]
    pw: String,
}

/// The form of a POST that carries only the CSRF token (`/logout`).
#[derive(Deserialize)]
struct TokenForm {
    csrf: Option<String>,
}

async fn login_submit(
    State(s): State<AppState>,
    client: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    form: Result<Form<LoginForm>, FormRejection>,
) -> Response {
    // Before the limiter and the password check: a cross-site login costs nothing.
    if cross_site(&headers) {
        return forbidden();
    }
    let form = match form {
        Ok(Form(form)) => form,
        Err(rejection) => return rejection.into_response(),
    };
    let ip = client.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |Extension(c)| c.0);
    if !s.limiter().reserve(ip, Instant::now()) {
        return render_login(
            StatusCode::TOO_MANY_REQUESTS,
            &LoginPage {
                error: Some("Too many failed logins. Wait a minute and try again."),
            },
        );
    }
    let Ok(_permit) = s.0.check_gate.acquire().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let hash = s.0.hash.clone();
    let ok = tokio::task::spawn_blocking(move || crate::cred::verify(&form.pw, &hash))
        .await
        .unwrap_or(false);
    if !ok {
        return render_login(
            StatusCode::UNAUTHORIZED,
            &LoginPage {
                error: Some("Wrong password."),
            },
        );
    }
    s.limiter().release(ip);
    let (Some(id), Some(csrf)) = (new_session_id(), new_session_id()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    s.sessions().create(id.clone(), csrf, Instant::now());
    let cookie = format!(
        "{SESSION_COOKIE}={id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/health".to_string()), (SET_COOKIE, cookie)],
    )
        .into_response()
}

async fn logout(
    State(s): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let token = form.ok().and_then(|Form(f)| f.csrf);
    let id = match s.check_post(&headers, token.as_deref()) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    s.sessions().end(&id);
    let cookie = format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/login".to_string()), (SET_COOKIE, cookie)],
    )
        .into_response()
}

/// 256 random bits as 64 hex characters: session ids and CSRF tokens.
fn new_session_id() -> Option<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    const SECRET: &str = "correct horse battery";
    /// The secret as it appears in a form body.
    const SECRET_FORM: &str = "correct%20horse%20battery";
    const FIELD: &str = concat!("pass", "word");

    fn app() -> Router {
        // One hash for all tests keeps them fast.
        static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let hash = HASH.get_or_init(|| crate::cred::hash(SECRET).unwrap());
        router(AppState::new(hash.clone()))
    }

    fn login_req(entry: &str, ip: Option<IpAddr>) -> Request<Body> {
        let mut req = Request::post("/login")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("{FIELD}={entry}")))
            .unwrap();
        if let Some(ip) = ip {
            req.extensions_mut().insert(ClientIp(ip));
        }
        req
    }

    async fn send(app: &Router, req: Request<Body>) -> Response {
        app.clone().oneshot(req).await.unwrap()
    }

    fn cookie_of(res: &Response) -> String {
        let raw = res.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
        raw.split(';').next().unwrap().to_string()
    }

    async fn logged_in(app: &Router) -> String {
        let res = send(app, login_req(SECRET_FORM, None)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        cookie_of(&res)
    }

    fn get_with(path: &str, cookie: Option<&str>) -> Request<Body> {
        let mut b = Request::get(path);
        if let Some(c) = cookie {
            b = b.header(COOKIE, c);
        }
        b.body(Body::empty()).unwrap()
    }

    async fn text_of(res: Response) -> String {
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn login_form_is_shown() {
        let res = send(&app(), get_with("/login", None)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(text.contains("<form method=\"post\" action=\"/login\">"));
        assert!(text.contains("type=\"password\""));
    }

    #[tokio::test]
    async fn right_secret_sets_cookie_and_redirects() {
        let app = app();
        let res = send(&app, login_req(SECRET_FORM, None)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/health");
        let raw = res.headers()[SET_COOKIE].to_str().unwrap().to_string();
        assert!(raw.starts_with("pfarm_session="));
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(raw.contains(part), "missing {part}");
        }
        let first = cookie_of(&res);
        let id = first.strip_prefix("pfarm_session=").unwrap();
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        let second = cookie_of(&send(&app, login_req(SECRET_FORM, None)).await);
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn wrong_secret_is_401_without_cookie() {
        let res = send(&app(), login_req("nope", None)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(res.headers().get(SET_COOKIE).is_none());
    }

    #[tokio::test]
    async fn sixth_failure_from_one_client_is_429() {
        let app = app();
        let a = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let b = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)));
        for _ in 0..5 {
            let res = send(&app, login_req("nope", a)).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
        let res = send(&app, login_req("nope", a)).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        // Even the right secret is refused while blocked.
        let res = send(&app, login_req(SECRET_FORM, a)).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        // Another client is not affected.
        let res = send(&app, login_req(SECRET_FORM, b)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
    }

    #[test]
    fn limiter_window_slides() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let t0 = Instant::now();
        let mut l = Limiter::default();
        for _ in 0..MAX_FAILURES {
            assert!(l.reserve(ip, t0));
        }
        assert!(!l.reserve(ip, t0 + Duration::from_secs(59)));
        assert!(l.reserve(ip, t0 + FAILURE_WINDOW));
    }

    #[test]
    fn limiter_fails_closed_when_table_is_full() {
        let ip = |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
        let t0 = Instant::now();
        let mut l = Limiter::default();
        assert!(l.reserve_with(ip(1), t0, 2));
        assert!(l.reserve_with(ip(2), t0, 2));
        // New address while full: blocked. Known address still works.
        assert!(!l.reserve_with(ip(3), t0, 2));
        assert!(l.reserve_with(ip(1), t0, 2));
        // After the window the old entries are pruned and room appears.
        assert!(l.reserve_with(ip(3), t0 + FAILURE_WINDOW, 2));
    }

    #[tokio::test]
    async fn concurrent_wrong_logins_are_limited() {
        let app = app();
        let a = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)));
        let tasks: Vec<_> = (0..12)
            .map(|_| {
                let app = app.clone();
                tokio::spawn(async move { send(&app, login_req("nope", a)).await.status() })
            })
            .collect();
        let (mut denied, mut limited) = (0, 0);
        for t in tasks {
            match t.await.unwrap() {
                StatusCode::UNAUTHORIZED => denied += 1,
                StatusCode::TOO_MANY_REQUESTS => limited += 1,
                other => panic!("unexpected {other}"),
            }
        }
        assert_eq!(denied, MAX_FAILURES);
        assert_eq!(limited, 12 - MAX_FAILURES);
    }

    #[test]
    fn sessions_expire_after_12_hours() {
        let t0 = Instant::now();
        let mut s = Sessions::default();
        s.create("a".into(), "tok".into(), t0);
        assert!(s.is_valid("a", t0 + SESSION_TTL - Duration::from_secs(1)));
        assert!(!s.is_valid("a", t0 + SESSION_TTL));
        assert!(!s.is_valid("a", t0));
        assert!(!s.is_valid("unknown", t0));
    }

    #[test]
    fn session_table_is_bounded() {
        let t0 = Instant::now();
        let mut s = Sessions::default();
        for i in 0..(MAX_SESSIONS * 2) {
            s.create(
                i.to_string(),
                format!("tok{i}"),
                t0 + Duration::from_secs(i as u64),
            );
        }
        assert!(s.entries.len() <= MAX_SESSIONS);
    }

    #[test]
    fn token_lives_and_dies_with_its_session() {
        let t0 = Instant::now();
        let mut s = Sessions::default();
        s.create("a".into(), "tok-a".into(), t0);
        s.create("b".into(), "tok-b".into(), t0);
        assert_eq!(s.token("a", t0).unwrap().0, "tok-a");
        assert_eq!(s.check_token("a", Some("tok-a"), t0), TokenCheck::Ok);
        assert_eq!(s.check_token("a", Some("tok-b"), t0), TokenCheck::Mismatch);
        assert_eq!(s.check_token("a", None, t0), TokenCheck::Mismatch);
        assert_eq!(s.check_token("a", Some(""), t0), TokenCheck::Mismatch);
        assert_eq!(s.check_token("x", Some("tok-a"), t0), TokenCheck::NoSession);
        // Ended: the token is gone with the session.
        s.end("a");
        assert!(s.token("a", t0).is_none());
        assert_eq!(s.check_token("a", Some("tok-a"), t0), TokenCheck::NoSession);
        // Expired: removed with its token on first sight.
        let late = t0 + SESSION_TTL;
        assert_eq!(
            s.check_token("b", Some("tok-b"), late),
            TokenCheck::NoSession
        );
        assert!(s.entries.is_empty());
    }

    #[test]
    fn constant_time_equality() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
        assert!(!ct_eq(b"xbcd", b"abcd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"abcd", b""));
    }

    #[test]
    fn csrf_debug_hides_the_token() {
        let t = Csrf("0123456789abcdef".into());
        assert_eq!(format!("{t:?}"), "Csrf(..)");
    }

    #[test]
    fn authority_parses_host_and_port() {
        assert_eq!(
            authority("router.example"),
            Some(("router.example".into(), 443))
        );
        assert_eq!(
            authority("Router.Example:443"),
            Some(("router.example".into(), 443))
        );
        assert_eq!(
            authority("192.0.2.1:8443"),
            Some(("192.0.2.1".into(), 8443))
        );
        assert_eq!(
            authority("[2001:db8::1]"),
            Some(("[2001:db8::1]".into(), 443))
        );
        assert_eq!(
            authority("[2001:DB8::1]:8443"),
            Some(("[2001:db8::1]".into(), 8443))
        );
        for bad in [
            "",
            ":443",
            "host:",
            "host:x",
            "host:99999",
            "a:b:c",
            "2001:db8::1",
            "[]",
            "[2001:db8::1",
            "[2001:db8::1]x",
            "[g::1]",
            "host/path",
            "user@host",
            "host name",
        ] {
            assert_eq!(authority(bad), None, "{bad}");
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn cross_site_rules() {
        let same = [
            vec![],
            vec![("host", "192.0.2.1")],
            vec![("host", "192.0.2.1"), ("origin", "https://192.0.2.1")],
            vec![("host", "192.0.2.1:443"), ("origin", "https://192.0.2.1")],
            vec![
                ("host", "192.0.2.1:8443"),
                ("origin", "https://192.0.2.1:8443"),
            ],
            vec![
                ("host", "Router.Example"),
                ("origin", "https://router.example"),
            ],
            vec![
                ("host", "[2001:db8::1]"),
                ("origin", "https://[2001:db8::1]:443"),
            ],
            vec![("sec-fetch-site", "same-origin")],
            vec![("sec-fetch-site", "none")],
        ];
        for pairs in same {
            assert!(!cross_site(&headers(&pairs)), "{pairs:?}");
        }
        let cross = [
            vec![("host", "192.0.2.1"), ("origin", "null")],
            vec![("host", "192.0.2.1"), ("origin", "https://198.51.100.7")],
            vec![("host", "192.0.2.1"), ("origin", "http://192.0.2.1")],
            vec![("host", "192.0.2.1"), ("origin", "https://192.0.2.1:8443")],
            vec![("host", "192.0.2.1:8443"), ("origin", "https://192.0.2.1")],
            vec![("host", "192.0.2.1"), ("origin", "https://192.0.2.1/")],
            vec![
                ("host", "192.0.2.1"),
                ("origin", "https://192.0.2.1.example"),
            ],
            vec![("origin", "https://192.0.2.1")],
            vec![
                ("host", "192.0.2.1"),
                ("origin", "https://192.0.2.1"),
                ("origin", "https://198.51.100.7"),
            ],
            // Forwarded headers are not trusted.
            vec![
                ("host", "192.0.2.1"),
                ("x-forwarded-host", "198.51.100.7"),
                ("origin", "https://198.51.100.7"),
            ],
            vec![("sec-fetch-site", "cross-site")],
            vec![("sec-fetch-site", "same-site")],
            vec![
                ("host", "192.0.2.1"),
                ("origin", "https://192.0.2.1"),
                ("sec-fetch-site", "cross-site"),
            ],
        ];
        for pairs in cross {
            assert!(cross_site(&headers(&pairs)), "{pairs:?}");
        }
    }

    const HIDDEN_PREFIX: &str = "<input type=\"hidden\" name=\"csrf\" value=\"";

    /// The token in a rendered page's hidden field.
    fn token_in(text: &str) -> String {
        let start = text.find(HIDDEN_PREFIX).expect("hidden csrf field") + HIDDEN_PREFIX.len();
        let rest = &text[start..];
        rest[..rest.find('"').unwrap()].to_string()
    }

    async fn token_of(app: &Router, cookie: &str) -> String {
        let res = send(app, get_with("/trends", Some(cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        token_in(&text_of(res).await)
    }

    fn post_logout(
        cookie: Option<&str>,
        body: Option<String>,
        extra: &[(&str, &str)],
    ) -> Request<Body> {
        let mut b = Request::post("/logout");
        if let Some(c) = cookie {
            b = b.header(COOKIE, c);
        }
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        match body {
            Some(body) => b
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        }
    }

    async fn still_logged_in(app: &Router, cookie: &str) -> bool {
        send(app, get_with("/trends", Some(cookie))).await.status() == StatusCode::OK
    }

    #[tokio::test]
    async fn every_session_has_its_own_token() {
        let app = app();
        let a = logged_in(&app).await;
        let b = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        let tb = token_of(&app, &b).await;
        for t in [&ta, &tb] {
            assert_eq!(t.len(), 64);
            assert!(t.bytes().all(|c| c.is_ascii_hexdigit()));
        }
        assert_ne!(ta, tb);
        // Not the session id, and stable for the session.
        assert_ne!(Some(ta.as_str()), a.strip_prefix("pfarm_session="));
        assert_eq!(token_of(&app, &a).await, ta);
    }

    #[tokio::test]
    async fn logout_checks_the_token() {
        let app = app();
        let a = logged_in(&app).await;
        let b = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        let tb = token_of(&app, &b).await;
        let wrong = "0".repeat(64);
        let refused = [
            ("missing token, no body", None),
            ("missing token, empty form", Some(String::new())),
            ("missing token, other field", Some("x=1".to_string())),
            ("empty token", Some("csrf=".to_string())),
            ("wrong token", Some(format!("csrf={wrong}"))),
            ("short token", Some(format!("csrf={}", &ta[..63]))),
            ("token of another session", Some(format!("csrf={tb}"))),
        ];
        for (case, body) in refused {
            let res = send(&app, post_logout(Some(&a), body, &[])).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{case}");
            assert!(res.headers().get(SET_COOKIE).is_none(), "{case}");
            assert!(still_logged_in(&app, &a).await, "{case}: session ended");
        }
        // Right token: the session ends; the other session stays.
        let res = send(&app, post_logout(Some(&a), Some(format!("csrf={ta}")), &[])).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/login");
        assert!(!still_logged_in(&app, &a).await);
        assert!(still_logged_in(&app, &b).await);
        // The ended session's token is gone with it.
        let res = send(&app, post_logout(Some(&a), Some(format!("csrf={ta}")), &[])).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/login");
    }

    #[tokio::test]
    async fn logout_without_a_session_goes_to_login() {
        let app = app();
        let a = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        for cookie in [None, Some("pfarm_session=bogus")] {
            for body in [None, Some(format!("csrf={ta}"))] {
                let res = send(&app, post_logout(cookie, body, &[])).await;
                assert_eq!(res.status(), StatusCode::SEE_OTHER);
                assert_eq!(res.headers()[LOCATION], "/login");
            }
        }
        // A token alone ends no session.
        assert!(still_logged_in(&app, &a).await);
    }

    #[tokio::test]
    async fn logout_refuses_cross_site_requests() {
        let app = app();
        let a = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        let refused: [&[(&str, &str)]; 5] = [
            &[("host", "192.0.2.1"), ("origin", "https://198.51.100.7")],
            &[("host", "192.0.2.1"), ("origin", "null")],
            &[("host", "192.0.2.1"), ("origin", "https://192.0.2.1:8443")],
            &[("sec-fetch-site", "cross-site")],
            &[("sec-fetch-site", "same-site")],
        ];
        for extra in refused {
            let res = send(
                &app,
                post_logout(Some(&a), Some(format!("csrf={ta}")), extra),
            )
            .await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{extra:?}");
            assert!(still_logged_in(&app, &a).await, "{extra:?}");
        }
        let allowed = [
            ("host", "192.0.2.1"),
            ("origin", "https://192.0.2.1"),
            ("sec-fetch-site", "same-origin"),
        ];
        let res = send(
            &app,
            post_logout(Some(&a), Some(format!("csrf={ta}")), &allowed),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(!still_logged_in(&app, &a).await);
    }

    fn login_with(entry: &str, ip: IpAddr, extra: &[(&str, &str)]) -> Request<Body> {
        let mut req = login_req(entry, Some(ip));
        for (k, v) in extra {
            req.headers_mut().append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        req
    }

    #[tokio::test]
    async fn login_refuses_cross_site_requests_before_the_password_check() {
        let app = app();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));
        let refused: [&[(&str, &str)]; 6] = [
            &[("host", "192.0.2.1"), ("origin", "https://198.51.100.7")],
            &[("host", "192.0.2.1"), ("origin", "null")],
            &[("host", "192.0.2.1"), ("origin", "http://192.0.2.1")],
            &[("origin", "https://192.0.2.1")],
            &[("sec-fetch-site", "cross-site")],
            &[("sec-fetch-site", "same-site")],
        ];
        for extra in refused {
            // Right and wrong secret alike: 403, no cookie, and no attempt counted.
            for entry in [SECRET_FORM, "nope", "nope"] {
                let res = send(&app, login_with(entry, ip, extra)).await;
                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{extra:?}");
                assert!(res.headers().get(SET_COOKIE).is_none());
            }
        }
        // 18 refused requests did not touch the limiter: a full allowance of failures remains.
        for _ in 0..MAX_FAILURES {
            let res = send(&app, login_with("nope", ip, &[])).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
        // Same origin and no headers: as before.
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31));
        let same: [&[(&str, &str)]; 4] = [
            &[],
            &[("host", "192.0.2.1"), ("origin", "https://192.0.2.1")],
            &[("sec-fetch-site", "same-origin")],
            &[("sec-fetch-site", "none")],
        ];
        for extra in same {
            let res = send(&app, login_with(SECRET_FORM, other, extra)).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{extra:?}");
            let res = send(&app, login_with("nope", other, extra)).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{extra:?}");
        }
    }

    /// Every page behind the login, with the template it renders.
    const SESSION_PAGES: [(&str, &str); 5] = [
        ("/health", "health.html"),
        ("/rules", "rules.html"),
        ("/devices", "devices.html"),
        ("/traffic", "traffic.html"),
        ("/trends", "trends.html"),
    ];

    #[tokio::test]
    async fn token_appears_only_in_hidden_form_fields() {
        let app = app();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let hidden = format!("{HIDDEN_PREFIX}{token}\">");
        for (path, _) in SESSION_PAGES {
            for path in [path.to_string(), format!("{path}?device=192.0.2.10")] {
                let res = send(&app, get_with(&path, Some(&cookie))).await;
                assert_eq!(res.status(), StatusCode::OK, "{path}");
                for (name, value) in res.headers() {
                    let value = value.to_str().unwrap_or_default();
                    assert!(!value.contains(&token), "{path}: token in header {name}");
                }
                let text = text_of(res).await;
                let forms = text.matches("<form").count();
                assert!(forms >= 1, "{path}: Log out form");
                // Every form carries the token, and the token is nowhere else (no link, no URL).
                assert_eq!(text.matches(&hidden).count(), forms, "{path}");
                assert!(!text.replace(&hidden, "").contains(&token), "{path}");
                assert!(text.contains(&format!(
                    "<form method=\"post\" action=\"/logout\">{hidden}"
                )));
            }
        }
        // Login: no token, no hidden field, on the page or in the redirect.
        let res = send(&app, get_with("/login", None)).await;
        assert!(!text_of(res).await.contains("name=\"csrf\""));
        let res = send(&app, login_req(SECRET_FORM, None)).await;
        for (_, value) in res.headers() {
            assert!(!value.to_str().unwrap_or_default().contains(&token));
        }
    }

    #[test]
    fn every_page_template_is_covered_by_the_token_test() {
        // Read at run time: a test binary built on one OS may run on another (WSL).
        let dir = std::env::var("CARGO_MANIFEST_DIR")
            .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
        let templates = std::path::Path::new(&dir).join("templates");
        let mut files = Vec::new();
        files_under(&templates, &mut files);
        let base = std::fs::read_to_string(templates.join("base.html")).unwrap();
        assert!(base.contains(
            "<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{{ csrf }}\">"
        ));
        for f in files {
            let name = f.file_name().unwrap().to_str().unwrap().to_string();
            let text = std::fs::read_to_string(&f).unwrap();
            if name == "base.html" || name == "login.html" {
                continue;
            }
            // A page with the base navigation (and its Log out form) is a session page.
            if text.contains("{% extends \"base.html\" %}") && !text.contains("{% block nav %}") {
                assert!(
                    SESSION_PAGES.iter().any(|(_, t)| *t == name),
                    "{name} is not in SESSION_PAGES"
                );
            }
            // Any form a page adds carries the token.
            let forms = text.matches("<form").count();
            let fields = text.matches("name=\"csrf\" value=\"{{ csrf }}\"").count();
            assert_eq!(forms, fields, "{name}: a form without the csrf field");
        }
    }

    #[tokio::test]
    async fn pages_need_a_session() {
        let app = app();
        for path in [
            "/health",
            "/rules",
            "/devices",
            "/traffic",
            "/trends",
            "/trends?device=192.0.2.10",
        ] {
            let res = send(&app, get_with(path, None)).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(res.headers()[LOCATION], "/login");
            let res = send(&app, get_with(path, Some("pfarm_session=bogus"))).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
        }
        let cookie = logged_in(&app).await;
        for (path, title) in [
            ("/health", "Health"),
            ("/rules", "Rules"),
            ("/devices", "Devices"),
            ("/traffic", "Traffic"),
            ("/trends", "Trends"),
        ] {
            let res = send(&app, get_with(path, Some(&cookie))).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let text = text_of(res).await;
            assert!(text.contains(&format!("<h1>{title}</h1>")));
            // base.html: nav and footer.
            for link in ["/health", "/rules", "/devices", "/traffic", "/trends"] {
                assert!(text.contains(&format!("href=\"{link}\"")));
            }
            assert!(text.contains("pfArm comes with ABSOLUTELY NO WARRANTY"));
            assert!(text.contains(crate::version::TEXT), "{path}");
            assert!(!text.contains("<script"));
        }
    }

    #[tokio::test]
    async fn login_footer_shows_version() {
        let app = app();
        let res = send(&app, get_with("/login", None)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(text.contains(crate::version::TEXT));
        assert!(text.contains("ABSOLUTELY NO WARRANTY"));
    }

    #[tokio::test]
    async fn traffic_page_refreshes_and_takes_a_device() {
        let app = app();
        let cookie = logged_in(&app).await;
        for path in [
            "/traffic",
            "/traffic?device=192.0.2.10",
            "/traffic?device=junk",
        ] {
            let res = send(&app, get_with(path, Some(&cookie))).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            assert_eq!(res.headers()[CONTENT_SECURITY_POLICY], CSP);
            let text = text_of(res).await;
            assert!(text.contains("<meta http-equiv=\"refresh\" content=\"5\">"));
            assert!(text.contains("collecting"));
            assert!(!text.to_lowercase().contains("<script"));
        }
        let res = send(&app, get_with("/traffic?device=192.0.2.10", None)).await;
        assert_eq!(res.headers()[LOCATION], "/login");
    }

    #[tokio::test]
    async fn trends_page_takes_a_device_and_does_not_refresh() {
        let app = app();
        let cookie = logged_in(&app).await;
        for path in [
            "/trends",
            "/trends?device=192.0.2.10",
            "/trends?device=junk",
        ] {
            let res = send(&app, get_with(path, Some(&cookie))).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            assert_eq!(res.headers()[CONTENT_SECURITY_POLICY], CSP);
            let text = text_of(res).await.to_lowercase();
            assert!(text.contains("<h1>trends</h1>"));
            assert!(!text.contains("http-equiv"), "{path}");
            assert!(!text.contains("<script"));
        }
    }

    #[test]
    fn with_traffic_refuses_a_shared_state() {
        let state = AppState::new(String::new());
        let traffic = crate::traffic::Traffic::new(Default::default());
        assert!(state.clone().with_traffic(traffic.clone()).is_err());
        assert!(state.with_traffic(traffic).is_ok());
    }

    #[tokio::test]
    async fn root_redirects_to_health() {
        let res = send(&app(), get_with("/", None)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/health");
    }

    #[tokio::test]
    async fn logout_ends_the_session() {
        let app = app();
        let cookie = logged_in(&app).await;
        let res = send(&app, get_with("/health", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        let token = token_in(&text_of(res).await);
        let res = send(
            &app,
            post_logout(Some(&cookie), Some(format!("csrf={token}")), &[]),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(res.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
        let res = send(&app, get_with("/health", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/login");
    }

    #[tokio::test]
    async fn every_response_has_security_headers() {
        let app = app();
        let cookie = logged_in(&app).await;
        let reqs = vec![
            get_with("/login", None),
            get_with("/health", None),
            get_with("/health", Some(&cookie)),
            get_with("/static/style.css", None),
            get_with("/missing", None),
            login_req("nope", None),
        ];
        assert_eq!(
            CSP,
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'"
        );
        for req in reqs {
            let uri = req.uri().to_string();
            let res = send(&app, req).await;
            let h = res.headers();
            assert_eq!(h[CONTENT_SECURITY_POLICY], CSP, "{uri}");
            assert_eq!(h[X_CONTENT_TYPE_OPTIONS], "nosniff", "{uri}");
            assert_eq!(h[REFERRER_POLICY], "no-referrer", "{uri}");
            assert_eq!(h[CACHE_CONTROL], "no-store", "{uri}");
        }
    }

    #[tokio::test]
    async fn stylesheet_is_served() {
        let res = send(&app(), get_with("/static/style.css", None)).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[CONTENT_TYPE], "text/css; charset=utf-8");
        assert_eq!(text_of(res).await, STYLE);
    }

    fn files_under(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files_under(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_template_or_served_file_contains_script() {
        // Read at run time: a test binary built on one OS may run on another (WSL).
        let dir = std::env::var("CARGO_MANIFEST_DIR")
            .unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").to_string());
        let root = std::path::Path::new(&dir);
        let mut files = Vec::new();
        files_under(&root.join("templates"), &mut files);
        files_under(&root.join("static"), &mut files);
        assert!(files.len() >= 7);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap().to_lowercase();
            assert!(
                !text.contains("<script"),
                "{} has a script tag",
                f.display()
            );
        }
    }
}
