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

    /// Ends every session but `keep` (after a password change).
    fn end_others(&mut self, keep: &str) {
        self.entries.retain(|id, _| id == keep);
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
    /// The Argon2id PHC string in force. Read for every check under `check_gate`, and replaced
    /// by a password change while it holds `check_gate`.
    hash: Mutex<String>,
    /// The file a password change writes; None: a change fails (nothing is written).
    hash_file: Option<std::path::PathBuf>,
    sessions: Mutex<Sessions>,
    limiter: Mutex<Limiter>,
    /// One secret check at a time: bounds the memory Argon2 uses, and orders logins and
    /// password changes (see `settings_password`).
    check_gate: tokio::sync::Semaphore,
    devices: crate::devices::DevicesState,
    /// Root of the OS files the Health page reads (`/`; a fixture tree in tests).
    sysroot: std::path::PathBuf,
    rules: crate::rules::RulesSource,
    traffic: crate::traffic::Traffic,
}

impl Inner {
    fn new(hash: String, sysroot: std::path::PathBuf) -> Inner {
        Inner {
            hash: Mutex::new(hash),
            hash_file: None,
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
        }
    }
}

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    /// `hash` is the Argon2id PHC string of the admin secret.
    pub fn new(hash: String) -> AppState {
        AppState(Arc::new(Inner::new(hash, std::path::PathBuf::from("/"))))
    }

    /// Sets the file a password change writes (the configured `hash_file`). Fails, instead of
    /// doing nothing, when the state is already shared (cloned).
    pub fn with_hash_file(mut self, path: std::path::PathBuf) -> Result<AppState, String> {
        match Arc::get_mut(&mut self.0) {
            Some(inner) => {
                inner.hash_file = Some(path);
                Ok(self)
            }
            None => Err("internal: hash file set after the app state was shared".to_string()),
        }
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
        AppState(Arc::new(Inner::new(hash, sysroot)))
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

    fn hash(&self) -> MutexGuard<'_, String> {
        self.0.hash.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hash in force now. Callers hold `check_gate`, so no change is half done.
    fn current_hash(&self) -> String {
        self.hash().clone()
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
        .route("/settings", get(settings))
        .route("/settings/password", post(settings_password))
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

/// The Settings page: the password change form (and, row R5, more forms). `done` and `error`
/// are fixed texts of this file: nothing the client sent is shown back.
#[derive(Template, Default)]
#[template(path = "settings.html")]
struct SettingsPage {
    done: Option<&'static str>,
    error: Option<String>,
    csrf: Csrf,
}

impl SessionPage for SettingsPage {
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
fn render_session<T: SessionPage>(token: Csrf, page: T) -> Response {
    render_session_status(StatusCode::OK, token, page)
}

fn render_session_status<T: SessionPage>(status: StatusCode, token: Csrf, mut page: T) -> Response {
    *page.csrf_mut() = token;
    render_html(status, page.render())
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
    let ip = client_ip(client);
    if !s.limiter().reserve(ip, Instant::now()) {
        return render_login(
            StatusCode::TOO_MANY_REQUESTS,
            &LoginPage {
                error: Some("Too many failed logins. Wait a minute and try again."),
            },
        );
    }
    // The permit is held to the end of this function, session creation included: a password
    // change (which takes the same gate) runs wholly before this check, and then this check
    // uses the new hash, or wholly after this session exists, and then ends it.
    let Ok(_permit) = s.0.check_gate.acquire().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let hash = s.current_hash();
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

fn client_ip(client: Option<Extension<ClientIp>>) -> IpAddr {
    client.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |Extension(c)| c.0)
}

async fn settings(State(s): State<AppState>, h: HeaderMap) -> Response {
    protected(&s, &h, SettingsPage::default())
}

/// The password change form. Field names are not `password`: browsers and password managers
/// tell the fields apart by `autocomplete`.
#[derive(Deserialize)]
struct PasswordForm {
    csrf: Option<String>,
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    again: String,
}

/// The journal lines of a password change. Fixed text, or the error of the hash file write
/// (its path and the system error): never a password or anything the client sent.
const LOG_CHANGED: &str = "pfarm: password changed; all other sessions ended";
const LOG_FAILED: &str = "pfarm: password change failed, the password in force is unchanged";

const MSG_CHANGED: &str = "Password changed. All other sessions have ended.";
const MSG_WRONG: &str = "Wrong current password. The password was not changed.";
const MSG_LIMITED: &str = "Too many failed attempts. Wait a minute and try again.";
const MSG_FAILED: &str = "The change failed: the new password could not be saved, so the \
                          password in force is unchanged. The console log gives the reason.";

/// Outcome of the Argon2 work of a password change, done off the async threads.
enum Change {
    WrongCurrent,
    Failed(String),
    Done(String),
}

/// Checks the current password, hashes the new one and writes the hash file. Blocking.
fn change_password(
    current: &str,
    new: &str,
    hash_in_force: &str,
    hash_file: Option<&std::path::Path>,
) -> Change {
    if !crate::cred::verify(current, hash_in_force) {
        return Change::WrongCurrent;
    }
    let phc = match crate::cred::hash(new) {
        Ok(phc) => phc,
        Err(e) => return Change::Failed(e),
    };
    let Some(path) = hash_file else {
        return Change::Failed("no hash file is configured".to_string());
    };
    match crate::cred::replace_hash_file(path, &phc) {
        Ok(()) => Change::Done(phc),
        Err(e) => Change::Failed(e),
    }
}

/// POST /settings/password. Order: session and CSRF token (`check_post`), the new password's
/// rules (`cred::check_new`, no Argon2 work), the limiter (a wrong current password counts as
/// a failed login for the client), then under the one-at-a-time gate: the current password
/// against the hash in force, the new hash, the hash file replaced, and only when the write
/// succeeded the new hash put in force and every other session ended. A failure leaves the
/// hash in force, the file and the sessions as they were.
async fn settings_password(
    State(s): State<AppState>,
    client: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    form: Result<Form<PasswordForm>, FormRejection>,
) -> Response {
    let form = form.ok().map(|Form(f)| f);
    let token = form.as_ref().and_then(|f| f.csrf.as_deref());
    let id = match s.check_post(&headers, token) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    // check_post refuses a request without a token, so a form that did not parse is gone.
    let Some(form) = form else {
        return forbidden();
    };
    let reply =
        |status: StatusCode, page: SettingsPage| match s.sessions().token(&id, Instant::now()) {
            Some(token) => render_session_status(status, token, page),
            None => Redirect::to("/login").into_response(),
        };
    let refused = |status: StatusCode, msg: String| {
        reply(
            status,
            SettingsPage {
                error: Some(msg),
                ..SettingsPage::default()
            },
        )
    };
    if let Err(why) = crate::cred::check_new(&form.new, &form.again) {
        return refused(
            StatusCode::BAD_REQUEST,
            format!("The new password was refused: {why}. The password was not changed."),
        );
    }
    let ip = client_ip(client);
    if !s.limiter().reserve(ip, Instant::now()) {
        return refused(StatusCode::TOO_MANY_REQUESTS, MSG_LIMITED.to_string());
    }
    // Held to the end: no login is checked while the hash changes (see login_submit).
    let Ok(_permit) = s.0.check_gate.acquire().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let hash_in_force = s.current_hash();
    let hash_file = s.0.hash_file.clone();
    let PasswordForm { current, new, .. } = form;
    let outcome = tokio::task::spawn_blocking(move || {
        change_password(&current, &new, &hash_in_force, hash_file.as_deref())
    })
    .await
    .unwrap_or_else(|_| Change::Failed("internal: the change task failed".to_string()));
    match outcome {
        Change::WrongCurrent => refused(StatusCode::UNAUTHORIZED, MSG_WRONG.to_string()),
        Change::Failed(e) => {
            s.limiter().release(ip);
            eprintln!("{LOG_FAILED}: {e}");
            refused(StatusCode::INTERNAL_SERVER_ERROR, MSG_FAILED.to_string())
        }
        Change::Done(phc) => {
            s.limiter().release(ip);
            {
                // Both under the sessions lock: no request sees the new hash with the old
                // sessions still open.
                let mut sessions = s.sessions();
                *s.hash() = phc;
                sessions.end_others(&id);
            }
            eprintln!("{LOG_CHANGED}");
            reply(
                StatusCode::OK,
                SettingsPage {
                    done: Some(MSG_CHANGED),
                    ..SettingsPage::default()
                },
            )
        }
    }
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

    /// One hash of SECRET for all tests keeps them fast.
    fn secret_hash() -> String {
        static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        HASH.get_or_init(|| crate::cred::hash(SECRET).unwrap())
            .clone()
    }

    fn app() -> Router {
        router(AppState::new(secret_hash()))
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
    const SESSION_PAGES: [(&str, &str); 6] = [
        ("/health", "health.html"),
        ("/rules", "rules.html"),
        ("/devices", "devices.html"),
        ("/traffic", "traffic.html"),
        ("/trends", "trends.html"),
        ("/settings", "settings.html"),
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
            "/settings",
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
            ("/settings", "Settings"),
        ] {
            let res = send(&app, get_with(path, Some(&cookie))).await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let text = text_of(res).await;
            assert!(text.contains(&format!("<h1>{title}</h1>")));
            // base.html: nav and footer.
            for link in [
                "/health",
                "/rules",
                "/devices",
                "/traffic",
                "/trends",
                "/settings",
            ] {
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

    // Password change (R040-1 R4). Test strings only.
    const NEW: &str = "a new test secret";
    const NEW_FORM: &str = "a%20new%20test%20secret";
    const WRONG: &str = "not the current one";
    const WRONG_FORM: &str = "not%20the%20current%20one";

    /// An app whose hash file holds SECRET's hash, in a temporary directory.
    fn app_with_file() -> (Router, tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("admin.hash");
        crate::cred::write_hash_file(&file, &secret_hash()).unwrap();
        let state = AppState::new(secret_hash())
            .with_hash_file(file.clone())
            .unwrap();
        (router(state), dir, file)
    }

    fn change_req(
        cookie: Option<&str>,
        token: &str,
        fields: (&str, &str, &str),
        ip: Option<IpAddr>,
    ) -> Request<Body> {
        let (current, new, again) = fields;
        let mut b = Request::post("/settings/password")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(COOKIE, c);
        }
        let mut req = b
            .body(Body::from(format!(
                "csrf={token}&current={current}&new={new}&again={again}"
            )))
            .unwrap();
        if let Some(ip) = ip {
            req.extensions_mut().insert(ClientIp(ip));
        }
        req
    }

    fn file_hash(file: &std::path::Path) -> String {
        crate::cred::read_hash_file(file).unwrap()
    }

    async fn login_status(app: &Router, entry: &str, ip: IpAddr) -> StatusCode {
        send(app, login_req(entry, Some(ip))).await.status()
    }

    fn ip4(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[tokio::test]
    async fn settings_page_has_the_password_form() {
        let app = app();
        let res = send(&app, get_with("/settings", None)).await;
        assert_eq!(res.headers()[LOCATION], "/login");
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let res = send(&app, get_with("/settings", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()[CONTENT_SECURITY_POLICY], CSP);
        let text = text_of(res).await;
        assert!(text.contains(&format!(
            "<form method=\"post\" action=\"/settings/password\">{HIDDEN_PREFIX}{token}\">"
        )));
        for field in [
            "<input type=\"password\" name=\"current\" autocomplete=\"current-password\" required>",
            "<input type=\"password\" name=\"new\" autocomplete=\"new-password\" required>",
            "<input type=\"password\" name=\"again\" autocomplete=\"new-password\" required>",
        ] {
            assert!(text.contains(field), "{field}");
        }
        assert_eq!(text.matches("type=\"password\"").count(), 3);
        assert!(!text.contains(" style="));
        assert!(!text.to_lowercase().contains("<script"));
    }

    #[tokio::test]
    async fn password_change_needs_the_session_and_the_token() {
        let (app, _dir, file) = app_with_file();
        let a = logged_in(&app).await;
        let b = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        let tb = token_of(&app, &b).await;
        let fields = (SECRET_FORM, NEW_FORM, NEW_FORM);
        // No session: to the login page.
        for cookie in [None, Some("pfarm_session=bogus")] {
            let res = send(&app, change_req(cookie, &ta, fields, None)).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            assert_eq!(res.headers()[LOCATION], "/login");
        }
        // Wrong, missing or another session's token: refused.
        for token in ["", "0", &tb] {
            let res = send(&app, change_req(Some(&a), token, fields, None)).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{token}");
        }
        // Cross-site, even with the right token.
        let mut req = change_req(Some(&a), &ta, fields, None);
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert_eq!(send(&app, req).await.status(), StatusCode::FORBIDDEN);
        // Nothing changed: file, password and sessions.
        assert_eq!(file_hash(&file), secret_hash());
        assert!(still_logged_in(&app, &a).await && still_logged_in(&app, &b).await);
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(40)).await,
            StatusCode::SEE_OTHER
        );
    }

    #[tokio::test]
    async fn wrong_current_password_counts_as_a_failed_login() {
        let (app, _dir, file) = app_with_file();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let a = Some(ip4(41));
        for _ in 0..MAX_FAILURES {
            let res = send(
                &app,
                change_req(Some(&cookie), &token, (WRONG_FORM, NEW_FORM, NEW_FORM), a),
            )
            .await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert!(text_of(res).await.contains(MSG_WRONG));
        }
        // Over the limit: 429 and no check, even with the right current password.
        let res = send(
            &app,
            change_req(Some(&cookie), &token, (SECRET_FORM, NEW_FORM, NEW_FORM), a),
        )
        .await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(text_of(res).await.contains(MSG_LIMITED));
        // The same limiter as the login: this client cannot log in either.
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(41)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(file_hash(&file), secret_hash());
        assert!(still_logged_in(&app, &cookie).await);
        // Login failures count against a change too.
        let b = ip4(42);
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                login_status(&app, "nope", b).await,
                StatusCode::UNAUTHORIZED
            );
        }
        let res = send(
            &app,
            change_req(
                Some(&cookie),
                &token,
                (SECRET_FORM, NEW_FORM, NEW_FORM),
                Some(b),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(file_hash(&file), secret_hash());
    }

    #[tokio::test]
    async fn new_password_follows_the_rules_of_pfarm_passwd() {
        let (app, _dir, file) = app_with_file();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let a = Some(ip4(43));
        let cases = [
            (
                (SECRET_FORM, NEW_FORM, "a%20new%20test%20secreT"),
                "do not match",
            ),
            ((SECRET_FORM, "short", "short"), "at least 12 characters"),
            (
                (SECRET_FORM, "elevenchars", "elevenchars"),
                "at least 12 characters",
            ),
            ((SECRET_FORM, "", ""), "at least 12 characters"),
        ];
        for (fields, why) in cases {
            let res = send(&app, change_req(Some(&cookie), &token, fields, a)).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{why}");
            let text = text_of(res).await;
            assert!(text.contains(why), "{why}");
            assert!(text.contains("The password was not changed."));
        }
        assert_eq!(file_hash(&file), secret_hash());
        // A refused new password is not a failed attempt: the client still has them all.
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                login_status(&app, "nope", ip4(43)).await,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn changed_password_is_in_force_at_once_and_ends_other_sessions() {
        let (app, dir, file) = app_with_file();
        let mine = logged_in(&app).await;
        let other = logged_in(&app).await;
        let third = logged_in(&app).await;
        let token = token_of(&app, &mine).await;
        let res = send(
            &app,
            change_req(
                Some(&mine),
                &token,
                (SECRET_FORM, NEW_FORM, NEW_FORM),
                Some(ip4(44)),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(SET_COOKIE).is_none());
        let text = text_of(res).await;
        assert!(text.contains(MSG_CHANGED));
        // The session that made the change stays, with its token; the others are gone.
        assert!(still_logged_in(&app, &mine).await);
        assert_eq!(token_of(&app, &mine).await, token);
        assert!(!still_logged_in(&app, &other).await);
        assert!(!still_logged_in(&app, &third).await);
        // In force without a restart: the old password fails, the new one works.
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(45)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            login_status(&app, NEW_FORM, ip4(45)).await,
            StatusCode::SEE_OTHER
        );
        // On disk: the new hash only, through a temporary file that is gone.
        let stored = file_hash(&file);
        assert!(stored.starts_with("$argon2id$"));
        assert!(crate::cred::verify(NEW, &stored));
        assert!(!crate::cred::verify(SECRET, &stored));
        let on_disk = std::fs::read_to_string(&file).unwrap();
        assert!(!on_disk.contains(NEW) && !on_disk.contains(SECRET));
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["admin.hash"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A second change from the same session, back again, works the same way.
        let res = send(
            &app,
            change_req(
                Some(&mine),
                &token,
                (NEW_FORM, SECRET_FORM, SECRET_FORM),
                Some(ip4(44)),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(crate::cred::verify(SECRET, &file_hash(&file)));
    }

    #[tokio::test]
    async fn failed_write_changes_nothing() {
        // A hash file path that cannot be written (its parent is a regular file), and no
        // hash file at all.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, "x").unwrap();
        let unwritable = AppState::new(secret_hash())
            .with_hash_file(blocker.join("admin.hash"))
            .unwrap();
        for app in [router(unwritable), app()] {
            let mine = logged_in(&app).await;
            let other = logged_in(&app).await;
            let token = token_of(&app, &mine).await;
            let res = send(
                &app,
                change_req(
                    Some(&mine),
                    &token,
                    (SECRET_FORM, NEW_FORM, NEW_FORM),
                    Some(ip4(46)),
                ),
            )
            .await;
            assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let text = text_of(res).await;
            assert!(text.contains(MSG_FAILED));
            assert!(text.contains("<h1>Settings</h1>"));
            // The password in force is the old one, and no session ended.
            assert_eq!(
                login_status(&app, NEW_FORM, ip4(47)).await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                login_status(&app, SECRET_FORM, ip4(47)).await,
                StatusCode::SEE_OTHER
            );
            assert!(still_logged_in(&app, &mine).await);
            assert!(still_logged_in(&app, &other).await);
        }
        assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "x");
    }

    #[tokio::test]
    async fn no_password_appears_in_a_response() {
        let (app, _dir, _file) = app_with_file();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let mismatch = "another test secret";
        let cases = [
            (WRONG_FORM, NEW_FORM, NEW_FORM),
            (SECRET_FORM, NEW_FORM, "another%20test%20secret"),
            (SECRET_FORM, "short", "short"),
            (SECRET_FORM, NEW_FORM, NEW_FORM),
        ];
        let mut responses = Vec::new();
        for fields in cases {
            responses.push(send(&app, change_req(Some(&cookie), &token, fields, None)).await);
        }
        // Over the limit (429) after failures from one client.
        let ip = Some(ip4(48));
        for _ in 0..=MAX_FAILURES {
            responses.push(
                send(
                    &app,
                    change_req(Some(&cookie), &token, (WRONG_FORM, NEW_FORM, NEW_FORM), ip),
                )
                .await,
            );
        }
        let statuses: Vec<_> = responses.iter().map(|r| r.status().as_u16()).collect();
        assert_eq!(&statuses[..4], [401, 400, 400, 200]);
        assert_eq!(statuses.last(), Some(&429));
        for res in responses {
            for (name, value) in res.headers() {
                let value = value.to_str().unwrap_or_default();
                for pw in [SECRET, NEW, WRONG, mismatch, "short"] {
                    assert!(!value.contains(pw), "{name}");
                }
            }
            let text = text_of(res).await;
            for pw in [SECRET, NEW, WRONG, mismatch, "short"] {
                assert!(!text.contains(pw), "{pw} in a page");
            }
            for pw in [SECRET_FORM, NEW_FORM, WRONG_FORM] {
                assert!(!text.contains(pw));
            }
        }
        // The journal lines are fixed text.
        for line in [LOG_CHANGED, LOG_FAILED] {
            assert!(line.starts_with("pfarm: password change"));
            for pw in [SECRET, NEW, WRONG] {
                assert!(!line.contains(pw));
            }
        }
    }

    /// Logins with the old password racing a change: each one either ran wholly before the
    /// change (its session is then ended by it) or after it (and fails). No session made with
    /// the old password survives, whatever the order.
    #[tokio::test]
    async fn login_racing_a_change_gets_no_lasting_session() {
        let (app, _dir, file) = app_with_file();
        let mine = logged_in(&app).await;
        let token = token_of(&app, &mine).await;
        let mut logins = Vec::new();
        for n in 0..6u8 {
            let app = app.clone();
            logins.push(tokio::spawn(async move {
                send(&app, login_req(SECRET_FORM, Some(ip4(60 + n)))).await
            }));
        }
        let change = {
            let app = app.clone();
            let mine = mine.clone();
            tokio::spawn(async move {
                send(
                    &app,
                    change_req(
                        Some(&mine),
                        &token,
                        (SECRET_FORM, NEW_FORM, NEW_FORM),
                        Some(ip4(59)),
                    ),
                )
                .await
                .status()
            })
        };
        for n in 6..12u8 {
            let app = app.clone();
            logins.push(tokio::spawn(async move {
                send(&app, login_req(SECRET_FORM, Some(ip4(60 + n)))).await
            }));
        }
        assert_eq!(change.await.unwrap(), StatusCode::OK);
        for login in logins {
            let res = login.await.unwrap();
            match res.status() {
                StatusCode::SEE_OTHER => {
                    let cookie = cookie_of(&res);
                    assert!(
                        !still_logged_in(&app, &cookie).await,
                        "old session survived"
                    );
                }
                StatusCode::UNAUTHORIZED => {}
                other => panic!("unexpected {other}"),
            }
        }
        assert!(still_logged_in(&app, &mine).await);
        assert!(crate::cred::verify(NEW, &file_hash(&file)));
    }

    #[test]
    fn end_others_keeps_one_session() {
        let t0 = Instant::now();
        let mut s = Sessions::default();
        for id in ["a", "b", "c"] {
            s.create(id.into(), format!("tok-{id}"), t0);
        }
        s.end_others("b");
        assert!(s.is_valid("b", t0));
        assert_eq!(s.check_token("b", Some("tok-b"), t0), TokenCheck::Ok);
        assert!(!s.is_valid("a", t0) && !s.is_valid("c", t0));
        assert_eq!(s.entries.len(), 1);
    }

    #[test]
    fn with_hash_file_refuses_a_shared_state() {
        let state = AppState::new(String::new());
        assert!(state.clone().with_hash_file("x".into()).is_err());
        assert!(state.with_hash_file("x".into()).is_ok());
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
