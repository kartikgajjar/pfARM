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

/// The `__Host-` prefix: browsers take the cookie only when it is Secure, has Path=/ and no
/// Domain (which `session_cookie` gives it), so another host cannot set or shadow it.
pub const SESSION_COOKIE: &str = "__Host-pfarm_session";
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

    /// Ends every session (the password in force changed).
    fn end_all(&mut self) {
        self.entries.clear();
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
    /// The identity registry; None in tests that do not need it.
    identity: Option<crate::identity::IdentityState>,
}

impl Inner {
    fn new(hash: String, sysroot: std::path::PathBuf) -> Inner {
        Inner {
            hash: Mutex::new(hash),
            hash_file: None,
            sessions: Mutex::default(),
            limiter: Mutex::default(),
            check_gate: tokio::sync::Semaphore::new(1),
            devices: crate::devices::DevicesState::new(crate::devices::DEFAULT_LEASES_FILE.into()),
            sysroot,
            rules: crate::rules::RulesSource::default(),
            traffic: crate::traffic::Traffic::new(Default::default()),
            identity: None,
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

    /// Sets the identity registry (shared with later collectors). Fails, instead of doing
    /// nothing, when the state is already shared (cloned).
    pub fn with_identity(
        mut self,
        identity: crate::identity::IdentityState,
    ) -> Result<AppState, String> {
        match Arc::get_mut(&mut self.0) {
            Some(inner) => {
                inner.identity = Some(identity);
                Ok(self)
            }
            None => Err("internal: identity set after the app state was shared".to_string()),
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

    /// The hash to check a password against, read again from the hash file: when the file holds
    /// a valid hash other than the one in force (`pfarm passwd` ran since the console started),
    /// that hash is put in force and every session ends. When the file cannot be read or is not
    /// a valid hash, or does not end with a line ending (`pfarm passwd` may be writing it), the
    /// hash in force stays. Blocking (a small file read); call it under `check_gate`, off the
    /// async threads.
    fn refresh_hash(&self) -> String {
        if let Some(path) = &self.0.hash_file {
            if let Ok(on_disk) = crate::cred::reread_hash_file(path) {
                // Sessions, then hash: the order the password change takes them in.
                let mut sessions = self.sessions();
                let mut hash = self.hash();
                if *hash != on_disk {
                    *hash = on_disk;
                    sessions.end_all();
                    eprintln!("{LOG_RELOADED}");
                }
            }
        }
        self.current_hash()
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
        .route("/devices/{id}", get(device_detail))
        .route("/devices/{id}/{action}", post(device_action))
        .route("/devices/decisions/{decision}/revert", post(device_revert))
        .route("/traffic", get(traffic))
        .route("/trends", get(trends))
        .route("/settings", get(settings))
        .route("/settings/password", post(settings_password))
        .route("/settings/reset", post(settings_reset))
        .route("/static/style.css", get(style))
        .layer(DefaultBodyLimit::max(4096))
        .layer(map_response(security_headers))
        .with_state(state)
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    h.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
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

impl SessionPage for crate::inventory::InventoryPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::device_page::DevicePage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::device_page::ConfirmPage {
    fn csrf_mut(&mut self) -> &mut Csrf {
        &mut self.csrf
    }
}

impl SessionPage for crate::device_page::ErrorPage {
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

/// The Settings page: the password change form and the reset form, each with its own result
/// line. The results are fixed texts of this file and counts: nothing the client sent is shown
/// back.
#[derive(Template, Default)]
#[template(path = "settings.html")]
struct SettingsPage {
    done: Option<&'static str>,
    error: Option<String>,
    reset_done: Option<String>,
    reset_error: Option<&'static str>,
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
    match crate::health::page(&s.0.sysroot, s.0.identity.clone()).await {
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

/// The Inventory page. The registry is read once, inside `spawn_blocking`, into owned rows; the
/// lock is gone before the page renders.
async fn devices(State(s): State<AppState>, h: HeaderMap, uri: axum::http::Uri) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let query = crate::inventory::InventoryQuery::parse(uri.query());
    let devices = s.0.devices.clone();
    let identity = s.0.identity.clone();
    let built = tokio::task::spawn_blocking(move || match identity {
        Some(identity) => {
            let leases = devices.leases();
            let now = crate::identity::now_secs();
            identity.with_registry(|reg| crate::inventory::build(reg, &leases, now, &query))
        }
        None => crate::inventory::InventoryPage::unavailable(&query),
    })
    .await;
    match built {
        Ok(page) => protected(&s, &h, page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

const NO_IDENTITY: &str = "Device identity is not available.";
const NO_DEVICE: &str = "No such device.";

/// The device error page (404, 400 or 500) with a plain sentence, inside the frame.
fn device_error(
    token: Csrf,
    status: StatusCode,
    message: impl Into<String>,
    back: &str,
) -> Response {
    let page = crate::device_page::ErrorPage::new(message, back.to_string());
    render_session_status(status, token, page)
}

/// The device detail page (R080-1 R4). The registry is read once, inside `spawn_blocking`, into
/// an owned snapshot; leases, ARP, DNS counts and the decision log are read after the lock is
/// gone. A GET never changes anything (the possible name is only offered).
async fn device_detail(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let Some(token) = s.session_token(&h) else {
        return Redirect::to("/login").into_response();
    };
    let Some(identity) = s.0.identity.clone() else {
        return device_error(token, StatusCode::NOT_FOUND, NO_IDENTITY, "/devices");
    };
    let Some(id) = crate::identity::registry::DeviceId::parse(&id) else {
        return device_error(token, StatusCode::NOT_FOUND, NO_DEVICE, "/devices");
    };
    let devices = s.0.devices.clone();
    let traffic = s.0.traffic.clone();
    let built = tokio::task::spawn_blocking(move || {
        // The leases are read before the lock: they name the devices as the device list does.
        let leases = devices.leases();
        let snap = identity.with_registry(|reg| crate::device_page::snapshot(reg, &id, &leases))?;
        let ips = snap.current_ips();
        let (counts, hint) = traffic.dns_for(&ips, crate::identity::now_secs());
        let out = crate::device_page::Outside {
            leases,
            arp: crate::devices::read_arp()
                .map(|t| crate::devices::parse_arp(&t))
                .unwrap_or_default(),
            dns: ips.into_iter().zip(counts).collect(),
            hint,
            decisions: crate::identity::store::load_decisions(identity.dir()),
            failed: identity.failed_ids(),
        };
        Some(crate::device_page::build(&snap, &out))
    })
    .await;
    match built {
        Ok(Some(page)) => render_session(token, page),
        Ok(None) => device_error(token, StatusCode::NOT_FOUND, NO_DEVICE, "/devices"),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The fields of every device action form; each action reads the ones it needs.
#[derive(Deserialize)]
struct DeviceForm {
    csrf: Option<String>,
    label: Option<String>,
    interface: Option<String>,
    into: Option<String>,
    confirm: Option<String>,
    /// The device page to go back to after a revert.
    device: Option<String>,
}

fn see_device(id: &crate::identity::registry::DeviceId) -> Response {
    Redirect::to(&format!("/devices/{id}")).into_response()
}

/// One admin action on a device. Order: the POST check (403 or /login, nothing changes), the
/// registry (404), the id and action (404), the device (404), the fields (400). Merge, split and
/// archive answer a confirmation page until the form carries confirm=1. The action runs in
/// `spawn_blocking`, outside any registry lock taken here.
async fn device_action(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::Path((id, action)): axum::extract::Path<(String, String)>,
    form: Result<Form<DeviceForm>, FormRejection>,
) -> Response {
    use crate::identity::actions::Action;
    use crate::identity::mac::Mac;
    use crate::identity::registry::DeviceId;
    let form = form.ok().map(|Form(f)| f);
    let token = form.as_ref().and_then(|f| f.csrf.clone());
    if let Err(refused) = s.check_post(&h, token.as_deref()) {
        return refused;
    }
    let Some(csrf) = s.session_token(&h) else {
        return Redirect::to("/login").into_response();
    };
    let Some(identity) = s.0.identity.clone() else {
        return device_error(csrf, StatusCode::NOT_FOUND, NO_IDENTITY, "/devices");
    };
    let known = [
        "rename",
        "approve",
        "ignore",
        "confirm",
        "reject",
        "merge",
        "split",
        "archive",
        "unarchive",
    ];
    let (Some(id), true) = (DeviceId::parse(&id), known.contains(&action.as_str())) else {
        return device_error(csrf, StatusCode::NOT_FOUND, NO_DEVICE, "/devices");
    };
    let Some(form) = form else {
        return device_error(
            csrf,
            StatusCode::BAD_REQUEST,
            "The form was not complete.",
            "/devices",
        );
    };
    let back = format!("/devices/{id}");
    let into = form.into.as_deref().map(DeviceId::parse);
    let interface = form.interface.as_deref().map(Mac::parse);
    // The names for the confirmation page, as the device list shows them: the leases are read
    // first, the names under the lock and copied out.
    let lookup = {
        let identity = identity.clone();
        let devices = s.0.devices.clone();
        let into = into.flatten();
        tokio::task::spawn_blocking(move || {
            let leases = devices.leases();
            identity.with_registry(|reg| {
                reg.device(&id).map(|_| {
                    let name = |d: &DeviceId| crate::device_page::name_in(reg, &leases, d);
                    let other = into.and_then(|o| reg.device(&o).map(|_| name(&o)));
                    (name(&id), other)
                })
            })
        })
        .await
    };
    let (name, other) = match lookup {
        Ok(Some(names)) => names,
        Ok(None) => return device_error(csrf, StatusCode::NOT_FOUND, NO_DEVICE, "/devices"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let bad = |what: &str| {
        device_error(
            csrf.clone(),
            StatusCode::BAD_REQUEST,
            format!("The {what} in the form is not valid."),
            &back,
        )
    };
    let act = match action.as_str() {
        "rename" => Action::Rename {
            label: form.label.clone().unwrap_or_default(),
        },
        "approve" => Action::Approve,
        "ignore" => Action::Ignore,
        "archive" => Action::Archive,
        "unarchive" => Action::Unarchive,
        "merge" => match into {
            Some(Some(into)) if other.is_some() => Action::Merge { into },
            _ => return bad("device to merge into"),
        },
        "confirm" | "reject" | "split" => {
            let Some(Some(mac)) = interface else {
                return bad("interface");
            };
            match action.as_str() {
                "confirm" => Action::Confirm { interface: mac },
                "reject" => Action::Reject { interface: mac },
                _ => Action::Split { interface: mac },
            }
        }
        _ => return device_error(csrf, StatusCode::NOT_FOUND, NO_DEVICE, "/devices"),
    };
    if crate::device_page::CONFIRMED.contains(&action.as_str())
        && form.confirm.as_deref() != Some("1")
    {
        let page = match &act {
            Action::Merge { into } => crate::device_page::confirm_page(
                &id,
                &name,
                "merge",
                Some((into, other.as_deref().unwrap_or_default())),
                None,
            ),
            Action::Split { interface } => {
                crate::device_page::confirm_page(&id, &name, "split", None, Some(interface))
            }
            _ => crate::device_page::confirm_page(&id, &name, "archive", None, None),
        };
        return render_session(csrf, page);
    }
    let done =
        tokio::task::spawn_blocking(move || identity.act(&id, act, crate::identity::now_secs()))
            .await;
    match done {
        Ok(Ok(_)) => see_device(&id),
        Ok(Err(e)) => {
            let (status, text) = crate::device_page::error_of(&action, &e);
            device_error(csrf, status, text, &back)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Reverts one decision, then goes back to the device page the form came from.
async fn device_revert(
    State(s): State<AppState>,
    h: HeaderMap,
    axum::extract::Path(decision): axum::extract::Path<String>,
    form: Result<Form<DeviceForm>, FormRejection>,
) -> Response {
    let form = form.ok().map(|Form(f)| f);
    let token = form.as_ref().and_then(|f| f.csrf.clone());
    if let Err(refused) = s.check_post(&h, token.as_deref()) {
        return refused;
    }
    let Some(csrf) = s.session_token(&h) else {
        return Redirect::to("/login").into_response();
    };
    let Some(identity) = s.0.identity.clone() else {
        return device_error(csrf, StatusCode::NOT_FOUND, NO_IDENTITY, "/devices");
    };
    let Ok(decision) = decision.parse::<u64>() else {
        return device_error(csrf, StatusCode::NOT_FOUND, "No such decision.", "/devices");
    };
    let device = form
        .and_then(|f| f.device)
        .and_then(|d| crate::identity::registry::DeviceId::parse(&d));
    let back = device.map_or("/devices".to_string(), |d| format!("/devices/{d}"));
    let done =
        tokio::task::spawn_blocking(move || identity.revert(decision, crate::identity::now_secs()))
            .await;
    match done {
        Ok(Ok(_)) => Redirect::to(&back).into_response(),
        Ok(Err(e)) if e == "no such decision" => {
            device_error(csrf, StatusCode::NOT_FOUND, "No such decision.", &back)
        }
        Ok(Err(e)) => {
            let (status, text) = crate::device_page::error_of("revert", &e);
            device_error(csrf, status, text, &back)
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The address-to-label map for Traffic and Trends (empty without a registry).
fn ip_labels(identity: &Option<crate::identity::IdentityState>) -> crate::identity::IpLabels {
    identity.as_ref().map(|i| i.ip_labels()).unwrap_or_default()
}

async fn traffic(State(s): State<AppState>, h: HeaderMap, uri: axum::http::Uri) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let device = crate::traffic::device_param(uri.query());
    let traffic = s.0.traffic.clone();
    let identity = s.0.identity.clone();
    match tokio::task::spawn_blocking(move || {
        let mut page = traffic.page(device);
        page.apply_labels(&ip_labels(&identity));
        page
    })
    .await
    {
        Ok(page) => protected(&s, &h, page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn trends(State(s): State<AppState>, h: HeaderMap, uri: axum::http::Uri) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let query = crate::trends::Query::parse(uri.query());
    let traffic = s.0.traffic.clone();
    let identity = s.0.identity.clone();
    match tokio::task::spawn_blocking(move || {
        let mut page = traffic.trends(&query);
        page.apply_labels(&ip_labels(&identity), query.device);
        page
    })
    .await
    {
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
    // The hash file is read again first, so a `pfarm passwd` is in force without a restart.
    let state = s.clone();
    let ok = tokio::task::spawn_blocking(move || {
        let hash = state.refresh_hash();
        crate::cred::verify(&form.pw, &hash)
    })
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
    (
        StatusCode::SEE_OTHER,
        [
            (LOCATION, "/health".to_string()),
            (SET_COOKIE, session_cookie(&id)),
        ],
    )
        .into_response()
}

/// The Set-Cookie value of a new session: Secure, Path=/ and no Domain, as `__Host-` needs.
fn session_cookie(id: &str) -> String {
    format!(
        "{SESSION_COOKIE}={id}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    )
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
const LOG_CHANGED: &str =
    "pfarm: password changed; all other sessions ended, the changing one has a new id";
const LOG_FAILED: &str = "pfarm: password change failed, the password in force is unchanged";
const LOG_RELOADED: &str =
    "pfarm: the hash file holds a new password (pfarm passwd); it is in force, all sessions ended";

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

/// A form posted from the Settings page: it carries the session's CSRF token.
trait SettingsForm {
    fn csrf(&self) -> Option<&str>;
}

impl SettingsForm for PasswordForm {
    fn csrf(&self) -> Option<&str> {
        self.csrf.as_deref()
    }
}

/// The first step of every Settings POST: the session and the CSRF token (`check_post`), then
/// the form. Returns the session id and the form.
fn settings_post<F: SettingsForm>(
    s: &AppState,
    headers: &HeaderMap,
    form: Result<Form<F>, FormRejection>,
) -> Result<(String, F), Response> {
    let form = form.ok().map(|Form(f)| f);
    let token = form.as_ref().and_then(|f| f.csrf());
    let id = s.check_post(headers, token)?;
    // check_post refuses a request without a token, so a form that did not parse is gone.
    match form {
        Some(form) => Ok((id, form)),
        None => Err(forbidden()),
    }
}

/// The Settings page as the answer to a POST of session `id`, with that session's token; the
/// login page when the session has ended.
fn settings_reply(s: &AppState, id: &str, status: StatusCode, page: SettingsPage) -> Response {
    match s.sessions().token(id, Instant::now()) {
        Some(token) => render_session_status(status, token, page),
        None => Redirect::to("/login").into_response(),
    }
}

/// The password check of a Settings POST, the same steps as a login: the limiter for the
/// client (`limited` is the page shown when it refuses), then the one-at-a-time gate, the hash
/// file read again (`refresh_hash`, which ends every session when `pfarm passwd` changed it)
/// and the session checked again (it may have ended while this request waited for the gate).
/// Returns the gate's permit, to be held to the end of the request, and the hash in force.
/// Every refusal before the password is checked gives the limiter's reservation back.
async fn settings_check<'a>(
    s: &'a AppState,
    id: &str,
    ip: IpAddr,
    limited: SettingsPage,
) -> Result<(tokio::sync::SemaphorePermit<'a>, String), Response> {
    if !s.limiter().reserve(ip, Instant::now()) {
        return Err(settings_reply(
            s,
            id,
            StatusCode::TOO_MANY_REQUESTS,
            limited,
        ));
    }
    // Held to the end: no login is checked while the hash or the data changes (see
    // login_submit).
    let Ok(permit) = s.0.check_gate.acquire().await else {
        s.limiter().release(ip);
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    let state = s.clone();
    let hash_in_force = match tokio::task::spawn_blocking(move || state.refresh_hash()).await {
        Ok(hash) => hash,
        Err(_) => s.current_hash(),
    };
    if !s.sessions().is_valid(id, Instant::now()) {
        // Ended while this request waited (a logout, a change, a reload): no check was made.
        s.limiter().release(ip);
        return Err(Redirect::to("/login").into_response());
    }
    Ok((permit, hash_in_force))
}

/// POST /settings/password. Order: session and CSRF token (`settings_post`), the new
/// password's rules (`cred::check_new`, no Argon2 work), then `settings_check`: the limiter (a
/// wrong current password counts as a failed login for the client), the one-at-a-time gate,
/// the hash file read again and the session checked again; then the current password against
/// the hash in force, the new hash, the hash file replaced, and only when the write succeeded
/// the new hash put in force, every session ended, and the changing one given a new id, cookie
/// and CSRF token. A failure leaves the hash in force, the file and the sessions as they were.
async fn settings_password(
    State(s): State<AppState>,
    client: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    form: Result<Form<PasswordForm>, FormRejection>,
) -> Response {
    let (id, form) = match settings_post(&s, &headers, form) {
        Ok(posted) => posted,
        Err(refused) => return refused,
    };
    let page = |msg: String| SettingsPage {
        error: Some(msg),
        ..SettingsPage::default()
    };
    let refused = |status: StatusCode, msg: String| settings_reply(&s, &id, status, page(msg));
    if let Err(why) = crate::cred::check_new(&form.new, &form.again) {
        return refused(
            StatusCode::BAD_REQUEST,
            format!("The new password was refused: {why}. The password was not changed."),
        );
    }
    let ip = client_ip(client);
    let (_permit, hash_in_force) =
        match settings_check(&s, &id, ip, page(MSG_LIMITED.to_string())).await {
            Ok(checked) => checked,
            Err(refused) => return refused,
        };
    // The new session's secrets, before anything changes: a failure here changes nothing.
    let (Some(new_id), Some(new_csrf)) = (new_session_id(), new_session_id()) else {
        s.limiter().release(ip);
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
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
            let kept = {
                // All under the sessions lock: no request sees the new hash with the old
                // sessions still open. The old id ends with the others.
                let mut sessions = s.sessions();
                let now = Instant::now();
                // A logout during the Argon2 work (logout does not wait for the gate) is kept.
                let kept = sessions.is_valid(&id, now);
                *s.hash() = phc;
                sessions.end_all();
                if kept {
                    sessions.create(new_id.clone(), new_csrf.clone(), now);
                }
                kept
            };
            eprintln!("{LOG_CHANGED}");
            if !kept {
                return Redirect::to("/login").into_response();
            }
            let mut res = render_session_status(
                StatusCode::OK,
                Csrf(new_csrf),
                SettingsPage {
                    done: Some(MSG_CHANGED),
                    ..SettingsPage::default()
                },
            );
            match HeaderValue::from_str(&session_cookie(&new_id)) {
                Ok(v) => {
                    res.headers_mut().insert(SET_COOKIE, v);
                    res
                }
                Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
    }
}

/// The reset form: the current password only.
#[derive(Deserialize)]
struct ResetForm {
    csrf: Option<String>,
    #[serde(default)]
    current: String,
}

impl SettingsForm for ResetForm {
    fn csrf(&self) -> Option<&str> {
        self.csrf.as_deref()
    }
}

const MSG_RESET_WRONG: &str = "Wrong current password. Nothing was reset.";
const MSG_RESET_LIMITED: &str = "Too many failed attempts. Wait a minute and try again. \
                                 Nothing was reset.";
const MSG_RESET_FAILED: &str = "The reset failed. The console log gives the reason.";
const LOG_RESET_FAILED: &str = "pfarm: reset of all data failed: the reset task ended early";

/// What a reset did, for the journal and the page: counts and fixed text only.
fn reset_lines(d: crate::history::Deleted) -> (String, String) {
    let refused = if d.dir_refused {
        "; the history directory is not a directory (a symbolic link?), so nothing in it was \
         deleted"
    } else {
        ""
    };
    let log = format!(
        "pfarm: all data reset; {} history files deleted, {} could not be deleted{refused}",
        d.files, d.failed
    );
    let mut page = format!(
        "All data reset. History files deleted: {}. History files that could not be \
         deleted: {}.",
        d.files, d.failed
    );
    if d.failed > 0 {
        page.push_str(" The console log says so; the next reset tries them again.");
    }
    if d.dir_refused {
        page.push_str(
            " The history directory is not a directory (a symbolic link?), so no file in it \
             was deleted.",
        );
    }
    (log, page)
}

/// POST /settings/reset. The same order as the password change: session and CSRF token
/// (`settings_post`), then `settings_check` (limiter, gate, hash file read again, session
/// checked again), then the current password against the hash in force (a wrong one counts as
/// a failed login and changes nothing). Then, still under the gate, `Traffic::reset` off the
/// async threads: the history files and the data in memory. Sessions and the password are
/// not touched; the asking session stays. One fixed line with the counts goes to the journal.
async fn settings_reset(
    State(s): State<AppState>,
    client: Option<Extension<ClientIp>>,
    headers: HeaderMap,
    form: Result<Form<ResetForm>, FormRejection>,
) -> Response {
    let (id, form) = match settings_post(&s, &headers, form) {
        Ok(posted) => posted,
        Err(refused) => return refused,
    };
    let page = |msg: &'static str| SettingsPage {
        reset_error: Some(msg),
        ..SettingsPage::default()
    };
    let ip = client_ip(client);
    let (_permit, hash_in_force) = match settings_check(&s, &id, ip, page(MSG_RESET_LIMITED)).await
    {
        Ok(checked) => checked,
        Err(refused) => return refused,
    };
    let ResetForm { current, .. } = form;
    let ok = tokio::task::spawn_blocking(move || crate::cred::verify(&current, &hash_in_force))
        .await
        .unwrap_or(false);
    if !ok {
        // The attempt stays counted, as a failed login.
        return settings_reply(&s, &id, StatusCode::UNAUTHORIZED, page(MSG_RESET_WRONG));
    }
    s.limiter().release(ip);
    if !s.sessions().is_valid(&id, Instant::now()) {
        // Logged out during the check: nothing is reset.
        return Redirect::to("/login").into_response();
    }
    let traffic = s.0.traffic.clone();
    let identity = s.0.identity.clone();
    let reset = tokio::task::spawn_blocking(move || (traffic.reset(), identity.map(|i| i.reset())));
    let Ok((deleted, cleared)) = reset.await else {
        eprintln!("{LOG_RESET_FAILED}");
        return settings_reply(
            &s,
            &id,
            StatusCode::INTERNAL_SERVER_ERROR,
            page(MSG_RESET_FAILED),
        );
    };
    let (log, done) = reset_lines(deleted);
    eprintln!("{log}");
    if let Some(c) = cleared {
        eprintln!(
            "pfarm: identity data reset; {} files deleted, {} could not be deleted{}",
            c.files,
            c.failed,
            if c.dir_refused {
                "; the identity directory is not a directory (a symbolic link?)"
            } else {
                ""
            }
        );
    }
    settings_reply(
        &s,
        &id,
        StatusCode::OK,
        SettingsPage {
            reset_done: Some(done),
            ..SettingsPage::default()
        },
    )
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
        logged_in_with(app, SECRET_FORM).await
    }

    async fn logged_in_with(app: &Router, entry: &str) -> String {
        let res = send(app, login_req(entry, None)).await;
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
        assert!(raw.starts_with("__Host-pfarm_session="));
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(raw.contains(part), "missing {part}");
        }
        // What the __Host- prefix requires (R040-S6): Secure, Path=/ and no Domain.
        let attrs: Vec<&str> = raw.split(';').map(str::trim).collect();
        assert!(attrs.contains(&"Secure") && attrs.contains(&"Path=/"));
        assert!(!raw.to_ascii_lowercase().contains("domain"));
        assert_eq!(SESSION_COOKIE, "__Host-pfarm_session");
        let first = cookie_of(&res);
        let id = first.strip_prefix("__Host-pfarm_session=").unwrap();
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
        assert_ne!(Some(ta.as_str()), a.strip_prefix("__Host-pfarm_session="));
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
        for cookie in [None, Some("__Host-pfarm_session=bogus")] {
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

    #[tokio::test]
    async fn browser_login_under_same_origin_policy_gets_a_session() {
        let app = app();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40));
        let host = "192.0.2.1";
        let origin = format!("https://{host}");
        let browser = [
            ("host", host),
            ("origin", origin.as_str()),
            ("sec-fetch-site", "same-origin"),
        ];
        let res = send(&app, login_with(SECRET_FORM, ip, &browser)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(res.headers().get(SET_COOKIE).is_some());

        let null_origin = [
            ("host", host),
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
        ];
        let res = send(&app, login_with(SECRET_FORM, ip, &null_origin)).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get(SET_COOKIE).is_none());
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
                // A GET form (the Trends range form) carries no token: it would end in the URL.
                let forms = text.matches("<form method=\"post\"").count();
                assert!(forms >= 1, "{path}: Log out form");
                assert_eq!(
                    text.matches("<form").count() - forms,
                    text.matches("<form method=\"get\"").count(),
                    "{path}: a form that is neither post nor get"
                );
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
                    SESSION_PAGES.iter().any(|(_, t)| *t == name)
                        || DEVICE_TEMPLATES.contains(&name.as_str()),
                    "{name} is not in SESSION_PAGES or DEVICE_TEMPLATES"
                );
            }
            // Any form a page adds carries the token.
            // A GET form carries no token (it would end in the URL); every other form does.
            let forms =
                text.matches("<form").count() - text.matches("<form method=\"get\"").count();
            let fields = text.matches("name=\"csrf\" value=\"{{ csrf }}\"").count();
            assert_eq!(forms, fields, "{name}: a form without the csrf field");
        }
    }

    #[tokio::test]
    async fn the_inventory_redirects_to_the_login_without_a_session() {
        let f = reset_fixture();
        for path in ["/devices", "/devices?conn=online&q=a&page=2"] {
            for cookie in [None, Some("__Host-pfarm_session=bogus")] {
                let res = send(&f.app, get_with(path, cookie)).await;
                assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
                assert_eq!(res.headers()[LOCATION], "/login");
            }
        }
    }

    #[tokio::test]
    async fn the_inventory_without_a_registry_says_so() {
        let app = app();
        let cookie = logged_in(&app).await;
        let res = send(&app, get_with("/devices", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(text.contains("Device identity is not available."));
        assert!(!text.contains("<tbody>"));
    }

    #[tokio::test]
    async fn the_inventory_lists_the_registry_with_lease_names_and_filters() {
        let f = reset_fixture();
        let cookie = logged_in(&f.app).await;
        let get = |path: &str| get_with(path, Some(&cookie));
        let text = text_of(send(&f.app, get("/devices")).await).await;
        assert!(text.contains("<h1>Devices</h1>"));
        assert!(text.contains("00:00:5e:00:53:01"), "{text}");
        assert!(text.contains("1 devices, 0 online now"), "{text}");
        assert!(text.contains("Unnamed device"));
        // A filter that matches nothing, unknown keys and bad values are fine.
        let text =
            text_of(send(&f.app, get("/devices?q=nothing&junk=1&conn=bad&page=0")).await).await;
        assert!(text.contains("No devices match."));
        assert!(text.contains("value=\"nothing\""));
        let text = text_of(send(&f.app, get("/devices?q=%3Cb%3Ex")).await).await;
        assert!(text.contains("value=\"&#60;b&#62;x\""), "{text}");
        assert!(!text.contains("<b>x"));
    }

    /// Labels on Traffic and Trends: a label with markup is shown as text, next to its address.
    #[tokio::test]
    async fn traffic_and_trends_show_the_label_of_a_labelled_device_escaped() {
        let f = reset_fixture();
        count_some_traffic(&f.traffic);
        let now = crate::identity::now_secs();
        f.identity.with_registry(|r| {
            let mac = crate::identity::mac::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a]);
            let ip = "192.0.2.10".parse().unwrap();
            let id = r
                .observe(
                    mac,
                    Some((ip, crate::identity::registry::IpSource::Lease)),
                    now,
                )
                .unwrap();
            assert!(r.set_label(&id, Some("<b>x</b>")));
        });
        let cookie = logged_in(&f.app).await;
        let escaped = "&#60;b&#62;x&#60;/b&#62;";
        for path in [
            "/traffic",
            "/traffic?device=192.0.2.10",
            "/trends",
            "/trends?device=192.0.2.10",
        ] {
            let text = text_of(send(&f.app, get_with(path, Some(&cookie))).await).await;
            assert!(text.contains(escaped), "{path}: {text}");
            assert!(!text.contains("<b>x"), "{path}");
        }
        // The data stays keyed by address.
        let text = text_of(send(&f.app, get_with("/traffic", Some(&cookie))).await).await;
        assert!(text.contains("href=\"/traffic?device=192.0.2.10\""));
        // A device without a label keeps its name.
        f.identity.with_registry(|r| {
            let mac = crate::identity::mac::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x0a]);
            let id = r.interface(&mac).unwrap().device;
            r.set_label(&id, None);
        });
        let text = text_of(send(&f.app, get_with("/traffic", Some(&cookie))).await).await;
        assert!(!text.contains(escaped));
        assert!(text.contains("host-a"));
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
            let res = send(&app, get_with(path, Some("__Host-pfarm_session=bogus"))).await;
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
            assert!(text.contains("pfARM comes with ABSOLUTELY NO WARRANTY"));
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
            assert_eq!(h[REFERRER_POLICY], "same-origin", "{uri}");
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
        // Three in the password form, one in the reset form.
        assert_eq!(text.matches("type=\"password\"").count(), 4);
        assert!(!text.contains(" style="));
        assert!(!text.to_lowercase().contains("<script"));
    }

    // Reset all data (R040-1 R5). Test strings and documentation addresses only.

    /// A state tree with every kind of file the reset must leave alone, and an app over it.
    struct ResetFixture {
        root: tempfile::TempDir,
        app: Router,
        traffic: crate::traffic::Traffic,
        identity: crate::identity::IdentityState,
    }

    impl ResetFixture {
        fn path(&self, rel: &str) -> std::path::PathBuf {
            self.root.path().join(rel)
        }
    }

    const DAY_FILES: [&str; 3] = ["2026-12-09.jsonl", "2026-12-10.jsonl", "2026-12-11.jsonl"];

    /// The identity files a reset deletes (identity.key stays).
    const IDENTITY_FILES: [&str; 4] = [
        "state/identity/registry.json",
        "state/identity/registry.json.prev",
        "state/identity/registry.json.bad",
        "state/identity/decisions.jsonl",
    ];

    fn reset_fixture() -> ResetFixture {
        let root = tempfile::tempdir().unwrap();
        let p = |rel: &str| root.path().join(rel);
        for d in ["etc", "state/history/2026-12-01.jsonl", "outside"] {
            std::fs::create_dir_all(p(d)).unwrap();
        }
        let files = [
            ("etc/pfarm.toml", "listen = \"192.0.2.1:8443\"\n"),
            ("state/cert.pem", "test cert\n"),
            ("state/key.pem", "test key\n"),
            (
                "dhcp.leases",
                "4102444800 00:00:5e:00:53:0a 192.0.2.10 host-a *\n",
            ),
            (
                "pihole.log",
                "Dec 11 10:00:00 dnsmasq[1]: query[A] www.example.com from 192.0.2.10\n",
            ),
            ("state/history/README", "not a history file\n"),
            ("state/history/notes.jsonl", "{}\n"),
            ("state/history/2026-12-11.jsonl.bak", "{}\n"),
            ("state/history/+026-12-11.jsonl", "{}\n"),
            ("state/history/2026-12-01.jsonl/2026-12-02.jsonl", "{}\n"),
            ("outside/2026-12-08.jsonl", "outside\n"),
        ];
        for (rel, text) in files {
            std::fs::write(p(rel), text).unwrap();
        }
        for name in DAY_FILES {
            std::fs::write(p("state/history").join(name), "{\"hour\":\"test\"}\n").unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Links named like day files, to a file outside, to the key, to a directory.
            symlink(
                p("outside/2026-12-08.jsonl"),
                p("state/history/2026-12-08.jsonl"),
            )
            .unwrap();
            symlink(p("state/key.pem"), p("state/history/2026-12-07.jsonl")).unwrap();
            symlink(p("outside"), p("state/history/2026-12-06.jsonl")).unwrap();
        }
        let hash_file = p("state/admin.hash");
        crate::cred::write_hash_file(&hash_file, &secret_hash()).unwrap();
        let traffic = crate::traffic::Traffic::new(crate::traffic::TrafficConfig {
            helper_socket: p("none.sock"),
            leases_file: p("dhcp.leases"),
            query_log: p("pihole.log"),
            history_dir: p("state/history"),
            wan_if: Some("eth0".into()),
            lan_if: Some("br-lan".into()),
            apps_file: p("etc/apps.toml"),
            display_utc_offset: Default::default(),
        });
        // Identity files: a saved registry with one device, a previous and an aside copy, a
        // decision line and the key.
        let idir = p("state/identity");
        let mut reg = crate::identity::registry::Registry::new();
        reg.observe(
            crate::identity::mac::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]),
            None,
            1000,
        );
        crate::identity::store::save(&idir, &reg).unwrap();
        crate::identity::store::load_or_create_key(&idir).unwrap();
        for name in ["registry.json.prev", "registry.json.bad", "decisions.jsonl"] {
            std::fs::write(idir.join(name), "{}\n").unwrap();
        }
        let identity = crate::identity::IdentityState::new(
            idir,
            reg,
            crate::identity::store::LoadOutcome::Loaded,
        );
        let state = AppState::new(secret_hash())
            .with_traffic(traffic.clone())
            .unwrap()
            .with_hash_file(hash_file)
            .unwrap()
            .with_identity(identity.clone())
            .unwrap()
            .with_devices(crate::devices::DevicesState::new(p("dhcp.leases")));
        ResetFixture {
            root,
            app: router(state),
            traffic,
            identity,
        }
    }

    /// Two samples in the same hour (so no hourly line is written): one counted sample, a
    /// learned device name.
    fn count_some_traffic(traffic: &crate::traffic::Traffic) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let now = secs - secs % 3600 + 1;
        let line = |k: u64| {
            format!(
                "ipv4 2 tcp 6 100 ESTABLISHED src=192.0.2.10 dst=203.0.113.5 sport=51000 \
                 dport=443 bytes={} src=203.0.113.5 dst=198.51.100.2 sport=443 dport=51000 \
                 bytes={}\n",
                k * 1000,
                k * 50_000
            )
        };
        traffic.with_core(|core| {
            for (k, t) in [(1, now - 1), (2, now)] {
                core.sample(
                    t,
                    crate::traffic::SampleInput {
                        conntrack: Some(Ok(line(k))),
                        leases: Some(crate::devices::parse_leases(
                            "4102444800 00:00:5e:00:53:0a 192.0.2.10 host-a *\n",
                        )),
                        ..Default::default()
                    },
                    &mut |ips| ips.iter().map(|i| (*i, None)).collect(),
                );
            }
        });
    }

    /// Every file under `dir` (links not followed) with its content, or `-> target` for a link.
    fn tree(dir: &std::path::Path) -> std::collections::BTreeMap<String, String> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            out: &mut std::collections::BTreeMap<String, String>,
        ) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
                if kind.is_symlink() {
                    let target = std::fs::read_link(&path).unwrap();
                    out.insert(rel, format!("-> {}", target.display()));
                } else if kind.is_dir() {
                    out.insert(rel.clone() + "/", String::new());
                    walk(root, &path, out);
                } else {
                    // Lossy: identity.key is binary.
                    let bytes = std::fs::read(&path).unwrap();
                    out.insert(rel, String::from_utf8_lossy(&bytes).into_owned());
                }
            }
        }
        let mut out = std::collections::BTreeMap::new();
        walk(dir, dir, &mut out);
        out
    }

    fn reset_req(
        cookie: Option<&str>,
        token: &str,
        current: &str,
        ip: Option<IpAddr>,
    ) -> Request<Body> {
        let mut b = Request::post("/settings/reset")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(COOKIE, c);
        }
        let mut req = b
            .body(Body::from(format!("csrf={token}&current={current}")))
            .unwrap();
        if let Some(ip) = ip {
            req.extensions_mut().insert(ClientIp(ip));
        }
        req
    }

    fn counted_anything(traffic: &crate::traffic::Traffic) -> bool {
        traffic.with_core(|core| core.stats.name_of(&"192.0.2.10".parse().unwrap()).is_some())
    }

    #[tokio::test]
    async fn settings_page_has_the_reset_form() {
        let app = app();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let text = text_of(send(&app, get_with("/settings", Some(&cookie))).await).await;
        assert!(text.contains("<h2>Reset all data</h2>"));
        assert!(text.contains(&format!(
            "<form method=\"post\" action=\"/settings/reset\">{HIDDEN_PREFIX}{token}\">\n\
             <label>Current password <input type=\"password\" name=\"current\" \
             autocomplete=\"current-password\" required></label>"
        )));
        // What is deleted and what is kept.
        for said in [
            "Deleted: the history files",
            "traffic statistics in memory (links, devices, apps, categories, protocols, domains)",
            "device and site names",
            "Kept: the certificate and its key, the config, the password, this session",
            "DHCP server and Pi-hole",
        ] {
            assert!(text.contains(said), "{said}");
        }
    }

    /// Bar 1: the session, the token and the password; a wrong password changes nothing and
    /// counts against the limiter, which then refuses even the right password.
    #[tokio::test]
    async fn reset_needs_session_token_and_password_and_a_wrong_one_changes_nothing() {
        let f = reset_fixture();
        count_some_traffic(&f.traffic);
        let before = tree(f.root.path());
        let a = logged_in(&f.app).await;
        let b = logged_in(&f.app).await;
        let ta = token_of(&f.app, &a).await;
        let tb = token_of(&f.app, &b).await;
        for cookie in [None, Some("__Host-pfarm_session=bogus")] {
            let res = send(&f.app, reset_req(cookie, &ta, SECRET_FORM, None)).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER);
            assert_eq!(res.headers()[LOCATION], "/login");
        }
        for token in ["", "0", &tb] {
            let res = send(&f.app, reset_req(Some(&a), token, SECRET_FORM, None)).await;
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{token}");
        }
        let mut req = reset_req(Some(&a), &ta, SECRET_FORM, None);
        req.headers_mut()
            .insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert_eq!(send(&f.app, req).await.status(), StatusCode::FORBIDDEN);
        // No body at all.
        let req = Request::post("/settings/reset")
            .header(COOKIE, &a)
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(&f.app, req).await.status(), StatusCode::FORBIDDEN);
        // Wrong and empty passwords: 401, attempts counted.
        let ip = Some(ip4(60));
        for current in [WRONG_FORM, ""] {
            let res = send(&f.app, reset_req(Some(&a), &ta, current, ip)).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            let text = text_of(res).await;
            assert!(text.contains(MSG_RESET_WRONG));
            assert!(!text.contains(WRONG) && !text.contains(WRONG_FORM));
        }
        for _ in 2..MAX_FAILURES {
            let res = send(&f.app, reset_req(Some(&a), &ta, WRONG_FORM, ip)).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
        let res = send(&f.app, reset_req(Some(&a), &ta, SECRET_FORM, ip)).await;
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(text_of(res).await.contains(MSG_RESET_LIMITED));
        assert_eq!(
            login_status(&f.app, SECRET_FORM, ip4(60)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Nothing changed: files, data, sessions, password.
        assert_eq!(tree(f.root.path()), before);
        assert!(counted_anything(&f.traffic));
        assert!(still_logged_in(&f.app, &a).await && still_logged_in(&f.app, &b).await);
        let text = text_of(send(&f.app, get_with("/traffic", Some(&a))).await).await;
        assert!(!text.contains("Still collecting"), "{text}");
    }

    /// Bars 2 to 4: the right password deletes exactly the regular day files of the history
    /// directory and empties the data in memory; every other file stays as it was; the session
    /// stays; the page gives the counts; both traffic pages say they are collecting.
    #[tokio::test]
    async fn reset_deletes_only_day_files_and_keeps_the_session() {
        let f = reset_fixture();
        count_some_traffic(&f.traffic);
        let before = tree(f.root.path());
        let cookie = logged_in(&f.app).await;
        let other = logged_in(&f.app).await;
        let token = token_of(&f.app, &cookie).await;
        let res = send(
            &f.app,
            reset_req(Some(&cookie), &token, SECRET_FORM, Some(ip4(61))),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(SET_COOKIE).is_none());
        let text = text_of(res).await;
        assert!(
            text.contains(
                "All data reset. History files deleted: 3. History files that could not be \
                 deleted: 0."
            ),
            "{text}"
        );
        assert!(!text.contains(SECRET));
        // What is left: everything but the three day files, unchanged.
        let mut expected = before.clone();
        for name in DAY_FILES {
            assert!(expected.remove(&format!("state/history/{name}")).is_some());
        }
        // The identity files go too; identity.key stays.
        for name in IDENTITY_FILES {
            assert!(expected.remove(name).is_some(), "{name}");
        }
        assert!(expected.contains_key("state/identity/identity.key"));
        assert_eq!(tree(f.root.path()), expected);
        assert_eq!(f.identity.with_registry(|r| r.devices.len()), 0);
        #[cfg(unix)]
        {
            for name in ["2026-12-06.jsonl", "2026-12-07.jsonl", "2026-12-08.jsonl"] {
                let m = std::fs::symlink_metadata(f.path("state/history").join(name)).unwrap();
                assert!(m.file_type().is_symlink(), "{name}");
            }
            assert_eq!(
                std::fs::read_to_string(f.path("outside/2026-12-08.jsonl")).unwrap(),
                "outside\n"
            );
        }
        assert_eq!(
            crate::cred::read_hash_file(&f.path("state/admin.hash")).unwrap(),
            secret_hash()
        );
        // Data in memory: gone.
        assert!(!counted_anything(&f.traffic));
        // Sessions and password: as before.
        assert!(still_logged_in(&f.app, &cookie).await && still_logged_in(&f.app, &other).await);
        assert_eq!(
            login_status(&f.app, SECRET_FORM, ip4(62)).await,
            StatusCode::SEE_OTHER
        );
        // Both pages render and say they are collecting.
        let res = send(&f.app, get_with("/traffic", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(text_of(res).await.contains("Still collecting"));
        let res = send(&f.app, get_with("/trends", Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(
            text.contains("No device traffic in the last 24 hours yet"),
            "{text}"
        );
        assert!(text.contains("Last updated "), "{text}");
        // The page with the new token works for the next post; a second reset finds nothing.
        let token = token_of(&f.app, &cookie).await;
        let res = send(
            &f.app,
            reset_req(Some(&cookie), &token, SECRET_FORM, Some(ip4(61))),
        )
        .await;
        assert!(text_of(res)
            .await
            .contains("History files deleted: 0. History files that could not be deleted: 0."));
    }

    /// A history directory that is a link is refused: nothing in it is deleted, and the page
    /// says so.
    #[cfg(unix)]
    #[tokio::test]
    async fn reset_refuses_a_linked_history_directory() {
        let f = reset_fixture();
        let history = f.path("state/history");
        let real = f.path("state/real-history");
        std::fs::rename(&history, &real).unwrap();
        std::os::unix::fs::symlink(&real, &history).unwrap();
        let before = tree(f.root.path());
        let cookie = logged_in(&f.app).await;
        let token = token_of(&f.app, &cookie).await;
        let res = send(&f.app, reset_req(Some(&cookie), &token, SECRET_FORM, None)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(text.contains("History files deleted: 0."), "{text}");
        assert!(
            text.contains("The history directory is not a directory"),
            "{text}"
        );
        // Only the identity files are gone (their directory is a plain one).
        let mut expected = before;
        for name in IDENTITY_FILES {
            assert!(expected.remove(name).is_some(), "{name}");
        }
        assert_eq!(tree(f.root.path()), expected);
    }

    #[test]
    fn reset_log_line_is_one_fixed_line_with_counts() {
        let (log, page) = reset_lines(crate::history::Deleted {
            files: 4,
            failed: 1,
            dir_refused: false,
        });
        assert_eq!(
            log,
            "pfarm: all data reset; 4 history files deleted, 1 could not be deleted"
        );
        assert!(!log.contains('\n'));
        assert!(page.contains("History files that could not be deleted: 1."));
        assert!(page.contains("The console log says so"));
        let (log, _) = reset_lines(crate::history::Deleted {
            dir_refused: true,
            ..Default::default()
        });
        assert!(log.starts_with("pfarm: all data reset; 0 history files deleted"));
        assert!(LOG_RESET_FAILED.starts_with("pfarm: "));
    }

    /// R040-N3: a hash file without its line ending (`pfarm passwd` still writing) is not taken:
    /// the hash in force stays and no session ends.
    #[tokio::test]
    async fn hash_file_without_line_ending_is_not_taken() {
        let (app, _dir, file) = app_with_file();
        let a = logged_in(&app).await;
        let new = crate::cred::hash(NEW).unwrap();
        std::fs::write(&file, &new).unwrap();
        assert_eq!(
            login_status(&app, NEW_FORM, ip4(63)).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(still_logged_in(&app, &a).await);
        // Once complete it is in force.
        std::fs::write(&file, format!("{new}\n")).unwrap();
        assert_eq!(
            login_status(&app, NEW_FORM, ip4(64)).await,
            StatusCode::SEE_OTHER
        );
        assert!(!still_logged_in(&app, &a).await);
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
        for cookie in [None, Some("__Host-pfarm_session=bogus")] {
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
        // The changing session goes on under a new id, cookie and token (R040-S5); the old id
        // and every other session are gone.
        let raw = res.headers()[SET_COOKIE].to_str().unwrap().to_string();
        assert!(raw.starts_with("__Host-pfarm_session="));
        for part in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(raw.contains(part), "missing {part}");
        }
        let renewed = cookie_of(&res);
        assert_ne!(renewed, mine);
        let text = text_of(res).await;
        assert!(text.contains(MSG_CHANGED));
        let new_token = token_of(&app, &renewed).await;
        assert_ne!(new_token, token);
        assert!(text.contains(&format!("{HIDDEN_PREFIX}{new_token}\">")));
        assert!(!text.contains(&token));
        assert!(still_logged_in(&app, &renewed).await);
        assert!(!still_logged_in(&app, &mine).await);
        assert!(!still_logged_in(&app, &other).await);
        assert!(!still_logged_in(&app, &third).await);
        // The old cookie and token are refused for a further change.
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
        assert_eq!(res.headers()[LOCATION], "/login");
        let mine = renewed;
        let token = new_token;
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
        // Last, as it renews the session: the change that works.
        responses.push(
            send(
                &app,
                change_req(
                    Some(&cookie),
                    &token,
                    (SECRET_FORM, NEW_FORM, NEW_FORM),
                    Some(ip4(49)),
                ),
            )
            .await,
        );
        let statuses: Vec<_> = responses.iter().map(|r| r.status().as_u16()).collect();
        assert_eq!(&statuses[..3], [401, 400, 400]);
        assert_eq!(&statuses[statuses.len() - 2..], [429, 200]);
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
        for line in [LOG_CHANGED, LOG_FAILED, LOG_RELOADED] {
            assert!(line.starts_with("pfarm: "));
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
            })
        };
        for n in 6..12u8 {
            let app = app.clone();
            logins.push(tokio::spawn(async move {
                send(&app, login_req(SECRET_FORM, Some(ip4(60 + n)))).await
            }));
        }
        let changed = change.await.unwrap();
        assert_eq!(changed.status(), StatusCode::OK);
        let renewed = cookie_of(&changed);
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
        assert!(!still_logged_in(&app, &mine).await);
        assert!(still_logged_in(&app, &renewed).await);
        assert!(crate::cred::verify(NEW, &file_hash(&file)));
    }

    #[test]
    fn end_all_ends_every_session() {
        let t0 = Instant::now();
        let mut s = Sessions::default();
        for id in ["a", "b", "c"] {
            s.create(id.into(), format!("tok-{id}"), t0);
        }
        s.end_all();
        for id in ["a", "b", "c"] {
            assert!(!s.is_valid(id, t0));
            assert_eq!(
                s.check_token(id, Some(&format!("tok-{id}")), t0),
                TokenCheck::NoSession
            );
        }
        assert!(s.entries.is_empty());
    }

    /// R040-S4: a `pfarm passwd` while the console runs is in force at the next check, on the
    /// login and on the Settings page, without a restart; every session ends; the old password
    /// cannot undo it through the page. A file that cannot be read keeps the hash in force.
    #[tokio::test]
    async fn hash_file_written_by_passwd_is_in_force_at_the_next_check() {
        let (app, _dir, file) = app_with_file();
        let a = logged_in(&app).await;
        let b = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        // `pfarm passwd` writes the file in place.
        crate::cred::write_hash_file(&file, &crate::cred::hash(NEW).unwrap()).unwrap();
        // Pages without a password check do not read the file: the sessions go on until then.
        assert!(still_logged_in(&app, &b).await);
        // The page with the old current password: the file is read first, every session ends,
        // and this request (its session gone) goes to the login, with nothing changed.
        let res = send(
            &app,
            change_req(
                Some(&a),
                &ta,
                (SECRET_FORM, "a third test secret", "a third test secret"),
                Some(ip4(50)),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/login");
        assert!(!still_logged_in(&app, &a).await);
        assert!(!still_logged_in(&app, &b).await);
        assert!(crate::cred::verify(NEW, &file_hash(&file)));
        // The waiting request was not a failed attempt.
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                login_status(&app, "nope", ip4(50)).await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(51)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            login_status(&app, NEW_FORM, ip4(51)).await,
            StatusCode::SEE_OTHER
        );
        // A login reads the file too: a second passwd ends the session made above.
        let c = logged_in_with(&app, NEW_FORM).await;
        crate::cred::write_hash_file(&file, &secret_hash()).unwrap();
        assert_eq!(
            login_status(&app, NEW_FORM, ip4(52)).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(!still_logged_in(&app, &c).await);
        // The page, from a session made with the reloaded password, checks against it.
        let d = logged_in(&app).await;
        let td = token_of(&app, &d).await;
        let res = send(
            &app,
            change_req(Some(&d), &td, (NEW_FORM, NEW_FORM, NEW_FORM), Some(ip4(53))),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        // A file that is not a valid hash, or is gone: the hash in force stays, no session ends.
        std::fs::write(&file, "not a hash\n").unwrap();
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(54)).await,
            StatusCode::SEE_OTHER
        );
        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            login_status(&app, SECRET_FORM, ip4(54)).await,
            StatusCode::SEE_OTHER
        );
        assert!(still_logged_in(&app, &d).await);
    }

    /// R040-S5: a change whose session ended while it waited for the gate does nothing.
    #[tokio::test]
    async fn change_from_a_session_ended_while_waiting_does_nothing() {
        let (app, _dir, file) = app_with_file();
        let a = logged_in(&app).await;
        let ta = token_of(&app, &a).await;
        let b = logged_in(&app).await;
        let tb = token_of(&app, &b).await;
        // Two changes at the same time: the first through the gate wins and ends every other
        // session, so the second finds its session ended once it has the gate, and goes to the
        // login without checking anything.
        let (ra, rb) = tokio::join!(
            send(
                &app,
                change_req(
                    Some(&a),
                    &ta,
                    (SECRET_FORM, NEW_FORM, NEW_FORM),
                    Some(ip4(55))
                )
            ),
            send(
                &app,
                change_req(
                    Some(&b),
                    &tb,
                    (SECRET_FORM, "a third test secret", "a third test secret"),
                    Some(ip4(56))
                )
            ),
        );
        let ok: Vec<_> = [&ra, &rb]
            .iter()
            .map(|r| r.status() == StatusCode::OK)
            .collect();
        assert_eq!(ok.iter().filter(|o| **o).count(), 1, "exactly one change");
        let (winner, loser, pw) = if ok[0] {
            (&ra, &rb, NEW)
        } else {
            (&rb, &ra, "a third test secret")
        };
        assert_eq!(loser.status(), StatusCode::SEE_OTHER);
        assert_eq!(loser.headers()[LOCATION], "/login");
        assert!(loser.headers().get(SET_COOKIE).is_none());
        assert!(crate::cred::verify(pw, &file_hash(&file)));
        assert!(still_logged_in(&app, &cookie_of(winner)).await);
        assert!(!still_logged_in(&app, &a).await && !still_logged_in(&app, &b).await);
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

    // Device detail page and admin actions (R080-1 R4). Documentation MACs and addresses only.

    /// The device pages: served under /devices/<id>, checked by `device_pages_carry_the_token_only_in_hidden_fields`.
    const DEVICE_TEMPLATES: [&str; 3] = ["device.html", "device_confirm.html", "device_error.html"];

    fn doc_mac(n: u8) -> crate::identity::mac::Mac {
        crate::identity::mac::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, n])
    }

    /// Device A (interfaces :01 and :03, the second joined automatically) and device B
    /// (interface :02 at 192.0.2.10), with :02 offered to A as a suggestion and a possible match.
    struct DeviceFixture {
        f: ResetFixture,
        a: crate::identity::registry::DeviceId,
        b: crate::identity::registry::DeviceId,
    }

    fn device_fixture() -> DeviceFixture {
        use crate::identity::registry::{IpSource, Link, Suggestion};
        let f = reset_fixture();
        std::fs::write(f.path("state/identity/decisions.jsonl"), "").unwrap();
        let (a, b) = f.identity.with_registry(|r| {
            let a = r.interface(&doc_mac(1)).unwrap().device;
            let ip: IpAddr = "192.0.2.10".parse().unwrap();
            let b = r
                .observe(doc_mac(2), Some((ip, IpSource::Lease)), 1100)
                .unwrap();
            assert!(r.attach(
                &a,
                doc_mac(3),
                Link::Auto {
                    score: 90,
                    decision: 7
                },
                1200
            ));
            r.set_suggestion(Suggestion {
                interface: doc_mac(2),
                device: a,
                score: 70,
                second_interface: false,
                at: 1300,
            });
            r.set_possible(doc_mac(2), &[(a, 40)]);
            (a, b)
        });
        DeviceFixture { f, a, b }
    }

    /// The detail page and the merge confirmation name a device the way the device list does:
    /// the label, else the lease name of its newest interface, else "Unnamed device". The rename
    /// field holds the label only.
    #[tokio::test]
    async fn detail_name_matches_the_device_list() {
        let d = device_fixture();
        // Device A has :01 (older) and :03 (newer); device B (:02) has no lease name.
        std::fs::write(
            d.f.path("dhcp.leases"),
            "4102444800 00:00:5e:00:53:01 192.0.2.11 host-old *\n\
             4102444800 00:00:5e:00:53:03 192.0.2.12 host-a *\n",
        )
        .unwrap();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let page = |id: crate::identity::registry::DeviceId| {
            let cookie = cookie.clone();
            async move {
                text_of(send(app, get_with(&format!("/devices/{id}"), Some(&cookie))).await).await
            }
        };
        let list = text_of(send(app, get_with("/devices", Some(&cookie))).await).await;
        assert!(list.contains("host-a"), "{list}");
        let text = page(d.a).await;
        assert!(text.contains("<title>host-a - pfARM</title>"), "{text}");
        assert!(text.contains("<h1>host-a</h1>"), "{text}");
        assert!(text.contains("name=\"label\" value=\"\""), "{text}");
        let text = page(d.b).await;
        assert!(
            text.contains("<title>Unnamed device - pfARM</title>"),
            "{text}"
        );
        assert!(text.contains("<h1>Unnamed device</h1>"), "{text}");
        // The merge confirmation names the target the same way.
        let token = token_of(app, &cookie).await;
        let res = send(
            app,
            post_form(
                &format!("/devices/{}/merge", d.b),
                Some(&cookie),
                &with_csrf(&token, &format!("into={}", d.a)),
                &[],
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(text.contains("Merge Unnamed device into host-a?"), "{text}");
        // A label wins over the lease name, and the rename field holds it.
        let res = send(
            app,
            post_form(
                &format!("/devices/{}/rename", d.a),
                Some(&cookie),
                &with_csrf(&token, "label=Device+A"),
                &[],
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let text = page(d.a).await;
        assert!(text.contains("<title>Device A - pfARM</title>"), "{text}");
        assert!(text.contains("<h1>Device A</h1>"), "{text}");
        assert!(text.contains("name=\"label\" value=\"Device A\""), "{text}");
    }

    /// The registry as JSON; the decision counter is left out (an undo cannot give it back).
    fn registry_json(identity: &crate::identity::IdentityState) -> String {
        identity.with_registry(|r| {
            let mut c = r.clone();
            c.next_decision_id = 0;
            serde_json::to_string(&c).unwrap()
        })
    }

    fn decision_lines(f: &ResetFixture) -> String {
        std::fs::read_to_string(f.path("state/identity/decisions.jsonl")).unwrap()
    }

    fn post_form(
        path: &str,
        cookie: Option<&str>,
        body: &str,
        extra: &[(&str, &str)],
    ) -> Request<Body> {
        let mut b = Request::post(path).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(c) = cookie {
            b = b.header(COOKIE, c);
        }
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body.to_string())).unwrap()
    }

    /// Every action route of device A with the fields that make it do something, and with
    /// confirm=1 where the action asks first.
    fn every_action(d: &DeviceFixture) -> Vec<(String, String)> {
        let a = d.a;
        [
            ("rename", "label=Kitchen".to_string()),
            ("approve", String::new()),
            ("ignore", String::new()),
            ("archive", "confirm=1".to_string()),
            ("unarchive", String::new()),
            (
                "confirm",
                "interface=00%3A00%3A5e%3A00%3A53%3A02".to_string(),
            ),
            (
                "reject",
                "interface=00%3A00%3A5e%3A00%3A53%3A02".to_string(),
            ),
            ("merge", format!("into={}&confirm=1", d.b)),
            (
                "split",
                "interface=00%3A00%3A5e%3A00%3A53%3A03&confirm=1".to_string(),
            ),
        ]
        .into_iter()
        .map(|(action, fields)| (format!("/devices/{a}/{action}"), fields))
        .collect()
    }

    fn with_csrf(token: &str, fields: &str) -> String {
        if fields.is_empty() {
            format!("csrf={token}")
        } else {
            format!("csrf={token}&{fields}")
        }
    }

    #[tokio::test]
    async fn every_device_post_is_refused_without_session_token_or_from_another_site() {
        let d = device_fixture();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let before = registry_json(&d.f.identity);
        let mut routes = every_action(&d);
        routes.push((
            "/devices/decisions/1/revert".to_string(),
            format!("device={}", d.a),
        ));
        for (path, fields) in &routes {
            // No session: the login, nothing else.
            let res = send(app, post_form(path, None, &with_csrf(&token, fields), &[])).await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(res.headers()[LOCATION], "/login", "{path}");
            for (body, extra) in [
                (fields.clone(), vec![]),
                (with_csrf("not-the-token", fields), vec![]),
                (
                    with_csrf(&token, fields),
                    vec![("sec-fetch-site", "cross-site")],
                ),
                (
                    with_csrf(&token, fields),
                    vec![("origin", "https://203.0.113.9"), ("host", "192.0.2.1")],
                ),
            ] {
                let res = send(app, post_form(path, Some(&cookie), &body, &extra)).await;
                assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path} {extra:?}");
            }
        }
        assert_eq!(registry_json(&d.f.identity), before);
        assert_eq!(decision_lines(&d.f), "");
    }

    #[tokio::test]
    async fn every_action_answers_303_and_its_revert_gives_the_registry_back() {
        for i in 0..every_action(&device_fixture()).len() {
            let d = device_fixture();
            if i == 4 {
                // Unarchive needs an archived device.
                d.f.identity.with_registry(|r| {
                    let p = r.devices.iter().position(|x| x.id == d.a).unwrap();
                    r.devices[p].archived = true;
                });
            }
            let (path, fields) = every_action(&d).remove(i);
            let app = &d.f.app;
            let cookie = logged_in(app).await;
            let token = token_of(app, &cookie).await;
            let before = registry_json(&d.f.identity);
            let res = send(
                app,
                post_form(&path, Some(&cookie), &with_csrf(&token, &fields), &[]),
            )
            .await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                res.headers()[LOCATION],
                format!("/devices/{}", d.a),
                "{path}"
            );
            assert_ne!(
                registry_json(&d.f.identity),
                before,
                "{path} changed nothing"
            );
            let decision = crate::identity::store::load_decisions(d.f.identity.dir())
                .last()
                .unwrap()
                .id;
            // The page offers the revert of what was just done.
            let page =
                text_of(send(app, get_with(&format!("/devices/{}", d.a), Some(&cookie))).await)
                    .await;
            assert!(
                page.contains(&format!("action=\"/devices/decisions/{decision}/revert\"")),
                "{path}"
            );
            let res = send(
                app,
                post_form(
                    &format!("/devices/decisions/{decision}/revert"),
                    Some(&cookie),
                    &format!("csrf={token}&device={}", d.a),
                    &[],
                ),
            )
            .await;
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "revert of {path}");
            assert_eq!(res.headers()[LOCATION], format!("/devices/{}", d.a));
            assert_eq!(registry_json(&d.f.identity), before, "revert of {path}");
            // A second revert of the same decision is refused with a plain sentence.
            let res = send(
                app,
                post_form(
                    &format!("/devices/decisions/{decision}/revert"),
                    Some(&cookie),
                    &format!("csrf={token}&device={}", d.a),
                    &[],
                ),
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(registry_json(&d.f.identity), before);
        }
    }

    #[tokio::test]
    async fn merge_split_and_archive_ask_first_and_change_nothing_until_confirmed() {
        let d = device_fixture();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let before = registry_json(&d.f.identity);
        for (path, fields) in every_action(&d) {
            let Some(fields) = fields
                .strip_suffix("confirm=1")
                .map(|f| f.trim_end_matches('&').to_string())
            else {
                continue;
            };
            let res = send(
                app,
                post_form(&path, Some(&cookie), &with_csrf(&token, &fields), &[]),
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
            let text = text_of(res).await;
            assert!(text.contains(&format!("action=\"{path}\"")), "{path}");
            assert!(text.contains("name=\"confirm\" value=\"1\""), "{path}");
            assert!(
                text.contains(&format!("{HIDDEN_PREFIX}{token}\">")),
                "{path}"
            );
            assert!(text.contains(">Confirm</button>"), "{path}");
            assert!(
                text.contains(&format!("<a href=\"/devices/{}\">Cancel</a>", d.a)),
                "{path}"
            );
            // Any other value of the field is not a confirmation either.
            let res = send(
                app,
                post_form(
                    &path,
                    Some(&cookie),
                    &with_csrf(&token, &format!("{fields}&confirm=yes")),
                    &[],
                ),
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK, "{path}");
        }
        assert_eq!(registry_json(&d.f.identity), before);
        assert_eq!(decision_lines(&d.f), "");
    }

    #[tokio::test]
    async fn unknown_or_malformed_ids_are_404_and_no_session_goes_to_login() {
        let d = device_fixture();
        let app = &d.f.app;
        let res = send(app, get_with(&format!("/devices/{}", d.a), None)).await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert_eq!(res.headers()[LOCATION], "/login");
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let unknown = "00000000-0000-4000-8000-000000000000";
        assert!(crate::identity::registry::DeviceId::parse(unknown).is_some());
        for path in [
            format!("/devices/{unknown}"),
            "/devices/not-an-id".to_string(),
            format!("/devices/{}x", d.a),
        ] {
            let res = send(app, get_with(&path, Some(&cookie))).await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
            let text = text_of(res).await;
            assert!(text.contains("No such device."), "{path}");
            // In the frame: the navigation and the Log out form.
            assert!(text.contains("action=\"/logout\""), "{path}");
        }
        let before = registry_json(&d.f.identity);
        for path in [
            format!("/devices/{unknown}/rename"),
            "/devices/not-an-id/approve".to_string(),
            format!("/devices/{}/delete", d.a),
            "/devices/decisions/999/revert".to_string(),
            "/devices/decisions/abc/revert".to_string(),
        ] {
            let res = send(
                app,
                post_form(&path, Some(&cookie), &with_csrf(&token, "label=x"), &[]),
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(registry_json(&d.f.identity), before);
    }

    #[tokio::test]
    async fn without_a_registry_the_detail_page_and_every_post_are_404() {
        let app = app();
        let cookie = logged_in(&app).await;
        let token = token_of(&app, &cookie).await;
        let id = "00000000-0000-4000-8000-000000000000";
        let res = send(&app, get_with(&format!("/devices/{id}"), Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert!(text_of(res)
            .await
            .contains("Device identity is not available."));
        for action in [
            "rename",
            "approve",
            "ignore",
            "confirm",
            "reject",
            "merge",
            "split",
            "archive",
            "unarchive",
        ] {
            let path = format!("/devices/{id}/{action}");
            let res = send(
                &app,
                post_form(&path, Some(&cookie), &with_csrf(&token, "confirm=1"), &[]),
            )
            .await;
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        }
        let res = send(
            &app,
            post_form(
                "/devices/decisions/1/revert",
                Some(&cookie),
                &with_csrf(&token, ""),
                &[],
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_detail_page_has_its_sections_and_shows_a_label_as_text() {
        let d = device_fixture();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let res = send(
            app,
            post_form(
                &format!("/devices/{}/rename", d.a),
                Some(&cookie),
                &with_csrf(&token, "label=%3Cb%3Ex%3C%2Fb%3E"),
                &[],
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let res = send(app, get_with(&format!("/devices/{}", d.a), Some(&cookie))).await;
        assert_eq!(res.status(), StatusCode::OK);
        let text = text_of(res).await;
        assert!(!text.contains("<b>x</b>"));
        assert!(text.contains("&#60;b&#62;x&#60;/b&#62;"));
        let mut at = 0;
        for h in [
            "State",
            "Name",
            "Interfaces",
            "Address history",
            "Network",
            "Evidence",
            "Conflicts",
            "Possible matches",
            "Decisions",
            "Policy",
        ] {
            let p = text[at..]
                .find(&format!("<h2>{h}</h2>"))
                .unwrap_or_else(|| panic!("{h} missing or out of order"));
            at += p;
        }
        assert!(text.contains("Not available: pfARM is read-only."));
        assert!(text.contains("joined automatically"));
        for word in ["suspicious", "spoofed"] {
            assert!(!text.to_lowercase().contains(word));
        }
    }

    #[tokio::test]
    async fn device_pages_carry_the_token_only_in_hidden_fields() {
        let d = device_fixture();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let hidden = format!("{HIDDEN_PREFIX}{token}\">");
        // A decision, so the page has a Revert form too.
        send(
            app,
            post_form(
                &format!("/devices/{}/approve", d.a),
                Some(&cookie),
                &with_csrf(&token, ""),
                &[],
            ),
        )
        .await;
        let pages = [
            send(app, get_with(&format!("/devices/{}", d.a), Some(&cookie))).await,
            send(
                app,
                post_form(
                    &format!("/devices/{}/archive", d.a),
                    Some(&cookie),
                    &with_csrf(&token, ""),
                    &[],
                ),
            )
            .await,
            send(
                app,
                post_form(
                    &format!("/devices/{}/merge", d.a),
                    Some(&cookie),
                    &with_csrf(&token, "into=bad"),
                    &[],
                ),
            )
            .await,
        ];
        for (n, res) in pages.into_iter().enumerate() {
            for (name, value) in res.headers() {
                assert!(
                    !value.to_str().unwrap_or_default().contains(&token),
                    "{n} {name}"
                );
            }
            let text = text_of(res).await;
            let forms = text.matches("<form method=\"post\"").count();
            assert!(forms >= 1, "{n}");
            assert_eq!(text.matches("<form").count(), forms, "{n}");
            assert_eq!(text.matches(&hidden).count(), forms, "{n}");
            assert!(!text.replace(&hidden, "").contains(&token), "{n}");
        }
    }

    #[tokio::test]
    async fn a_bad_field_is_a_400_page_in_plain_words() {
        let d = device_fixture();
        let app = &d.f.app;
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let before = registry_json(&d.f.identity);
        for (action, fields) in [
            ("merge", "into=bad&confirm=1"),
            ("split", "interface=bad&confirm=1"),
            ("confirm", ""),
            // Rejecting the device's own interface: the engine's refusal, in a sentence.
            ("reject", "interface=00%3A00%3A5e%3A00%3A53%3A01"),
        ] {
            let path = format!("/devices/{}/{action}", d.a);
            let res = send(
                app,
                post_form(&path, Some(&cookie), &with_csrf(&token, fields), &[]),
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{path}");
            let text = text_of(res).await;
            assert!(text.contains("<p class=\"error\">"), "{path}");
            assert!(
                text.contains(&format!("href=\"/devices/{}\"", d.a)),
                "{path}"
            );
        }
        assert_eq!(registry_json(&d.f.identity), before);
    }

    #[tokio::test]
    async fn the_possible_name_is_shown_but_only_a_post_applies_it() {
        static TABLE: &[(&str, &str)] = &[("example.com", "Maker A")];
        let d = device_fixture();
        let app = &d.f.app;
        let now = crate::identity::now_secs();
        d.f.traffic.with_core(|core| {
            core.set_makers(TABLE);
            let log = "Dec 11 10:00:00 dnsmasq[1]: query[A] www.example.com from 192.0.2.10\n\
                       Dec 11 10:00:01 dnsmasq[1]: query[A] other.example.net from 192.0.2.10\n";
            let mut src = std::io::Cursor::new(log.as_bytes().to_vec());
            core.feed_log(&mut src, log.len() as u64, None, now)
                .unwrap();
        });
        let cookie = logged_in(app).await;
        let token = token_of(app, &cookie).await;
        let page = format!("/devices/{}", d.b);
        for _ in 0..2 {
            let text = text_of(send(app, get_with(&page, Some(&cookie))).await).await;
            assert!(
                text.contains("Possible name: Maker A (from 1 of 2 lookups)"),
                "{text}"
            );
            assert!(text.contains(&format!("action=\"/devices/{}/rename\"", d.b)));
            assert!(text.contains("name=\"label\" value=\"Maker A\""));
            assert!(text.contains("Use this name"));
            // A GET never applies it.
            let label =
                d.f.identity
                    .with_registry(|r| r.device(&d.b).unwrap().label.clone());
            assert_eq!(label, None);
        }
        let res = send(
            app,
            post_form(
                &format!("/devices/{}/rename", d.b),
                Some(&cookie),
                &with_csrf(&token, "label=Maker%20A"),
                &[],
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let label =
            d.f.identity
                .with_registry(|r| r.device(&d.b).unwrap().label.clone());
        assert_eq!(label.as_deref(), Some("Maker A"));
        let text = text_of(send(app, get_with(&page, Some(&cookie))).await).await;
        assert!(!text.contains("Possible name:"));
    }
}
