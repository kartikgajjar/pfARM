//! The HTTP side: login, sessions, pages and security headers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use askama::Template;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, REFERRER_POLICY,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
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

/// Session table. Time is passed in so expiry is tested without waiting.
#[derive(Default)]
struct Sessions {
    expiry: HashMap<String, Instant>,
}

impl Sessions {
    fn create(&mut self, id: String, now: Instant) {
        self.expiry.retain(|_, exp| *exp > now);
        if self.expiry.len() >= MAX_SESSIONS {
            let oldest = self
                .expiry
                .iter()
                .min_by_key(|(_, e)| **e)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.expiry.remove(&k);
            }
        }
        self.expiry.insert(id, now + SESSION_TTL);
    }

    fn is_valid(&mut self, id: &str, now: Instant) -> bool {
        match self.expiry.get(id) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                self.expiry.remove(id);
                false
            }
            None => false,
        }
    }

    fn end(&mut self, id: &str) {
        self.expiry.remove(id);
    }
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
}

fn render<T: Template>(status: StatusCode, page: &T) -> Response {
    match page.render() {
        Ok(body) => (status, [(CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// A page behind the login: redirects to /login without a valid session.
fn protected<T: Template>(state: &AppState, headers: &HeaderMap, page: &T) -> Response {
    if state.has_session(headers) {
        render(StatusCode::OK, page)
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn health(State(s): State<AppState>, h: HeaderMap) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    match crate::health::page(&s.0.sysroot).await {
        Some(page) => render(StatusCode::OK, &page),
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
    protected(&s, &h, &RulesPage { view })
}

async fn devices(State(s): State<AppState>, h: HeaderMap) -> Response {
    if !s.has_session(&h) {
        return Redirect::to("/login").into_response();
    }
    let devices = s.0.devices.clone();
    match tokio::task::spawn_blocking(move || devices.page()).await {
        Ok(page) => render(StatusCode::OK, &page),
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
        Ok(page) => render(StatusCode::OK, &page),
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
        Ok(page) => render(StatusCode::OK, &page),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn style() -> Response {
    ([(CONTENT_TYPE, "text/css; charset=utf-8")], STYLE).into_response()
}

async fn login_form() -> Response {
    render(StatusCode::OK, &LoginPage { error: None })
}

#[derive(Deserialize)]
struct LoginForm {
    #[serde(rename = "password")]
    pw: String,
}

async fn login_submit(
    State(s): State<AppState>,
    client: Option<Extension<ClientIp>>,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = client.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |Extension(c)| c.0);
    if !s.limiter().reserve(ip, Instant::now()) {
        return render(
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
        return render(
            StatusCode::UNAUTHORIZED,
            &LoginPage {
                error: Some("Wrong password."),
            },
        );
    }
    s.limiter().release(ip);
    let Some(id) = new_session_id() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    s.sessions().create(id.clone(), Instant::now());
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

async fn logout(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(id) = session_id(&headers) {
        s.sessions().end(&id);
    }
    let cookie = format!("{SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, "/login".to_string()), (SET_COOKIE, cookie)],
    )
        .into_response()
}

/// 256 random bits as 64 hex characters.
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
        s.create("a".into(), t0);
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
            s.create(i.to_string(), t0 + Duration::from_secs(i as u64));
        }
        assert!(s.expiry.len() <= MAX_SESSIONS);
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
        let out = Request::post("/logout")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let res = send(&app, out).await;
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
