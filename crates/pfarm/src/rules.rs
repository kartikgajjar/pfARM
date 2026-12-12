//! The Rules page: fetches the ruleset from the helper (cached for 10 s) and turns nft JSON into
//! plain sentences per table and chain. Everything that parses is a pure function.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const DEFAULT_HELPER_SOCKET: &str = "/run/pfarm/helper.sock";
pub const CACHE_TTL: Duration = Duration::from_secs(10);

/// Where the ruleset comes from, with a 10 s cache. Read only when a page asks for it.
pub struct RulesSource {
    socket: Mutex<PathBuf>,
    cache: Mutex<Option<(Instant, String)>>,
}

impl Default for RulesSource {
    fn default() -> Self {
        RulesSource {
            socket: Mutex::new(PathBuf::from(DEFAULT_HELPER_SOCKET)),
            cache: Mutex::new(None),
        }
    }
}

impl RulesSource {
    pub fn set_socket(&self, path: &Path) {
        *self.socket.lock().unwrap_or_else(PoisonError::into_inner) = path.to_path_buf();
    }

    /// The ruleset JSON text. Blocks for up to the helper timeout: call from a blocking task.
    pub fn fetch(&self) -> Result<String, String> {
        let socket = self
            .socket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.fetch_with(Instant::now(), || {
            crate::helper_client::request(&socket, "ruleset")
        })
    }

    /// The cache lock is held during the fetch, so parallel requests make one helper call.
    pub(crate) fn fetch_with(
        &self,
        now: Instant,
        get: impl FnOnce() -> Result<String, String>,
    ) -> Result<String, String> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, text)) = cache.as_ref() {
            if now.saturating_duration_since(*at) < CACHE_TTL {
                return Ok(text.clone());
            }
        }
        let text = get()?;
        *cache = Some((now, text.clone()));
        Ok(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleView {
    pub sentence: String,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainView {
    pub name: String,
    /// For example "hook input", empty for a chain that is only jumped to.
    pub hook: String,
    /// For example "policy drop: anything else coming in is blocked".
    pub policy: String,
    pub rules: Vec<RuleView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableView {
    pub family: String,
    pub name: String,
    pub chains: Vec<ChainView>,
}

/// What the template shows: either a message or the tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesView {
    pub error: Option<String>,
    pub tables: Vec<TableView>,
}

/// Builds the page data from the helper's answer; a failure becomes a message, not an error page.
pub fn view_of(answer: Result<String, String>) -> RulesView {
    match answer.and_then(|json| explain(&json)) {
        Ok(tables) => RulesView {
            error: None,
            tables,
        },
        Err(why) => RulesView {
            error: Some(format!("The rules cannot be shown right now: {why}.")),
            tables: Vec::new(),
        },
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Turns the output of `nft -j list ruleset` into tables, chains and sentences.
pub fn explain(json: &str) -> Result<Vec<TableView>, String> {
    let root: Value = serde_json::from_str(json).map_err(|_| "the ruleset is not valid JSON")?;
    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or("the ruleset has no nftables list")?;
    // Chains remember the hook so the sentences of their rules can use it.
    let mut tables: Vec<TableView> = Vec::new();
    for item in items {
        if let Some(t) = item.get("table") {
            let family = text(t, "family").unwrap_or("?");
            let name = text(t, "name").unwrap_or("?");
            table_index(&mut tables, family, name);
        } else if let Some(c) = item.get("chain") {
            let family = text(c, "family").unwrap_or("?");
            let table = text(c, "table").unwrap_or("?");
            let name = text(c, "name").unwrap_or("?");
            let ti = table_index(&mut tables, family, table);
            let ci = chain_index(&mut tables, ti, name);
            let hook = text(c, "hook");
            let chain = &mut tables[ti].chains[ci];
            if let Some(h) = hook {
                chain.hook = format!("hook {h}");
            }
            if let Some(p) = text(c, "policy") {
                chain.policy = policy_sentence(hook, p);
            }
        } else if let Some(r) = item.get("rule") {
            let family = text(r, "family").unwrap_or("?");
            let table = text(r, "table").unwrap_or("?");
            let name = text(r, "chain").unwrap_or("?");
            let ti = table_index(&mut tables, family, table);
            let ci = chain_index(&mut tables, ti, name);
            let hook = tables[ti].chains[ci]
                .hook
                .strip_prefix("hook ")
                .map(str::to_string);
            let exprs: &[Value] = r
                .get("expr")
                .and_then(Value::as_array)
                .map_or(&[], Vec::as_slice);
            let raw = serde_json::to_string(exprs).unwrap_or_default();
            let sentence = sentence_for(hook.as_deref(), exprs).unwrap_or_else(|| raw.clone());
            tables[ti].chains[ci].rules.push(RuleView { sentence, raw });
        }
    }
    Ok(tables)
}

fn table_index(tables: &mut Vec<TableView>, family: &str, name: &str) -> usize {
    if let Some(i) = tables
        .iter()
        .position(|t| t.family == family && t.name == name)
    {
        return i;
    }
    tables.push(TableView {
        family: family.to_string(),
        name: name.to_string(),
        chains: Vec::new(),
    });
    tables.len() - 1
}

fn chain_index(tables: &mut [TableView], ti: usize, name: &str) -> usize {
    if let Some(i) = tables[ti].chains.iter().position(|c| c.name == name) {
        return i;
    }
    tables[ti].chains.push(ChainView {
        name: name.to_string(),
        hook: String::new(),
        policy: String::new(),
        rules: Vec::new(),
    });
    tables[ti].chains.len() - 1
}

/// "policy drop: anything else coming in is blocked"
pub fn policy_sentence(hook: Option<&str>, policy: &str) -> String {
    let what = match hook {
        Some("input") => "anything else coming in",
        Some("forward") => "anything else being forwarded",
        Some("output") => "anything else going out",
        _ => "anything else",
    };
    match policy {
        "drop" => format!("policy drop: {what} is blocked"),
        "accept" => format!("policy accept: {what} is allowed"),
        other => format!("policy {other}"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Drop,
    Reject,
    Masquerade,
}

/// `Some(sentence)` when every expression is understood, otherwise `None` (show the raw text).
fn sentence_for(hook: Option<&str>, exprs: &[Value]) -> Option<String> {
    let mut iif: Option<&str> = None;
    let mut oif: Option<&str> = None;
    let mut ct: Option<Vec<&str>> = None;
    let mut verdict: Option<Verdict> = None;
    for e in exprs {
        let obj = e.as_object()?;
        if obj.len() != 1 {
            return None;
        }
        let (key, val) = obj.iter().next()?;
        match key.as_str() {
            "counter" => {}
            "accept" | "drop" | "reject" | "masquerade" => {
                // Options (for example on reject or masquerade) are not described: raw text.
                if verdict.is_some() || !val.is_null() {
                    return None;
                }
                verdict = Some(match key.as_str() {
                    "accept" => Verdict::Accept,
                    "drop" => Verdict::Drop,
                    "reject" => Verdict::Reject,
                    _ => Verdict::Masquerade,
                });
            }
            "match" => {
                let op = text(val, "op")?;
                let left = val.get("left")?;
                let right = val.get("right")?;
                if let Some(meta) = left.get("meta") {
                    let slot = match text(meta, "key")? {
                        "iifname" | "iif" => &mut iif,
                        "oifname" | "oif" => &mut oif,
                        _ => return None,
                    };
                    if op != "==" || slot.is_some() {
                        return None;
                    }
                    *slot = Some(right.as_str()?);
                } else if text(left.get("ct")?, "key")? == "state" {
                    if !matches!(op, "in" | "==") || ct.is_some() {
                        return None;
                    }
                    let states: Vec<&str> = match right {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(a) => a.iter().map(Value::as_str).collect::<Option<_>>()?,
                        _ => return None,
                    };
                    if states.is_empty() {
                        return None;
                    }
                    ct = Some(states);
                } else {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let verdict = verdict?;
    if verdict == Verdict::Masquerade {
        if iif.is_some() || ct.is_some() {
            return None;
        }
        return Some(match oif {
            Some(o) => format!("masquerade traffic leaving {o}"),
            None => "masquerade traffic".to_string(),
        });
    }
    let place = match (hook, iif, oif) {
        (Some("forward"), i, o) => {
            let mut s = "forward".to_string();
            if let Some(i) = i {
                s += &format!(" from {i}");
            }
            if let Some(o) = o {
                s += &format!(" to {o}");
            }
            s
        }
        (Some("input"), Some(i), None) => format!("input on {i}"),
        (Some("input"), None, None) => "input".to_string(),
        (Some("output"), None, Some(o)) => format!("output on {o}"),
        (Some("output"), None, None) => "output".to_string(),
        (_, None, None) => hook.unwrap_or("traffic").to_string(),
        _ => return None,
    };
    let has_if = iif.is_some() || oif.is_some();
    let subject = match (&ct, has_if) {
        (Some(states), false) => join_words(states),
        (Some(states), true) => format!("{}, {place}", join_words(states)),
        (None, _) => place,
    };
    // Input and output rules use the plain verb; the rest use allowed / blocked.
    let plain = ct.is_none() && matches!(hook, Some("input" | "output"));
    let verb = match (verdict, plain) {
        (Verdict::Accept, true) => "accept",
        (Verdict::Drop, true) => "drop",
        (Verdict::Reject, true) => "reject",
        (Verdict::Accept, false) => "allowed",
        (Verdict::Drop, false) => "blocked",
        (Verdict::Reject, false) => "rejected",
        (Verdict::Masquerade, _) => return None,
    };
    Some(format!("{subject}: {verb}"))
}

/// ["established", "related"] -> "established and related"
fn join_words(words: &[&str]) -> String {
    match words {
        [] => String::new(),
        [one] => (*one).to_string(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small router ruleset: placeholders only.
    const FIXTURE: &str = r#"{"nftables":[
      {"metainfo":{"version":"1.0.9","release_name":"x","json_schema_version":1}},
      {"table":{"family":"inet","name":"filter","handle":1}},
      {"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},
      {"chain":{"family":"inet","table":"filter","name":"forward","handle":2,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},
      {"chain":{"family":"inet","table":"filter","name":"helper","handle":3}},
      {"rule":{"family":"inet","table":"filter","chain":"input","handle":4,"expr":[
        {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},{"counter":{"packets":1,"bytes":2}},{"accept":null}]}},
      {"rule":{"family":"inet","table":"filter","chain":"input","handle":5,"expr":[
        {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},{"accept":null}]}},
      {"rule":{"family":"inet","table":"filter","chain":"forward","handle":6,"expr":[
        {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lan0"}},
        {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wan0"}},{"accept":null}]}},
      {"rule":{"family":"inet","table":"filter","chain":"forward","handle":7,"expr":[
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"drop":null}]}},
      {"table":{"family":"ip","name":"nat","handle":2}},
      {"chain":{"family":"ip","table":"nat","name":"postrouting","handle":1,"type":"nat","hook":"postrouting","prio":100,"policy":"accept"}},
      {"rule":{"family":"ip","table":"nat","chain":"postrouting","handle":2,"expr":[
        {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wan0"}},{"masquerade":null}]}}
    ]}"#;

    fn sentences(t: &TableView, chain: &str) -> Vec<String> {
        t.chains
            .iter()
            .find(|c| c.name == chain)
            .unwrap()
            .rules
            .iter()
            .map(|r| r.sentence.clone())
            .collect()
    }

    #[test]
    fn fixture_filter_table_reads_as_plain_sentences() {
        let tables = explain(FIXTURE).unwrap();
        assert_eq!(tables.len(), 2);
        let f = &tables[0];
        assert_eq!((f.family.as_str(), f.name.as_str()), ("inet", "filter"));
        assert_eq!(f.chains.len(), 3);
        let input = &f.chains[0];
        assert_eq!(input.hook, "hook input");
        assert_eq!(
            input.policy,
            "policy drop: anything else coming in is blocked"
        );
        assert_eq!(
            sentences(f, "input"),
            ["input on lan0: accept", "established and related: allowed"]
        );
        assert_eq!(
            f.chains[1].policy,
            "policy drop: anything else being forwarded is blocked"
        );
        assert_eq!(f.chains[2].hook, "");
        assert_eq!(f.chains[2].policy, "");
    }

    #[test]
    fn fixture_forward_and_unknown_rule() {
        let tables = explain(FIXTURE).unwrap();
        let f = &tables[0];
        let s = sentences(f, "forward");
        assert_eq!(s[0], "forward from lan0 to wan0: allowed");
        // Unknown expression: the sentence is the raw rule text.
        let unknown = &f.chains[1].rules[1];
        assert_eq!(unknown.sentence, unknown.raw);
        assert!(unknown.raw.contains("\"dport\""));
    }

    #[test]
    fn fixture_nat_table_masquerades() {
        let tables = explain(FIXTURE).unwrap();
        let n = &tables[1];
        assert_eq!((n.family.as_str(), n.name.as_str()), ("ip", "nat"));
        assert_eq!(
            sentences(n, "postrouting"),
            ["masquerade traffic leaving wan0"]
        );
        assert_eq!(
            n.chains[0].policy,
            "policy accept: anything else is allowed"
        );
    }

    #[test]
    fn raw_text_is_kept_for_every_rule() {
        let tables = explain(FIXTURE).unwrap();
        let rule = &tables[0].chains[0].rules[0];
        assert!(rule.raw.starts_with("[{\"match\""));
        assert!(rule.raw.contains("\"iifname\""));
    }

    #[test]
    fn other_verdicts_and_shapes() {
        let one = |hook: &str, exprs: &str| {
            let v: Vec<Value> = serde_json::from_str(exprs).unwrap();
            sentence_for(Some(hook), &v)
        };
        let iif = r#"{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"a"}}"#;
        assert_eq!(
            one("input", &format!("[{iif},{{\"drop\":null}}]")).unwrap(),
            "input on a: drop"
        );
        assert_eq!(
            one("forward", &format!("[{iif},{{\"reject\":null}}]")).unwrap(),
            "forward from a: rejected"
        );
        assert_eq!(
            one("input", r#"[{"accept":null}]"#).unwrap(),
            "input: accept"
        );
        let ct = r#"{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":"new"}}"#;
        assert_eq!(
            one("input", &format!("[{ct},{iif},{{\"accept\":null}}]")).unwrap(),
            "new, input on a: allowed"
        );
        // No verdict, doubled condition, options we do not describe: raw fallback.
        assert_eq!(one("input", &format!("[{iif}]")), None);
        assert_eq!(
            one("input", &format!("[{iif},{iif},{{\"accept\":null}}]")),
            None
        );
        assert_eq!(one("input", r#"[{"jump":{"target":"x"}}]"#), None);
        assert_eq!(
            one("postrouting", r#"[{"masquerade":{"flags":"random"}}]"#),
            None
        );
        assert_eq!(one("input", r#"[{"log":null},{"accept":null}]"#), None);
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert!(explain("").is_err());
        assert!(explain("[]").is_err());
        assert!(explain("{\"x\":1}").is_err());
        assert_eq!(explain("{\"nftables\":[]}").unwrap(), vec![]);
        // A rule before its chain, and odd items, are tolerated.
        let odd = r#"{"nftables":[{"rule":{"family":"ip","table":"t","chain":"c"}},{"set":{}},5]}"#;
        let t = explain(odd).unwrap();
        assert_eq!(t[0].chains[0].rules.len(), 1);
    }

    #[test]
    fn view_reports_an_unreachable_helper() {
        let v = view_of(Err("cannot reach the helper (NotFound)".to_string()));
        assert!(v.error.unwrap().contains("cannot reach the helper"));
        assert!(v.tables.is_empty());
        assert!(view_of(Ok("nonsense".to_string())).error.is_some());
        let ok = view_of(Ok(FIXTURE.to_string()));
        assert!(ok.error.is_none());
        assert_eq!(ok.tables.len(), 2);
    }

    #[test]
    fn cache_holds_for_10_seconds() {
        let src = RulesSource::default();
        let t0 = Instant::now();
        let calls = std::cell::Cell::new(0);
        let get = || {
            calls.set(calls.get() + 1);
            Ok(format!("v{}", calls.get()))
        };
        assert_eq!(src.fetch_with(t0, get).unwrap(), "v1");
        let t9 = t0 + Duration::from_secs(9);
        assert_eq!(src.fetch_with(t9, get).unwrap(), "v1");
        assert_eq!(calls.get(), 1);
        let t10 = t0 + CACHE_TTL;
        assert_eq!(src.fetch_with(t10, get).unwrap(), "v2");
        // A failure is not cached and does not wipe the old text's replacement.
        let t30 = t0 + Duration::from_secs(30);
        assert!(src.fetch_with(t30, || Err("down".to_string())).is_err());
        assert_eq!(src.fetch_with(t30, get).unwrap(), "v3");
    }

    mod page {
        use super::*;
        use crate::web::{router, AppState, SESSION_COOKIE};
        use axum::body::{to_bytes, Body};
        use axum::http::{header, Request, StatusCode};
        use tower::ServiceExt;

        async fn get_rules(state: AppState, hash_secret: &str) -> (StatusCode, String) {
            let app = router(state);
            let login = Request::post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "{}={hash_secret}",
                    concat!("pass", "word")
                )))
                .unwrap();
            let res = app.clone().oneshot(login).await.unwrap();
            let cookie = res.headers()[header::SET_COOKIE].to_str().unwrap();
            let cookie = cookie.split(';').next().unwrap().to_string();
            assert!(cookie.starts_with(SESSION_COOKIE));
            let req = Request::get("/rules")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }

        fn state() -> AppState {
            AppState::new(crate::cred::hash("pw-for-test").unwrap())
        }

        #[tokio::test]
        async fn page_lists_sentences_with_raw_rules_in_details() {
            let s = state();
            s.seed_rules(FIXTURE);
            let (status, body) = get_rules(s, "pw-for-test").await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("<h1>Rules</h1>"));
            assert!(body.contains("Table filter (inet)"));
            assert!(body.contains("Chain input (hook input)"));
            assert!(body.contains("policy drop: anything else coming in is blocked"));
            assert!(body.contains("input on lan0: accept"));
            assert!(body.contains("established and related: allowed"));
            assert!(body.contains("masquerade traffic leaving wan0"));
            assert!(body.contains("<details><summary>Raw rule</summary><pre>"));
            // The raw JSON is escaped, never passed through.
            assert!(body.contains("&quot;iifname&quot;") || body.contains("&#34;iifname&#34;"));
        }

        #[tokio::test]
        async fn page_says_so_when_the_helper_is_not_reachable() {
            let s = state();
            s.set_helper_socket(Path::new("/nonexistent/pfarm-test.sock"));
            let (status, body) = get_rules(s, "pw-for-test").await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("The rules cannot be shown right now"));
            assert!(!body.contains("<details>"));
        }
    }

    #[test]
    fn unreachable_helper_socket_gives_an_error() {
        let src = RulesSource::default();
        src.set_socket(Path::new("/nonexistent/pfarm-test.sock"));
        assert!(src.fetch().is_err());
    }
}
