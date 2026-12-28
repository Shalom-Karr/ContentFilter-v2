use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tracing::{debug, error, info};

use crate::config::FilterConfig;
use crate::dns::BlockedDomainCache;
use crate::pause::pin;
use crate::pause::PauseManager;
use crate::report;
use crate::shared_config::SharedConfig;
use crate::sync::http_client;
use crate::update;

const BLOCK_PAGE_HTML: &str = include_str!("page.html");
const STATUS_PAGE_HTML: &str = include_str!("status.html");

/// For how many minutes a site can be asked for. 0 is always. The same as OPEN_FOR in workers/src/policy.ts.
const OPEN_FOR: [u32; 5] = [15, 60, 1440, 10080, 0];

const MAX_REQUEST: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Someone waits for the answer.
const UPDATE_LOOK_TIMEOUT: Duration = Duration::from_secs(15);
const UPDATE_LOOK_INTERVAL: Duration = Duration::from_secs(10 * 60);

pub async fn run(
    shared: Arc<SharedConfig>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = tokio::select! {
        listener = super::listen("127.0.0.1:80", super::BIND_RETRY) => listener,
        _ = shutdown.changed() => return,
    };

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, addr)) => {
                        debug!("Block page request from {addr}");
                        let shared = shared.clone();
                        let p = pause.clone();
                        let bc = blocked_cache.clone();
                        tokio::spawn(async move { serve(stream, &shared, &p, &bc).await });
                    }
                    Err(e) => error!("Block page accept error: {e}"),
                }
            }
            _ = shutdown.changed() => {
                info!("Block page server shutting down");
                return;
            }
        }
    }
}

/// Answers one request. Used for both plain HTTP and TLS connections.
pub(super) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    shared: &SharedConfig,
    pause: &PauseManager,
    blocked_cache: &BlockedDomainCache,
) {
    let Ok(Some(request)) = tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await else {
        return;
    };
    let response = respond(&request, shared, pause, blocked_cache).await;
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub(crate) async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<String> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        data.extend_from_slice(&chunk[..n]);
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
            let body_len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if data.len() - (end + 4) >= body_len {
                return Some(String::from_utf8_lossy(&data).into_owned());
            }
        }
        if n == 0 || data.len() > MAX_REQUEST {
            return None;
        }
    }
}

async fn respond(
    request: &str,
    shared: &SharedConfig,
    pause: &PauseManager,
    blocked_cache: &BlockedDomainCache,
) -> String {
    let config = &*shared.current();
    let first_line = request.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if method == "POST" && !is_same_site_json(request) {
        return json_response(403, r#"{"error":"cross-site request refused"}"#);
    }

    match (method, path) {
        ("POST", "/api/verify-pin") => handle_verify_pin(request, config),
        ("POST", "/api/pause") => handle_pause(request, config, pause).await,
        ("GET", "/api/pause-status") => handle_pause_status(raw_path, shared, pause).await,
        // By address only: a site that makes its own name lead to this PC could read the answer under that name.
        ("GET", "/api/status") if is_this_pc(request) => {
            let server_answered = *super::SERVER_ANSWERED.lock().unwrap();
            json_response(200, &status_facts(shared, pause, server_answered).await.to_string())
        }
        ("POST", "/api/check-update") if is_this_pc(request) => handle_check_update().await,
        // Turning the filter back on needs no PIN.
        ("POST", "/api/resume") => {
            pause.cancel_pause().await;
            json_response(200, r#"{"paused":false}"#)
        }
        ("GET", "/") if is_this_pc(request) => html_response(STATUS_PAGE_HTML),
        ("POST", "/api/request-unblock") => handle_request_unblock(request, config).await,
        ("POST", "/api/report") => handle_report(request),
        ("POST", "/api/uninstall") => handle_uninstall(request, config).await,
        _ => {
            if let (Some((host, reason)), Some(logger)) = (page_asked_for(method, request, blocked_cache), crate::logging::logger()) {
                logger.log_page_blocked(&host, raw_path, &reason);
            }
            handle_block_page(request, config, blocked_cache)
        }
    }
}

// --- Block page ---

/// The site and the reason, when someone opened a blocked page. Not for what a page loads by itself,
/// and not for a site we did not just block: any site can make its own name lead here.
fn page_asked_for(method: &str, request: &str, blocked_cache: &BlockedDomainCache) -> Option<(String, String)> {
    if method != "GET" || !crate::logging::wants_page(header(request, "sec-fetch-dest"), header(request, "accept")) {
        return None;
    }
    let (host, _) = parse_block_params(request);
    let reason = blocked_cache.lookup(&host)?;
    Some((host, format!("{reason:?}")))
}

fn handle_block_page(request: &str, config: &FilterConfig, blocked_cache: &BlockedDomainCache) -> String {
    let (domain, mut category) = parse_block_params(request);
    // Look up real category from DNS blocked cache
    if category == "Restricted" {
        if let Some(cat) = blocked_cache.lookup(&domain) {
            category = format!("{:?}", cat);
        }
    }
    let page = BLOCK_PAGE_HTML
        .replace(
            "var domain = params.get('domain') || host;",
            &format!("var domain = '{}';", escape_js(&domain)),
        )
        .replace(
            "var category = params.get('category') || 'Restricted';",
            &format!("var category = '{}';", escape_js(&category)),
        )
        .replace("var hours = null;", &format!("var hours = {};", hours_facts(config)));
    html_response(&page)
}

/// Opened by address, not because a blocked site was sent here.
fn is_this_pc(request: &str) -> bool {
    header(request, "host").is_some_and(|h| matches!(h, "127.0.0.1" | "localhost"))
}

fn html_response(page: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Filter: ShalomKarr\r\n\
         \r\n\
         {}",
        page.len(),
        page,
    )
}

// --- API handlers ---

fn handle_verify_pin(request: &str, config: &FilterConfig) -> String {
    #[derive(Deserialize)]
    struct Req {
        pin: String,
    }

    let body = extract_body(request);
    let req: Req = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return json_response(400, r#"{"error":"invalid request"}"#),
    };

    let hash = match &config.pin_hash {
        Some(h) => h,
        None => return json_response(403, r#"{"error":"no pin configured"}"#),
    };

    let valid = pin::verify_pin(&req.pin, hash);
    let permissions: Vec<&str> = if valid {
        config.pin_permissions.iter().map(|s| s.as_str()).collect()
    } else {
        vec![]
    };

    let resp = serde_json::json!({ "valid": valid, "permissions": permissions });
    json_response(200, &resp.to_string())
}

async fn handle_pause(request: &str, config: &FilterConfig, pause: &PauseManager) -> String {
    #[derive(Deserialize)]
    struct Req {
        pin: String,
        duration: u32,
    }

    let body = extract_body(request);
    let req: Req = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return json_response(400, r#"{"error":"invalid request"}"#),
    };

    let hash = match &config.pin_hash {
        Some(h) => h,
        None => return json_response(403, r#"{"error":"no pin configured"}"#),
    };

    if !pin::verify_pin(&req.pin, hash) {
        return json_response(403, r#"{"error":"invalid pin"}"#);
    }

    if !pin::check_permission(config, "pause") {
        return json_response(403, r#"{"error":"pause not permitted"}"#);
    }

    if config.max_pause_minutes == 0 {
        return json_response(403, r#"{"error":"pause disabled"}"#);
    }

    let duration = req.duration.min(config.max_pause_minutes);

    match pause.activate_pause(duration).await {
        Ok(()) => {
            let expires = pause.expires_at().await;
            let resp = serde_json::json!({
                "paused": true,
                "expires_at": expires.map(|e| e.to_rfc3339()),
                "remaining_seconds": pause.remaining_seconds().await,
            });
            json_response(200, &resp.to_string())
        }
        Err(e) => {
            let resp = serde_json::json!({ "error": e });
            json_response(400, &resp.to_string())
        }
    }
}

async fn handle_pause_status(path: &str, shared: &SharedConfig, pause: &PauseManager) -> String {
    json_response(200, &pause_facts(path, shared, pause).await.to_string())
}

/// For the status page. Settings are described, and no site, program, token or PIN is named: everyone who uses the
/// PC can open that page.
async fn status_facts(shared: &SharedConfig, pause: &PauseManager, server_answered: Option<DateTime<Utc>>) -> serde_json::Value {
    let config = &*shared.current();
    let mut facts = pause_facts("", shared, pause).await;
    let more = serde_json::json!({
        "linked": !config.device_token.is_empty(),
        "paused_until": pause.paused_until().await,
        "server_answered": server_answered,
        "categories": config.categories,
        "mode": config.mode(),
        "allowed_categories": config.allowed_categories,
        "safe_search": config.safe_search,
        "schedules": config.schedules,
        "utc_offset_minutes": config.utc_offset_minutes,
        "off_hours": config.is_off_hours(Utc::now()),
        "hours": hours_facts(config),
        "allowed_sites": config.open_sites(shared.now()).len(),
    });
    if let (Some(facts), serde_json::Value::Object(more)) = (facts.as_object_mut(), more) {
        facts.extend(more);
    }
    facts
}

/// What opens in the hours that are on now, and until when. Null outside such hours.
fn hours_facts(config: &FilterConfig) -> serde_json::Value {
    config.hours_now(Utc::now()).map(|(list_opens, until)| serde_json::json!({ "list_opens": list_opens, "until": until })).into()
}

async fn handle_check_update() -> String {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if !may_look_again(&mut LAST.lock().unwrap(), Instant::now()) {
        return json_response(200, r#"{"result":"wait"}"#);
    }
    let client = crate::dns::download_client(UPDATE_LOOK_TIMEOUT);
    let newest = async { update::fetch_release(&client).await.ok().map(|release| release.version) };
    let result = look_for_update(newest, UPDATE_LOOK_TIMEOUT, update::failed_recently, update::is_unfinished).await;
    if result == "installing" {
        super::UPDATE_ASKED.notify_one();
    }
    json_response(200, &serde_json::json!({ "result": result }).to_string())
}

fn may_look_again(last: &mut Option<Instant>, now: Instant) -> bool {
    let may = last.is_none_or(|last| now.duration_since(last) >= UPDATE_LOOK_INTERVAL);
    if may {
        *last = Some(now);
    }
    may
}

/// Says "installing" only when `update` will take the version too.
async fn look_for_update(
    newest: impl Future<Output = Option<String>>,
    limit: Duration,
    undone: impl Fn(&str) -> bool,
    unfinished: impl Fn() -> bool,
) -> &'static str {
    match tokio::time::timeout(limit, newest).await {
        Ok(Some(version)) if !filter_release::is_newer(&version, filter_release::VERSION) => "newest",
        Ok(Some(_)) if unfinished() => "unfinished",
        Ok(Some(version)) if undone(&version) => "undone",
        Ok(Some(_)) => "installing",
        Ok(None) | Err(_) => "failed",
    }
}

async fn pause_facts(path: &str, shared: &SharedConfig, pause: &PauseManager) -> serde_json::Value {
    let config = &*shared.current();
    let active = pause.is_paused().await;
    // Any program can look a site up, so the answer tells nothing new. Null when it is not known.
    let site = path.split_once("?site=").map(|(_, site)| report::site_name(site)).filter(|site| !site.is_empty());
    let blocked = site.as_ref().and_then(|site| shared.is_blocked(site)).map(|blocked| blocked && !active);
    // Someone may ask for more time before it is over.
    let open_until = site.and_then(|site| config.open_until(&site, shared.now()));
    let remaining = pause.remaining_seconds().await;
    serde_json::json!({
        "paused": active,
        "remaining_seconds": remaining,
        "watch_only": config.watch_only,
        "ready": shared.is_blocked("example.com").is_some(),
        "full_block": config.full_block,
        "only_installed": config.only_installed,
        "server_reached": shared.server_reached(),
        "inspecting": crate::inspect::is_active(),
        "device_id": config.device_id,
        "version": filter_release::VERSION,
        "settings_received": !config.revision.is_empty(),
        "problems": shared.problems(),
        "blocked": blocked,
        "open_until": open_until,
        "refused_reports": crate::logging::logger().map(|logger| logger.refused_reports()).unwrap_or_default(),
        "max_pause_minutes": if config.pin_hash.is_some() && pin::check_permission(config, "pause") {
            config.max_pause_minutes
        } else {
            0
        },
    })
}

/// Saved here first, so it also works without internet. The log upload sends it.
fn handle_report(request: &str) -> String {
    let Ok(written) = serde_json::from_str(extract_body(request)) else {
        return json_response(400, r#"{"error":"invalid request"}"#);
    };
    let Some(report) = report::from_written(written, &report::known_names()) else {
        return json_response(400, r#"{"error":"nothing to report"}"#);
    };
    if !crate::logging::logger().is_some_and(|logger| logger.save_report(&report)) {
        return json_response(503, r#"{"error":"not saved"}"#);
    }
    json_response(200, &serde_json::json!({ "saved": true, "domain": report.domain, "message": report.message }).to_string())
}

async fn handle_request_unblock(request: &str, config: &FilterConfig) -> String {
    #[derive(Deserialize)]
    struct Req {
        domain: String,
        #[serde(default)]
        reason: String,
        /// Missing from a browser extension before 0.5.2.
        minutes: Option<u32>,
    }

    let body = extract_body(request);
    let req: Req = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return json_response(400, r#"{"error":"invalid request"}"#),
    };

    if req.minutes.is_some_and(|minutes| !OPEN_FOR.contains(&minutes)) {
        return json_response(400, r#"{"error":"not one of the times"}"#);
    }

    // People paste whole addresses, and the rest of one can say who someone is.
    let domain = report::site_name(&req.domain);
    if domain.is_empty() {
        return json_response(400, r#"{"error":"not a site"}"#);
    }

    let url = format!("{}/api/devices/unblock-request", config.api_endpoint);
    let mut payload = serde_json::json!({
        "domain": domain,
        "reason": req.reason,
    });
    if let Some(minutes) = req.minutes {
        payload["minutes"] = minutes.into();
    }

    match http_client().post(&url).bearer_auth(&config.device_token).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {
            json_response(200, r#"{"submitted":true}"#)
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = serde_json::json!({ "error": format!("backend returned {status}") });
            json_response(502, &body.to_string())
        }
        Err(e) => {
            let body = serde_json::json!({ "error": format!("backend unreachable: {e}") });
            json_response(502, &body.to_string())
        }
    }
}

/// Any website can send requests to 127.0.0.1. Requiring JSON forces a CORS preflight, which this
/// server never approves, and web origins must also match the page being served.
fn is_same_site_json(request: &str) -> bool {
    if !header(request, "content-type").is_some_and(|v| v.to_ascii_lowercase().starts_with("application/json")) {
        return false;
    }
    match header(request, "origin") {
        None => true,
        Some(origin) if origin.starts_with("chrome-extension://") || origin.starts_with("moz-extension://") => true,
        Some(origin) => origin
            .split_once("://")
            .is_some_and(|(_, host)| header(request, "host").is_some_and(|h| h.eq_ignore_ascii_case(host))),
    }
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// The uninstaller asks here because only the agent can read the device token.
async fn handle_uninstall(request: &str, config: &FilterConfig) -> String {
    #[derive(Deserialize)]
    struct Req {
        code: String,
    }

    let Ok(req) = serde_json::from_str::<Req>(extract_body(request)) else {
        return json_response(400, r#"{"error":"invalid request"}"#);
    };
    let sent = http_client()
        .post(format!("{}/api/devices/uninstall", config.api_endpoint))
        .bearer_auth(&config.device_token)
        .json(&serde_json::json!({ "code": req.code }))
        .send()
        .await;
    match sent.map(|r| r.status().as_u16()) {
        Ok(200) if !crate::lockdown::unlock() => {
            json_response(500, r#"{"error":"The filter could not be unlocked. Restart the PC and use a new code."}"#)
        }
        Ok(200) => json_response(200, r#"{"authorized":true}"#),
        Ok(403) => json_response(403, r#"{"error":"That code is wrong or has expired."}"#),
        Ok(429) => json_response(403, r#"{"error":"Too many wrong codes. Try again in 30 minutes."}"#),
        Ok(status) => json_response(502, &format!(r#"{{"error":"The server could not check the code (HTTP {status}). Try again, or use the recovery code from the page of this PC in your dashboard."}}"#)),
        Err(_) => json_response(502, r#"{"error":"Could not reach the server. Check the internet connection and try again."}"#),
    }
}

// --- Helpers ---

fn extract_body(request: &str) -> &str {
    request.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn json_response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        502 => "Bad Gateway",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len(),
    )
}

fn parse_block_params(request: &str) -> (String, String) {
    let host = request
        .lines()
        .find(|l| l.to_lowercase().starts_with("host:"))
        .map(|l| l[5..].trim().split(':').next().unwrap_or("unknown"))
        .unwrap_or("unknown")
        .to_string();

    let category = if let Some(line) = request.lines().next() {
        if let Some(query_start) = line.find('?') {
            let query_end = line.find(" HTTP").unwrap_or(line.len());
            let query = &line[query_start + 1..query_end];
            query
                .split('&')
                .find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    if k == "category" {
                        Some(v.to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "Restricted".to_string())
        } else {
            "Restricted".to_string()
        }
    } else {
        "Restricted".to_string()
    };

    (host, category)
}

fn escape_js(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "\\'")
        .replace('"', "\\\"")
        .replace('<', "\\x3c")
        .replace('>', "\\x3e")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FilterCategory;

    #[test]
    fn only_our_own_pages_may_post() {
        let post = |headers: &str| is_same_site_json(&format!("POST /api/pause HTTP/1.1\r\nHost: bet.example\r\n{headers}\r\n{{}}"));
        let json = "Content-Type: application/json\r\n";
        assert!(post(json));
        assert!(post(&format!("{json}Origin: https://bet.example\r\n")));
        assert!(post(&format!("{json}Origin: chrome-extension://abc\r\n")));
        assert!(!post(&format!("{json}Origin: https://evil.example\r\n")));
        assert!(!post(&format!("{json}Origin: null\r\n")));
        assert!(!post("Content-Type: text/plain\r\n"));
        assert!(!post(""));
    }

    #[tokio::test]
    async fn a_site_is_only_called_blocked_or_open_when_that_is_known() {
        let (shared, pause) = (SharedConfig::new(FilterConfig::safe_defaults()), PauseManager::new());
        let (shared, pause) = (&shared, &pause);
        let ask = |query: &'static str| async move {
            let request = format!("GET /api/pause-status{query} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let reply = respond(&request, shared, pause, &BlockedDomainCache::new()).await;
            serde_json::from_str::<serde_json::Value>(extract_body(&reply)).unwrap()["blocked"].as_bool()
        };
        assert_eq!(ask("?site=bet.example").await, None, "the DNS filter has no rules yet");
        let lists = Arc::new(crate::dns::Manager::new());
        lists.add_blacklist("bet.example");
        lists.add_whitelist("school.example");
        shared.set_lists(lists.clone());
        for query in ["", "?site=", "?site=localhost", "?site=10.0.0.5"] {
            assert_eq!(ask(query).await, None, "{query}");
        }
        assert_eq!(ask("?site=www.bet.example").await, Some(true));
        assert_eq!(ask("?site=news.example").await, Some(false));
        lists.set_off_hours(true);
        assert_eq!(ask("?site=news.example").await, Some(true));
        lists.set_off_hours(false);
        lists.set_whitelist_only(true);
        assert_eq!((ask("?site=news.example").await, ask("?site=school.example").await), (Some(true), Some(false)));
        lists.set_watch_only(true);
        assert_eq!(ask("?site=bet.example").await, Some(false));
        lists.set_watch_only(false);
        pause.activate_pause(5).await.unwrap();
        assert_eq!(ask("?site=bet.example").await, Some(false));
    }

    #[tokio::test]
    async fn the_status_page_gets_facts_but_no_secrets_and_a_website_gets_neither() {
        let config = FilterConfig {
            device_token: "token-for-tests".into(),
            pin_hash: Some("hash-for-tests".into()),
            account_id: "account-for-tests".into(),
            blacklisted_domains: vec!["bet.example".into()],
            whitelisted_domains: vec!["school.example".into()],
            blocked_apps: vec!["game.exe".into()],
            mode: Some(crate::config::Mode::Kinds),
            allowed_categories: vec![FilterCategory::News],
            schedules: vec![crate::config::Schedule { days: (0..7).collect(), start: 0, end: 1440, opens: Default::default() }],
            ..FilterConfig::safe_defaults()
        };
        let (shared, pause, cache) = (SharedConfig::new(config), PauseManager::new(), BlockedDomainCache::new());
        cache.record("bet.example", FilterCategory::Gambling);
        let get = |host: &str| format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let reply = respond(&get("127.0.0.1"), &shared, &pause, &cache).await;
        for secret in ["for-tests", "bet.example", "school.example", "game.exe"] {
            assert!(!reply.contains(secret), "{secret}: {reply}");
        }
        assert!(!reply.to_ascii_lowercase().contains("access-control"), "{reply}");
        let facts: serde_json::Value = serde_json::from_str(extract_body(&reply)).unwrap();
        assert_eq!((&facts["linked"], &facts["ready"], &facts["off_hours"]), (&true.into(), &false.into(), &true.into()));
        assert!(facts["paused_until"].is_null() && facts["categories"].to_string().contains("Gambling"));
        assert_eq!((&facts["mode"], &facts["allowed_categories"]), (&"kinds".into(), &serde_json::json!(["News"])));
        shared.set_lists(Arc::new(crate::dns::Manager::new()));
        pause.activate_pause(5).await.unwrap();
        let facts = status_facts(&shared, &pause, Some(Utc::now())).await;
        assert!(facts["ready"] == true && facts["paused_until"].is_string() && facts["server_answered"].is_string());

        assert!(respond(&get("evil.example"), &shared, &pause, &cache).await.contains("Access Blocked"));
    }

    #[test]
    fn only_a_page_someone_opened_on_a_site_we_blocked_is_noted() {
        let cache = BlockedDomainCache::new();
        cache.record("bet.example", FilterCategory::Gambling);
        let ask = |method: &str, host: &str, dest: &str| page_asked_for(method, &format!("{method} /slots?x=1 HTTP/1.1\r\nHost: {host}\r\nSec-Fetch-Dest: {dest}\r\n\r\n"), &cache);
        assert_eq!(ask("GET", "bet.example", "document"), Some(("bet.example".into(), "Gambling".into())));
        assert_eq!(ask("GET", "bet.example", "image"), None);
        assert_eq!(ask("POST", "bet.example", "document"), None);
        assert_eq!(ask("GET", "never-blocked.example", "document"), None);
    }

    #[tokio::test]
    async fn the_pages_know_what_opens_at_this_hour_and_until_when() {
        use crate::config::{Mode, Opens, Schedule};
        let cache = BlockedDomainCache::new();
        cache.record("news.example", FilterCategory::OffHours);
        let pause = PauseManager::new();
        // Ends in one to two hours, whatever the time is now.
        let hour = |later: i64| (Utc::now() + chrono::Duration::hours(later)).format("%H").to_string().parse::<u16>().unwrap() * 60;
        for (opens, list_opens) in [(Opens::List, true), (Opens::Nothing, false), (Opens::ByMode, false)] {
            let shared = SharedConfig::new(FilterConfig {
                mode: Some(Mode::Kinds),
                whitelisted_domains: vec!["school.example".into(), "club.example".into()],
                schedules: vec![Schedule { days: (0..7).collect(), start: hour(0), end: hour(2), opens }],
                ..FilterConfig::safe_defaults()
            });
            let facts = status_facts(&shared, &pause, None).await;
            assert_eq!((&facts["hours"]["list_opens"], &facts["allowed_sites"]), (&list_opens.into(), &2.into()), "{opens:?}");
            let until: DateTime<Utc> = facts["hours"]["until"].as_str().unwrap().parse().unwrap();
            assert!((until - Utc::now()).num_minutes() < 120 && until > Utc::now(), "{until}");
            let page = respond("GET / HTTP/1.1\r\nHost: news.example\r\n\r\n", &shared, &pause, &cache).await;
            assert!(page.contains(&format!("var hours = {};", facts["hours"])) && page.contains("var category = 'OffHours';"), "{opens:?}");
        }
        let shared = SharedConfig::new(FilterConfig::safe_defaults());
        assert!(status_facts(&shared, &pause, None).await["hours"].is_null());
    }

    #[tokio::test]
    async fn watch_only_mode_and_a_pause_win_over_set_hours() {
        use crate::config::Opens;
        let (shared, pause) = (SharedConfig::new(FilterConfig::safe_defaults()), PauseManager::new());
        let lists = Arc::new(crate::dns::Manager::new());
        shared.set_lists(lists.clone());
        for hours in [Opens::List, Opens::Nothing] {
            lists.set_hours(Some(hours));
            assert_eq!(pause_facts("?site=news.example", &shared, &pause).await["blocked"], true, "{hours:?}");
            lists.set_watch_only(true);
            assert_eq!(pause_facts("?site=news.example", &shared, &pause).await["blocked"], false, "{hours:?}");
            lists.set_watch_only(false);
            pause.activate_pause(5).await.unwrap();
            assert_eq!(pause_facts("?site=news.example", &shared, &pause).await["blocked"], false, "{hours:?}");
            pause.cancel_pause().await;
        }
    }

    #[tokio::test]
    async fn a_website_cannot_start_an_update_check() {
        let (shared, pause, cache) = (SharedConfig::new(FilterConfig::safe_defaults()), PauseManager::new(), BlockedDomainCache::new());
        for (host, origin) in [("127.0.0.1", "https://evil.example"), ("evil.example", "http://evil.example"), ("127.0.0.1", "null")] {
            let request = format!(
                "POST /api/check-update HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\n\r\n{{}}"
            );
            let reply = respond(&request, &shared, &pause, &cache).await;
            assert!(!reply.contains(r#""result""#), "{host} {origin}: {reply}");
        }
    }

    #[test]
    fn the_page_says_who_to_ask_before_it_offers_a_pin_field() {
        let at = |text: &str| STATUS_PAGE_HTML.find(text).expect(text);
        assert!(at("Pausing needs a PIN. Ask the person who manages this PC.") < at(r#"id="have-pin""#));
        assert!(at(r#"id="have-pin""#) < at(r#"<form id="pause" hidden>"#));
    }

    #[test]
    fn the_page_tells_of_the_full_block_beside_a_problem_and_that_a_pause_blocks_no_site() {
        for line in [
            "head('warn', 'The filter is on, but not all of it works', s.full_block ? 'Full Internet Block is on.' : '', 'bad')",
            "say('blocked', s.watch_only ? 'Nothing' : s.paused ? 'No site during the pause' : s.full_block ? 'Every site' :",
        ] {
            assert!(STATUS_PAGE_HTML.contains(line), "{line}");
        }
    }

    #[test]
    fn updates_are_looked_for_at_most_every_ten_minutes() {
        let (mut last, start) = (None, Instant::now());
        let minutes = |m: u64| start + Duration::from_secs(m * 60);
        assert!(may_look_again(&mut last, start));
        assert!(!may_look_again(&mut last, minutes(9)));
        assert!(may_look_again(&mut last, minutes(10)), "a refused try must not start the time again");
        assert!(!may_look_again(&mut last, minutes(19)));
    }

    #[tokio::test]
    async fn an_update_is_only_promised_when_it_will_be_installed() {
        let look = |version: Option<&'static str>, undone: bool, unfinished: bool| {
            look_for_update(async move { version.map(String::from) }, Duration::from_secs(5), move |_| undone, move || unfinished)
        };
        assert_eq!(look(Some(filter_release::VERSION), false, false).await, "newest");
        assert_eq!(look(Some("0.0.1"), false, false).await, "newest");
        assert_eq!(look(Some("99.0.0"), false, false).await, "installing");
        assert_eq!(look(Some("99.0.0"), true, false).await, "undone");
        assert_eq!(look(Some("99.0.0"), false, true).await, "unfinished");
        assert_eq!(look(None, false, false).await, "failed");
        let hangs = look_for_update(std::future::pending(), Duration::from_millis(20), |_| false, || false);
        assert_eq!(tokio::time::timeout(Duration::from_secs(5), hangs).await, Ok("failed"));
    }

    #[tokio::test]
    async fn only_the_name_of_a_site_is_asked_for() {
        let config = FilterConfig { api_endpoint: "http://127.0.0.1:9".into(), ..FilterConfig::safe_defaults() };
        let ask = |domain: &str| format!("POST / HTTP/1.1\r\n\r\n{{\"domain\":\"{domain}\"}}");
        assert!(handle_request_unblock(&ask("my homework"), &config).await.contains("not a site"));
        assert!(handle_request_unblock(&ask("https://news.example/avery?id=1"), &config).await.contains("backend unreachable"));

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = FilterConfig { api_endpoint: format!("http://{}", server.local_addr().unwrap()), ..config };
        let request = ask("https://news.example/avery?id=1");
        let answer = async {
            let (mut stream, _) = server.accept().await.unwrap();
            let sent = read_request(&mut stream).await.unwrap();
            stream.write_all(json_response(200, "{}").as_bytes()).await.unwrap();
            sent
        };
        let (reply, sent) = tokio::join!(handle_request_unblock(&request, &config), answer);
        assert!(reply.contains("submitted") && sent.contains(r#""domain":"news.example""#) && !sent.contains("avery"), "{sent}");
        assert!(!sent.contains("minutes"), "an older extension says no time: {sent}");
    }

    #[tokio::test]
    async fn a_site_can_be_asked_for_with_one_of_five_times_only() {
        let (api_endpoint, mut asked) = crate::sync::fake_server("200 OK", "{}").await;
        let config = FilterConfig { api_endpoint, ..FilterConfig::safe_defaults() };
        let ask = |minutes: &str| format!("POST / HTTP/1.1\r\n\r\n{{\"domain\":\"news.example\",\"minutes\":{minutes}}}");
        for minutes in OPEN_FOR {
            assert!(handle_request_unblock(&ask(&minutes.to_string()), &config).await.contains("submitted"));
            assert!(asked.try_recv().unwrap().contains(&format!(r#""minutes":{minutes}"#)));
        }
        for wrong in ["30", "-1", "61", "1.5", "\"60\"", "\"always\"", "99999999999"] {
            assert!(handle_request_unblock(&ask(wrong), &config).await.starts_with("HTTP/1.1 400"), "{wrong}");
        }
        assert!(asked.try_recv().is_err(), "none of these reached the server");
        for page in [BLOCK_PAGE_HTML, STATUS_PAGE_HTML] {
            let offered: Vec<_> = page.split(r#"name="minutes" value=""#).skip(1).map(|rest| rest.split('"').next().unwrap()).collect();
            assert_eq!(offered, OPEN_FOR.map(|minutes| minutes.to_string()));
            assert!(page.contains(r#"value="60" checked"#));
        }
    }

    #[tokio::test]
    async fn the_page_knows_a_site_is_open_for_a_time_and_does_not_name_it() {
        let until = Utc::now() + chrono::Duration::hours(1);
        let shared = SharedConfig::new(FilterConfig {
            whitelisted_domains: vec!["school.example".into(), "hour.example".into()],
            site_ends: vec![crate::config::SiteEnd { site: "hour.example".into(), until }],
            ..FilterConfig::safe_defaults()
        });
        let pause = PauseManager::new();
        let ask = async |site: &str| pause_facts(&format!("?site={site}"), &shared, &pause).await["open_until"].clone();
        assert_eq!(ask("www.hour.example").await, serde_json::json!(until));
        assert!(ask("school.example").await.is_null() && ask("nothour.example").await.is_null());
        let facts = status_facts(&shared, &pause, None).await;
        assert!(facts["allowed_sites"] == 2 && !facts.to_string().contains("hour.example"));
        shared.set_time(until);
        assert!(ask("hour.example").await.is_null());
        assert_eq!(status_facts(&shared, &pause, None).await["allowed_sites"], 1);
    }

    #[tokio::test]
    async fn full_internet_block_is_shown_and_setup_sees_whether_the_filter_is_online() {
        let shared = SharedConfig::new(FilterConfig { full_block: true, ..FilterConfig::safe_defaults() });
        let status = || async { handle_pause_status("/api/pause-status", &shared, &PauseManager::new()).await };
        let reply = status().await;
        assert!(reply.contains(r#""full_block":true"#) && reply.contains(r#""server_reached":false"#), "{reply}");
        shared.set_server_reached();
        assert!(status().await.contains(r#""server_reached":true"#));
    }

    #[tokio::test]
    async fn setup_can_see_what_does_not_work() {
        let shared = SharedConfig::new(FilterConfig { inspect_https: true, ..FilterConfig::safe_defaults() });
        shared.set_problem(crate::shared_config::Problem::Firewall, true);
        let reply = handle_pause_status("/api/pause-status", &shared, &PauseManager::new()).await;
        assert!(reply.contains(r#""problems":["pages","firewall"]"#), "{reply}");
    }

    #[tokio::test]
    async fn setup_can_see_whether_settings_arrived_from_the_server() {
        for (revision, answer) in [("", r#""settings_received":false"#), ("r1", r#""settings_received":true"#)] {
            let config = SharedConfig::new(FilterConfig { revision: revision.into(), ..FilterConfig::safe_defaults() });
            assert!(handle_pause_status("/api/pause-status", &config, &PauseManager::new()).await.contains(answer));
        }
    }

    #[tokio::test]
    async fn the_status_page_is_only_for_this_pc_and_resuming_needs_no_pin() {
        let (config, pause, cache) = (SharedConfig::new(FilterConfig::safe_defaults()), PauseManager::new(), BlockedDomainCache::new());
        let get = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert!(respond(&get("127.0.0.1"), &config, &pause, &cache).await.contains("Pause the filter"));
        assert!(respond(&get("bet.example"), &config, &pause, &cache).await.contains("Access Blocked"));

        pause.activate_pause(5).await.unwrap();
        let resume = "POST /api/resume HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\r\n{}";
        respond(resume, &config, &pause, &cache).await;
        assert!(!pause.is_paused().await);
    }

    #[tokio::test]
    async fn serves_the_block_page_when_headers_exceed_one_read() {
        let cache = BlockedDomainCache::new();
        cache.record("bet.example", FilterCategory::Gambling);
        let (mut client, server) = tokio::io::duplex(1024);
        let request = format!("GET / HTTP/1.1\r\nCookie: {}\r\nHost: bet.example\r\n\r\n", "x".repeat(9000));

        let config = SharedConfig::new(FilterConfig::safe_defaults());
        let pause = PauseManager::new();
        let talk = async {
            client.write_all(request.as_bytes()).await.unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).await.unwrap();
            reply
        };
        let (_, reply) = tokio::join!(serve(server, &config, &pause, &cache), talk);
        assert!(reply.contains("var domain = 'bet.example'"));
        assert!(reply.contains("var category = 'Gambling'"));
    }
}
