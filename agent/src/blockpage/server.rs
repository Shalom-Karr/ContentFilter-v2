use std::sync::Arc;
use std::time::Duration;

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

const BLOCK_PAGE_HTML: &str = include_str!("page.html");
const STATUS_PAGE_HTML: &str = include_str!("status.html");

const MAX_REQUEST: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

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
        // Turning the filter back on needs no PIN.
        ("POST", "/api/resume") => {
            pause.cancel_pause().await;
            json_response(200, r#"{"paused":false}"#)
        }
        ("GET", "/") if is_this_pc(request) => html_response(STATUS_PAGE_HTML),
        ("POST", "/api/request-unblock") => handle_request_unblock(request, config).await,
        ("POST", "/api/report") => handle_report(request),
        ("POST", "/api/uninstall") => handle_uninstall(request, config).await,
        _ => handle_block_page(request, blocked_cache),
    }
}

// --- Block page ---

fn handle_block_page(request: &str, blocked_cache: &BlockedDomainCache) -> String {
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
        );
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
    let config = &*shared.current();
    let active = pause.is_paused().await;
    // Any program can look a site up, so the answer tells nothing new. Null when it is not known.
    let site = path.split_once("?site=").map(|(_, site)| report::site_name(site)).filter(|site| !site.is_empty());
    let blocked = site.and_then(|site| shared.is_blocked(&site)).map(|blocked| blocked && !active);
    let remaining = pause.remaining_seconds().await;
    let resp = serde_json::json!({
        "paused": active,
        "remaining_seconds": remaining,
        "watch_only": config.watch_only,
        "inspecting": crate::inspect::is_active(),
        "device_id": config.device_id,
        "version": filter_release::VERSION,
        "settings_received": !config.revision.is_empty(),
        "problems": shared.problems(),
        "blocked": blocked,
        "refused_reports": crate::logging::logger().map(|logger| logger.refused_reports()).unwrap_or_default(),
        "max_pause_minutes": if config.pin_hash.is_some() && pin::check_permission(config, "pause") {
            config.max_pause_minutes
        } else {
            0
        },
    });
    json_response(200, &resp.to_string())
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
    }

    let body = extract_body(request);
    let req: Req = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return json_response(400, r#"{"error":"invalid request"}"#),
    };

    let url = format!("{}/api/devices/unblock-request", config.api_endpoint);
    let payload = serde_json::json!({
        "domain": req.domain,
        "reason": req.reason,
    });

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
        Ok(status) => json_response(502, &format!(r#"{{"error":"The server could not check the code (HTTP {status})."}}"#)),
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
