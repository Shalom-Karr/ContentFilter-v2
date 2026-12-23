use std::sync::Arc;

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, error, info};

use crate::config::FilterConfig;
use crate::dns::BlockedDomainCache;
use crate::pause::pin;
use crate::pause::PauseManager;

const BLOCK_PAGE_HTML: &str = include_str!("page.html");

pub async fn run(
    config: Arc<FilterConfig>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    mut shutdown: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind("127.0.0.1:80").await {
        Ok(l) => {
            info!("Block page server listening on 127.0.0.1:80");
            l
        }
        Err(e) => {
            error!("Failed to bind block page server on :80: {e}");
            return;
        }
    };

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, addr)) => {
                        debug!("Block page request from {addr}");
                        let cfg = config.clone();
                        let p = pause.clone();
                        let bc = blocked_cache.clone();
                        tokio::spawn(handle_connection(stream, cfg, p, bc));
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

async fn handle_connection(
    mut stream: tokio::net::TcpStream,
    config: Arc<FilterConfig>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf).await {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let request = String::from_utf8_lossy(&buf[..n]);
    let first_line = request.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    let response = match (method, path) {
        ("POST", "/api/verify-pin") => handle_verify_pin(&request, &config),
        ("POST", "/api/pause") => handle_pause(&request, &config, &pause).await,
        ("GET", "/api/pause-status") => handle_pause_status(&pause).await,
        ("POST", "/api/request-unblock") => handle_request_unblock(&request, &config).await,
        _ => handle_block_page(&request, &blocked_cache),
    };

    let _ = stream.write_all(response.as_bytes()).await;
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

async fn handle_pause_status(pause: &PauseManager) -> String {
    let active = pause.is_paused().await;
    let remaining = pause.remaining_seconds().await;
    let resp = serde_json::json!({
        "active": active,
        "remaining_seconds": remaining,
    });
    json_response(200, &resp.to_string())
}

async fn handle_request_unblock(request: &str, config: &FilterConfig) -> String {
    #[derive(Deserialize)]
    struct Req {
        pin: String,
        domain: String,
        reason: String,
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

    if !pin::check_permission(config, "request_unblock") {
        return json_response(403, r#"{"error":"request_unblock not permitted"}"#);
    }

    let url = format!("{}/api/unblock-request", config.api_endpoint);
    let payload = serde_json::json!({
        "device_id": config.device_id,
        "domain": req.domain,
        "reason": req.reason,
    });

    let client = reqwest::Client::new();
    match client.post(&url).json(&payload).send().await {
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
