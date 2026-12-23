use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, error, info};

const BLOCK_PAGE_HTML: &str = include_str!("page.html");

pub async fn run(mut shutdown: watch::Receiver<bool>) {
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
                        tokio::spawn(handle_connection(stream));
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

async fn handle_connection(mut stream: tokio::net::TcpStream) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf).await {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let request = String::from_utf8_lossy(&buf[..n]);

    let (domain, category) = parse_request(&request);

    let page = BLOCK_PAGE_HTML.replace(
        "var domain = params.get('domain') || host;",
        &format!("var domain = '{}';", escape_js(&domain)),
    ).replace(
        "var category = params.get('category') || 'Restricted';",
        &format!("var category = '{}';", escape_js(&category)),
    );

    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Filter: ShalomKarr\r\n\
         \r\n\
         {}",
        page.len(),
        page
    );

    let _ = stream.write_all(response.as_bytes()).await;
}

fn parse_request(request: &str) -> (String, String) {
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
                    if k == "category" { Some(v.to_string()) } else { None }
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
