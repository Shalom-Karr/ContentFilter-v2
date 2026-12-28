//! A proxy on this PC that managed browsers use, so single pages and file types can be blocked.
//!
//! Page content is never stored or logged. Exempt sites, and sites whose certificate does not check
//! out, are passed through untouched: the browser must see the real certificate and decide itself.

mod browsers;
mod recent;

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{CONTENT_TYPE, HOST};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio::sync::watch;
use tracing::{debug, error, info};

use crate::blockpage::tls::{self, CaAuthority};
use crate::config::FilterConfig;
use crate::dns::{blocklist, matcher, normalize_domain};
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

pub use browsers::{cleanup, has_left_policies, keep_scripts_out_of_browsers, keep_sites_off_this_pc, remove_left_policies};
use recent::Recent;

pub const PROXY_ADDR: &str = "127.0.0.1:17443";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// Sites whose certificate is kept, and sites recorded in watch-only mode.
const REMEMBERED: usize = 1000;
const LISTS_DIR: &str = r"C:\ProgramData\ContentFilter\blocklists";
pub const BANKS: &str = "banks.txt";
/// Never read, on top of the downloaded list of banks. Whole endings such as `gov` count too.
const PRIVATE_SITES: [&str; 45] = [
    "gov", "mil", "bank", "health", "nhs.uk", "paypal.com", "venmo.com", "stripe.com", "intuit.com", "plaid.com",
    "mychart.com", "mychart.org", "epic.com", "healow.com", "athenahealth.com", "followmyhealth.com", "patientportal.com",
    "kaiserpermanente.org", "teladoc.com", "zocdoc.com", "betterhelp.com", "talkspace.com", "988lifeline.org",
    "thehotline.org", "rainn.org", "1password.com",
    // Large ones the downloaded list does not have.
    "capitalone.com", "discover.com", "truist.com", "ally.com", "schwab.com", "vanguard.com", "robinhood.com", "coinbase.com",
    "barclays.co.uk", "synchrony.com", "aetna.com", "cigna.com", "uhc.com", "anthem.com", "humana.com", "lifelock.com",
    "experian.com", "equifax.com", "transunion.com",
];
/// Names that sign-in pages and patient portals are found under, on any site. Never read, unless the manager
/// blocked a page there.
const PRIVATE_NAMES: [&str; 13] = [
    "login", "signin", "logon", "signon", "sso", "auth", "secure", "verified", "onlinebanking", "ebanking", "mychart",
    "patientportal", "myhealth",
];

static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether browsers on this PC are being inspected right now.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

type Error = Box<dyn std::error::Error + Send + Sync>;
type Body = BoxBody<Bytes, hyper::Error>;

#[derive(Clone, Default)]
pub struct Rules {
    /// Lowercase `host/path` starts, for example `news.example/games`.
    pub blocked_pages: Vec<String>,
    /// Starts of content types, for example `video/`.
    pub blocked_types: Vec<String>,
    /// Banking, medical and similar sites, passed through unread.
    pub exempt: HashSet<String>,
    /// Endings of downloads, for sites that label every download the same.
    pub blocked_endings: Vec<String>,
    /// Record what would be blocked, and let it through.
    pub watch_only: bool,
}

impl Rules {
    fn from_config(config: &FilterConfig, banks: &[String]) -> Self {
        let mut rules = Rules { blocked_pages: config.blocked_pages.clone(), watch_only: config.watch_only, ..Default::default() };
        for kind in &config.blocked_files {
            let (types, endings): (&[&str], &[&str]) = match kind.as_str() {
                "video" => (
                    &["video/", "application/vnd.apple.mpegurl", "application/x-mpegurl", "application/dash+xml", "application/vnd.yt-ump"],
                    &[],
                ),
                "audio" => (&["audio/"], &[]),
                "images" => (&["image/"], &[]),
                "programs" => (
                    &["application/x-msdownload", "application/x-msi", "application/vnd.microsoft.portable-executable", "application/x-msdos-program"],
                    &[".exe", ".msi", ".msix", ".bat", ".cmd", ".ps1", ".vbs", ".scr"],
                ),
                _ => continue,
            };
            rules.blocked_types.extend(types.iter().map(|t| t.to_string()));
            rules.blocked_endings.extend(endings.iter().map(|e| e.to_string()));
        }
        rules.exempt = PRIVATE_SITES.iter().map(|d| d.to_string()).chain(banks.iter().cloned()).collect();
        rules.exempt.extend(config.private_sites.iter().map(|d| normalize_domain(d)));
        rules
    }

    fn is_exempt(&self, host: &str) -> bool {
        let named = self.blocked_pages.iter().any(|rule| rule.split('/').next() == Some(host));
        matcher::matches_any(host, |d| self.exempt.contains(d))
            || (!named && host.split('.').rev().skip(2).any(|part| PRIVATE_NAMES.iter().any(|n| part.eq_ignore_ascii_case(n))))
    }

    fn blocks_page(&self, host: &str, path: &str) -> bool {
        let page = format!("{}{}", host.strip_prefix("www.").unwrap_or(host), decode_path(path));
        self.blocked_pages.iter().any(|rule| {
            page.strip_prefix(rule.as_str())
                .is_some_and(|rest| rest.is_empty() || rule.ends_with('/') || rest.starts_with(['/', '?']))
        })
    }

    fn blocks_ending(&self, path: &str) -> bool {
        let path = decode_path(path);
        let path = path.split('?').next().unwrap_or_default();
        self.blocked_endings.iter().any(|ending| path.ends_with(ending.as_str()))
    }

    fn blocks_type(&self, content_type: &str) -> bool {
        let content_type = content_type.trim().to_ascii_lowercase();
        self.blocked_types.iter().any(|start| content_type.starts_with(start.as_str()))
    }
}

/// One spelling per page, so `/G%61mes` and `//games` cannot slip past a rule for `/games`.
fn decode_path(path: &str) -> String {
    let (path, query) = path.split_once('?').map_or((path, None), |(p, q)| (p, Some(q)));
    let mut bytes = Vec::with_capacity(path.len());
    let raw = path.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let hex = raw.get(i + 1..i + 3).filter(|_| raw[i] == b'%').and_then(|h| std::str::from_utf8(h).ok());
        if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            bytes.push(byte);
            i += 3;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8_lossy(&bytes).to_lowercase();
    let mut parts: Vec<&str> = Vec::new();
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            _ => parts.push(part),
        }
    }
    let mut out = format!("/{}", parts.join("/"));
    if let Some(query) = query {
        out.push('?');
        out.push_str(&query.to_lowercase());
    }
    out
}

/// The list of banks from our signed channel. None until there is one: without it nothing may be inspected.
async fn bank_list() -> Option<Vec<String>> {
    let folder = Path::new(LISTS_DIR);
    crate::lists::refresh(folder, &[BANKS], false).await;
    banks_in(folder)
}

fn banks_in(folder: &Path) -> Option<Vec<String>> {
    blocklist::parse_domain_file(&folder.join(BANKS)).ok().filter(|banks| !banks.is_empty())
}

pub async fn run(shared: Arc<SharedConfig>, pause: Arc<PauseManager>, shutdown_rx: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = follow_settings(&shared, &pause) => {}
        _ = shutdown_rx.changed() => {}
    }
}

async fn follow_settings(shared: &SharedConfig, pause: &PauseManager) {
    let mut config_rx = shared.subscribe();
    let mut pause_changed = pause.subscribe();
    let mut inspector: Option<Arc<Inspector>> = None;
    loop {
        let config = config_rx.borrow_and_update().clone();
        // First, because the list of banks may have to be downloaded.
        if let Some(inspector) = &inspector {
            inspector.set_watch_only(config.watch_only);
            inspector.set_closed(config.full_block && !pause.is_paused().await);
        }
        let banks = if config.inspect_https { bank_list().await } else { None };
        match banks {
            Some(banks) => {
                // A pause lifts every rule; exempting nothing extra keeps running connections working.
                let mut rules = Rules::from_config(&config, &banks);
                if pause.is_paused().await {
                    rules = Rules { exempt: rules.exempt, ..Default::default() };
                }
                if let Some(inspector) = &inspector {
                    inspector.set_rules(rules);
                } else {
                    inspector = start(rules).await;
                    if let Some(inspector) = &inspector {
                        inspector.set_closed(config.full_block && !pause.is_paused().await);
                    }
                }
                if inspector.is_some() {
                    browsers::use_proxy();
                    // Our proxy has an address of this PC too.
                    browsers::keep_sites_off_this_pc(false);
                    if !ACTIVE.swap(true, Ordering::Relaxed) {
                        info!("Inspecting web pages in managed browsers");
                    }
                }
            }
            // The proxy keeps running: a browser that has not read its settings again still needs it.
            None => {
                if let Some(inspector) = &inspector {
                    inspector.pass_everything();
                }
                browsers::lock_proxy();
                // At work a site may need a program on this PC, for example to sign something. The browser asks there.
                browsers::keep_sites_off_this_pc(!config.allow_work_tools);
                if ACTIVE.swap(false, Ordering::Relaxed) {
                    info!("Web page inspection is off");
                }
            }
        }
        tokio::select! {
            _ = config_rx.changed() => {}
            _ = pause_changed.changed() => {}
            _ = tokio::time::sleep(CHECK_INTERVAL) => {}
        }
    }
}

async fn start(rules: Rules) -> Option<Arc<Inspector>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let upstream = upstream_tls(roots).inspect_err(|e| error!(%e, "Inspection TLS setup failed")).ok()?;
    let listener = TcpListener::bind(PROXY_ADDR).await.inspect_err(|e| error!(%e, "Inspection port is taken")).ok()?;
    let inspector = Arc::new(Inspector::new(tls::authority()?, upstream, rules));
    tokio::spawn(inspector.clone().serve(listener));
    Some(inspector)
}

pub struct Inspector {
    ca: Arc<CaAuthority>,
    upstream_tls: Arc<ClientConfig>,
    rules: Mutex<Arc<Rules>>,
    site_certs: Mutex<Recent<String, Arc<ServerConfig>>>,
    /// Sites and reasons already recorded in watch-only mode.
    recorded: Mutex<Recent<(String, &'static str), ()>>,
    passing: AtomicBool,
    /// Full Internet Block. This proxy is part of the filter, which the firewall lets out, so it may serve nobody.
    closed: watch::Sender<bool>,
}

#[derive(Clone)]
struct Site {
    host: String,
    port: u16,
    tls: bool,
}

impl Inspector {
    pub fn new(ca: Arc<CaAuthority>, upstream_tls: Arc<ClientConfig>, rules: Rules) -> Self {
        Self {
            ca,
            upstream_tls,
            rules: Mutex::new(Arc::new(rules)),
            site_certs: Mutex::new(Recent::new(REMEMBERED)),
            recorded: Mutex::new(Recent::new(REMEMBERED)),
            passing: AtomicBool::new(false),
            closed: watch::Sender::new(false),
        }
    }

    pub fn set_rules(&self, rules: Rules) {
        *self.rules.lock().unwrap() = Arc::new(rules);
        self.passing.store(false, Ordering::Relaxed);
    }

    fn set_watch_only(&self, watch_only: bool) {
        let mut rules = self.rules.lock().unwrap();
        if rules.watch_only != watch_only {
            *rules = Arc::new(Rules { watch_only, ..(**rules).clone() });
        }
    }

    /// Also ends the connections that are open.
    fn set_closed(&self, closed: bool) {
        self.closed.send_if_modified(|now| std::mem::replace(now, closed) != closed);
    }

    fn pass_everything(&self) {
        self.passing.store(true, Ordering::Relaxed);
    }

    fn rules(&self) -> Arc<Rules> {
        self.rules.lock().unwrap().clone()
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let inspector = self.clone();
                    tokio::spawn(async move {
                        let mut closed = inspector.closed.subscribe();
                        let service = service_fn(move |req| inspector.clone().proxy_request(req));
                        let serving = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades();
                        let served = tokio::select! {
                            served = serving => served,
                            _ = closed.changed() => return,
                        };
                        if let Err(e) = served {
                            debug!("Proxy connection ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    debug!("Proxy accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    async fn proxy_request(self: Arc<Self>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow_and_update() {
            return Ok(message(StatusCode::FORBIDDEN, "Full Internet Block is on."));
        }
        let is_connect = req.method() == Method::CONNECT;
        let Some(host) = req.uri().host().map(normalize_domain) else {
            return Ok(message(StatusCode::BAD_REQUEST, "This address only works as a proxy."));
        };
        let port = req.uri().port_u16().unwrap_or(if is_connect { 443 } else { 80 });
        // Our own process may use DNS ports, so passing them on would get around the DNS filter.
        if matches!(port, 53 | 853) {
            return Ok(message(StatusCode::FORBIDDEN, "This port is not allowed."));
        }
        let site = Site { host, port, tls: is_connect };
        if !is_connect {
            return Ok(self.relay(req, &site, &mut None).await);
        }
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(client) => {
                    let ended = tokio::select! {
                        ended = self.tunnel(TokioIo::new(client), site) => ended,
                        _ = closed.changed() => return,
                    };
                    if let Err(e) = ended {
                        debug!("Tunnel ended: {e}");
                    }
                }
                Err(e) => debug!("CONNECT failed: {e}"),
            }
        });
        Ok(Response::new(empty()))
    }

    async fn tunnel<S>(self: Arc<Self>, mut client: S, site: Site) -> Result<(), Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Checked before answering the browser, so a bad certificate is never replaced by a good one.
        let read = (site.port == 443 || cfg!(test))
            && !self.passing.load(Ordering::Relaxed)
            && !self.rules().is_exempt(&site.host);
        let upstream = if read { self.connect(&site).await.ok() } else { None };
        let Some(upstream) = upstream else {
            let mut raw = connect_tcp(&site).await?;
            tokio::io::copy_bidirectional(&mut client, &mut raw).await?;
            return Ok(());
        };

        let config = self.site_cert(&site.host)?;
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsAcceptor::from(config).accept(client)).await??;
        // One browser connection carries one request at a time, so it can keep one upstream connection.
        let sender = Arc::new(tokio::sync::Mutex::new(Some(upstream)));
        let service = service_fn(move |req| {
            let (inspector, site, sender) = (self.clone(), site.clone(), sender.clone());
            async move { Ok::<_, Infallible>(inspector.relay(req, &site, &mut *sender.lock().await).await) }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls), service)
            .with_upgrades()
            .await?;
        Ok(())
    }

    fn site_cert(&self, host: &str) -> Result<Arc<ServerConfig>, Error> {
        let mut certs = self.site_certs.lock().unwrap();
        if let Some(config) = certs.get(host) {
            return Ok(config.clone());
        }
        let config = self.ca.server_config(host)?;
        certs.insert(host.to_string(), config.clone());
        Ok(config)
    }

    async fn connect(&self, site: &Site) -> Result<SendRequest<Incoming>, Error> {
        let tcp = connect_tcp(site).await?;
        if !site.tls {
            return handshake(tcp).await;
        }
        let name = ServerName::try_from(site.host.clone())?;
        let connector = TlsConnector::from(self.upstream_tls.clone());
        handshake(tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp)).await??).await
    }

    /// False in watch-only mode, which records the site instead, without the page. `opened` is the address
    /// of a page someone opened, and is recorded when it is refused.
    fn refuses(&self, rules: &Rules, site: &Site, opened: Option<&str>, reason: &'static str) -> bool {
        if let (false, Some(address), Some(logger)) = (rules.watch_only, opened, crate::logging::logger()) {
            logger.log_page_blocked(&site.host, address, reason);
        }
        if rules.watch_only && self.recorded.lock().unwrap().insert((site.host.clone(), reason), ()) {
            if let Some(logger) = crate::logging::logger() {
                logger.log_would_block("would_block", &site.host, reason);
            }
        }
        !rules.watch_only
    }

    async fn relay(
        &self,
        mut req: Request<Incoming>,
        site: &Site,
        kept: &mut Option<SendRequest<Incoming>>,
    ) -> Response<Body> {
        // Otherwise a request for a blocked site could travel inside a connection to an allowed one.
        let named = req.headers().get(HOST).and_then(|h| h.to_str().ok());
        let named = named.map(|h| normalize_domain(h.rsplit_once(':').map_or(h, |(name, _)| name)));
        if named.as_deref() != Some(site.host.as_str()) {
            return message(StatusCode::MISDIRECTED_REQUEST, "The site name does not match this connection.");
        }
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str()).to_string();
        let rules = self.rules();
        let sent = |name: &str| req.headers().get(name).and_then(|value| value.to_str().ok());
        let opened = crate::logging::wants_page(sent("sec-fetch-dest"), sent("accept")).then(|| path.clone());
        let opened = opened.as_deref();
        if rules.blocks_page(&site.host, &path) && self.refuses(&rules, site, opened, "Blocked page") {
            return message(StatusCode::FORBIDDEN, "This page is blocked by ShalomKarr Filter.");
        }
        if rules.blocks_ending(&path) && self.refuses(&rules, site, opened, "Blocked file") {
            return message(StatusCode::FORBIDDEN, "This type of file is blocked by ShalomKarr Filter.");
        }
        let Ok(uri) = path.parse() else { return message(StatusCode::BAD_REQUEST, "Bad address.") };
        *req.uri_mut() = uri;
        req.headers_mut().remove("proxy-connection");
        req.headers_mut().remove("proxy-authorization");

        let browser_upgrade = req.headers().contains_key("upgrade").then(|| hyper::upgrade::on(&mut req));
        let mut response = match self.send(req, site, kept).await {
            Ok(response) => response,
            Err(e) => {
                debug!("Upstream request failed: {e}");
                return message(StatusCode::BAD_GATEWAY, "The site could not be reached.");
            }
        };

        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let site_upgrade = hyper::upgrade::on(&mut response);
            if let Some(browser_upgrade) = browser_upgrade {
                tokio::spawn(async move {
                    if let (Ok(browser), Ok(site)) = tokio::join!(browser_upgrade, site_upgrade) {
                        let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(browser), &mut TokioIo::new(site)).await;
                    }
                });
            }
        } else if response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|t| t.to_str().ok())
            .is_some_and(|t| rules.blocks_type(t))
            && self.refuses(&rules, site, opened, "Blocked file")
        {
            return message(StatusCode::FORBIDDEN, "This type of file is blocked by ShalomKarr Filter.");
        }
        response.map(|body| body.boxed())
    }

    async fn send(
        &self,
        req: Request<Incoming>,
        site: &Site,
        kept: &mut Option<SendRequest<Incoming>>,
    ) -> Result<Response<Incoming>, Error> {
        let mut req = req;
        if let Some(mut sender) = kept.take() {
            if sender.ready().await.is_ok() {
                match sender.try_send_request(req).await {
                    Ok(response) => {
                        *kept = Some(sender);
                        return Ok(response);
                    }
                    // The site closed the idle connection before reading anything, so it is safe to resend.
                    Err(mut e) => match e.take_message() {
                        Some(unsent) => req = unsent,
                        None => return Err(e.into_error().into()),
                    },
                }
            }
        }
        let mut sender = self.connect(site).await?;
        let response = sender.send_request(req).await?;
        *kept = Some(sender);
        Ok(response)
    }
}

async fn handshake<S>(stream: S) -> Result<SendRequest<Incoming>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    Ok(sender)
}

/// Looks the name up through the DNS filter, which answers with this PC's own address for blocked sites.
async fn connect_tcp(site: &Site) -> Result<TcpStream, Error> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((site.host.as_str(), site.port)).await?.collect();
    Ok(tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addresses.as_slice())).await??)
}

/// Checks certificates against the public roots only; anything else is passed through unread.
pub fn upstream_tls(roots: rustls::RootCertStore) -> Result<Arc<ClientConfig>, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(crate::blockpage::tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn message(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from_static(text.as_bytes())).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, "text/plain; charset=utf-8".parse().unwrap());
    response
}

#[cfg(test)]
mod tests;
