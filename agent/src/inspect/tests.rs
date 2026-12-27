use super::*;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn roots(ca: &CaAuthority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.cert_der().to_vec())).unwrap();
    roots
}

/// A website on `localhost`, answering every request with its path; `/clip` claims to be a video.
async fn website(ca: &CaAuthority) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(ca.server_config("localhost").unwrap());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let kind = if path == "/clip" { "video/mp4" } else { "text/html" };
                    let body = Full::new(Bytes::from(format!("site says {path}")));
                    Ok::<_, Infallible>(Response::builder().header(CONTENT_TYPE, kind).body(body).unwrap())
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), service).await;
            });
        }
    });
    port
}

struct Setup {
    filter_ca: Arc<CaAuthority>,
    site_ca: CaAuthority,
    proxy: SocketAddr,
    port: u16,
    inspector: Arc<Inspector>,
}

async fn setup(rules: Rules, trust_site: bool) -> Setup {
    let filter_ca = Arc::new(CaAuthority::generate().unwrap());
    let site_ca = CaAuthority::generate().unwrap();
    let trusted = if trust_site { roots(&site_ca) } else { RootCertStore::empty() };
    let inspector = Arc::new(Inspector::new(filter_ca.clone(), upstream_tls(trusted).unwrap(), rules));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(inspector.clone().serve(listener));
    let port = website(&site_ca).await;
    Setup { filter_ca, site_ca, proxy, port, inspector }
}

/// Opens pages one after another over a single browser connection that trusts only `ca`.
async fn browse(s: &Setup, ca: &CaAuthority, host: &str, paths: &[&str]) -> Result<Vec<String>, Error> {
    let mut tcp = TcpStream::connect(s.proxy).await?;
    tcp.write_all(format!("CONNECT localhost:{} HTTP/1.1\r\nHost: localhost\r\n\r\n", s.port).as_bytes()).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let tls = TlsConnector::from(upstream_tls(roots(ca))?).connect("localhost".try_into()?, tcp).await?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    tokio::spawn(connection);
    let mut seen = Vec::new();
    for path in paths {
        let req = Request::builder().uri(*path).header(HOST, host).body(Empty::<Bytes>::new())?;
        let response = sender.send_request(req).await?;
        let status = response.status().as_u16();
        let body = response.into_body().collect().await?.to_bytes();
        seen.push(format!("{status} {}", String::from_utf8_lossy(&body)));
    }
    Ok(seen)
}

#[test]
fn without_a_list_of_banks_there_is_nothing_to_inspect_with() {
    let dir = std::env::temp_dir().join(format!("filter-banks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(banks_in(&dir), None);
    std::fs::write(dir.join(BANKS), "# nothing\n").unwrap();
    assert_eq!(banks_in(&dir), None);
    std::fs::write(dir.join(BANKS), "bank.example\n").unwrap();
    assert_eq!(banks_in(&dir), Some(vec!["bank.example".to_string()]));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn blocks_pages_and_file_types_but_passes_the_rest() {
    let rules = Rules { blocked_pages: vec!["localhost/games".into()], blocked_types: vec!["video/".into()], ..Default::default() };
    let s = setup(rules, true).await;
    let seen = browse(&s, &s.filter_ca, "localhost", &["/news", "/games/1", "/G%61mes", "/clip", "/gamesmanship"]).await.unwrap();
    assert_eq!(seen[0], "200 site says /news");
    assert!(seen[1].starts_with("403") && seen[2].starts_with("403") && seen[3].starts_with("403"), "{seen:?}");
    assert_eq!(seen[4], "200 site says /gamesmanship");
}

#[tokio::test]
async fn watch_only_mode_lets_everything_through() {
    let rules = Rules { blocked_pages: vec!["localhost/games".into()], blocked_types: vec!["video/".into()], watch_only: true, ..Default::default() };
    let s = setup(rules, true).await;
    let seen = browse(&s, &s.filter_ca, "localhost", &["/games/1", "/clip"]).await.unwrap();
    assert_eq!(seen, ["200 site says /games/1", "200 site says /clip"]);
}

#[tokio::test]
async fn a_request_for_another_site_is_refused() {
    let s = setup(Rules::default(), true).await;
    let seen = browse(&s, &s.filter_ca, "blocked.example", &["/"]).await.unwrap();
    assert!(seen[0].starts_with("421"), "{seen:?}");
}

#[tokio::test]
async fn an_exempt_site_is_not_read() {
    let s = setup(Rules { exempt: ["localhost".to_string()].into(), ..Default::default() }, true).await;
    assert_eq!(browse(&s, &s.site_ca, "localhost", &["/bank"]).await.unwrap(), ["200 site says /bank"]);
    assert!(browse(&s, &s.filter_ca, "localhost", &["/bank"]).await.is_err());
}

#[tokio::test]
async fn a_bad_site_certificate_is_never_replaced_by_ours() {
    let s = setup(Rules::default(), false).await;
    assert!(browse(&s, &s.filter_ca, "localhost", &["/"]).await.is_err());
}

#[tokio::test]
async fn dns_ports_are_refused() {
    let s = setup(Rules::default(), true).await;
    let mut tcp = TcpStream::connect(s.proxy).await.unwrap();
    tcp.write_all(b"CONNECT 8.8.8.8:53 HTTP/1.1\r\nHost: 8.8.8.8:53\r\n\r\n").await.unwrap();
    let mut reply = [0; 12];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"HTTP/1.1 403");
}

#[tokio::test]
async fn full_block_ends_open_connections_and_refuses_new_ones() {
    let s = setup(Rules { exempt: ["localhost".to_string()].into(), ..Default::default() }, true).await;
    let connect = || async {
        let mut tcp = TcpStream::connect(s.proxy).await.unwrap();
        tcp.write_all(format!("CONNECT localhost:{} HTTP/1.1\r\nHost: localhost\r\n\r\n", s.port).as_bytes()).await.unwrap();
        let mut reply = [0; 12];
        tcp.read_exact(&mut reply).await.unwrap();
        (tcp, String::from_utf8_lossy(&reply).into_owned())
    };
    let (mut open, reply) = connect().await;
    assert_eq!(reply, "HTTP/1.1 200");
    s.inspector.set_closed(true);
    let ended = tokio::time::timeout(Duration::from_secs(5), open.read_to_end(&mut Vec::new())).await;
    assert!(ended.is_ok(), "the open connection still works");
    assert_eq!(connect().await.1, "HTTP/1.1 403");
    s.inspector.set_closed(false);
    assert_eq!(connect().await.1, "HTTP/1.1 200");
}

#[test]
fn one_page_has_one_spelling() {
    assert_eq!(decode_path("//Games/./x/../%31?Q=A"), "/games/1?q=a");
    assert_eq!(decode_path("/../../a"), "/a");
}

#[test]
fn private_sites_and_file_kinds_come_from_the_settings() {
    let mut config = FilterConfig::safe_defaults();
    config.private_sites = vec!["Clinic.example".into()];
    config.blocked_files = vec!["programs".into(), "video".into(), "unknown".into()];
    let rules = Rules::from_config(&config, &["chase.com".to_string()]);
    for private in ["www.irs.gov", "secure.chase.com", "my.clinic.example"] {
        assert!(rules.is_exempt(private), "{private}");
    }
    assert!(!rules.is_exempt("news.example") && !rules.is_exempt("government.example"));
    for sign_in in ["verified.capitalone.com", "mychart.clevelandclinic.example", "Login.shop.example", "eu.sso.office.example"] {
        assert!(rules.is_exempt(sign_in), "{sign_in}");
    }
    assert!(!rules.is_exempt("login.example") && !rules.is_exempt("loginnews.site.example"), "a whole site is not a sign-in page");
    config.blocked_pages = vec!["secure.games.example/play".into()];
    let named = Rules::from_config(&config, &[]);
    assert!(!named.is_exempt("secure.games.example") && named.is_exempt("secure.other.example"), "the manager's own rule counts");
    assert!(rules.blocks_ending("/dl/Setup.EXE?x=1") && !rules.blocks_ending("/exe"));
    assert!(rules.blocks_type("Video/MP4") && !rules.blocks_type("text/html"));
}
