use std::path::Path;
use std::sync::Arc;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::dns::BlockedDomainCache;

const CA_CERT_PATH: &str = r"C:\ProgramData\ContentFilter\ca.crt";
const CA_KEY_PATH: &str = r"C:\ProgramData\ContentFilter\ca.key";
const CA_CN: &str = "ShalomKarr Filter CA";

struct CaAuthority {
    cert: rcgen::Certificate,
    cert_der: Vec<u8>,
    key_pair: KeyPair,
}

fn load_or_create_ca() -> Result<CaAuthority, Box<dyn std::error::Error>> {
    let ca_cert_path = Path::new(CA_CERT_PATH);
    let ca_key_path = Path::new(CA_KEY_PATH);

    if ca_cert_path.exists() && ca_key_path.exists() {
        let key_pem = std::fs::read_to_string(ca_key_path)?;
        let _cert_pem = std::fs::read_to_string(ca_cert_path)?;

        let key_pair = KeyPair::from_pem(&key_pem)?;

        let mut params = CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CA_CN);
        dn.push(DnType::OrganizationName, "ShalomKarr Filter");
        params.distinguished_name = dn;

        let cert = params.self_signed(&key_pair)?;
        let cert_der = cert.der().to_vec();

        info!("Loaded existing CA certificate");
        return Ok(CaAuthority { cert, cert_der, key_pair });
    }

    info!("Generating new CA certificate");
    let key_pair = KeyPair::generate()?;

    let mut params = CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_CN);
    dn.push(DnType::OrganizationName, "ShalomKarr Filter");
    params.distinguished_name = dn;

    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().to_vec();

    // Save CA cert and key
    std::fs::write(ca_cert_path, cert.pem())?;
    std::fs::write(ca_key_path, key_pair.serialize_pem())?;

    // Install CA cert in Windows trusted root store
    install_ca_to_store(ca_cert_path);

    Ok(CaAuthority { cert, cert_der, key_pair })
}

fn install_ca_to_store(cert_path: &Path) {
    let path_str = cert_path.to_string_lossy();
    let output = std::process::Command::new("certutil")
        .args(["-addstore", "Root", &path_str])
        .output();
    match output {
        Ok(o) if o.status.success() => info!("CA certificate installed in Windows trusted root store"),
        Ok(o) => warn!("certutil failed: {}", String::from_utf8_lossy(&o.stderr)),
        Err(e) => warn!("Failed to run certutil: {e}"),
    }
}

fn generate_domain_cert(
    ca: &CaAuthority,
    domain: &str,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let key_pair = KeyPair::generate()?;

    let mut params = CertificateParams::new(vec![domain.to_string()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, domain);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::DnsName(domain.try_into()?)];

    let cert = params.signed_by(&key_pair, &ca.cert, &ca.key_pair)?;
    Ok((cert.der().to_vec(), key_pair.serialize_der()))
}

fn build_tls_config(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    ca_cert_der: &[u8],
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let cert_chain = vec![
        CertificateDer::from(cert_der),
        CertificateDer::from(ca_cert_der.to_vec()),
    ];
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    #[allow(deprecated)]
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;

    Ok(Arc::new(config))
}

pub async fn run_tls_block_page(
    blocked_cache: Arc<BlockedDomainCache>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let ca = match load_or_create_ca() {
        Ok(ca) => Arc::new(ca),
        Err(e) => {
            error!("Failed to initialize TLS CA: {e}");
            return;
        }
    };

    let listener = match TcpListener::bind("127.0.0.1:443").await {
        Ok(l) => l,
        Err(e) => {
            warn!("Cannot bind TLS block page on :443: {e}");
            return;
        }
    };

    info!("TLS block page listening on 127.0.0.1:443");

    loop {
        tokio::select! {
            result = listener.accept() => {
                match result {
                    Ok((stream, addr)) => {
                        debug!("TLS block page connection from {addr}");
                        let ca = ca.clone();
                        let bc = blocked_cache.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_tls_connection(stream, &ca, &bc).await {
                                debug!("TLS connection error: {e}");
                            }
                        });
                    }
                    Err(e) => warn!("TLS accept error: {e}"),
                }
            }
            _ = shutdown_rx.changed() => {
                info!("TLS block page shutting down");
                return;
            }
        }
    }
}

async fn handle_tls_connection(
    stream: tokio::net::TcpStream,
    ca: &CaAuthority,
    blocked_cache: &BlockedDomainCache,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Peek at ClientHello to extract SNI domain
    let mut peek_buf = [0u8; 1024];
    stream.peek(&mut peek_buf).await?;
    let domain = extract_sni(&peek_buf).unwrap_or_else(|| "blocked.local".to_string());

    // Generate a certificate for this domain
    let (cert_der, key_der) = generate_domain_cert(ca, &domain)
        .map_err(|e| format!("cert gen failed: {e}"))?;

    let tls_config = build_tls_config(cert_der, key_der, &ca.cert_der)
        .map_err(|e| format!("TLS config failed: {e}"))?;

    let acceptor = TlsAcceptor::from(tls_config);
    let mut tls_stream = acceptor.accept(stream).await?;

    // Read the HTTP request
    let mut buf = vec![0u8; 4096];
    let _n = tls_stream.read(&mut buf).await.unwrap_or(0);

    // Look up category from cache
    let category = blocked_cache
        .lookup(&domain)
        .map(|c| format!("{:?}", c))
        .unwrap_or_else(|| "Restricted".to_string());

    let body = format!(
        r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Blocked - {domain}</title>
<style>
body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f1f5f9;
  display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
.card {{ background: #1e293b; border-radius: 16px; padding: 32px; max-width: 420px; text-align: center;
  box-shadow: 0 4px 24px rgba(0,0,0,.3); }}
.shield {{ width: 48px; height: 48px; background: #dc2626; border-radius: 50%;
  display: inline-flex; align-items: center; justify-content: center; margin-bottom: 16px; }}
.shield svg {{ width: 24px; height: 24px; fill: #fff; }}
h1 {{ font-size: 18px; margin-bottom: 8px; }}
.domain {{ font-family: monospace; color: #93c5fd; font-size: 14px; margin: 8px 0; word-break: break-all; }}
.badge {{ display: inline-block; background: #7f1d1d; color: #fca5a5; padding: 2px 12px;
  border-radius: 12px; font-size: 12px; font-weight: 600; }}
p {{ color: #94a3b8; font-size: 13px; margin-top: 12px; }}
</style></head><body>
<div class="card">
<div class="shield"><svg viewBox="0 0 24 24"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-1 6h2v2h-2V7zm0 4h2v6h-2v-6z"/></svg></div>
<h1>Access Blocked</h1>
<div class="domain">{domain}</div>
<span class="badge">{category}</span>
<p>This site has been restricted by ShalomKarr Filter.</p>
</div></body></html>"#
    );

    let response = format!(
        "HTTP/1.1 403 Forbidden\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );

    tls_stream.write_all(response.as_bytes()).await?;
    tls_stream.shutdown().await?;

    Ok(())
}

fn extract_sni(data: &[u8]) -> Option<String> {
    // Parse TLS ClientHello to extract SNI
    if data.len() < 43 { return None; }
    if data[0] != 0x16 { return None; } // Handshake
    if data[1] != 0x03 { return None; } // TLS

    let handshake_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + handshake_len { return None; }

    if data[5] != 0x01 { return None; } // ClientHello

    // Skip: handshake header (4) + client version (2) + random (32) = 43
    let mut pos = 43;

    // Session ID
    if pos >= data.len() { return None; }
    let session_len = data[pos] as usize;
    pos += 1 + session_len;

    // Cipher suites
    if pos + 2 > data.len() { return None; }
    let cipher_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_len;

    // Compression methods
    if pos >= data.len() { return None; }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;

    // Extensions
    if pos + 2 > data.len() { return None; }
    let ext_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_len;

    while pos + 4 <= ext_end && pos + 4 <= data.len() {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0x0000 { // SNI extension
            if pos + 2 > data.len() { return None; }
            let sni_list_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let mut sni_pos = pos + 2;
            let sni_end = sni_pos + sni_list_len;
            while sni_pos + 3 <= sni_end && sni_pos + 3 <= data.len() {
                let name_type = data[sni_pos];
                let name_len = u16::from_be_bytes([data[sni_pos + 1], data[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if name_type == 0 && sni_pos + name_len <= data.len() {
                    return String::from_utf8(data[sni_pos..sni_pos + name_len].to_vec()).ok();
                }
                sni_pos += name_len;
            }
            return None;
        }

        pos += ext_data_len;
    }

    None
}
