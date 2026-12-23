use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, error, info, warn};

use crate::config::FilterConfig;
use crate::dns::BlockedDomainCache;
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

const CA_CERT_PATH: &str = r"C:\ProgramData\ContentFilter\ca.crt";
const CA_KEY_PATH: &str = r"C:\ProgramData\ContentFilter\ca.key";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CA_CN: &str = "ShalomKarr Filter CA";

pub struct CaAuthority {
    cert: rcgen::Certificate,
    cert_der: Vec<u8>,
    key_pair: KeyPair,
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_CN);
    dn.push(DnType::OrganizationName, "ShalomKarr Filter");
    params.distinguished_name = dn;
    params
}

impl CaAuthority {
    fn from_key(key_pair: KeyPair) -> Result<Self, rcgen::Error> {
        let cert = ca_params().self_signed(&key_pair)?;
        Ok(Self { cert_der: cert.der().to_vec(), cert, key_pair })
    }

    pub fn generate() -> Result<Self, rcgen::Error> {
        Self::from_key(KeyPair::generate()?)
    }

    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// A TLS server identity for `host`, signed by this authority.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
        let (cert, key) = generate_domain_cert(self, host).map_err(|e| format!("cert gen failed: {e}"))?;
        build_tls_config(cert, key, &self.cert_der).map_err(|e| format!("TLS config failed: {e}").into())
    }
}

fn load_or_create_ca() -> Result<CaAuthority, Box<dyn std::error::Error>> {
    let ca_cert_path = Path::new(CA_CERT_PATH);
    let ca_key_path = Path::new(CA_KEY_PATH);

    if ca_cert_path.exists() && ca_key_path.exists() {
        let key_pem = std::fs::read_to_string(ca_key_path)?;
        let _cert_pem = std::fs::read_to_string(ca_cert_path)?;

        let key_pair = KeyPair::from_pem(&key_pem)?;

        info!("Loaded existing CA certificate");
        return Ok(CaAuthority::from_key(key_pair)?);
    }

    info!("Generating new CA certificate");
    let ca = CaAuthority::generate()?;

    // Save CA cert and key
    std::fs::write(ca_cert_path, ca.cert.pem())?;
    std::fs::write(ca_key_path, ca.key_pair.serialize_pem())?;

    // Install CA cert in Windows trusted root store
    install_ca_to_store(ca_cert_path);

    Ok(ca)
}

/// This PC's own authority. The block page and the inspection proxy share it.
pub fn authority() -> Option<Arc<CaAuthority>> {
    static CA: OnceLock<Option<Arc<CaAuthority>>> = OnceLock::new();
    CA.get_or_init(|| match load_or_create_ca() {
        Ok(ca) => Some(Arc::new(ca)),
        Err(e) => {
            error!("Failed to initialize TLS CA: {e}");
            None
        }
    })
    .clone()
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

pub fn remove_ca_from_store() -> bool {
    let _ = std::process::Command::new("certutil").args(["-delstore", "Root", CA_CN]).output();
    // -delstore succeeds even when nothing matched, so check what is left.
    match std::process::Command::new("certutil").args(["-store", "Root", CA_CN]).output() {
        Ok(o) => !String::from_utf8_lossy(&o.stdout).contains(CA_CN),
        Err(_) => false,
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

// Two providers are compiled in (reqwest brings its own), so rustls panics unless one is named.
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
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

    let config = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key)?;

    Ok(Arc::new(config))
}

pub async fn run_tls_block_page(
    shared: Arc<SharedConfig>,
    pause: Arc<PauseManager>,
    blocked_cache: Arc<BlockedDomainCache>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let Some(ca) = authority() else { return };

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
                        let pm = pause.clone();
                        let cfg = shared.current();
                        tokio::spawn(async move {
                            if let Err(e) = handle_tls_connection(stream, &ca, &cfg, &pm, &bc).await {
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

async fn handle_tls_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    ca: &CaAuthority,
    config: &FilterConfig,
    pause: &PauseManager,
    blocked_cache: &BlockedDomainCache,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let handshake = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
    )
    .await??;
    let domain = handshake.client_hello().server_name().unwrap_or("blocked.local").to_string();

    let tls_config = ca.server_config(&domain)?;

    let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake.into_stream(tls_config)).await??;
    super::server::serve(tls_stream, config, pause, blocked_cache).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FilterCategory;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn trusted_client_gets_the_block_page_over_https() {
        let ca = CaAuthority::generate().unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca.cert_der.clone())).unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots).with_no_client_auth();
        // Pads the ClientHello past 1 KB, like current Chrome and Edge.
        client_config.alpn_protocols = (0..12).map(|i| vec![b'a' + i; 200]).collect();
        client_config.alpn_protocols.push(b"http/1.1".to_vec());

        let cache = BlockedDomainCache::new();
        cache.record("bet.example", FilterCategory::Gambling);
        let config = FilterConfig::safe_defaults();
        let pause = PauseManager::new();
        let (client, server) = tokio::io::duplex(64 * 1024);

        let talk = async {
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let mut tls = connector.connect("bet.example".try_into().unwrap(), client).await.unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: bet.example\r\n\r\n").await.unwrap();
            let mut reply = String::new();
            tls.read_to_string(&mut reply).await.unwrap();
            reply
        };
        let (served, reply) = tokio::join!(handle_tls_connection(server, &ca, &config, &pause, &cache), talk);
        served.unwrap();
        assert!(reply.contains("var category = 'Gambling'"));
    }
}
