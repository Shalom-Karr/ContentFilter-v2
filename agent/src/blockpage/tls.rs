use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Datelike;
use rcgen::{CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType, SerialNumber};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::LazyConfigAcceptor;
use tracing::{debug, error, info, warn};

use super::ca_store::{validity, CaStore};
use crate::config::FilterConfig;
use crate::dns::BlockedDomainCache;
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

const DATA_DIR: &str = r"C:\ProgramData\ContentFilter";
const KEY_FILE: &str = "ca-key.dat";
/// From versions before 0.5.0, not encrypted.
const OLD_KEY_FILE: &str = "ca.key";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const CA_CN: &str = "ShalomKarr Filter CA";
/// Certificates are good from the start of this year. A PC whose clock is behind must not make one that
/// has run out by the time the clock is right.
const FIRST_YEAR: i32 = 2026;
const YEARS: i32 = 10;
/// Made again with the same key when less than this is left, checked at every start.
const RENEW_BEFORE: chrono::Duration = chrono::Duration::days(365);

pub struct CaAuthority {
    cert: rcgen::Certificate,
    cert_der: Vec<u8>,
    key_pair: KeyPair,
}

fn set_validity(params: &mut CertificateParams) {
    params.not_before = rcgen::date_time_ymd(FIRST_YEAR, 1, 1);
    params.not_after = rcgen::date_time_ymd(chrono::Utc::now().year().max(FIRST_YEAR) + YEARS, 1, 1);
}

/// It may only sign certificates of websites, so its key is no use for signing programs or further
/// authorities. Not limited to certain sites: it signs the block page of any blocked site, and every
/// page that is checked.
fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    // Firefox refuses two different certificates with the same maker and number.
    let mut serial: [u8; 16] = rand::random();
    serial[0] = serial[0] & 0x3F | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    set_validity(&mut params);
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

    fn save_key(&self, path: &Path) -> std::io::Result<()> {
        crate::secret::write(path, self.key_pair.serialize_pem().as_bytes())
    }

    /// Whether this is a certificate for our key that will last. Those made before 0.5.0 start in 1975.
    fn can_keep(&self, der: &[u8]) -> bool {
        let first = chrono::NaiveDate::from_ymd_opt(FIRST_YEAR, 1, 1).unwrap_or_default().and_time(Default::default()).and_utc();
        let until = chrono::Utc::now() + RENEW_BEFORE;
        let key = self.key_pair.public_key_raw();
        der.windows(key.len()).any(|part| part == key)
            && validity(der).is_some_and(|(from, to)| from >= first.timestamp() && to > until.timestamp())
    }
}

fn load_or_create_ca(dir: &Path) -> Result<CaAuthority, Box<dyn std::error::Error>> {
    let (cert_path, key_path, old_key_path) = (dir.join("ca.crt"), dir.join(KEY_FILE), dir.join(OLD_KEY_FILE));
    let mut ca = if old_key_path.exists() {
        // First, because after an undone update the previous version may have made a new one.
        let ca = CaAuthority::from_key(KeyPair::from_pem(&std::fs::read_to_string(old_key_path)?)?)?;
        if let Err(e) = ca.save_key(&key_path) {
            warn!("Using the old key file, the new one failed: {e}");
        }
        ca
    } else if key_path.exists() {
        CaAuthority::from_key(KeyPair::from_pem(std::str::from_utf8(&crate::secret::read(&key_path)?)?)?)?
    } else {
        info!("Generating new CA certificate");
        let ca = CaAuthority::generate()?;
        ca.save_key(&key_path)?;
        ca
    };
    match CertificateDer::from_pem_file(&cert_path) {
        Ok(stored) if ca.can_keep(&stored) => ca.cert_der = stored.to_vec(),
        // With the same key, browsers accept our pages by the old and by the new certificate.
        _ => {
            info!("Saving a new CA certificate");
            if let Err(e) = std::fs::write(&cert_path, ca.cert.pem()) {
                warn!("Could not save the CA certificate: {e}");
            }
        }
    }
    Ok(ca)
}

/// Call once this version will not be replaced by the previous one, which can only read the old file.
pub fn remove_old_key() {
    remove_old_key_in(Path::new(DATA_DIR));
}

fn remove_old_key_in(dir: &Path) {
    let old = dir.join(OLD_KEY_FILE);
    if old.exists() && crate::secret::read(&dir.join(KEY_FILE)).is_ok() {
        if let Err(e) = std::fs::remove_file(old) {
            warn!("Could not remove the old key file: {e}");
        }
    }
}

/// This PC's own authority. The block page and the inspection proxy share it.
pub fn authority() -> Option<Arc<CaAuthority>> {
    static CA: OnceLock<Option<Arc<CaAuthority>>> = OnceLock::new();
    CA.get_or_init(|| match load_or_create_ca(Path::new(DATA_DIR)) {
        Ok(ca) => {
            if let Err(e) = CaStore::trusted_roots().and_then(|store| store.install(&ca.cert_der)) {
                warn!("Windows does not trust the CA certificate: {e}");
            }
            Some(Arc::new(ca))
        }
        Err(e) => {
            error!("Failed to initialize TLS CA: {e}");
            None
        }
    })
    .clone()
}

/// Returns true if none of our certificates are left.
pub fn remove_ca_from_store() -> bool {
    CaStore::trusted_roots().and_then(|store| store.remove_ours()).is_ok()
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
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    set_validity(&mut params);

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

    /// Opens a blocked site in a client that trusts only this certificate.
    async fn block_page(ca: &CaAuthority, trusted: &[u8]) -> std::io::Result<String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(trusted.to_vec())).unwrap();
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
            let mut tls = connector.connect("bet.example".try_into().unwrap(), client).await?;
            tls.write_all(b"GET / HTTP/1.1\r\nHost: bet.example\r\n\r\n").await?;
            let mut reply = String::new();
            tls.read_to_string(&mut reply).await?;
            Ok(reply)
        };
        tokio::join!(handle_tls_connection(server, ca, &config, &pause, &cache), talk).1
    }

    #[tokio::test]
    async fn trusted_client_gets_the_block_page_over_https() {
        let ca = CaAuthority::generate().unwrap();
        assert!(block_page(&ca, &ca.cert_der).await.unwrap().contains("var category = 'Gambling'"));
        let stranger = CaAuthority::generate().unwrap();
        assert!(block_page(&ca, &stranger.cert_der).await.is_err());
    }

    #[test]
    fn certificates_have_an_explicit_period() {
        let ca = CaAuthority::generate().unwrap();
        let (site, _) = generate_domain_cert(&ca, "bet.example").unwrap();
        let year = 365 * 24 * 60 * 60;
        for der in [&ca.cert_der, &site] {
            let (from, to) = validity(der).unwrap();
            assert!(from >= 56 * year);
            let left = to - chrono::Utc::now().timestamp();
            assert!((9 * year..=10 * year + year / 100).contains(&left), "{left}");
        }
    }

    #[tokio::test]
    async fn a_certificate_from_an_older_version_is_renewed_with_its_key() {
        let dir = std::env::temp_dir().join(format!("ca-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // As 0.4.0 made them: valid from 1975 to 4096.
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name = ca_params().distinguished_name;
        let old = params.self_signed(&key).unwrap();
        std::fs::write(dir.join("ca.crt"), old.pem()).unwrap();
        std::fs::write(dir.join(OLD_KEY_FILE), key.serialize_pem()).unwrap();

        let ca = load_or_create_ca(&dir).unwrap();
        assert_ne!(ca.cert_der, old.der().to_vec());
        for trusted in [old.der().to_vec(), ca.cert_der.clone()] {
            assert!(block_page(&ca, &trusted).await.is_ok());
        }
        assert!(dir.join(OLD_KEY_FILE).exists(), "the previous version needs it if the update is undone");
        remove_old_key_in(&dir);
        assert!(!dir.join(OLD_KEY_FILE).exists());
        assert!(!String::from_utf8_lossy(&std::fs::read(dir.join(KEY_FILE)).unwrap()).contains("PRIVATE KEY"));
        assert_eq!(load_or_create_ca(&dir).unwrap().cert_der, ca.cert_der, "kept from then on");

        // A certificate that is cut short, or belongs to another key, is not used.
        for bad in ["-----BEGIN".to_string(), CaAuthority::generate().unwrap().cert.pem()] {
            std::fs::write(dir.join("ca.crt"), bad).unwrap();
            let again = load_or_create_ca(&dir).unwrap();
            assert!(block_page(&again, &ca.cert_der).await.is_ok() && again.can_keep(&again.cert_der));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
