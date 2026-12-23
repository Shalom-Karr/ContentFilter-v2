use sha2::{Digest, Sha256};
use std::fs;
use tracing::{info, warn};

const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";

pub struct HostsBaseline {
    hash: [u8; 32],
    content: Vec<u8>,
}

impl HostsBaseline {
    pub fn capture() -> Self {
        let content = fs::read(HOSTS_PATH).unwrap_or_default();
        Self { hash: sha256(&content), content }
    }

    pub fn enforce(&self) -> std::io::Result<()> {
        if sha256(&fs::read(HOSTS_PATH).unwrap_or_default()) != self.hash {
            warn!("Hosts file tampered, restoring baseline");
            fs::write(HOSTS_PATH, &self.content)?;
            info!("Hosts file restored");
        }
        Ok(())
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
