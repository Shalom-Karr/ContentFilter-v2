use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use tracing::{error, info, warn};

pub struct IntegrityBaseline {
    path: PathBuf,
    baseline_hash: Option<[u8; 32]>,
}

impl IntegrityBaseline {
    pub fn new(path: &str) -> Self {
        let path = PathBuf::from(path);
        let baseline_hash = match hash_file(&path) {
            Ok(h) => {
                info!("Binary integrity baseline: {} = {}", path.display(), hex::encode(h));
                Some(h)
            }
            Err(e) => {
                warn!("Could not hash {}: {e} (will retry later)", path.display());
                None
            }
        };

        Self {
            path,
            baseline_hash,
        }
    }

    pub fn verify(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let current = match hash_file(&self.path) {
            Ok(h) => h,
            Err(e) => {
                error!("Cannot read {}: {e}", self.path.display());
                return Err(e);
            }
        };

        match self.baseline_hash {
            Some(baseline) if current != baseline => {
                error!(
                    "CRITICAL: FilterAgent binary modified! expected={} actual={}",
                    hex::encode(baseline),
                    hex::encode(current)
                );
            }
            None => {
                info!("Captured deferred baseline: {}", hex::encode(current));
                self.baseline_hash = Some(current);
            }
            _ => {}
        }

        Ok(())
    }
}

fn hash_file(path: &PathBuf) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let data = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(hasher.finalize().into())
}
