use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::SystemTime;

use sha2::{Digest, Sha256};

struct CacheEntry {
    hash: String,
    modified: SystemTime,
}

pub struct FileHasher {
    cache: RwLock<HashMap<PathBuf, CacheEntry>>,
}

impl FileHasher {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn sha256(&self, path: &PathBuf) -> Option<String> {
        let metadata = fs::metadata(path).ok()?;
        let modified = metadata.modified().ok()?;

        // Check cache
        if let Ok(cache) = self.cache.read() {
            if let Some(entry) = cache.get(path) {
                if entry.modified == modified {
                    return Some(entry.hash.clone());
                }
            }
        }

        // Compute hash
        let hash = compute_file_hash(path)?;

        // Update cache
        if let Ok(mut cache) = self.cache.write() {
            cache.insert(
                path.clone(),
                CacheEntry {
                    hash: hash.clone(),
                    modified,
                },
            );
        }

        Some(hash)
    }

    pub fn invalidate(&self, path: &PathBuf) {
        if let Ok(mut cache) = self.cache.write() {
            cache.remove(path);
        }
    }
}

pub fn compute_file_hash(path: &PathBuf) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8192];
    loop {
        let n = file.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}
