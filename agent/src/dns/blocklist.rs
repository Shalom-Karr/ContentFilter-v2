use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::path::Path;
use std::sync::RwLock;

use tracing::{info, warn};

use crate::config::FilterCategory;
use crate::dns::matcher;

pub struct BlocklistManager {
    categories: RwLock<HashMap<FilterCategory, HashSet<String>>>,
    whitelist: RwLock<HashSet<String>>,
    blacklist: RwLock<HashSet<String>>,
}

impl BlocklistManager {
    pub fn new() -> Self {
        Self {
            categories: RwLock::new(HashMap::new()),
            whitelist: RwLock::new(HashSet::new()),
            blacklist: RwLock::new(HashSet::new()),
        }
    }

    /// Load all blocklist files from a directory.
    /// Files are matched to categories by filename (e.g. "adult.txt" -> Adult).
    pub fn load_directory(&self, dir: &Path, enabled: &[FilterCategory]) {
        for category in enabled {
            let filename = category_filename(*category);
            let path = dir.join(filename);
            if path.exists() {
                match self.load_file(*category, &path) {
                    Ok(n) => info!(category = ?category, count = n, "Loaded blocklist"),
                    Err(e) => warn!(category = ?category, error = %e, "Failed to load blocklist"),
                }
            }
        }
    }

    /// Load a blocklist file for a category. One domain per line.
    /// Supports formats: bare domain, "0.0.0.0 domain", "127.0.0.1 domain".
    /// Lines starting with '#' and empty lines are skipped.
    pub fn load_file(&self, category: FilterCategory, path: &Path) -> io::Result<usize> {
        let domains = parse_domain_file(path)?;
        let count = domains.len();
        self.categories
            .write()
            .unwrap()
            .entry(category)
            .or_default()
            .extend(domains);
        Ok(count)
    }

    pub fn load_whitelist(&self, path: &Path) -> io::Result<usize> {
        let domains = parse_domain_file(path)?;
        let count = domains.len();
        self.whitelist.write().unwrap().extend(domains);
        Ok(count)
    }

    pub fn load_blacklist(&self, path: &Path) -> io::Result<usize> {
        let domains = parse_domain_file(path)?;
        let count = domains.len();
        self.blacklist.write().unwrap().extend(domains);
        Ok(count)
    }

    pub fn add_whitelist(&self, domain: &str) {
        self.whitelist
            .write()
            .unwrap()
            .insert(matcher::normalize_domain(domain));
    }

    pub fn add_blacklist(&self, domain: &str) {
        self.blacklist
            .write()
            .unwrap()
            .insert(matcher::normalize_domain(domain));
    }

    /// Check whether a domain is blocked.
    /// Returns None if allowed, Some(category) if blocked.
    /// Priority: whitelist (allow) > blacklist (block) > categories.
    pub fn is_blocked(&self, domain: &str) -> Option<FilterCategory> {
        let whitelist = self.whitelist.read().unwrap();
        if matcher::matches_any(domain, |d| whitelist.contains(d)) {
            return None;
        }
        drop(whitelist);

        let blacklist = self.blacklist.read().unwrap();
        if matcher::matches_any(domain, |d| blacklist.contains(d)) {
            return Some(FilterCategory::Malware); // blacklist -> generic block
        }
        drop(blacklist);

        let cats = self.categories.read().unwrap();
        for (&cat, domains) in cats.iter() {
            if matcher::matches_any(domain, |d| domains.contains(d)) {
                return Some(cat);
            }
        }
        None
    }

    /// Replace the entire domain set for a category (hot-reload).
    pub fn replace_category(&self, category: FilterCategory, domains: HashSet<String>) {
        self.categories.write().unwrap().insert(category, domains);
    }

    pub fn domain_count(&self) -> usize {
        self.categories
            .read()
            .unwrap()
            .values()
            .map(|s| s.len())
            .sum()
    }
}

fn category_filename(cat: FilterCategory) -> &'static str {
    match cat {
        FilterCategory::Adult => "adult.txt",
        FilterCategory::Gambling => "gambling.txt",
        FilterCategory::Malware => "malware.txt",
        FilterCategory::SocialMedia => "socialmedia.txt",
        FilterCategory::Streaming => "streaming.txt",
        FilterCategory::Gaming => "gaming.txt",
        FilterCategory::Drugs => "drugs.txt",
        FilterCategory::Violence => "violence.txt",
        FilterCategory::Proxy => "proxy.txt",
    }
}

fn parse_domain_file(path: &Path) -> io::Result<Vec<String>> {
    let file = std::fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    let mut domains = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let domain = extract_domain(line);
        if !domain.is_empty() {
            domains.push(matcher::normalize_domain(domain));
        }
    }
    Ok(domains)
}

fn extract_domain(line: &str) -> &str {
    let line = line.trim();
    let line = line.split('#').next().unwrap_or("").trim();
    if line.is_empty() {
        return "";
    }

    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1") {
        parts[1]
    } else if parts.len() == 1 {
        parts[0]
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_domain() {
        assert_eq!(extract_domain("example.com"), "example.com");
        assert_eq!(extract_domain("0.0.0.0 example.com"), "example.com");
        assert_eq!(extract_domain("127.0.0.1 ads.example.com"), "ads.example.com");
        assert_eq!(extract_domain("  0.0.0.0 example.com  # comment"), "example.com");
        assert_eq!(extract_domain("# comment"), "");
    }

    #[test]
    fn test_whitelist_priority() {
        let mgr = BlocklistManager::new();
        mgr.add_blacklist("example.com");
        mgr.add_whitelist("safe.example.com");

        assert!(mgr.is_blocked("example.com").is_some());
        assert!(mgr.is_blocked("safe.example.com").is_none());
        assert!(mgr.is_blocked("other.example.com").is_some());
    }
}
