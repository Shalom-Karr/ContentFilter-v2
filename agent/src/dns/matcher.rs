/// Normalize a domain: lowercase, strip trailing dot.
pub fn normalize_domain(domain: &str) -> String {
    let d = domain.to_ascii_lowercase();
    d.strip_suffix('.').unwrap_or(&d).to_string()
}

/// Walk up the domain tree and check each level against the predicate.
/// For "sub.example.com", checks: "sub.example.com", "example.com", "com".
pub fn matches_any<F>(domain: &str, mut check: F) -> bool
where
    F: FnMut(&str) -> bool,
{
    let normalized = normalize_domain(domain);
    let mut current = normalized.as_str();
    loop {
        if check(current) {
            return true;
        }
        match current.find('.') {
            Some(pos) => current = &current[pos + 1..],
            None => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_normalize() {
        assert_eq!(normalize_domain("Example.COM."), "example.com");
        assert_eq!(normalize_domain("test"), "test");
    }

    #[test]
    fn test_matches_any() {
        let mut set = HashSet::new();
        set.insert("example.com".to_string());

        assert!(matches_any("sub.example.com", |d| set.contains(d)));
        assert!(matches_any("example.com", |d| set.contains(d)));
        assert!(!matches_any("notexample.com", |d| set.contains(d)));
    }
}
