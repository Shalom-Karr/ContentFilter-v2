//! The search engines' own switch: answering with these addresses turns SafeSearch on for everyone.

/// The address to answer with instead, if this is a search site that has a safe version.
pub fn safe_host(domain: &str) -> Option<&'static str> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    match domain.as_str() {
        "bing.com" | "www.bing.com" => return Some("strict.bing.com"),
        "duckduckgo.com" | "www.duckduckgo.com" | "start.duckduckgo.com" => return Some("safe.duckduckgo.com"),
        "www.youtube.com" | "m.youtube.com" | "youtubei.googleapis.com" | "youtube.googleapis.com"
        | "www.youtube-nocookie.com" => return Some("restrictmoderate.youtube.com"),
        _ => {}
    }
    let ending = domain.strip_prefix("www.").unwrap_or(&domain).strip_prefix("google.")?;
    let country = ending.strip_prefix("com.").or_else(|| ending.strip_prefix("co.")).unwrap_or(ending);
    let is_google = ending == "com" || ending == "cat" || (country.len() == 2 && !country.contains('.'));
    is_google.then_some("forcesafesearch.google.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_search_sites_are_redirected() {
        for google in ["www.google.com", "google.com", "WWW.GOOGLE.CO.UK", "www.google.com.au", "www.google.de."] {
            assert_eq!(safe_host(google), Some("forcesafesearch.google.com"), "{google}");
        }
        for other in ["mail.google.com", "google.com.evil.example", "dns.google", "notgoogle.com", "google.evil.com"] {
            assert_eq!(safe_host(other), None, "{other}");
        }
        assert_eq!(safe_host("m.youtube.com"), Some("restrictmoderate.youtube.com"));
    }
}
