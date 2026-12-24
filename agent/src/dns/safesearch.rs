//! The search engines' own switch: answering with these addresses turns SafeSearch on for everyone.

/// The address to answer with instead, if this is a search site that has a safe version.
pub fn safe_host(domain: &str) -> Option<&'static str> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    match domain.as_str() {
        "bing.com" | "www.bing.com" => return Some("strict.bing.com"),
        "duckduckgo.com" | "www.duckduckgo.com" | "start.duckduckgo.com" => return Some("safe.duckduckgo.com"),
        "www.youtube.com" | "m.youtube.com" | "youtubei.googleapis.com" | "youtube.googleapis.com"
        | "www.youtube-nocookie.com" => return Some("restrictmoderate.youtube.com"),
        // Only this name: Brave's pictures and scripts come from names under it.
        "search.brave.com" => return Some("forcesafe.search.brave.com"),
        "startpage.com" | "www.startpage.com" => return Some("safe.startpage.com"),
        "ya.ru" | "www.ya.ru" => return Some("familysearch.yandex.ru"),
        _ => {}
    }
    let (engine, ending) = domain.strip_prefix("www.").unwrap_or(&domain).split_once('.')?;
    let safe = match engine {
        "google" => "forcesafesearch.google.com",
        "yandex" => "familysearch.yandex.ru",
        _ => return None,
    };
    let country = ending.strip_prefix("com.").or_else(|| ending.strip_prefix("co.")).unwrap_or(ending);
    let is_search = ending == "com" || ending == "cat" || (country.len() == 2 && !country.contains('.'));
    is_search.then_some(safe)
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

    #[test]
    fn brave_startpage_and_yandex_have_their_safe_address() {
        for yandex in ["yandex.ru", "www.yandex.com", "yandex.kz", "yandex.com.tr", "yandex.co.il", "ya.ru", "WWW.YA.RU."] {
            assert_eq!(safe_host(yandex), Some("familysearch.yandex.ru"), "{yandex}");
        }
        assert_eq!(safe_host("search.brave.com"), Some("forcesafe.search.brave.com"));
        for startpage in ["startpage.com", "www.startpage.com"] {
            assert_eq!(safe_host(startpage), Some("safe.startpage.com"));
        }
        for other in [
            "brave.com", "imgs.search.brave.com", "cdn.search.brave.com", "forcesafe.search.brave.com", "safe.search.brave.com",
            "safe.startpage.com", "mail.yandex.ru", "familysearch.yandex.ru", "yandex.net", "yandex.cloud", "yandex.com.evil.example",
        ] {
            assert_eq!(safe_host(other), None, "{other}");
        }
    }
}
