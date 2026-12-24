//! Problem reports written on this PC. Personal details are taken out before anything is saved or sent.
//!
//! shortcut: a name nobody introduces and no Windows account uses is not recognised, because that needs a
//! language model. The page asks people not to write names and shows them what was sent.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use windows::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetUserEnum, FILTER_NORMAL_ACCOUNT, USER_INFO_10};

const KINDS: [&str; 3] = ["should_open", "should_block", "other"];
const MAX_MESSAGE: usize = 1000;
/// Account names that are ordinary words, so taking them out would only spoil the report.
const NOT_NAMES: [&str; 14] = [
    "administrator", "admin", "guest", "defaultaccount", "wdagutilityaccount", "user", "owner", "public", "default",
    "all users", "default user", "all", "users", "computer",
];

#[derive(Debug, Default, Clone, Serialize)]
pub struct Report {
    pub id: String,
    pub created_at: String,
    pub kind: String,
    /// The site it is about, or empty.
    pub domain: String,
    pub message: String,
    pub version: String,
}

#[derive(Deserialize)]
pub struct Written {
    kind: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    message: String,
}

/// None when there is nothing to report.
pub fn from_written(written: Written, names: &[String]) -> Option<Report> {
    let domain = site_name(&written.domain);
    let text: String = written.message.trim().chars().take(MAX_MESSAGE).collect();
    let message = remove_personal_details(&text, names);
    if !KINDS.contains(&written.kind.as_str()) || (domain.is_empty() && message.is_empty()) {
        return None;
    }
    let mut id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);
    Some(Report {
        id: hex::encode(id),
        created_at: chrono::Utc::now().to_rfc3339(),
        kind: written.kind,
        domain,
        message,
        version: filter_release::VERSION.to_string(),
    })
}

/// Only the name of the site: the rest of an address can say who someone is.
pub(crate) fn site_name(input: &str) -> String {
    let input = input.trim().to_lowercase();
    let input = input.split_once("://").map_or(input.as_str(), |(_, rest)| rest);
    let host = input.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default().split(':').next().unwrap_or_default();
    let is_site = host.len() <= 253
        && host.contains('.')
        && host.chars().any(|c| c.is_alphabetic())
        && host.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if is_site { host.to_string() } else { String::new() }
}

fn patterns() -> &'static [(Regex, &'static str)] {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            (r"[\w.+%-]+@[\w-]+(?:\.[\w-]+)+", "[email]"),
            // The site stays, what follows it does not.
            (r"(?i)\bhttps?://(?:[^/\s@]*@)?([^/\s:?#]+)\S*", "$1"),
            (r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?[/?#]\S*", "$1"),
            // To the end of the line, because folder names can hold spaces.
            (r#"(?i)(?:\b[a-z]:[\\/]|\\\\)[^\r\n"<>|*]*"#, "[file]"),
            (r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "[address]"),
            (r"(?i)\b(?:[0-9a-f]{1,4}[:-]){5,7}[0-9a-f]{1,4}\b|(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}", "[address]"),
            (
                r"(?i)\b\d{1,6}[a-z]?\s+(?:[\p{L}\d.'’-]+\s+){1,4}(?:street|st|avenue|ave|road|rd|lane|ln|drive|dr|court|ct|boulevard|blvd|place|pl|terrace|parkway|pkwy|highway|hwy|circle|cir|square|sq|way)\b\.?(?:,?\s*(?:apt|apartment|unit|suite|ste)\b\.?\s*\w+|,?\s*#\s*\w+)?",
                "[address]",
            ),
            (r"\b[A-Z]{2}\s+\d{5}(?:-\d{4})?\b", "[address]"),
            (r"(?i)\bp\.?\s?o\.?\s+box\s+\d+", "[address]"),
            // Phone, card and identity numbers.
            (r"\+?\(?\d(?:[\s().-]*\d){6,}", "[number]"),
            (r"(?i)\b(my name is|my name's|name:|call me)\s+[\p{L}'’-]+(?:(\s+(?:and|i|but|it|this|the|please|so|we|my)\b)|(?-i:(?:\s+\p{Lu}[\p{L}'’-]+)+)|\s+[\p{L}'’-]+)?", "$1 [name]$2"),
            (
                r"\b((?i:i am|i'm|i’m|regards|sincerely|signed|mr|mrs|ms|miss|dr|rabbi|teacher|son|daughter|brother|sister|wife|husband|friend)[.,:]?)\s+\p{Lu}[\p{L}'’-]+(?:\s+\p{Lu}[\p{L}'’-]+)*",
                "$1 [name]",
            ),
        ]
        .map(|(pattern, with)| (Regex::new(pattern).expect("fixed pattern"), with))
        .into()
    })
}

fn remove_personal_details(text: &str, names: &[String]) -> String {
    let mut text = text.to_string();
    for (pattern, with) in patterns() {
        text = pattern.replace_all(&text, *with).into_owned();
    }
    for name in names {
        if let Ok(pattern) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(name))) {
            text = pattern.replace_all(&text, "[name]").into_owned();
        }
    }
    text
}

/// Names of the people with an account on this PC, and of the PC, longest first.
pub fn known_names() -> Vec<String> {
    let mut whole = accounts();
    whole.extend(std::env::var("COMPUTERNAME"));
    let homes = std::fs::read_dir(r"C:\Users").into_iter().flatten().flatten();
    whole.extend(homes.map(|home| home.file_name().to_string_lossy().into_owned()));
    name_words(&whole)
}

fn name_words(whole: &[String]) -> Vec<String> {
    let mut names = BTreeSet::new();
    for name in whole {
        names.insert(name.trim().to_lowercase());
        names.extend(name.split(|c: char| !c.is_alphanumeric()).map(str::to_lowercase));
    }
    let mut names: Vec<String> =
        names.into_iter().filter(|n| n.chars().count() > 2 && !NOT_NAMES.contains(&n.as_str())).collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    names
}

/// Account names and full names from Windows.
fn accounts() -> Vec<String> {
    let mut found = Vec::new();
    unsafe {
        let mut buffer = std::ptr::null_mut();
        let (mut read, mut total) = (0, 0);
        NetUserEnum(None, 10, FILTER_NORMAL_ACCOUNT, &mut buffer, u32::MAX, &mut read, &mut total, None);
        if !buffer.is_null() {
            for user in std::slice::from_raw_parts(buffer as *const USER_INFO_10, read as usize) {
                let texts = [user.usri10_name, user.usri10_full_name];
                found.extend(texts.iter().filter(|t| !t.is_null()).filter_map(|t| t.to_string().ok()));
            }
            let _ = NetApiBufferFree(Some(buffer.cast()));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(text: &str) -> String {
        remove_personal_details(text, &name_words(&["Avery Lane".into(), "ave".into(), "CASEY-LAPTOP".into(), "User".into()]))
    }

    #[test]
    fn personal_details_are_taken_out() {
        for (written, kept) in [
            ("Write to avery.lane+x@example.test please", "Write to [email] please"),
            ("Call (555) 010-0199 or +1 555 010 0199.", "Call [number] or [number]."),
            ("I live at 12 North Example Street, Apt 4 near school", "I live at [address] near school"),
            ("Send to 9 Oak Ln., Springfield, OH 12345", "Send to [address], Springfield, [address]"),
            ("My address is 192.168.1.20 and fe80::1ff:fe23:4567:890a", "My address is [address] and [address]"),
            ("Card AA-BB-CC-DD-EE-FF", "Card [address]"),
            ("https://shop.example/orders?name=Blake is blocked", "shop.example is blocked"),
            ("school.example/students/blake does not open", "school.example does not open"),
            (r"It is in C:\Users\Blake Rivera\Desktop", "It is in [file]"),
            ("My name is blake Rivera and it broke", "My name is [name] and it broke"),
            ("I'm Blake. My son Casey Morgan needs it", "I'm [name]. My son [name] needs it"),
            ("my name is blake rivera", "my name is [name]"),
            ("school.example:8080/students/blake", "school.example"),
            ("AVERY cannot open it on casey-laptop", "[name] cannot open it on [name]"),
        ] {
            assert_eq!(clean(written), kept);
        }
    }

    #[test]
    fn ordinary_words_stay() {
        for text in [
            "The user cannot open example.com since 10:30, error 404",
            "Google Classroom and YouTube do not open. I am sure it worked on Monday, 3 times.",
            "average speed is fine, version 0.5.0",
        ] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn a_report_needs_a_kind_and_something_to_say() {
        let written = |kind: &str, domain: &str, message: &str| Written { kind: kind.into(), domain: domain.into(), message: message.into() };
        let report = from_written(written("should_open", "https://blake@News.Example:443/a?b=c", ""), &[]).unwrap();
        assert_eq!((report.domain.as_str(), report.id.len()), ("news.example", 32));
        assert!(from_written(written("other", "", "  "), &[]).is_none());
        assert!(from_written(written("unknown", "", "text"), &[]).is_none());
        assert_eq!(from_written(written("other", "10.0.0.5", "It is slow"), &[]).unwrap().domain, "");
        assert_eq!(from_written(written("other", "", &"é".repeat(5000)), &[]).unwrap().message.chars().count(), MAX_MESSAGE);
    }

    #[test]
    fn windows_tells_who_uses_this_pc() {
        assert!(!accounts().is_empty());
    }
}
