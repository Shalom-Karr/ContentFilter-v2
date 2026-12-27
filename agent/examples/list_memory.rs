//! How much memory lists need. Loads them as the agent does, in a program of its own.
//! Usage: cargo run --release -p content-filter-agent --example list_memory <folder with lists> [basic]

use std::path::Path;

use content_filter_agent::config::{FilterCategory::*, FilterConfig};
use content_filter_agent::dns::blocklist::BlocklistManager;

fn megabytes() -> f64 {
    let script = format!("(Get-Process -Id {}).PrivateMemorySize64", std::process::id());
    let out = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap() / 1e6
}

fn main() {
    let folder = std::env::args().nth(1).expect("usage: list_memory <folder with lists> [basic]");
    let categories = if std::env::args().nth(2).is_some() {
        FilterConfig::safe_defaults().categories
    } else {
        vec![
            Adult, Gambling, Malware, SocialMedia, Videos, Music, Gaming, Drugs, Violence, Proxy, Dating, Chat, Weapons, AlcoholTobacco,
            RemoteControl, Piracy, Ai, Comics, Astrology, Gossip, Sports, Forums, Webmail, FileSharing, Crypto, Money, Jobs, Travel, Food,
            Shopping, News, Health, Education, Religion, ShortLinks, Ads,
        ]
    };
    let empty = megabytes();
    let lists = BlocklistManager::new();
    lists.load_directory(Path::new(&folder), &categories);
    let loaded = megabytes() - empty;
    // New settings or lists are loaded beside the old ones, which stay in use until then.
    let next = BlocklistManager::new();
    next.load_directory(Path::new(&folder), &categories);
    println!("{} names: {loaded:.0} MB, {:.0} MB while they are loaded anew", lists.domain_count(), megabytes() - empty);
}
