//! Collects the public category lists into a folder, ready for `release-sign lists`.
//! Usage: cargo run --release -p content-filter-agent --example build_lists <folder>

use std::path::Path;

use content_filter_agent::config::FilterCategory::*;
use content_filter_agent::dns::blocklist::{category_filename, download_public_blocklists, has_public_list, wrongly_blocked};
use content_filter_agent::inspect::{BANKS, BANKS_URL};

/// A source that failed or was emptied must not reach PCs as a short list.
const FEWEST: usize = 200;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let folder = std::env::args().nth(1).ok_or("usage: build_lists <new folder>")?;
    let folder = Path::new(&folder);
    std::fs::create_dir(folder)?;
    let ours = Path::new(env!("CARGO_MANIFEST_DIR")).join("../blocklists");
    for file in std::fs::read_dir(ours)? {
        let file = file?;
        std::fs::copy(file.path(), folder.join(file.file_name()))?;
    }
    let categories = [
        Adult, Gambling, Malware, SocialMedia, Videos, Music, Gaming, Drugs, Violence, Proxy, Dating, Chat, Weapons, AlcoholTobacco,
        RemoteControl, Piracy, Ai, Comics, Astrology, Gossip, Sports, Forums, Webmail, FileSharing, Crypto, Money, Jobs, Travel, Food,
        Shopping, News, Health, Education, Religion, ShortLinks, Ads,
    ];
    download_public_blocklists(folder, &categories).await;
    let banks = reqwest::get(BANKS_URL).await?.error_for_status()?.text().await?;
    std::fs::write(folder.join(BANKS), banks)?;

    for (name, category) in categories.iter().map(|c| (category_filename(*c), Some(*c))).chain([(BANKS, None)]) {
        let count = std::fs::read_to_string(folder.join(name))?.lines().count();
        println!("{name}: {count} sites");
        let fewest = match category {
            // Our own short lists cannot fail to download.
            Some(c) if !has_public_list(c) => 1,
            Some(RemoteControl) => 100,
            _ => FEWEST,
        };
        if count < fewest {
            return Err(format!("{name} is too short, do not publish these lists").into());
        }
        let wrong = category.map_or(Ok(Vec::new()), |c| wrongly_blocked(c, &folder.join(name)))?;
        if !wrong.is_empty() {
            return Err(format!("{name} blocks {}, do not publish these lists", wrong.join(", ")).into());
        }
        let _ = std::fs::remove_file(folder.join(name).with_extension("downloaded"));
    }
    Ok(())
}
