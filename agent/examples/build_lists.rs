//! Collects the public category lists into a folder, ready for `release-sign lists`.
//! Usage: cargo run --release -p content-filter-agent --example build_lists <folder>

use std::path::Path;

use content_filter_agent::config::FilterCategory::*;
use content_filter_agent::dns::blocklist::{category_filename, download_public_blocklists, wrongly_blocked};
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
    let categories = [Adult, Gambling, Malware, SocialMedia, Streaming, Gaming, Drugs, Violence, Proxy, Dating, Chat];
    download_public_blocklists(folder, &categories).await;
    let banks = reqwest::get(BANKS_URL).await?.error_for_status()?.text().await?;
    std::fs::write(folder.join(BANKS), banks)?;

    for name in categories.iter().map(|c| category_filename(*c)).chain([BANKS]) {
        let count = std::fs::read_to_string(folder.join(name))?.lines().count();
        println!("{name}: {count} sites");
        if count < FEWEST {
            return Err(format!("{name} is too short, do not publish these lists").into());
        }
        let wrong = if name == BANKS { Vec::new() } else { wrongly_blocked(&folder.join(name))? };
        if !wrong.is_empty() {
            return Err(format!("{name} blocks {}, do not publish these lists", wrong.join(", ")).into());
        }
        let _ = std::fs::remove_file(folder.join(name).with_extension("downloaded"));
    }
    Ok(())
}
