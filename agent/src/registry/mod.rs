pub mod changes;
pub mod guard;

pub use guard::RegistryGuard;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

use crate::config::FilterConfig;

/// Policy keys of the browsers we manage, under HKLM.
pub(crate) const CHROMIUM: [&str; 5] = [
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\Microsoft\Edge",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
    r"SOFTWARE\Policies\Vivaldi",
    r"SOFTWARE\Policies\Opera Software\Opera",
];
pub(crate) const FIREFOX: [&str; 2] = [r"SOFTWARE\Policies\Mozilla\Firefox", r"SOFTWARE\Policies\Zen\Zen"];

pub async fn run(_config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("Registry guard starting");
    let guard = match RegistryGuard::capture_baseline() {
        Ok(g) => g,
        Err(e) => {
            error!("Failed to capture registry baseline: {e}");
            return;
        }
    };

    guard.run(shutdown_rx).await;
    info!("Registry guard stopped");
}
