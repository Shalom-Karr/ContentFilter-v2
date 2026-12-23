pub mod guard;

pub use guard::RegistryGuard;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

use crate::config::FilterConfig;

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
