pub mod monitor;
pub mod hasher;

pub use monitor::ProcessMonitor;
pub use hasher::FileHasher;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

use crate::config::FilterConfig;

pub async fn run(config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("Process monitor starting ({} blocked apps from config)", config.blocked_apps.len());

    let monitor = ProcessMonitor::new();

    // Add config-defined blocked apps
    for app in &config.blocked_apps {
        monitor.add_blocked_exe(app);
    }

    monitor.run(shutdown_rx).await;
    info!("Process monitor stopped");
}
