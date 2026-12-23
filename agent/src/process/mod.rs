pub mod monitor;
pub mod hasher;
pub mod identity;

pub use monitor::{running_programs, ProcessMonitor};
pub use hasher::FileHasher;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

use crate::shared_config::SharedConfig;

pub async fn run(shared: Arc<SharedConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    let mut config_rx = shared.subscribe();
    loop {
        let config = config_rx.borrow_and_update().clone();
        info!("Process monitor watching for {} blocked apps", config.blocked_apps.len());
        // A new monitor looks at every running program again, so a newly blocked one is closed too.
        let monitor = ProcessMonitor::new(&config);
        tokio::select! {
            _ = monitor.run(shutdown_rx) => return,
            _ = config_rx.changed() => {}
        }
    }
}
