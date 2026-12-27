pub mod monitor;
mod allowed;
pub mod online;
pub mod identity;

pub use monitor::{running_programs, ProcessMonitor};

use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

use crate::config::FilterConfig;
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

pub async fn run(shared: Arc<SharedConfig>, pause: Arc<PauseManager>, shutdown_rx: &mut watch::Receiver<bool>) {
    let mut config_rx = shared.subscribe();
    let mut pause_changed = pause.subscribe();
    loop {
        let mut config = FilterConfig::clone(&config_rx.borrow_and_update());
        // A pause that opened the internet but closed the browser would be of no use.
        config.full_block &= !pause.is_paused().await;
        info!("Process monitor watching for {} blocked apps", config.blocked_apps.len());
        // A new monitor looks at every running program again, so a newly blocked one is closed too.
        let monitor = ProcessMonitor::new(&config);
        tokio::select! {
            _ = monitor.run(shutdown_rx) => return,
            _ = config_rx.changed() => {}
            _ = pause_changed.changed() => {}
        }
    }
}
