pub mod engine;
pub mod rules;
pub mod manager;

pub use engine::WfpEngine;
pub use rules::{WfpRule, WfpAction, WfpProtocol, default_rules};
pub use manager::WfpManager;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::{info, error};

use crate::config::FilterConfig;

pub async fn run(_config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("WFP engine starting");

    let (shutdown_tx, manager_rx) = watch::channel(false);

    let manager_handle = tokio::spawn(async move {
        if let Err(e) = manager::run(manager_rx).await {
            error!(%e, "WFP manager task failed");
        }
    });

    let _ = shutdown_rx.changed().await;
    info!("WFP engine shutting down");
    let _ = shutdown_tx.send(true);
    let _ = manager_handle.await;
}
