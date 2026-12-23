pub mod engine;
pub mod gate;
pub mod rules;
pub mod manager;

pub use engine::WfpEngine;
pub use rules::{WfpRule, WfpAction, WfpProtocol, default_rules};

use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

use crate::config::FilterConfig;

pub async fn run(_config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("WFP engine starting");

    manager::run(shutdown_rx).await;
    info!("WFP engine stopped");
}
