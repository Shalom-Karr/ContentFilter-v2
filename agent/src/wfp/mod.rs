pub mod engine;
pub mod gate;
pub mod rules;
pub mod manager;
pub mod programs;

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use tokio::sync::watch;
use tracing::info;

use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

static STATE: AtomicU8 = AtomicU8::new(0);

fn set_unprotected(open: bool) {
    STATE.store(if open { 2 } else { 1 }, Ordering::Relaxed);
}

fn report_change(what: &str) {
    if let Some(logger) = crate::logging::logger() {
        logger.log_bypass_attempt("firewall_changed", what, true);
    }
}

/// Whether watch-only mode has the firewall open, for the dashboard. None until that is known.
pub fn unprotected() -> Option<bool> {
    match STATE.load(Ordering::Relaxed) {
        0 => None,
        state => Some(state == 2),
    }
}

pub async fn run(shared: Arc<SharedConfig>, pause: Arc<PauseManager>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("WFP engine starting");

    // On its own, because reading a signature takes a while.
    let programs = tokio::spawn(programs::run(shared.clone(), shutdown_rx.clone()));
    manager::run(&shared, &pause, shutdown_rx).await;
    let _ = programs.await;
    info!("WFP engine stopped");
}
