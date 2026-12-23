use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::info;

use crate::config::FilterConfig;

pub struct SharedConfig {
    tx: watch::Sender<Arc<FilterConfig>>,
    applied: watch::Sender<String>,
}

impl SharedConfig {
    pub fn new(initial: FilterConfig) -> Self {
        Self {
            tx: watch::Sender::new(Arc::new(initial)),
            applied: watch::Sender::new(String::new()),
        }
    }

    pub fn current(&self) -> Arc<FilterConfig> {
        self.tx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<FilterConfig>> {
        self.tx.subscribe()
    }

    pub fn update(&self, new_config: FilterConfig) {
        info!("Config updated, broadcasting to subsystems");
        self.tx.send_replace(Arc::new(new_config));
    }

    /// Called by the DNS filter once it is answering with this revision.
    pub fn mark_applied(&self, revision: &str) {
        self.applied.send_replace(revision.to_string());
    }

    pub fn applied_revision(&self) -> String {
        self.applied.borrow().clone()
    }

    pub async fn wait_applied(&self, revision: &str, timeout: Duration) -> bool {
        let mut rx = self.applied.subscribe();
        let result = tokio::time::timeout(timeout, rx.wait_for(|r| r == revision)).await;
        matches!(result, Ok(Ok(_)))
    }
}
