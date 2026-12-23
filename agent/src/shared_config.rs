use std::sync::Arc;

use tokio::sync::watch;
use tracing::info;

use crate::config::FilterConfig;

pub struct SharedConfig {
    tx: watch::Sender<Arc<FilterConfig>>,
    rx: watch::Receiver<Arc<FilterConfig>>,
}

impl SharedConfig {
    pub fn new(initial: FilterConfig) -> Self {
        let initial = Arc::new(initial);
        let (tx, rx) = watch::channel(initial);
        Self { tx, rx }
    }

    pub fn current(&self) -> Arc<FilterConfig> {
        self.rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<FilterConfig>> {
        self.rx.clone()
    }

    pub fn update(&self, new_config: FilterConfig) {
        info!("Config updated, broadcasting to subsystems");
        let _ = self.tx.send(Arc::new(new_config));
    }
}
