pub mod pin;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{watch, RwLock};
use tracing::info;

use crate::config::PauseState;

#[derive(Default)]
pub struct PauseManager {
    state: Arc<RwLock<PauseState>>,
    changed: watch::Sender<()>,
}

impl PauseManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn is_paused(&self) -> bool {
        self.paused_until().await.is_some()
    }

    /// When the pause that is on now ends, whoever started it.
    pub async fn paused_until(&self) -> Option<DateTime<Utc>> {
        let state = self.state.read().await;
        state.expires_at.filter(|&expires| state.active && Utc::now() < expires)
    }

    pub async fn activate_pause(&self, duration_minutes: u32) -> Result<(), String> {
        if duration_minutes == 0 {
            return Err("Duration must be > 0".into());
        }
        self.pause_until(Utc::now() + chrono::Duration::minutes(duration_minutes as i64)).await;
        Ok(())
    }

    pub async fn pause_until(&self, expires: DateTime<Utc>) {
        let mut state = self.state.write().await;
        state.active = true;
        state.expires_at = Some(expires);
        self.changed.send_replace(());
        info!(expires = %expires, "Pause activated");
        if let Some(l) = crate::logging::logger() {
            l.log_service_event("pause", &format!("Paused until {}", expires.to_rfc3339()));
        }
    }

    pub async fn cancel_pause(&self) {
        let mut state = self.state.write().await;
        if !state.active {
            return;
        }
        state.active = false;
        state.expires_at = None;
        self.changed.send_replace(());
        info!("Pause ended");
        if let Some(l) = crate::logging::logger() {
            l.log_service_event("resume", "Filtering resumed");
        }
    }

    /// Hears when a pause starts or ends.
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub async fn remaining_seconds(&self) -> u64 {
        let state = self.state.read().await;
        if !state.active {
            return 0;
        }
        match state.expires_at {
            Some(exp) => {
                let remaining = exp - Utc::now();
                remaining.num_seconds().max(0) as u64
            }
            None => 0,
        }
    }

    pub async fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.state.read().await.expires_at
    }

    pub async fn run_expiry_watcher(&self) {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            let should_cancel = {
                let state = self.state.read().await;
                state.active && state.expires_at.is_some_and(|exp| Utc::now() >= exp)
            };
            if should_cancel {
                self.cancel_pause().await;
            }
        }
    }
}
