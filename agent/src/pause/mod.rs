pub mod pin;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::{Notify, RwLock};
use tracing::info;

use crate::config::PauseState;

pub struct PauseManager {
    state: Arc<RwLock<PauseState>>,
    changed: Notify,
}

impl PauseManager {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(PauseState {
                active: false,
                expires_at: None,
            })),
            changed: Notify::new(),
        }
    }

    pub async fn is_paused(&self) -> bool {
        let state = self.state.read().await;
        if !state.active {
            return false;
        }
        match state.expires_at {
            Some(exp) => Utc::now() < exp,
            None => false,
        }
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
        self.changed.notify_one();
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
        self.changed.notify_one();
        info!("Pause ended");
        if let Some(l) = crate::logging::logger() {
            l.log_service_event("resume", "Filtering resumed");
        }
    }

    /// Resolves when a pause starts or ends.
    pub async fn changed(&self) {
        self.changed.notified().await;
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
                state.active && state.expires_at.map_or(false, |exp| Utc::now() >= exp)
            };
            if should_cancel {
                self.cancel_pause().await;
            }
        }
    }
}
