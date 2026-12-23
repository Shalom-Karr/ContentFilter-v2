pub mod pin;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::sync::RwLock;
use tracing::info;

use crate::config::PauseState;

pub struct PauseManager {
    state: Arc<RwLock<PauseState>>,
}

impl PauseManager {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(PauseState {
                active: false,
                expires_at: None,
            })),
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
        let expires = Utc::now() + chrono::Duration::minutes(duration_minutes as i64);
        let mut state = self.state.write().await;
        state.active = true;
        state.expires_at = Some(expires);
        info!(duration_minutes, expires = %expires, "Pause activated");
        Ok(())
    }

    pub async fn cancel_pause(&self) {
        let mut state = self.state.write().await;
        state.active = false;
        state.expires_at = None;
        info!("Pause cancelled");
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
