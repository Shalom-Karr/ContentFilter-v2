use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use tracing::info;

use crate::clock::{self, Clock};
use crate::config::FilterConfig;
use crate::dns::Manager;
use crate::inspect;

/// What keeps the current settings from working in full. The names must match workers/src/devices.ts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    /// In use, but not on disk, so a restart would bring the older settings back.
    SettingsNotSaved,
    Lists,
    /// A list is on the disk, and this version finds nothing in it. For setup, which then undoes an update.
    ListsUnreadable,
    Pages,
    Firewall,
    /// "Only installed programs can go online" is on, and its rules are not in place.
    Programs,
}

pub struct SharedConfig {
    tx: watch::Sender<Arc<FilterConfig>>,
    applied: watch::Sender<String>,
    problems: Mutex<BTreeSet<Problem>>,
    lists: OnceLock<Arc<Manager>>,
    server_reached: AtomicBool,
    clock: Mutex<Clock>,
}

impl SharedConfig {
    pub fn new(initial: FilterConfig) -> Self {
        Self {
            tx: watch::Sender::new(Arc::new(initial)),
            applied: watch::Sender::new(String::new()),
            problems: Mutex::default(),
            lists: OnceLock::new(),
            server_reached: AtomicBool::new(false),
            clock: Mutex::new(Clock::start(Path::new(clock::FILE), Utc::now())),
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
        // Watch-only mode can end and come back with the same revision, so an equal one says nothing.
        self.applied.send_replace(String::new());
        self.tx.send_replace(Arc::new(new_config));
    }

    pub fn set_problem(&self, problem: Problem, there: bool) {
        let mut problems = self.problems.lock().unwrap();
        if there {
            problems.insert(problem);
        } else {
            problems.remove(&problem);
        }
    }

    pub fn problems(&self) -> BTreeSet<Problem> {
        let mut problems = self.problems.lock().unwrap().clone();
        if self.current().inspect_https && !inspect::is_active() {
            problems.insert(Problem::Pages);
        }
        problems
    }

    pub fn set_server_reached(&self) {
        self.server_reached.store(true, Ordering::Relaxed);
    }

    /// Whether our server answered since the agent started. Setup asks this during Full Internet Block.
    pub fn server_reached(&self) -> bool {
        self.server_reached.load(Ordering::Relaxed)
    }

    /// The time that ends what is open for a while. See `clock`.
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.lock().unwrap().now()
    }

    pub fn set_time(&self, time: DateTime<Utc>) {
        *self.clock.lock().unwrap() = Clock::at(time);
    }

    pub fn keep_time(&self) {
        self.clock.lock().unwrap().keep(Path::new(clock::FILE));
    }

    /// Called once by the DNS filter, with the rules it answers from and keeps up to date.
    pub fn set_lists(&self, lists: Arc<Manager>) {
        let _ = self.lists.set(lists);
    }

    /// Whether the DNS filter blocks this site when it is not paused. None before it has its rules.
    pub fn is_blocked(&self, site: &str) -> Option<bool> {
        self.lists.get().map(|lists| !lists.is_watching() && lists.is_blocked(site).is_some())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn new_settings_with_the_same_revision_are_not_in_use_yet() {
        let watching = FilterConfig { watch_only: true, revision: "r1".into(), ..FilterConfig::safe_defaults() };
        let shared = SharedConfig::new(FilterConfig { watch_only: false, ..watching.clone() });
        shared.mark_applied("r1");
        shared.update(watching);
        assert!(!shared.wait_applied("r1", Duration::from_millis(10)).await, "the DNS filter still blocks");
        shared.mark_applied("r1");
        assert!(shared.wait_applied("r1", Duration::from_millis(10)).await);
    }
}
