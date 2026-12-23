use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{error, info, warn};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::WfpEngine;
use super::rules::{self, WfpAction, WfpRule};

const VERIFY_INTERVAL_SECS: u64 = 300;

struct InstalledRule {
    filter_id: u64,
    rule: WfpRule,
}

pub struct WfpManager {
    engine: WfpEngine,
    rules: Vec<InstalledRule>,
}

impl WfpManager {
    pub fn new() -> Result<Self, windows::core::Error> {
        let engine = WfpEngine::open()?;
        Ok(Self {
            engine,
            rules: Vec::new(),
        })
    }

    pub fn install_default_rules(&mut self) -> Result<(), windows::core::Error> {
        let _ = self.engine.add_sublayer("ContentFilter", 0x8000);

        let default_rules = rules::default_rules();
        let count = default_rules.len();

        self.engine.transaction_begin()?;
        let installed = self.engine.delete_all_filters().and_then(|_| self.install_rules_inner(default_rules));
        match installed {
            Ok(()) => {
                self.engine.transaction_commit()?;
                info!(count, "installed default WFP rules");
                Ok(())
            }
            Err(e) => {
                let _ = self.engine.transaction_abort();
                error!(%e, "failed to install default WFP rules");
                Err(e)
            }
        }
    }

    fn install_rules_inner(&mut self, rules: Vec<WfpRule>) -> Result<(), windows::core::Error> {
        for rule in rules {
            let id = self.add_rule_to_engine(&rule)?;
            info!(id, desc = %rule.description, "added WFP filter");
            self.rules.push(InstalledRule {
                filter_id: id,
                rule,
            });
        }
        Ok(())
    }

    fn add_rule_to_engine(&self, rule: &WfpRule) -> Result<u64, windows::core::Error> {
        let action_type = match rule.action {
            WfpAction::Block => FWP_ACTION_BLOCK,
            WfpAction::Permit => FWP_ACTION_PERMIT,
        };

        let mut app_blob: Option<*mut FWP_BYTE_BLOB> = None;
        if let Some(ref path) = rule.app_path {
            app_blob = Some(self.engine.get_app_id(path)?);
        }

        // Install V4 filter
        let result = self.engine.add_outbound_filter(
            &rule.description,
            action_type,
            rule.weight,
            rule.ip,
            rule.port,
            rule.protocol.iana_number(),
            app_blob,
            rule.persistent,
        );

        // Install V6 filter for port-based rules (no IPv4-specific IP address)
        if rule.ipv6 {
            let v6_name = format!("{} [v6]", rule.description);
            if let Err(e) = self.engine.add_outbound_filter_v6(
                &v6_name,
                action_type,
                rule.weight,
                None,
                rule.port,
                rule.protocol.iana_number(),
                app_blob,
                rule.persistent,
            ) {
                warn!(desc = %v6_name, %e, "failed to add IPv6 filter");
            }
        }

        if let Some(blob) = app_blob {
            unsafe { WfpEngine::free_app_id(blob) };
        }

        result
    }

    pub fn add_rule(&mut self, rule: WfpRule) -> Result<u64, windows::core::Error> {
        let id = self.add_rule_to_engine(&rule)?;
        info!(id, desc = %rule.description, "added dynamic WFP rule");
        self.rules.push(InstalledRule {
            filter_id: id,
            rule,
        });
        Ok(id)
    }

    pub fn remove_rule(&mut self, id: u64) -> Result<(), windows::core::Error> {
        self.engine.delete_filter(id)?;
        self.rules.retain(|r| r.filter_id != id);
        info!(id, "removed WFP filter");
        Ok(())
    }

    pub fn verify_and_repair(&mut self) -> Result<(), windows::core::Error> {
        let expected = rules::default_rules();
        let installed_descs: Vec<&str> = self
            .rules
            .iter()
            .map(|r| r.rule.description.as_str())
            .collect();

        let mut missing: Vec<WfpRule> = Vec::new();
        for rule in &expected {
            if !installed_descs.contains(&rule.description.as_str()) {
                warn!(desc = %rule.description, "WFP rule missing, will reinstall");
                missing.push(rule.clone());
            }
        }

        if missing.is_empty() {
            return Ok(());
        }

        let count = missing.len();
        self.engine.transaction_begin()?;
        match self.install_rules_inner(missing) {
            Ok(()) => {
                self.engine.transaction_commit()?;
                info!(count, "repaired missing WFP rules");
                Ok(())
            }
            Err(e) => {
                let _ = self.engine.transaction_abort();
                error!(%e, "failed to repair WFP rules");
                Err(e)
            }
        }
    }

    #[allow(dead_code)]
    fn remove_non_persistent(&mut self) {
        let to_remove: Vec<u64> = self
            .rules
            .iter()
            .filter(|r| !r.rule.persistent)
            .map(|r| r.filter_id)
            .collect();
        for id in to_remove {
            if let Err(e) = self.engine.delete_filter(id) {
                warn!(id, %e, "failed to remove non-persistent filter on shutdown");
            }
        }
        self.rules.retain(|r| r.rule.persistent);
    }

    pub fn remove_all_rules(&mut self) {
        self.rules.clear();
        let count = self.engine.delete_all_filters().unwrap_or_else(|e| {
            warn!(%e, "failed to remove filters during cleanup");
            0
        });
        if let Err(e) = self.engine.delete_sublayer() {
            warn!(%e, "failed to remove sublayer during cleanup");
        }
        info!(count, "removed all WFP rules and sublayer");
    }
}

/// Used by uninstall, after the service has stopped. Returns true if nothing of ours is left.
pub fn cleanup() -> bool {
    let Ok(engine) = WfpEngine::open() else { return false };
    let removed = engine.delete_all_filters().is_ok();
    let _ = engine.delete_sublayer();
    removed
}

pub async fn run(
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), windows::core::Error> {
    let manager = Arc::new(Mutex::new(WfpManager::new()?));

    {
        let mut mgr = manager.lock().await;
        mgr.install_default_rules()?;
    }

    let mut interval = tokio::time::interval(std::time::Duration::from_secs(VERIFY_INTERVAL_SECS));
    let mut shutdown = shutdown;

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let mut mgr = manager.lock().await;
                if let Err(e) = mgr.verify_and_repair() {
                    error!(%e, "WFP verify_and_repair failed");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("WFP manager shutting down, removing all rules");
                    let mut mgr = manager.lock().await;
                    mgr.remove_all_rules();
                    break;
                }
            }
        }
    }

    Ok(())
}
