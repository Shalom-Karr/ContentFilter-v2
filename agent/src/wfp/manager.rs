use std::time::Duration;

use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::{Outbound, Remote, WfpEngine};
use super::rules::{self, WfpAction, WfpRule};
use crate::shared_config::SharedConfig;

/// Also the retry delay when Windows' firewall service is not up yet at boot.
const VERIFY_INTERVAL: Duration = Duration::from_secs(15);

/// Watch-only mode blocks nothing, so none of our rules may be there. Returns true if some were.
fn remove_rules() -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    if engine.our_filters()?.is_empty() {
        return Ok(false);
    }
    engine.transaction_begin()?;
    engine.delete_all_filters().and_then(|()| engine.transaction_commit()).inspect_err(|_| {
        let _ = engine.transaction_abort();
    })?;
    Ok(true)
}

/// Installs the rules unless exactly the expected set is already in place. Returns true if it had to.
fn ensure_rules(expected: &mut usize, allow_work_tools: bool) -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    if *expected > 0 && engine.our_filters()?.len() == *expected {
        return Ok(false);
    }
    engine.transaction_begin()?;
    match replace_rules(&engine, allow_work_tools) {
        Ok(count) => {
            engine.transaction_commit()?;
            *expected = count;
            Ok(true)
        }
        Err(e) => {
            let _ = engine.transaction_abort();
            Err(e)
        }
    }
}

fn replace_rules(engine: &WfpEngine, allow_work_tools: bool) -> Result<usize, Error> {
    engine.delete_all_filters()?;
    // Fails when a crashed run left the sublayer behind, which is fine.
    let _ = engine.add_sublayer("ShalomKarr Filter", 0x8000, true);
    let mut count = 0;
    for rule in rules::default_rules(allow_work_tools) {
        count += add_rule(engine, &rule)?;
    }
    Ok(count)
}

fn add_rule(engine: &WfpEngine, rule: &WfpRule) -> Result<usize, Error> {
    let action = match rule.action {
        WfpAction::Block => FWP_ACTION_BLOCK,
        WfpAction::Permit => FWP_ACTION_PERMIT,
    };
    let app = rule.app_path.as_deref().map(|path| engine.get_app_id(path)).transpose()?;
    let protocol = rule.protocol.iana_number();

    let remotes = match rule.ip {
        Some(ip) => vec![Remote::host(ip)],
        None => vec![Remote::AnyV4, Remote::AnyV6],
    };
    let add = |&remote: &Remote| {
        let name = match remote {
            Remote::AnyV6 => format!("{} [v6]", rule.description),
            _ => rule.description.clone(),
        };
        let (weight, port, persistent) = (rule.weight, rule.port, rule.persistent);
        engine.add_outbound(&Outbound { name: &name, action, weight, remote, port, protocol, app, persistent })
    };
    let result = remotes.iter().try_for_each(|remote| add(remote).map(drop)).map(|()| remotes.len());
    if let Some(blob) = app {
        unsafe { WfpEngine::free_app_id(blob) };
    }
    result
}

/// Used by uninstall, after the service has stopped. Returns true if nothing of ours is left.
pub fn cleanup() -> bool {
    let Ok(engine) = WfpEngine::open() else { return false };
    let removed = engine.delete_all_filters().is_ok();
    let _ = engine.delete_sublayer();
    removed
}

pub async fn run(shared: &SharedConfig, shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let mut config = shared.subscribe();
    let mut expected = 0;
    let mut allow_work_tools = false;
    let mut interval = tokio::time::interval(VERIFY_INTERVAL);
    loop {
        tokio::select! {
            _ = config.changed() => interval.reset_immediately(),
            _ = interval.tick() => {
                let wanted = config.borrow_and_update().clone();
                if wanted.watch_only {
                    super::set_unprotected(true);
                    super::gate::open_wide();
                    expected = 0;
                    match remove_rules() {
                        Ok(true) => info!("Watch-only mode: firewall rules removed"),
                        Ok(false) => {}
                        Err(e) => error!(%e, "Firewall rules could not be removed, will retry"),
                    }
                    continue;
                }
                if std::mem::replace(&mut allow_work_tools, wanted.allow_work_tools) != wanted.allow_work_tools {
                    expected = 0;
                }
                let first = expected == 0;
                match ensure_rules(&mut expected, allow_work_tools) {
                    Ok(true) if first => info!(count = expected, "Firewall rules installed"),
                    Ok(true) => {
                        warn!("Firewall rules had been changed, reinstalled");
                        if let Some(logger) = crate::logging::logger() {
                            logger.log_bypass_attempt("firewall_changed", "rules reinstalled", true);
                        }
                    }
                    Ok(false) => {}
                    Err(e) => {
                        error!(%e, "Firewall rules are not in place, will retry");
                        expected = 0;
                    }
                }
                if super::gate::ensure(wanted.strict_udp) && expected > 0 {
                    super::set_unprotected(false);
                }
            }
            // The rules stay: they must hold while the filter is not running, for example in Safe Mode.
            _ = shutdown.changed() => {
                super::gate::save();
                return;
            }
        }
    }
}
