use std::time::Duration;

use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::{Outbound, Remote, WfpEngine};
use super::rules::{self, WfpAction, WfpRule};
use crate::shared_config::{Problem, SharedConfig};

/// Also the retry delay when Windows' firewall service is not up yet at boot.
const VERIFY_INTERVAL: Duration = Duration::from_secs(15);

/// Watch-only mode blocks nothing, so none of our rules may be there. Returns true if some were.
fn remove_rules() -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    if engine.our_filters(true)?.is_empty() {
        return Ok(false);
    }
    engine.transaction_begin()?;
    engine.delete_filters(true).and_then(|()| engine.transaction_commit()).inspect_err(|_| {
        let _ = engine.transaction_abort();
    })?;
    Ok(true)
}

/// Installs the rules unless exactly the expected set is already in place. Returns true if it had to.
fn ensure_rules(expected: &mut usize, allow_work_tools: bool, strict_udp: bool) -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    if *expected > 0 && engine.our_filters(true)?.len() == *expected {
        return Ok(false);
    }
    engine.transaction_begin()?;
    match replace_rules(&engine, allow_work_tools, strict_udp) {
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

fn replace_rules(engine: &WfpEngine, allow_work_tools: bool, strict_udp: bool) -> Result<usize, Error> {
    engine.delete_filters(true)?;
    let _ = engine.add_sublayer();
    let mut count = 0;
    for rule in rules::default_rules(allow_work_tools, strict_udp) {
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
        Some(ip) => vec![rule.prefix.map_or(Remote::host(ip), |prefix| Remote::Net(ip, prefix))],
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
    let removed = [true, false].map(|persistent| engine.delete_filters(persistent).is_ok()) == [true, true];
    let _ = engine.delete_sublayer();
    removed
}

pub async fn run(shared: &SharedConfig, shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let mut config = shared.subscribe();
    let mut expected = 0;
    let mut options = (false, false);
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
                    let removed = remove_rules();
                    shared.set_problem(Problem::Firewall, removed.is_err());
                    match removed {
                        Ok(true) => info!("Watch-only mode: firewall rules removed"),
                        Ok(false) => {}
                        Err(e) => error!(%e, "Firewall rules could not be removed, will retry"),
                    }
                    continue;
                }
                let wanted_options = (wanted.allow_work_tools, wanted.strict_udp);
                if std::mem::replace(&mut options, wanted_options) != wanted_options {
                    expected = 0;
                }
                // First, so that open calls survive a restart: the rules below replace the permits that `gate::save` left.
                let permits_ready = super::gate::ensure();
                let first = expected == 0;
                match ensure_rules(&mut expected, options.0, options.1) {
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
                shared.set_problem(Problem::Firewall, !permits_ready || expected == 0);
                if permits_ready && expected > 0 {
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
