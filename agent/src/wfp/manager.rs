use std::net::IpAddr;
use std::time::Duration;

use tracing::{error, info, warn};
use windows::core::Error;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use super::engine::{Filter, WfpEngine};
use super::rules::{self, WfpAction, WfpRule};
use crate::config::FilterConfig;
use crate::dns::netcfg;
use crate::pause::PauseManager;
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

#[derive(Default, PartialEq, Debug)]
struct Options {
    allow_work_tools: bool,
    strict_udp: bool,
    full_block: bool,
    vpn_dns: Vec<IpAddr>,
}

impl Options {
    /// A pause opens the internet as far as it does without Full Internet Block.
    fn new(config: &FilterConfig, paused: bool) -> Self {
        Self {
            allow_work_tools: config.allow_work_tools,
            strict_udp: config.strict_udp,
            full_block: config.full_block && !paused,
            vpn_dns: if config.allow_work_tools { netcfg::policy_servers() } else { Vec::new() },
        }
    }

    fn rules(&self) -> Vec<WfpRule> {
        if self.full_block {
            return rules::full_block_rules();
        }
        let mut all = rules::default_rules(self.allow_work_tools, self.strict_udp);
        all.extend(rules::vpn_dns_rules(&self.vpn_dns));
        all
    }
}

/// Installs the rules unless exactly the expected set is already in place. Returns true if it had to.
fn ensure_rules(expected: &mut usize, options: &Options) -> Result<bool, Error> {
    let engine = WfpEngine::open()?;
    if *expected > 0 && engine.our_filters(true)?.len() == *expected {
        return Ok(false);
    }
    engine.transaction_begin()?;
    match replace_rules(&engine, options) {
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

fn replace_rules(engine: &WfpEngine, options: &Options) -> Result<usize, Error> {
    engine.delete_filters(true)?;
    let _ = engine.add_sublayer();
    let mut count = 0;
    for rule in options.rules() {
        count += add_rule(engine, &rule)?;
    }
    Ok(count)
}

fn add_rule(engine: &WfpEngine, rule: &WfpRule) -> Result<usize, Error> {
    let action = match rule.action {
        WfpAction::Block => FWP_ACTION_BLOCK,
        WfpAction::Permit => FWP_ACTION_PERMIT,
    };
    let mut apps = Vec::new();
    let result = (|| {
        for path in &rule.apps {
            apps.push(engine.get_app_id(path)?);
        }
        let mut count = 0;
        for v6 in [false, true] {
            let nets: Vec<_> = rule.nets.iter().copied().filter(|(ip, _)| ip.is_ipv6() == v6).collect();
            // No address of this kind, which is not the same as every address.
            if nets.is_empty() && !rule.nets.is_empty() {
                continue;
            }
            engine.add_filter(&Filter {
                name: &format!("{}{}", rule.description, if v6 { " [v6]" } else { "" }),
                action,
                weight: rule.weight,
                way: rule.way,
                v6,
                nets: &nets,
                ports: &rule.ports,
                local_ports: &rule.icmp_types,
                protocol: rule.protocol.iana_number(),
                apps: &apps,
                persistent: rule.persistent,
            })?;
            count += 1;
        }
        Ok(count)
    })();
    for blob in apps {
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

pub async fn run(shared: &SharedConfig, pause: &PauseManager, shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let mut config = shared.subscribe();
    let mut expected = 0;
    let mut options = Options::default();
    let mut pause_changed = pause.subscribe();
    let mut interval = tokio::time::interval(VERIFY_INTERVAL);
    loop {
        tokio::select! {
            _ = config.changed() => interval.reset_immediately(),
            _ = pause_changed.changed() => interval.reset_immediately(),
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
                let wanted_options = Options::new(&wanted, pause.is_paused().await);
                if options != wanted_options {
                    options = wanted_options;
                    expected = 0;
                }
                // First, so that open calls survive a restart: the rules below replace the permits that `gate::save` left.
                let permits_ready = super::gate::ensure(options.full_block);
                let first = expected == 0;
                match ensure_rules(&mut expected, &options) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dns_server_of_a_vpn_is_open_only_with_work_tools() {
        let config = |allow_work_tools| FilterConfig { allow_work_tools, ..FilterConfig::safe_defaults() };
        assert!(Options::new(&config(false), false).vpn_dns.is_empty());
        assert_eq!(Options::new(&config(true), false).vpn_dns, netcfg::policy_servers());
        let with = Options { vpn_dns: vec!["10.8.0.53".parse().unwrap()], ..Options::default() };
        assert_eq!(with.rules().len(), Options::default().rules().len() + 2);
        assert_eq!(Options { full_block: true, ..with }.rules().len(), rules::full_block_rules().len());
    }

    #[test]
    fn a_pause_lifts_full_block_and_nothing_else() {
        let config = FilterConfig { full_block: true, strict_udp: true, ..FilterConfig::safe_defaults() };
        let (on, paused) = (Options::new(&config, false), Options::new(&config, true));
        assert_eq!(on.rules().len(), rules::full_block_rules().len());
        assert_ne!(on.rules().len(), rules::default_rules(false, true).len());
        assert_eq!(paused, Options { strict_udp: true, ..Options::default() });
        assert_eq!(paused.rules().len(), rules::default_rules(false, true).len());
    }
}
