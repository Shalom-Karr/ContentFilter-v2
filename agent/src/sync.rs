use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::config::{FilterCategory, FilterConfig, Schedule};
use crate::console::{self, RemoteCommand};
use crate::dns::BlockedDomainCache;
use crate::logging;
use crate::pause::PauseManager;
use crate::shared_config::SharedConfig;

const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Someone is using the console, so do not make them wait half a minute for each answer.
const CONSOLE_POLL_INTERVAL: Duration = Duration::from_secs(3);
const CONSOLE_OPEN: Duration = Duration::from_secs(3 * 60);
const APPLY_TIMEOUT: Duration = Duration::from_secs(20);
const LOG_INTERVAL: Duration = Duration::from_secs(60);
const LOG_BATCH: usize = 100;

#[derive(Debug, Deserialize)]
struct SyncResponse {
    revision: String,
    policy: Policy,
    pause: Option<PauseCommand>,
    #[serde(default)]
    commands: Vec<RemoteCommand>,
}

#[derive(Debug, Deserialize)]
struct Policy {
    categories: Vec<FilterCategory>,
    whitelisted_domains: Vec<String>,
    blacklisted_domains: Vec<String>,
    blocked_apps: Vec<String>,
    whitelist_only: bool,
    #[serde(default)]
    schedules: Vec<Schedule>,
    #[serde(default)]
    utc_offset_minutes: i32,
    safe_search: Option<bool>,
    update_requested: Option<String>,
    #[serde(default)]
    inspect_https: bool,
    #[serde(default)]
    blocked_pages: Vec<String>,
    #[serde(default)]
    blocked_files: Vec<String>,
    #[serde(default)]
    private_sites: Vec<String>,
    pin_hash: Option<String>,
    max_pause_minutes: u32,
    pin_permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PauseCommand {
    id: String,
    /// None means resume filtering now.
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn merge(current: &FilterConfig, revision: String, policy: Policy) -> FilterConfig {
    FilterConfig {
        categories: policy.categories,
        whitelisted_domains: policy.whitelisted_domains,
        blacklisted_domains: policy.blacklisted_domains,
        blocked_apps: policy.blocked_apps,
        whitelist_only: policy.whitelist_only,
        schedules: policy.schedules,
        utc_offset_minutes: policy.utc_offset_minutes,
        safe_search: policy.safe_search.unwrap_or(true),
        update_requested: policy.update_requested,
        inspect_https: policy.inspect_https,
        blocked_pages: policy.blocked_pages,
        blocked_files: policy.blocked_files,
        private_sites: policy.private_sites,
        pin_hash: policy.pin_hash,
        max_pause_minutes: policy.max_pause_minutes,
        pin_permissions: policy.pin_permissions,
        revision,
        ..current.clone()
    }
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap_or_default()
}

async fn fetch(client: &reqwest::Client, config: &FilterConfig, applied: &str, take_commands: bool) -> Result<SyncResponse, String> {
    let resp = client
        .post(format!("{}/api/devices/sync", config.api_endpoint))
        .bearer_auth(&config.device_token)
        .json(&serde_json::json!({ "applied_revision": applied, "version": filter_release::VERSION, "take_commands": take_commands }))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?;
    resp.json().await.map_err(|e| e.to_string())
}

async fn sync_once(
    client: &reqwest::Client,
    shared: &SharedConfig,
    pause: &Arc<PauseManager>,
    blocked: &Arc<BlockedDomainCache>,
    last_pause: &mut Option<String>,
    console_until: &mut Instant,
) -> Result<(), String> {
    let config = shared.current();
    let reported = shared.applied_revision();
    let resp = fetch(client, &config, &reported, true).await?;

    if !resp.commands.is_empty() {
        *console_until = Instant::now() + CONSOLE_OPEN;
        console::start(resp.commands, client.clone(), config.clone(), pause.clone(), blocked.clone());
    }

    if let Some(cmd) = resp.pause {
        if last_pause.as_deref() != Some(cmd.id.as_str()) {
            match cmd.expires_at {
                Some(expires) if expires > chrono::Utc::now() => pause.pause_until(expires).await,
                // An expired command must not end a pause started on the PC with the PIN.
                Some(_) => {}
                None => pause.cancel_pause().await,
            }
            *last_pause = Some(cmd.id);
        }
    }

    if resp.revision != config.revision {
        let updated = merge(&config, resp.revision, resp.policy);
        if let Err(e) = updated.save() {
            error!("Synced policy is active but could not be saved: {e}");
        }
        shared.update(updated);
    }

    // Report success only once the DNS filter is really using the new policy.
    let wanted = shared.current().revision.clone();
    if wanted != reported && shared.wait_applied(&wanted, APPLY_TIMEOUT).await {
        fetch(client, &shared.current(), &wanted, false).await?;
        info!(revision = %wanted, "Policy applied and confirmed");
    }
    Ok(())
}

pub async fn run(
    shared: Arc<SharedConfig>,
    pause: Arc<PauseManager>,
    blocked: Arc<BlockedDomainCache>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    if shared.current().device_token.is_empty() {
        warn!("Device has no token; dashboard changes cannot reach it until it is activated again");
        return;
    }
    let client = http_client();
    let mut last_pause = None;
    let mut console_until = Instant::now();
    let mut wait = Duration::ZERO;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown_rx.changed() => return,
        }
        tokio::select! {
            result = sync_once(&client, &shared, &pause, &blocked, &mut last_pause, &mut console_until) => {
                if let Err(e) = result {
                    warn!("Policy sync failed, keeping last known policy: {e}");
                }
            }
            _ = shutdown_rx.changed() => return,
        }
        wait = if Instant::now() < console_until { CONSOLE_POLL_INTERVAL } else { POLL_INTERVAL };
    }
}

async fn upload_logs(client: &reqwest::Client, config: &FilterConfig) -> Result<(), String> {
    let Some(logger) = logging::logger() else { return Ok(()) };
    let pending = logger.pending_uploads(LOG_BATCH);
    if pending.is_empty() {
        return Ok(());
    }
    client
        .post(format!("{}/api/devices/logs", config.api_endpoint))
        .bearer_auth(&config.device_token)
        .json(&serde_json::json!({ "logs": pending }))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?;
    logger.mark_uploaded(&pending);
    Ok(())
}

pub async fn run_log_upload(shared: Arc<SharedConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    if shared.current().device_token.is_empty() {
        return;
    }
    let client = http_client();
    let mut interval = tokio::time::interval(LOG_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Err(e) = upload_logs(&client, &shared.current()).await {
                    warn!("Log upload failed, will retry: {e}");
                }
            }
            _ = shutdown_rx.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &str = r#"{
        "revision": "r2",
        "policy": {
            "categories": ["Adult", "SocialMedia"],
            "whitelisted_domains": ["ok.example"],
            "blacklisted_domains": ["github.com"],
            "blocked_apps": [],
            "whitelist_only": false,
            "schedules": [{ "days": [5], "start": 1320, "end": 360 }],
            "utc_offset_minutes": -300,
            "safe_search": false,
            "pin_hash": "salt:hash",
            "max_pause_minutes": 30,
            "pin_permissions": ["pause"]
        },
        "pause": { "id": "p1:0", "expires_at": "2026-01-01T00:00:00.000Z" }
    }"#;

    #[test]
    fn server_policy_replaces_policy_but_keeps_identity() {
        let mut current = FilterConfig::safe_defaults();
        current.device_id = "dev-1".into();
        current.device_token = "secret".into();
        let resp: SyncResponse = serde_json::from_str(RESPONSE).unwrap();
        assert!(resp.pause.unwrap().expires_at.is_some());

        let merged = merge(&current, resp.revision, resp.policy);
        assert_eq!(merged.device_id, "dev-1");
        assert_eq!(merged.device_token, "secret");
        assert_eq!(merged.revision, "r2");
        assert_eq!(merged.blacklisted_domains, ["github.com"]);
        assert_eq!(merged.categories, [FilterCategory::Adult, FilterCategory::SocialMedia]);
        assert_eq!(merged.max_pause_minutes, 30);
        assert_eq!((merged.schedules[0].start, merged.utc_offset_minutes, merged.safe_search), (1320, -300, false));
    }
}
