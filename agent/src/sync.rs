use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::config::{known_categories, recovery, ConfigError, FilterCategory, FilterConfig, Mode, OnlineProgram, Schedule, SiteEnd};
use crate::console::{self, RemoteCommand};
use crate::dns::BlockedDomainCache;
use crate::logging::{self, ActivityLogger};
use crate::pause::PauseManager;
use crate::shared_config::{Problem, SharedConfig};

const POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Someone is using the console, so do not make them wait half a minute for each answer.
const CONSOLE_POLL_INTERVAL: Duration = Duration::from_secs(3);
const CONSOLE_OPEN: Duration = Duration::from_secs(3 * 60);
const APPLY_TIMEOUT: Duration = Duration::from_secs(20);
const LOG_INTERVAL: Duration = Duration::from_secs(60);
const LOG_BATCH: usize = 100;
const MAX_REASON: usize = 200;
/// Without this, keeping the PC away from our server would keep watch-only mode on for good.
const WATCH_WITHOUT_SERVER: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Deserialize)]
struct SyncResponse {
    revision: String,
    policy: Policy,
    /// Older servers send none.
    time: Option<chrono::DateTime<chrono::Utc>>,
    pause: Option<PauseCommand>,
    #[serde(default)]
    commands: Vec<RemoteCommand>,
    /// The recovery code this PC must know. Older servers have none.
    recovery_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Policy {
    #[serde(deserialize_with = "known_categories")]
    categories: Vec<FilterCategory>,
    #[serde(default, deserialize_with = "known_categories")]
    allowed_categories: Vec<FilterCategory>,
    mode: Option<Mode>,
    whitelisted_domains: Vec<String>,
    #[serde(default)]
    site_ends: Vec<SiteEnd>,
    blacklisted_domains: Vec<String>,
    blocked_apps: Vec<String>,
    whitelist_only: bool,
    #[serde(default)]
    watch_only: bool,
    #[serde(default)]
    allow_work_tools: bool,
    #[serde(default)]
    strict_udp: bool,
    #[serde(default)]
    only_installed: bool,
    #[serde(default)]
    online_programs: Vec<OnlineProgram>,
    #[serde(default)]
    full_block: bool,
    #[serde(default)]
    allowed_programs: Vec<String>,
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
        allowed_categories: policy.allowed_categories,
        mode: policy.mode,
        whitelisted_domains: policy.whitelisted_domains,
        site_ends: policy.site_ends,
        blacklisted_domains: policy.blacklisted_domains,
        blocked_apps: policy.blocked_apps,
        whitelist_only: policy.whitelist_only,
        // The two contradict each other, and the stricter one counts.
        watch_only: policy.watch_only && !policy.full_block,
        full_block: policy.full_block,
        allowed_programs: policy.allowed_programs,
        allow_work_tools: policy.allow_work_tools,
        strict_udp: policy.strict_udp,
        only_installed: policy.only_installed,
        online_programs: policy.online_programs,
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

/// What this PC says about itself. Older servers ignore the parts they do not know.
async fn state(shared: &SharedConfig, pause: &PauseManager) -> serde_json::Value {
    let (recovery_hash, recovery_used) = recovery::state();
    serde_json::json!({
        "applied_revision": shared.applied_revision(),
        "version": filter_release::VERSION,
        "unprotected": crate::wfp::unprotected(),
        "paused_until": pause.paused_until().await.map(|until| until.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "problems": shared.problems(),
        "recovery_hash": recovery_hash,
        "recovery_used": recovery_used,
    })
}

/// Saves the policy in use when it is new, and after a failure again at every poll until it works.
fn save_policy(shared: &SharedConfig, is_new: bool, save: impl Fn(&FilterConfig) -> Result<(), ConfigError>) {
    if !is_new && !shared.problems().contains(&Problem::SettingsNotSaved) {
        return;
    }
    let saved = save(&shared.current());
    if let Err(e) = &saved {
        error!("The policy is active but could not be saved, will retry: {e}");
    }
    shared.set_problem(Problem::SettingsNotSaved, saved.is_err());
}

async fn fetch(client: &reqwest::Client, config: &FilterConfig, state: &serde_json::Value, take_commands: bool) -> Result<SyncResponse, String> {
    let mut body = state.clone();
    body["take_commands"] = take_commands.into();
    let resp = client
        .post(format!("{}/api/devices/sync", config.api_endpoint))
        .bearer_auth(&config.device_token)
        .json(&body)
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
    // Before asking the server, so that it also happens without internet.
    save_policy(shared, false, FilterConfig::save);
    let config = shared.current();
    let reported = state(shared, pause).await;
    let resp = fetch(client, &config, &reported, true).await?;
    shared.set_server_reached();
    if let Some(time) = resp.time {
        shared.set_time(time);
    }

    if let Some(hash) = &resp.recovery_hash {
        recovery::keep(hash);
    }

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

    let updated = merge(&config, resp.revision, resp.policy);
    if updated.revision != config.revision || updated.watch_only != config.watch_only {
        if updated.full_block != config.full_block {
            if let Some(logger) = logging::logger() {
                let (event, text) = if updated.full_block {
                    ("full_block_on", "This PC has no internet")
                } else {
                    ("full_block_off", "Turned off in the dashboard")
                };
                logger.log_service_event(event, text);
            }
        }
        if updated.watch_only != config.watch_only {
            if let Some(logger) = logging::logger() {
                let (event, text) = if updated.watch_only {
                    ("watch_only_on", "Nothing is blocked on this PC")
                } else {
                    ("watch_only_off", "Turned off in the dashboard")
                };
                logger.log_service_event(event, text);
            }
        }
        shared.update(updated);
        save_policy(shared, true, FilterConfig::save);
    }

    // Report success only once the DNS filter is really using the new policy.
    let wanted = shared.current().revision.clone();
    let applied = shared.applied_revision() != wanted && shared.wait_applied(&wanted, APPLY_TIMEOUT).await;
    let now = state(shared, pause).await;
    if now != reported {
        fetch(client, &shared.current(), &now, false).await?;
    }
    if applied {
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
    // Setup looks at a new version for a short time only, and must hear if it cannot save.
    save_policy(&shared, true, FilterConfig::save);
    let client = http_client();
    let mut last_pause = None;
    let mut console_until = Instant::now();
    let mut wait = Duration::ZERO;
    let mut answered = Instant::now();

    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown_rx.changed() => return,
        }
        tokio::select! {
            result = sync_once(&client, &shared, &pause, &blocked, &mut last_pause, &mut console_until) => {
                match result {
                    Ok(()) => { answered = Instant::now(); crate::blockpage::server_answered(); }
                    Err(e) => {
                        warn!("Policy sync failed, keeping last known policy: {e}");
                        if let Some(config) = without_server(&shared.current(), answered.elapsed()) {
                            if let Some(logger) = logging::logger() {
                                logger.log_service_event("watch_only_off", "The server could not be reached for 10 minutes");
                            }
                            shared.update(config);
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => return,
        }
        wait = if Instant::now() < console_until { CONSOLE_POLL_INTERVAL } else { POLL_INTERVAL };
    }
}

/// The policy to use when the server has not answered for `unreachable`, if it must change.
fn without_server(config: &FilterConfig, unreachable: Duration) -> Option<FilterConfig> {
    (config.watch_only && unreachable >= WATCH_WITHOUT_SERVER).then(|| FilterConfig { watch_only: false, ..config.clone() })
}

async fn upload_reports(logger: &ActivityLogger, client: &reqwest::Client, config: &FilterConfig) -> Result<(), String> {
    for report in logger.unsent_reports() {
        let resp = client
            .post(format!("{}/api/devices/reports", config.api_endpoint))
            .bearer_auth(&config.device_token)
            .json(&report)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        // Sending a report again cannot make the server accept one it called wrong.
        if resp.status() == reqwest::StatusCode::BAD_REQUEST {
            let answer: serde_json::Value = resp.json().await.unwrap_or_default();
            let reason: String = answer["error"].as_str().unwrap_or("No reason given").chars().take(MAX_REASON).collect();
            warn!("The server refused a problem report: {reason}");
            logger.mark_report_refused(&report.id, &reason);
            continue;
        }
        resp.error_for_status().map_err(|e| e.to_string())?;
        logger.mark_report_sent(&report.id);
    }
    Ok(())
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
                if let Some(logger) = crate::logging::logger() {
                    if let Err(e) = content_filter_watchdog::ended::take_notes(|at, what, details| logger.log_noted_attempt(at, what, details)) {
                        warn!("Could not read the watchdog's notes: {e}");
                    }
                }
                if let Err(e) = upload_logs(&client, &shared.current()).await {
                    warn!("Log upload failed, will retry: {e}");
                }
                if let Some(logger) = logging::logger() {
                    if let Err(e) = upload_reports(logger, &client, &shared.current()).await {
                        warn!("A problem report could not be sent, will retry: {e}");
                    }
                }
            }
            _ = shutdown_rx.changed() => return,
        }
    }
}

/// Gives every request this answer, and passes on what was asked.
#[cfg(test)]
pub(crate) async fn fake_server(status: &'static str, body: &'static str) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (asked, requests) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            if let Some(request) = crate::blockpage::server::read_request(&mut stream).await {
                let _ = asked.send(request);
            }
            let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (address, requests)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[test]
    fn a_policy_that_could_not_be_saved_is_saved_later() {
        let shared = SharedConfig::new(FilterConfig { revision: "r2".into(), ..FilterConfig::safe_defaults() });
        let tries = std::cell::RefCell::new(Vec::new());
        let save = |works: bool| {
            let tries = &tries;
            move |config: &FilterConfig| {
                tries.borrow_mut().push(config.revision.clone());
                if works { Ok(()) } else { Err(ConfigError::Io("disk full".into())) }
            }
        };
        save_policy(&shared, true, save(false));
        save_policy(&shared, false, save(false));
        assert!(shared.problems().contains(&Problem::SettingsNotSaved));
        save_policy(&shared, false, save(true));
        assert!(shared.problems().is_empty());
        save_policy(&shared, false, save(true));
        assert_eq!(*tries.borrow(), ["r2"; 3], "retried with the same revision, and only until it worked");
    }

    #[tokio::test]
    async fn the_server_hears_about_a_pause_and_every_problem() {
        let shared = SharedConfig::new(FilterConfig::safe_defaults());
        let pause = PauseManager::new();
        let said = state(&shared, &pause).await;
        assert!(said["paused_until"].is_null());
        assert_eq!(said["problems"], serde_json::json!([]));
        assert!(said.get("recovery_hash").is_some() && said["recovery_used"] == false, "without these the server sends no code");

        pause.activate_pause(5).await.unwrap();
        shared.update(FilterConfig { inspect_https: true, ..FilterConfig::safe_defaults() });
        for problem in [Problem::Firewall, Problem::Lists, Problem::SettingsNotSaved] {
            shared.set_problem(problem, true);
        }
        let said = state(&shared, &pause).await;
        assert_eq!(said["problems"], serde_json::json!(["settings_not_saved", "lists", "pages", "firewall"]));
        let until: chrono::DateTime<chrono::Utc> = said["paused_until"].as_str().unwrap().parse().unwrap();
        assert!((290..=300).contains(&(until - chrono::Utc::now()).num_seconds()));

        pause.pause_until(chrono::Utc::now() - chrono::Duration::seconds(1)).await;
        assert!(state(&shared, &pause).await["paused_until"].is_null(), "a pause that ran out is over");
    }

    #[tokio::test]
    async fn a_pause_from_the_dashboard_is_confirmed_at_once() {
        let answer = RESPONSE.replace("2026-01-01", "2999-01-01");
        let (api_endpoint, mut asked) = fake_server("200 OK", answer.leak()).await;
        // The revision the server answers with, so nothing is saved.
        let shared = SharedConfig::new(FilterConfig { api_endpoint, revision: "r2".into(), ..FilterConfig::safe_defaults() });
        shared.mark_applied("r2");
        let (pause, blocked) = (Arc::default(), Arc::default());
        sync_once(&client(), &shared, &pause, &blocked, &mut None, &mut Instant::now()).await.unwrap();
        assert!(asked.try_recv().unwrap().contains(r#""paused_until":null"#));
        let second = asked.try_recv().expect("the pause was not confirmed");
        assert!(second.contains(r#""paused_until":"2999-01-01T00:00:00.000Z""#) && second.contains(r#""take_commands":false"#), "{second}");
    }

    #[tokio::test]
    async fn the_server_says_when_a_site_closes_and_what_time_it_is() {
        let answer = RESPONSE
            .replacen('{', r#"{ "time": "2031-05-01T10:00:00.000Z","#, 1)
            .replacen("\"policy\": {", r#""policy": { "site_ends": [{ "site": "ok.example", "until": "2031-05-01T11:00:00Z" }],"#, 1);
        let resp: SyncResponse = serde_json::from_str(&answer).unwrap();
        let merged = merge(&FilterConfig::safe_defaults(), resp.revision, resp.policy);
        let at = |time: &str| merged.open_sites(time.parse().unwrap()).len();
        assert_eq!((at("2031-05-01T10:59:59Z"), at("2031-05-01T11:00:00Z")), (1, 0));
        let old: SyncResponse = serde_json::from_str(RESPONSE).unwrap();
        assert!(old.time.is_none() && old.policy.site_ends.is_empty(), "a server that knows no ends");

        // The PC's own clock is years behind here.
        let (api_endpoint, _asked) = fake_server("200 OK", answer.leak()).await;
        let shared = SharedConfig::new(FilterConfig { api_endpoint, revision: "r2".into(), ..FilterConfig::safe_defaults() });
        shared.mark_applied("r2");
        sync_once(&client(), &shared, &Arc::default(), &Arc::default(), &mut None, &mut Instant::now()).await.unwrap();
        assert!(shared.now().to_rfc3339().starts_with("2031-05-01T10:00"), "{}", shared.now());
    }

    #[tokio::test]
    async fn a_report_the_server_refuses_is_kept_with_its_reason() {
        let (api_endpoint, mut asked) = fake_server("400 Bad Request", r#"{"error":"Not a valid report"}"#).await;
        let config = FilterConfig { api_endpoint, ..FilterConfig::safe_defaults() };
        let logger = ActivityLogger::in_memory();
        logger.save_report(&crate::report::Report { id: "r1".into(), created_at: "2026-12-23T10:00:00Z".into(), ..Default::default() });
        upload_reports(&logger, &client(), &config).await.unwrap();
        assert_eq!(logger.refused_reports().first().map(|r| r.reason.as_str()), Some("Not a valid report"));
        upload_reports(&logger, &client(), &config).await.unwrap();
        assert!(asked.try_recv().is_ok() && asked.try_recv().is_err(), "sent once and never again");
    }

    #[test]
    fn watch_only_mode_ends_without_the_server_and_is_never_saved() {
        let watching = FilterConfig { watch_only: true, revision: "r1".into(), ..FilterConfig::safe_defaults() };
        assert!(without_server(&watching, Duration::from_secs(60)).is_none());
        let ended = without_server(&watching, WATCH_WITHOUT_SERVER).unwrap();
        assert!(!ended.watch_only && ended.revision == "r1");
        assert!(without_server(&ended, WATCH_WITHOUT_SERVER).is_none());

        let saved = serde_json::to_string(&watching).unwrap();
        assert!(!serde_json::from_str::<FilterConfig>(&saved).unwrap().watch_only);
        let edited = saved.replacen('{', r#"{"watch_only":true,"#, 1);
        assert!(!serde_json::from_str::<FilterConfig>(&edited).unwrap().watch_only);
    }

    #[tokio::test]
    async fn full_block_is_kept_over_a_restart_and_wins_over_watch_only_mode() {
        let answer = RESPONSE.replacen("\"policy\": {", r#""policy": { "full_block": true, "watch_only": true, "allowed_programs": ["winword.exe"],"#, 1);
        let resp: SyncResponse = serde_json::from_str(&answer).unwrap();
        let merged = merge(&FilterConfig::safe_defaults(), resp.revision, resp.policy);
        assert!(merged.full_block && !merged.watch_only);
        let restarted: FilterConfig = serde_json::from_str(&serde_json::to_string(&merged).unwrap()).unwrap();
        assert!(restarted.full_block, "a restart would open the internet");
        assert_eq!(restarted.allowed_programs, ["winword.exe"]);

        // Setup may not go online itself then, and asks the agent whether it has.
        let (api_endpoint, _asked) = fake_server("200 OK", RESPONSE).await;
        let shared = SharedConfig::new(FilterConfig { api_endpoint, revision: "r2".into(), ..FilterConfig::safe_defaults() });
        shared.mark_applied("r2");
        assert!(!shared.server_reached());
        sync_once(&client(), &shared, &Arc::default(), &Arc::default(), &mut None, &mut Instant::now()).await.unwrap();
        assert!(shared.server_reached());
    }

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
        assert!(resp.recovery_hash.is_none(), "a server from before there was a recovery code");

        let merged = merge(&current, resp.revision, resp.policy);
        assert_eq!(merged.device_id, "dev-1");
        assert_eq!(merged.device_token, "secret");
        assert_eq!(merged.revision, "r2");
        assert_eq!(merged.blacklisted_domains, ["github.com"]);
        assert_eq!(merged.categories, [FilterCategory::Adult, FilterCategory::SocialMedia]);
        assert_eq!(merged.max_pause_minutes, 30);
        assert!(!merged.watch_only, "a server that does not know watch-only must not turn it on");
        assert!(!merged.strict_udp && !merged.allow_work_tools);
        assert!(!merged.only_installed && merged.online_programs.is_empty(), "a server from before this switch");
        let switch = r#""policy": { "only_installed": true, "online_programs": [{ "program": "chat.exe", "publisher": "Chat Company Inc." }],"#;
        let resp: SyncResponse = serde_json::from_str(&RESPONSE.replacen("\"policy\": {", switch, 1)).unwrap();
        let child = merge(&current, resp.revision, resp.policy);
        assert!(child.only_installed && child.online_programs[0].publisher == "Chat Company Inc.");
        assert_eq!(merged.mode(), Mode::All, "a server that does not know modes");
        let kinds = RESPONSE.replacen("\"policy\": {", "\"policy\": { \"mode\": \"kinds\", \"allowed_categories\": [\"Education\"],", 1);
        let resp: SyncResponse = serde_json::from_str(&kinds).unwrap();
        let teen = merge(&current, resp.revision, resp.policy);
        assert_eq!((teen.mode(), teen.allowed_categories), (Mode::Kinds, vec![FilterCategory::Education]));
        let newer = RESPONSE.replacen("\"SocialMedia\"", "\"FromTheFuture\", \"Streaming\"", 1);
        let resp: SyncResponse = serde_json::from_str(&newer).expect("one unknown name must not stop every other change");
        assert_eq!(resp.policy.categories, [FilterCategory::Adult, FilterCategory::Videos, FilterCategory::Music]);
        let strict = RESPONSE.replacen("\"policy\": {", "\"policy\": { \"strict_udp\": true, \"allow_work_tools\": true,", 1);
        let resp: SyncResponse = serde_json::from_str(&strict).unwrap();
        let merged = merge(&current, resp.revision, resp.policy);
        assert!(merged.strict_udp && merged.allow_work_tools);
        assert!(!merged.full_block && merged.allowed_programs.is_empty());
        assert_eq!((merged.schedules[0].start, merged.utc_offset_minutes, merged.safe_search), (1320, -300, false));
    }
}
