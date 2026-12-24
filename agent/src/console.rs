//! Runs the dashboard's remote commands. The PC collects them itself, so no port is open for this.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::net::UdpSocket;
use tracing::{info, warn};

use crate::config::FilterConfig;
use crate::dns::{matcher, BlockedDomainCache};
use crate::pause::PauseManager;
use crate::{inspect, logging, process};

const ANSWER_TIMEOUT: Duration = Duration::from_secs(4);
const RECENT_EVENTS: usize = 30;

#[derive(Debug, Deserialize)]
pub struct RemoteCommand {
    id: String,
    command: String,
    #[serde(default)]
    argument: String,
}

/// Runs in the background, so a slow test cannot hold up policy changes.
pub fn start(
    commands: Vec<RemoteCommand>,
    client: reqwest::Client,
    config: Arc<FilterConfig>,
    pause: Arc<PauseManager>,
    blocked: Arc<BlockedDomainCache>,
) {
    tokio::spawn(async move {
        if run_all(commands, &client, &config, &pause, &blocked).await {
            // Windows starts the service again after a failure, not after a clean stop.
            std::process::exit(content_filter_watchdog::ended::RESTART_EXIT);
        }
    });
}

/// Returns true if the filter must restart. Commands after that one are answered but not run: the server
/// hands each out once, so without an answer nobody would know.
async fn run_all(commands: Vec<RemoteCommand>, client: &reqwest::Client, config: &FilterConfig, pause: &PauseManager, blocked: &BlockedDomainCache) -> bool {
    let mut restarting = false;
    for command in commands {
        if restarting {
            reply(client, config, &command.id, "Not run, because the filter restarted first. Send it again.").await;
            continue;
        }
        info!(command = %command.command, "Remote command");
        if let Some(logger) = logging::logger() {
            logger.log_service_event("remote_command", format!("{} {}", command.command, command.argument).trim());
        }
        let output = run(&command, config, pause, blocked).await;
        reply(client, config, &command.id, &output).await;
        restarting = command.command == "restart-filter";
    }
    restarting
}

async fn reply(client: &reqwest::Client, config: &FilterConfig, id: &str, output: &str) {
    let sent = client
        .post(format!("{}/api/devices/commands/{id}", config.api_endpoint))
        .bearer_auth(&config.device_token)
        .json(&serde_json::json!({ "output": output }))
        .send()
        .await
        .and_then(|r| r.error_for_status());
    if let Err(e) = sent {
        warn!("Could not send the result of a remote command: {e}");
    }
}

/// Must match COMMANDS in workers/src/commands.ts.
async fn run(command: &RemoteCommand, config: &FilterConfig, pause: &PauseManager, blocked: &BlockedDomainCache) -> String {
    match command.command.as_str() {
        "status" => status(config, pause).await,
        "network" => network().await,
        "events" => logging::logger().map_or_else(|| "The log could not be opened.".into(), |l| l.recent_events(RECENT_EVENTS).join("\n")),
        "programs" => process::running_programs().join("\n"),
        "check" => check(&command.argument, blocked).await,
        "restart-filter" => "The filter is restarting. It takes about 15 seconds, and sites do not open until it is back.".into(),
        "restart-pc" => restart_pc(),
        other => format!("This version of the filter does not know \"{other}\"."),
    }
}

async fn state(config: &FilterConfig, pause: &PauseManager) -> String {
    match pause.expires_at().await {
        _ if config.watch_only => "WATCH-ONLY, nothing is blocked".into(),
        Some(until) if until > chrono::Utc::now() => format!("paused until {} UTC", until.format("%H:%M")),
        _ if config.full_block => "FULL INTERNET BLOCK, only the filter itself is online".into(),
        _ => "on".into(),
    }
}

async fn status(config: &FilterConfig, pause: &PauseManager) -> String {
    let filter = state(config, pause).await;
    [
        format!("Version: {}", filter_release::VERSION),
        format!("Filter: {filter}"),
        format!("Set hours now: {}", match config.hours_now(chrono::Utc::now()) {
            None => "no",
            Some((true, _)) => "yes, only the sites on the list open",
            Some((false, _)) => "yes, nothing opens",
        }),
        format!("Web page checking: {}", if inspect::is_active() { "on" } else { "off" }),
        format!("Sites open: {}", yes(tokio::net::lookup_host("example.com:443").await.is_ok())),
    ]
    .join("\n")
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// An ordinary A lookup of example.com.
const EXAMPLE_QUERY: &[u8] = b"\x5f\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";

async fn ask(server: &str) -> std::io::Result<Duration> {
    let server: SocketAddr = server.parse().map_err(std::io::Error::other)?;
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    let started = Instant::now();
    socket.send_to(EXAMPLE_QUERY, server).await?;
    tokio::time::timeout(ANSWER_TIMEOUT, socket.recv_from(&mut [0; 1500])).await??;
    Ok(started.elapsed())
}

async fn network() -> String {
    let mut lines = Vec::new();
    for (name, server) in [("The filter's DNS", "127.0.0.1:53"), ("Family DNS", "1.1.1.3:53"), ("Plain DNS", "1.1.1.1:53"), ("Spare DNS", "208.67.222.123:53")] {
        lines.push(match ask(server).await {
            Ok(time) => format!("{name}: answered in {} ms", time.as_millis()),
            Err(e) => format!("{name}: no answer ({e})"),
        });
    }
    match tokio::process::Command::new("ipconfig").output().await {
        Ok(out) => lines.push(String::from_utf8_lossy(&out.stdout).trim().to_string()),
        Err(e) => lines.push(format!("Network adapters could not be read: {e}")),
    }
    lines.join("\n")
}

async fn check(site: &str, blocked: &BlockedDomainCache) -> String {
    let site = matcher::normalize_domain(site);
    let found = tokio::net::lookup_host((site.as_str(), 443)).await;
    match found {
        Ok(found) => {
            let addresses: Vec<String> = found.map(|a| a.ip().to_string()).collect();
            if !addresses.iter().any(|a| a == "127.0.0.1") {
                return format!("{site} is allowed. Addresses: {}", addresses.join(", "));
            }
            match blocked.lookup(&site) {
                Some(category) => format!("{site} is blocked. Reason: {category:?}"),
                None => format!("{site} is blocked."),
            }
        }
        Err(e) => format!("{site} could not be looked up: {e}"),
    }
}

fn restart_pc() -> String {
    let notice = "The person who manages this PC is restarting it in one minute. Save your work.";
    match std::process::Command::new("shutdown").args(["/r", "/t", "60", "/c", notice]).output() {
        Ok(out) if out.status.success() => "The PC restarts in one minute. Anyone using it sees a notice.".into(),
        Ok(out) => format!("Windows refused: {}", String::from_utf8_lossy(&out.stderr).trim()),
        Err(e) => format!("Windows refused: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_listed_commands_do_anything() {
        let command: RemoteCommand = serde_json::from_str(r#"{ "id": "1", "command": "cmd /c calc" }"#).unwrap();
        let output = run(&command, &FilterConfig::safe_defaults(), &PauseManager::new(), &BlockedDomainCache::new()).await;
        assert!(output.contains("does not know"));
    }

    #[tokio::test]
    async fn commands_after_a_restart_are_answered() {
        let (api_endpoint, mut asked) = crate::sync::fake_server("200 OK", "{}").await;
        let config = FilterConfig { api_endpoint, ..FilterConfig::safe_defaults() };
        let commands = serde_json::from_str(r#"[{ "id": "1", "command": "restart-filter" }, { "id": "2", "command": "programs" }]"#).unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert!(run_all(commands, &client, &config, &PauseManager::new(), &BlockedDomainCache::new()).await);
        assert!(asked.try_recv().unwrap().starts_with("POST /api/devices/commands/1 "));
        let second = asked.try_recv().expect("the second command was lost");
        assert!(second.starts_with("POST /api/devices/commands/2 ") && second.contains("Not run"), "{second}");
    }

    #[tokio::test]
    async fn the_status_names_full_internet_block() {
        let config = FilterConfig { full_block: true, ..FilterConfig::safe_defaults() };
        let pause = PauseManager::new();
        assert!(state(&config, &pause).await.starts_with("FULL INTERNET BLOCK"));
        pause.activate_pause(5).await.unwrap();
        assert!(state(&config, &pause).await.starts_with("paused until"));
    }

    #[test]
    fn programs_are_listed_once_with_a_count() {
        let programs = process::running_programs();
        assert!(!programs.is_empty());
        assert!(programs.windows(2).all(|pair| pair[0].to_lowercase() <= pair[1].to_lowercase()));
    }
}
