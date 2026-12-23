use std::collections::HashMap;
use std::process::Command;
use std::sync::Mutex;

use tracing::{error, info, warn};

const BACKUP_PATH: &str = r"C:\ProgramData\ContentFilter\dns_backup.json";
const LOCAL_DNS: &str = "127.0.0.1";

static ORIGINAL_DNS: Mutex<Option<HashMap<String, Vec<String>>>> = Mutex::new(None);

pub fn redirect_all_adapters() {
    let adapters = get_active_adapters();
    if adapters.is_empty() {
        warn!("No active network adapters found");
        return;
    }

    // After a crash the adapters still point at us, so the original servers exist only in the saved file.
    let mut backup = saved_backup().unwrap_or_default();

    for adapter in &adapters {
        match get_adapter_dns(adapter) {
            Ok(servers) if servers.is_empty() => {
                backup.entry(adapter.clone()).or_insert_with(|| vec!["dhcp".into()]);
            }
            Ok(servers) => {
                info!(adapter = %adapter, dns = ?servers, "Saving original DNS");
                backup.insert(adapter.clone(), servers);
            }
            Err(e) => {
                warn!(adapter = %adapter, error = %e, "Failed to read DNS, using DHCP fallback");
                backup.insert(adapter.clone(), vec!["dhcp".into()]);
            }
        }

        if let Err(e) = set_adapter_dns(adapter, LOCAL_DNS) {
            error!(adapter = %adapter, error = %e, "Failed to redirect DNS");
        } else {
            info!(adapter = %adapter, "DNS redirected to {LOCAL_DNS}");
        }
    }

    if let Ok(json) = serde_json::to_string_pretty(&backup) {
        let _ = std::fs::write(BACKUP_PATH, &json);
    }

    *ORIGINAL_DNS.lock().unwrap() = Some(backup);
}

fn saved_backup() -> Option<HashMap<String, Vec<String>>> {
    serde_json::from_str(&std::fs::read_to_string(BACKUP_PATH).ok()?).ok()
}

/// Used by uninstall, after the service has stopped. Returns true if no adapter still points at us.
pub fn cleanup() -> bool {
    let points_at_us = |adapter: &String| matches!(get_adapter_dns(adapter), Ok(s) if s.is_empty());
    // A clean stop has already restored DNS and removed the backup; restoring again would undo static DNS.
    if saved_backup().is_some() || get_active_adapters().iter().any(points_at_us) {
        restore_all_adapters();
    }
    let _ = Command::new("ipconfig").arg("/flushdns").output();
    !get_active_adapters().iter().any(points_at_us)
}

pub fn restore_all_adapters() {
    let backup = ORIGINAL_DNS.lock().unwrap().take().or_else(saved_backup);

    let Some(backup) = backup else {
        warn!("No DNS backup found, resetting adapters to DHCP");
        for adapter in &get_active_adapters() {
            let _ = set_adapter_dhcp(adapter);
        }
        return;
    };

    for (adapter, servers) in &backup {
        if servers.is_empty() || servers.first().map(|s| s.as_str()) == Some("dhcp") {
            if let Err(e) = set_adapter_dhcp(adapter) {
                error!(adapter = %adapter, error = %e, "Failed to restore DHCP");
            } else {
                info!(adapter = %adapter, "Restored DNS to DHCP");
            }
        } else {
            if let Err(e) = set_adapter_static_dns(adapter, servers) {
                error!(adapter = %adapter, error = %e, "Failed to restore static DNS");
                let _ = set_adapter_dhcp(adapter);
            } else {
                info!(adapter = %adapter, dns = ?servers, "Restored original DNS");
            }
        }
    }

    let _ = std::fs::remove_file(BACKUP_PATH);
}

fn get_active_adapters() -> Vec<String> {
    let output = Command::new("netsh")
        .args(["interface", "show", "interface"])
        .output();

    let Ok(output) = output else { return Vec::new() };
    let text = String::from_utf8_lossy(&output.stdout);

    text.lines()
        .filter(|line| line.contains("Connected"))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                Some(parts[3..].join(" "))
            } else {
                None
            }
        })
        .collect()
}

/// Empty means the adapter points only at the filter.
fn get_adapter_dns(adapter: &str) -> Result<Vec<String>, String> {
    let output = Command::new("netsh")
        .args(["interface", "ipv4", "show", "dnsservers", adapter])
        .output()
        .map_err(|e| e.to_string())?;

    let text = String::from_utf8_lossy(&output.stdout);

    if text.contains("DHCP") || text.contains("dhcp") {
        return Ok(vec!["dhcp".into()]);
    }

    parse_static_dns(&text)
}

fn parse_static_dns(text: &str) -> Result<Vec<String>, String> {
    let mut points_at_us = false;
    let servers: Vec<String> = text
        .lines()
        .filter_map(|line| {
            // The first server follows the label on the same line; the rest are on their own lines.
            let ip = line.split_whitespace().find(|w| w.parse::<std::net::Ipv4Addr>().is_ok())?;
            if ip == LOCAL_DNS {
                points_at_us = true;
                return None;
            }
            Some(ip.to_string())
        })
        .collect();

    if servers.is_empty() && !points_at_us {
        Ok(vec!["dhcp".into()])
    } else {
        Ok(servers)
    }
}

fn set_adapter_dns(adapter: &str, dns: &str) -> Result<(), String> {
    let status = Command::new("netsh")
        .args([
            "interface", "ipv4", "set", "dnsservers",
            adapter, "static", dns, "primary", "validate=no",
        ])
        .output()
        .map_err(|e| e.to_string())?;

    if !status.status.success() {
        return Err(String::from_utf8_lossy(&status.stderr).to_string());
    }
    Ok(())
}

fn set_adapter_dhcp(adapter: &str) -> Result<(), String> {
    let status = Command::new("netsh")
        .args([
            "interface", "ipv4", "set", "dnsservers",
            adapter, "dhcp",
        ])
        .output()
        .map_err(|e| e.to_string())?;

    if !status.status.success() {
        return Err(String::from_utf8_lossy(&status.stderr).to_string());
    }
    Ok(())
}

fn set_adapter_static_dns(adapter: &str, servers: &[String]) -> Result<(), String> {
    if servers.is_empty() {
        return set_adapter_dhcp(adapter);
    }

    set_adapter_dns(adapter, &servers[0])?;

    for server in &servers[1..] {
        let status = Command::new("netsh")
            .args([
                "interface", "ipv4", "add", "dnsservers",
                adapter, server, "validate=no",
            ])
            .output()
            .map_err(|e| e.to_string())?;

        if !status.status.success() {
            warn!(adapter = %adapter, dns = %server, "Failed to add secondary DNS");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(servers: &str) -> Vec<String> {
        parse_static_dns(&format!(
            "\nConfiguration for interface \"Ethernet\"\n    Statically Configured DNS Servers:    {servers}\n    Register with which suffix:           Primary only\n"
        ))
        .unwrap()
    }

    #[test]
    fn reads_every_static_server_and_ignores_our_own() {
        assert_eq!(parse("9.9.9.9\n                                          8.8.8.8"), ["9.9.9.9", "8.8.8.8"]);
        assert!(parse("127.0.0.1").is_empty());
        assert_eq!(parse("None"), ["dhcp"]);
    }
}
