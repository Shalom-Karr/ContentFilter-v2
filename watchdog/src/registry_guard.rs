use sha2::{Digest, Sha256};
use std::fs;
use tracing::{info, warn};
use windows::Win32::System::Registry::*;
use windows::core::{PCWSTR, PWSTR};

const DNS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
const PROXY_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";

fn wide_string(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub struct RegistryBaseline {
    dns_entries: Vec<(String, Option<String>)>,
    proxy_enabled: u32,
    proxy_server: Option<String>,
    hosts_hash: [u8; 32],
    hosts_content: Vec<u8>,
}

impl RegistryBaseline {
    pub fn capture() -> Result<Self, Box<dyn std::error::Error>> {
        let dns_entries = capture_dns_nameservers()?;
        let (proxy_enabled, proxy_server) = capture_proxy_settings()?;
        let hosts_content = fs::read(HOSTS_PATH).unwrap_or_default();
        let hosts_hash = sha256(&hosts_content);

        info!(
            "Baseline captured: {} DNS interfaces, proxy_enabled={}, hosts_hash={}",
            dns_entries.len(),
            proxy_enabled,
            hex::encode(hosts_hash)
        );

        Ok(Self {
            dns_entries,
            proxy_enabled,
            proxy_server,
            hosts_hash,
            hosts_content,
        })
    }

    pub fn enforce(&self) -> Result<(), Box<dyn std::error::Error>> {
        self.enforce_dns()?;
        self.enforce_proxy()?;
        Ok(())
    }

    fn enforce_dns(&self) -> Result<(), Box<dyn std::error::Error>> {
        let current = capture_dns_nameservers()?;

        for (iface, baseline_ns) in &self.dns_entries {
            let current_ns = current
                .iter()
                .find(|(i, _)| i == iface)
                .map(|(_, ns)| ns.clone())
                .unwrap_or(None);

            if &current_ns != baseline_ns {
                warn!(
                    "DNS tampered on interface {}: {:?} -> {:?}, reverting",
                    iface, baseline_ns, current_ns
                );
                set_dns_nameserver(iface, baseline_ns.as_deref())?;
            }
        }

        Ok(())
    }

    fn enforce_proxy(&self) -> Result<(), Box<dyn std::error::Error>> {
        let (current_enabled, current_server) = capture_proxy_settings()?;

        if current_enabled != self.proxy_enabled || current_server != self.proxy_server {
            warn!(
                "Proxy tampered: enabled {}->{}  server {:?}->{:?}, reverting",
                self.proxy_enabled, current_enabled, self.proxy_server, current_server
            );
            set_proxy_settings(self.proxy_enabled, self.proxy_server.as_deref())?;
        }

        Ok(())
    }

    pub fn enforce_hosts(&self) -> Result<(), Box<dyn std::error::Error>> {
        let current = fs::read(HOSTS_PATH).unwrap_or_default();
        let current_hash = sha256(&current);

        if current_hash != self.hosts_hash {
            warn!("Hosts file tampered, restoring baseline");
            fs::write(HOSTS_PATH, &self.hosts_content)?;
            info!("Hosts file restored");
        }

        Ok(())
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn capture_dns_nameservers() -> Result<Vec<(String, Option<String>)>, Box<dyn std::error::Error>> {
    let mut results = Vec::new();

    unsafe {
        let key_path = wide_string(DNS_KEY);
        let mut interfaces_key = HKEY::default();

        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            0,
            KEY_READ,
            &mut interfaces_key,
        );
        if status.is_err() {
            return Ok(results);
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 256];
            let mut name_len = name_buf.len() as u32;

            let status = RegEnumKeyExW(
                interfaces_key,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if status.is_err() {
                break;
            }

            let iface_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let ns = read_registry_string(
                interfaces_key,
                &iface_name,
                "NameServer",
            );
            results.push((iface_name, ns));
            index += 1;
        }

        let _ = RegCloseKey(interfaces_key);
    }

    Ok(results)
}

fn read_registry_string(parent: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let subkey_w = wide_string(subkey);
        let mut key = HKEY::default();

        let status = RegOpenKeyExW(
            parent,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut key,
        );
        if status.is_err() {
            return None;
        }

        let value_w = wide_string(value_name);
        let mut data_type = REG_VALUE_TYPE::default();
        let mut data_size = 0u32;

        let status = RegQueryValueExW(
            key,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut data_size),
        );
        if status.is_err() || data_size == 0 {
            let _ = RegCloseKey(key);
            return None;
        }

        let mut buffer = vec![0u8; data_size as usize];
        let status = RegQueryValueExW(
            key,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buffer.as_mut_ptr()),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(key);

        if status.is_err() {
            return None;
        }

        // Convert UTF-16 LE bytes to string, strip trailing null
        let wide: Vec<u16> = buffer
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&wide);
        Some(s.trim_end_matches('\0').to_string())
    }
}

fn set_dns_nameserver(
    interface: &str,
    value: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    unsafe {
        let key_path = wide_string(&format!("{DNS_KEY}\\{interface}"));
        let mut key = HKEY::default();

        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key_path.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
        .ok()?;

        let value_name = wide_string("NameServer");
        match value {
            Some(v) => {
                let data: Vec<u16> = v.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = data.iter().flat_map(|w| w.to_le_bytes()).collect();
                RegSetValueExW(
                    key,
                    PCWSTR(value_name.as_ptr()),
                    0,
                    REG_SZ,
                    Some(&bytes),
                )
                .ok()?;
            }
            None => {
                let _ = RegDeleteValueW(key, PCWSTR(value_name.as_ptr()));
            }
        }

        let _ = RegCloseKey(key);
    }
    Ok(())
}

fn capture_proxy_settings() -> Result<(u32, Option<String>), Box<dyn std::error::Error>> {
    if let Some(user_key) = open_logged_in_user_hkcu() {
        let enabled = read_registry_dword(user_key, PROXY_KEY, "ProxyEnable").unwrap_or(0);
        let server = read_registry_string_direct(user_key, PROXY_KEY, "ProxyServer");
        unsafe { let _ = RegCloseKey(user_key); }
        Ok((enabled, server))
    } else {
        let enabled = read_registry_dword(HKEY_CURRENT_USER, PROXY_KEY, "ProxyEnable").unwrap_or(0);
        let server = read_registry_string_direct(HKEY_CURRENT_USER, PROXY_KEY, "ProxyServer");
        Ok((enabled, server))
    }
}

fn open_logged_in_user_hkcu() -> Option<HKEY> {
    unsafe {
        let users_key_path = wide_string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList");
        let mut profiles_key = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(users_key_path.as_ptr()),
            0,
            KEY_READ,
            &mut profiles_key,
        );
        if status.is_err() {
            return None;
        }

        let mut index = 0u32;
        let mut result_key: Option<HKEY> = None;
        loop {
            let mut name_buf = vec![0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let status = RegEnumKeyExW(
                profiles_key,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if status.is_err() {
                break;
            }
            let sid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if sid.starts_with("S-1-5-21-") {
                let sid_path = wide_string(&sid);
                let mut user_key = HKEY::default();
                let open_status = RegOpenKeyExW(
                    HKEY_USERS,
                    PCWSTR(sid_path.as_ptr()),
                    0,
                    KEY_READ,
                    &mut user_key,
                );
                if open_status.is_ok() {
                    let _ = RegCloseKey(profiles_key);
                    result_key = Some(user_key);
                    break;
                }
            }
            index += 1;
        }
        if result_key.is_none() {
            let _ = RegCloseKey(profiles_key);
        }
        result_key
    }
}

fn read_registry_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let subkey_w = wide_string(subkey);
        let mut key = HKEY::default();

        let status = RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut key);
        if status.is_err() {
            return None;
        }

        let value_w = wide_string(value_name);
        let mut data = 0u32;
        let mut data_size = std::mem::size_of::<u32>() as u32;
        let mut data_type = REG_VALUE_TYPE::default();

        let status = RegQueryValueExW(
            key,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut data_size),
        );
        let _ = RegCloseKey(key);

        if status.is_err() {
            return None;
        }
        Some(data)
    }
}

fn read_registry_string_direct(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let subkey_w = wide_string(subkey);
        let mut key = HKEY::default();

        let status = RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut key);
        if status.is_err() {
            return None;
        }

        let result = read_string_value(key, value_name);
        let _ = RegCloseKey(key);
        result
    }
}

unsafe fn read_string_value(key: HKEY, value_name: &str) -> Option<String> {
    let value_w = wide_string(value_name);
    let mut data_type = REG_VALUE_TYPE::default();
    let mut data_size = 0u32;

    let status = RegQueryValueExW(
        key,
        PCWSTR(value_w.as_ptr()),
        None,
        Some(&mut data_type),
        None,
        Some(&mut data_size),
    );
    if status.is_err() || data_size == 0 {
        return None;
    }

    let mut buffer = vec![0u8; data_size as usize];
    let status = RegQueryValueExW(
        key,
        PCWSTR(value_w.as_ptr()),
        None,
        Some(&mut data_type),
        Some(buffer.as_mut_ptr()),
        Some(&mut data_size),
    );
    if status.is_err() {
        return None;
    }

    let wide: Vec<u16> = buffer
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&wide);
    Some(s.trim_end_matches('\0').to_string())
}

fn set_proxy_settings(
    enabled: u32,
    server: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    unsafe {
        let root = open_logged_in_user_hkcu().unwrap_or(HKEY_CURRENT_USER);
        let key_path = wide_string(PROXY_KEY);
        let mut key = HKEY::default();

        let open_result = RegOpenKeyExW(
            root,
            PCWSTR(key_path.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut key,
        );
        if root != HKEY_CURRENT_USER {
            let _ = RegCloseKey(root);
        }
        open_result.ok()?;

        let enabled_name = wide_string("ProxyEnable");
        RegSetValueExW(
            key,
            PCWSTR(enabled_name.as_ptr()),
            0,
            REG_DWORD,
            Some(&enabled.to_le_bytes()),
        )
        .ok()?;

        let server_name = wide_string("ProxyServer");
        match server {
            Some(s) => {
                let data: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = data.iter().flat_map(|w| w.to_le_bytes()).collect();
                RegSetValueExW(key, PCWSTR(server_name.as_ptr()), 0, REG_SZ, Some(&bytes))
                    .ok()?;
            }
            None => {
                let _ = RegDeleteValueW(key, PCWSTR(server_name.as_ptr()));
            }
        }

        let _ = RegCloseKey(key);
    }
    Ok(())
}
