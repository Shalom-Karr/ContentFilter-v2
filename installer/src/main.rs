use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{CreateFontIndirectW, HBRUSH, LOGFONTW};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::*;

const API_BASE: &str = "https://filter.shalomkarr.com";
const INSTALL_DIR: &str = r"C:\Program Files\ShalomKarr Filter";
const DATA_DIR: &str = r"C:\ProgramData\ContentFilter";
const RELEASE_BASE: &str =
    "https://github.com/Shalom-Karr/ContentFilter-v2/releases/latest/download";
const AGENT_SVC: &str = "ContentFilterAgent";
const WATCHDOG_SVC: &str = "ContentFilterWatchdog";

const IDC_KEY_EDIT: i32 = 101;
const IDC_INSTALL_BTN: i32 = 102;
const IDC_STATUS_LABEL: i32 = 103;

const WM_INSTALL_DONE: u32 = WM_USER + 1;
const WM_INSTALL_FAIL: u32 = WM_USER + 2;

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn main() {
    if !is_elevated() {
        relaunch_elevated();
        return;
    }

    unsafe { run_gui() };
}

fn is_elevated() -> bool {
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = windows::Win32::Foundation::CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

fn relaunch_elevated() {
    let exe = std::env::current_exe().unwrap_or_default();
    let exe_w = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    unsafe {
        windows::Win32::UI::Shell::ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

unsafe fn run_gui() {
    let instance = GetModuleHandleW(PCWSTR::null()).unwrap();
    let class_name = wide("ShalomKarrSetup");

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(wnd_proc),
        hInstance: instance.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH(
            (windows::Win32::Graphics::Gdi::COLOR_WINDOW.0 + 1) as *mut _
        ),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    RegisterClassExW(&wc);

    let title = wide("ShalomKarr Filter Setup");
    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(class_name.as_ptr()),
        PCWSTR(title.as_ptr()),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        480,
        340,
        HWND::default(),
        HMENU::default(),
        instance,
        None,
    )
    .unwrap();

    let _ = ShowWindow(hwnd, SW_SHOWNORMAL);

    let mut msg = MSG::default();
    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            create_controls(hwnd);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if id == IDC_INSTALL_BTN && code == 0 {
                on_install_click(hwnd);
            }
            LRESULT(0)
        }
        WM_INSTALL_DONE => {
            set_status(hwnd, "Installation complete! You can close this window.");
            enable_button(hwnd, true);
            LRESULT(0)
        }
        WM_INSTALL_FAIL => {
            set_status(hwnd, "Installation failed. Check the activation key and try again.");
            enable_button(hwnd, true);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn create_controls(hwnd: HWND) {
    let instance = GetModuleHandleW(PCWSTR::null()).unwrap();

    let mut lf = LOGFONTW::default();
    lf.lfHeight = -16;
    lf.lfWeight = 400;
    let face = wide("Segoe UI");
    lf.lfFaceName[..face.len().min(32)].copy_from_slice(&face[..face.len().min(32)]);
    let font = CreateFontIndirectW(&lf);

    let mut lf_bold = lf;
    lf_bold.lfWeight = 700;
    lf_bold.lfHeight = -20;
    let font_title = CreateFontIndirectW(&lf_bold);

    let title_label = create_static(hwnd, instance, "ShalomKarr Filter", 30, 20, 400, 32);
    SendMessageW(title_label, WM_SETFONT, WPARAM(font_title.0 as usize), LPARAM(1));

    let desc = create_static(
        hwnd,
        instance,
        "Enter your activation key from the account page to connect this device.",
        30,
        60,
        420,
        40,
    );
    SendMessageW(desc, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));

    let key_label = create_static(hwnd, instance, "Activation Key:", 30, 115, 140, 24);
    SendMessageW(key_label, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));

    let edit_class = wide("EDIT");
    let key_edit = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        PCWSTR(edit_class.as_ptr()),
        PCWSTR::null(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
        30,
        140,
        400,
        28,
        hwnd,
        HMENU(IDC_KEY_EDIT as _),
        instance, // HMODULE auto-converts to HINSTANCE
        None,
    )
    .unwrap();
    SendMessageW(key_edit, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));

    let btn_class = wide("BUTTON");
    let btn_text = wide("Install");
    let btn = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(btn_class.as_ptr()),
        PCWSTR(btn_text.as_ptr()),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WINDOW_STYLE(BS_DEFPUSHBUTTON as u32),
        30,
        185,
        400,
        36,
        hwnd,
        HMENU(IDC_INSTALL_BTN as _),
        instance, // HMODULE auto-converts to HINSTANCE
        None,
    )
    .unwrap();
    SendMessageW(btn, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));

    let status_label = create_static(hwnd, instance, "", 30, 235, 400, 48);
    SendMessageW(status_label, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
    SetWindowLongW(status_label, GWL_ID, IDC_STATUS_LABEL);
}

unsafe fn create_static(
    parent: HWND,
    instance: HMODULE,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> HWND {
    let class = wide("STATIC");
    let txt = wide(text);
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(class.as_ptr()),
        PCWSTR(txt.as_ptr()),
        WS_CHILD | WS_VISIBLE,
        x,
        y,
        w,
        h,
        parent,
        HMENU::default(),
        instance,
        None,
    )
    .unwrap()
}

unsafe fn set_status(hwnd: HWND, text: &str) {
    let label = GetDlgItem(hwnd, IDC_STATUS_LABEL).unwrap();
    let txt = wide(text);
    SetWindowTextW(label, PCWSTR(txt.as_ptr())).unwrap();
}

unsafe fn enable_button(hwnd: HWND, enable: bool) {
    let btn = GetDlgItem(hwnd, IDC_INSTALL_BTN).unwrap();
    let style = GetWindowLongW(btn, GWL_STYLE) as u32;
    let new_style = if enable {
        style & !WS_DISABLED.0
    } else {
        style | WS_DISABLED.0
    };
    SetWindowLongW(btn, GWL_STYLE, new_style as i32);
    let _ = windows::Win32::Graphics::Gdi::InvalidateRect(btn, None, true);
}

unsafe fn get_edit_text(hwnd: HWND, id: i32) -> String {
    let edit = GetDlgItem(hwnd, id).unwrap();
    let len = GetWindowTextLengthW(edit) as usize;
    if len == 0 {
        return String::new();
    }
    let mut buf = vec![0u16; len + 1];
    GetWindowTextW(edit, &mut buf);
    String::from_utf16_lossy(&buf[..len])
}

unsafe fn on_install_click(hwnd: HWND) {
    let key = get_edit_text(hwnd, IDC_KEY_EDIT).trim().to_string();
    if key.is_empty() {
        set_status(hwnd, "Please enter your activation key.");
        return;
    }

    enable_button(hwnd, false);
    set_status(hwnd, "Validating activation key...");

    let hwnd_raw = hwnd.0 as usize;
    std::thread::spawn(move || {
        let result = do_install(&key, hwnd_raw);
        let msg = if result.is_ok() {
            WM_INSTALL_DONE
        } else {
            WM_INSTALL_FAIL
        };
        unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as _), msg, WPARAM(0), LPARAM(0));
        }
    });
}

fn do_install(activation_key: &str, hwnd_raw: usize) -> Result<(), Box<dyn std::error::Error>> {
    update_status(hwnd_raw, "Validating activation key...");
    let device_info = validate_key(activation_key)?;

    update_status(hwnd_raw, "Creating directories...");
    std::fs::create_dir_all(INSTALL_DIR)?;
    std::fs::create_dir_all(DATA_DIR)?;

    update_status(hwnd_raw, "Downloading agent...");
    download_file(
        &format!("{RELEASE_BASE}/content-filter-agent.exe"),
        &format!("{INSTALL_DIR}\\content-filter-agent.exe"),
    )?;

    update_status(hwnd_raw, "Downloading watchdog...");
    download_file(
        &format!("{RELEASE_BASE}/content-filter-watchdog.exe"),
        &format!("{INSTALL_DIR}\\content-filter-watchdog.exe"),
    )?;

    update_status(hwnd_raw, "Writing configuration...");
    write_config(&device_info)?;

    update_status(hwnd_raw, "Installing services...");
    install_services()?;

    update_status(hwnd_raw, "Starting services...");
    start_services()?;

    Ok(())
}

fn update_status(hwnd_raw: usize, text: &str) {
    let txt = wide(text);
    unsafe {
        let hwnd = HWND(hwnd_raw as _);
        if let Ok(label) = GetDlgItem(hwnd, IDC_STATUS_LABEL) {
            let _ = SetWindowTextW(label, PCWSTR(txt.as_ptr()));
        }
    }
}

#[derive(serde::Deserialize)]
struct DeviceInfo {
    device_id: String,
    account_id: String,
}

fn validate_key(key: &str) -> Result<DeviceInfo, Box<dyn std::error::Error>> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    let resp = client
        .post(&format!("{API_BASE}/api/devices/activate"))
        .json(&serde_json::json!({
            "activation_key": key,
            "hostname": hostname(),
        }))
        .send()?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        return Err(format!("Activation failed (HTTP {status}): {body}").into());
    }

    Ok(resp.json()?)
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Unknown".into())
}

fn download_file(url: &str, dest: &str) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()?;

    let resp = client.get(url).send()?;
    if !resp.status().is_success() {
        return Err(format!("Download failed: HTTP {}", resp.status()).into());
    }

    let bytes = resp.bytes()?;
    std::fs::write(dest, &bytes)?;
    Ok(())
}

fn write_config(device: &DeviceInfo) -> Result<(), Box<dyn std::error::Error>> {
    let config = serde_json::json!({
        "device_id": device.device_id,
        "account_id": device.account_id,
        "api_endpoint": API_BASE,
        "dns_upstream": "1.1.1.3",
        "categories": ["Adult", "Gambling", "Malware", "Drugs", "Proxy"],
        "whitelisted_domains": [],
        "blacklisted_domains": [],
        "blocked_apps": [],
        "schedules": [],
        "pin_hash": null,
        "max_pause_minutes": 0,
        "pin_permissions": []
    });

    let path = Path::new(DATA_DIR).join("config.json");
    std::fs::write(&path, serde_json::to_string_pretty(&config)?)?;
    Ok(())
}

fn install_services() -> Result<(), Box<dyn std::error::Error>> {
    let agent_path = format!("{INSTALL_DIR}\\content-filter-agent.exe");
    let watchdog_path = format!("{INSTALL_DIR}\\content-filter-watchdog.exe");

    run_sc("create", AGENT_SVC, &agent_path, "ShalomKarr Content Filter")?;
    run_sc(
        "create",
        WATCHDOG_SVC,
        &watchdog_path,
        "ShalomKarr Content Filter Watchdog",
    )?;

    Command::new("sc")
        .args(["config", AGENT_SVC, "start=", "auto"])
        .output()?;
    Command::new("sc")
        .args(["config", WATCHDOG_SVC, "start=", "auto"])
        .output()?;

    Command::new("sc")
        .args([
            "failure", AGENT_SVC, "reset=", "86400", "actions=",
            "restart/5000/restart/10000/restart/30000",
        ])
        .output()?;
    Command::new("sc")
        .args([
            "failure", WATCHDOG_SVC, "reset=", "86400", "actions=",
            "restart/5000/restart/10000/restart/30000",
        ])
        .output()?;

    Ok(())
}

fn run_sc(
    action: &str,
    name: &str,
    bin_path: &str,
    display_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("sc")
        .args([
            action,
            name,
            &format!("binPath= \"{}\"", bin_path),
            &format!("DisplayName= \"{}\"", display_name),
            "start=", "auto",
        ])
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("already exists") {
            return Err(format!("sc {action} {name} failed: {stderr}").into());
        }
    }
    Ok(())
}

fn start_services() -> Result<(), Box<dyn std::error::Error>> {
    let _ = Command::new("sc").args(["start", WATCHDOG_SVC]).output();
    let _ = Command::new("sc").args(["start", AGENT_SVC]).output();
    Ok(())
}
