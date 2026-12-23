#![windows_subsystem = "windows"]

mod update;

use std::ffi::OsStr;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use windows::core::{Interface, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, EM_SETSEL, ICC_PROGRESS_CLASS, INITCOMMONCONTROLSEX,
};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::*;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const INSTALL_DIR: &str = r"C:\Program Files\ShalomKarr Filter";
const DATA_DIR: &str = r"C:\ProgramData\ContentFilter";
const BLOCKLISTS_DIR: &str = r"C:\ProgramData\ContentFilter\blocklists";
// Test builds set these variables at compile time to use a local server.
const SERVER: &str = match option_env!("FILTER_SERVER") {
    Some(url) => url,
    None => "https://filter.shalomkarr.com",
};
const DOWNLOAD_BASE: &str = match option_env!("FILTER_DOWNLOADS") {
    Some(url) => url,
    None => "https://github.com/Shalom-Karr/ContentFilter-v2/releases/latest/download",
};

// Control IDs
const ID_EDIT_KEY: i32 = 101;
const ID_BTN_NEXT: i32 = 102;
const ID_BTN_FINISH: i32 = 103;
const ID_PROGRESS: i32 = 120;

// Custom window messages (WM_APP = 0x8000)
const WM_STEP_BEGIN: u32 = 0x8000;
const WM_STEP_DONE: u32 = 0x8001;
const WM_ALL_DONE: u32 = 0x8002;
const WM_INSTALL_ERR: u32 = 0x8003;

// Progress bar control messages
const PBM_SETRANGE32: u32 = 0x0406;
const PBM_SETPOS: u32 = 0x0402;

// Colors (COLORREF is 0x00BBGGRR)
const CLR_BLUE: u32 = 0x00EB6325; // #2563EB
const CLR_BLUE_DARK: u32 = 0x00C94F1E; // #1E4FC9 (pressed state)
const CLR_WHITE: u32 = 0x00FFFFFF;
const CLR_TEXT_DARK: u32 = 0x00333333;

// Window geometry
const WIN_W: i32 = 500;
const WIN_H: i32 = 450;
const HEADER_H: i32 = 80;

// Install steps
const TOTAL_STEPS: usize = 7;
const INSTALL_STEPS: [&str; TOTAL_STEPS] = [
    "Activating device",
    "Creating directories",
    "Downloading content-filter-agent.exe",
    "Downloading content-filter-watchdog.exe",
    "Writing configuration",
    "Installing services",
    "Starting services",
];
const UNINSTALL_STEPS: [&str; TOTAL_STEPS] = [
    "Checking the uninstall code",
    "Stopping the filter",
    "Restoring internet settings",
    "Removing services",
    "Removing browser settings",
    "Restoring Windows features",
    "Removing files",
];

const UNINSTALL_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ShalomKarrFilter";
const FEATURES_VALUE: &str = "DisabledFeatures";
const EXTENSION_ID: &str = "oeimefkgdpkbmfmfdemdcdlbmhmlbjob";
const CREATE_NO_WINDOW: u32 = 0x08000000;

static UNINSTALLED: AtomicBool = AtomicBool::new(false);

/// Child programs must never flash a console window.
fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

fn step_name(step: usize) -> &'static str {
    if should_uninstall() { UNINSTALL_STEPS[step] } else { INSTALL_STEPS[step] }
}

// ---------------------------------------------------------------------------
// Application state (stored via GWLP_USERDATA on the main window)
// ---------------------------------------------------------------------------

struct AppState {
    hinstance: HMODULE,
    // Header (always visible)
    lbl_title: HWND,
    lbl_subtitle: HWND,
    // Screen 1 -- Welcome
    lbl_key: HWND,
    edit_key: HWND,
    btn_next: HWND,
    // Screen 2 -- Installing
    lbl_steps: [HWND; TOTAL_STEPS],
    progress: HWND,
    // Screen 3 -- Done
    lbl_complete: HWND,
    lbl_device: HWND,
    btn_finish: HWND,
    // GDI resources
    font_title: HFONT,
    font_subtitle: HFONT,
    font_normal: HFONT,
    font_heading: HFONT,
    white_brush: HBRUSH,
    blue_brush: HBRUSH,
    // Runtime state
    screen: u32,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            hinstance: HMODULE::default(),
            lbl_title: HWND::default(),
            lbl_subtitle: HWND::default(),
            lbl_key: HWND::default(),
            edit_key: HWND::default(),
            btn_next: HWND::default(),
            lbl_steps: [HWND::default(); TOTAL_STEPS],
            progress: HWND::default(),
            lbl_complete: HWND::default(),
            lbl_device: HWND::default(),
            btn_finish: HWND::default(),
            font_title: HFONT::default(),
            font_subtitle: HFONT::default(),
            font_normal: HFONT::default(),
            font_heading: HFONT::default(),
            white_brush: HBRUSH::default(),
            blue_brush: HBRUSH::default(),
            screen: 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn is_valid_hex_key(s: &str) -> bool {
    let s = s.trim();
    s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(serde::Deserialize)]
struct ActivateResponse {
    device_id: String,
    account_id: String,
    device_token: String,
}

fn activate_key(key: &str) -> Result<ActivateResponse, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".into());

    let body = serde_json::json!({
        "activation_key": key.trim(),
        "hostname": hostname
    });

    let resp = client
        .post(format!("{SERVER}/api/devices/activate"))
        .json(&body)
        .send()
        .map_err(|e| format!("Failed to reach server:\n{}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().unwrap_or_default();
        return Err(format!(
            "Activation failed (HTTP {}):\n{}",
            status,
            text
        ));
    }

    resp.json::<ActivateResponse>()
        .map_err(|e| format!("Invalid server response: {}", e))
}

fn make_font(height: i32, weight: i32) -> HFONT {
    let mut lf = LOGFONTW::default();
    lf.lfHeight = height;
    lf.lfWeight = weight;
    lf.lfQuality = FONT_QUALITY(5); // CLEARTYPE_QUALITY
    let face = wide("Segoe UI");
    let n = face.len().min(32);
    lf.lfFaceName[..n].copy_from_slice(&face[..n]);
    unsafe { CreateFontIndirectW(&lf) }
}

// ---------------------------------------------------------------------------
// Admin privilege check
// ---------------------------------------------------------------------------

fn is_elevated() -> bool {
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        let _ = CloseHandle(token);
        ok.is_ok() && elevation.TokenIsElevated != 0
    }
}

// ---------------------------------------------------------------------------
// UI creation helpers
// ---------------------------------------------------------------------------

unsafe fn create_static(
    parent: HWND,
    inst: HMODULE,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    extra: u32,
) -> HWND {
    let cls = wide("STATIC");
    let txt = wide(text);
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(txt.as_ptr()),
        WINDOW_STYLE(WS_CHILD.0 | extra),
        x,
        y,
        w,
        h,
        parent,
        HMENU::default(),
        inst,
        None,
    )
    .unwrap_or_default()
}

unsafe fn create_owner_button(
    parent: HWND,
    inst: HMODULE,
    text: &str,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: i32,
) -> HWND {
    let cls = wide("BUTTON");
    let txt = wide(text);
    CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(cls.as_ptr()),
        PCWSTR(txt.as_ptr()),
        // BS_OWNERDRAW = 0x000B
        WINDOW_STYLE(WS_CHILD.0 | WS_TABSTOP.0 | 0x000B),
        x,
        y,
        w,
        h,
        parent,
        HMENU(id as _),
        inst,
        None,
    )
    .unwrap_or_default()
}

unsafe fn set_ctrl_font(ctrl: HWND, font: HFONT) {
    SendMessageW(ctrl, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
}

unsafe fn show_screen(state: &AppState, screen: u32) {
    let sw = |h: HWND, vis: bool| {
        let _ = ShowWindow(h, if vis { SW_SHOW } else { SW_HIDE });
    };

    // Screen 1 -- Welcome
    let s1 = screen == 1;
    sw(state.lbl_key, s1);
    sw(state.edit_key, s1);
    sw(state.btn_next, s1);

    // Screen 2 -- Installing
    let s2 = screen == 2;
    for h in &state.lbl_steps {
        sw(*h, s2);
    }
    sw(state.progress, s2);

    // Screen 3 -- Done
    let s3 = screen == 3;
    sw(state.lbl_complete, s3);
    sw(state.lbl_device, s3);
    sw(state.btn_finish, s3);

    // The keyboard goes where the user needs it, including after a retry.
    if screen == 1 {
        let _ = SetFocus(state.edit_key);
        SendMessageW(state.edit_key, EM_SETSEL, WPARAM(0), LPARAM(-1));
    } else if screen == 3 {
        let _ = SetFocus(state.btn_finish);
    }
}

unsafe fn create_controls(hwnd: HWND, state: &mut AppState) {
    let inst = state.hinstance;

    // ---- Fonts ----
    state.font_title = make_font(-28, 700);
    state.font_subtitle = make_font(-15, 400);
    state.font_normal = make_font(-15, 400);
    state.font_heading = make_font(-22, 700);

    // ---- Brushes ----
    state.white_brush = CreateSolidBrush(COLORREF(CLR_WHITE));
    state.blue_brush = CreateSolidBrush(COLORREF(CLR_BLUE));

    // ---- Header (always visible) ----
    // SS_CENTER = 0x0001
    state.lbl_title = create_static(
        hwnd,
        inst,
        "ShalomKarr Filter",
        0,
        15,
        WIN_W,
        34,
        WS_VISIBLE.0 | 0x0001,
    );
    set_ctrl_font(state.lbl_title, state.font_title);

    state.lbl_subtitle = create_static(
        hwnd,
        inst,
        if should_uninstall() { "Remove the filter from this PC" } else { "Protect your browsing experience" },
        0,
        50,
        WIN_W,
        20,
        WS_VISIBLE.0 | 0x0001,
    );
    set_ctrl_font(state.lbl_subtitle, state.font_subtitle);

    // ---- Screen 1: Welcome ----
    state.lbl_key = create_static(
        hwnd, inst,
        if should_uninstall() { "Uninstall code from your dashboard" } else { "Activation Key" },
        100, 130, 300, 20, 0x0001,
    );
    set_ctrl_font(state.lbl_key, state.font_normal);

    let edit_cls = wide("EDIT");
    state.edit_key = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        PCWSTR(edit_cls.as_ptr()),
        PCWSTR::null(),
        // ES_AUTOHSCROLL = 0x0080
        WINDOW_STYLE(WS_CHILD.0 | WS_TABSTOP.0 | 0x0080),
        100,
        158,
        300,
        30,
        hwnd,
        HMENU(ID_EDIT_KEY as _),
        inst,
        None,
    )
    .unwrap_or_default();
    set_ctrl_font(state.edit_key, state.font_normal);

    state.btn_next = create_owner_button(hwnd, inst, "Next", 190, 370, 120, 42, ID_BTN_NEXT);
    set_ctrl_font(state.btn_next, state.font_normal);

    // ---- Screen 2: Installing ----
    for i in 0..TOTAL_STEPS {
        // SS_NOPREFIX = 0x0080
        state.lbl_steps[i] = create_static(
            hwnd,
            inst,
            "",
            50,
            100 + (i as i32) * 28,
            400,
            22,
            0x0080,
        );
        set_ctrl_font(state.lbl_steps[i], state.font_normal);
    }

    let pb_cls = wide("msctls_progress32");
    state.progress = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(pb_cls.as_ptr()),
        PCWSTR::null(),
        // PBS_SMOOTH = 0x0001
        WINDOW_STYLE(WS_CHILD.0 | 0x0001),
        50,
        316,
        400,
        24,
        hwnd,
        HMENU(ID_PROGRESS as _),
        inst,
        None,
    )
    .unwrap_or_default();
    SendMessageW(state.progress, PBM_SETRANGE32, WPARAM(0), LPARAM(100));

    // ---- Screen 3: Done ----
    state.lbl_complete =
        create_static(
            hwnd, inst,
            if should_uninstall() { "Filter removed" } else { "Installation Complete!" },
            0, 140, WIN_W, 32, 0x0001,
        );
    set_ctrl_font(state.lbl_complete, state.font_heading);

    state.lbl_device = create_static(hwnd, inst, "", 30, 200, WIN_W - 60, 100, 0x0001);
    set_ctrl_font(state.lbl_device, state.font_normal);

    state.btn_finish =
        create_owner_button(hwnd, inst, "Finish", 190, 370, 120, 42, ID_BTN_FINISH);
    set_ctrl_font(state.btn_finish, state.font_normal);

    // Show the first screen
    show_screen(state, 1);
}

// ---------------------------------------------------------------------------
// Owner-drawn button painting
// ---------------------------------------------------------------------------

unsafe fn draw_owner_button(lparam: LPARAM, state: &AppState) {
    let dis = &*(lparam.0 as *const DRAWITEMSTRUCT);
    let pressed = dis.itemState.0 & 0x0001 != 0; // ODS_SELECTED

    // Blue fill (darker when pressed)
    let bg = CreateSolidBrush(COLORREF(if pressed { CLR_BLUE_DARK } else { CLR_BLUE }));
    FillRect(dis.hDC, &dis.rcItem, bg);
    let _ = DeleteObject(bg);

    // White centered text
    SetTextColor(dis.hDC, COLORREF(CLR_WHITE));
    SetBkMode(dis.hDC, TRANSPARENT);
    let old_font = SelectObject(dis.hDC, HGDIOBJ(state.font_normal.0));

    let label = if dis.CtlID == ID_BTN_NEXT as u32 && should_uninstall() {
        "Uninstall"
    } else if dis.CtlID == ID_BTN_NEXT as u32 {
        "Next"
    } else {
        "Finish"
    };
    let mut tw: Vec<u16> = label.encode_utf16().collect();
    let mut rc = dis.rcItem;
    DrawTextW(
        dis.hDC,
        &mut tw,
        &mut rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    SelectObject(dis.hDC, old_font);

    // Focus rectangle
    if dis.itemState.0 & 0x0010 != 0 {
        // ODS_FOCUS
        let mut frc = dis.rcItem;
        frc.left += 3;
        frc.top += 3;
        frc.right -= 3;
        frc.bottom -= 3;
        let _ = DrawFocusRect(dis.hDC, &frc);
    }
}

// ---------------------------------------------------------------------------
// Background install thread
// ---------------------------------------------------------------------------

fn install_thread(hwnd_raw: isize, key: String) {
    let result = if should_uninstall() { run_uninstall(hwnd_raw, &key) } else { run_install(hwnd_raw, &key) };
    match result {
        Ok(()) => unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as _), WM_ALL_DONE, WPARAM(0), LPARAM(0));
        },
        Err(e) => {
            let ptr = Box::into_raw(Box::new(e));
            unsafe {
                let _ = PostMessageW(
                    HWND(hwnd_raw as _),
                    WM_INSTALL_ERR,
                    WPARAM(0),
                    LPARAM(ptr as isize),
                );
            }
        }
    }
}

fn post_step(hwnd_raw: isize, msg: u32, step: usize) {
    unsafe {
        let _ = PostMessageW(HWND(hwnd_raw as _), msg, WPARAM(step), LPARAM(0));
    }
    // Brief pause so the UI thread can paint the update
    thread::sleep(Duration::from_millis(80));
}

fn run_install(hwnd_raw: isize, key: &str) -> Result<(), String> {
    // Step 0 -- Validate and activate key with server
    post_step(hwnd_raw, WM_STEP_BEGIN, 0);
    if !is_valid_hex_key(key) {
        return Err(
            "Invalid activation key format.\n\n\
             The key should be a 32-character code from your\n\
             account dashboard (My Devices → Add Device)."
                .into(),
        );
    }
    // Keys work once, so a retry after a later step failed must reuse the first answer.
    static ACTIVATION: Mutex<Option<(String, ActivateResponse)>> = Mutex::new(None);
    let mut saved = ACTIVATION.lock().unwrap();
    if !saved.as_ref().is_some_and(|(used, _)| used == key) {
        *saved = Some((key.to_string(), activate_key(key)?));
    }
    let activation = &saved.as_ref().unwrap().1;
    post_step(hwnd_raw, WM_STEP_DONE, 0);

    // Step 1 -- Create directories
    post_step(hwnd_raw, WM_STEP_BEGIN, 1);
    std::fs::create_dir_all(INSTALL_DIR)
        .map_err(|e| format!("Failed to create {}:\n{}", INSTALL_DIR, e))?;
    std::fs::create_dir_all(DATA_DIR)
        .map_err(|e| format!("Failed to create {}:\n{}", DATA_DIR, e))?;
    std::fs::create_dir_all(BLOCKLISTS_DIR)
        .map_err(|e| format!("Failed to create {}:\n{}", BLOCKLISTS_DIR, e))?;
    protect_data_dir()?;
    post_step(hwnd_raw, WM_STEP_DONE, 1);

    // Step 2 -- Download agent
    post_step(hwnd_raw, WM_STEP_BEGIN, 2);
    let release = filter_release::verify(&download(filter_release::MANIFEST)?, &download(filter_release::SIGNATURE)?)?;
    install_file(&release, "content-filter-agent.exe")?;
    post_step(hwnd_raw, WM_STEP_DONE, 2);

    // Step 3 -- Download watchdog + tray app
    post_step(hwnd_raw, WM_STEP_BEGIN, 3);
    install_file(&release, "content-filter-watchdog.exe")?;
    install_file(&release, "ShalomKarrFilterTray.exe")?;
    post_step(hwnd_raw, WM_STEP_DONE, 3);

    // Step 4 -- Write config and seed blocklists
    post_step(hwnd_raw, WM_STEP_BEGIN, 4);
    write_config(activation)?;
    seed_blocklists()?;
    post_step(hwnd_raw, WM_STEP_DONE, 4);

    // Step 5 -- Install Windows services
    post_step(hwnd_raw, WM_STEP_BEGIN, 5);
    // First, so the filter can be removed even if a later step fails.
    register_uninstaller()?;
    create_start_menu_shortcut().unwrap_or_else(|e| {
        tracing_note(&format!("Warning: failed to create Start Menu entry: {e}"));
    });
    install_services()?;
    post_step(hwnd_raw, WM_STEP_DONE, 5);

    // Step 6 -- Start services
    post_step(hwnd_raw, WM_STEP_BEGIN, 6);
    start_services()?;
    // Register tray app to run at login for all users
    let tray_path = format!(r"{}\ShalomKarrFilterTray.exe", INSTALL_DIR);
    if Path::new(&tray_path).exists() {
        let _ = hidden_command("reg").args([
            "add", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "/v", "ShalomKarrFilter",
            "/t", "REG_SZ",
            "/d", &format!("\"{}\"", tray_path),
            "/f",
        ]).output();
    }
    install_extension_policy().unwrap_or_else(|e| {
        tracing_note(&format!("Warning: failed to set extension policy: {e}"));
    });
    disable_bypass_features();
    post_step(hwnd_raw, WM_STEP_DONE, 6);

    Ok(())
}

/// Only SYSTEM and administrators may open the folder: it holds the device token and the certificate key.
fn protect_data_dir() -> Result<(), String> {
    let failed = || format!("Failed to protect {DATA_DIR}");
    let icacls = |args: &[&str]| {
        let out = hidden_command("icacls").args(args).output();
        if out.is_ok_and(|o| o.status.success()) { Ok(()) } else { Err(failed()) }
    };
    let is_link = |path: &Path| std::fs::symlink_metadata(path).map_or(true, |m| m.file_attributes() & 0x400 != 0);

    // Any user can create this folder before we do, with their own permissions or links inside it.
    // Lock the folder first, so nothing can change while its contents are checked and reset.
    if is_link(Path::new(DATA_DIR)) {
        return Err(failed());
    }
    icacls(&[DATA_DIR, "/setowner", "*S-1-5-32-544"])?;
    icacls(&[DATA_DIR, "/reset"])?;
    icacls(&[DATA_DIR, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])?;

    let mut folders = vec![PathBuf::from(DATA_DIR)];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).map_err(|_| failed())? {
            let path = entry.map_err(|_| failed())?.path();
            if is_link(&path) {
                return Err(format!("{} is a link. Remove it and try again.", path.display()));
            }
            if path.is_dir() {
                folders.push(path);
            }
        }
    }
    let contents = format!(r"{DATA_DIR}\*");
    icacls(&[&contents, "/setowner", "*S-1-5-32-544", "/T"])?;
    icacls(&[&contents, "/reset", "/T"])
}

fn download(name: &str) -> Result<Vec<u8>, String> {
    let url = format!("{DOWNLOAD_BASE}/{name}");
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let resp = client.get(&url).send().map_err(|e| format!("Download request failed:\n{}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Download failed: HTTP {}\n{}", resp.status(), url));
    }
    let bytes = resp.bytes().map_err(|e| format!("Failed to read download body: {}", e))?;
    Ok(bytes.to_vec())
}

fn install_file(release: &filter_release::Manifest, name: &str) -> Result<(), String> {
    let data = download(name)?;
    release.check_file(name, &data)?;
    let dest = format!(r"{INSTALL_DIR}\{name}");
    std::fs::write(&dest, data).map_err(|e| format!("Failed to write {}:\n{}", dest, e))
}

fn write_config(activation: &ActivateResponse) -> Result<(), String> {
    let config = serde_json::json!({
        "device_id": activation.device_id,
        "account_id": activation.account_id,
        "device_token": activation.device_token,
        "api_endpoint": SERVER,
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

    let json = serde_json::to_string_pretty(&config).map_err(|e| format!("JSON error: {}", e))?;

    let path = Path::new(DATA_DIR).join("config.json");
    std::fs::write(&path, &json).map_err(|e| format!("Failed to write config.json:\n{}", e))?;

    Ok(())
}

fn seed_blocklists() -> Result<(), String> {
    let blocklists = [
        ("gambling.txt", include_str!("../../blocklists/gambling.txt")),
    ];
    for (filename, content) in &blocklists {
        let dest = Path::new(BLOCKLISTS_DIR).join(filename);
        if !dest.exists() {
            std::fs::write(&dest, content)
                .map_err(|e| format!("Failed to write {filename}: {e}"))?;
        }
    }
    Ok(())
}

fn register_uninstaller() -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Cannot determine exe path: {e}"))?;

    // Copy installer to install dir for uninstall
    let dest = format!(r"{}\ShalomKarrFilterSetup.exe", INSTALL_DIR);
    if !exe_path.to_string_lossy().eq_ignore_ascii_case(&dest) {
        std::fs::copy(&exe_path, &dest).map_err(|e| format!("Failed to copy the uninstaller: {e}"))?;
    }
    let uninstall_cmd_installed = format!("\"{}\" /uninstall", dest);

    let key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ShalomKarrFilter";
    let output = hidden_command("reg")
        .args(["add", &format!("HKLM\\{}", key_path), "/v", "DisplayName", "/t", "REG_SZ", "/d", "ShalomKarr Filter", "/f"])
        .output()
        .map_err(|e| format!("reg add failed: {e}"))?;
    if !output.status.success() {
        return Err("Failed to register DisplayName".into());
    }

    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "UninstallString", "/t", "REG_SZ", "/d", &uninstall_cmd_installed, "/f"]).output();
    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "DisplayIcon", "/t", "REG_SZ", "/d", &dest, "/f"]).output();
    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "Publisher", "/t", "REG_SZ", "/d", "ShalomKarr", "/f"]).output();
    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "DisplayVersion", "/t", "REG_SZ", "/d", filter_release::VERSION, "/f"]).output();
    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "NoModify", "/t", "REG_DWORD", "/d", "1", "/f"]).output();
    let _ = hidden_command("reg").args(["add", &format!("HKLM\\{}", key_path), "/v", "NoRepair", "/t", "REG_DWORD", "/d", "1", "/f"]).output();

    Ok(())
}

fn authorize_uninstall(code: &str) -> Result<(), String> {
    let resp = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?
        .post("http://127.0.0.1/api/uninstall")
        .json(&serde_json::json!({ "code": code }))
        .send()
        .map_err(|_| "The filter is not responding. Restart the PC and try again.".to_string())?;
    let ok = resp.status().is_success();
    let body: serde_json::Value = resp.json().unwrap_or_default();
    if ok && body["authorized"] == true {
        return Ok(());
    }
    Err(body["error"].as_str().unwrap_or("The code could not be checked.").to_string())
}

fn stop_service(name: &str, exe: &str) -> Result<(), String> {
    let stopped = || {
        hidden_command("sc").args(["query", name]).output().map_or(false, |o| {
            let text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.contains("STOPPED") || text.contains("1060")
        })
    };
    let _ = hidden_command("sc").args(["stop", name]).output();
    for _ in 0..150 {
        if stopped() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    // Windows restarts a killed service unless its recovery actions are cleared first.
    let _ = hidden_command("sc").args(["failure", name, "reset=", "0", "actions=", ""]).output();
    let _ = hidden_command("taskkill").args(["/F", "/IM", exe]).output();
    thread::sleep(Duration::from_secs(2));
    if stopped() { Ok(()) } else { Err(format!("{name} could not be stopped.")) }
}

fn reg_delete(args: &[&str]) {
    let _ = hidden_command("reg").arg("delete").args(args).arg("/f").output();
}

fn reg_read(key: &str, value: &str) -> Option<String> {
    let out = hidden_command("reg").args(["query", key, "/v", value]).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    Some(text.split_once("REG_SZ")?.1.lines().next()?.trim().to_string())
}

fn run_uninstall(hwnd_raw: isize, code: &str) -> Result<(), String> {
    let mut step = 0;
    let mut next = |hwnd: isize| {
        post_step(hwnd, WM_STEP_DONE, step);
        step += 1;
        post_step(hwnd, WM_STEP_BEGIN, step);
    };

    post_step(hwnd_raw, WM_STEP_BEGIN, 0);
    // Codes work once, so a retry after a later step failed must not ask the server again.
    static AUTHORIZED: AtomicBool = AtomicBool::new(false);
    if !AUTHORIZED.load(Ordering::SeqCst) {
        authorize_uninstall(code)?;
        AUTHORIZED.store(true, Ordering::SeqCst);
    }
    next(hwnd_raw);

    // The watchdog goes first: it would restart the agent and put the filter's DNS back.
    stop_service("ContentFilterWatchdog", "content-filter-watchdog.exe")?;
    stop_service("ContentFilterAgent", "content-filter-agent.exe")?;
    let _ = hidden_command("taskkill").args(["/F", "/IM", "ShalomKarrFilterTray.exe"]).output();
    next(hwnd_raw);

    let cleaned = hidden_command(format!(r"{INSTALL_DIR}\content-filter-agent.exe"))
        .arg("--cleanup")
        .status();
    if !cleaned.is_ok_and(|s| s.success()) {
        return Err("Some internet settings could not be restored.".into());
    }
    next(hwnd_raw);

    for name in ["ContentFilterAgent", "ContentFilterWatchdog"] {
        let _ = hidden_command("sc").args(["delete", name]).output();
    }
    next(hwnd_raw);

    remove_extension_policy();
    next(hwnd_raw);

    enable_bypass_features();
    next(hwnd_raw);

    reg_delete(&[r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "/v", "ShalomKarrFilter"]);
    let _ = std::fs::remove_dir_all(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\ShalomKarr Filter");
    std::fs::remove_dir_all(DATA_DIR)
        .or_else(|e| if Path::new(DATA_DIR).exists() { Err(e) } else { Ok(()) })
        .map_err(|e| format!("Could not remove {DATA_DIR}: {e}"))?;
    // Last, so that a failed uninstall can be started again from Settings.
    reg_delete(&[UNINSTALL_KEY]);
    UNINSTALLED.store(true, Ordering::SeqCst);
    post_step(hwnd_raw, WM_STEP_DONE, TOTAL_STEPS - 1);
    Ok(())
}

/// This program runs from the install folder, so the folder can only go after it exits.
fn remove_install_dir_after_exit() {
    let _ = hidden_command("cmd")
        .raw_arg(format!(r#"/C ping -n 4 127.0.0.1 >nul & rd /s /q "{INSTALL_DIR}""#))
        .current_dir(r"C:\")
        .spawn();
}

/// Removes a policy key and its parents as long as they hold nothing.
fn remove_empty_keys(key: &str) {
    let mut key = key;
    while !key.ends_with(r"\Policies") && !key.ends_with(r"\Policies\Microsoft") {
        let query = hidden_command("reg").args(["query", key]).output();
        // A missing key also fails the query; its parents may still need removing.
        if query.is_ok_and(|o| o.status.success() && !o.stdout.trim_ascii().is_empty()) {
            return;
        }
        reg_delete(&[key]);
        let Some((parent, _)) = key.rsplit_once('\\') else { return };
        key = parent;
    }
}

fn remove_extension_policy() {
    let chromium = [
        r"HKLM\SOFTWARE\Policies\Google\Chrome",
        r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
        r"HKLM\SOFTWARE\Policies\Vivaldi",
        r"HKLM\SOFTWARE\Policies\Opera Software\Opera",
    ];
    for key in chromium {
        let list = format!(r"{key}\ExtensionInstallForcelist");
        // Another product may own this entry, so only delete it when it is ours.
        if reg_read(&list, "1").is_some_and(|v| v.starts_with(EXTENSION_ID)) {
            reg_delete(&[&list, "/v", "1"]);
        }
        reg_delete(&[key, "/v", "DnsOverHttpsMode"]);
        remove_empty_keys(&list);
    }
    for key in [r"HKLM\SOFTWARE\Policies\Mozilla\Firefox", r"HKLM\SOFTWARE\Policies\Zen\Zen"] {
        reg_delete(&[key, "/v", "ExtensionSettings"]);
        reg_delete(&[&format!(r"{key}\DNSOverHTTPS")]);
        remove_empty_keys(key);
    }
}

fn tracing_note(_msg: &str) {
    // Logging stub — messages are ignored in the GUI installer
}

fn install_extension_policy() -> Result<(), String> {
    let ext_id = EXTENSION_ID;
    let update_url = "https://filter.shalomkarr.com/updates.xml";
    let force_install_value = format!("{ext_id};{update_url}");

    // Chromium browsers: CRX via ExtensionInstallForcelist
    let chromium_policies = [
        r"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
        r"HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
        r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist",
        r"HKLM\SOFTWARE\Policies\Vivaldi\ExtensionInstallForcelist",
        r"HKLM\SOFTWARE\Policies\Opera Software\Opera\ExtensionInstallForcelist",
    ];
    for policy_path in &chromium_policies {
        let _ = hidden_command("reg").args([
            "add", policy_path,
            "/v", "1",
            "/t", "REG_SZ", "/d", &force_install_value, "/f",
        ]).output();
    }

    // Firefox: XPI via ExtensionSettings JSON policy
    let gecko_id = "shalomkarr-filter@shalomkarr.com";
    let xpi_url = "https://filter.shalomkarr.com/shalomkarr-filter.xpi";
    let ext_settings = format!(
        r#"{{"{}": {{"installation_mode": "force_installed", "install_url": "{}"}}}}"#,
        gecko_id, xpi_url
    );
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox",
        "/v", "ExtensionSettings",
        "/t", "REG_SZ", "/d", &ext_settings, "/f",
    ]).output();

    // Zen (Firefox-based): same ExtensionSettings format
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Zen\Zen",
        "/v", "ExtensionSettings",
        "/t", "REG_SZ", "/d", &ext_settings, "/f",
    ]).output();

    // DoH disable policies for all browsers
    let chromium_doh_policies = [
        r"HKLM\SOFTWARE\Policies\Google\Chrome",
        r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
        r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
        r"HKLM\SOFTWARE\Policies\Vivaldi",
        r"HKLM\SOFTWARE\Policies\Opera Software\Opera",
    ];
    for policy_path in &chromium_doh_policies {
        let _ = hidden_command("reg").args([
            "add", policy_path,
            "/v", "DnsOverHttpsMode",
            "/t", "REG_SZ", "/d", "off", "/f",
        ]).output();
    }

    // Firefox DoH disable
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f",
    ]).output();
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "/v", "Locked", "/t", "REG_DWORD", "/d", "1", "/f",
    ]).output();

    // Zen DoH disable
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Zen\Zen\DNSOverHTTPS",
        "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f",
    ]).output();
    let _ = hidden_command("reg").args([
        "add", r"HKLM\SOFTWARE\Policies\Zen\Zen\DNSOverHTTPS",
        "/v", "Locked", "/t", "REG_DWORD", "/d", "1", "/f",
    ]).output();

    Ok(())
}

fn dism(args: &[&str]) -> String {
    hidden_command("dism")
        .args(["/online", "/english"])
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn disable_bypass_features() {
    let features = [
        "Microsoft-Windows-Subsystem-Linux",
        "VirtualMachinePlatform",
        "Containers-DisposableClientVM",
        "Microsoft-Hyper-V-All",
    ];
    // Remember what was on, so uninstall does not enable features this PC never had.
    let mut disabled: Vec<String> = disabled_features();
    for feature in features {
        let name = format!("/featurename:{feature}");
        if !dism(&["/get-featureinfo", &name]).contains("State : Enabled") {
            continue;
        }
        if !disabled.iter().any(|f| f == feature) {
            disabled.push(feature.to_string());
            let _ = hidden_command("reg")
                .args(["add", UNINSTALL_KEY, "/v", FEATURES_VALUE, "/t", "REG_SZ", "/d", &disabled.join(","), "/f"])
                .output();
        }
        dism(&["/disable-feature", &name, "/norestart"]);
    }
}

fn disabled_features() -> Vec<String> {
    reg_read(UNINSTALL_KEY, FEATURES_VALUE)
        .map(|v| v.split(',').filter(|f| !f.is_empty()).map(String::from).collect())
        .unwrap_or_default()
}

fn enable_bypass_features() {
    for feature in disabled_features() {
        dism(&["/enable-feature", &format!("/featurename:{feature}"), "/norestart"]);
    }
}

fn create_start_menu_shortcut() -> Result<(), String> {
    let start_dir = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\ShalomKarr Filter";
    std::fs::create_dir_all(start_dir)
        .map_err(|e| format!("Failed to create Start Menu dir: {e}"))?;

    for (name, url) in [
        ("ShalomKarr Filter", "http://127.0.0.1/"),
        ("ShalomKarr Filter Dashboard", "https://filter.shalomkarr.com/admin/index.html"),
    ] {
        std::fs::write(format!("{start_dir}\\{name}.url"), format!("[InternetShortcut]\nURL={url}\n"))
            .map_err(|e| format!("Failed to write shortcut: {e}"))?;
    }

    let target = wide(&format!(r"{INSTALL_DIR}\ShalomKarrFilterSetup.exe"));
    let path = wide(&format!(r"{start_dir}\Uninstall ShalomKarr Filter.lnk"));
    let arguments = wide("/uninstall");
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let save = || -> windows::core::Result<()> {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(PCWSTR(target.as_ptr()))?;
            link.SetArguments(PCWSTR(arguments.as_ptr()))?;
            link.cast::<IPersistFile>()?.Save(PCWSTR(path.as_ptr()), true)
        };
        save().map_err(|e| format!("Failed to write the uninstall shortcut: {e}"))
    }
}

fn install_services() -> Result<(), String> {
    // Quoted, because Windows would otherwise also try C:\Program.exe.
    let agent_exe = format!(r#""{INSTALL_DIR}\content-filter-agent.exe""#);
    let watchdog_exe = format!(r#""{INSTALL_DIR}\content-filter-watchdog.exe""#);

    run_sc(&[
        "create",
        "ContentFilterAgent",
        "binPath=",
        &agent_exe,
        "start=",
        "auto",
        "DisplayName=",
        "ShalomKarr Content Filter",
    ])?;

    run_sc(&[
        "create",
        "ContentFilterWatchdog",
        "binPath=",
        &watchdog_exe,
        "start=",
        "auto",
        "DisplayName=",
        "ShalomKarr Content Filter Watchdog",
    ])?;

    set_recovery();
    Ok(())
}

/// Windows restarts a service that ends unexpectedly.
fn set_recovery() {
    for name in ["ContentFilterAgent", "ContentFilterWatchdog"] {
        let _ = run_sc(&["failure", name, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/30000"]);
    }
}

fn start_services() -> Result<(), String> {
    run_sc(&["start", "ContentFilterAgent"])?;
    run_sc(&["start", "ContentFilterWatchdog"])?;
    Ok(())
}

fn run_sc(args: &[&str]) -> Result<(), String> {
    let output = hidden_command("sc")
        .args(args)
        .output()
        .map_err(|e| format!("Failed to run sc.exe: {}", e))?;

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Error 1073 = service already exists -- not fatal for create
        if args.first() == Some(&"create")
            && (stdout.contains("1073") || stderr.contains("1073"))
        {
            return Ok(());
        }
        // Error 1056 = already running, for example because the watchdog started it
        if args.first() == Some(&"start") && stdout.contains("1056") {
            return Ok(());
        }
        return Err(format!(
            "sc {} {} failed:\n{}{}",
            args.first().unwrap_or(&""),
            args.get(1).unwrap_or(&""),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Window procedure
// ---------------------------------------------------------------------------

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // --- Allocate state on first creation message ---
    if msg == WM_NCCREATE {
        let state = Box::new(AppState::default());
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    // --- Clean up on destroy ---
    if msg == WM_DESTROY {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
        if !ptr.is_null() {
            let state = Box::from_raw(ptr);
            let _ = DeleteObject(HGDIOBJ(state.font_title.0));
            let _ = DeleteObject(HGDIOBJ(state.font_subtitle.0));
            let _ = DeleteObject(HGDIOBJ(state.font_normal.0));
            let _ = DeleteObject(HGDIOBJ(state.font_heading.0));
            let _ = DeleteObject(HGDIOBJ(state.blue_brush.0));
            let _ = DeleteObject(HGDIOBJ(state.white_brush.0));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        PostQuitMessage(0);
        return LRESULT(0);
    }

    // --- Retrieve state; bail to default if not yet set ---
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *ptr;

    match msg {
        // ---- Window creation: build all child controls ----
        WM_CREATE => {
            state.hinstance = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
            create_controls(hwnd, state);
            // Auto-focus the activation key field
            let _ = SetFocus(state.edit_key);
            // Pre-fill from /KEY= command line argument
            if let Some(key) = get_key_from_args() {
                let w = wide(&key);
                let _ = SetWindowTextW(state.edit_key, PCWSTR(w.as_ptr()));
            }
            LRESULT(0)
        }

        // ---- Paint the blue header band ----
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let header = RECT {
                left: 0,
                top: 0,
                right: WIN_W,
                bottom: HEADER_H,
            };
            FillRect(hdc, &header, state.blue_brush);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }

        // ---- Static control colors ----
        WM_CTLCOLORSTATIC => {
            let hdc = HDC(wparam.0 as _);
            let ctrl = HWND(lparam.0 as _);

            // Header statics get white text on blue background
            if ctrl == state.lbl_title || ctrl == state.lbl_subtitle {
                SetTextColor(hdc, COLORREF(CLR_WHITE));
                SetBkMode(hdc, TRANSPARENT);
                return LRESULT(state.blue_brush.0 as isize);
            }

            // Content statics get dark text on white background
            SetTextColor(hdc, COLORREF(CLR_TEXT_DARK));
            SetBkMode(hdc, TRANSPARENT);
            LRESULT(state.white_brush.0 as isize)
        }

        // ---- Edit control colors ----
        WM_CTLCOLOREDIT => {
            let hdc = HDC(wparam.0 as _);
            SetBkColor(hdc, COLORREF(CLR_WHITE));
            SetTextColor(hdc, COLORREF(CLR_TEXT_DARK));
            LRESULT(state.white_brush.0 as isize)
        }

        // ---- Button background (for non-owner-drawn children) ----
        WM_CTLCOLORBTN => LRESULT(state.white_brush.0 as isize),

        // ---- Owner-drawn button painting ----
        WM_DRAWITEM => {
            draw_owner_button(lparam, state);
            LRESULT(1)
        }

        // ---- Button clicks ----
        WM_COMMAND => {
            // Enter arrives as IDOK.
            let id = match (wparam.0 & 0xFFFF) as i32 {
                1 if state.screen == 1 => ID_BTN_NEXT,
                1 if state.screen == 3 => ID_BTN_FINISH,
                id => id,
            };
            match id {
                ID_BTN_NEXT => {
                    // Read the activation key from the edit control
                    let len = GetWindowTextLengthW(state.edit_key) as usize;
                    let mut buf = vec![0u16; len + 1];
                    GetWindowTextW(state.edit_key, &mut buf);
                    let key = String::from_utf16_lossy(&buf[..len]).trim().to_string();

                    if key.is_empty() {
                        let t = wide(if should_uninstall() {
                            "Please enter the uninstall code from your dashboard."
                        } else {
                            "Please enter your activation key."
                        });
                        let c = wide("ShalomKarr Filter Setup");
                        MessageBoxW(
                            hwnd,
                            PCWSTR(t.as_ptr()),
                            PCWSTR(c.as_ptr()),
                            MB_OK | MB_ICONWARNING,
                        );
                        return LRESULT(0);
                    }

                    // Move to screen 2
                    state.screen = 2;
                    show_screen(state, 2);

                    // Initialise step labels
                    for i in 0..TOTAL_STEPS {
                        let t = wide(&format!("     {}", step_name(i)));
                        let _ = SetWindowTextW(state.lbl_steps[i], PCWSTR(t.as_ptr()));
                    }
                    SendMessageW(state.progress, PBM_SETPOS, WPARAM(0), LPARAM(0));
                    let _ = InvalidateRect(hwnd, None, true);

                    // Spawn the install thread
                    let hwnd_raw = hwnd.0 as isize;
                    thread::spawn(move || install_thread(hwnd_raw, key));

                    LRESULT(0)
                }

                ID_BTN_FINISH => {
                    let _ = DestroyWindow(hwnd);
                    LRESULT(0)
                }

                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }

        // ---- Prevent closing during installation ----
        WM_CLOSE => {
            if state.screen == 2 {
                let t = wide("Please wait until this has finished.");
                let c = wide("ShalomKarr Filter Setup");
                MessageBoxW(
                    hwnd,
                    PCWSTR(t.as_ptr()),
                    PCWSTR(c.as_ptr()),
                    MB_OK | MB_ICONINFORMATION,
                );
                return LRESULT(0);
            }
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }

        // ---- Install thread: step starting ----
        WM_STEP_BEGIN => {
            let step = wparam.0;
            if step < TOTAL_STEPS {
                let t = wide(&format!("  \u{2022}  {}...", step_name(step)));
                let _ = SetWindowTextW(state.lbl_steps[step], PCWSTR(t.as_ptr()));
            }
            LRESULT(0)
        }

        // ---- Install thread: step completed ----
        WM_STEP_DONE => {
            let step = wparam.0;
            if step < TOTAL_STEPS {
                let t = wide(&format!("  \u{2714}  {}", step_name(step)));
                let _ = SetWindowTextW(state.lbl_steps[step], PCWSTR(t.as_ptr()));
                let pct = ((step + 1) * 100 / TOTAL_STEPS) as isize;
                SendMessageW(state.progress, PBM_SETPOS, WPARAM(pct as usize), LPARAM(0));
            }
            LRESULT(0)
        }

        // ---- Install thread: all done ----
        WM_ALL_DONE => {
            state.screen = 3;
            let info = if should_uninstall() {
                "ShalomKarr Filter has been removed and your\n\
                 internet settings are back to how they were.\n\n\
                 Restart the PC to finish."
            } else {
                "The content filter agent and watchdog\n\
                 services have been installed and started.\n\n\
                 This device is now protected.\n\n\
                 Manage at: filter.shalomkarr.com/account"
            };
            let t = wide(info);
            let _ = SetWindowTextW(state.lbl_device, PCWSTR(t.as_ptr()));
            show_screen(state, 3);
            let _ = InvalidateRect(hwnd, None, true);
            LRESULT(0)
        }

        // ---- Install thread: error ----
        WM_INSTALL_ERR => {
            let err_ptr = lparam.0 as *mut String;
            let err = Box::from_raw(err_ptr);
            let body = format!(
                "{} did not finish:\n\n{}\n\nWould you like to retry?",
                if should_uninstall() { "Uninstall" } else { "Installation" },
                err
            );
            let t = wide(&body);
            let c = wide("ShalomKarr Filter Setup");
            let result = MessageBoxW(
                hwnd,
                PCWSTR(t.as_ptr()),
                PCWSTR(c.as_ptr()),
                MB_RETRYCANCEL | MB_ICONERROR,
            );
            if result == IDRETRY {
                state.screen = 1;
                show_screen(state, 1);
                let _ = InvalidateRect(hwnd, None, true);
            } else {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }

        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn get_key_from_args() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    for arg in &args[1..] {
        let upper = arg.to_uppercase();
        if upper.starts_with("/KEY=") || upper.starts_with("--KEY=") {
            return Some(arg.splitn(2, '=').nth(1)?.trim().to_string());
        }
    }
    // Check for --uninstall flag
    None
}

fn should_uninstall() -> bool {
    std::env::args().any(|a| a.eq_ignore_ascii_case("/uninstall") || a.eq_ignore_ascii_case("--uninstall"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, version] = args.as_slice() {
        if flag == "/apply-update" {
            return update::run(version);
        }
    }
    if !is_elevated() {
        relaunch_as_admin();
        return;
    }

    unsafe {
        run_gui();
    }
    if UNINSTALLED.load(Ordering::SeqCst) {
        remove_install_dir_after_exit();
    }
}

/// Settings starts the uninstaller without admin rights, so ask Windows for them.
fn relaunch_as_admin() {
    let Ok(exe) = std::env::current_exe() else { return };
    let params: Vec<String> = std::env::args().skip(1).map(|a| format!("\"{a}\"")).collect();
    let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&params.join(" ")));
    unsafe {
        windows::Win32::UI::Shell::ShellExecuteW(
            HWND::default(),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

unsafe fn run_gui() {
    // Initialise common controls (progress bar)
    let icce = INITCOMMONCONTROLSEX {
        dwSize: mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_PROGRESS_CLASS,
    };
    let _ = InitCommonControlsEx(&icce);

    let instance = GetModuleHandleW(PCWSTR::null()).unwrap();
    let class_name = wide("ShalomKarrFilterSetup");

    let wc = WNDCLASSEXW {
        cbSize: mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(wnd_proc),
        hInstance: instance.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
        hbrBackground: HBRUSH(GetStockObject(WHITE_BRUSH).0),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    RegisterClassExW(&wc);

    // Fixed-size window (no resize, no maximize)
    let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

    // Compute outer size for the desired 500x450 client area
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: WIN_W,
        bottom: WIN_H,
    };
    let _ = AdjustWindowRect(&mut rect, style, false);
    let outer_w = rect.right - rect.left;
    let outer_h = rect.bottom - rect.top;

    // Centre on screen
    let sx = GetSystemMetrics(SM_CXSCREEN);
    let sy = GetSystemMetrics(SM_CYSCREEN);

    let title = wide("ShalomKarr Filter Setup");
    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(class_name.as_ptr()),
        PCWSTR(title.as_ptr()),
        style,
        (sx - outer_w) / 2,
        (sy - outer_h) / 2,
        outer_w,
        outer_h,
        HWND::default(),
        HMENU::default(),
        instance,
        None,
    )
    .unwrap();

    let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
    let _ = UpdateWindow(hwnd);

    // Message loop with dialog-message handling for keyboard navigation
    let mut msg = MSG::default();
    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
        if !IsDialogMessageW(hwnd, &msg).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
