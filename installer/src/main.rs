#![windows_subsystem = "windows"]

mod activation;
mod browser_policy;
mod data_folder;
mod features;
mod health;
mod recovery;
mod update;

use std::ffi::OsStr;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows::core::{Interface, HSTRING, PCWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, EM_SETSEL, ICC_PROGRESS_CLASS, INITCOMMONCONTROLSEX,
};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::*;

use browser_policy::SOFTWARE;
use health::{Limits, Mode, Verdict};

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
const WM_CANCELLED: u32 = 0x8004;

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
// The text on the last screen
const DONE_X: i32 = 20;
const DONE_H: i32 = 240;

// Install steps
const TOTAL_STEPS: usize = 7;
const INSTALL_STEPS: [&str; TOTAL_STEPS] = [
    "Checking this PC and activating it",
    "Creating directories",
    "Downloading content-filter-agent.exe",
    "Downloading content-filter-watchdog.exe",
    "Writing configuration",
    "Installing services",
    "Starting and checking the filter",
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
/// The agent and its lists need some seconds to start, and it then asks our server for its settings.
const FILTERS_WITHIN: Duration = Duration::from_secs(90);
/// The error of an install that the person stopped before anything was changed.
const CANCELLED: &str = "cancelled";
const EXTENSION_ID: &str = "bjebekkjnajleikflkhffnbfkpmmmjek";
/// Ours first, then the one that versions before 0.5.0 put in the browser policies.
const EXTENSION_IDS: [&str; 2] = [EXTENSION_ID, "oeimefkgdpkbmfmfdemdcdlbmhmlbjob"];
const GECKO_ID: &str = "shalomkarr-filter@shalomkarr.com";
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
    let token = activation::token(Path::new(DATA_DIR), key, data_folder::give_to_administrators)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".into());

    let body = serde_json::json!({
        "activation_key": key.trim(),
        "hostname": hostname,
        // An older server ignores this and answers with a token of its own.
        "device_token": token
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
    let mut lf = LOGFONTW {
        lfHeight: height,
        lfWeight: weight,
        lfQuality: FONT_QUALITY(5), // CLEARTYPE_QUALITY
        ..Default::default()
    };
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

#[allow(clippy::too_many_arguments)]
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

#[allow(clippy::too_many_arguments)]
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
        if should_uninstall() { "Uninstall code or recovery code" } else { "Activation Key" },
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

    state.btn_next = create_owner_button(hwnd, inst, next_label(), 190, 370, 120, 42, ID_BTN_NEXT);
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
            0, 95, WIN_W, 32, 0x0001,
        );
    set_ctrl_font(state.lbl_complete, state.font_heading);

    state.lbl_device = create_static(hwnd, inst, "", DONE_X, 135, WIN_W - 2 * DONE_X, DONE_H, 0x0001);
    set_ctrl_font(state.lbl_device, state.font_normal);

    state.btn_finish =
        create_owner_button(hwnd, inst, "Finish", 190, 380, 120, 42, ID_BTN_FINISH);
    set_ctrl_font(state.btn_finish, state.font_normal);

    // Show the first screen
    show_screen(state, 1);
}

// ---------------------------------------------------------------------------
// Owner-drawn button painting
// ---------------------------------------------------------------------------

/// Also the name that a screen reader says.
fn next_label() -> &'static str {
    if should_uninstall() { "Uninstall" } else { "Next" }
}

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

    let label = if dis.CtlID == ID_BTN_NEXT as u32 { next_label() } else { "Finish" };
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
        Ok(text) => unsafe {
            let text = Box::into_raw(Box::new(text));
            let _ = PostMessageW(HWND(hwnd_raw as _), WM_ALL_DONE, WPARAM(0), LPARAM(text as isize));
        },
        Err(e) if e == CANCELLED => unsafe {
            let _ = PostMessageW(HWND(hwnd_raw as _), WM_CANCELLED, WPARAM(0), LPARAM(0));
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

/// The Windows features to turn off, and those Windows gave no answer about.
type FeaturesFound = (Vec<&'static str>, Vec<&'static str>);

/// Asks once; a retry after a later step failed does not ask again.
fn agree_on_features(hwnd_raw: isize) -> Result<FeaturesFound, String> {
    static AGREED: Mutex<Option<FeaturesFound>> = Mutex::new(None);
    let mut agreed = AGREED.lock().unwrap();
    if let Some(found) = agreed.as_ref() {
        return Ok(found.clone());
    }
    let found = features::find(features::dism);
    if !found.0.is_empty() {
        let (text, title) = (wide(&features::warning(&found.0)), wide("ShalomKarr Filter Setup"));
        let buttons = MB_OKCANCEL | MB_ICONWARNING;
        let answer = unsafe { MessageBoxW(HWND(hwnd_raw as _), PCWSTR(text.as_ptr()), PCWSTR(title.as_ptr()), buttons) };
        if answer != IDOK {
            return Err(CANCELLED.into());
        }
    }
    *agreed = Some(found.clone());
    Ok(found)
}

/// This version answers, for this PC, and it has its settings from our server.
fn is_this_pc(status: &serde_json::Value, version: &str, device_id: &str) -> Result<(), &'static str> {
    if status["version"] != version {
        return Err("another version is running");
    }
    if status["device_id"] != device_id {
        return Err("it does not use the settings of this PC");
    }
    // Version 0.4.0 does not say.
    if status["settings_received"] == false {
        return Err("it has not received its settings yet");
    }
    if health::has_problem(status, "settings_not_saved") {
        return Err("it could not save its settings");
    }
    if health::has_problem(status, "lists") {
        return Err("it does not have all its lists of sites yet");
    }
    Ok(())
}

fn installed_text(verdict: Verdict, turned_off: &[&str], not_off: &[&str]) -> String {
    let mut text = match verdict {
        Verdict::Working(Mode::Blocking) => {
            "This device is now protected.\nSetup checked that the filter blocks a test site and that the internet works.".to_string()
        }
        Verdict::Working(Mode::WatchOnly) => {
            "The filter works, but this PC is set to watch only: nothing is blocked.".to_string()
        }
        Verdict::Working(Mode::Paused) => "The filter works, but it is paused right now: nothing is blocked.".to_string(),
        Verdict::NoInternet(_) | Verdict::Silent(_) | Verdict::Bad(_) => {
            let why = if let Verdict::Silent(why) | Verdict::Bad(why) = verdict { why } else { "nothing on the internet answered" };
            format!(
                "The filter is installed, but not confirmed yet:\n{why}.\n\
                 Open http://127.0.0.1 on this PC in a few minutes, or look at this PC in your dashboard."
            )
        }
    };
    if !not_off.is_empty() {
        text += &format!("\n\nCould not be turned off: {}. Turn it off in \"Windows Features\".", features::names(not_off));
    }
    if !turned_off.is_empty() {
        text += "\n\nRestart the PC to finish turning off the Windows features.";
    }
    text + "\n\nThe person being filtered needs a standard Windows account.\nManage at: filter.shalomkarr.com/account"
}

fn removed_text(browsers_ok: bool, still_off: &[String]) -> String {
    let mut text = "ShalomKarr Filter has been removed. The network connections of this PC no longer use it.\n\n".to_string();
    text += if browsers_ok {
        "The browser settings it changed are undone, except where someone else changed them since."
    } else {
        "Some browser settings could not be put back. Look under \"policies\" in your browser."
    };
    if !still_off.is_empty() {
        text += &format!("\n\nCould not be turned back on: {}. Turn it on in \"Windows Features\".", features::names(still_off));
    }
    text + "\n\nRestart the PC to finish."
}

/// Whether this PC had no filter before. An unfinished activation means that setup was closed before the
/// services were complete, and `own` that this setup made them itself.
fn is_new(service_exists: bool, own: bool, unfinished: bool) -> Result<bool, String> {
    if service_exists && !own && !unfinished {
        return Err("The filter is already installed on this PC. To install it again, uninstall it first. \
                    If you have just uninstalled it, restart the PC.\n\nYour activation key was not used."
            .into());
    }
    Ok(!service_exists)
}

/// Returns the text for the last screen.
fn run_install(hwnd_raw: isize, key: &str) -> Result<String, String> {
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
    // With an older server keys work once, so a retry after a later step failed must reuse the first answer.
    static ACTIVATION: Mutex<Option<(String, ActivateResponse)>> = Mutex::new(None);
    let mut saved = ACTIVATION.lock().unwrap();
    let service = health::service("ContentFilterAgent").map_err(|e| format!("Windows does not list its services: {e}"))?;
    let unfinished = data_folder::is_trusted(&Path::new(DATA_DIR).join(activation::FILE));
    let new = is_new(service.is_some(), saved.is_some(), unfinished)?;

    let (on, unknown) = agree_on_features(hwnd_raw)?;
    // Closed to others before the token is saved in it.
    data_folder::protect(new)?;
    if !saved.as_ref().is_some_and(|(used, _)| used == key) {
        *saved = Some((key.to_string(), activate_key(key)?));
    }
    let activation = &saved.as_ref().unwrap().1;
    post_step(hwnd_raw, WM_STEP_DONE, 0);

    // Step 1 -- Create directories
    post_step(hwnd_raw, WM_STEP_BEGIN, 1);
    std::fs::create_dir_all(INSTALL_DIR)
        .map_err(|e| format!("Failed to create {}:\n{}", INSTALL_DIR, e))?;
    std::fs::create_dir_all(BLOCKLISTS_DIR)
        .map_err(|e| format!("Failed to create {}:\n{}", BLOCKLISTS_DIR, e))?;
    // It runs after an install that broke off, and Windows does not let a running program be replaced.
    stop_tray();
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
    browser_policy::save_previous()?;
    // First, so the filter can be removed even if a later step fails.
    register_uninstaller()?;
    // The filter works without it.
    let _ = create_start_menu_shortcut();
    // Before the services: if setup is closed before those are there, it can be run again, and later it cannot.
    register_tray();
    install_extension_policy();
    install_services()?;
    // From here Windows starts the filter by itself, also if setup is closed. Once the filter runs, setup
    // has no access to this folder any more.
    activation::forget(Path::new(DATA_DIR));
    post_step(hwnd_raw, WM_STEP_DONE, 5);

    // Step 6 -- Start services
    post_step(hwnd_raw, WM_STEP_BEGIN, 6);
    start_services()?;
    let mut not_off = features::turn_off(&on, features::recorded(), features::dism, features::record);
    let turned_off: Vec<&str> = on.iter().filter(|id| !not_off.contains(id)).copied().collect();
    not_off.extend(unknown);
    let look = || health::check(|status| is_this_pc(status, &release.version, &activation.device_id));
    let verdict = health::wait(Instant::now(), &Limits { silent: FILTERS_WITHIN, bad: FILTERS_WITHIN, offline: FILTERS_WITHIN }, look);
    post_step(hwnd_raw, WM_STEP_DONE, 6);

    Ok(installed_text(verdict, &turned_off, &not_off))
}

fn stop_tray() {
    let _ = hidden_command("taskkill").args(["/F", "/IM", "ShalomKarrFilterTray.exe"]).output();
}

/// The tray app then runs at login for all users.
fn register_tray() {
    let tray_path = format!(r"{INSTALL_DIR}\ShalomKarrFilterTray.exe");
    if Path::new(&tray_path).exists() {
        reg_add(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "ShalomKarrFilter", "REG_SZ", &format!("\"{tray_path}\""));
    }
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
        "categories": ["Adult", "Gambling", "Malware", "Drugs", "Proxy", "Dating", "Violence"],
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
    if write_uninstall_entry(UNINSTALL_KEY, filter_release::VERSION) { Ok(()) } else { Err("Failed to register DisplayName".into()) }
}

/// The entry in Windows Settings. An update writes all of it, because an antivirus program may have removed it.
fn write_uninstall_entry(key: &str, version: &str) -> bool {
    let program = format!(r"{INSTALL_DIR}\ShalomKarrFilterSetup.exe");
    let named = reg_add(key, "DisplayName", "REG_SZ", "ShalomKarr Filter");
    for (name, kind, value) in [
        ("UninstallString", "REG_SZ", format!("\"{program}\" /uninstall").as_str()),
        ("DisplayIcon", "REG_SZ", &program),
        ("Publisher", "REG_SZ", "ShalomKarr"),
        ("DisplayVersion", "REG_SZ", version),
        ("NoModify", "REG_DWORD", "1"),
        ("NoRepair", "REG_DWORD", "1"),
    ] {
        reg_add(key, name, kind, value);
    }
    named
}

/// An uninstall that was cut off after it deleted the services has already had the right code, and nothing is left
/// that could check one. While the filter is there, only Windows itself can delete its services.
fn may_uninstall<T, E>(agent: Result<Option<T>, E>, check_code: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    if matches!(agent, Ok(None)) { Ok(()) } else { check_code() }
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
        .map_err(|_| "The filter is not responding. Restart the PC and try again, or use the recovery code from the page of this PC in your dashboard.".to_string())?;
    let ok = resp.status().is_success();
    let body: serde_json::Value = resp.json().unwrap_or_default();
    if ok && body["authorized"] == true {
        return Ok(());
    }
    Err(body["error"].as_str().unwrap_or("The code could not be checked.").to_string())
}

/// Also when there is no such service. Not when Windows gives no answer.
fn is_stopped(name: &str) -> bool {
    health::service(name).is_ok_and(|service| service.is_none_or(|status| status.current_state == windows_service::service::ServiceState::Stopped))
}

fn stop_service(name: &str, exe: &str) -> Result<(), String> {
    let _ = hidden_command("sc").args(["stop", name]).output();
    for _ in 0..150 {
        if is_stopped(name) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    // Windows restarts a killed service unless its recovery actions are cleared first.
    let _ = hidden_command("sc").args(["failure", name, "reset=", "0", "actions=", ""]).output();
    let _ = hidden_command("taskkill").args(["/F", "/IM", exe]).output();
    thread::sleep(Duration::from_secs(2));
    if is_stopped(name) { Ok(()) } else { Err(format!("{name} could not be stopped.")) }
}

/// Returns whether it worked.
fn reg_add(key: &str, name: &str, kind: &str, value: &str) -> bool {
    let setting = match kind {
        "REG_SZ" => browser_policy::Setting::text(value),
        "REG_DWORD" => match value.parse() {
            Ok(number) => browser_policy::Setting::number(number),
            Err(_) => return false,
        },
        _ => return false,
    };
    browser_policy::set(key, name, &setting)
}

/// Takes a key, or a key, "/v" and the name of a value.
fn reg_delete(args: &[&str]) {
    match args {
        [key] => browser_policy::delete_key(key),
        [key, "/v", name] => browser_policy::delete(key, name),
        _ => unreachable!("reg_delete {args:?}"),
    };
}

fn reg_read(key: &str, value: &str) -> Option<String> {
    browser_policy::get(key, value).ok()??.as_text()
}

/// The agent last. While its service is there, an uninstall that was cut off asks for a code again, and the code unlocks
/// what a watchdog has locked at the start of the PC.
const SERVICES_TO_DELETE: [&str; 3] = [update::RESUME_SERVICE, "ContentFilterWatchdog", "ContentFilterAgent"];

/// Windows starts a service again up to 30 seconds after it ended by itself. Until then it counts as stopped, so it can
/// come back in the middle of the clean-up and put the filter's settings back.
fn clean_undisturbed(stop: impl Fn() -> bool, clean: impl Fn() -> bool, stopped: impl Fn() -> bool) -> bool {
    (0..3).any(|again| (again == 0 || stop()) && clean() && stopped())
}

/// Returns the text for the last screen.
fn run_uninstall(hwnd_raw: isize, code: &str) -> Result<String, String> {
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
        may_uninstall(health::service("ContentFilterAgent"), || {
            if recovery::is_recovery_code(code) { recovery::unlock(code) } else { authorize_uninstall(code) }
        })?;
        AUTHORIZED.store(true, Ordering::SeqCst);
    }
    next(hwnd_raw);

    let setup_lock = content_filter_watchdog::files::hold_setup_lock();
    // The watchdog goes first: it would restart the agent and put the filter's DNS back.
    let stop = || stop_service("ContentFilterWatchdog", "content-filter-watchdog.exe").and_then(|()| stop_service("ContentFilterAgent", "content-filter-agent.exe"));
    stop()?;
    stop_tray();
    next(hwnd_raw);

    // The agent's clean-up deletes whole policy keys, also with values of others in them.
    static POLICIES: OnceLock<browser_policy::Saved> = OnceLock::new();
    let policies = match POLICIES.get() {
        Some(policies) => policies,
        None => {
            let now = browser_policy::collect_for_uninstall(SOFTWARE, UNINSTALL_KEY)?;
            POLICIES.get_or_init(|| now)
        }
    };
    // Not by running the agent's program, which may be what is damaged.
    let stopped = || is_stopped("ContentFilterWatchdog") && is_stopped("ContentFilterAgent");
    if !clean_undisturbed(|| stop().is_ok(), content_filter_agent::lockdown::cleanup, stopped) {
        return Err("Some internet settings could not be restored.".into());
    }
    next(hwnd_raw);

    for name in SERVICES_TO_DELETE {
        let _ = hidden_command("sc").args(["delete", name]).output();
    }
    // From here nothing can start them. The agent may have come back until now, and even have ended again, with the DNS
    // of the PC set to itself: without this clean-up no site would open after the uninstall.
    if !(stop().is_ok() && content_filter_agent::lockdown::cleanup()) {
        return Err("Some internet settings could not be restored.".into());
    }
    next(hwnd_raw);

    let browsers_ok = remove_extension_policy(policies);
    next(hwnd_raw);

    let still_off = features::turn_on(features::recorded(), features::dism);
    next(hwnd_raw);

    reg_delete(&[r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "/v", "ShalomKarrFilter"]);
    let _ = std::fs::remove_dir_all(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\ShalomKarr Filter");
    data_folder::remove_window_data(Path::new(r"C:\Users"));
    drop(setup_lock);
    std::fs::remove_dir_all(DATA_DIR)
        .or_else(|e| if Path::new(DATA_DIR).exists() { Err(e) } else { Ok(()) })
        .map_err(|e| format!("Could not remove {DATA_DIR}: {e}"))?;
    // Last, so that a failed uninstall can be started again from Settings.
    reg_delete(&[UNINSTALL_KEY]);
    UNINSTALLED.store(true, Ordering::SeqCst);
    // Only when the entry in Settings is gone for good: it needs this program.
    let gone = reg_read(UNINSTALL_KEY, "DisplayName").is_none();
    if gone && update::flush(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall").is_ok() {
        empty_install_dir(Path::new(INSTALL_DIR), delete_at_next_start);
        let _ = update::flush(r"SYSTEM\CurrentControlSet\Control\Session Manager");
    }
    post_step(hwnd_raw, WM_STEP_DONE, TOTAL_STEPS - 1);
    Ok(removed_text(browsers_ok, &still_off))
}

/// The PC may lose power, or restart, while the last window is still open. A file that is in use, as this program is,
/// gets a name that a filter installed again before the next start does not have, and Windows deletes a folder then
/// only if it is empty.
fn empty_install_dir(dir: &Path, delete_later: impl Fn(&Path)) {
    let Ok(files) = std::fs::read_dir(dir) else { return };
    for (n, file) in files.flatten().enumerate() {
        let aside = dir.join(format!("removed-{}-{n}", std::process::id()));
        if std::fs::remove_file(file.path()).is_err() && std::fs::rename(file.path(), &aside).is_ok() {
            delete_later(&aside);
        }
    }
    delete_later(dir);
}

fn delete_at_next_start(path: &Path) {
    let _ = unsafe { MoveFileExW(&HSTRING::from(path), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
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
        // A missing key has no names either; its parents may still need removing.
        if !browser_policy::names(key).is_ok_and(|(values, keys)| values.is_empty() && keys.is_empty()) {
            return;
        }
        reg_delete(&[key]);
        let Some((parent, _)) = key.rsplit_once('\\') else { return };
        key = parent;
    }
}

fn gecko_extension() -> serde_json::Value {
    serde_json::json!({
        "installation_mode": "force_installed",
        "install_url": "https://filter.shalomkarr.com/shalomkarr-filter.xpi",
    })
}

/// Returns whether all browser settings that were still ours are undone.
fn remove_extension_policy(now: &browser_policy::Saved) -> bool {
    for key in browser_policy::CHROMIUM {
        let list = format!(r"{SOFTWARE}\{key}\ExtensionInstallForcelist");
        browser_policy::remove_forced_extension(&list, &EXTENSION_IDS);
        remove_empty_keys(&list);
    }
    browser_policy::put_back(now, GECKO_ID, &gecko_extension())
}

fn install_extension_policy() {
    // Chromium browsers: CRX via ExtensionInstallForcelist
    let force_install_value = format!("{EXTENSION_ID};https://filter.shalomkarr.com/updates.xml");
    for key in browser_policy::CHROMIUM {
        let list = format!(r"{SOFTWARE}\{key}\ExtensionInstallForcelist");
        browser_policy::add_forced_extension(&list, &EXTENSION_IDS, &force_install_value);
    }
    for key in browser_policy::GECKO {
        browser_policy::add_extension_setting(&format!(r"{SOFTWARE}\{key}"), GECKO_ID, &gecko_extension());
    }
    browser_policy::turn_off_encrypted_dns(SOFTWARE);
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

        // Windows gives the keyboard to the window itself when someone comes back to it, for example after copying the
        // code in the dashboard. What they type or paste must reach the box.
        WM_SETFOCUS => {
            match state.screen {
                1 => { let _ = SetFocus(state.edit_key); }
                3 => { let _ = SetFocus(state.btn_finish); }
                _ => {}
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
                    for (i, label) in state.lbl_steps.iter().enumerate() {
                        let t = wide(&format!("     {}", step_name(i)));
                        let _ = SetWindowTextW(*label, PCWSTR(t.as_ptr()));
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
            let t = wide(&Box::from_raw(lparam.0 as *mut String));
            let _ = SetWindowTextW(state.lbl_device, PCWSTR(t.as_ptr()));
            show_screen(state, 3);
            let _ = InvalidateRect(hwnd, None, true);
            LRESULT(0)
        }

        // ---- Install thread: stopped by the person before anything was changed ----
        WM_CANCELLED => {
            state.screen = 1;
            show_screen(state, 1);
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
            return Some(arg.split_once('=')?.1.trim().to_string());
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
    if args == ["/finish-update"] {
        return update::run_resume_service();
    }
    if args == [recovery::FLAG] {
        return recovery::run_service();
    }
    if !is_elevated() {
        relaunch_as_admin();
        return;
    }

    // An uninstall that was cut off is finished in the ordinary way.
    let unfinished = should_uninstall() && reg_read(UNINSTALL_KEY, "DisplayName").is_some();
    if offer_repair(unfinished, &health::service("ContentFilterAgent").map(|service| service.is_some()), has_leftovers) {
        repair();
        return;
    }

    unsafe {
        run_gui();
    }
    if UNINSTALLED.load(Ordering::SeqCst) {
        remove_install_dir_after_exit();
    }
}

/// Firewall rules or browser policies of a filter that is not there any more. A setup program from before 0.5.2 does not
/// know all that a newer filter made, and leaves programs offline.
fn has_leftovers() -> bool {
    content_filter_agent::wfp::manager::has_rules() || content_filter_agent::inspect::has_left_policies()
}

/// Only where Windows says for certain that there is no filter: with one, nothing goes without a code.
fn offer_repair<E>(unfinished_uninstall: bool, installed: &Result<bool, E>, has_leftovers: impl FnOnce() -> bool) -> bool {
    matches!(installed, Ok(false)) && !unfinished_uninstall && has_leftovers()
}

fn repair() {
    let say = |text: &str, style| unsafe { MessageBoxW(None, PCWSTR(wide(text).as_ptr()), PCWSTR(wide("ShalomKarr Filter Setup").as_ptr()), style) };
    let ask = "The filter is not installed on this PC, but some of its firewall rules or browser settings are still there. \
               They can keep programs offline. Everything of the filter is taken out of the network settings, certificates and \
               browsers.\n\nRemove them now?";
    if say(ask, MB_YESNO | MB_ICONQUESTION) != IDYES {
        return;
    }
    let _lock = content_filter_watchdog::files::hold_setup_lock();
    let clean = || {
        let done = content_filter_agent::lockdown::cleanup_after_uninstall();
        content_filter_agent::inspect::remove_left_policies();
        done && !has_leftovers()
    };
    match clean_left(&health::service("ContentFilterAgent").map(|service| service.is_some()), clean) {
        Ok(text) => say(text, MB_OK | MB_ICONINFORMATION),
        Err(text) => say(text, MB_OK | MB_ICONERROR),
    };
}

/// `installed` is asked again after the click: the filter can have been installed while the question was open, and there is
/// no lock without its data folder.
fn clean_left<E>(installed: &Result<bool, E>, clean: impl FnOnce() -> bool) -> Result<&'static str, &'static str> {
    if !matches!(installed, Ok(false)) {
        return Err("The filter is installed on this PC now, so nothing was changed.");
    }
    if clean() {
        Ok("Removed. The network connections, certificates and browser settings of this PC no longer have anything of the filter.\n\n\
            To install it again, start this program once more.")
    } else {
        Err("Not everything could be removed. Restart the PC and start this program again.")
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
    // Windows can refuse SetForegroundWindow, and setup then opened behind the browser. On top for a moment always works.
    for place in [HWND_TOPMOST, HWND_NOTOPMOST] {
        let _ = SetWindowPos(hwnd, place, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    }
    let _ = SetForegroundWindow(hwnd);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_service_is_not_stopped_and_a_missing_one_is() {
        assert!(!is_stopped("RpcSs"), "Windows cannot run without it");
        assert!(is_stopped("ContentFilterNoSuchService"));
    }

    #[test]
    fn a_removed_entry_in_windows_settings_is_written_as_a_whole() {
        let key = format!(r"HKCU\Software\ShalomKarrFilterTest\entry-{}", std::process::id());
        assert!(write_uninstall_entry(&key, "1.2.3"));
        let value = |name: &str| reg_read(&key, name).unwrap();
        assert_eq!((value("DisplayName").as_str(), value("DisplayVersion").as_str()), ("ShalomKarr Filter", "1.2.3"));
        assert_eq!(value("UninstallString"), r#""C:\Program Files\ShalomKarr Filter\ShalomKarrFilterSetup.exe" /uninstall"#);
        reg_delete(&[&key]);
    }

    #[test]
    fn the_last_clean_up_comes_when_nothing_can_start_the_filter_again() {
        let source = include_str!("main.rs");
        let uninstall = source.split_once("\nfn run_uninstall(").unwrap().1.split_once("\n}").unwrap().0;
        let (before, after) = uninstall.split_once(r#"args(["delete", name])"#).unwrap();
        assert!(before.contains("clean_undisturbed("));
        let (clean, rest) = after.split_once("stop().is_ok() && content_filter_agent::lockdown::cleanup()").unwrap();
        assert!(!clean.contains("remove_extension_policy(") && rest.contains("remove_extension_policy("), "policies of others are put back after it");
    }

    #[test]
    fn a_service_that_comes_back_during_the_clean_up_is_stopped_again() {
        // Windows starts it once, during the first clean-up.
        for clean_up_notices in [true, false] {
            let (running, cleaned) = (std::cell::Cell::new(false), std::cell::Cell::new(0));
            let stop = || { running.set(false); true };
            let clean = || {
                cleaned.set(cleaned.get() + 1);
                running.set(cleaned.get() == 1);
                !(running.get() && clean_up_notices)
            };
            assert!(clean_undisturbed(stop, clean, || !running.get()));
            assert_eq!(cleaned.get(), 2);
        }
        fn yes() -> bool {
            true
        }
        assert!(clean_undisturbed(|| panic!("not needed"), yes, yes));
        assert!(!clean_undisturbed(yes, || false, yes), "it does not go on for ever");
    }

    #[test]
    fn the_agents_service_goes_last_because_without_it_no_code_is_asked() {
        // A watchdog that is left alone locks the folders again when the PC starts, and only a code opens them.
        assert_eq!(SERVICES_TO_DELETE.last(), Some(&"ContentFilterAgent"));
    }

    #[test]
    fn only_an_uninstall_that_was_cut_off_goes_on_without_a_code() {
        let refused = || Err("wrong code".to_string());
        assert!(may_uninstall(Ok::<Option<()>, ()>(None), refused).is_ok(), "the services are gone already");
        assert!(may_uninstall(Ok::<_, ()>(Some(())), refused).is_err(), "the filter is there");
        assert!(may_uninstall(Err::<Option<()>, _>(()), refused).is_err(), "Windows does not say");
        assert!(may_uninstall(Ok::<_, ()>(Some(())), || Ok(())).is_ok());
        // What is left without a filter goes without a code. While there is one, or that is not certain, nobody is asked.
        assert!(offer_repair(false, &Ok::<_, ()>(false), || true) && !offer_repair(false, &Ok::<_, ()>(false), || false));
        for installed in [Ok(true), Err(())] {
            assert!(!offer_repair(false, &installed, || panic!("not even looked for")));
        }
        assert!(!offer_repair(true, &Ok::<_, ()>(false), || true), "an uninstall that was cut off goes on");
        assert!(clean_left(&Ok::<_, ()>(false), || true).is_ok() && clean_left(&Ok::<_, ()>(false), || false).is_err());
        for installed in [Ok(true), Err(())] {
            assert!(clean_left(&installed, || panic!("it was installed while the question was open")).is_err());
        }
    }

    #[test]
    fn a_restart_at_the_last_window_removes_the_programs_but_not_a_filter_installed_again() {
        use windows::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_AS_IMAGE_RESOURCE};
        for installed_again in [false, true] {
            let dir = std::env::temp_dir().join(format!("filter-uninstall-{}-{installed_again}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let programs = filter_release::FILES.map(|name| dir.join(name));
            for program in &programs {
                std::fs::copy(std::env::current_exe().unwrap(), program).unwrap();
            }
            // In use like a program that runs: Windows lets nobody delete it.
            let running = unsafe { LoadLibraryExW(&HSTRING::from(programs[0].as_path()), None, LOAD_LIBRARY_AS_IMAGE_RESOURCE) }.unwrap();
            assert!(std::fs::remove_file(&programs[0]).is_err());

            let later = std::cell::RefCell::new(Vec::new());
            empty_install_dir(&dir, |path| later.borrow_mut().push(path.to_path_buf()));
            assert!(programs.iter().all(|program| !program.exists()));
            if installed_again {
                programs.iter().for_each(|program| std::fs::write(program, "new").unwrap());
            }
            // What Windows does when it starts: files, and folders that are empty.
            unsafe { FreeLibrary(running) }.unwrap();
            for path in later.take() {
                let _ = if path.is_dir() { std::fs::remove_dir(&path) } else { std::fs::remove_file(&path) };
            }
            let left = std::fs::read_dir(&dir).map_or(0, |files| files.count());
            assert_eq!((dir.exists(), left), if installed_again { (true, programs.len()) } else { (false, 0) });
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn says_protected_only_when_blocking_was_seen() {
        let text = |verdict| installed_text(verdict, &[], &[]);
        assert!(text(Verdict::Working(Mode::Blocking)).contains("now protected"));
        assert!(text(Verdict::Bad("it does not block")).contains("needs a standard Windows account"));
        for verdict in [
            Verdict::Working(Mode::WatchOnly),
            Verdict::Working(Mode::Paused),
            Verdict::NoInternet(Mode::Blocking),
            Verdict::Bad("it does not block"),
            Verdict::Silent("the filter does not answer"),
        ] {
            assert!(!text(verdict).contains("protected"), "{verdict:?}");
        }
        assert!(text(Verdict::Bad("it does not block")).contains("not confirmed yet:\nit does not block."));
        let hyper_v = ["Microsoft-Hyper-V-All"];
        assert!(installed_text(Verdict::Working(Mode::Blocking), &[], &hyper_v).contains("Could not be turned off: Hyper-V."));
        assert!(removed_text(false, &["VirtualMachinePlatform".into()]).contains("turned back on: Virtual Machine Platform."));
    }

    #[test]
    fn the_longest_last_screen_fits() {
        let all = ["Microsoft-Windows-Subsystem-Linux", "VirtualMachinePlatform", "Containers-DisposableClientVM", "Microsoft-Hyper-V-All"];
        let not_working = Verdict::Bad("it does not block a site that it must block");
        for text in [
            installed_text(not_working, &all[..1], &all[1..]),
            installed_text(not_working, &[], &all),
            removed_text(false, &all.map(String::from)),
        ] {
            let mut rect = RECT { left: 0, top: 0, right: WIN_W - 2 * DONE_X, bottom: 0 };
            unsafe {
                let (dc, font) = (GetDC(HWND::default()), make_font(-15, 400));
                let old = SelectObject(dc, font);
                DrawTextW(dc, &mut text.encode_utf16().collect::<Vec<_>>(), &mut rect, DT_CALCRECT | DT_WORDBREAK | DT_CENTER);
                SelectObject(dc, old);
                let _ = DeleteObject(font);
                ReleaseDC(HWND::default(), dc);
            }
            assert!(rect.bottom > 0 && rect.bottom <= DONE_H, "{} high: {text}", rect.bottom);
        }
    }

    #[test]
    fn an_installed_filter_is_not_installed_over() {
        assert_eq!(is_new(false, false, false), Ok(true));
        assert_eq!(is_new(false, true, true), Ok(true), "a retry before the services were made");
        assert!(is_new(true, false, false).unwrap_err().contains("already installed"));
        assert_eq!(is_new(true, true, false), Ok(false), "a retry after the services were made");
        assert_eq!(is_new(true, false, true), Ok(false), "setup was closed while it made the services");
    }

    #[test]
    fn nothing_that_setup_must_write_comes_after_the_services() {
        let source = include_str!("main.rs");
        let install = source.split_once("\nfn run_install(").unwrap().1.split_once("\n}").unwrap().0;
        let at = |step: &str| install.find(step).unwrap_or_else(|| panic!("{step} is gone"));
        assert!(at("stop_tray();") < at("install_file(&release"), "an install that broke off left it running");
        for step in ["save_previous()?", "register_uninstaller()?", "register_tray();", "install_extension_policy();"] {
            assert!(at(step) < at("install_services()?"), "{step} is lost for good when setup is closed before it");
        }
    }

    #[test]
    fn the_filter_must_have_the_settings_of_this_pc() {
        let status = |text: &str| is_this_pc(&serde_json::from_str(text).unwrap(), "1.2.3", "pc");
        assert!(status(r#"{"version":"1.2.3","device_id":"pc","settings_received":true,"problems":["pages"]}"#).is_ok());
        for problem in ["lists", "settings_not_saved"] {
            let text = format!(r#"{{"version":"1.2.3","device_id":"pc","settings_received":true,"problems":["{problem}"]}}"#);
            assert!(status(&text).is_err(), "{problem}");
        }
        assert!(status(r#"{"version":"1.2.3","device_id":"pc"}"#).is_ok());
        assert!(status(r#"{"version":"1.2.3","device_id":"pc","settings_received":false}"#).is_err());
        assert!(status(r#"{"version":"1.2.3","device_id":"made-up","settings_received":true}"#).is_err());
        assert!(status(r#"{"version":"1.2.2","device_id":"pc","settings_received":true}"#).is_err());
    }
}
