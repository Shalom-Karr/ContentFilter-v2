#![windows_subsystem = "windows"]

mod icon;
mod window;

use std::io::{Read, Write};
use std::mem;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use windows::Win32::Foundation::*;
use windows::Win32::Globalization::{GetTimeFormatEx, TIME_NOSECONDS};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR};

use icon::Look;
use window::Kind;

/// Test builds set these to a small server of their own. A release build must have neither.
const PAGE: &str = match option_env!("FILTER_PAGE") {
    Some(address) => address,
    None => "http://127.0.0.1",
};
const DASHBOARD: &str = match option_env!("FILTER_SERVER") {
    Some(address) => address,
    None => "https://filter.shalomkarr.com",
};

const WM_TRAY: u32 = WM_USER + 1;
/// The state was asked for again, and is in STATE.
const WM_STATE: u32 = WM_USER + 2;
const IDM_STATUS: u32 = 1001;
const IDM_DASHBOARD: u32 = 1002;
const IDM_REPORT: u32 = 1003;
const IDM_EXIT: u32 = 1004;
const IDM_UNINSTALL: u32 = 1005;
const IDM_PAUSE: u32 = 1006;
const IDM_ASK: u32 = 1007;

const ASK_EVERY: Duration = Duration::from_secs(5);
/// Setup checks a new version for some minutes and may put the old one back. A program that runs would be in its way.
const UPDATE_IS_OVER: Duration = Duration::from_secs(10 * 60);

/// What the filter says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Not asked yet.
    Unknown,
    NotRunning,
    WatchOnly,
    Paused { minutes: u32 },
    Starting,
    /// On, with something that does not work.
    Partly,
    FullBlock,
    On,
}

static STATE: Mutex<(State, bool)> = Mutex::new((State::Unknown, false));

fn state() -> (State, bool) {
    *STATE.lock().unwrap()
}

/// The state, and whether web pages are checked.
fn read_state(reply: &str) -> (State, bool) {
    let has = |fact: &str| reply.contains(fact);
    let after = |name: &str| reply.split_once(name).map_or("", |(_, rest)| rest);
    let seconds: u32 = after("\"remaining_seconds\":").split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok()).unwrap_or(0);
    let problems = after("\"problems\":[").split(']').next().unwrap_or_default();
    let state = if !has("\"paused\":") {
        State::NotRunning
    } else if has("\"watch_only\":true") {
        State::WatchOnly
    } else if has("\"paused\":true") {
        State::Paused { minutes: seconds.div_ceil(60) }
    } else if has("\"ready\":false") {
        State::Starting
    } else if problems.split(',').any(|p| !matches!(p.trim(), "" | "\"settings_not_saved\"")) {
        State::Partly
    } else if has("\"full_block\":true") {
        State::FullBlock
    } else {
        State::On
    };
    (state, state != State::NotRunning && has("\"inspecting\":true"))
}

fn ask_filter() -> (State, bool) {
    let ask = || {
        let limit = Duration::from_millis(800);
        let port = PAGE.rsplit_once(':').and_then(|(_, port)| port.parse().ok()).unwrap_or(80);
        let mut stream = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), limit).ok()?;
        stream.set_read_timeout(Some(limit)).ok()?;
        stream.write_all(b"GET /api/pause-status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").ok()?;
        let mut reply = String::new();
        let _ = stream.read_to_string(&mut reply);
        Some(reply)
    };
    read_state(&ask().unwrap_or_default())
}

impl State {
    fn look(self) -> Look {
        match self {
            State::Unknown => Look::Plain,
            State::On | State::FullBlock => Look::On,
            State::Paused { .. } => Look::Paused,
            State::Starting | State::Partly => Look::Warning,
            State::NotRunning | State::WatchOnly => Look::Off,
        }
    }

    fn text(self, clock_after: impl Fn(u32) -> String) -> String {
        match self {
            State::Unknown => "Checking the filter".into(),
            State::NotRunning => "NOT WORKING: the filter is not running".into(),
            State::WatchOnly => "Watch-only: this PC is NOT protected".into(),
            State::Paused { minutes } => format!("Paused until {}", clock_after(minutes)),
            State::Starting => "The filter is starting".into(),
            State::Partly => "On, but not all of it works".into(),
            State::FullBlock => "Full Internet Block is on".into(),
            State::On => "The filter is on".into(),
        }
    }
}

/// The time on the clock so many minutes from now, written the way this person's Windows writes it.
fn clock_after(minutes: u32) -> String {
    let mut time = unsafe { GetLocalTime() };
    let at = (time.wHour as u32 * 60 + time.wMinute as u32 + minutes) % (24 * 60);
    (time.wHour, time.wMinute) = ((at / 60) as u16, (at % 60) as u16);
    let mut text = [0u16; 32];
    let length = unsafe { GetTimeFormatEx(PCWSTR::null(), TIME_NOSECONDS, Some(&time), PCWSTR::null(), Some(&mut text)) };
    String::from_utf16_lossy(&text[..(length as usize).saturating_sub(1)])
}

/// Size and time of a program file. An update puts another file under the same name.
type Stamp = (u64, SystemTime);

static STARTED_FROM: OnceLock<Option<Stamp>> = OnceLock::new();

fn stamp(program: &Path) -> Option<Stamp> {
    let file = std::fs::metadata(program).ok()?;
    Some((file.len(), file.modified().ok()?))
}

/// Whether an update has put another program in place of the one that was started, and is over.
fn was_replaced(started_from: Option<Stamp>, there: Option<Stamp>, now: SystemTime) -> bool {
    let (Some(old), Some(new)) = (started_from, there) else { return false };
    old != new && now.duration_since(new.1).is_ok_and(|age| age >= UPDATE_IS_OVER)
}

/// Goes on as the new program after an update, with the rights of the person who is signed in.
unsafe fn follow_update(hwnd: HWND) {
    let Ok(program) = std::env::current_exe() else { return };
    // Someone may be typing in an open window.
    if window::any_open() || !was_replaced(STARTED_FROM.get().copied().flatten(), stamp(&program), SystemTime::now()) {
        return;
    }
    // First, because a second copy ends at once while it finds this window.
    if DestroyWindow(hwnd).is_ok() {
        let _ = std::process::Command::new(program).spawn();
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    unsafe { run_tray() };
}

unsafe fn run_tray() {
    STARTED_FROM.get_or_init(|| stamp(&std::env::current_exe().ok()?));
    let class_name = wide("ShalomKarrFilterTray");
    // Someone started the program again: show its window instead of a second icon.
    if let Ok(running) = FindWindowExW(HWND_MESSAGE, None, PCWSTR(class_name.as_ptr()), None) {
        let _ = PostMessageW(running, WM_COMMAND, WPARAM(IDM_STATUS as usize), LPARAM(0));
        return;
    }
    // These can point the windows at another browser program, or open a door for developer tools.
    if option_env!("FILTER_PAGE").is_none() {
        for (name, _) in std::env::vars_os().filter(|(name, _)| name.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_")) {
            std::env::remove_var(name);
        }
    }
    let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    let hinstance = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();

    let wc = WNDCLASSEXW {
        cbSize: mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    RegisterClassExW(&wc);

    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        PCWSTR(class_name.as_ptr()),
        PCWSTR(wide("ShalomKarr Filter").as_ptr()),
        WINDOW_STYLE(0),
        0, 0, 0, 0,
        HWND_MESSAGE,
        HMENU::default(),
        hinstance,
        None,
    )
    .unwrap();

    show_state(hwnd);
    let to = hwnd.0 as isize;
    std::thread::spawn(move || loop {
        let now = ask_filter();
        *STATE.lock().unwrap() = now;
        let _ = PostMessageW(HWND(to as *mut _), WM_STATE, WPARAM(0), LPARAM(0));
        std::thread::sleep(ASK_EVERY);
    });

    let mut msg = MSG::default();
    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

fn tray_icon(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW { cbSize: mem::size_of::<NOTIFYICONDATAW>() as u32, hWnd: hwnd, uID: 1, ..Default::default() }
}

/// Puts the state in the icon and its tooltip. Also brings the icon back after the taskbar was started again.
unsafe fn show_state(hwnd: HWND) {
    let (state, _) = state();
    let tip = wide(&format!("ShalomKarr Filter\n{}", state.text(clock_after)));
    let icon = icon::draw(state.look(), GetSystemMetrics(SM_CXSMICON));
    let mut nid = NOTIFYICONDATAW { uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP, uCallbackMessage: WM_TRAY, hIcon: icon, ..tray_icon(hwnd) };
    let length = tip.len().min(127);
    nid.szTip[..length].copy_from_slice(&tip[..length]);
    if !Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool() {
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);
    }
    let _ = DestroyIcon(icon);
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam.0 & 0xFFFF) as u32;
            if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            } else if event == WM_LBUTTONUP {
                open_status(hwnd, "");
            }
            LRESULT(0)
        }
        WM_STATE => {
            show_state(hwnd);
            if state().0 != State::NotRunning {
                window::filter_answers();
            }
            follow_update(hwnd);
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as u32;
            match id {
                IDM_STATUS => open_status(hwnd, ""),
                IDM_PAUSE => open_status(hwnd, "#pause"),
                IDM_ASK => open_status(hwnd, "#ask"),
                IDM_REPORT => open_status(hwnd, "#report"),
                IDM_DASHBOARD => window::open(Kind::Manage, &format!("{DASHBOARD}/admin/")),
                IDM_UNINSTALL => {
                    // Asks for administrator rights and the dashboard code itself.
                    let _ = std::process::Command::new(r"C:\Program Files\ShalomKarr Filter\ShalomKarrFilterSetup.exe")
                        .arg("/uninstall")
                        .spawn();
                }
                IDM_EXIT => {
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            window::close_all();
            let _ = Shell_NotifyIconW(NIM_DELETE, &tray_icon(hwnd));
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// `form` is the part of the page to open, such as "#pause".
unsafe fn open_status(hwnd: HWND, form: &str) {
    // Without WebView2 the page opens in a browser, which cannot say what is wrong when the filter does not answer.
    if state().0 == State::NotRunning && !window::is_available() {
        let t = wide(&not_running_text());
        let c = wide("ShalomKarr Filter");
        MessageBoxW(hwnd, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), MB_OK | MB_ICONWARNING);
        return;
    }
    window::open(Kind::Status, &format!("{PAGE}/{form}"));
}

unsafe fn show_context_menu(hwnd: HWND) {
    let menu = CreatePopupMenu().unwrap();
    let (state, inspecting) = state();
    let add = |id: u32, text: &str| {
        let flags = if id == 0 { MF_STRING | MF_GRAYED } else { MF_STRING };
        let _ = AppendMenuW(menu, flags, id as usize, PCWSTR(wide(text).as_ptr()));
    };
    let line = || {
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    };
    add(0, &state.text(clock_after));
    if inspecting {
        add(0, "Web pages on this PC are checked");
    }
    line();
    add(IDM_STATUS, "&Open ShalomKarr Filter");
    // What a left click does.
    let _ = SetMenuDefaultItem(menu, IDM_STATUS, 0);
    add(IDM_PAUSE, "&Pause (needs a PIN)...");
    add(IDM_ASK, "&Ask to open a site...");
    add(IDM_REPORT, "&Report a problem...");
    line();
    add(IDM_DASHBOARD, "&Manage this PC...");
    add(IDM_UNINSTALL, "&Uninstall...");
    line();
    add(IDM_EXIT, "E&xit");

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None);
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(menu);
}

fn not_running_text() -> String {
    let running = |name| if check_service(name) { "Running" } else { "Stopped" };
    format!(
        "The filter is not answering. It restarts by itself; if this stays, restart the PC.\n\n\
         Filter service: {}\nWatchdog service: {}",
        running("ContentFilterAgent"),
        running("ContentFilterWatchdog"),
    )
}

fn check_service(name: &str) -> bool {
    let query = || unsafe {
        let manager = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let mut status = SERVICE_STATUS::default();
        let result = OpenServiceW(manager, &HSTRING::from(name), SERVICE_QUERY_STATUS).and_then(|service| {
            let result = QueryServiceStatus(service, &mut status);
            let _ = CloseServiceHandle(service);
            result
        });
        let _ = CloseServiceHandle(manager);
        result.map(|()| status.dwCurrentState == SERVICE_RUNNING)
    };
    query().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_running_service_from_a_missing_one() {
        assert!(check_service("EventLog"));
        assert!(!check_service("NoSuchServiceHere"));
    }

    #[test]
    fn a_new_program_takes_over_once_the_update_is_over() {
        let dir = std::env::temp_dir().join(format!("filter-tray-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (program, new) = (dir.join("tray.exe"), dir.join("tray.exe.new"));
        std::fs::write(&program, "old").unwrap();
        let started_from = stamp(&program);
        let (now, later) = (SystemTime::now(), SystemTime::now() + UPDATE_IS_OVER + Duration::from_secs(60));
        assert!(!was_replaced(started_from, stamp(&program), later), "nothing was updated");

        // As setup does it. The program that runs keeps its old file under another name.
        std::fs::write(&new, "newer").unwrap();
        std::fs::rename(&program, dir.join("tray.exe.old")).unwrap();
        assert!(!was_replaced(started_from, stamp(&program), later), "nothing to start for a moment, or after an uninstall");
        std::fs::rename(&new, &program).unwrap();
        assert!(!was_replaced(started_from, stamp(&program), now), "setup may still go back");
        assert!(was_replaced(started_from, stamp(&program), later));
        assert!(!was_replaced(stamp(&program), stamp(&program), later), "the new one does not start itself again");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_state_shown_is_the_one_the_filter_reported() {
        let reply = |facts: &str| read_state(&format!("HTTP/1.1 200 OK\r\n\r\n{{{facts}}}"));
        let on = r#""paused":false,"remaining_seconds":0,"watch_only":false,"ready":true,"problems":[]"#;
        assert_eq!(reply(on), (State::On, false));
        assert_eq!(reply(&format!(r#"{on},"inspecting":true"#)), (State::On, true));
        assert_eq!(reply(r#""paused":true,"remaining_seconds":61,"watch_only":false"#).0, State::Paused { minutes: 2 });
        assert_eq!(reply(r#""paused":true,"remaining_seconds":61,"watch_only":true"#).0, State::WatchOnly);
        assert_eq!(reply(&on.replace("\"ready\":true", "\"ready\":false")).0, State::Starting);
        assert_eq!(reply(&on.replace("[]", r#"["settings_not_saved"]"#)).0, State::On);
        assert_eq!(reply(&on.replace("[]", r#"["settings_not_saved","firewall"]"#)).0, State::Partly);
        assert_eq!(reply(r#""paused":false,"problems":[],"watch_only":false"#).0, State::On, "agents before this one do not say ready");
        assert_eq!(reply(&format!(r#"{on},"full_block":true"#)).0, State::FullBlock);
        assert_eq!(read_state("").0, State::NotRunning);
        assert_eq!(read_state("HTTP/1.1 200 OK\r\n\r\nanother program").0, State::NotRunning);
        // Text that the server wrote is in the same answer.
        let quoted = r#","refused_reports":[{"reason":"\"watch_only\":true"}]"#;
        assert_eq!(reply(&format!("{on}{quoted}")).0, State::On);
    }

    #[test]
    fn a_pc_that_is_not_protected_never_looks_or_reads_like_one_that_is() {
        let states = [State::Unknown, State::NotRunning, State::WatchOnly, State::Paused { minutes: 5 }, State::Starting, State::Partly];
        let at = |_| "9:23 PM".to_string();
        for state in states {
            assert_ne!(state.look(), Look::On, "{state:?}");
            assert_ne!(state.text(at), State::On.text(at));
        }
        assert_eq!(State::Paused { minutes: 5 }.text(at), "Paused until 9:23 PM");
        assert!(State::WatchOnly.text(at).contains("NOT protected"));
        assert_ne!(clock_after(0), clock_after(60));
        assert_eq!(clock_after(5).len(), clock_after(5).trim().len());
    }
}
