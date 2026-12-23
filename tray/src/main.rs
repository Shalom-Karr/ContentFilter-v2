#![windows_subsystem = "windows"]

use std::mem;
use std::os::windows::process::CommandExt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::PCWSTR;

const WM_TRAY: u32 = WM_USER + 1;
const IDM_STATUS: u32 = 1001;
const IDM_DASHBOARD: u32 = 1002;
const IDM_EXIT: u32 = 1004;
const IDM_UNINSTALL: u32 = 1005;

/// What the filter itself says. None when it does not answer.
struct Status {
    paused: bool,
    inspecting: bool,
}

fn ask_filter() -> Option<Status> {
    let limit = Duration::from_millis(800);
    let mut stream = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 80)), limit).ok()?;
    stream.set_read_timeout(Some(limit)).ok()?;
    stream.write_all(b"GET /api/pause-status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").ok()?;
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
    reply.contains("\"paused\"").then(|| Status {
        paused: reply.contains("\"paused\":true"),
        inspecting: reply.contains("\"inspecting\":true"),
    })
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    unsafe { run_tray() };
}

unsafe fn run_tray() {
    let class_name = wide("ShalomKarrFilterTray");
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

    // Add tray icon
    let tip = wide("ShalomKarr Filter — Active");
    let mut nid = NOTIFYICONDATAW {
        cbSize: mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        hIcon: LoadIconW(HINSTANCE::default(), IDI_SHIELD).unwrap_or_default(),
        ..Default::default()
    };
    let tip_bytes = &tip[..tip.len().min(128)];
    nid.szTip[..tip_bytes.len()].copy_from_slice(tip_bytes);
    let _ = Shell_NotifyIconW(NIM_ADD, &nid);

    let mut msg = MSG::default();
    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam.0 & 0xFFFF) as u32;
            if event == WM_RBUTTONUP || event == WM_LBUTTONUP {
                show_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as u32;
            match id {
                IDM_STATUS => {
                    let status = get_status_text();
                    let t = wide(&status);
                    let c = wide("ShalomKarr Filter Status");
                    MessageBoxW(hwnd, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), MB_OK | MB_ICONINFORMATION);
                }
                IDM_DASHBOARD => {
                    let _ = std::process::Command::new("cmd")
                        .args(["/C", "start", "https://filter.shalomkarr.com/admin/"])
                        .creation_flags(0x08000000)
                        .spawn();
                }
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
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let menu = CreatePopupMenu().unwrap();
    let status = ask_filter();

    let status_text = match &status {
        None => "Filter is not running",
        Some(Status { paused: true, .. }) => "Filter is paused",
        Some(_) => "Filter is on",
    };
    let _ = AppendMenuW(menu, MF_STRING, IDM_STATUS as usize, PCWSTR(wide(status_text).as_ptr()));
    if status.is_some_and(|s| s.inspecting) {
        let notice = wide("Web pages on this PC are checked");
        let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(notice.as_ptr()));
    }
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_DASHBOARD as usize, PCWSTR(wide("Open Dashboard").as_ptr()));

    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_UNINSTALL as usize, PCWSTR(wide("Uninstall...").as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, IDM_EXIT as usize, PCWSTR(wide("Exit").as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None);
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(menu);
}

fn get_status_text() -> String {
    let status = ask_filter();
    let running = |name| if check_service(name) { "Running" } else { "Stopped" };
    let inspecting = match &status {
        Some(s) if s.inspecting => {
            "On. Pages opened in managed browsers are checked for blocked pages and files. \
             Banking, government and other private sites are not read. Page content is not saved."
        }
        _ => "Off",
    };

    format!(
        "Filter: {}\nFilter service: {}\nWatchdog service: {}\n\nWeb page checking: {inspecting}",
        match &status {
            None => "Not running",
            Some(s) if s.paused => "Paused",
            Some(_) => "On",
        },
        running("ContentFilterAgent"),
        running("ContentFilterWatchdog"),
    )
}

fn check_service(name: &str) -> bool {
    std::process::Command::new("sc")
        .args(["query", name])
        .creation_flags(0x08000000)
        .output()
        .map(|o| {
            let out = String::from_utf8_lossy(&o.stdout);
            out.contains("RUNNING")
        })
        .unwrap_or(false)
}
