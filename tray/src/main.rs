#![windows_subsystem = "windows"]

use std::mem;
use std::os::windows::process::CommandExt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Services::*;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{HSTRING, PCWSTR};

const WM_TRAY: u32 = WM_USER + 1;
const IDM_STATUS: u32 = 1001;
const IDM_DASHBOARD: u32 = 1002;
const IDM_REPORT: u32 = 1003;
const IDM_EXIT: u32 = 1004;
const IDM_UNINSTALL: u32 = 1005;

/// What the filter itself says. None when it does not answer.
struct Status {
    paused: bool,
    watch_only: bool,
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
        watch_only: reply.contains("\"watch_only\":true"),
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
                IDM_STATUS | IDM_REPORT => {
                    if ask_filter().is_some() {
                        open_page(if id == IDM_REPORT { "http://127.0.0.1/#report" } else { "http://127.0.0.1/" });
                    } else {
                        let t = wide(&not_running_text());
                        let c = wide("ShalomKarr Filter");
                        MessageBoxW(hwnd, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), MB_OK | MB_ICONWARNING);
                    }
                }
                IDM_DASHBOARD => {
                    open_page("https://filter.shalomkarr.com/admin/");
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
        Some(Status { watch_only: true, .. }) => "NOT PROTECTED: watch-only mode, nothing is blocked",
        Some(Status { paused: true, .. }) => "Filter is paused",
        Some(_) => "Filter is on",
    };
    let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(wide(status_text).as_ptr()));
    if status.is_some_and(|s| s.inspecting) {
        let notice = wide("Web pages on this PC are checked");
        let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(notice.as_ptr()));
    }
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_STATUS as usize, PCWSTR(wide("Status and pause...").as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, IDM_REPORT as usize, PCWSTR(wide("Report a problem...").as_ptr()));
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

fn open_page(url: &str) {
    let _ = std::process::Command::new("cmd").args(["/C", "start", url]).creation_flags(0x08000000).spawn();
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
}
