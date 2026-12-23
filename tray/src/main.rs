#![windows_subsystem = "windows"]

use std::mem;
use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::Foundation::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::PCWSTR;

const WM_TRAY: u32 = WM_USER + 1;
const IDM_STATUS: u32 = 1001;
const IDM_DASHBOARD: u32 = 1002;
const IDM_PAUSE: u32 = 1003;
const IDM_EXIT: u32 = 1004;
const IDM_UNINSTALL: u32 = 1005;

static PAUSED: AtomicBool = AtomicBool::new(false);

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
                IDM_PAUSE => {
                    let was_paused = PAUSED.load(Ordering::Relaxed);
                    PAUSED.store(!was_paused, Ordering::Relaxed);
                    update_tray_tip(hwnd, !was_paused);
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
    let paused = PAUSED.load(Ordering::Relaxed);

    let status_text = if paused {
        wide("Status: Paused")
    } else {
        wide("Status: Active")
    };
    let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, IDM_STATUS as usize, PCWSTR(status_text.as_ptr()));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, IDM_DASHBOARD as usize, PCWSTR(wide("Open Dashboard").as_ptr()));

    let pause_text = if paused { wide("Resume Filtering") } else { wide("Pause Filtering...") };
    let _ = AppendMenuW(menu, MF_STRING, IDM_PAUSE as usize, PCWSTR(pause_text.as_ptr()));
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
    let paused = PAUSED.load(Ordering::Relaxed);
    let agent_running = check_service("ContentFilterAgent");
    let watchdog_running = check_service("ContentFilterWatchdog");

    format!(
        "Filter Status: {}\n\
         Agent Service: {}\n\
         Watchdog Service: {}\n\n\
         DNS: 127.0.0.1 (local filter)",
        if paused { "PAUSED" } else { "ACTIVE" },
        if agent_running { "Running" } else { "Stopped" },
        if watchdog_running { "Running" } else { "Stopped" },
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

unsafe fn update_tray_tip(hwnd: HWND, paused: bool) {
    let tip_str = if paused {
        "ShalomKarr Filter — Paused"
    } else {
        "ShalomKarr Filter — Active"
    };
    let tip = wide(tip_str);

    let mut nid = NOTIFYICONDATAW {
        cbSize: mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_TIP,
        ..Default::default()
    };
    let tip_bytes = &tip[..tip.len().min(128)];
    nid.szTip[..tip_bytes.len()].copy_from_slice(tip_bytes);
    let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
}
