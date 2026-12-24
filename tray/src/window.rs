//! The two windows. Both show a page in WebView2, which is part of Windows 11 and of an updated Windows 10. The
//! page gets no way into this program: no host objects, no messages.

use std::cell::RefCell;
use std::path::PathBuf;

use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::*;
use windows::core::{w, Interface, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::*;
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::Graphics::Gdi::*;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows::Win32::System::WinRT::EventRegistrationToken;
use windows::Win32::UI::HiDpi::*;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::*;

use crate::icon::{draw, Look};
use crate::{DASHBOARD, PAGE};

const OFFLINE: &str = include_str!("offline.html");
const NOT_RUNNING: &str = "<h1>The filter is not running</h1><p>There is no internet on this PC until it runs again. \
    It starts again by itself, and this window keeps checking. If this stays, restart the PC.</p>";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Status,
    /// The dashboard. Forgets the sign-in when it closes: the manager may use it on a child's PC.
    Manage,
}

impl Kind {
    /// Kept apart, or the dashboard's sign-in would live as long as the status window.
    fn profile(self) -> PCWSTR {
        match self {
            Kind::Status => w!("status"),
            Kind::Manage => w!("manage"),
        }
    }

    fn place_file(self) -> PathBuf {
        folder().join(if self == Kind::Status { "status-window.txt" } else { "manage-window.txt" })
    }
}

struct Open {
    kind: Kind,
    window: HWND,
    /// Where to go once the page can be shown.
    wanted: String,
    /// Our own message is shown, because the page did not answer.
    offline: bool,
    view: Option<(ICoreWebView2Controller, ICoreWebView2)>,
}

thread_local! {
    static OPEN: RefCell<Vec<Open>> = const { RefCell::new(Vec::new()) };
}

/// Never call Windows or WebView2 from inside `f`: both may call back into this file.
fn with<T>(window: HWND, f: impl FnOnce(&mut Open) -> T) -> Option<T> {
    OPEN.with_borrow_mut(|all| all.iter_mut().find(|open| open.window == window).map(f))
}

fn view_of(window: HWND) -> Option<(ICoreWebView2Controller, ICoreWebView2)> {
    with(window, |open| open.view.clone()).flatten()
}

fn folder() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from).join("ShalomKarr Filter")
}

// --- Which address opens where ---

#[derive(Debug, PartialEq, Eq)]
enum Way {
    Here,
    ManageWindow,
    Browser,
    Nowhere,
}

fn is_on(site: &str, address: &str) -> bool {
    address.strip_prefix(site).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

fn way(kind: Kind, address: &str) -> Way {
    let own = if kind == Kind::Status { PAGE } else { DASHBOARD };
    // Our own message arrives as a data address. A page cannot open one itself: the browser engine refuses that.
    if is_on(own, address) || address.starts_with("data:text/html") {
        Way::Here
    } else if is_on(DASHBOARD, address) {
        Way::ManageWindow
    } else if address.starts_with("https://") || address.starts_with("http://") {
        Way::Browser
    } else {
        Way::Nowhere
    }
}

/// Opens it wherever it belongs, unless that is the window that asked.
fn send_away(kind: Kind, address: &str) {
    match way(kind, address) {
        Way::ManageWindow => open(Kind::Manage, address),
        Way::Browser => open_in_browser(address),
        Way::Here | Way::Nowhere => {}
    }
}

pub fn open_in_browser(address: &str) {
    unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(address), None, None, SW_SHOWNORMAL) };
}

// --- Where the window is on the screen ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    dpi: i32,
}

impl Place {
    fn read(text: &str) -> Option<Self> {
        let numbers: Vec<i32> = text.split_whitespace().map(|n| n.parse().ok()).collect::<Option<_>>()?;
        let [x, y, width, height, dpi] = numbers[..] else { return None };
        ((100..20_000).contains(&width) && (100..20_000).contains(&height) && (48..1000).contains(&dpi)).then_some(Self { x, y, width, height, dpi })
    }

    fn write(&self) -> String {
        format!("{} {} {} {} {}", self.x, self.y, self.width, self.height, self.dpi)
    }

    /// The same size to the eye after the scaling changed, and all of it inside the free part of the screen.
    fn fit(self, work: RECT, dpi: i32) -> Self {
        let width = (self.width * dpi / self.dpi).min(work.right - work.left);
        let height = (self.height * dpi / self.dpi).min(work.bottom - work.top);
        Self { x: self.x.clamp(work.left, work.right - width), y: self.y.clamp(work.top, work.bottom - height), width, height, dpi }
    }
}

unsafe fn find_place(kind: Kind) -> Place {
    let saved = std::fs::read_to_string(kind.place_file()).ok().and_then(|text| Place::read(&text));
    let monitor = match saved {
        Some(p) => MonitorFromRect(&RECT { left: p.x, top: p.y, right: p.x + p.width, bottom: p.y + p.height }, MONITOR_DEFAULTTONEAREST),
        None => {
            let mut mouse = POINT::default();
            let _ = GetCursorPos(&mut mouse);
            MonitorFromPoint(mouse, MONITOR_DEFAULTTONEAREST)
        }
    };
    let mut info = MONITORINFO { cbSize: size_of::<MONITORINFO>() as u32, ..Default::default() };
    let _ = GetMonitorInfoW(monitor, &mut info);
    let (mut dpi, mut same) = (96, 96);
    let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dpi, &mut same);
    let (work, dpi) = (info.rcWork, dpi as i32);
    let place = saved.unwrap_or_else(|| {
        let (width, height) = if kind == Kind::Status { (456, 700) } else { (1100, 780) };
        let (width, height) = (width * dpi / 96, height * dpi / 96);
        Place { x: (work.left + work.right - width) / 2, y: (work.top + work.bottom - height) / 2, width, height, dpi }
    });
    place.fit(work, dpi)
}

unsafe fn save_place(kind: Kind, window: HWND) {
    let mut placement = WINDOWPLACEMENT { length: size_of::<WINDOWPLACEMENT>() as u32, ..Default::default() };
    if GetWindowPlacement(window, &mut placement).is_ok() {
        let r = placement.rcNormalPosition;
        let place = Place { x: r.left, y: r.top, width: r.right - r.left, height: r.bottom - r.top, dpi: GetDpiForWindow(window) as i32 };
        let _ = std::fs::write(kind.place_file(), place.write());
    }
}

// --- Light and dark ---

fn is_dark() -> bool {
    let (mut light, mut size) = (1u32, 4u32);
    let key = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let read = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key, w!("AppsUseLightTheme"), RRF_RT_REG_DWORD, None, Some((&mut light as *mut u32).cast()), Some(&mut size))
    };
    read.is_ok() && light == 0
}

/// The background of the pages, so that a window does not flash in the other colour while it opens.
fn background() -> [u8; 3] {
    if is_dark() { [0x1e, 0x29, 0x3b] } else { [0xff, 0xff, 0xff] }
}

unsafe fn follow_theme(window: HWND) {
    let dark = BOOL::from(is_dark());
    let _ = DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE, (&dark as *const BOOL).cast(), size_of::<BOOL>() as u32);
    if let Some((controller, _)) = view_of(window) {
        set_background(&controller);
    }
}

unsafe fn set_background(controller: &ICoreWebView2Controller) {
    if let Ok(controller) = controller.cast::<ICoreWebView2Controller2>() {
        let [r, g, b] = background();
        let _ = controller.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR { A: 255, R: r, G: g, B: b });
    }
}

// --- Opening and closing ---

pub fn is_available() -> bool {
    let mut version = PWSTR::null();
    let found = unsafe { GetAvailableCoreWebView2BrowserVersionString(PCWSTR::null(), &mut version) }.is_ok();
    !take_pwstr(version).is_empty() && found
}

/// There is one window of each kind. Asking again brings it to the front.
pub fn open(kind: Kind, address: &str) {
    if !is_available() {
        return open_in_browser(address);
    }
    let there = OPEN.with_borrow(|all| all.iter().find(|open| open.kind == kind).map(|open| open.window));
    unsafe {
        if let Some(window) = there {
            if IsIconic(window).as_bool() {
                let _ = ShowWindow(window, SW_RESTORE);
            }
            let _ = SetForegroundWindow(window);
            // The dashboard may be in the middle of something.
            if kind == Kind::Status {
                with(window, |open| open.wanted = address.to_string());
                go(window);
            }
            return;
        }
        let Some(window) = create_window(kind) else { return open_in_browser(address) };
        OPEN.with_borrow_mut(|all| all.push(Open { kind, window, wanted: address.to_string(), offline: false, view: None }));
        follow_theme(window);
        let _ = ShowWindow(window, SW_SHOWNORMAL);
        let _ = SetForegroundWindow(window);
        if start_view(kind, window).is_err() {
            give_up(window);
        }
    }
}

/// WebView2 is installed but does not start.
unsafe fn give_up(window: HWND) {
    if let Some(address) = with(window, |open| open.wanted.clone()) {
        let _ = DestroyWindow(window);
        open_in_browser(&address);
    }
}

unsafe fn create_window(kind: Kind) -> Option<HWND> {
    let instance = GetModuleHandleW(None).ok()?;
    let class = w!("ShalomKarrFilterWindow");
    // Fails when it is there already, which is fine.
    RegisterClassExW(&WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance.into(),
        hCursor: LoadCursorW(None, IDC_ARROW).ok()?,
        hIcon: draw(Look::Plain, GetSystemMetrics(SM_CXICON)),
        hIconSm: draw(Look::Plain, GetSystemMetrics(SM_CXSMICON)),
        lpszClassName: class,
        ..Default::default()
    });
    let title = if kind == Kind::Status { w!("ShalomKarr Filter") } else { w!("Manage this PC - ShalomKarr Filter") };
    let p = find_place(kind);
    CreateWindowExW(WINDOW_EX_STYLE(0), class, title, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, p.x, p.y, p.width, p.height, None, None, instance, None).ok()
}

unsafe fn start_view(kind: Kind, window: HWND) -> windows::core::Result<()> {
    let _ = std::fs::create_dir_all(folder());
    let made = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |result, environment| {
        let started = result.and_then(|()| create_view(kind, window, environment.ok_or(E_POINTER)?));
        if started.is_err() {
            give_up(window);
        }
        Ok(())
    }));
    CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), &HSTRING::from(folder().as_path()), None::<&ICoreWebView2EnvironmentOptions>, &made)
}

unsafe fn create_view(kind: Kind, window: HWND, environment: ICoreWebView2Environment) -> windows::core::Result<()> {
    // Older than this it cannot forget a sign-in. The default browser is used then.
    let environment: ICoreWebView2Environment10 = environment.cast()?;
    let options = environment.CreateCoreWebView2ControllerOptions()?;
    options.SetIsInPrivateModeEnabled(true)?;
    options.SetProfileName(kind.profile())?;
    let made = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |result, controller| {
        let ready = result.and_then(|()| {
            let controller = controller.ok_or(E_POINTER)?;
            // Someone may have closed the window meanwhile.
            if with(window, |_| ()).is_none() {
                return controller.Close();
            }
            let view = controller.CoreWebView2()?;
            restrict(kind, window, &view)?;
            set_background(&controller);
            with(window, |open| open.view = Some((controller.clone(), view)));
            resize(window);
            go(window);
            if GetForegroundWindow() == window {
                let _ = controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
            }
            Ok(())
        });
        if ready.is_err() {
            give_up(window);
        }
        Ok(())
    }));
    environment.CreateCoreWebView2ControllerWithOptions(window, &options, &made)
}

/// Takes away everything these pages do not need, and keeps other sites out.
unsafe fn restrict(kind: Kind, window: HWND, view: &ICoreWebView2) -> windows::core::Result<()> {
    let settings: ICoreWebView2Settings4 = view.Settings()?.cast()?;
    settings.SetAreDevToolsEnabled(false)?;
    settings.SetAreDefaultContextMenusEnabled(false)?;
    settings.SetAreBrowserAcceleratorKeysEnabled(false)?;
    settings.SetAreHostObjectsAllowed(false)?;
    settings.SetIsWebMessageEnabled(false)?;
    settings.SetIsBuiltInErrorPageEnabled(false)?;
    settings.SetIsStatusBarEnabled(false)?;
    settings.SetIsPasswordAutosaveEnabled(false)?;
    settings.SetIsGeneralAutofillEnabled(false)?;

    let mut token = EventRegistrationToken::default();
    let starting = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        let mut address = PWSTR::null();
        args.Uri(&mut address)?;
        let address = take_pwstr(address);
        if way(kind, &address) != Way::Here {
            args.SetCancel(true)?;
            send_away(kind, &address);
        }
        Ok(())
    }));
    view.add_NavigationStarting(&starting, &mut token)?;

    let in_frame = NavigationStartingEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        let mut address = PWSTR::null();
        args.Uri(&mut address)?;
        if way(kind, &take_pwstr(address)) != Way::Here {
            args.SetCancel(true)?;
        }
        Ok(())
    }));
    view.add_FrameNavigationStarting(&in_frame, &mut token)?;

    let new_window = NewWindowRequestedEventHandler::create(Box::new(move |view, args| {
        let (Some(view), Some(args)) = (view, args) else { return Ok(()) };
        args.SetHandled(true)?;
        let mut address = PWSTR::null();
        args.Uri(&mut address)?;
        let address = take_pwstr(address);
        if way(kind, &address) == Way::Here {
            view.Navigate(&HSTRING::from(&address))?;
        } else {
            send_away(kind, &address);
        }
        Ok(())
    }));
    view.add_NewWindowRequested(&new_window, &mut token)?;

    let download = DownloadStartingEventHandler::create(Box::new(|_, args| {
        let Some(args) = args else { return Ok(()) };
        args.SetCancel(true)?;
        args.SetHandled(true)
    }));
    view.cast::<ICoreWebView2_4>()?.add_DownloadStarting(&download, &mut token)?;

    let permission = PermissionRequestedEventHandler::create(Box::new(|_, args| match args {
        Some(args) => args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY),
        None => Ok(()),
    }));
    view.add_PermissionRequested(&permission, &mut token)?;

    let completed = NavigationCompletedEventHandler::create(Box::new(move |view, args| {
        let (Some(view), Some(args)) = (view, args) else { return Ok(()) };
        let mut worked = BOOL::default();
        args.IsSuccess(&mut worked)?;
        let mut why = COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN;
        args.WebErrorStatus(&mut why)?;
        let mut answer = 0;
        args.cast::<ICoreWebView2NavigationCompletedEventArgs2>()?.HttpStatusCode(&mut answer)?;
        // An error page from the server is an answer too. A refused download or address leaves the page as it was.
        if !worked.as_bool() && answer == 0 && why != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED {
            with(window, |open| open.offline = true);
            view.NavigateToString(&HSTRING::from(offline_page(kind)))?;
        }
        Ok(())
    }));
    view.add_NavigationCompleted(&completed, &mut token)?;

    let failed = ProcessFailedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        let mut what = COREWEBVIEW2_PROCESS_FAILED_KIND::default();
        args.ProcessFailedKind(&mut what)?;
        if what == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED || what == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED {
            let _ = PostMessageW(window, WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        Ok(())
    }));
    view.add_ProcessFailed(&failed, &mut token)
}

fn offline_page(kind: Kind) -> String {
    let message = match kind {
        Kind::Status => NOT_RUNNING.to_string(),
        Kind::Manage => format!(
            "<h1>The dashboard cannot be reached</h1><p>Check the internet connection of this PC.</p><a href=\"{DASHBOARD}/admin/\">Try again</a>"
        ),
    };
    OFFLINE.replace("{message}", &message)
}

unsafe fn go(window: HWND) {
    let wanted = with(window, |open| {
        open.offline = false;
        open.wanted.clone()
    });
    if let (Some(wanted), Some((_, view))) = (wanted, view_of(window)) {
        let _ = view.Navigate(&HSTRING::from(wanted));
    }
}

/// The filter answers. A window that says otherwise goes to the page it was opened for.
pub fn filter_answers() {
    let waiting = OPEN.with_borrow(|all| all.iter().find(|open| open.kind == Kind::Status && open.offline).map(|open| open.window));
    if let Some(window) = waiting {
        unsafe { go(window) };
    }
}

pub fn any_open() -> bool {
    OPEN.with_borrow(|all| !all.is_empty())
}

pub fn close_all() {
    let windows: Vec<HWND> = OPEN.with_borrow(|all| all.iter().map(|open| open.window).collect());
    for window in windows {
        unsafe { SendMessageW(window, WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }
}

unsafe fn resize(window: HWND) {
    let mut area = RECT::default();
    if let (Some((controller, _)), Ok(())) = (view_of(window), GetClientRect(window, &mut area)) {
        let _ = controller.SetBounds(area);
    }
}

unsafe extern "system" fn window_proc(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_SIZE => {
            if let Some((controller, _)) = view_of(window) {
                let _ = controller.SetIsVisible(wparam.0 as u32 != SIZE_MINIMIZED);
            }
            resize(window);
        }
        WM_MOVE => {
            if let Some((controller, _)) = view_of(window) {
                let _ = controller.NotifyParentWindowPositionChanged();
            }
        }
        WM_SETFOCUS => {
            if let Some((controller, _)) = view_of(window) {
                let _ = controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
            }
        }
        WM_DPICHANGED => {
            let r = *(lparam.0 as *const RECT);
            let _ = SetWindowPos(window, None, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
            return LRESULT(0);
        }
        WM_GETMINMAXINFO => {
            let dpi = GetDpiForWindow(window) as i32;
            (*(lparam.0 as *mut MINMAXINFO)).ptMinTrackSize = POINT { x: 340 * dpi / 96, y: 320 * dpi / 96 };
            return LRESULT(0);
        }
        WM_SETTINGCHANGE => follow_theme(window),
        WM_ERASEBKGND => {
            let mut area = RECT::default();
            let _ = GetClientRect(window, &mut area);
            let [r, g, b] = background();
            let brush = CreateSolidBrush(COLORREF(u32::from_le_bytes([r, g, b, 0])));
            FillRect(HDC(wparam.0 as *mut _), &area, brush);
            let _ = DeleteObject(brush);
            return LRESULT(1);
        }
        WM_CLOSE => {
            if let Some(kind) = with(window, |open| open.kind) {
                save_place(kind, window);
            }
        }
        WM_DESTROY => {
            let gone = OPEN.with_borrow_mut(|all| all.iter().position(|open| open.window == window).map(|i| all.remove(i)));
            if let Some((controller, _)) = gone.and_then(|open| open.view) {
                let _ = controller.Close();
            }
        }
        _ => {}
    }
    DefWindowProcW(window, message, wparam, lparam)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_addresses_open_in_a_window() {
        for (kind, address, expected) in [
            (Kind::Status, "http://127.0.0.1/#pause", Way::Here),
            (Kind::Status, "http://127.0.0.1", Way::Here),
            (Kind::Status, "data:text/html;charset=utf-8;base64,AA", Way::Here),
            (Kind::Status, "https://filter.shalomkarr.com/admin/", Way::ManageWindow),
            (Kind::Status, "http://127.0.0.1.evil.example/", Way::Browser),
            (Kind::Status, "http://127.0.0.1:8080/", Way::Browser),
            (Kind::Manage, "https://filter.shalomkarr.com/admin/login.html?a#b", Way::Here),
            (Kind::Manage, "http://127.0.0.1/", Way::Browser),
            (Kind::Manage, "http://filter.shalomkarr.com/admin/", Way::Browser),
            (Kind::Manage, "https://filter.shalomkarr.com.evil.example/", Way::Browser),
            (Kind::Manage, "https://filter.shalomkarr.com@evil.example/", Way::Browser),
            (Kind::Manage, "https://github.com/", Way::Browser),
            (Kind::Manage, "file:///C:/Windows/System32/calc.exe", Way::Nowhere),
            (Kind::Manage, "ms-settings:network", Way::Nowhere),
            (Kind::Manage, "javascript:alert(1)", Way::Nowhere),
        ] {
            assert_eq!(way(kind, address), expected, "{kind:?} {address}");
        }
    }

    #[test]
    fn a_window_comes_back_where_it_was_and_always_on_the_screen() {
        let work = RECT { left: 0, top: 0, right: 1920, bottom: 1040 };
        let place = Place { x: 300, y: 200, width: 456, height: 700, dpi: 96 };
        assert_eq!(Place::read(&place.write()), Some(place));
        assert_eq!(place.fit(work, 96), place);
        let far = Place { x: 5000, y: -900, ..place }.fit(work, 96);
        assert_eq!((far.x, far.y), (1920 - 456, 0));
        let doubled = place.fit(work, 192);
        assert_eq!((doubled.width, doubled.height, doubled.y), (912, 1040, 0), "as large to the eye, and no larger than the screen");
        for damaged in ["", "1 2 3", "0 0 0 0 96", "0 0 456 700 0", "a b c d e", "0 0 456 700 96 1"] {
            assert_eq!(Place::read(damaged), None, "{damaged}");
        }
    }

    #[test]
    fn the_window_itself_says_that_the_filter_is_not_running() {
        let page = offline_page(Kind::Status);
        assert!(page.contains("The filter is not running") && page.contains("There is no internet") && !page.contains("{message}"));
        assert!(!page.contains("http"), "it must work with nothing else running");
        assert!(offline_page(Kind::Manage).contains("https://filter.shalomkarr.com/admin/"));
    }

    #[test]
    fn the_two_windows_do_not_share_a_sign_in() {
        let [status, manage] = [Kind::Status, Kind::Manage].map(|kind| unsafe { kind.profile().to_string() }.unwrap());
        assert_ne!(status, manage);
    }
}
