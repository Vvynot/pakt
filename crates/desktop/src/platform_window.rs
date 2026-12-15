//! Cross-platform window activation, visibility, and platform tray helpers.
//! Ensures close-interception dialogs never stay trapped inside a hidden or
//! minimized window, and toggles macOS Dock presence dynamically so the Dock
//! icon shows while the workbench is open and disappears when collapsed/minimized
//! to the top Menu Bar.

use eframe::egui;

/// Show the macOS workbench in the Dock and Command+Tab while its window is open.
#[cfg(all(target_os = "macos", not(test)))]
pub(crate) fn apply_mac_regular_policy() {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::MainThreadMarker;
    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    }
}

/// Hide the macOS workbench from the bottom Dock when minimized/collapsed to the
/// top Menu Bar (NSStatusBar), leaving only the menu-bar icon visible.
#[cfg(all(target_os = "macos", not(test)))]
pub(crate) fn hide_mac_workbench_to_menu_bar() {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::MainThreadMarker;
    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        for window in app.windows().iter() {
            if window.canBecomeKeyWindow() {
                window.orderOut(None);
            }
        }
        app.hide(None);
        let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    }
}

/// Un-hide, de-minimize, and focus the workbench window so user actions from
/// the top Menu Bar (macOS), bottom-right System Tray (Windows), post-auth
/// recovery, or a close-interception modal always surface the window reliably.
pub(crate) fn bring_workbench_to_front(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    if !cfg!(test) {
        bring_native_window_to_front();
    }
    ctx.request_repaint();
}

/// Intercept a close request and immediately bring the workbench window to the
/// front so any confirmation modal or status message is guaranteed visible.
pub(crate) fn cancel_close_and_reveal(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
    bring_workbench_to_front(ctx);
}

/// Intercept a close request and hide the window into the platform tray area
/// (used on Windows so closing the window leaves only the bottom-right tray).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn hide_workbench_to_tray(ctx: &egui::Context) {
    #[cfg(windows)]
    if !cfg!(test) {
        win32::record_main_window();
    }
    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
}

#[cfg(target_os = "macos")]
fn bring_native_window_to_front() {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
    use objc2_foundation::MainThreadMarker;
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
    app.unhide(None);
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    for window in app.windows().iter() {
        if !window.canBecomeKeyWindow() {
            continue;
        }
        let title = window.title().to_string();
        if !is_mac_primary_window(window.parentWindow().is_some(), &title) {
            continue;
        }
        if window.isMiniaturized() {
            window.deminiaturize(None);
        }
        window.makeKeyAndOrderFront(None);
    }
}

/// Dispatch native window restoration onto macOS AppKit's main queue from a
/// background IPC reader thread so a hidden/minimized `Accessory` workbench
/// always wakes up even when macOS pauses `RedrawRequested` for hidden windows.
#[cfg(all(target_os = "macos", not(test)))]
pub(crate) fn wake_mac_window_to_front_from_any_thread() {
    use std::ffi::c_void;
    unsafe extern "C" {
        static _dispatch_main_q: c_void;
        fn dispatch_async_f(
            queue: *const c_void,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }
    extern "C" fn reveal_on_main(_: *mut c_void) {
        bring_native_window_to_front();
    }
    // SAFETY: `_dispatch_main_q` is process-owned and `reveal_on_main` ignores context.
    unsafe {
        dispatch_async_f(
            &raw const _dispatch_main_q,
            std::ptr::null_mut(),
            reveal_on_main,
        );
    }
}

#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn is_main_window_title(title: &str) -> bool {
    let trimmed = title.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with("pa-detail-hidden-")
        && trimmed != "报文详情"
        && trimmed != "Packet Inspector"
        && trimmed != "详情"
        && trimmed != "Inspector"
        && (trimmed.contains("Pakt") || trimmed.contains("Protocol Analyzer"))
}

#[cfg(any(target_os = "macos", test))]
fn is_mac_primary_window(has_parent: bool, title: &str) -> bool {
    !has_parent && !title.starts_with("pa-detail-hidden-") && is_main_window_title(title)
}

#[cfg(windows)]
mod win32 {
    use std::{
        ffi::{c_void, OsString},
        os::windows::ffi::OsStringExt,
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicIsize, Ordering},
            Mutex,
        },
    };

    type Hwnd = *mut c_void;
    type Hdrop = *mut c_void;
    type Bool = i32;
    type Wparam = usize;
    type Lparam = isize;
    type Lresult = isize;
    type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;
    const GW_OWNER: u32 = 4;
    const GWLP_WNDPROC: i32 = -4;
    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const HWND_TOPMOST: Hwnd = (-1isize) as Hwnd;
    const HWND_NOTOPMOST: Hwnd = (-2isize) as Hwnd;
    const WM_NULL: u32 = 0x0000;
    const WM_GETTEXT: u32 = 0x000D;
    const WM_PAINT: u32 = 0x000F;
    const WM_COPYGLOBALDATA: u32 = 0x0049;
    const WM_COPYDATA: u32 = 0x004A;
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_DROPFILES: u32 = 0x0233;
    const MSGFLT_ALLOW: u32 = 1;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    const TITLE_QUERY_TIMEOUT_MS: u32 = 50;

    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static SUBCLASSED_HWND: AtomicIsize = AtomicIsize::new(0);
    static ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
    static HAS_DROPPED_FILES: AtomicBool = AtomicBool::new(false);
    static DROPPED_FILES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn RevokeDragDrop(hwnd: Hwnd) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn DragAcceptFiles(hwnd: Hwnd, accept: Bool);
        fn DragQueryFileW(hdrop: Hdrop, file_index: u32, file_buf: *mut u16, buf_len: u32) -> u32;
        fn DragFinish(hdrop: Hdrop);
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            cb: Option<unsafe extern "system" fn(Hwnd, Lparam) -> Bool>,
            lparam: Lparam,
        ) -> Bool;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindow(hwnd: Hwnd, cmd: u32) -> Hwnd;
        fn GetWindowLongW(hwnd: Hwnd, index: i32) -> i32;
        fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, new_long: isize) -> isize;
        fn CallWindowProcW(
            prev_wnd_func: isize,
            hwnd: Hwnd,
            msg: u32,
            wparam: Wparam,
            lparam: Lparam,
        ) -> Lresult;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
        fn ChangeWindowMessageFilterEx(
            hwnd: Hwnd,
            message: u32,
            action: u32,
            change_filter_struct: *mut c_void,
        ) -> Bool;
        fn GetWindowTextW(hwnd: Hwnd, text: *mut u16, max_count: i32) -> i32;
        fn GetClassNameW(hwnd: Hwnd, class_name: *mut u16, max_count: i32) -> i32;
        fn SendMessageTimeoutW(
            hwnd: Hwnd,
            msg: u32,
            wparam: Wparam,
            lparam: Lparam,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> Lresult;
        fn IsWindow(hwnd: Hwnd) -> Bool;
        fn IsWindowVisible(hwnd: Hwnd) -> Bool;
        fn IsIconic(hwnd: Hwnd) -> Bool;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
        fn ShowWindowAsync(hwnd: Hwnd, cmd: i32) -> Bool;
        fn GetForegroundWindow() -> Hwnd;
        fn AttachThreadInput(id_attach: u32, id_attach_to: u32, f_attach: Bool) -> Bool;
        fn BringWindowToTop(hwnd: Hwnd) -> Bool;
        fn SetWindowPos(
            hwnd: Hwnd,
            hwnd_insert_after: Hwnd,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> Bool;
        fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
        fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Bool;
    }

    fn is_skipped_window_class(class_buf: &[u16], len: i32) -> bool {
        if len <= 0 {
            return false;
        }
        let slice = &class_buf[..(len as usize).min(class_buf.len())];
        [
            crate::tray_windows::TRAY_WINDOW_CLASS,
            crate::tray_windows::FLYOUT_WINDOW_CLASS,
            "IME",
            "MSCTFIME UI",
        ]
        .iter()
        .any(|name| slice.iter().copied().eq(name.encode_utf16()))
    }

    enum TitleQuery {
        Ok(String),
        TimedOut,
    }

    unsafe fn read_window_title(hwnd: Hwnd, win_tid: u32, current_tid: u32) -> TitleQuery {
        let mut buf = [0u16; 256];
        if win_tid == current_tid {
            let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            let count = if len > 0 {
                (len as usize).min(buf.len())
            } else {
                0
            };
            TitleQuery::Ok(String::from_utf16_lossy(&buf[..count]))
        } else {
            // Cross-thread GetWindowTextW sends a synchronous WM_GETTEXT that can deadlock
            // if the UI thread is blocked joining the tray thread during shutdown; use a
            // bounded SendMessageTimeoutW instead.
            let mut written: usize = 0;
            let ok = SendMessageTimeoutW(
                hwnd,
                WM_GETTEXT,
                buf.len(),
                buf.as_mut_ptr() as Lparam,
                SMTO_ABORTIFHUNG,
                TITLE_QUERY_TIMEOUT_MS,
                &mut written,
            );
            if ok == 0 {
                return TitleQuery::TimedOut;
            }
            let count = written.min(buf.len());
            TitleQuery::Ok(String::from_utf16_lossy(&buf[..count]))
        }
    }

    unsafe fn is_main_window_candidate(
        hwnd: Hwnd,
        pid: u32,
        current_tid: u32,
        allow_timeout_for_cached: bool,
    ) -> bool {
        if hwnd.is_null() || IsWindow(hwnd) == 0 {
            return false;
        }
        let mut win_pid: u32 = 0;
        let win_tid = GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid != pid
            || !GetWindow(hwnd, GW_OWNER).is_null()
            || ((GetWindowLongW(hwnd, GWL_STYLE) as u32) & WS_CAPTION) == 0
            || ((GetWindowLongW(hwnd, GWL_EXSTYLE) as u32) & WS_EX_TOOLWINDOW) != 0
        {
            return false;
        }
        let mut class_buf = [0u16; 64];
        let class_len = GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
        if is_skipped_window_class(&class_buf, class_len) {
            return false;
        }
        match read_window_title(hwnd, win_tid, current_tid) {
            TitleQuery::Ok(title) => super::is_main_window_title(&title),
            TitleQuery::TimedOut => allow_timeout_for_cached,
        }
    }

    struct Search {
        pid: u32,
        current_tid: u32,
        found: Hwnd,
    }

    unsafe extern "system" fn enum_proc(hwnd: Hwnd, lparam: Lparam) -> Bool {
        let state = &mut *(lparam as *mut Search);
        if is_main_window_candidate(hwnd, state.pid, state.current_tid, false) {
            state.found = hwnd;
            return 0;
        }
        1
    }

    unsafe fn find_main_window() -> Option<Hwnd> {
        let pid = GetCurrentProcessId();
        let current_tid = GetCurrentThreadId();
        let cached = MAIN_HWND.load(Ordering::Acquire) as Hwnd;
        if is_main_window_candidate(cached, pid, current_tid, true) {
            return Some(cached);
        }
        if !cached.is_null() {
            MAIN_HWND.store(0, Ordering::Release);
        }
        let mut search = Search {
            pid,
            current_tid,
            found: std::ptr::null_mut(),
        };
        EnumWindows(Some(enum_proc), (&mut search as *mut Search) as Lparam);
        if !search.found.is_null() {
            MAIN_HWND.store(search.found as isize, Ordering::Release);
            Some(search.found)
        } else {
            None
        }
    }

    unsafe fn collect_dropped_files(hdrop: Hdrop) {
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, std::ptr::null_mut(), 0);
        if count == 0 {
            return;
        }
        let mut paths = Vec::with_capacity(count as usize);
        for index in 0..count {
            let len = DragQueryFileW(hdrop, index, std::ptr::null_mut(), 0);
            if len == 0 || len > 65_535 {
                continue;
            }
            let mut buf = vec![0u16; (len as usize) + 1];
            let written = DragQueryFileW(hdrop, index, buf.as_mut_ptr(), buf.len() as u32);
            if written > 0 {
                let end = (written as usize).min(buf.len());
                paths.push(PathBuf::from(OsString::from_wide(&buf[..end])));
            }
        }
        if !paths.is_empty() {
            if let Ok(mut queue) = DROPPED_FILES.lock() {
                queue.extend(paths);
                HAS_DROPPED_FILES.store(true, Ordering::Release);
            }
        }
    }

    unsafe extern "system" fn drop_files_wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        wparam: Wparam,
        lparam: Lparam,
    ) -> Lresult {
        if msg == WM_DROPFILES {
            let hdrop = wparam as Hdrop;
            if !hdrop.is_null() {
                collect_dropped_files(hdrop);
                DragFinish(hdrop);
                PostMessageW(hwnd, WM_PAINT, 0, 0);
            }
            return 0;
        }
        let orig = ORIG_WNDPROC.load(Ordering::Acquire);
        if msg == WM_NCDESTROY && SUBCLASSED_HWND.load(Ordering::Acquire) == hwnd as isize {
            SUBCLASSED_HWND.store(0, Ordering::Release);
        }
        if orig != 0 {
            CallWindowProcW(orig, hwnd, msg, wparam, lparam)
        } else {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }

    unsafe fn install_uipi_drop_handler(hwnd: Hwnd) {
        if hwnd.is_null() {
            return;
        }
        let hwnd_raw = hwnd as isize;
        if SUBCLASSED_HWND.load(Ordering::Acquire) == hwnd_raw {
            return;
        }
        let mut win_pid: u32 = 0;
        let win_tid = GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_tid == 0 || win_tid != GetCurrentThreadId() {
            return;
        }

        // Allow WM_DROPFILES and related drag messages from Medium-IL Explorer
        // across Windows UIPI when the workbench runs elevated as Administrator.
        for msg in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
            ChangeWindowMessageFilterEx(hwnd, msg, MSGFLT_ALLOW, std::ptr::null_mut());
        }

        // Revoke winit's OLE IDropTarget (blocked by UIPI from unelevated Explorer)
        // and switch the window to shell WM_DROPFILES delivery.
        let _ = RevokeDragDrop(hwnd);
        DragAcceptFiles(hwnd, 1);

        let new_proc: WndProc = drop_files_wnd_proc;
        let new_proc_addr = new_proc as usize as isize;
        let current = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if current == 0 || current == new_proc_addr {
            SUBCLASSED_HWND.store(hwnd_raw, Ordering::Release);
            return;
        }
        ORIG_WNDPROC.store(current, Ordering::Release);
        let prev = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, new_proc_addr);
        if prev != 0 {
            if prev != new_proc_addr {
                ORIG_WNDPROC.store(prev, Ordering::Release);
            }
            SUBCLASSED_HWND.store(hwnd_raw, Ordering::Release);
        }
    }

    pub(super) fn record_main_window() {
        unsafe {
            let cached = MAIN_HWND.load(Ordering::Acquire);
            if cached != 0
                && SUBCLASSED_HWND.load(Ordering::Acquire) == cached
                && IsWindow(cached as Hwnd) != 0
            {
                return;
            }
            if let Some(hwnd) = find_main_window() {
                install_uipi_drop_handler(hwnd);
            }
        }
    }

    pub(super) fn take_dropped_files() -> Vec<PathBuf> {
        if !cfg!(test) && SUBCLASSED_HWND.load(Ordering::Acquire) == 0 {
            record_main_window();
        }
        if !HAS_DROPPED_FILES.load(Ordering::Acquire) {
            return Vec::new();
        }
        match DROPPED_FILES.lock() {
            Ok(mut queue) => {
                HAS_DROPPED_FILES.store(false, Ordering::Release);
                std::mem::take(&mut *queue)
            }
            Err(_) => Vec::new(),
        }
    }

    pub(super) fn bring_to_front() {
        unsafe {
            let Some(hwnd) = find_main_window() else {
                return;
            };
            let cmd = if IsIconic(hwnd) != 0 {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            let cur_tid = GetCurrentThreadId();
            let mut win_pid: u32 = 0;
            let win_tid = GetWindowThreadProcessId(hwnd, &mut win_pid);
            let fg_hwnd = GetForegroundWindow();
            let mut fg_pid: u32 = 0;
            let fg_tid = if fg_hwnd.is_null() {
                0
            } else {
                GetWindowThreadProcessId(fg_hwnd, &mut fg_pid)
            };

            let attached_fg = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
            let attached_win = win_tid != 0
                && win_tid != cur_tid
                && win_tid != fg_tid
                && AttachThreadInput(cur_tid, win_tid, 1) != 0;

            if win_tid == cur_tid {
                ShowWindow(hwnd, cmd);
            } else {
                // Async avoids cross-thread SendMessage deadlock if the UI thread is
                // concurrently tearing down the tray thread.
                ShowWindowAsync(hwnd, cmd);
            }
            // Brief TOPMOST pulse reliably lifts a restored tray window above Explorer
            // even when Windows foreground lock is active.
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            SetWindowPos(
                hwnd,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);

            if attached_win {
                AttachThreadInput(cur_tid, win_tid, 0);
            }
            if attached_fg {
                AttachThreadInput(cur_tid, fg_tid, 0);
            }

            // Ensure winit exits WaitMessage and dispatches WM_PAINT immediately.
            PostMessageW(hwnd, WM_NULL, 0, 0);
            PostMessageW(hwnd, WM_PAINT, 0, 0);
        }
    }

    pub(super) fn wake_hidden() {
        unsafe {
            let Some(hwnd) = find_main_window() else {
                return;
            };
            if IsWindowVisible(hwnd) == 0 {
                // Win32 suppresses synthetic WM_PAINT from RedrawWindow when WS_VISIBLE == 0.
                // Posting WM_NULL + WM_PAINT wakes winit's WndProc so eframe::App::update()
                // can drain live capture or handle tray actions while hidden.
                PostMessageW(hwnd, WM_NULL, 0, 0);
                PostMessageW(hwnd, WM_PAINT, 0, 0);
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn record_native_main_window() {
    win32::record_main_window();
}

#[cfg(windows)]
pub(crate) fn bring_native_window_to_front() {
    win32::bring_to_front();
}

/// Wake a tray-hidden Windows workbench without toggling `WS_VISIBLE` behind winit's back.
#[cfg(windows)]
pub(crate) fn wake_hidden_native_window() {
    win32::wake_hidden();
}

/// Drain any files dropped onto the native window via Win32 `WM_DROPFILES`
/// (supports drag-and-drop from unelevated Explorer into an elevated workbench
/// where UIPI blocks OLE `IDropTarget`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn take_dropped_files() -> Vec<std::path::PathBuf> {
    #[cfg(windows)]
    {
        win32::take_dropped_files()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
fn bring_native_window_to_front() {}

#[cfg(test)]
mod tests {
    use super::{is_mac_primary_window, is_main_window_title, take_dropped_files};

    #[test]
    fn main_window_title_filter_rejects_detached_inspector_and_empty_titles() {
        assert!(is_main_window_title("Pakt"));
        assert!(is_main_window_title("Pakt - demo.pcapng"));
        assert!(is_main_window_title("Protocol Analyzer"));
        assert!(is_main_window_title("Protocol Analyzer - demo.pcapng"));
        assert!(!is_main_window_title("报文详情"));
        assert!(!is_main_window_title("Packet Inspector"));
        assert!(!is_main_window_title("详情"));
        assert!(!is_main_window_title("Inspector"));
        assert!(!is_main_window_title("pa-detail-hidden-1234-0"));
        assert!(!is_main_window_title(""));
        assert!(!is_main_window_title("   "));
        assert!(!is_main_window_title("Settings"));
    }

    #[test]
    fn mac_primary_window_filter_skips_child_and_hidden_drawer_windows() {
        assert!(is_mac_primary_window(false, "Pakt"));
        assert!(is_mac_primary_window(false, "Pakt - demo.pcapng"));
        assert!(!is_mac_primary_window(true, "Pakt"));
        assert!(!is_mac_primary_window(true, "Inspector"));
        assert!(!is_mac_primary_window(true, "详情"));
        assert!(!is_mac_primary_window(false, "pa-detail-hidden-42-0"));
        assert!(!is_mac_primary_window(false, "Inspector"));
        assert!(!is_mac_primary_window(false, "详情"));
        assert!(!is_mac_primary_window(false, "Packet Inspector"));
        assert!(!is_mac_primary_window(false, "报文详情"));
    }

    #[test]
    fn take_dropped_files_starts_empty() {
        assert!(take_dropped_files().is_empty());
    }
}
