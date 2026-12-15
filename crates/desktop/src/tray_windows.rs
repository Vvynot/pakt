//! Platform-agnostic system tray state logic plus native Win32 bottom-right
//! notification-area (system tray) icon implementation on Windows.

/// Actions dispatched by the Windows bottom-right system tray icon/menu.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayAction {
    Show,
    StopCapture,
    Quit,
}

/// Decision when the workbench window receives a close request on Windows.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayCloseDecision {
    /// Hide the window into the bottom-right notification area (no taskbar button).
    HideToTray,
    /// Stop active capture first while surfacing the window; second quit forces exit.
    StopThenQuit,
    /// Proceed with normal window close & application exit.
    AllowExit,
}

/// Pure state machine governing Windows tray hide/restore/quit transitions.
/// Tested across all platforms.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrayLifecycle {
    pub(crate) quit_requested: bool,
    pub(crate) force_quit: bool,
    pub(crate) hidden_to_tray: bool,
    pub(crate) close_dispatched: bool,
    pub(crate) remote_modal_seen: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl TrayLifecycle {
    pub(crate) fn on_action(&mut self, action: TrayAction) {
        match action {
            TrayAction::Show => {
                self.hidden_to_tray = false;
            }
            TrayAction::StopCapture => {}
            TrayAction::Quit => {
                if self.quit_requested {
                    self.force_quit = true;
                } else {
                    self.quit_requested = true;
                }
                self.hidden_to_tray = false;
                self.close_dispatched = false;
            }
        }
    }

    pub(crate) fn cancel_quit(&mut self) {
        self.quit_requested = false;
        self.force_quit = false;
        self.close_dispatched = false;
        self.remote_modal_seen = false;
    }

    /// Evaluate how a window close request should be handled when the tray is active.
    pub(crate) fn on_close_requested(
        &mut self,
        tray_active: bool,
        capture_active: bool,
        pending_writes: bool,
        idle_hide_to_tray: bool,
    ) -> TrayCloseDecision {
        if self.force_quit {
            return TrayCloseDecision::AllowExit;
        }
        if !self.quit_requested {
            if tray_active && (capture_active || idle_hide_to_tray) {
                self.hidden_to_tray = true;
                return TrayCloseDecision::HideToTray;
            }
            return TrayCloseDecision::AllowExit;
        }
        if capture_active || pending_writes {
            TrayCloseDecision::StopThenQuit
        } else {
            TrayCloseDecision::AllowExit
        }
    }

    pub(crate) fn should_auto_close_now(
        &self,
        capture_active: bool,
        pending_writes: bool,
        has_unsaved: bool,
        has_remote_active: bool,
    ) -> bool {
        self.force_quit
            || (self.quit_requested
                && !capture_active
                && !pending_writes
                && !has_unsaved
                && !has_remote_active)
    }

    pub(crate) fn should_dispatch_confirm_close(
        &self,
        capture_active: bool,
        pending_writes: bool,
        has_unsaved: bool,
        has_remote_active: bool,
    ) -> bool {
        self.quit_requested
            && !self.force_quit
            && !self.close_dispatched
            && !capture_active
            && !pending_writes
            && (has_unsaved || has_remote_active)
    }

    #[cfg(test)]
    pub(crate) fn tooltip_text(capturing: bool, interface: &str) -> String {
        Self::tooltip_text_localized(crate::i18n::Language::ZhCn, capturing, interface)
    }

    pub(crate) fn tooltip_text_localized(
        language: crate::i18n::Language,
        capturing: bool,
        interface: &str,
    ) -> String {
        if capturing {
            let prefix = crate::i18n::t(language, "Pakt · Capturing", "Pakt · 正在采集");
            if interface.trim().is_empty() {
                prefix.into()
            } else {
                format!("{prefix} ({interface})")
            }
        } else {
            "Pakt".into()
        }
    }
}

#[cfg(windows)]
pub(crate) const TRAY_WINDOW_CLASS: &str = "ProtocolAnalyzerTrayWindow";

/// High-level interaction decoded from a Win32 `WM_TRAY_CALLBACK` notification.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayCallbackEvent {
    PrimaryActivate,
    ContextMenu,
}

/// Copy UTF-8 text into a fixed-size NUL-terminated UTF-16 buffer without
/// splitting a UTF-16 surrogate pair at the truncation boundary.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn copy_wide_fixed<const N: usize>(dst: &mut [u16; N], text: &str) {
    dst.fill(0);
    if N <= 1 {
        return;
    }
    let limit = N - 1;
    let mut len = 0usize;
    for unit in text.encode_utf16() {
        if len == limit {
            break;
        }
        dst[len] = unit;
        len += 1;
    }
    if len > 0 && (0xD800..=0xDBFF).contains(&dst[len - 1]) {
        len -= 1;
        dst[len] = 0;
    }
}

/// Decode `WM_TRAY_CALLBACK` `lParam` under either `NOTIFYICON_VERSION_4` or legacy mode.
///
/// Under `NOTIFYICON_VERSION_4`, `LOWORD(lParam)` holds the notification message
/// (`NIN_SELECT`, `NIN_KEYSELECT`, `WM_CONTEXTMENU`, ...) and `HIWORD(lParam)` holds the
/// icon ID. Explorer delivers raw mouse up events alongside the semantic v4 notifications,
/// so v4 mode handles `NIN_SELECT | NIN_KEYSELECT` and `WM_CONTEXTMENU` exclusively to
/// prevent duplicate activations while supporting keyboard invocation. Legacy mode falls
/// back to `WM_LBUTTONUP` / `WM_RBUTTONUP` / `WM_CONTEXTMENU` and drops `WM_LBUTTONDBLCLK`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn decode_tray_callback(lparam: isize, version_4: bool) -> Option<TrayCallbackEvent> {
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONUP: u32 = 0x0205;
    const NIN_SELECT: u32 = 0x0400;
    const NIN_KEYSELECT: u32 = 0x0401;

    let event = (lparam as u32) & 0xFFFF;
    if version_4 {
        match event {
            NIN_SELECT | NIN_KEYSELECT => Some(TrayCallbackEvent::PrimaryActivate),
            WM_CONTEXTMENU => Some(TrayCallbackEvent::ContextMenu),
            _ => None,
        }
    } else {
        match event {
            WM_LBUTTONUP => Some(TrayCallbackEvent::PrimaryActivate),
            WM_RBUTTONUP | WM_CONTEXTMENU => Some(TrayCallbackEvent::ContextMenu),
            _ => None,
        }
    }
}

/// Decode the packed `(x, y)` screen anchor coordinates carried in `wParam` under
/// `NOTIFYICON_VERSION_4` (sign-extending for multi-monitor negative coordinates).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn decode_tray_anchor(wparam: usize) -> Option<(i32, i32)> {
    if wparam == 0 {
        return None;
    }
    let raw = wparam as u32;
    let x = (raw & 0xFFFF) as i16 as i32;
    let y = ((raw >> 16) & 0xFFFF) as i16 as i32;
    Some((x, y))
}

#[cfg(windows)]
mod win32 {
    use super::{copy_wide_fixed, decode_tray_anchor, decode_tray_callback, TrayAction, TrayCallbackEvent};
    use eframe::egui;
    use std::{
        cell::Cell,
        ffi::c_void,
        mem::{size_of, zeroed},
        ptr::{null, null_mut},
        sync::{
            atomic::{AtomicBool, AtomicIsize, Ordering},
            mpsc, Arc, Mutex,
        },
        thread::JoinHandle,
    };

    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hicon = *mut c_void;
    type Hcursor = *mut c_void;
    type Hbrush = *mut c_void;
    type Hmenu = *mut c_void;
    type Bool = i32;
    type Wparam = usize;
    type Lparam = isize;
    type Lresult = isize;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIM_SETVERSION: u32 = 0x0000_0004;
    const NOTIFYICON_VERSION_4: u32 = 4;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const NIF_SHOWTIP: u32 = 0x0000_0080;

    const MSGFLT_ALLOW: u32 = 1;
    const ASFW_ANY: u32 = 0xFFFF_FFFF;
    const SM_CXSMICON: i32 = 49;
    const SM_CYSMICON: i32 = 50;

    const WM_NULL: u32 = 0x0000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_CANCELMODE: u32 = 0x001F;
    const WM_TIMER: u32 = 0x0113;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_UPDATE: u32 = WM_APP + 2;
    const WM_TRAY_SHUTDOWN: u32 = WM_APP + 3;

    const TRAY_CAPTURE_WAKE_TIMER_ID: usize = 1;
    const TRAY_CAPTURE_WAKE_INTERVAL_MS: u32 = 250;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x0000_8000;
    const IDI_APPLICATION: *const u16 = 32512 as *const u16;
    const GWLP_USERDATA: i32 = -21;

    const TRAY_UID: u32 = 1;
    const IDM_SHOW: u32 = 1001;
    const IDM_STOP: u32 = 1002;
    const IDM_QUIT: u32 = 1003;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: Wparam,
        lparam: Lparam,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: Hcursor,
        hbr_background: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: Hicon,
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        hwnd: Hwnd,
        uid: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: Guid,
        h_balloon_icon: Hicon,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Hinstance;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> Bool;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassExW(class: *const WndClassExW) -> u16;
        fn RegisterWindowMessageW(name: *const u16) -> u32;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: Hwnd,
            menu: Hmenu,
            instance: Hinstance,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
        fn DestroyWindow(hwnd: Hwnd) -> Bool;
        fn IsWindow(hwnd: Hwnd) -> Bool;
        fn PostQuitMessage(exit_code: i32);
        fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: Wparam, lparam: Lparam) -> Bool;
        fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> Bool;
        fn TranslateMessage(msg: *const Msg) -> Bool;
        fn DispatchMessageW(msg: *const Msg) -> Lresult;
        fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, new_long: isize) -> isize;
        fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
        fn LoadImageW(
            inst: Hinstance,
            name: *const u16,
            kind: u32,
            cx: i32,
            cy: i32,
            load: u32,
        ) -> *mut c_void;
        fn LoadIconW(inst: Hinstance, name: *const u16) -> Hicon;
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(menu: Hmenu, flags: u32, id_new_item: usize, text: *const u16) -> Bool;
        fn TrackPopupMenu(
            menu: Hmenu,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: Hwnd,
            rect: *const c_void,
        ) -> Bool;
        fn EndMenu() -> Bool;
        fn DestroyMenu(menu: Hmenu) -> Bool;
        fn GetCursorPos(pt: *mut Point) -> Bool;
        fn SetForegroundWindow(hwnd: Hwnd) -> Bool;
        fn AllowSetForegroundWindow(dw_process_id: u32) -> Bool;
        fn ChangeWindowMessageFilterEx(
            hwnd: Hwnd,
            message: u32,
            action: u32,
            change_filter_struct: *mut c_void,
        ) -> Bool;
        fn GetSystemMetrics(index: i32) -> i32;
        fn SetTimer(hwnd: Hwnd, id_event: usize, elapse: u32, timer_func: *const c_void) -> usize;
        fn KillTimer(hwnd: Hwnd, id_event: usize) -> Bool;
    }

    fn wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct SharedState {
        tooltip: Mutex<String>,
        language: Mutex<crate::i18n::Language>,
        capturing: AtomicBool,
        quitting: AtomicBool,
        visible: AtomicBool,
    }

    struct WindowContext {
        tx: mpsc::Sender<TrayAction>,
        ctx: egui::Context,
        shared: Arc<SharedState>,
        hinstance: Hinstance,
        icon: Cell<Hicon>,
        taskbar_created_msg: u32,
        menu_open: Cell<bool>,
        pending_destroy: Cell<bool>,
        icon_added: Cell<bool>,
        version_4: Cell<bool>,
        capture_timer_active: Cell<bool>,
    }

    unsafe fn load_small_tray_icon(hinstance: Hinstance) -> Hicon {
        let cx = match GetSystemMetrics(SM_CXSMICON) {
            v if v > 0 => v,
            _ => 16,
        };
        let cy = match GetSystemMetrics(SM_CYSMICON) {
            v if v > 0 => v,
            _ => 16,
        };
        let mut icon = LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            cx,
            cy,
            LR_SHARED,
        );
        if icon.is_null() {
            icon = LoadIconW(null_mut(), IDI_APPLICATION);
        }
        icon
    }

    unsafe fn make_nid(hwnd: Hwnd, icon: Hicon, tooltip: &str) -> NotifyIconDataW {
        let mut nid: NotifyIconDataW = zeroed();
        nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        nid.hwnd = hwnd;
        nid.uid = TRAY_UID;
        nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.u_callback_message = WM_TRAY_CALLBACK;
        nid.h_icon = icon;
        copy_wide_fixed(&mut nid.sz_tip, tooltip);
        nid
    }

    unsafe fn add_tray_icon(hwnd: Hwnd, wc: &WindowContext) -> bool {
        let tip = wc.shared.tooltip.lock().map(|g| g.clone()).unwrap_or_default();
        let nid = make_nid(hwnd, wc.icon.get(), &tip);
        if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
            wc.icon_added.set(false);
            wc.version_4.set(false);
            return false;
        }
        wc.icon_added.set(true);
        let mut ver_nid: NotifyIconDataW = zeroed();
        ver_nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        ver_nid.hwnd = hwnd;
        ver_nid.uid = TRAY_UID;
        ver_nid.u_timeout_or_version = NOTIFYICON_VERSION_4;
        let v4 = Shell_NotifyIconW(NIM_SETVERSION, &ver_nid) != 0;
        wc.version_4.set(v4);
        true
    }

    unsafe fn dispatch_tray_action(hwnd: Hwnd, wc: &WindowContext, action: TrayAction) {
        let _ = wc.tx.send(action);
        match action {
            TrayAction::Show => {
                // Claim and grant foreground activation right while the tray thread
                // handles the tray interaction so the UI thread can focus cleanly.
                let _ = SetForegroundWindow(hwnd);
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                // Restores WS_VISIBLE so Win32 resumes WM_PAINT / eframe::App::update()
                // after hide_workbench_to_tray(SW_HIDE).
                crate::platform_window::bring_native_window_to_front();
            }
            TrayAction::StopCapture | TrayAction::Quit => {
                // Wake a hidden window without flashing it visible; `update_windows_tray`
                // reveals the window only if a confirmation modal or stop progress is needed.
                crate::platform_window::wake_hidden_native_window();
            }
        }
        wc.ctx.request_repaint();
    }

    unsafe fn sync_tray_state(hwnd: Hwnd, wc: &WindowContext) {
        let visible = wc.shared.visible.load(Ordering::Acquire);
        if visible {
            if wc.icon_added.get() {
                let tip = wc.shared.tooltip.lock().map(|g| g.clone()).unwrap_or_default();
                let nid = make_nid(hwnd, wc.icon.get(), &tip);
                if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
                    let _ = add_tray_icon(hwnd, wc);
                }
            } else {
                let _ = add_tray_icon(hwnd, wc);
            }
        } else {
            if wc.menu_open.get() {
                EndMenu();
            }
            if wc.icon_added.replace(false) {
                wc.version_4.set(false);
                let nid = make_nid(hwnd, wc.icon.get(), "");
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }

        let capturing = wc.shared.capturing.load(Ordering::Acquire);
        if capturing && !wc.capture_timer_active.get() {
            if SetTimer(
                hwnd,
                TRAY_CAPTURE_WAKE_TIMER_ID,
                TRAY_CAPTURE_WAKE_INTERVAL_MS,
                null(),
            ) != 0
            {
                wc.capture_timer_active.set(true);
            }
        } else if !capturing && wc.capture_timer_active.replace(false) {
            KillTimer(hwnd, TRAY_CAPTURE_WAKE_TIMER_ID);
        }
    }

    unsafe fn show_context_menu(hwnd: Hwnd, wc: &WindowContext, anchor: Option<(i32, i32)>) {
        if wc.pending_destroy.get() || wc.menu_open.replace(true) {
            return;
        }
        let menu = CreatePopupMenu();
        if menu.is_null() {
            wc.menu_open.set(false);
            return;
        }
        let lang = wc.shared.language.lock().map(|g| *g).unwrap_or_default();
        let open_label = wide_null(crate::i18n::t(lang, "Open Workbench", "打开工作台"));
        AppendMenuW(menu, MF_STRING, IDM_SHOW as usize, open_label.as_ptr());
        if wc.shared.capturing.load(Ordering::Acquire) {
            let stop_label = wide_null(crate::i18n::t(lang, "Stop Capture", "停止采集"));
            AppendMenuW(menu, MF_STRING, IDM_STOP as usize, stop_label.as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let quit_label = wide_null(if wc.shared.quitting.load(Ordering::Acquire) {
            crate::i18n::t(lang, "Force Quit Now", "强制立即退出")
        } else {
            crate::i18n::t(lang, "Quit Pakt", "退出 Pakt")
        });
        AppendMenuW(menu, MF_STRING, IDM_QUIT as usize, quit_label.as_ptr());

        let pt = if let Some((x, y)) = anchor {
            Point { x, y }
        } else {
            let mut cursor = Point { x: 0, y: 0 };
            GetCursorPos(&mut cursor);
            cursor
        };
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        ) as u32;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        wc.menu_open.set(false);

        if wc.pending_destroy.get() {
            DestroyWindow(hwnd);
            return;
        }

        let action = match cmd {
            IDM_SHOW => Some(TrayAction::Show),
            IDM_STOP => Some(TrayAction::StopCapture),
            IDM_QUIT => Some(TrayAction::Quit),
            _ => None,
        };
        if let Some(action) = action {
            dispatch_tray_action(hwnd, wc, action);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        wparam: Wparam,
        lparam: Lparam,
    ) -> Lresult {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowContext;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let wc = &*ptr;
        if msg == wc.taskbar_created_msg && wc.taskbar_created_msg != 0 {
            wc.icon.set(load_small_tray_icon(wc.hinstance));
            if wc.shared.visible.load(Ordering::Acquire) {
                let _ = add_tray_icon(hwnd, wc);
            } else {
                wc.icon_added.set(false);
                wc.version_4.set(false);
            }
            return 0;
        }
        match msg {
            WM_TRAY_CALLBACK => {
                match decode_tray_callback(lparam, wc.version_4.get()) {
                    Some(TrayCallbackEvent::PrimaryActivate) => {
                        if !wc.pending_destroy.get() {
                            dispatch_tray_action(hwnd, wc, TrayAction::Show);
                        }
                    }
                    Some(TrayCallbackEvent::ContextMenu) => {
                        let anchor = wc
                            .version_4
                            .get()
                            .then(|| decode_tray_anchor(wparam))
                            .flatten();
                        show_context_menu(hwnd, wc, anchor);
                    }
                    None => {}
                }
                0
            }
            WM_TRAY_UPDATE => {
                sync_tray_state(hwnd, wc);
                0
            }
            WM_TIMER => {
                if wparam == TRAY_CAPTURE_WAKE_TIMER_ID {
                    if wc.shared.capturing.load(Ordering::Acquire) {
                        crate::platform_window::wake_hidden_native_window();
                    } else if wc.capture_timer_active.replace(false) {
                        KillTimer(hwnd, TRAY_CAPTURE_WAKE_TIMER_ID);
                    }
                }
                0
            }
            WM_TRAY_SHUTDOWN => {
                if wc.menu_open.get() {
                    wc.pending_destroy.set(true);
                    EndMenu();
                } else {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                if wc.capture_timer_active.replace(false) {
                    KillTimer(hwnd, TRAY_CAPTURE_WAKE_TIMER_ID);
                }
                if wc.icon_added.replace(false) {
                    wc.version_4.set(false);
                    let nid = make_nid(hwnd, wc.icon.get(), "");
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub(crate) struct WindowsTray {
        rx: mpsc::Receiver<TrayAction>,
        hwnd: Arc<AtomicIsize>,
        shared: Arc<SharedState>,
        last_tooltip: String,
        last_capturing: bool,
        last_visible: bool,
        thread: Option<JoinHandle<()>>,
    }

    impl WindowsTray {
        pub(crate) fn spawn_with_visibility(
            ctx: egui::Context,
            initial_visible: bool,
        ) -> Option<Self> {
            let (tx, rx) = mpsc::channel();
            let hwnd_cell = Arc::new(AtomicIsize::new(0));
            let shared = Arc::new(SharedState {
                tooltip: Mutex::new("Pakt".into()),
                language: Mutex::new(crate::i18n::Language::En),
                capturing: AtomicBool::new(false),
                quitting: AtomicBool::new(false),
                visible: AtomicBool::new(initial_visible),
            });
            let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);
            let hwnd_bg = hwnd_cell.clone();
            let shared_bg = shared.clone();

            let thread = std::thread::Builder::new()
                .name("pa-win-tray".into())
                .spawn(move || unsafe {
                    let hinstance = GetModuleHandleW(null());
                    let class_name = wide_null(super::TRAY_WINDOW_CLASS);
                    let wc_class = WndClassExW {
                        cb_size: size_of::<WndClassExW>() as u32,
                        style: 0,
                        lpfn_wnd_proc: Some(wnd_proc),
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hinstance,
                        h_icon: null_mut(),
                        h_cursor: null_mut(),
                        hbr_background: null_mut(),
                        lpsz_menu_name: null(),
                        lpsz_class_name: class_name.as_ptr(),
                        h_icon_sm: null_mut(),
                    };
                    let _ = RegisterClassExW(&wc_class);
                    let hwnd = CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        null(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        null_mut(),
                        null_mut(),
                        hinstance,
                        null_mut(),
                    );
                    if hwnd.is_null() {
                        let _ = ready_tx.send(false);
                        return;
                    }
                    let icon = load_small_tray_icon(hinstance);
                    let taskbar_msg_name = wide_null("TaskbarCreated");
                    let taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_name.as_ptr());
                    if taskbar_created_msg != 0 {
                        // Allow Administrator-elevated instances to receive Explorer's
                        // TaskbarCreated broadcast across UIPI so the tray icon recovers
                        // automatically after Explorer restarts.
                        let _ = ChangeWindowMessageFilterEx(
                            hwnd,
                            taskbar_created_msg,
                            MSGFLT_ALLOW,
                            null_mut(),
                        );
                    }
                    let boxed = Box::new(WindowContext {
                        tx,
                        ctx,
                        shared: shared_bg.clone(),
                        hinstance,
                        icon: Cell::new(icon),
                        taskbar_created_msg,
                        menu_open: Cell::new(false),
                        pending_destroy: Cell::new(false),
                        icon_added: Cell::new(false),
                        version_4: Cell::new(false),
                        capture_timer_active: Cell::new(false),
                    });
                    let raw_ctx = Box::into_raw(boxed);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ctx as isize);

                    if initial_visible {
                        // If NIM_ADD fails transiently at login/startup before Explorer is ready,
                        // keep the tray window and message loop alive with icon_added = false so
                        // TaskbarCreated or a subsequent WM_TRAY_UPDATE retries NIM_ADD.
                        let _ = add_tray_icon(hwnd, &*raw_ctx);
                    }
                    hwnd_bg.store(hwnd as isize, Ordering::Release);
                    let _ = ready_tx.send(true);

                    let mut msg: Msg = zeroed();
                    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    // Normal shutdown cleans up inside WM_DESTROY while hwnd is valid.
                    // If the loop exited early (e.g. external WM_QUIT or error), destroy now.
                    if IsWindow(hwnd) != 0 {
                        DestroyWindow(hwnd);
                    }
                    hwnd_bg.store(0, Ordering::Release);
                    drop(Box::from_raw(raw_ctx));
                })
                .ok()?;

            if !ready_rx.recv().unwrap_or(false) {
                let _ = thread.join();
                return None;
            }

            Some(Self {
                rx,
                hwnd: hwnd_cell,
                shared,
                last_tooltip: "Pakt".into(),
                last_capturing: false,
                last_visible: initial_visible,
                thread: Some(thread),
            })
        }

        pub(crate) fn poll(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(action) = self.rx.try_recv() {
                out.push(action);
            }
            out
        }

        pub(crate) fn set_visible(&mut self, visible: bool) {
            if visible == self.last_visible {
                return;
            }
            self.last_visible = visible;
            self.shared.visible.store(visible, Ordering::Release);
            let raw = self.hwnd.load(Ordering::Acquire);
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as Hwnd, WM_TRAY_UPDATE, 0, 0);
                }
            }
        }

        pub(crate) fn update_language(&mut self, language: crate::i18n::Language) {
            if let Ok(mut guard) = self.shared.language.lock() {
                *guard = language;
            }
        }

        pub(crate) fn sync_status(&mut self, capturing: bool, quitting: bool, tooltip: String) {
            self.shared.capturing.store(capturing, Ordering::Release);
            self.shared.quitting.store(quitting, Ordering::Release);
            let tip_changed = tooltip != self.last_tooltip;
            let capturing_changed = capturing != self.last_capturing;
            if tip_changed || capturing_changed {
                if tip_changed {
                    if let Ok(mut guard) = self.shared.tooltip.lock() {
                        *guard = tooltip.clone();
                    }
                    self.last_tooltip = tooltip;
                }
                self.last_capturing = capturing;
                let raw = self.hwnd.load(Ordering::Acquire);
                if raw != 0 {
                    unsafe {
                        PostMessageW(raw as Hwnd, WM_TRAY_UPDATE, 0, 0);
                    }
                }
            }
        }

        pub(crate) fn shutdown(&mut self) {
            let raw = self.hwnd.swap(0, Ordering::AcqRel);
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as Hwnd, WM_CANCELMODE, 0, 0);
                    PostMessageW(raw as Hwnd, WM_TRAY_SHUTDOWN, 0, 0);
                }
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for WindowsTray {
        fn drop(&mut self) {
            self.shutdown();
        }
    }
}

#[cfg(windows)]
pub(crate) use win32::WindowsTray;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_tray_closes_to_bottom_right_tray_until_explicit_quit() {
        let mut tray = TrayLifecycle::default();
        assert_eq!(
            tray.on_close_requested(true, false, false, true),
            TrayCloseDecision::HideToTray
        );
        assert!(tray.hidden_to_tray);

        tray.on_action(TrayAction::Show);
        assert!(!tray.hidden_to_tray);

        // First Quit while capturing requests clean stop, second Quit forces immediate exit.
        tray.on_action(TrayAction::Quit);
        assert_eq!(
            tray.on_close_requested(true, true, false, true),
            TrayCloseDecision::StopThenQuit
        );
        assert!(!tray.should_auto_close_now(true, false, false, false));
        assert!(tray.should_auto_close_now(false, false, false, false));

        tray.on_action(TrayAction::Quit);
        assert_eq!(
            tray.on_close_requested(true, true, true, true),
            TrayCloseDecision::AllowExit
        );
        assert!(tray.should_auto_close_now(true, true, true, true));
    }

    #[test]
    fn windows_tray_honors_idle_quit_setting_and_guards_unsaved_or_remote_quit() {
        let mut tray = TrayLifecycle::default();
        // IdleClose::QuitApp (idle_hide_to_tray = false) exits directly when idle,
        // while an active local capture still hides safely to the tray.
        assert_eq!(
            tray.on_close_requested(true, false, false, false),
            TrayCloseDecision::AllowExit
        );
        assert!(!tray.hidden_to_tray);
        assert_eq!(
            tray.on_close_requested(true, true, false, false),
            TrayCloseDecision::HideToTray
        );
        assert!(tray.hidden_to_tray);

        // First tray Quit with unsaved data or an active remote capture must not auto-close,
        // dispatches a single confirmation close, and can be cancelled cleanly.
        tray.on_action(TrayAction::Quit);
        assert!(!tray.hidden_to_tray);
        assert!(!tray.should_auto_close_now(false, false, true, false));
        assert!(!tray.should_auto_close_now(false, false, false, true));
        assert!(tray.should_dispatch_confirm_close(false, false, true, false));
        assert!(tray.should_dispatch_confirm_close(false, false, false, true));
        tray.close_dispatched = true;
        assert!(!tray.should_dispatch_confirm_close(false, false, true, false));
        assert_eq!(
            tray.on_close_requested(true, false, false, true),
            TrayCloseDecision::AllowExit
        );

        // Cancelling the confirmation dialog resets quit state cleanly.
        tray.remote_modal_seen = true;
        tray.cancel_quit();
        assert!(!tray.quit_requested);
        assert!(!tray.force_quit);
        assert!(!tray.close_dispatched);
        assert!(!tray.remote_modal_seen);
        assert_eq!(
            tray.on_close_requested(true, false, false, true),
            TrayCloseDecision::HideToTray
        );
    }

    #[test]
    fn tray_tooltip_reflects_capture_state() {
        assert_eq!(TrayLifecycle::tooltip_text(false, "en0"), "Pakt");
        assert_eq!(
            TrayLifecycle::tooltip_text(true, "以太网"),
            "Pakt · 正在采集 (以太网)"
        );
        assert_eq!(
            TrayLifecycle::tooltip_text_localized(crate::i18n::Language::En, false, "en0"),
            "Pakt"
        );
        assert_eq!(
            TrayLifecycle::tooltip_text_localized(crate::i18n::Language::En, true, "Ethernet"),
            "Pakt · Capturing (Ethernet)"
        );
        assert_eq!(
            TrayLifecycle::tooltip_text_localized(crate::i18n::Language::En, true, ""),
            "Pakt · Capturing"
        );
    }

    #[test]
    fn copy_wide_fixed_never_splits_surrogate_pairs() {
        // "ab🔍" -> [0x0061, 0x0062, 0xD83D, 0xDD0D]; capacity 4 leaves 3 code units before NUL.
        let mut buf = [0u16; 4];
        copy_wide_fixed(&mut buf, "ab🔍");
        assert_eq!(buf, [b'a' as u16, b'b' as u16, 0, 0]);
        assert_eq!(String::from_utf16(&buf[..2]).unwrap(), "ab");

        // Capacity 5 fits the entire surrogate pair plus NUL.
        let mut fit = [0u16; 5];
        copy_wide_fixed(&mut fit, "ab🔍");
        assert_eq!(fit[4], 0);
        assert_eq!(String::from_utf16(&fit[..4]).unwrap(), "ab🔍");

        // Capacity 2 with a leading surrogate produces an empty NUL-terminated buffer.
        let mut tiny = [0u16; 2];
        copy_wide_fixed(&mut tiny, "🔍");
        assert_eq!(tiny, [0, 0]);
    }

    #[test]
    fn decode_tray_callback_handles_version4_keyboard_and_drops_double_click() {
        let pack = |icon_id: u16, msg: u16| -> isize {
            ((u32::from(icon_id) << 16) | u32::from(msg)) as isize
        };
        // NOTIFYICON_VERSION_4: semantic NIN_SELECT / NIN_KEYSELECT / WM_CONTEXTMENU.
        assert_eq!(
            decode_tray_callback(pack(1, 0x0400), true),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(
            decode_tray_callback(pack(1, 0x0401), true),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(
            decode_tray_callback(pack(1, 0x007B), true),
            Some(TrayCallbackEvent::ContextMenu)
        );
        // Raw mouse up and double-click are ignored in v4 mode to avoid double dispatch.
        assert_eq!(decode_tray_callback(pack(1, 0x0202), true), None);
        assert_eq!(decode_tray_callback(pack(1, 0x0203), true), None);
        assert_eq!(decode_tray_callback(pack(1, 0x0205), true), None);

        // Legacy fallback mode: WM_LBUTTONUP activates once, WM_LBUTTONDBLCLK is dropped.
        assert_eq!(
            decode_tray_callback(0x0202, false),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(decode_tray_callback(0x0203, false), None);
        assert_eq!(
            decode_tray_callback(0x0205, false),
            Some(TrayCallbackEvent::ContextMenu)
        );
        assert_eq!(
            decode_tray_callback(0x007B, false),
            Some(TrayCallbackEvent::ContextMenu)
        );
    }

    #[test]
    fn decode_tray_anchor_sign_extends_multi_monitor_coordinates() {
        assert_eq!(decode_tray_anchor(0), None);
        let x: i16 = -120;
        let y: i16 = 1040;
        let packed = (u32::from(y as u16) << 16) | u32::from(x as u16);
        assert_eq!(decode_tray_anchor(packed as usize), Some((-120, 1040)));
    }
}
