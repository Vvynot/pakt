//! Platform-agnostic system tray state logic, quick-monitor flyout geometry,
//! plus native Win32 bottom-right notification-area icon and Fluent quick
//! monitor popup widget on Windows.

#[cfg(windows)]
mod canvas;
#[cfg(windows)]
mod monitor;
#[cfg(windows)]
mod panel;
#[cfg(windows)]
pub(crate) use monitor::{Command, Monitor, Readout, SharedMonitor, TrayTelemetry};

/// Actions dispatched by the Windows bottom-right system tray icon, quick
/// monitor flyout, or native right-click context menu.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TrayAction {
    #[cfg(windows)]
    Monitor(u64, Command),
    Show,
    StartCapture,
    StopCapture,
    OpenSettings,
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
}

#[cfg_attr(not(windows), allow(dead_code))]
impl TrayLifecycle {
    pub(crate) fn on_action(&mut self, action: TrayAction) {
        match action {
            TrayAction::Show | TrayAction::OpenSettings => {
                self.hidden_to_tray = false;
            }
            #[cfg(windows)]
            TrayAction::Monitor(_, command) => {
                if command.opens_workbench() {
                    self.hidden_to_tray = false;
                }
            }
            TrayAction::StartCapture | TrayAction::StopCapture => {}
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
#[cfg(windows)]
pub(crate) const FLYOUT_WINDOW_CLASS: &str = "ProtocolAnalyzerTrayFlyout";

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_rate_pps(pps: f64, lang: crate::i18n::Language) -> String {
    let pps = if pps.is_finite() && pps > 0.0 {
        pps
    } else {
        0.0
    };
    let val = if pps >= 10_000.0 {
        format!("{:.1}k", pps / 1_000.0)
    } else {
        crate::theme::grouped_u64(pps.round() as u64)
    };
    if lang.is_en() {
        format!("{val} pkt/s")
    } else {
        format!("{val} 包/秒")
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_frames_total(frames: u64, lang: crate::i18n::Language) -> String {
    let grouped = crate::theme::grouped_u64(frames);
    if lang.is_en() {
        format!("{grouped} frames")
    } else {
        format!("{grouped} 帧")
    }
}

/// Pure rectangle helper used to anchor and hit-test the Windows quick monitor flyout.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PixelRect {
    pub(crate) left: i32,
    pub(crate) top: i32,
    pub(crate) right: i32,
    pub(crate) bottom: i32,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl PixelRect {
    pub(crate) const fn from_xywh(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }

    pub(crate) const fn width(self) -> i32 {
        self.right - self.left
    }

    pub(crate) const fn height(self) -> i32 {
        self.bottom - self.top
    }

    pub(crate) const fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

/// Position the flyout anchored cleanly to the system tray icon inside `work_area`
/// (handling bottom, top, left, and right taskbars as well as multi-monitor negative coordinates).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn compute_flyout_rect(
    anchor: Option<(i32, i32)>,
    work_area: PixelRect,
    width: i32,
    height: i32,
    margin: i32,
) -> PixelRect {
    let min_x = work_area.left + margin;
    let max_x = (work_area.right - width - margin).max(min_x);
    let min_y = work_area.top + margin;
    let max_y = (work_area.bottom - height - margin).max(min_y);

    let (x, y) = match anchor {
        Some((ax, ay)) => {
            let x = (ax - width / 2).clamp(min_x, max_x);
            // Shell overflow callbacks point inside the hidden-icons grid. Anchor
            // to the work-area edge, not one panel height above that grid.
            let (x, y) = if ax < work_area.left || ax >= work_area.right {
                let edge = if ax < work_area.left { min_x } else { max_x };
                (edge, (ay - height / 2).clamp(min_y, max_y))
            } else if ay < work_area.top + work_area.height() / 2 {
                (x, min_y)
            } else {
                (x, max_y)
            };
            (x, y)
        }
        None => (max_x, max_y),
    };
    PixelRect::from_xywh(x, y, width, height)
}

/// High-level interaction decoded from a Win32 `WM_TRAY_CALLBACK` notification.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayCallbackEvent {
    PrimaryActivate,
    DoubleActivate,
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
/// (`NIN_SELECT`, `NIN_KEYSELECT`, `WM_LBUTTONDBLCLK`, `WM_CONTEXTMENU`, ...) and
/// `HIWORD(lParam)` holds the icon ID. Explorer delivers raw mouse-up events alongside
/// the semantic v4 notifications, so v4 mode handles `NIN_SELECT | NIN_KEYSELECT`,
/// `WM_LBUTTONDBLCLK`, and `WM_CONTEXTMENU` exclusively to prevent duplicate activations.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn decode_tray_callback(lparam: isize, version_4: bool) -> Option<TrayCallbackEvent> {
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const NIN_SELECT: u32 = 0x0400;
    const NIN_KEYSELECT: u32 = 0x0401;

    let event = (lparam as u32) & 0xFFFF;
    if version_4 {
        match event {
            NIN_SELECT | NIN_KEYSELECT => Some(TrayCallbackEvent::PrimaryActivate),
            WM_LBUTTONDBLCLK => Some(TrayCallbackEvent::DoubleActivate),
            WM_CONTEXTMENU => Some(TrayCallbackEvent::ContextMenu),
            _ => None,
        }
    } else {
        match event {
            WM_LBUTTONUP => Some(TrayCallbackEvent::PrimaryActivate),
            WM_LBUTTONDBLCLK => Some(TrayCallbackEvent::DoubleActivate),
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
    use super::{
        compute_flyout_rect, copy_wide_fixed, decode_tray_anchor, decode_tray_callback,
        panel::Panel, PixelRect, TrayAction, TrayCallbackEvent, TrayTelemetry,
    };
    use eframe::egui;
    use std::{
        cell::{Cell, RefCell},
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
    type Hdc = *mut c_void;
    type Hmenu = *mut c_void;
    type Hmonitor = *mut c_void;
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
    const LOGPIXELSX: i32 = 88;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const HWND_TOPMOST: Hwnd = (-1isize) as Hwnd;

    const WM_NULL: u32 = 0x0000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_ACTIVATE: u32 = 0x0006;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_CANCELMODE: u32 = 0x001F;
    const WM_SETCURSOR: u32 = 0x0020;
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_COMMAND: u32 = 0x0111;
    const WM_TIMER: u32 = 0x0113;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_CAPTURECHANGED: u32 = 0x0215;
    const WM_DPICHANGED: u32 = 0x02E0;
    const WM_DISPLAYCHANGE: u32 = 0x007E;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_UPDATE: u32 = WM_APP + 2;
    const WM_TRAY_SHUTDOWN: u32 = WM_APP + 3;
    const WM_REDRAW_PANEL: u32 = WM_APP + 4;

    const WA_INACTIVE: usize = 0;
    const VK_ESCAPE: usize = 0x1B;
    const HTCLIENT: isize = 1;
    const TME_LEAVE: u32 = 0x0000_0002;
    const BLUR_TOGGLE_DEBOUNCE_MS: u64 = 250;

    const TRAY_CAPTURE_WAKE_TIMER_ID: usize = 1;
    const TRAY_CAPTURE_WAKE_INTERVAL_MS: u32 = 250;
    const TRAY_ADD_RETRY_TIMER_ID: usize = 2;
    const COPY_RESET_TIMER_ID: usize = 3;
    const TRAY_ADD_RETRY_INTERVAL_MS: u32 = 500;
    const MAX_TRAY_ADD_RETRIES: u32 = 24;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_LEFTBUTTON: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_NONOTIFY: u32 = 0x0080;
    const TPM_RETURNCMD: u32 = 0x0100;

    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x0000_8000;
    const IDI_APPLICATION: *const u16 = 32512 as *const u16;
    const IDC_ARROW: *const u16 = 32512 as *const u16;
    const IDC_HAND: *const u16 = 32649 as *const u16;
    const GWLP_USERDATA: i32 = -21;

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    const TRAY_UID: u32 = 1;
    const IDM_FLYOUT: u32 = 1000;
    const IDM_SHOW: u32 = 1001;
    const IDM_TOGGLE_CAPTURE: u32 = 1002;
    const IDM_SETTINGS: u32 = 1003;
    const IDM_QUIT: u32 = 1004;

    #[repr(C)]
    struct BitmapInfo {
        header_size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bits_per_pixel: u16,
        compression: u32,
        image_size: u32,
        x_resolution: i32,
        y_resolution: i32,
        colors: u32,
        important: u32,
        palette: u32,
    }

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
    #[derive(Clone, Copy)]
    struct RectW {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    impl From<PixelRect> for RectW {
        fn from(r: PixelRect) -> Self {
            Self {
                left: r.left,
                top: r.top,
                right: r.right,
                bottom: r.bottom,
            }
        }
    }

    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: RectW,
        rc_work: RectW,
        dw_flags: u32,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: Hdc,
        f_erase: Bool,
        rc_paint: RectW,
        f_restore: Bool,
        f_inc_update: Bool,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct TrackMouseEventInfo {
        cb_size: u32,
        dw_flags: u32,
        hwnd_track: Hwnd,
        dw_hover_time: u32,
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
        fn GetProcAddress(module: Hinstance, proc_name: *const u8) -> *const c_void;
        fn GetTickCount64() -> u64;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> Bool;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: Hwnd,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn GetDeviceCaps(hdc: Hdc, index: i32) -> i32;
        fn SetDIBitsToDevice(
            hdc: Hdc,
            x: i32,
            y: i32,
            width: u32,
            height: u32,
            src_x: i32,
            src_y: i32,
            first: u32,
            lines: u32,
            bits: *const c_void,
            info: *const BitmapInfo,
            usage: u32,
        ) -> i32;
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
        fn IsWindowVisible(hwnd: Hwnd) -> Bool;
        fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
        fn SetWindowPos(
            hwnd: Hwnd,
            hwnd_insert_after: Hwnd,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> Bool;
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
        fn LoadCursorW(inst: Hinstance, name: *const u16) -> Hcursor;
        fn SetCursor(cursor: Hcursor) -> Hcursor;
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
        fn MonitorFromPoint(pt: Point, flags: u32) -> Hmonitor;
        fn GetMonitorInfoW(hmonitor: Hmonitor, info: *mut MonitorInfo) -> Bool;
        fn BeginPaint(hwnd: Hwnd, lp_paint: *mut PaintStruct) -> Hdc;
        fn EndPaint(hwnd: Hwnd, lp_paint: *const PaintStruct) -> Bool;
        fn InvalidateRect(hwnd: Hwnd, rect: *const RectW, erase: Bool) -> Bool;
        fn GetClientRect(hwnd: Hwnd, rect: *mut RectW) -> Bool;
        fn GetKeyState(key: i32) -> i16;
        fn SetCapture(hwnd: Hwnd) -> Hwnd;
        fn ReleaseCapture() -> Bool;
        fn GetDC(hwnd: Hwnd) -> Hdc;
        fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
        fn TrackMouseEvent(event_track: *mut TrackMouseEventInfo) -> Bool;
    }

    fn wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct SharedState {
        tooltip: Mutex<String>,
        language: Mutex<crate::i18n::Language>,
        telemetry: Mutex<TrayTelemetry>,
        capturing: AtomicBool,
        quitting: AtomicBool,
        visible: AtomicBool,
    }

    struct WindowContext {
        tx: mpsc::Sender<TrayAction>,
        ctx: egui::Context,
        shared: Arc<SharedState>,
        hinstance: Hinstance,
        tray_hwnd: Cell<Hwnd>,
        flyout_hwnd: Cell<Hwnd>,
        icon: Cell<Hicon>,
        taskbar_created_msg: u32,
        menu_open: Cell<bool>,
        pending_destroy: Cell<bool>,
        icon_added: Cell<bool>,
        version_4: Cell<bool>,
        capture_timer_active: Cell<bool>,
        retry_timer_active: Cell<bool>,
        retry_attempts: Cell<u32>,
        panel: RefCell<Panel>,
        anchor: Cell<(i32, i32)>,
        bounds: Cell<PixelRect>,
        flyout_tracking_leave: Cell<bool>,
        flyout_dismissing: Cell<bool>,
        dwm_rounded: Cell<bool>,
        last_flyout_blur_ms: Cell<u64>,
    }

    unsafe fn window_dpi(hwnd: Hwnd) -> i32 {
        type GetDpiForWindowFn = unsafe extern "system" fn(Hwnd) -> u32;
        let user32_name = wide_null("user32.dll");
        let user32 = GetModuleHandleW(user32_name.as_ptr());
        if !user32.is_null() {
            let proc = GetProcAddress(user32, b"GetDpiForWindow\0".as_ptr());
            if !proc.is_null() {
                let get_dpi: GetDpiForWindowFn = std::mem::transmute(proc);
                let dpi = get_dpi(hwnd) as i32;
                if dpi >= 96 {
                    return dpi;
                }
            }
        }
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return 96;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(hwnd, hdc);
        if dpi >= 96 {
            dpi
        } else {
            96
        }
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
        let tip = wc
            .shared
            .tooltip
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let nid = make_nid(hwnd, wc.icon.get(), &tip);
        if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
            wc.icon_added.set(false);
            wc.version_4.set(false);
            if !wc.retry_timer_active.get() && wc.retry_attempts.get() < MAX_TRAY_ADD_RETRIES {
                if SetTimer(
                    hwnd,
                    TRAY_ADD_RETRY_TIMER_ID,
                    TRAY_ADD_RETRY_INTERVAL_MS,
                    null(),
                ) != 0
                {
                    wc.retry_timer_active.set(true);
                }
            }
            return false;
        }
        wc.icon_added.set(true);
        wc.retry_attempts.set(0);
        if wc.retry_timer_active.replace(false) {
            KillTimer(hwnd, TRAY_ADD_RETRY_TIMER_ID);
        }
        let mut ver_nid: NotifyIconDataW = zeroed();
        ver_nid.cb_size = size_of::<NotifyIconDataW>() as u32;
        ver_nid.hwnd = hwnd;
        ver_nid.uid = TRAY_UID;
        ver_nid.u_timeout_or_version = NOTIFYICON_VERSION_4;
        let v4 = Shell_NotifyIconW(NIM_SETVERSION, &ver_nid) != 0;
        wc.version_4.set(v4);
        true
    }

    unsafe fn hide_flyout(wc: &WindowContext) {
        let fly = wc.flyout_hwnd.get();
        if !fly.is_null() && IsWindowVisible(fly) != 0 {
            // ShowWindow can synchronously send WA_INACTIVE. A deliberate
            // dismissal must not consume the next notification-area click.
            wc.flyout_dismissing.set(true);
            ShowWindow(fly, SW_HIDE);
            wc.flyout_dismissing.set(false);
            wc.panel.borrow_mut().reset_input();
            wc.flyout_tracking_leave.set(false);
        }
    }

    unsafe fn show_flyout(wc: &WindowContext, anchor: Option<(i32, i32)>) {
        if wc.pending_destroy.get() {
            return;
        }
        let fly = wc.flyout_hwnd.get();
        if fly.is_null() {
            return;
        }
        let pt = match anchor {
            Some((x, y)) => Point { x, y },
            None => {
                let mut cursor = Point { x: 0, y: 0 };
                GetCursorPos(&mut cursor);
                cursor
            }
        };
        wc.anchor.set((pt.x, pt.y));
        wc.last_flyout_blur_ms.set(0);
        wc.panel.borrow_mut().reset_input();
        // Move while hidden, then remeasure on the target monitor before showing it.
        position_flyout(wc);
        position_flyout(wc);
        ShowWindow(fly, SW_SHOW);
        SetForegroundWindow(fly);
        InvalidateRect(fly, null(), 0);
    }

    unsafe fn position_flyout(wc: &WindowContext) {
        let fly = wc.flyout_hwnd.get();
        let (x, y) = wc.anchor.get();
        let pt = Point { x, y };
        let mut work = PixelRect::from_xywh(0, 0, 1280, 720);
        let mut anchor = (x, y);
        let mon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        if !mon.is_null() {
            let mut info: MonitorInfo = zeroed();
            info.cb_size = size_of::<MonitorInfo>() as u32;
            if GetMonitorInfoW(mon, &mut info) != 0 {
                work = PixelRect {
                    left: info.rc_work.left,
                    top: info.rc_work.top,
                    right: info.rc_work.right,
                    bottom: info.rc_work.bottom,
                };
                // A click in the overflow window can be anywhere inside the work area.
                if work.contains(x, y) {
                    if work.bottom < info.rc_monitor.bottom {
                        anchor.1 = work.bottom;
                    } else if work.top > info.rc_monitor.top {
                        anchor.1 = work.top - 1;
                    } else if work.left > info.rc_monitor.left {
                        anchor.0 = work.left - 1;
                    } else if work.right < info.rc_monitor.right {
                        anchor.0 = work.right;
                    }
                }
            }
        }
        let telemetry = wc
            .shared
            .telemetry
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default();
        let dpi = window_dpi(fly);
        let (width, height, margin) = wc.panel.borrow().size(&telemetry, dpi, work);
        let placed = compute_flyout_rect(Some(anchor), work, width, height, margin);
        if wc.bounds.replace(placed) != placed {
            SetWindowPos(
                fly,
                HWND_TOPMOST,
                placed.left,
                placed.top,
                placed.width(),
                placed.height(),
                SWP_NOACTIVATE,
            );
        }
    }

    unsafe fn redraw_panel(wc: &WindowContext) {
        let fly = wc.flyout_hwnd.get();
        if !fly.is_null() && IsWindowVisible(fly) != 0 {
            position_flyout(wc);
            InvalidateRect(fly, null(), 0);
        }
    }

    unsafe fn toggle_flyout(wc: &WindowContext, anchor: Option<(i32, i32)>) {
        let fly = wc.flyout_hwnd.get();
        if fly.is_null() {
            dispatch_tray_action(wc.tray_hwnd.get(), wc, TrayAction::Show);
            return;
        }
        if IsWindowVisible(fly) != 0 {
            hide_flyout(wc);
            return;
        }
        // If clicking the tray icon just blurred & hid the flyout milliseconds ago,
        // treat this click as closing the flyout instead of immediately popping it back open.
        let now_ms = GetTickCount64();
        let last_blur = wc.last_flyout_blur_ms.get();
        if last_blur != 0 && now_ms.saturating_sub(last_blur) < BLUR_TOGGLE_DEBOUNCE_MS {
            wc.last_flyout_blur_ms.set(0);
            return;
        }
        show_flyout(wc, anchor);
    }

    unsafe fn dispatch_tray_action(hwnd: Hwnd, wc: &WindowContext, action: TrayAction) {
        let reveal = match &action {
            TrayAction::Monitor(_, command) => command.opens_workbench(),
            _ => matches!(action, TrayAction::Show | TrayAction::OpenSettings),
        };
        let quit = action == TrayAction::Quit;
        let _ = wc.tx.send(action);
        if reveal {
            // Keep our tray thread's foreground ownership while transferring activation
            // to the main workbench window, then hide the flyout afterwards.
            let fly = wc.flyout_hwnd.get();
            if fly.is_null() || IsWindowVisible(fly) == 0 {
                let _ = SetForegroundWindow(hwnd);
            }
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            crate::platform_window::bring_native_window_to_front();
            if !wc.panel.borrow().pinned {
                hide_flyout(wc);
            }
        } else {
            if quit {
                hide_flyout(wc);
            }
            crate::platform_window::wake_hidden_native_window();
        }
        wc.ctx.request_repaint();
    }

    unsafe fn sync_tray_state(hwnd: Hwnd, wc: &WindowContext) {
        let visible = wc.shared.visible.load(Ordering::Acquire);
        if visible {
            if wc.icon_added.get() {
                let tip = wc
                    .shared
                    .tooltip
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let nid = make_nid(hwnd, wc.icon.get(), &tip);
                if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
                    let _ = add_tray_icon(hwnd, wc);
                }
            } else {
                let _ = add_tray_icon(hwnd, wc);
            }
        } else {
            hide_flyout(wc);
            if wc.menu_open.get() {
                EndMenu();
            }
            if wc.retry_timer_active.replace(false) {
                KillTimer(hwnd, TRAY_ADD_RETRY_TIMER_ID);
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

        redraw_panel(wc);
    }

    unsafe fn show_context_menu(hwnd: Hwnd, wc: &WindowContext, anchor: Option<(i32, i32)>) {
        if wc.pending_destroy.get() || wc.menu_open.replace(true) {
            return;
        }
        hide_flyout(wc);
        let menu = CreatePopupMenu();
        if menu.is_null() {
            wc.menu_open.set(false);
            return;
        }
        let lang = wc.shared.language.lock().map(|g| *g).unwrap_or_default();
        let telemetry = wc
            .shared
            .telemetry
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let flyout_label = wide_null(crate::i18n::t(lang, "Quick Monitor", "快捷监控面板"));
        AppendMenuW(menu, MF_STRING, IDM_FLYOUT as usize, flyout_label.as_ptr());
        let open_label = wide_null(crate::i18n::t(lang, "Open Workbench", "打开工作台"));
        AppendMenuW(menu, MF_STRING, IDM_SHOW as usize, open_label.as_ptr());
        if telemetry.capturing {
            let stop_label = wide_null(crate::i18n::t(lang, "Stop Capture", "停止采集"));
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_TOGGLE_CAPTURE as usize,
                stop_label.as_ptr(),
            );
        } else if telemetry.can_capture {
            let start_label = wide_null(crate::i18n::t(lang, "Start Capture", "开始采集"));
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_TOGGLE_CAPTURE as usize,
                start_label.as_ptr(),
            );
        }
        let settings_label = wide_null(crate::i18n::t(lang, "Settings…", "设置…"));
        AppendMenuW(
            menu,
            MF_STRING,
            IDM_SETTINGS as usize,
            settings_label.as_ptr(),
        );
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
            TPM_LEFTALIGN
                | TPM_BOTTOMALIGN
                | TPM_LEFTBUTTON
                | TPM_RIGHTBUTTON
                | TPM_NONOTIFY
                | TPM_RETURNCMD,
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

        match cmd {
            IDM_FLYOUT => show_flyout(wc, Some((pt.x, pt.y))),
            IDM_SHOW => dispatch_tray_action(hwnd, wc, TrayAction::Show),
            IDM_TOGGLE_CAPTURE => {
                let action = if telemetry.capturing {
                    TrayAction::StopCapture
                } else {
                    TrayAction::StartCapture
                };
                dispatch_tray_action(hwnd, wc, action);
            }
            IDM_SETTINGS => dispatch_tray_action(hwnd, wc, TrayAction::OpenSettings),
            IDM_QUIT => dispatch_tray_action(hwnd, wc, TrayAction::Quit),
            _ => {}
        }
    }

    unsafe fn paint_flyout(hwnd: Hwnd, wc: &WindowContext) {
        let mut ps: PaintStruct = zeroed();
        let dc = BeginPaint(hwnd, &mut ps);
        if dc.is_null() {
            return;
        }
        let mut client: RectW = zeroed();
        GetClientRect(hwnd, &mut client);
        let (w, h) = (client.right - client.left, client.bottom - client.top);
        let lang = wc.shared.language.lock().map(|g| *g).unwrap_or_default();
        let telemetry = wc
            .shared
            .telemetry
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let quitting = wc.shared.quitting.load(Ordering::Acquire);
        let frame = wc
            .panel
            .borrow_mut()
            .render(&telemetry, lang, quitting, w, h);
        if let Some(mut image) = frame {
            // A top-down 32-bit BI_RGB DIB takes BGRA; the canvas is opaque RGBA.
            for pixel in image.data_mut().chunks_exact_mut(4) {
                pixel.swap(0, 2);
            }
            // On Windows 10 (where DWMWA_WINDOW_CORNER_PREFERENCE is unsupported),
            // paint a crisp 1px outer frame so the flyout stays distinct over light windows.
            let (uw, uh) = (image.width() as usize, image.height() as usize);
            if !wc.dwm_rounded.get() && uw >= 2 && uh >= 2 {
                let border = [0xdcu8, 0xd8, 0xd6, 0xff]; // #d6d8dc in BGRA
                let data = image.data_mut();
                for x in 0..uw {
                    data[x * 4..x * 4 + 4].copy_from_slice(&border);
                    let bot = ((uh - 1) * uw + x) * 4;
                    data[bot..bot + 4].copy_from_slice(&border);
                }
                for y in 0..uh {
                    let left = (y * uw) * 4;
                    let right = (y * uw + uw - 1) * 4;
                    data[left..left + 4].copy_from_slice(&border);
                    data[right..right + 4].copy_from_slice(&border);
                }
            }
            let mut info: BitmapInfo = zeroed();
            info.header_size = 40;
            info.width = w;
            info.height = -h;
            info.planes = 1;
            info.bits_per_pixel = 32;
            SetDIBitsToDevice(
                dc,
                0,
                0,
                w as u32,
                h as u32,
                0,
                0,
                0,
                h as u32,
                image.data().as_ptr().cast(),
                &info,
                0,
            );
        }
        EndPaint(hwnd, &ps);
    }

    fn mouse_point(lparam: Lparam) -> (i32, i32) {
        (lparam as i16 as i32, (lparam >> 16) as i16 as i32)
    }

    unsafe fn panel_activation(wc: &WindowContext, action: Option<TrayAction>) {
        if let Some(action) = action {
            if matches!(&action, TrayAction::Monitor(_, super::Command::Copy(_))) {
                // Standby has no live samples to clear the copy checkmark.
                SetTimer(wc.flyout_hwnd.get(), COPY_RESET_TIMER_ID, 1550, null());
            }
            dispatch_tray_action(wc.tray_hwnd.get(), wc, action);
        }
        redraw_panel(wc);
    }

    unsafe extern "system" fn flyout_wnd_proc(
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
        match msg {
            WM_ERASEBKGND => 1,
            WM_TIMER if wparam == COPY_RESET_TIMER_ID => {
                KillTimer(hwnd, COPY_RESET_TIMER_ID);
                InvalidateRect(hwnd, null(), 0);
                0
            }
            WM_PAINT => {
                paint_flyout(hwnd, wc);
                0
            }
            WM_ACTIVATE => {
                if (wparam & 0xFFFF) == WA_INACTIVE
                    && !wc.flyout_dismissing.get()
                    && IsWindowVisible(hwnd) != 0
                    && !wc.panel.borrow().pinned
                {
                    wc.last_flyout_blur_ms.set(GetTickCount64());
                    hide_flyout(wc);
                }
                0
            }
            WM_DPICHANGED | WM_DISPLAYCHANGE => {
                PostMessageW(wc.tray_hwnd.get(), WM_REDRAW_PANEL, 0, 0);
                0
            }
            WM_KEYDOWN => {
                if wparam == VK_ESCAPE {
                    hide_flyout(wc);
                } else if lparam & (1 << 30) == 0 {
                    let shift = GetKeyState(0x10) < 0;
                    let action = wc.panel.borrow_mut().key(wparam, shift);
                    panel_activation(wc, action);
                }
                0
            }
            WM_MOUSEMOVE => {
                let (x, y) = mouse_point(lparam);
                if wc.panel.borrow_mut().pointer(x, y) {
                    InvalidateRect(hwnd, null(), 0);
                }
                if !wc.flyout_tracking_leave.replace(true) {
                    let mut tme = TrackMouseEventInfo {
                        cb_size: size_of::<TrackMouseEventInfo>() as u32,
                        dw_flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        dw_hover_time: 0,
                    };
                    TrackMouseEvent(&mut tme);
                }
                0
            }
            WM_MOUSELEAVE => {
                wc.flyout_tracking_leave.set(false);
                if wc.panel.borrow_mut().pointer(-1, -1) {
                    InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_SETCURSOR => {
                if (lparam & 0xFFFF) == HTCLIENT {
                    let cursor_id = if wc.panel.borrow().interactive() {
                        IDC_HAND
                    } else {
                        IDC_ARROW
                    };
                    SetCursor(LoadCursorW(null_mut(), cursor_id));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_LBUTTONDOWN => {
                let (x, y) = mouse_point(lparam);
                wc.panel.borrow_mut().press(x, y);
                SetCapture(hwnd);
                0
            }
            WM_LBUTTONUP => {
                let (x, y) = mouse_point(lparam);
                let action = wc.panel.borrow_mut().release(x, y);
                ReleaseCapture();
                panel_activation(wc, action);
                0
            }
            WM_CLOSE => {
                // Alt+F4 dismisses this reusable window. Destroying it here would
                // make every subsequent left-click open the workbench instead.
                hide_flyout(wc);
                0
            }
            WM_CAPTURECHANGED => {
                wc.panel.borrow_mut().cancel_press();
                0
            }
            WM_CANCELMODE => {
                wc.panel.borrow_mut().reset_input();
                ReleaseCapture();
                0
            }
            WM_DESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                wc.flyout_hwnd.set(null_mut());
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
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
                wc.retry_attempts.set(0);
                let _ = add_tray_icon(hwnd, wc);
            } else {
                wc.icon_added.set(false);
                wc.version_4.set(false);
            }
            return 0;
        }
        match msg {
            WM_TRAY_CALLBACK => {
                let anchor = wc
                    .version_4
                    .get()
                    .then(|| decode_tray_anchor(wparam))
                    .flatten();
                match decode_tray_callback(lparam, wc.version_4.get()) {
                    Some(TrayCallbackEvent::PrimaryActivate) => {
                        if !wc.pending_destroy.get() {
                            toggle_flyout(wc, anchor);
                        }
                    }
                    Some(TrayCallbackEvent::DoubleActivate) => {
                        if !wc.pending_destroy.get() {
                            dispatch_tray_action(hwnd, wc, TrayAction::Show);
                        }
                    }
                    Some(TrayCallbackEvent::ContextMenu) => {
                        show_context_menu(hwnd, wc, anchor);
                    }
                    None => {}
                }
                0
            }
            WM_REDRAW_PANEL => {
                redraw_panel(wc);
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
                } else if wparam == TRAY_ADD_RETRY_TIMER_ID {
                    if !wc.shared.visible.load(Ordering::Acquire) || wc.icon_added.get() {
                        if wc.retry_timer_active.replace(false) {
                            KillTimer(hwnd, TRAY_ADD_RETRY_TIMER_ID);
                        }
                    } else {
                        let attempt = wc.retry_attempts.get().saturating_add(1);
                        wc.retry_attempts.set(attempt);
                        if add_tray_icon(hwnd, wc) || attempt >= MAX_TRAY_ADD_RETRIES {
                            if wc.retry_timer_active.replace(false) {
                                KillTimer(hwnd, TRAY_ADD_RETRY_TIMER_ID);
                            }
                        }
                    }
                }
                0
            }
            WM_TRAY_SHUTDOWN => {
                hide_flyout(wc);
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
                if wc.retry_timer_active.replace(false) {
                    KillTimer(hwnd, TRAY_ADD_RETRY_TIMER_ID);
                }
                let fly = wc.flyout_hwnd.replace(null_mut());
                if !fly.is_null() && IsWindow(fly) != 0 {
                    DestroyWindow(fly);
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
        last_quitting: bool,
        last_visible: bool,
        last_telemetry: TrayTelemetry,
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
                telemetry: Mutex::new(TrayTelemetry::default()),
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
                    let tray_class_name = wide_null(super::TRAY_WINDOW_CLASS);
                    let tray_wc = WndClassExW {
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
                        lpsz_class_name: tray_class_name.as_ptr(),
                        h_icon_sm: null_mut(),
                    };
                    let _ = RegisterClassExW(&tray_wc);

                    let flyout_class_name = wide_null(super::FLYOUT_WINDOW_CLASS);
                    let flyout_wc = WndClassExW {
                        cb_size: size_of::<WndClassExW>() as u32,
                        style: 0,
                        lpfn_wnd_proc: Some(flyout_wnd_proc),
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: hinstance,
                        h_icon: null_mut(),
                        h_cursor: LoadCursorW(null_mut(), IDC_ARROW),
                        hbr_background: null_mut(),
                        lpsz_menu_name: null(),
                        lpsz_class_name: flyout_class_name.as_ptr(),
                        h_icon_sm: null_mut(),
                    };
                    let _ = RegisterClassExW(&flyout_wc);

                    let hwnd = CreateWindowExW(
                        WS_EX_TOOLWINDOW,
                        tray_class_name.as_ptr(),
                        null(),
                        WS_POPUP,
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
                    let flyout_title = wide_null("Pakt Quick Monitor");
                    let flyout_hwnd = CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                        flyout_class_name.as_ptr(),
                        flyout_title.as_ptr(),
                        WS_POPUP,
                        0,
                        0,
                        400,
                        476,
                        hwnd,
                        null_mut(),
                        hinstance,
                        null_mut(),
                    );
                    let dwm_rounded = if !flyout_hwnd.is_null() {
                        // Request native Windows 11 rounded corners + shadow; harmless no-op on Win10.
                        let corner_pref = DWMWCP_ROUND;
                        DwmSetWindowAttribute(
                            flyout_hwnd,
                            DWMWA_WINDOW_CORNER_PREFERENCE,
                            (&corner_pref as *const u32) as *const c_void,
                            size_of::<u32>() as u32,
                        ) == 0
                    } else {
                        false
                    };

                    let icon = load_small_tray_icon(hinstance);
                    let taskbar_msg_name = wide_null("TaskbarCreated");
                    let taskbar_created_msg = RegisterWindowMessageW(taskbar_msg_name.as_ptr());

                    // Critical for UAC-elevated (`requireAdministrator`) release builds:
                    // Windows UIPI blocks messages from Medium-IL `explorer.exe` unless
                    // explicitly whitelisted on the High-IL tray window!
                    for msg_id in [
                        WM_TRAY_CALLBACK,
                        WM_COMMAND,
                        WM_CONTEXTMENU,
                        WM_NULL,
                        taskbar_created_msg,
                    ] {
                        if msg_id != 0 {
                            let _ =
                                ChangeWindowMessageFilterEx(hwnd, msg_id, MSGFLT_ALLOW, null_mut());
                        }
                    }

                    let boxed = Box::new(WindowContext {
                        tx,
                        ctx,
                        shared: shared_bg.clone(),
                        hinstance,
                        tray_hwnd: Cell::new(hwnd),
                        flyout_hwnd: Cell::new(flyout_hwnd),
                        icon: Cell::new(icon),
                        taskbar_created_msg,
                        menu_open: Cell::new(false),
                        pending_destroy: Cell::new(false),
                        icon_added: Cell::new(false),
                        version_4: Cell::new(false),
                        capture_timer_active: Cell::new(false),
                        retry_timer_active: Cell::new(false),
                        retry_attempts: Cell::new(0),
                        panel: RefCell::new(Panel::default()),
                        anchor: Cell::new((0, 0)),
                        bounds: Cell::new(PixelRect::default()),
                        flyout_tracking_leave: Cell::new(false),
                        flyout_dismissing: Cell::new(false),
                        dwm_rounded: Cell::new(dwm_rounded),
                        last_flyout_blur_ms: Cell::new(0),
                    });
                    let raw_ctx = Box::into_raw(boxed);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ctx as isize);
                    if !flyout_hwnd.is_null() {
                        SetWindowLongPtrW(flyout_hwnd, GWLP_USERDATA, raw_ctx as isize);
                    }

                    if initial_visible {
                        let _ = add_tray_icon(hwnd, &*raw_ctx);
                    }
                    hwnd_bg.store(hwnd as isize, Ordering::Release);
                    let _ = ready_tx.send(true);

                    let mut msg: Msg = zeroed();
                    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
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
                last_quitting: false,
                last_visible: initial_visible,
                last_telemetry: TrayTelemetry::default(),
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
            let changed = if let Ok(mut guard) = self.shared.language.lock() {
                if *guard != language {
                    *guard = language;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if changed {
                let raw = self.hwnd.load(Ordering::Acquire);
                if raw != 0 {
                    unsafe {
                        PostMessageW(raw as Hwnd, WM_TRAY_UPDATE, 0, 0);
                    }
                }
            }
        }

        pub(crate) fn sync_status(
            &mut self,
            capturing: bool,
            quitting: bool,
            tooltip: String,
            telemetry: TrayTelemetry,
        ) {
            self.shared.capturing.store(capturing, Ordering::Release);
            self.shared.quitting.store(quitting, Ordering::Release);
            let tip_changed = tooltip != self.last_tooltip;
            let capturing_changed = capturing != self.last_capturing;
            let quitting_changed = quitting != self.last_quitting;
            let shell_changed = tip_changed || capturing_changed || quitting_changed;
            let telemetry_changed = telemetry != self.last_telemetry;
            if shell_changed || telemetry_changed {
                if tip_changed {
                    if let Ok(mut guard) = self.shared.tooltip.lock() {
                        *guard = tooltip.clone();
                    }
                    self.last_tooltip = tooltip;
                }
                if telemetry_changed {
                    if let Ok(mut guard) = self.shared.telemetry.lock() {
                        *guard = telemetry.clone();
                    }
                    self.last_telemetry = telemetry;
                }
                self.last_capturing = capturing;
                self.last_quitting = quitting;
                let raw = self.hwnd.load(Ordering::Acquire);
                if raw != 0 {
                    // Numeric samples only redraw an open panel. Do not re-register
                    // the shell icon (NIM_MODIFY) for every packet or clock tick.
                    let message = if shell_changed {
                        WM_TRAY_UPDATE
                    } else {
                        WM_REDRAW_PANEL
                    };
                    unsafe {
                        PostMessageW(raw as Hwnd, message, 0, 0);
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

        // OpenSettings also clears hidden_to_tray.
        assert_eq!(
            tray.on_close_requested(true, false, false, true),
            TrayCloseDecision::HideToTray
        );
        tray.on_action(TrayAction::OpenSettings);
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

        tray.cancel_quit();
        assert!(!tray.quit_requested);
        assert!(!tray.force_quit);
        assert!(!tray.close_dispatched);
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
        let mut buf = [0u16; 4];
        copy_wide_fixed(&mut buf, "ab🔍");
        assert_eq!(buf, [b'a' as u16, b'b' as u16, 0, 0]);
        assert_eq!(String::from_utf16(&buf[..2]).unwrap(), "ab");

        let mut fit = [0u16; 5];
        copy_wide_fixed(&mut fit, "ab🔍");
        assert_eq!(fit[4], 0);
        assert_eq!(String::from_utf16(&fit[..4]).unwrap(), "ab🔍");

        let mut tiny = [0u16; 2];
        copy_wide_fixed(&mut tiny, "🔍");
        assert_eq!(tiny, [0, 0]);
    }

    #[test]
    fn decode_tray_callback_handles_version4_double_click_and_legacy_modes() {
        let pack = |icon_id: u16, msg: u16| -> isize {
            ((u32::from(icon_id) << 16) | u32::from(msg)) as isize
        };
        assert_eq!(
            decode_tray_callback(pack(1, 0x0400), true),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(
            decode_tray_callback(pack(1, 0x0401), true),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(
            decode_tray_callback(pack(1, 0x0203), true),
            Some(TrayCallbackEvent::DoubleActivate)
        );
        assert_eq!(
            decode_tray_callback(pack(1, 0x007B), true),
            Some(TrayCallbackEvent::ContextMenu)
        );
        // Raw mouse-up events remain ignored in v4 mode so single clicks never fire twice.
        assert_eq!(decode_tray_callback(pack(1, 0x0202), true), None);
        assert_eq!(decode_tray_callback(pack(1, 0x0205), true), None);

        // Legacy fallback mode.
        assert_eq!(
            decode_tray_callback(0x0202, false),
            Some(TrayCallbackEvent::PrimaryActivate)
        );
        assert_eq!(
            decode_tray_callback(0x0203, false),
            Some(TrayCallbackEvent::DoubleActivate)
        );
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

    #[test]
    fn flyout_layout_and_anchor_clamping_handle_all_dpi_and_taskbar_positions() {
        // Overflow icons can be hundreds of pixels above the actual taskbar.
        let work = PixelRect::from_xywh(0, 0, 2560, 1540);
        let overflow = compute_flyout_rect(Some((2151, 1335)), work, 500, 595, 10);
        assert_eq!(overflow.bottom, 1530);
        let side = compute_flyout_rect(Some((-18, 550)), work, 500, 595, 10);
        assert_eq!(side.left, 10);
        assert_eq!(side.top, 253);
        let right = compute_flyout_rect(Some((2580, 550)), work, 500, 595, 10);
        assert_eq!(right.right, 2550);

        // Bottom taskbar (typical 1920x1040 work area, tray icon near bottom-right).
        let work = PixelRect::from_xywh(0, 0, 1920, 1040);
        let bottom = compute_flyout_rect(Some((1860, 1060)), work, 312, 258, 8);
        assert!(bottom.left >= 8 && bottom.right <= 1912);
        assert!(bottom.top >= 8 && bottom.bottom <= 1032);

        // Top taskbar on a negative-X secondary monitor.
        let neg_work = PixelRect::from_xywh(-1920, 40, 1920, 1040);
        let top = compute_flyout_rect(Some((-100, 16)), neg_work, 312, 258, 8);
        assert!(top.left >= -1912 && top.right <= -8);
        assert_eq!(top.top, 48);
    }

    #[test]
    fn tray_rate_formatters_track_live_throughput() {
        assert_eq!(format_rate_pps(42.0, crate::i18n::Language::En), "42 pkt/s");
        assert_eq!(
            format_rate_pps(42.0, crate::i18n::Language::ZhCn),
            "42 包/秒"
        );
        assert_eq!(
            format_frames_total(1234, crate::i18n::Language::En),
            "1,234 frames"
        );
    }
}
