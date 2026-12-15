//! Platform-agnostic system tray state logic, quick-monitor flyout geometry,
//! plus native Win32 bottom-right notification-area icon and Fluent quick
//! monitor popup widget on Windows.

/// Actions dispatched by the Windows bottom-right system tray icon, quick
/// monitor flyout, or native right-click context menu.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrayAction {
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

/// Number of rolling throughput samples displayed in the Windows quick monitor sparkline.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const TRAY_SPARK_SAMPLES: usize = 28;

/// Live telemetry snapshot pushed from the workbench into the Windows quick monitor flyout.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TrayTelemetry {
    pub(crate) capturing: bool,
    pub(crate) can_capture: bool,
    pub(crate) remote_connected: bool,
    pub(crate) interface: String,
    pub(crate) total_frames: u64,
    pub(crate) bytes_per_sec: f64,
    pub(crate) packets_per_sec: f64,
    pub(crate) sparkline: [f32; TRAY_SPARK_SAMPLES],
    pub(crate) sparkline_len: usize,
}

/// Lightweight O(1) rate & rolling sparkline sampler for the Windows quick monitor.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Debug, Default)]
pub(crate) struct TrayRateSampler {
    last_time_s: Option<f64>,
    last_frames: u64,
    last_bytes: u64,
    bytes_per_sec: f64,
    packets_per_sec: f64,
    spark: [f32; TRAY_SPARK_SAMPLES],
    spark_len: usize,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl TrayRateSampler {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn sample(
        &mut self,
        now_s: f64,
        total_frames: u64,
        total_bytes: u64,
        capturing: bool,
    ) -> (f64, f64, [f32; TRAY_SPARK_SAMPLES], usize) {
        if !capturing {
            if self.bytes_per_sec > 0.0 || self.packets_per_sec > 0.0 {
                self.bytes_per_sec = 0.0;
                self.packets_per_sec = 0.0;
            }
            self.last_time_s = Some(now_s);
            self.last_frames = total_frames;
            self.last_bytes = total_bytes;
            return (0.0, 0.0, self.spark, self.spark_len);
        }
        match self.last_time_s {
            None => {
                self.last_time_s = Some(now_s);
                self.last_frames = total_frames;
                self.last_bytes = total_bytes;
            }
            Some(prev_s) => {
                let dt = now_s - prev_s;
                if total_frames < self.last_frames || total_bytes < self.last_bytes {
                    self.last_time_s = Some(now_s);
                    self.last_frames = total_frames;
                    self.last_bytes = total_bytes;
                    self.bytes_per_sec = 0.0;
                    self.packets_per_sec = 0.0;
                    self.spark = [0.0; TRAY_SPARK_SAMPLES];
                    self.spark_len = 0;
                } else if dt >= 0.24 {
                    let df = (total_frames - self.last_frames) as f64;
                    let db = (total_bytes - self.last_bytes) as f64;
                    let inst_bps = (db / dt).max(0.0);
                    let inst_pps = (df / dt).max(0.0);
                    self.bytes_per_sec = if self.spark_len == 0 {
                        inst_bps
                    } else {
                        self.bytes_per_sec * 0.35 + inst_bps * 0.65
                    };
                    self.packets_per_sec = if self.spark_len == 0 {
                        inst_pps
                    } else {
                        self.packets_per_sec * 0.35 + inst_pps * 0.65
                    };
                    let point = inst_bps.max(0.0) as f32;
                    if self.spark_len < TRAY_SPARK_SAMPLES {
                        self.spark[self.spark_len] = point;
                        self.spark_len += 1;
                    } else {
                        self.spark.rotate_left(1);
                        self.spark[TRAY_SPARK_SAMPLES - 1] = point;
                    }
                    self.last_time_s = Some(now_s);
                    self.last_frames = total_frames;
                    self.last_bytes = total_bytes;
                }
            }
        }
        (
            self.bytes_per_sec,
            self.packets_per_sec,
            self.spark,
            self.spark_len,
        )
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_rate_bps(bps: f64) -> String {
    let bps = if bps.is_finite() && bps > 0.0 { bps } else { 0.0 };
    if bps >= 1_000_000_000.0 {
        format!("{:.2} GB/s", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} MB/s", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} KB/s", bps / 1_000.0)
    } else {
        format!("{} B/s", bps.round() as u64)
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_rate_pps(pps: f64, lang: crate::i18n::Language) -> String {
    let pps = if pps.is_finite() && pps > 0.0 { pps } else { 0.0 };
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

/// Interactive button targets inside the Windows bottom-right quick monitor flyout.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum FlyoutHitZone {
    #[default]
    None,
    OpenWorkbench,
    ToggleCapture,
    OpenSettings,
    Quit,
}

/// Deterministic DPI-scaled layout for the Windows quick monitor flyout.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlyoutLayout {
    pub(crate) outer: PixelRect,
    pub(crate) header: PixelRect,
    pub(crate) stats_card: PixelRect,
    pub(crate) spark_area: PixelRect,
    pub(crate) open_btn: PixelRect,
    pub(crate) capture_btn: PixelRect,
    pub(crate) settings_btn: PixelRect,
    pub(crate) quit_btn: PixelRect,
    pub(crate) footer_divider_y: i32,
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const FLYOUT_LOGICAL_W: i32 = 312;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const FLYOUT_LOGICAL_H: i32 = 258;

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn compute_flyout_layout(dpi: i32) -> FlyoutLayout {
    let scale = |logical: i32| -> i32 {
        let clamped_dpi = dpi.clamp(96, 384);
        ((i64::from(logical) * i64::from(clamped_dpi) + 48) / 96) as i32
    };
    let w = scale(FLYOUT_LOGICAL_W);
    let h = scale(FLYOUT_LOGICAL_H);
    let pad = scale(14);
    let inner_w = w - pad * 2;
    let header_h = scale(26);
    let card_top = pad + header_h + scale(8);
    let card_h = scale(104);
    let spark_pad = scale(10);
    let spark_top = card_top + scale(46);
    let spark_h = (card_top + card_h - spark_pad - spark_top).max(scale(28));
    let btn_top = card_top + card_h + scale(12);
    let btn_h = scale(32);
    let btn_gap = scale(8);
    let half_w = (inner_w - btn_gap) / 2;
    let divider_y = btn_top + btn_h + scale(12);
    let footer_top = divider_y + scale(6);
    let footer_h = (h - pad - footer_top).max(scale(24));
    let footer_w = scale(108);

    FlyoutLayout {
        outer: PixelRect::from_xywh(0, 0, w, h),
        header: PixelRect::from_xywh(pad, pad, inner_w, header_h),
        stats_card: PixelRect::from_xywh(pad, card_top, inner_w, card_h),
        spark_area: PixelRect::from_xywh(
            pad + spark_pad,
            spark_top,
            inner_w - spark_pad * 2,
            spark_h,
        ),
        open_btn: PixelRect::from_xywh(pad, btn_top, half_w, btn_h),
        capture_btn: PixelRect::from_xywh(pad + half_w + btn_gap, btn_top, inner_w - half_w - btn_gap, btn_h),
        settings_btn: PixelRect::from_xywh(pad, footer_top, footer_w, footer_h),
        quit_btn: PixelRect::from_xywh(w - pad - footer_w, footer_top, footer_w, footer_h),
        footer_divider_y: divider_y,
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
impl FlyoutLayout {
    pub(crate) fn hit_test(self, x: i32, y: i32, can_toggle_capture: bool) -> FlyoutHitZone {
        if self.open_btn.contains(x, y) {
            FlyoutHitZone::OpenWorkbench
        } else if can_toggle_capture && self.capture_btn.contains(x, y) {
            FlyoutHitZone::ToggleCapture
        } else if self.settings_btn.contains(x, y) {
            FlyoutHitZone::OpenSettings
        } else if self.quit_btn.contains(x, y) {
            FlyoutHitZone::Quit
        } else {
            FlyoutHitZone::None
        }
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
            let mid_y = work_area.top + work_area.height() / 2;
            let y = if ay >= mid_y {
                // Bottom taskbar (default): float cleanly above the taskbar work-area edge.
                (ay.min(work_area.bottom) - height - margin).clamp(min_y, max_y)
            } else {
                // Top taskbar: float cleanly below the taskbar work-area edge.
                (ay.max(work_area.top) + margin).clamp(min_y, max_y)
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
        compute_flyout_layout, compute_flyout_rect, copy_wide_fixed, decode_tray_anchor,
        decode_tray_callback, format_frames_total, format_rate_bps, format_rate_pps, FlyoutHitZone,
        FlyoutLayout, PixelRect, TrayAction, TrayCallbackEvent, TrayTelemetry,
    };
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
    type Hpen = *mut c_void;
    type Hfont = *mut c_void;
    type Hbitmap = *mut c_void;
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
    const SWP_SHOWWINDOW: u32 = 0x0040;
    const HWND_TOPMOST: Hwnd = (-1isize) as Hwnd;

    const WM_NULL: u32 = 0x0000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_ACTIVATE: u32 = 0x0006;
    const WM_PAINT: u32 = 0x000F;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_CANCELMODE: u32 = 0x001F;
    const WM_SETCURSOR: u32 = 0x0020;
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_COMMAND: u32 = 0x0111;
    const WM_TIMER: u32 = 0x0113;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_UPDATE: u32 = WM_APP + 2;
    const WM_TRAY_SHUTDOWN: u32 = WM_APP + 3;

    const WA_INACTIVE: usize = 0;
    const VK_ESCAPE: usize = 0x1B;
    const HTCLIENT: isize = 1;
    const TME_LEAVE: u32 = 0x0000_0002;
    const BLUR_TOGGLE_DEBOUNCE_MS: u64 = 250;

    const TRAY_CAPTURE_WAKE_TIMER_ID: usize = 1;
    const TRAY_CAPTURE_WAKE_INTERVAL_MS: u32 = 250;
    const TRAY_ADD_RETRY_TIMER_ID: usize = 2;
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

    const PS_SOLID: i32 = 0;
    const HOLLOW_BRUSH: i32 = 5;
    const NULL_PEN: i32 = 8;
    const TRANSPARENT: i32 = 1;
    const SRCCOPY: u32 = 0x00CC_0020;
    const FW_NORMAL: i32 = 400;
    const FW_SEMIBOLD: i32 = 600;
    const DEFAULT_CHARSET: u32 = 1;
    const CLEARTYPE_QUALITY: u32 = 5;
    const DT_LEFT: u32 = 0x0000_0000;
    const DT_CENTER: u32 = 0x0000_0001;
    const DT_RIGHT: u32 = 0x0000_0002;
    const DT_VCENTER: u32 = 0x0000_0004;
    const DT_SINGLELINE: u32 = 0x0000_0020;
    const DT_NOPREFIX: u32 = 0x0000_0800;
    const DT_END_ELLIPSIS: u32 = 0x0000_8000;

    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_ROUND: u32 = 2;

    const TRAY_UID: u32 = 1;
    const IDM_FLYOUT: u32 = 1000;
    const IDM_SHOW: u32 = 1001;
    const IDM_TOGGLE_CAPTURE: u32 = 1002;
    const IDM_SETTINGS: u32 = 1003;
    const IDM_QUIT: u32 = 1004;

    const fn rgb(r: u8, g: u8, b: u8) -> u32 {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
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
        fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
        fn DeleteDC(hdc: Hdc) -> Bool;
        fn CreateCompatibleBitmap(hdc: Hdc, cx: i32, cy: i32) -> Hbitmap;
        fn SelectObject(hdc: Hdc, obj: *mut c_void) -> *mut c_void;
        fn DeleteObject(obj: *mut c_void) -> Bool;
        fn BitBlt(
            hdc: Hdc,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: Hdc,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> Bool;
        fn CreateSolidBrush(color: u32) -> Hbrush;
        fn CreatePen(style: i32, width: i32, color: u32) -> Hpen;
        fn RoundRect(
            hdc: Hdc,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> Bool;
        fn Ellipse(hdc: Hdc, left: i32, top: i32, right: i32, bottom: i32) -> Bool;
        fn MoveToEx(hdc: Hdc, x: i32, y: i32, pt: *mut Point) -> Bool;
        fn LineTo(hdc: Hdc, x: i32, y: i32) -> Bool;
        fn Polygon(hdc: Hdc, apt: *const Point, cpt: i32) -> Bool;
        fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
        fn SetTextColor(hdc: Hdc, color: u32) -> u32;
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> Hfont;
        fn GetStockObject(i: i32) -> *mut c_void;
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
        fn FillRect(hdc: Hdc, rect: *const RectW, hbr: Hbrush) -> i32;
        fn DrawTextW(
            hdc: Hdc,
            text: *const u16,
            count: i32,
            rect: *mut RectW,
            format: u32,
        ) -> i32;
        fn GetDC(hwnd: Hwnd) -> Hdc;
        fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
        fn TrackMouseEvent(event_track: *mut TrackMouseEventInfo) -> Bool;
    }

    fn wide_null(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_slice(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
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
        flyout_hover: Cell<FlyoutHitZone>,
        flyout_tracking_leave: Cell<bool>,
        flyout_dpi: Cell<i32>,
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
        if dpi >= 96 { dpi } else { 96 }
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
            ShowWindow(fly, SW_HIDE);
            wc.flyout_hover.set(FlyoutHitZone::None);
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
        let mut work = PixelRect::from_xywh(0, 0, 1280, 720);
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
            }
        }
        let dpi = window_dpi(fly);
        wc.flyout_dpi.set(dpi);
        let layout = compute_flyout_layout(dpi);
        let margin = ((8 * dpi) + 48) / 96;
        let placed = compute_flyout_rect(
            Some((pt.x, pt.y)),
            work,
            layout.outer.width(),
            layout.outer.height(),
            margin,
        );
        wc.flyout_hover.set(FlyoutHitZone::None);
        SetWindowPos(
            fly,
            HWND_TOPMOST,
            placed.left,
            placed.top,
            placed.width(),
            placed.height(),
            SWP_SHOWWINDOW,
        );
        // Re-check per-monitor DPI after moving onto the target monitor so secondary
        // displays with a different scale factor render crisp on the very first frame.
        let actual_dpi = window_dpi(fly);
        if actual_dpi != dpi {
            wc.flyout_dpi.set(actual_dpi);
            let actual_layout = compute_flyout_layout(actual_dpi);
            let actual_margin = ((8 * actual_dpi) + 48) / 96;
            let actual_placed = compute_flyout_rect(
                Some((pt.x, pt.y)),
                work,
                actual_layout.outer.width(),
                actual_layout.outer.height(),
                actual_margin,
            );
            SetWindowPos(
                fly,
                HWND_TOPMOST,
                actual_placed.left,
                actual_placed.top,
                actual_placed.width(),
                actual_placed.height(),
                SWP_SHOWWINDOW,
            );
        }
        ShowWindow(fly, SW_SHOW);
        SetForegroundWindow(fly);
        InvalidateRect(fly, null(), 0);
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
        let _ = wc.tx.send(action);
        match action {
            TrayAction::Show | TrayAction::OpenSettings => {
                // Keep our tray thread's foreground ownership while transferring activation
                // to the main workbench window, then hide the flyout afterwards.
                let fly = wc.flyout_hwnd.get();
                if fly.is_null() || IsWindowVisible(fly) == 0 {
                    let _ = SetForegroundWindow(hwnd);
                }
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                crate::platform_window::bring_native_window_to_front();
                hide_flyout(wc);
            }
            TrayAction::StartCapture | TrayAction::StopCapture | TrayAction::Quit => {
                if action == TrayAction::Quit {
                    hide_flyout(wc);
                }
                // Wake a hidden window without flashing it visible; `update_windows_tray`
                // reveals the window only if a confirmation modal or auth/save prompt is needed.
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

        let fly = wc.flyout_hwnd.get();
        if !fly.is_null() && IsWindowVisible(fly) != 0 {
            InvalidateRect(fly, null(), 0);
        }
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

    unsafe fn make_ui_font(dpi: i32, pt: i32, semibold: bool) -> Hfont {
        let height = -((pt * dpi + 36) / 72);
        let face = wide_null("Segoe UI");
        CreateFontW(
            height,
            0,
            0,
            0,
            if semibold { FW_SEMIBOLD } else { FW_NORMAL },
            0,
            0,
            0,
            DEFAULT_CHARSET,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        )
    }

    unsafe fn fill_round_box(
        hdc: Hdc,
        rect: PixelRect,
        radius: i32,
        fill_color: u32,
        border_color: Option<u32>,
    ) {
        let brush = CreateSolidBrush(fill_color);
        let old_brush = SelectObject(hdc, brush);
        let pen = match border_color {
            Some(c) => CreatePen(PS_SOLID, 1, c),
            None => GetStockObject(NULL_PEN) as Hpen,
        };
        let old_pen = SelectObject(hdc, pen);
        RoundRect(
            hdc,
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
            radius * 2,
            radius * 2,
        );
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
        if border_color.is_some() {
            DeleteObject(pen);
        }
        DeleteObject(brush);
    }

    unsafe fn draw_text_in(
        hdc: Hdc,
        font: Hfont,
        color: u32,
        rect: PixelRect,
        text: &str,
        align: u32,
    ) {
        let old_font = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        let wide = wide_slice(text);
        let mut r: RectW = rect.into();
        DrawTextW(
            hdc,
            wide.as_ptr(),
            wide.len() as i32,
            &mut r,
            align | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );
        SelectObject(hdc, old_font);
    }

    unsafe fn paint_flyout(hwnd: Hwnd, wc: &WindowContext) {
        let mut ps: PaintStruct = zeroed();
        let screen_dc = BeginPaint(hwnd, &mut ps);
        if screen_dc.is_null() {
            return;
        }
        let mut client: RectW = zeroed();
        GetClientRect(hwnd, &mut client);
        let w = (client.right - client.left).max(1);
        let h = (client.bottom - client.top).max(1);

        let mem_dc = CreateCompatibleDC(screen_dc);
        let bmp = CreateCompatibleBitmap(screen_dc, w, h);
        let old_bmp = SelectObject(mem_dc, bmp);
        SetBkMode(mem_dc, TRANSPARENT);

        let dpi = wc.flyout_dpi.get().max(96);
        let scale = |logical: i32| ((i64::from(logical) * i64::from(dpi) + 48) / 96) as i32;
        let layout: FlyoutLayout = compute_flyout_layout(dpi);

        let lang = wc.shared.language.lock().map(|g| *g).unwrap_or_default();
        let telemetry = wc
            .shared
            .telemetry
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let hover = wc.flyout_hover.get();
        let quitting = wc.shared.quitting.load(Ordering::Acquire);

        // Palette matching Pakt's light workbench theme.
        let bg_paper = rgb(246, 248, 251);
        let bg_card = rgb(255, 255, 255);
        let border_hairline = rgb(224, 228, 235);
        let ink = rgb(24, 30, 38);
        let muted = rgb(100, 112, 126);
        let accent = rgb(0, 122, 255);
        let accent_hover = rgb(0, 98, 208);
        let active_green = rgb(22, 163, 98);
        let active_tint = rgb(235, 250, 244);
        let danger = rgb(214, 48, 64);
        let danger_tint = rgb(254, 240, 242);
        let danger_hover = rgb(252, 224, 228);
        let hover_bg = rgb(236, 240, 246);
        let spark_bg = rgb(247, 249, 252);
        let spark_fill = rgb(225, 239, 255);
        let white = rgb(255, 255, 255);

        let bg_brush = CreateSolidBrush(bg_paper);
        FillRect(mem_dc, &client, bg_brush);
        DeleteObject(bg_brush);

        // Subtle 1px outer frame on Windows 10 (Windows 11 DWM renders its own
        // rounded border & drop shadow when DWMWCP_ROUND succeeds).
        if !wc.dwm_rounded.get() {
            let border_pen = CreatePen(PS_SOLID, 1, border_hairline);
            let old_pen = SelectObject(mem_dc, border_pen);
            let old_brush = SelectObject(mem_dc, GetStockObject(HOLLOW_BRUSH));
            RoundRect(mem_dc, 0, 0, w, h, 0, 0);
            SelectObject(mem_dc, old_brush);
            SelectObject(mem_dc, old_pen);
            DeleteObject(border_pen);
        }

        let font_title = make_ui_font(dpi, 11, true);
        let font_rate = make_ui_font(dpi, 14, true);
        let font_body = make_ui_font(dpi, 10, true);
        let font_caption = make_ui_font(dpi, 9, false);

        // Header: status dot + "Pakt" + live status badge.
        let dot_r = scale(4);
        let dot_cx = layout.header.left + dot_r + scale(1);
        let dot_cy = layout.header.top + layout.header.height() / 2;
        let dot_color = if telemetry.capturing {
            active_green
        } else if telemetry.remote_connected {
            accent
        } else {
            muted
        };
        let dot_brush = CreateSolidBrush(dot_color);
        let ob = SelectObject(mem_dc, dot_brush);
        let op = SelectObject(mem_dc, GetStockObject(NULL_PEN));
        Ellipse(
            mem_dc,
            dot_cx - dot_r,
            dot_cy - dot_r,
            dot_cx + dot_r,
            dot_cy + dot_r,
        );
        SelectObject(mem_dc, op);
        SelectObject(mem_dc, ob);
        DeleteObject(dot_brush);

        let title_rect = PixelRect {
            left: dot_cx + dot_r + scale(7),
            top: layout.header.top,
            right: layout.header.left + scale(90),
            bottom: layout.header.bottom,
        };
        draw_text_in(mem_dc, font_title, ink, title_rect, "Pakt", DT_LEFT);

        let status_label = if telemetry.capturing {
            if telemetry.interface.trim().is_empty() {
                crate::i18n::t(lang, "Capturing", "正在采集").to_owned()
            } else {
                format!(
                    "{} · {}",
                    crate::i18n::t(lang, "Live", "采集中"),
                    telemetry.interface.trim()
                )
            }
        } else if telemetry.remote_connected {
            crate::i18n::t(lang, "Remote Connected", "远端已连接").to_owned()
        } else {
            crate::i18n::t(lang, "Idle", "空闲待命").to_owned()
        };
        let pill_w = scale(160);
        let pill_rect = PixelRect {
            left: layout.header.right - pill_w,
            top: layout.header.top + scale(2),
            right: layout.header.right,
            bottom: layout.header.bottom - scale(2),
        };
        fill_round_box(
            mem_dc,
            pill_rect,
            scale(6),
            if telemetry.capturing { active_tint } else { hover_bg },
            None,
        );
        draw_text_in(
            mem_dc,
            font_caption,
            if telemetry.capturing { active_green } else { muted },
            PixelRect {
                left: pill_rect.left + scale(6),
                right: pill_rect.right - scale(6),
                ..pill_rect
            },
            &status_label,
            DT_CENTER,
        );

        // Telemetry stats card.
        fill_round_box(
            mem_dc,
            layout.stats_card,
            scale(8),
            bg_card,
            Some(border_hairline),
        );
        let pad_in = scale(10);
        let rate_rect = PixelRect::from_xywh(
            layout.stats_card.left + pad_in,
            layout.stats_card.top + scale(8),
            layout.stats_card.width() / 2,
            scale(22),
        );
        let rate_str = format_rate_bps(telemetry.bytes_per_sec);
        draw_text_in(mem_dc, font_rate, ink, rate_rect, &rate_str, DT_LEFT);

        let sub_rect = PixelRect::from_xywh(
            layout.stats_card.left + layout.stats_card.width() / 2,
            layout.stats_card.top + scale(8),
            layout.stats_card.width() / 2 - pad_in,
            scale(16),
        );
        let pps_str = format_rate_pps(telemetry.packets_per_sec, lang);
        draw_text_in(mem_dc, font_caption, muted, sub_rect, &pps_str, DT_RIGHT);

        let frames_rect = PixelRect::from_xywh(
            layout.stats_card.left + layout.stats_card.width() / 2,
            layout.stats_card.top + scale(24),
            layout.stats_card.width() / 2 - pad_in,
            scale(16),
        );
        let frames_str = format_frames_total(telemetry.total_frames, lang);
        draw_text_in(mem_dc, font_caption, muted, frames_rect, &frames_str, DT_RIGHT);

        // Sparkline plot box.
        fill_round_box(
            mem_dc,
            layout.spark_area,
            scale(6),
            spark_bg,
            Some(border_hairline),
        );
        let count = telemetry.sparkline_len.min(telemetry.sparkline.len());
        if count >= 2 {
            let max_val = telemetry.sparkline[..count]
                .iter()
                .copied()
                .fold(1.0_f32, f32::max);
            let inner_l = layout.spark_area.left + scale(4);
            let inner_r = layout.spark_area.right - scale(4);
            let inner_t = layout.spark_area.top + scale(6);
            let inner_b = layout.spark_area.bottom - scale(4);
            let span_x = (inner_r - inner_l).max(1) as f32;
            let span_y = (inner_b - inner_t).max(1) as f32;
            let mut poly: Vec<Point> = Vec::with_capacity(count + 2);
            poly.push(Point {
                x: inner_l,
                y: inner_b,
            });
            for i in 0..count {
                let frac_x = i as f32 / (count - 1) as f32;
                let frac_y = (telemetry.sparkline[i] / max_val).clamp(0.0, 1.0);
                poly.push(Point {
                    x: inner_l + (frac_x * span_x).round() as i32,
                    y: inner_b - (frac_y * span_y).round() as i32,
                });
            }
            poly.push(Point {
                x: inner_r,
                y: inner_b,
            });

            let fill_b = CreateSolidBrush(if telemetry.capturing {
                active_tint
            } else {
                spark_fill
            });
            let ob = SelectObject(mem_dc, fill_b);
            let op = SelectObject(mem_dc, GetStockObject(NULL_PEN));
            Polygon(mem_dc, poly.as_ptr(), poly.len() as i32);
            SelectObject(mem_dc, op);
            SelectObject(mem_dc, ob);
            DeleteObject(fill_b);

            let line_pen = CreatePen(
                PS_SOLID,
                scale(2).max(1),
                if telemetry.capturing {
                    active_green
                } else {
                    accent
                },
            );
            let op = SelectObject(mem_dc, line_pen);
            let pts = &poly[1..=count];
            MoveToEx(mem_dc, pts[0].x, pts[0].y, null_mut());
            for pt in &pts[1..] {
                LineTo(mem_dc, pt.x, pt.y);
            }
            SelectObject(mem_dc, op);
            DeleteObject(line_pen);
        } else {
            let empty_hint = if telemetry.capturing {
                crate::i18n::t(lang, "Collecting live samples…", "正在采集实时波形…")
            } else {
                crate::i18n::t(lang, "Start capture to monitor live rate", "开始采集以实时监控速率")
            };
            draw_text_in(
                mem_dc,
                font_caption,
                muted,
                layout.spark_area,
                empty_hint,
                DT_CENTER,
            );
        }

        // Primary action: Open Workbench.
        fill_round_box(
            mem_dc,
            layout.open_btn,
            scale(7),
            if hover == FlyoutHitZone::OpenWorkbench {
                accent_hover
            } else {
                accent
            },
            None,
        );
        draw_text_in(
            mem_dc,
            font_body,
            white,
            layout.open_btn,
            crate::i18n::t(lang, "Open Workbench", "打开工作台"),
            DT_CENTER,
        );

        // Secondary action: Start / Stop Capture (keeps fixed slot).
        let can_toggle = telemetry.capturing || telemetry.can_capture;
        let (cap_bg, cap_border, cap_fg, cap_label) = if telemetry.capturing {
            (
                if hover == FlyoutHitZone::ToggleCapture {
                    danger_hover
                } else {
                    danger_tint
                },
                Some(danger),
                danger,
                crate::i18n::t(lang, "Stop Capture", "停止采集"),
            )
        } else if can_toggle {
            (
                if hover == FlyoutHitZone::ToggleCapture {
                    hover_bg
                } else {
                    bg_card
                },
                Some(border_hairline),
                ink,
                crate::i18n::t(lang, "Start Capture", "开始采集"),
            )
        } else {
            (
                bg_paper,
                Some(border_hairline),
                muted,
                crate::i18n::t(lang, "Start Capture", "开始采集"),
            )
        };
        fill_round_box(mem_dc, layout.capture_btn, scale(7), cap_bg, cap_border);
        draw_text_in(mem_dc, font_body, cap_fg, layout.capture_btn, cap_label, DT_CENTER);

        // Footer divider + Settings / Quit links.
        let div_pen = CreatePen(PS_SOLID, 1, border_hairline);
        let op = SelectObject(mem_dc, div_pen);
        MoveToEx(
            mem_dc,
            layout.header.left,
            layout.footer_divider_y,
            null_mut(),
        );
        LineTo(mem_dc, layout.header.right, layout.footer_divider_y);
        SelectObject(mem_dc, op);
        DeleteObject(div_pen);

        if hover == FlyoutHitZone::OpenSettings {
            fill_round_box(mem_dc, layout.settings_btn, scale(6), hover_bg, None);
        }
        draw_text_in(
            mem_dc,
            font_caption,
            if hover == FlyoutHitZone::OpenSettings {
                ink
            } else {
                muted
            },
            layout.settings_btn,
            crate::i18n::t(lang, "Settings…", "设置…"),
            DT_CENTER,
        );

        if hover == FlyoutHitZone::Quit {
            fill_round_box(mem_dc, layout.quit_btn, scale(6), danger_tint, None);
        }
        let quit_text = if quitting {
            crate::i18n::t(lang, "Force Quit", "强制退出")
        } else {
            crate::i18n::t(lang, "Quit Pakt", "退出 Pakt")
        };
        draw_text_in(
            mem_dc,
            font_caption,
            if hover == FlyoutHitZone::Quit {
                danger
            } else {
                muted
            },
            layout.quit_btn,
            quit_text,
            DT_CENTER,
        );

        BitBlt(screen_dc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);

        DeleteObject(font_title);
        DeleteObject(font_rate);
        DeleteObject(font_body);
        DeleteObject(font_caption);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        EndPaint(hwnd, &ps);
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
            WM_PAINT => {
                paint_flyout(hwnd, wc);
                0
            }
            WM_ACTIVATE => {
                if (wparam & 0xFFFF) == WA_INACTIVE {
                    wc.last_flyout_blur_ms.set(GetTickCount64());
                    hide_flyout(wc);
                }
                0
            }
            WM_KEYDOWN => {
                if wparam == VK_ESCAPE {
                    hide_flyout(wc);
                }
                0
            }
            WM_MOUSEMOVE => {
                let x = (lparam as u32 & 0xFFFF) as i16 as i32;
                let y = ((lparam as u32 >> 16) & 0xFFFF) as i16 as i32;
                let can_toggle = wc
                    .shared
                    .telemetry
                    .lock()
                    .map(|t| t.capturing || t.can_capture)
                    .unwrap_or(false);
                let layout = compute_flyout_layout(wc.flyout_dpi.get().max(96));
                let next = layout.hit_test(x, y, can_toggle);
                if next != wc.flyout_hover.replace(next) {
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
                if wc.flyout_hover.replace(FlyoutHitZone::None) != FlyoutHitZone::None {
                    InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_SETCURSOR => {
                if (lparam & 0xFFFF) == HTCLIENT {
                    let cursor_id = if wc.flyout_hover.get() != FlyoutHitZone::None {
                        IDC_HAND
                    } else {
                        IDC_ARROW
                    };
                    SetCursor(LoadCursorW(null_mut(), cursor_id));
                    return 1;
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_LBUTTONUP => {
                let x = (lparam as u32 & 0xFFFF) as i16 as i32;
                let y = ((lparam as u32 >> 16) & 0xFFFF) as i16 as i32;
                let (capturing, can_capture) = wc
                    .shared
                    .telemetry
                    .lock()
                    .map(|t| (t.capturing, t.can_capture))
                    .unwrap_or((false, false));
                let layout = compute_flyout_layout(wc.flyout_dpi.get().max(96));
                let tray_hwnd = wc.tray_hwnd.get();
                match layout.hit_test(x, y, capturing || can_capture) {
                    FlyoutHitZone::OpenWorkbench => {
                        dispatch_tray_action(tray_hwnd, wc, TrayAction::Show);
                    }
                    FlyoutHitZone::ToggleCapture => {
                        let action = if capturing {
                            TrayAction::StopCapture
                        } else {
                            TrayAction::StartCapture
                        };
                        dispatch_tray_action(tray_hwnd, wc, action);
                    }
                    FlyoutHitZone::OpenSettings => {
                        dispatch_tray_action(tray_hwnd, wc, TrayAction::OpenSettings);
                    }
                    FlyoutHitZone::Quit => {
                        dispatch_tray_action(tray_hwnd, wc, TrayAction::Quit);
                    }
                    FlyoutHitZone::None => {}
                }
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
        last_telemetry_push: std::time::Instant,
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
                        312,
                        258,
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
                            let _ = ChangeWindowMessageFilterEx(
                                hwnd,
                                msg_id,
                                MSGFLT_ALLOW,
                                null_mut(),
                            );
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
                        flyout_hover: Cell::new(FlyoutHitZone::None),
                        flyout_tracking_leave: Cell::new(false),
                        flyout_dpi: Cell::new(96),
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
                last_telemetry_push: std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .unwrap_or_else(std::time::Instant::now),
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
            let state_changed = tip_changed
                || capturing_changed
                || quitting_changed
                || telemetry.capturing != self.last_telemetry.capturing
                || telemetry.can_capture != self.last_telemetry.can_capture
                || telemetry.remote_connected != self.last_telemetry.remote_connected
                || telemetry.interface != self.last_telemetry.interface;
            let numeric_changed = !state_changed
                && telemetry != self.last_telemetry
                && self.last_telemetry_push.elapsed() >= std::time::Duration::from_millis(200);
            if state_changed || numeric_changed {
                if tip_changed {
                    if let Ok(mut guard) = self.shared.tooltip.lock() {
                        *guard = tooltip.clone();
                    }
                    self.last_tooltip = tooltip;
                }
                if telemetry != self.last_telemetry {
                    if let Ok(mut guard) = self.shared.telemetry.lock() {
                        *guard = telemetry.clone();
                    }
                    self.last_telemetry = telemetry;
                    self.last_telemetry_push = std::time::Instant::now();
                }
                self.last_capturing = capturing;
                self.last_quitting = quitting;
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
        for dpi in [96, 120, 144, 192] {
            let layout = compute_flyout_layout(dpi);
            assert!(layout.outer.width() > 0 && layout.outer.height() > 0);
            assert!(layout.open_btn.right < layout.capture_btn.left);
            assert!(layout.settings_btn.right < layout.quit_btn.left);
            assert!(layout.stats_card.bottom < layout.open_btn.top);
            assert!(layout.open_btn.bottom < layout.footer_divider_y);
            assert!(layout.footer_divider_y < layout.settings_btn.top);

            let open_cx = (layout.open_btn.left + layout.open_btn.right) / 2;
            let open_cy = (layout.open_btn.top + layout.open_btn.bottom) / 2;
            assert_eq!(
                layout.hit_test(open_cx, open_cy, true),
                FlyoutHitZone::OpenWorkbench
            );
            let cap_cx = (layout.capture_btn.left + layout.capture_btn.right) / 2;
            let cap_cy = (layout.capture_btn.top + layout.capture_btn.bottom) / 2;
            assert_eq!(
                layout.hit_test(cap_cx, cap_cy, true),
                FlyoutHitZone::ToggleCapture
            );
            assert_eq!(layout.hit_test(cap_cx, cap_cy, false), FlyoutHitZone::None);
        }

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
    fn tray_rate_sampler_and_formatters_track_live_throughput() {
        let mut sampler = TrayRateSampler::default();
        let (bps, pps, _, len) = sampler.sample(1.0, 100, 10_000, true);
        assert_eq!((bps, pps, len), (0.0, 0.0, 0));

        let (bps, pps, spark, len) = sampler.sample(1.5, 200, 60_000, true);
        assert!((bps - 100_000.0).abs() < 1.0);
        assert!((pps - 200.0).abs() < 1.0);
        assert_eq!(len, 1);
        assert!((spark[0] - 100_000.0).abs() < 1.0);

        let (bps_idle, pps_idle, _, _) = sampler.sample(2.0, 200, 60_000, false);
        assert_eq!((bps_idle, pps_idle), (0.0, 0.0));

        assert_eq!(format_rate_bps(0.0), "0 B/s");
        assert_eq!(format_rate_bps(1_500.0), "1.5 KB/s");
        assert_eq!(format_rate_bps(2_500_000.0), "2.50 MB/s");
        assert_eq!(format_rate_pps(42.0, crate::i18n::Language::En), "42 pkt/s");
        assert_eq!(format_rate_pps(42.0, crate::i18n::Language::ZhCn), "42 包/秒");
        assert_eq!(format_frames_total(1234, crate::i18n::Language::En), "1,234 frames");
    }
}
