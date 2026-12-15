//! Status item and keyboard actions live only on AppKit's main thread.
//! Commits wake the main queue. The timer covers maintenance and idle periods.
use super::{default_true, transport, worker::Recorder, Command, MenuBarStyle, Phase, Snapshot};
use objc2::{
    define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    sel, AnyThread, DefinedClass, MainThreadOnly,
};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate,
    NSApplicationDelegateReply, NSApplicationTerminateReply, NSBezierPath, NSBitmapImageRep,
    NSCalibratedRGBColorSpace, NSCellImagePosition, NSColor, NSEvent, NSEventMask,
    NSEventModifierFlags, NSEventType, NSFont, NSFontAttributeName, NSFontWeightMedium,
    NSForegroundColorAttributeName, NSGraphicsContext, NSImage, NSImageInterpolation, NSImageRep,
    NSImageSymbolConfiguration, NSImageSymbolScale, NSMenu, NSMenuDelegate, NSMenuItem,
    NSPopoverDelegate, NSRunningApplication, NSStatusBar, NSStatusItem, NSStatusItemBehavior,
    NSStringDrawing, NSView,
};
use objc2_foundation::{
    MainThreadMarker, NSArray, NSAttributedStringKey, NSDictionary, NSNotification, NSObject,
    NSObjectProtocol, NSPoint, NSProcessInfo, NSRect, NSRunLoop, NSRunLoopCommonModes, NSSize,
    NSString, NSTimer,
};
use serde::Deserialize;
use std::{
    cell::RefCell,
    ffi::{c_void, OsString},
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::{Path, PathBuf},
    process::{Child, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[path = "popover.rs"]
mod popover;

use popover::{
    DashboardModel, PopoverHost, ACTION_CLEAR_ALERTS, ACTION_COPY_SUMMARY, ACTION_CYCLE_INTERFACE,
    ACTION_CYCLE_STYLE, ACTION_FOCUS_WATCH_BASE, ACTION_LAST_MINUTE, ACTION_MARK,
    ACTION_OPEN_DIAGNOSTICS, ACTION_OPEN_TOPOLOGY, ACTION_PIN_TOPO_APP_BASE,
    ACTION_PIN_TOPO_PEER_BASE, ACTION_QUIT, ACTION_RESET_PEAK, ACTION_START_MONITOR,
    ACTION_STOP_OR_SAVE, ACTION_TOGGLE_POPOVER_PIN, ACTION_UNPIN_WATCH_BASE, ACTION_WORKBENCH,
};

const STATUS_WIDTH_ICON: f64 = 28.0;
const STATUS_WIDTH_TOTAL: f64 = 86.0;
const STATUS_WIDTH_DUAL: f64 = 66.0;
const STATUS_BAR_HEIGHT: f64 = 22.0;
const STATUS_RETINA_SCALE: f64 = 2.0;

static WAKE_PENDING: AtomicBool = AtomicBool::new(false);
static REOPEN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    REOPEN_REQUESTED.store(true, Ordering::Release);
}

fn install_sigusr1_handler() {
    // SAFETY: `handle_sigusr1` only performs an async-signal-safe atomic store.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_sigusr1 as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
}

fn should_enforce_single_instance() -> bool {
    if cfg!(feature = "qa-resident") || cfg!(test) {
        return false;
    }
    !std::env::vars_os().any(|(k, _)| {
        let key = k.to_string_lossy();
        key.starts_with("PROTOCOL_ANALYZER_QA") || key.starts_with("PROTOCOL_ANALYZER_PROBE")
    })
}

fn sanitize_bundle_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '-' | '_'));
    if trimmed.is_empty() {
        "local.protocolanalyzer.desktop".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn current_bundle_id() -> String {
    NSRunningApplication::currentApplication()
        .bundleIdentifier()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local.protocolanalyzer.desktop".to_owned())
}

fn single_instance_lock_path(bundle_id: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "protocol-analyzer-resident-{}.lock",
        sanitize_bundle_id(bundle_id)
    ))
}

fn read_lock_pid(file: &mut File) -> Option<i32> {
    for attempt in 0..3 {
        if file.seek(SeekFrom::Start(0)).is_ok() {
            let mut buf = String::new();
            if file.read_to_string(&mut buf).is_ok() {
                if let Ok(pid) = buf.trim().parse::<i32>() {
                    if pid > 1 {
                        return Some(pid);
                    }
                }
            }
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    None
}

struct SingleInstanceGuard {
    _file: File,
}

enum SingleInstanceOutcome {
    Primary(SingleInstanceGuard),
    SignaledExisting {
        #[cfg(test)]
        pid: Option<i32>,
    },
}

impl SingleInstanceGuard {
    fn acquire_for_current_app() -> io::Result<SingleInstanceOutcome> {
        install_sigusr1_handler();
        let path = single_instance_lock_path(&current_bundle_id());
        Self::try_acquire_at(&path, true)
    }

    fn try_acquire_at(path: &Path, signal_existing: bool) -> io::Result<SingleInstanceOutcome> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            write!(file, "{}\n", std::process::id())?;
            file.flush()?;
            return Ok(SingleInstanceOutcome::Primary(Self { _file: file }));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let pid = read_lock_pid(&mut file);
            if signal_existing {
                if let Some(pid) = pid {
                    if pid != std::process::id() as i32 && unsafe { libc::kill(pid, 0) } == 0 {
                        let _ = unsafe { libc::kill(pid, libc::SIGUSR1) };
                    }
                }
            }
            return Ok(SingleInstanceOutcome::SignaledExisting {
                #[cfg(test)]
                pid,
            });
        }
        Err(err)
    }
}

// dispatch_get_main_queue() is an inline accessor for this libSystem symbol.
unsafe extern "C" {
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(
        queue: *const c_void,
        context: *mut c_void,
        work: extern "C" fn(*mut c_void),
    );
}

extern "C" fn update_on_main(_: *mut c_void) {
    // Resolve the current delegate on the main thread. No Objective-C object
    // crosses threads or dangles if a late notification outlives run().
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    if let Some(delegate) = NSApplication::sharedApplication(mtm).delegate() {
        let object: &AnyObject = (*delegate).as_ref();
        if let Some(delegate) = object.downcast_ref::<Delegate>() {
            // SAFETY: Delegate declares this selector with a nullable timer.
            let _: () = unsafe { msg_send![delegate, updateRecorder: None::<&NSTimer>] };
        }
    }
}

fn wake_recorder() {
    if !WAKE_PENDING.swap(true, Ordering::AcqRel) {
        // SAFETY: the main queue is process-owned. The callback ignores
        // context and has static lifetime, including during shutdown.
        unsafe {
            dispatch_async_f(
                &raw const _dispatch_main_q,
                std::ptr::null_mut(),
                update_on_main,
            );
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StatusRenderKey {
    IconOnly {
        phase: Phase,
    },
    TotalRate {
        phase: Phase,
        text: String,
    },
    DualRate {
        phase: Phase,
        top: String,
        bottom: String,
        undirected: bool,
    },
}

struct Window {
    transport: transport::Parent,
    process: Child,
    last: Option<Snapshot>,
}
struct Controls {
    item: Retained<NSStatusItem>,
    popover: PopoverHost,
    quick_menu: Retained<NSMenu>,
    quick_open: Retained<NSMenuItem>,
    quick_start: Retained<NSMenuItem>,
    quick_mark: Retained<NSMenuItem>,
    quick_stop: Retained<NSMenuItem>,
    quick_copy: Retained<NSMenuItem>,
    quick_clear_alerts: Retained<NSMenuItem>,
    quick_reset_peak: Retained<NSMenuItem>,
    quick_style: Retained<NSMenuItem>,
    quick_quit: Retained<NSMenuItem>,
    last_visible: Option<bool>,
    last_style_length: Option<f64>,
    last_tooltip: Option<String>,
    last_render_key: Option<StatusRenderKey>,
    last_lang: crate::i18n::Language,
}
#[cfg(feature = "qa-resident")]
#[path = "rehearsal.rs"]
mod rehearsal;

#[derive(Default)]
struct Shell {
    #[cfg(feature = "qa-resident")]
    exercise: Option<rehearsal::Exercise>,
    window: Option<Window>,
    service: Recorder,
    widgets: Option<Controls>,
    timer: Option<Retained<NSTimer>>,
    menu_open: bool,
    popover_closed_at: Option<Instant>,
    ready_to_quit: bool,
    front_pending: Option<bool>,
    pending_page: Option<String>,
    pending_watch_rule: Option<serde_json::Value>,
    pending_open_file: Option<String>,
}
impl Window {
    fn launch(args: &[OsString]) -> io::Result<Self> {
        let (transport, process) = transport::launch(args, wake_recorder)?;
        Ok(Self {
            transport,
            process,
            last: None,
        })
    }
}

pub(super) fn send_changed(
    last: &mut Option<Snapshot>,
    next: &mut Snapshot,
    send: impl FnOnce(&Snapshot) -> Result<(), String>,
) {
    if last.as_ref() == Some(next) || send(next).is_err() {
        return;
    }
    // Only a successful enqueue consumes these rows. Compare subsequent
    // heartbeats against the durable state, without the one-shot payload.
    if let Some(p) = &mut next.publication {
        p.tail_rows.clear();
    }
    *last = Some(next.clone());
}

pub(super) fn speed(v: u64) -> String {
    match v {
        0..=999 => format!("{v} B/s"),
        1_000..=999_999 => format!("{:.0} KB/s", v as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB/s", v as f64 / 1e6),
        _ => format!("{:.1} GB/s", v as f64 / 1e9),
    }
}

pub(super) fn format_bytes(v: u64) -> String {
    match v {
        0..=999 => format!("{v} B"),
        1_000..=999_999 => format!("{:.1} KB", v as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB", v as f64 / 1e6),
        _ => format!("{:.2} GB", v as f64 / 1e9),
    }
}

fn compact_rate(bps: u64) -> String {
    match bps {
        0..=999 => format!("{bps} B"),
        1_000..=999_499 => format!("{:.0} KB", bps as f64 / 1e3),
        999_500..=9_949_999 => format!("{:.1} MB", bps as f64 / 1e6),
        9_950_000..=999_499_999 => format!("{:.0} MB", bps as f64 / 1e6),
        999_500_000..=9_949_999_999 => format!("{:.1} GB", bps as f64 / 1e9),
        _ => format!("{:.0} GB", bps as f64 / 1e9),
    }
}

#[derive(Deserialize)]
struct SavedMenuBarPreferences {
    #[serde(default)]
    language: crate::i18n::Language,
    #[serde(default = "default_true")]
    show_menu_bar: bool,
    #[serde(default = "default_true")]
    show_speed: bool,
    #[serde(default)]
    menu_bar_style: Option<MenuBarStyle>,
}

fn display_preferences_path() -> Option<PathBuf> {
    let base = if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES") {
        let path = PathBuf::from(path);
        if !path.is_absolute() || path.file_name().is_none() {
            return None;
        }
        path
    } else {
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
        PathBuf::from(home).join("Library/Application Support/Protocol Analyzer/workbench-v2.json")
    };
    let name = base.file_name()?.to_string_lossy();
    Some(base.with_file_name(format!("{name}.display-v1.json")))
}

fn parse_saved_menu_bar_preferences(bytes: &[u8]) -> (bool, MenuBarStyle) {
    match serde_json::from_slice::<SavedMenuBarPreferences>(bytes) {
        Ok(prefs) => {
            let style = prefs.menu_bar_style.unwrap_or(if prefs.show_speed {
                MenuBarStyle::TotalRate
            } else {
                MenuBarStyle::IconOnly
            });
            (prefs.show_menu_bar, style)
        }
        Err(_) => (true, MenuBarStyle::TotalRate),
    }
}

fn parse_saved_language(bytes: &[u8]) -> crate::i18n::Language {
    serde_json::from_slice::<SavedMenuBarPreferences>(bytes)
        .map_or(crate::i18n::Language::En, |prefs| prefs.language)
}

pub(super) fn load_saved_language() -> crate::i18n::Language {
    #[cfg(test)]
    {
        crate::i18n::Language::ZhCn
    }
    #[cfg(not(test))]
    {
        let Some(path) = display_preferences_path() else {
            return crate::i18n::Language::En;
        };
        let Ok(bytes) = std::fs::read(path) else {
            return crate::i18n::Language::En;
        };
        parse_saved_language(&bytes)
    }
}

fn load_saved_menu_bar_preferences() -> (bool, MenuBarStyle) {
    let Some(path) = display_preferences_path() else {
        return (true, MenuBarStyle::TotalRate);
    };
    let Ok(bytes) = std::fs::read(path) else {
        return (true, MenuBarStyle::TotalRate);
    };
    parse_saved_menu_bar_preferences(&bytes)
}

fn dual_rate_rows(down: u64, up: u64, other: u64) -> (String, String, bool) {
    if down == 0 && up == 0 && other > 0 {
        (compact_rate(other), "—".to_owned(), true)
    } else {
        // Industry standard (Stats / iStat Menus / Little Snitch): Upload on top, Download on bottom.
        (compact_rate(up), compact_rate(down), false)
    }
}

fn status_bar_target_length(style: MenuBarStyle) -> f64 {
    match style {
        MenuBarStyle::IconOnly => STATUS_WIDTH_ICON,
        MenuBarStyle::TotalRate => STATUS_WIDTH_TOTAL,
        MenuBarStyle::DualRate => STATUS_WIDTH_DUAL,
    }
}

fn style_label(lang: crate::i18n::Language, style: MenuBarStyle) -> &'static str {
    match style {
        MenuBarStyle::TotalRate => crate::i18n::t(lang, "Single-Line Rate", "单行速率"),
        MenuBarStyle::DualRate => crate::i18n::t(lang, "Dual-Line Rate", "双行速率"),
        MenuBarStyle::IconOnly => crate::i18n::t(lang, "Icon Only", "仅图标"),
    }
}

fn next_style(style: MenuBarStyle) -> MenuBarStyle {
    match style {
        MenuBarStyle::TotalRate => MenuBarStyle::DualRate,
        MenuBarStyle::DualRate => MenuBarStyle::IconOnly,
        MenuBarStyle::IconOnly => MenuBarStyle::TotalRate,
    }
}

fn status_tooltip(lang: crate::i18n::Language, phase: Phase, interface: &str) -> String {
    if lang.is_en() {
        match phase {
            Phase::Live => {
                if interface.is_empty() {
                    "Pakt · Live Capture".to_owned()
                } else {
                    format!("Pakt · Live Capture ({interface})")
                }
            }
            Phase::Request => "Pakt · Waiting for Authorization".to_owned(),
            Phase::Stopping | Phase::Saving => "Pakt · Stopping Capture".to_owned(),
            Phase::Idle => "Pakt · Standby".to_owned(),
        }
    } else {
        match phase {
            Phase::Live => {
                if interface.is_empty() {
                    "Pakt · 正在监控".to_owned()
                } else {
                    format!("Pakt · 正在监控 {interface}")
                }
            }
            Phase::Request => "Pakt · 等待系统授权".to_owned(),
            Phase::Stopping | Phase::Saving => "Pakt · 正在停止监控".to_owned(),
            Phase::Idle => "Pakt · 监控待机".to_owned(),
        }
    }
}

fn pick_open_file(paths: impl IntoIterator<Item = String>) -> Option<String> {
    let mut first_non_empty: Option<String> = None;
    for path in paths {
        if path.trim().is_empty() {
            continue;
        }
        let candidate = Path::new(&path);
        if candidate.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            ext.eq_ignore_ascii_case("pcap")
                || ext.eq_ignore_ascii_case("pcapng")
                || ext.eq_ignore_ascii_case("cap")
        }) {
            return Some(path);
        }
        if first_non_empty.is_none() {
            first_non_empty = Some(path);
        }
    }
    first_non_empty
}

fn phase_symbol_name(phase: Phase) -> &'static str {
    match phase {
        Phase::Live => "waveform.circle.fill",
        Phase::Request => "hourglass",
        Phase::Stopping | Phase::Saving => "square.and.arrow.down",
        Phase::Idle => "waveform.path.ecg",
    }
}

fn configured_phase_symbol(
    phase: Phase,
    desc: &str,
    point_size: f64,
) -> Option<Retained<NSImage>> {
    let base = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(phase_symbol_name(phase)),
        Some(&NSString::from_str(desc)),
    )?;
    let symbol_cfg = NSImageSymbolConfiguration::configurationWithPointSize_weight_scale(
        point_size,
        unsafe { NSFontWeightMedium },
        NSImageSymbolScale::Medium,
    );
    let configured = base
        .imageWithSymbolConfiguration(&symbol_cfg)
        .unwrap_or(base);
    configured.setTemplate(true);
    Some(configured)
}

fn snap_half(v: f64) -> f64 {
    (v * 2.0).round() * 0.5
}

fn draw_filled_triangle_down(x_left: f64, width: f64, center_y: f64, height: f64) {
    let top_y = center_y + height * 0.5;
    let bot_y = center_y - height * 0.5;
    let mid_x = x_left + width * 0.5;
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(x_left, top_y));
    path.lineToPoint(NSPoint::new(x_left + width, top_y));
    path.lineToPoint(NSPoint::new(mid_x, bot_y));
    path.closePath();
    path.fill();
}

fn draw_filled_triangle_up(x_left: f64, width: f64, center_y: f64, height: f64) {
    let top_y = center_y + height * 0.5;
    let bot_y = center_y - height * 0.5;
    let mid_x = x_left + width * 0.5;
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(x_left, bot_y));
    path.lineToPoint(NSPoint::new(x_left + width, bot_y));
    path.lineToPoint(NSPoint::new(mid_x, top_y));
    path.closePath();
    path.fill();
}

fn draw_filled_diamond(x_left: f64, width: f64, center_y: f64, height: f64) {
    let half_w = width * 0.5;
    let half_h = height * 0.5;
    let mid_x = x_left + half_w;
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(mid_x, center_y + half_h));
    path.lineToPoint(NSPoint::new(x_left + width, center_y));
    path.lineToPoint(NSPoint::new(mid_x, center_y - half_h));
    path.lineToPoint(NSPoint::new(x_left, center_y));
    path.closePath();
    path.fill();
}

fn draw_phase_icon_in_bitmap(phase: Phase, desc: &str) {
    if let Some(symbol) = configured_phase_symbol(phase, desc, 13.5) {
        let sz = symbol.size();
        if sz.width > 0.0 && sz.height > 0.0 {
            let scale = (15.5 / sz.width).min(15.5 / sz.height).min(1.0);
            let draw_w = sz.width * scale;
            let draw_h = sz.height * scale;
            let dst = NSRect::new(
                NSPoint::new(
                    snap_half(11.5 - draw_w * 0.5),
                    snap_half(STATUS_BAR_HEIGHT * 0.5 - draw_h * 0.5),
                ),
                NSSize::new(draw_w, draw_h),
            );
            symbol.drawInRect(dst);
            return;
        }
    }
    NSColor::blackColor().setFill();
    let r = 4.0;
    let oval = NSBezierPath::bezierPathWithOvalInRect(NSRect::new(
        NSPoint::new(11.5 - r, STATUS_BAR_HEIGHT * 0.5 - r),
        NSSize::new(r * 2.0, r * 2.0),
    ));
    if phase == Phase::Live {
        oval.fill();
    } else {
        NSColor::blackColor().setStroke();
        oval.setLineWidth(1.5);
        oval.stroke();
    }
}

fn draw_right_aligned_text_centered(
    text: &str,
    min_x: f64,
    max_x: f64,
    center_y: f64,
    font: &NSFont,
    color: &NSColor,
) {
    let keys: &[&NSAttributedStringKey] = &[
        unsafe { NSFontAttributeName },
        unsafe { NSForegroundColorAttributeName },
    ];
    let values: &[&AnyObject] = &[font, color];
    let attrs: Retained<NSDictionary<NSAttributedStringKey, AnyObject>> =
        NSDictionary::from_slices(keys, values);
    let ns_text = NSString::from_str(text);
    // SAFETY: `attrs` maps NSAttributedStringKey keys to valid AppKit objects.
    let size = unsafe { ns_text.sizeWithAttributes(Some(&attrs)) };
    let x = snap_half((max_x - size.width).max(min_x));
    // Unflipped Cocoa coordinates (y=0 bottom, y=22 top): NSString.drawAtPoint
    // aligns the line top at `origin_y + size.height`, so the baseline sits at
    // `origin_y + size.height - ascender` and the capital-digit visual center
    // sits at `baseline + 0.5 * capHeight`.
    let origin_y = snap_half(center_y - 0.5 * font.capHeight() - (size.height - font.ascender()));
    // SAFETY: `attrs` maps NSAttributedStringKey keys to valid AppKit objects.
    unsafe {
        ns_text.drawAtPoint_withAttributes(NSPoint::new(x, origin_y), Some(&attrs));
    }
}

fn render_status_bar_image(width: f64, draw: impl FnOnce()) -> Option<Retained<NSImage>> {
    let px_w = (width * STATUS_RETINA_SCALE).round() as isize;
    let px_h = (STATUS_BAR_HEIGHT * STATUS_RETINA_SCALE).round() as isize;
    // SAFETY: passing null `planes` lets AppKit allocate and own the zeroed RGBA buffer.
    let rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            px_w,
            px_h,
            8,
            4,
            true,
            false,
            NSCalibratedRGBColorSpace,
            0,
            0,
        )
    }?;
    rep.setSize(NSSize::new(width, STATUS_BAR_HEIGHT));

    let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
    NSGraphicsContext::saveGraphicsState_class();
    NSGraphicsContext::setCurrentContext(Some(&ctx));
    ctx.setShouldAntialias(true);
    ctx.setImageInterpolation(NSImageInterpolation::High);
    draw();
    ctx.flushGraphics();
    NSGraphicsContext::restoreGraphicsState_class();

    let image = NSImage::initWithSize(NSImage::alloc(), NSSize::new(width, STATUS_BAR_HEIGHT));
    let rep_ref: &NSImageRep = &rep;
    image.addRepresentation(rep_ref);
    image.setTemplate(true);
    Some(image)
}

fn render_total_rate_image(phase: Phase, desc: &str, text: &str) -> Option<Retained<NSImage>> {
    let font =
        NSFont::monospacedDigitSystemFontOfSize_weight(11.5, unsafe { NSFontWeightMedium });
    let text_color = if phase == Phase::Live {
        NSColor::blackColor()
    } else {
        NSColor::colorWithSRGBRed_green_blue_alpha(0.0, 0.0, 0.0, 0.72)
    };
    render_status_bar_image(STATUS_WIDTH_TOTAL, || {
        draw_phase_icon_in_bitmap(phase, desc);
        draw_right_aligned_text_centered(
            text,
            22.0,
            83.0,
            STATUS_BAR_HEIGHT * 0.5,
            &font,
            &text_color,
        );
    })
}

fn render_dual_rate_image(
    phase: Phase,
    desc: &str,
    top: &str,
    bottom: &str,
    undirected: bool,
) -> Option<Retained<NSImage>> {
    let font = NSFont::monospacedDigitSystemFontOfSize_weight(9.5, unsafe { NSFontWeightMedium });
    let text_color = if phase == Phase::Live {
        NSColor::blackColor()
    } else {
        NSColor::colorWithSRGBRed_green_blue_alpha(0.0, 0.0, 0.0, 0.72)
    };
    const TOP_CY: f64 = 15.5;
    const BOT_CY: f64 = 6.5;
    render_status_bar_image(STATUS_WIDTH_DUAL, || {
        draw_phase_icon_in_bitmap(phase, desc);
        text_color.setFill();
        if undirected {
            draw_filled_diamond(21.5, 4.6, TOP_CY, 4.2);
        } else {
            draw_filled_triangle_up(21.5, 4.6, TOP_CY, 3.6);
            draw_filled_triangle_down(21.5, 4.6, BOT_CY, 3.6);
        }
        draw_right_aligned_text_centered(top, 27.5, 63.5, TOP_CY, &font, &text_color);
        draw_right_aligned_text_centered(bottom, 27.5, 63.5, BOT_CY, &font, &text_color);
    })
}

fn copy_text_to_clipboard(text: &str) -> bool {
    let Ok(mut child) = std::process::Command::new("/usr/bin/pbcopy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let wrote = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
    let ok = child.wait().is_ok_and(|status| status.success());
    wrote && ok
}

fn sync_quick_menu_controls(w: &Controls, r: &Recorder, lang: crate::i18n::Language) {
    let idle = r.state.phase == Phase::Idle;
    let live = r.state.phase == Phase::Live;
    w.quick_open.setTitle(&NSString::from_str(crate::i18n::t(
        lang,
        "Open Workbench",
        "打开工作台",
    )));
    w.quick_start.setTitle(&NSString::from_str(crate::i18n::t(
        lang,
        "Start Capture",
        "开始监控",
    )));
    w.quick_mark.setTitle(&NSString::from_str(crate::i18n::t(
        lang,
        "Add Bookmark",
        "标记此刻",
    )));
    w.quick_stop.setTitle(&NSString::from_str(crate::i18n::t(
        lang,
        "Stop Capture",
        "停止监控",
    )));
    w.quick_copy.setTitle(&NSString::from_str(crate::i18n::t(
        lang,
        "Copy Capture Summary",
        "复制监控摘要",
    )));
    w.quick_clear_alerts
        .setTitle(&NSString::from_str(crate::i18n::t(
            lang,
            "Clear Alerts",
            "清除报警提示",
        )));
    w.quick_reset_peak
        .setTitle(&NSString::from_str(crate::i18n::t(
            lang,
            "Reset Peak",
            "重置 60 秒峰值",
        )));
    w.quick_start.setHidden(!idle);
    w.quick_start.setEnabled(idle);
    w.quick_mark.setHidden(!live);
    w.quick_mark.setEnabled(live);
    w.quick_stop.setHidden(!live);
    w.quick_stop.setEnabled(live);
    let snap = r.telemetry_snapshot();
    let has_alerts = r.effective_kernel_dropped() > 0
        || snap.total_error_frames > 0
        || snap.total_warn_frames > 0
        || snap.errors.total() > 0
        || snap.severe_errors.total() > 0
        || !snap.recent_alerts.is_empty();
    w.quick_clear_alerts.setEnabled(has_alerts);
    let has_peak = if idle {
        r.peak_bps > 0
    } else {
        r.peak_bps > 0
            || r.timeline
                .iter()
                .any(|b| b.down_bps > 0 || b.up_bps > 0 || b.other_bps > 0)
    };
    w.quick_reset_peak.setEnabled(has_peak);
    let style_title = if lang.is_en() {
        format!("Menu Bar Style (Current: {})", style_label(lang, r.style))
    } else {
        format!("切换状态栏样式（当前：{}）", style_label(lang, r.style))
    };
    w.quick_style.setTitle(&NSString::from_str(&style_title));
    w.quick_quit.setTitle(&NSString::from_str(
        if r.quit_when_closed {
            crate::i18n::t(lang, "Force Quit Now", "强制立即退出")
        } else {
            crate::i18n::t(lang, "Quit Pakt", "退出协议分析器")
        },
    ));
}

impl Shell {
    fn request_quit(&mut self) {
        // A second Quit click while already shutting down (or after a save error)
        // forces an immediate exit so the app can never get stuck unclosable.
        if self.service.quit_when_closed {
            self.force_quit();
            return;
        }
        self.service.command(Command::Quit);
        if self.window.is_none() {
            self.service.clear_retired_previous();
        }
        if !self.service.busy()
            && self.window.is_none()
            && self.service.state.save_error.is_none()
        {
            self.ready_to_quit = true;
        }
    }

    fn force_quit(&mut self) {
        self.service.stop(false);
        if let Some(mut w) = self.window.take() {
            let _ = w.process.kill();
            let _ = w.process.wait();
        }
        self.service.clear_retired_previous();
        self.ready_to_quit = true;
    }

    fn cleanup_for_termination(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.invalidate();
        }
        if let Some(mut w) = self.window.take() {
            let _ = w.process.kill();
            let _ = w.process.wait();
        }
        if let Some(w) = self.widgets.as_ref() {
            w.popover.clear_delegate();
            w.quick_menu.setDelegate(None);
        }
        self.service.cleanup_for_termination();
    }

    fn reap_exited_window(&mut self) -> bool {
        let exited = self
            .window
            .as_mut()
            .is_some_and(|w| matches!(w.process.try_wait(), Ok(Some(_))));
        if !exited {
            return false;
        }
        if let Some(w) = self.window.take() {
            while let Ok(Some(c)) = w.transport.next() {
                self.service.command(c);
            }
        }
        self.service.clear_retired_previous();
        // A new window has no previous snapshot. Reset one-shot actions while
        // preserving monotonic `*_seq` counters so deep-links never collide.
        self.service.state.front = 0;
        self.service.state.minute = 0;
        self.service.state.open_page = None;
        self.service.state.open_file = None;
        self.service.state.focus_watch_rule = None;
        self.service.state.suspended = 0;
        self.service.state.quit = 0;
        true
    }

    fn show(&mut self, minute: bool) {
        if self.reap_exited_window() {
            self.front_pending = None;
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = None;
        }
        if self.service.quit_when_closed {
            return;
        }
        if self.window.is_some() && self.service.state.suspended != 0 {
            // The current window has acknowledged a detach and is exiting.
            // Remember the action for its replacement, not the dying child.
            self.front_pending = Some(minute);
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = None;
            return;
        }
        if self.window.is_none() {
            match Window::launch(&[]) {
                Ok(w) => self.window = Some(w),
                Err(e) => {
                    let lang = load_saved_language();
                    self.service.state.warn = Some(if lang.is_en() {
                        format!("Could not open workbench: {e}")
                    } else {
                        format!("工作台未打开。{e}")
                    });
                    return;
                }
            }
        }
        if minute {
            self.service.state.minute += 1;
        }
        self.service.state.front += 1;
    }

    fn show_page(&mut self, page: Option<&str>, minute: bool) {
        if self.reap_exited_window() {
            self.front_pending = None;
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = None;
        }
        if self.service.quit_when_closed {
            return;
        }
        if self.window.is_some() && self.service.state.suspended != 0 {
            self.front_pending = Some(minute);
            self.pending_page = page.map(str::to_owned);
            self.pending_watch_rule = None;
            self.pending_open_file = None;
            return;
        }
        self.show(minute);
        if self.window.is_some() {
            if let Some(p) = page {
                self.service.state.open_page = Some(p.to_owned());
                self.service.state.open_page_seq += 1;
            }
        }
    }

    fn show_watch_rule(&mut self, rule_json: serde_json::Value) {
        if self.reap_exited_window() {
            self.front_pending = None;
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = None;
        }
        if self.service.quit_when_closed {
            return;
        }
        if self.window.is_some() && self.service.state.suspended != 0 {
            self.front_pending = Some(false);
            self.pending_page = None;
            self.pending_watch_rule = Some(rule_json);
            self.pending_open_file = None;
            return;
        }
        self.show(false);
        if self.window.is_some() {
            self.service.state.focus_watch_rule = Some(rule_json);
            self.service.state.focus_watch_seq += 1;
        }
    }

    fn open_file(&mut self, path: String) {
        if self.reap_exited_window() {
            self.front_pending = None;
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = None;
        }
        if self.service.quit_when_closed {
            return;
        }
        if self.window.is_some() && self.service.state.suspended != 0 {
            self.front_pending = Some(false);
            self.pending_page = None;
            self.pending_watch_rule = None;
            self.pending_open_file = Some(path);
            return;
        }
        self.show(false);
        if self.window.is_some() {
            self.service.state.open_file = Some(path);
            self.service.state.open_file_seq += 1;
        }
    }

    fn execute_action(&mut self, tag: isize, mtm: MainThreadMarker) -> (bool, bool) {
        match tag {
            ACTION_WORKBENCH => {
                self.show(false);
                (false, true)
            }
            ACTION_LAST_MINUTE => {
                self.show(true);
                (false, true)
            }
            ACTION_OPEN_TOPOLOGY => {
                self.show_page(Some("topology"), false);
                (false, true)
            }
            ACTION_OPEN_DIAGNOSTICS => {
                self.show_page(Some("diagnostics"), false);
                (false, true)
            }
            ACTION_START_MONITOR => {
                self.service.start_default();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_MARK => {
                self.service.mark();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_STOP_OR_SAVE => {
                self.service.stop(false);
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_QUIT => {
                self.request_quit();
                if self.ready_to_quit {
                    (true, true)
                } else {
                    self.update_menu(mtm);
                    (false, true)
                }
            }
            ACTION_CYCLE_STYLE => {
                let next = next_style(self.service.style);
                self.service.set_style_from_menu(next);
                self.sync_quick_menu();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_CYCLE_INTERFACE => {
                self.service.cycle_interface();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_CLEAR_ALERTS => {
                self.service.clear_alerts();
                self.sync_quick_menu();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_RESET_PEAK => {
                self.service.reset_peak();
                self.sync_quick_menu();
                self.update_menu(mtm);
                (false, false)
            }
            ACTION_TOGGLE_POPOVER_PIN => {
                if let Some(w) = self.widgets.as_ref() {
                    let next = !w.popover.is_pinned();
                    w.popover.set_pinned(next);
                }
                (false, false)
            }
            ACTION_COPY_SUMMARY => {
                let summary = self.service.format_copy_summary();
                if copy_text_to_clipboard(&summary) {
                    if let Some(w) = self.widgets.as_ref() {
                        w.popover.flash_copied();
                    }
                }
                (false, false)
            }
            tag if (ACTION_FOCUS_WATCH_BASE..ACTION_FOCUS_WATCH_BASE + 16).contains(&tag) => {
                let idx = (tag - ACTION_FOCUS_WATCH_BASE) as usize;
                if let Some(rule_json) = self.service.watch_rule_json_at(idx) {
                    self.show_watch_rule(rule_json);
                    (false, true)
                } else {
                    (false, false)
                }
            }
            tag if (ACTION_UNPIN_WATCH_BASE..ACTION_UNPIN_WATCH_BASE + 16).contains(&tag) => {
                let idx = (tag - ACTION_UNPIN_WATCH_BASE) as usize;
                self.service.unpin_watch_at(idx);
                self.update_menu(mtm);
                (false, false)
            }
            tag if (ACTION_PIN_TOPO_APP_BASE..ACTION_PIN_TOPO_APP_BASE + 8).contains(&tag) => {
                let idx = (tag - ACTION_PIN_TOPO_APP_BASE) as usize;
                let app_name = self
                    .widgets
                    .as_ref()
                    .and_then(|w| w.popover.topo_app_raw_name(idx))
                    .or_else(|| {
                        self.service
                            .telemetry_snapshot()
                            .top_apps
                            .get(idx)
                            .map(|a| a.name.clone())
                    });
                if let Some(name) = app_name {
                    let _ = self.service.pin_topo_app(&name);
                    self.update_menu(mtm);
                }
                (false, false)
            }
            tag if (ACTION_PIN_TOPO_PEER_BASE..ACTION_PIN_TOPO_PEER_BASE + 8).contains(&tag) => {
                let idx = (tag - ACTION_PIN_TOPO_PEER_BASE) as usize;
                let peer = self
                    .widgets
                    .as_ref()
                    .and_then(|w| w.popover.topo_peer_labels(idx))
                    .or_else(|| {
                        self.service
                            .telemetry_snapshot()
                            .top_peers
                            .get(idx)
                            .map(|p| (p.label.clone(), p.display_label.clone()))
                    });
                if let Some((raw_label, display_label)) = peer {
                    let _ = self.service.pin_topo_peer(&raw_label, &display_label);
                    self.update_menu(mtm);
                }
                (false, false)
            }
            _ => (false, false),
        }
    }

    fn sync_quick_menu(&self) {
        if let Some(w) = self.widgets.as_ref() {
            sync_quick_menu_controls(w, &self.service, load_saved_language());
        }
    }

    fn tick(&mut self, mtm: MainThreadMarker) -> bool {
        // A status action can race with an already-closed child, before the next tick.
        if let Some(w) = &mut self.window {
            while let Ok(Some(c)) = w.transport.next() {
                self.service.command(c)
            }
        }
        if self.reap_exited_window() && !self.service.quit_when_closed {
            let pending_open_file = self.pending_open_file.take();
            let pending_watch = self.pending_watch_rule.take();
            let pending_page = self.pending_page.take();
            if let Some(path) = pending_open_file {
                self.front_pending = None;
                self.open_file(path);
            } else if let Some(rule) = pending_watch {
                self.front_pending = None;
                self.show_watch_rule(rule);
            } else if let Some(minute) = self.front_pending.take() {
                self.show_page(pending_page.as_deref(), minute);
            } else if let Some(page) = pending_page {
                self.show_page(Some(&page), false);
            }
        }
        if REOPEN_REQUESTED.swap(false, Ordering::AcqRel) {
            self.show(false);
            wake_recorder();
        }
        self.service.tick();
        if self.ready_to_quit {
            return true;
        }
        #[cfg(feature = "qa-resident")]
        if let Some(mut exercise) = self.exercise.take() {
            if let Err(error) = exercise.tick(self) {
                eprintln!("MENU_CHECK_FAILED {error}");
                self.ready_to_quit = true;
                return true;
            }
            self.exercise = Some(exercise);
        }
        if let Some(w) = &mut self.window {
            send_changed(&mut w.last, &mut self.service.state, |s| {
                w.transport.send(s)
            });
        }
        if self.window.is_none() {
            self.service.clear_retired_previous();
            if self.service.quit_when_closed {
                if !self.service.busy() && self.service.state.save_error.is_none() {
                    self.ready_to_quit = true;
                    return true;
                }
            } else if !self.service.show_menu_bar && !self.service.busy() {
                self.ready_to_quit = true;
                return true;
            }
        }
        self.update_menu(mtm);
        false
    }

    fn update_menu(&mut self, mtm: MainThreadMarker) {
        let Some(w) = self.widgets.as_mut() else {
            return;
        };
        let r = &self.service;
        let s = &r.state;

        let mut visibility_dirty = false;
        if w.last_visible != Some(r.show_menu_bar) {
            visibility_dirty = true;
            w.item.setVisible(r.show_menu_bar);
            if !r.show_menu_bar && w.popover.is_shown() {
                w.popover.popover_handle().close();
                w.popover.on_closed();
                self.popover_closed_at = Some(Instant::now());
            }
            w.last_visible = Some(r.show_menu_bar);
        }
        if !r.show_menu_bar {
            return;
        }

        let active_style = if r.speed {
            r.style
        } else {
            MenuBarStyle::IconOnly
        };
        let [down, up, other] = if s.phase == Phase::Live {
            r.samples.back().copied().unwrap_or_default()
        } else {
            [0; 3]
        };
        let total = down.saturating_add(up).saturating_add(other);

        let render_key = match active_style {
            MenuBarStyle::IconOnly => StatusRenderKey::IconOnly { phase: s.phase },
            MenuBarStyle::TotalRate => StatusRenderKey::TotalRate {
                phase: s.phase,
                text: speed(total),
            },
            MenuBarStyle::DualRate => {
                let (top, bottom, undirected) = dual_rate_rows(down, up, other);
                StatusRenderKey::DualRate {
                    phase: s.phase,
                    top,
                    bottom,
                    undirected,
                }
            }
        };

        let lang = load_saved_language();
        let lang_dirty = w.last_lang != lang;
        if lang_dirty {
            w.last_lang = lang;
        }
        let mut length_dirty = false;
        let mut render_dirty = false;

        if let Some(button) = w.item.button(mtm) {
            let target_length = status_bar_target_length(active_style);
            if w.last_style_length
                .is_none_or(|prev| (prev - target_length).abs() > 0.5)
            {
                length_dirty = true;
                w.item.setLength(target_length);
                w.last_style_length = Some(target_length);
            }

            let tooltip = status_tooltip(lang, s.phase, &s.interface);
            if w.last_tooltip.as_deref() != Some(tooltip.as_str()) {
                button.setToolTip(Some(&NSString::from_str(&tooltip)));
                w.last_tooltip = Some(tooltip.clone());
            }

            if w.last_render_key.as_ref() != Some(&render_key) {
                render_dirty = true;
                let image = match &render_key {
                    StatusRenderKey::IconOnly { phase } => {
                        configured_phase_symbol(*phase, &tooltip, 13.5)
                    }
                    StatusRenderKey::TotalRate { phase, text } => {
                        render_total_rate_image(*phase, &tooltip, text)
                    }
                    StatusRenderKey::DualRate {
                        phase,
                        top,
                        bottom,
                        undirected,
                    } => render_dual_rate_image(*phase, &tooltip, top, bottom, *undirected),
                };
                if let Some(image) = image {
                    button.setImage(Some(&image));
                    button.setImagePosition(NSCellImagePosition::ImageOnly);
                    button.setTitle(&NSString::from_str(""));
                } else {
                    button.setImage(None);
                    button.setImagePosition(NSCellImagePosition::NoImage);
                    button.setTitle(&NSString::from_str(if r.busy() {
                        crate::i18n::t(lang, "● Pakt", "● PA")
                    } else {
                        crate::i18n::t(lang, "Pakt", "PA")
                    }));
                }
                w.last_render_key = Some(render_key);
            }
        }

        let dirty = visibility_dirty || length_dirty || render_dirty || lang_dirty;
        let popover_shown = w.popover.is_shown();
        if !popover_shown && !self.menu_open && !dirty {
            return;
        }
        if self.menu_open || dirty {
            sync_quick_menu_controls(w, r, lang);
        }
        if popover_shown {
            let model = DashboardModel::from_recorder(r);
            w.popover.update(model);
        }
    }
}

define_class!(
    // SAFETY: all state is main-thread confined to one AppKit application.
    #[unsafe(super=NSObject)]
    #[thread_kind=MainThreadOnly]
    // AppKit's object storage accepts pointer alignment. Session clocks use
    // i128, so keeping Shell inline can make objc2 reject the class at startup.
    #[ivars=RefCell<Box<Shell>>]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl NSApplicationDelegate for Delegate {
        #[unsafe(method(application:openFiles:))]
        fn open_files(&self, app: &NSApplication, filenames: &NSArray<NSString>) {
            let path = pick_open_file(filenames.iter().map(|s| s.to_string()));
            if let Some(path) = path {
                if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                    shell.open_file(path);
                }
                wake_recorder();
            }
            app.replyToOpenOrPrint(NSApplicationDelegateReply::Success);
        }
        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn reopen(&self, _app: &NSApplication, _visible: bool) -> bool {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.show(false);
            }
            wake_recorder();
            true
        }
        #[unsafe(method(applicationShouldTerminate:))]
        fn should_terminate(&self, _app: &NSApplication) -> NSApplicationTerminateReply {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                if shell.ready_to_quit {
                    return NSApplicationTerminateReply::TerminateNow;
                }
                shell.request_quit();
                if shell.ready_to_quit {
                    return NSApplicationTerminateReply::TerminateNow;
                }
            }
            wake_recorder();
            NSApplicationTerminateReply::TerminateCancel
        }
        #[unsafe(method(applicationWillTerminate:))]
        fn will_terminate(&self, _notification: &NSNotification) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.cleanup_for_termination();
            }
        }
    }

    unsafe impl NSMenuDelegate for Delegate {
        #[unsafe(method(menuWillOpen:))]
        fn will_open(&self, _sender: &NSMenu) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.menu_open = true;
                shell.sync_quick_menu();
            }
        }
        #[unsafe(method(menuDidClose:))]
        fn did_close(&self, _sender: &NSMenu) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.menu_open = false;
            }
        }
    }

    unsafe impl NSPopoverDelegate for Delegate {
        #[unsafe(method(popoverWillShow:))]
        fn popover_will_show(&self, _notification: &NSNotification) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.popover_closed_at = None;
                let model = DashboardModel::from_recorder(&shell.service);
                if let Some(w) = shell.widgets.as_mut() {
                    w.popover.update(model);
                }
            }
        }
        #[unsafe(method(popoverDidClose:))]
        fn popover_did_close(&self, _notification: &NSNotification) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                shell.popover_closed_at = Some(Instant::now());
                if let Some(w) = shell.widgets.as_ref() {
                    w.popover.on_closed();
                }
            }
        }
    }

    impl Delegate {
        #[unsafe(method(updateRecorder:))]
        fn tick(&self, _sender: Option<&NSTimer>) {
            WAKE_PENDING.store(false, Ordering::Release);
            let quit = self
                .ivars()
                .try_borrow_mut()
                .is_ok_and(|mut s| s.tick(self.mtm()));
            if quit {
                NSApplication::sharedApplication(self.mtm()).terminate(None);
            }
        }

        #[unsafe(method(togglePopover:))]
        fn toggle_popover(&self, _sender: Option<&AnyObject>) {
            let mtm = self.mtm();
            let current_event = NSApplication::sharedApplication(mtm).currentEvent();
            // Never hijack macOS Command+Drag or Thaw synthetic Command+Drag relocation.
            if current_event
                .as_ref()
                .is_some_and(|e| e.modifierFlags().contains(NSEventModifierFlags::Command))
            {
                return;
            }
            let event_type = current_event.map(|e| e.r#type());
            let is_right_click = matches!(
                event_type,
                Some(NSEventType::RightMouseUp | NSEventType::RightMouseDown)
            );

            if is_right_click {
                let handles = if let Ok(shell) = self.ivars().try_borrow() {
                    shell.sync_quick_menu();
                    shell.widgets.as_ref().map(|w| {
                        (
                            w.item.clone(),
                            w.popover.popover_handle(),
                            w.quick_menu.clone(),
                        )
                    })
                } else {
                    None
                };
                if let Some((item, popover, quick_menu)) = handles {
                    if popover.isShown() {
                        popover.close();
                    }
                    let shown_at_button = item.button(mtm).is_some_and(|button| {
                        if let Some(bounds) = popover::on_screen_button_bounds(mtm, &button) {
                            let y = if button.isFlipped() {
                                bounds.size.height + 4.0
                            } else {
                                -4.0
                            };
                            let view: &NSView = &button;
                            quick_menu.popUpMenuPositioningItem_atLocation_inView(
                                None,
                                NSPoint::new(0.0, y),
                                Some(view),
                            );
                            true
                        } else {
                            false
                        }
                    });
                    if !shown_at_button {
                        quick_menu.popUpMenuPositioningItem_atLocation_inView(
                            None,
                            NSEvent::mouseLocation(),
                            None,
                        );
                    }
                }
                return;
            }

            let action = if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                let is_shown = shell
                    .widgets
                    .as_ref()
                    .is_some_and(|w| w.popover.is_shown());
                if !is_shown
                    && shell
                        .popover_closed_at
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
                {
                    shell.popover_closed_at = None;
                    return;
                }
                if is_shown {
                    shell.widgets.as_ref().map(|w| {
                        (
                            w.item.clone(),
                            w.popover.anchor_handle(),
                            w.quick_menu.clone(),
                            false,
                        )
                    })
                } else {
                    shell.popover_closed_at = None;
                    let model = DashboardModel::from_recorder(&shell.service);
                    shell.sync_quick_menu();
                    shell.widgets.as_mut().map(|w| {
                        w.popover.update(model);
                        (
                            w.item.clone(),
                            w.popover.anchor_handle(),
                            w.quick_menu.clone(),
                            true,
                        )
                    })
                }
            } else {
                None
            };

            if let Some((item, anchor, quick_menu, should_show)) = action {
                if should_show {
                    let button = item.button(mtm);
                    if !anchor.show(mtm, button.as_deref()) {
                        let shown_at_button = button.as_deref().is_some_and(|button| {
                            if let Some(bounds) = popover::on_screen_button_bounds(mtm, button) {
                                let y = if button.isFlipped() {
                                    bounds.size.height + 4.0
                                } else {
                                    -4.0
                                };
                                let view: &NSView = button;
                                quick_menu.popUpMenuPositioningItem_atLocation_inView(
                                    None,
                                    NSPoint::new(0.0, y),
                                    Some(view),
                                );
                                true
                            } else {
                                false
                            }
                        });
                        if !shown_at_button {
                            quick_menu.popUpMenuPositioningItem_atLocation_inView(
                                None,
                                NSEvent::mouseLocation(),
                                None,
                            );
                        }
                    }
                } else {
                    anchor.close();
                }
            }
        }

        #[unsafe(method(performMenuCommand:))]
        fn perform(&self, item: &NSMenuItem) {
            self.dispatch_action(item.tag());
        }

        #[unsafe(method(performDashboardAction:))]
        fn perform_dashboard_action(&self, tag: isize) {
            self.dispatch_action(tag);
        }

        #[unsafe(method(syncPopoverLayout))]
        fn sync_popover_layout(&self) {
            if let Ok(mut shell) = self.ivars().try_borrow_mut() {
                if let Some(w) = shell.widgets.as_mut() {
                    w.popover.sync_size();
                }
            }
        }
    }
);

impl Delegate {
    fn dispatch_action(&self, tag: isize) {
        let mtm = self.mtm();
        let outcome = if let Ok(mut shell) = self.ivars().try_borrow_mut() {
            let (terminate, close_popover) = shell.execute_action(tag, mtm);
            let should_close = close_popover
                && (tag == ACTION_QUIT
                    || !shell.widgets.as_ref().is_some_and(|w| w.popover.is_pinned()));
            let anchor = if should_close {
                shell
                    .widgets
                    .as_ref()
                    .filter(|w| w.popover.is_shown())
                    .map(|w| w.popover.anchor_handle())
            } else {
                None
            };
            Some((terminate, anchor))
        } else {
            None
        };

        if let Some((terminate, anchor)) = outcome {
            if let Some(anchor) = anchor {
                anchor.close();
            }
            if terminate {
                NSApplication::sharedApplication(mtm).terminate(None);
                return;
            }
        }
        wake_recorder();
    }
}

pub(super) fn run(args: Vec<OsString>) -> io::Result<()> {
    let mtm =
        MainThreadMarker::new().ok_or_else(|| io::Error::other("菜单栏必须在主线程启动"))?;
    let _instance_guard = if should_enforce_single_instance() {
        match SingleInstanceGuard::acquire_for_current_app() {
            Ok(SingleInstanceOutcome::Primary(guard)) => Some(guard),
            Ok(SingleInstanceOutcome::SignaledExisting { .. }) => return Ok(()),
            Err(_) => None,
        }
    } else {
        None
    };
    let process_info = NSProcessInfo::processInfo();
    process_info.disableAutomaticTermination(&NSString::from_str("Menu bar network monitor"));
    process_info.disableSuddenTermination();
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let delegate: Retained<Delegate> = unsafe {
        let this = Delegate::alloc(mtm).set_ivars(RefCell::new(Box::new(Shell::default())));
        msg_send![super(this), init]
    };
    let initial_lang = load_saved_language();
    let (initial_visible, initial_style) = load_saved_menu_bar_preferences();
    let initial_length = status_bar_target_length(initial_style);
    let bar = NSStatusBar::systemStatusBar();
    let item = bar.statusItemWithLength(initial_length);
    item.setBehavior(NSStatusItemBehavior::empty());
    item.setAutosaveName(Some(&NSString::from_str("Item-0")));
    item.setVisible(initial_visible);
    let Some(button) = item.button(mtm) else {
        bar.removeStatusItem(&item);
        return Err(io::Error::other(crate::i18n::t(
            initial_lang,
            "Menu bar icon unavailable",
            "菜单栏图标不可用",
        )));
    };
    button.sendActionOn(NSEventMask::LeftMouseUp | NSEventMask::RightMouseUp);
    // SAFETY: delegate remains retained for the duration of run().
    unsafe {
        button.setTarget(Some(&delegate));
        button.setAction(Some(sel!(togglePopover:)));
    }

    let quick_menu = NSMenu::new(mtm);
    quick_menu.setAutoenablesItems(false);
    let add = |title: &str, tag: isize| {
        let entry = NSMenuItem::new(mtm);
        entry.setTitle(&NSString::from_str(title));
        entry.setTag(tag);
        // SAFETY: delegate remains retained for the duration of run().
        unsafe {
            entry.setTarget(Some(&delegate));
            entry.setAction(Some(sel!(performMenuCommand:)));
        }
        entry.setEnabled(true);
        quick_menu.addItem(&entry);
        entry
    };
    let quick_open = add(
        crate::i18n::t(initial_lang, "Open Workbench", "打开工作台"),
        ACTION_WORKBENCH,
    );
    let quick_start = add(
        crate::i18n::t(initial_lang, "Start Capture", "开始监控"),
        ACTION_START_MONITOR,
    );
    let quick_mark = add(
        crate::i18n::t(initial_lang, "Add Bookmark", "标记此刻"),
        ACTION_MARK,
    );
    quick_mark.setHidden(true);
    quick_mark.setEnabled(false);
    let quick_stop = add(
        crate::i18n::t(initial_lang, "Stop Capture", "停止监控"),
        ACTION_STOP_OR_SAVE,
    );
    quick_stop.setHidden(true);
    quick_stop.setEnabled(false);
    quick_menu.addItem(&NSMenuItem::separatorItem(mtm));
    let quick_copy = add(
        crate::i18n::t(initial_lang, "Copy Capture Summary", "复制监控摘要"),
        ACTION_COPY_SUMMARY,
    );
    let quick_clear_alerts = add(
        crate::i18n::t(initial_lang, "Clear Alerts", "清除报警提示"),
        ACTION_CLEAR_ALERTS,
    );
    quick_clear_alerts.setEnabled(false);
    let quick_reset_peak = add(
        crate::i18n::t(initial_lang, "Reset Peak", "重置 60 秒峰值"),
        ACTION_RESET_PEAK,
    );
    quick_reset_peak.setEnabled(false);
    quick_menu.addItem(&NSMenuItem::separatorItem(mtm));
    let initial_style_title = if initial_lang.is_en() {
        format!(
            "Menu Bar Style (Current: {})",
            style_label(initial_lang, initial_style)
        )
    } else {
        format!(
            "切换状态栏样式（当前：{}）",
            style_label(initial_lang, initial_style)
        )
    };
    let quick_style = add(&initial_style_title, ACTION_CYCLE_STYLE);
    quick_menu.addItem(&NSMenuItem::separatorItem(mtm));
    let quick_quit = add(
        crate::i18n::t(initial_lang, "Quit Pakt", "退出协议分析器"),
        ACTION_QUIT,
    );
    quick_menu.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));

    let popover = PopoverHost::new(mtm, ProtocolObject::from_ref(&*delegate));

    {
        let mut shell = delegate.ivars().borrow_mut();
        shell.service.wake = Some(Arc::new(wake_recorder));
        shell.service.set_style(initial_style);
        shell.service.show_menu_bar = initial_visible;
        shell.widgets = Some(Controls {
            item,
            popover,
            quick_menu: quick_menu.clone(),
            quick_open,
            quick_start,
            quick_mark,
            quick_stop,
            quick_copy,
            quick_clear_alerts,
            quick_reset_peak,
            quick_style,
            quick_quit,
            last_visible: Some(initial_visible),
            last_style_length: Some(initial_length),
            last_tooltip: None,
            last_render_key: None,
            last_lang: initial_lang,
        });
        #[cfg(feature = "qa-resident")]
        {
            shell.exercise = rehearsal::Exercise::start(&mut shell.service)?;
        }
        shell.window = Some(Window::launch(&args)?);
        wake_recorder();
        shell.update_menu(mtm);
    }
    app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    let timer = unsafe {
        let t = NSTimer::timerWithTimeInterval_target_selector_userInfo_repeats(
            0.5,
            &delegate,
            sel!(updateRecorder:),
            None,
            true,
        );
        t.setTolerance(0.15);
        NSRunLoop::mainRunLoop().addTimer_forMode(&t, NSRunLoopCommonModes);
        t
    };
    delegate.ivars().borrow_mut().timer = Some(timer);
    app.run();
    if let Ok(mut shell) = delegate.ivars().try_borrow_mut() {
        shell.cleanup_for_termination();
    }
    app.setDelegate(None);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_rate_formats_all_units_without_overflowing_status_width() {
        assert_eq!(compact_rate(0), "0 B");
        assert_eq!(compact_rate(6), "6 B");
        assert_eq!(compact_rate(999), "999 B");
        assert_eq!(compact_rate(1_000), "1 KB");
        assert_eq!(compact_rate(12_000), "12 KB");
        assert_eq!(compact_rate(999_499), "999 KB");
        assert_eq!(compact_rate(999_500), "1.0 MB");
        assert_eq!(compact_rate(1_200_000), "1.2 MB");
        assert_eq!(compact_rate(12_400_000), "12 MB");
        assert_eq!(compact_rate(128_000_000), "128 MB");
        assert_eq!(compact_rate(2_100_000_000), "2.1 GB");
        assert_eq!(compact_rate(120_000_000_000), "120 GB");
    }

    #[test]
    fn dual_rate_rows_and_constant_widths_stay_stable() {
        // Upload on top, Download on bottom.
        assert_eq!(
            dual_rate_rows(1_200_000, 12_000, 0),
            ("12 KB".to_owned(), "1.2 MB".to_owned(), false)
        );
        assert_eq!(
            dual_rate_rows(0, 0, 0),
            ("0 B".to_owned(), "0 B".to_owned(), false)
        );
        assert_eq!(
            dual_rate_rows(0, 0, 2_500_000),
            ("2.5 MB".to_owned(), "—".to_owned(), true)
        );

        assert_eq!(status_bar_target_length(MenuBarStyle::IconOnly), 28.0);
        assert_eq!(status_bar_target_length(MenuBarStyle::TotalRate), 86.0);
        assert_eq!(status_bar_target_length(MenuBarStyle::DualRate), 66.0);

        assert_eq!(next_style(MenuBarStyle::TotalRate), MenuBarStyle::DualRate);
        assert_eq!(next_style(MenuBarStyle::DualRate), MenuBarStyle::IconOnly);
        assert_eq!(next_style(MenuBarStyle::IconOnly), MenuBarStyle::TotalRate);
    }

    #[test]
    fn single_instance_guard_blocks_duplicate_and_releases_on_drop() {
        assert_eq!(
            sanitize_bundle_id("local.protocolanalyzer.desktop"),
            "local.protocolanalyzer.desktop"
        );
        assert_eq!(sanitize_bundle_id("../bad/id with spaces"), "bad_id_with_spaces");
        assert_eq!(sanitize_bundle_id("..."), "local.protocolanalyzer.desktop");

        let path = std::env::temp_dir().join(format!(
            "pa-single-instance-test-{}-{}.lock",
            std::process::id(),
            super::super::now_ns()
        ));
        let first = SingleInstanceGuard::try_acquire_at(&path, false).expect("first acquire");
        let guard = match first {
            SingleInstanceOutcome::Primary(g) => g,
            SingleInstanceOutcome::SignaledExisting { .. } => panic!("expected primary lock"),
        };

        let second = SingleInstanceGuard::try_acquire_at(&path, false).expect("second acquire");
        match second {
            SingleInstanceOutcome::SignaledExisting { pid } => {
                assert_eq!(pid, Some(std::process::id() as i32));
            }
            SingleInstanceOutcome::Primary(_) => panic!("expected duplicate lock to fail"),
        }

        drop(guard);

        let third = SingleInstanceGuard::try_acquire_at(&path, false).expect("third acquire");
        assert!(matches!(third, SingleInstanceOutcome::Primary(_)));
        drop(third);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn saved_menu_bar_preferences_parse_with_graceful_fallbacks() {
        assert_eq!(
            parse_saved_menu_bar_preferences(b""),
            (true, MenuBarStyle::TotalRate)
        );
        assert_eq!(
            parse_saved_menu_bar_preferences(b"{not valid json"),
            (true, MenuBarStyle::TotalRate)
        );
        assert_eq!(
            parse_saved_menu_bar_preferences(br#"{"show_speed":false}"#),
            (true, MenuBarStyle::IconOnly)
        );
        assert_eq!(
            parse_saved_menu_bar_preferences(br#"{"show_speed":true}"#),
            (true, MenuBarStyle::TotalRate)
        );
        assert_eq!(
            parse_saved_menu_bar_preferences(
                br#"{"show_menu_bar":false,"menu_bar_style":"dual_rate","bytes":true}"#
            ),
            (false, MenuBarStyle::DualRate)
        );
        assert_eq!(
            parse_saved_menu_bar_preferences(
                br#"{"show_menu_bar":true,"menu_bar_style":"icon_only","show_speed":false}"#
            ),
            (true, MenuBarStyle::IconOnly)
        );
        assert_eq!(parse_saved_language(b""), crate::i18n::Language::En);
        assert_eq!(
            parse_saved_language(br#"{"language":"zh-cn"}"#),
            crate::i18n::Language::ZhCn
        );
        assert_eq!(
            parse_saved_language(br#"{"language":"en"}"#),
            crate::i18n::Language::En
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::En, Phase::Live, "en0"),
            "Pakt · Live Capture (en0)"
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::En, Phase::Idle, ""),
            "Pakt · Standby"
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::ZhCn, Phase::Idle, ""),
            "Pakt · 监控待机"
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::ZhCn, Phase::Live, "en0"),
            "Pakt · 正在监控 en0"
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::ZhCn, Phase::Request, ""),
            "Pakt · 等待系统授权"
        );
        assert_eq!(
            status_tooltip(crate::i18n::Language::ZhCn, Phase::Stopping, ""),
            "Pakt · 正在停止监控"
        );
    }

    #[test]
    fn force_quit_and_cleanup_for_termination_reap_child_processes_without_zombies() {
        use std::{os::unix::net::UnixStream, process::Command as ProcessCommand};

        let spawn_window = || {
            let (parent_sock, _viewer_sock) = UnixStream::pair().unwrap();
            let transport = transport::Parent::new(parent_sock, || {}).unwrap();
            let process = ProcessCommand::new("/bin/sleep").arg("30").spawn().unwrap();
            let pid = process.id() as libc::pid_t;
            (
                Window {
                    transport,
                    process,
                    last: None,
                },
                pid,
            )
        };

        let mut shell = Shell::default();
        let (win1, pid1) = spawn_window();
        shell.window = Some(win1);
        shell.force_quit();
        assert!(shell.window.is_none());
        assert!(shell.ready_to_quit);
        // Once wait() reaped the child, kill(pid, 0) must return -1 with ESRCH (not a zombie).
        assert_eq!(unsafe { libc::kill(pid1, 0) }, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "force_quit child must be reaped, not left as a zombie"
        );

        let (win2, pid2) = spawn_window();
        shell.window = Some(win2);
        shell.cleanup_for_termination();
        assert!(shell.window.is_none());
        assert_eq!(unsafe { libc::kill(pid2, 0) }, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH),
            "cleanup_for_termination child must be reaped, not left as a zombie"
        );
    }

    #[test]
    fn reap_exited_window_clears_one_shot_state_and_preserves_monotonic_seqs() {
        use std::{os::unix::net::UnixStream, process::Command as ProcessCommand};

        let (parent_sock, _viewer_sock) = UnixStream::pair().unwrap();
        let transport = transport::Parent::new(parent_sock, || {}).unwrap();
        let process = ProcessCommand::new("/usr/bin/true").spawn().unwrap();

        let mut shell = Shell::default();
        shell.window = Some(Window {
            transport,
            process,
            last: None,
        });
        shell.service.state.front = 3;
        shell.service.state.minute = 2;
        shell.service.state.suspended = 99;
        shell.service.state.quit = 1;
        shell.service.state.open_page = Some("topology".into());
        shell.service.state.open_page_seq = 5;
        shell.service.state.open_file = Some("/tmp/demo.pcapng".into());
        shell.service.state.open_file_seq = 9;
        shell.service.state.focus_watch_rule = Some(serde_json::json!({"name": "Safari"}));
        shell.service.state.focus_watch_seq = 7;
        shell.service.state.unpin_watch_seq = 4;

        // Wait briefly for `/usr/bin/true` to finish before reaping.
        let mut reaped = false;
        for _ in 0..50 {
            if shell.reap_exited_window() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(reaped, "exited child should be reaped");
        assert!(shell.window.is_none());
        assert_eq!(shell.service.state.front, 0);
        assert_eq!(shell.service.state.minute, 0);
        assert_eq!(shell.service.state.suspended, 0);
        assert_eq!(shell.service.state.quit, 0);
        assert!(shell.service.state.open_page.is_none());
        assert!(shell.service.state.open_file.is_none());
        assert!(shell.service.state.focus_watch_rule.is_none());
        // Monotonic sequence counters are preserved across window reaps.
        assert_eq!(shell.service.state.open_page_seq, 5);
        assert_eq!(shell.service.state.open_file_seq, 9);
        assert_eq!(shell.service.state.focus_watch_seq, 7);
        assert_eq!(shell.service.state.unpin_watch_seq, 4);
    }

    #[test]
    fn pick_open_file_and_shell_open_file_handle_running_and_suspended_windows() {
        use std::{os::unix::net::UnixStream, process::Command as ProcessCommand};

        assert_eq!(pick_open_file(Vec::<String>::new()), None);
        assert_eq!(pick_open_file(["   ".into(), "".into()]), None);
        assert_eq!(
            pick_open_file(["/tmp/readme.txt".into(), "/tmp/trace.PCAPNG".into()]),
            Some("/tmp/trace.PCAPNG".into())
        );
        assert_eq!(
            pick_open_file(["/tmp/capture.dmp".into()]),
            Some("/tmp/capture.dmp".into())
        );

        let (parent_sock, _viewer_sock) = UnixStream::pair().unwrap();
        let transport = transport::Parent::new(parent_sock, || {}).unwrap();
        let process = ProcessCommand::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut shell = Shell::default();
        shell.window = Some(Window {
            transport,
            process,
            last: None,
        });

        // Running window receives open_file + monotonic open_file_seq + front bump immediately.
        shell.open_file("/tmp/a.pcapng".into());
        assert_eq!(
            shell.service.state.open_file.as_deref(),
            Some("/tmp/a.pcapng")
        );
        assert_eq!(shell.service.state.open_file_seq, 1);
        assert_eq!(shell.service.state.front, 1);
        assert!(shell.pending_open_file.is_none());

        // Detaching window defers open_file to the replacement window instead of the dying child.
        shell.service.state.suspended = 42;
        shell.open_file("/tmp/b.pcap".into());
        assert_eq!(shell.pending_open_file.as_deref(), Some("/tmp/b.pcap"));
        assert_eq!(shell.service.state.open_file_seq, 1);

        shell.cleanup_for_termination();
    }
}
