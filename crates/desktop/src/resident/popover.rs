//! Native macOS `NSPopover` status-bar monitoring dashboard (`400pt` restrained Apple-native layout).
//! Pure Rust state, layout geometry, Bezier monotonicity, bipartite topology coordinates,
//! watch sparklines, hover isolation, and scrub hit-testing are separated from AppKit drawing so
//! every invariant is unit-tested without a GUI session.
use super::{format_bytes, speed, Delegate};
use super::super::{worker::Recorder, Phase};
use crate::live_telemetry::{
    friendly_process_name, ErrorCounts, MiniAppNode, MiniLink, MiniPeerNode, RecentAlert,
    TelemetrySnapshot, TimelineBin, WatchLiveSample,
};
use objc2::{
    define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    AnyThread, DefinedClass, MainThreadOnly,
};
use objc2_app_kit::{
    NSAppearanceCustomization, NSAppearanceNameDarkAqua, NSAppearanceNameVibrantDark,
    NSApplication, NSAutoresizingMaskOptions, NSBackingStoreType, NSBezierPath, NSColor, NSEvent,
    NSFont, NSFontAttributeName, NSFontWeightBold, NSFontWeightMedium, NSFontWeightRegular,
    NSFontWeightSemibold, NSForegroundColorAttributeName, NSGradient, NSGradientDrawingOptions,
    NSGraphicsContext, NSImage, NSImageSymbolConfiguration, NSImageSymbolScale, NSLineBreakMode,
    NSLineCapStyle, NSLineJoinStyle, NSMutableParagraphStyle, NSParagraphStyleAttributeName,
    NSPopover, NSPopoverBehavior, NSPopoverDelegate, NSResponder, NSScreen, NSStatusBarButton,
    NSStatusWindowLevel, NSStringDrawing, NSTextAlignment, NSTrackingArea, NSTrackingAreaOptions,
    NSView, NSViewController, NSVisualEffectBlendingMode, NSVisualEffectMaterial,
    NSVisualEffectState, NSVisualEffectView, NSWindow, NSWindowCollectionBehavior,
    NSWindowStyleMask,
};
use objc2_foundation::{
    MainThreadMarker, NSAttributedStringKey, NSDictionary, NSObject, NSObjectProtocol, NSPoint,
    NSRect, NSRectEdge, NSSize, NSString,
};
use std::{
    cell::RefCell,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(super) const ACTION_WORKBENCH: isize = 1;
pub(super) const ACTION_LAST_MINUTE: isize = 2;
pub(super) const ACTION_MARK: isize = 3;
pub(super) const ACTION_STOP_OR_SAVE: isize = 4;
pub(super) const ACTION_QUIT: isize = 5;
pub(super) const ACTION_CYCLE_STYLE: isize = 7;
pub(super) const ACTION_OPEN_TOPOLOGY: isize = 8;
pub(super) const ACTION_OPEN_DIAGNOSTICS: isize = 9;
pub(super) const ACTION_START_MONITOR: isize = 10;
pub(super) const ACTION_CYCLE_INTERFACE: isize = 11;
pub(super) const ACTION_CLEAR_ALERTS: isize = 12;
pub(super) const ACTION_RESET_PEAK: isize = 13;
pub(super) const ACTION_TOGGLE_POPOVER_PIN: isize = 14;
pub(super) const ACTION_COPY_SUMMARY: isize = 15;
pub(super) const ACTION_FOCUS_WATCH_BASE: isize = 100; // 100..106
pub(super) const ACTION_UNPIN_WATCH_BASE: isize = 200; // 200..206
pub(super) const ACTION_PIN_TOPO_APP_BASE: isize = 300; // 300..303
pub(super) const ACTION_PIN_TOPO_PEER_BASE: isize = 310; // 310..313

const POPOVER_WIDTH: f64 = 400.0;
const OUTER_MARGIN: f64 = 12.0;
const CARD_GAP: f64 = 8.0;
const CONTENT_WIDTH: f64 = POPOVER_WIDTH - OUTER_MARGIN * 2.0; // 376.0
const HEADER_HEIGHT: f64 = 28.0;
const ACTION_STRIP_HEIGHT: f64 = 32.0;
const ALERT_PILL_HEIGHT: f64 = 22.0;
const TIMELINE_CARD_HEIGHT: f64 = 156.0;
const WATCH_HEADER_HEIGHT: f64 = 24.0;
const WATCH_EMPTY_HEIGHT: f64 = 34.0; // 24 + 34 = 58pt total empty watchlist card
const WATCH_ROW_HEIGHT: f64 = 30.0;
const WATCH_BOTTOM_PAD: f64 = 4.0;
const TOPO_HEADER_HEIGHT: f64 = 28.0;
const TOPO_COLLAPSED_HEIGHT: f64 = 30.0;
const TOPO_ROW_HEIGHT: f64 = 22.0;
const TOPO_ROW_GAP: f64 = 4.0;
const TOPO_EMPTY_HEIGHT: f64 = 46.0; // 28 + 46 = 74pt total when expanded & empty
const HEALTH_BAR_HEIGHT: f64 = 30.0;
const HEALTH_ERR_HEADER_HEIGHT: f64 = 24.0;
const KPI_ERR_HEIGHT: f64 = 28.0;
const ALERT_ROW_HEIGHT: f64 = 20.0;
const PILL_GAP: f64 = 6.0;
const KPI_GAP: f64 = 5.0;
const MAX_TIMELINE_SLOTS: usize = 60;
const MAX_SPARK_SLOTS: usize = 30;
const MAX_STATUS_WATCHES: usize = 6;
const MAX_TOPO_NODES: usize = 3;
const MAX_ALERT_ROWS: usize = 2;
const LOG_BPS_FLOOR: f64 = 256.0;
const LOG_PPS_FLOOR: f64 = 1.0;
const KIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = 1024 * GIB;
const PIB: u64 = 1024 * TIB;
const EIB: u64 = 1024 * PIB;
const MIN_GRID_TICK_LABEL_GAP: f64 = 13.0;
const LOG_BPS_LADDER: [u64; 7] = [
    10 * KIB,
    100 * KIB,
    MIB,
    10 * MIB,
    100 * MIB,
    GIB,
    10 * GIB,
];
const LOG_PPS_LADDER: [u64; 6] = [10, 100, 1_000, 10_000, 100_000, 1_000_000];

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct RectF {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl RectF {
    const fn new(x: f64, y: f64, w: f64, h: f64) -> Self {
        Self { x, y, w, h }
    }

    pub(super) fn contains(&self, px: f64, py: f64) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }

    fn to_ns(self) -> NSRect {
        NSRect::new(NSPoint::new(self.x, self.y), NSSize::new(self.w, self.h))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PillTone {
    Neutral,
    Accent,
    Success,
    Danger,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct QuickAction {
    pub tag: isize,
    pub symbol: &'static str,
    pub label: &'static str,
    pub enabled: bool,
    pub tone: PillTone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AlertBanner {
    pub text: String,
    pub is_error: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TimelinePoint {
    pub down_bps: u64,
    pub up_bps: u64,
    pub other_bps: u64,
    pub pps: u64,
    pub errors: u32,
    pub warnings: u32,
    pub marked: bool,
}

impl TimelinePoint {
    fn from_bin(bin: &TimelineBin) -> Self {
        Self {
            down_bps: bin.down_bps,
            up_bps: bin.up_bps,
            other_bps: bin.other_bps,
            pps: bin.pps,
            errors: bin.errors,
            warnings: bin.warnings,
            marked: bin.marked,
        }
    }

    fn plotted_down(&self) -> u64 {
        if self.down_bps == 0 && self.up_bps == 0 && self.other_bps > 0 {
            self.other_bps
        } else {
            self.down_bps
        }
    }

    fn total_bps(&self) -> u64 {
        self.down_bps
            .saturating_add(self.up_bps)
            .saturating_add(self.other_bps)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProtocolKind {
    Tls,
    Quic,
    Tcp,
    Dns,
    Udp,
    Icmp,
    Other,
}

impl ProtocolKind {
    fn from_tag(tag: &str) -> Self {
        match tag.to_ascii_uppercase().as_str() {
            "TLS" | "HTTPS" | "SSL" => Self::Tls,
            "QUIC" | "HTTP3" | "H3" => Self::Quic,
            "TCP" | "HTTP" | "SSH" => Self::Tcp,
            "DNS" | "MDNS" => Self::Dns,
            "UDP" => Self::Udp,
            "ICMP" | "ICMPV6" => Self::Icmp,
            _ => Self::Other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct WatchRowView {
    pub id: String,
    pub name: String,
    pub color_idx: u8,
    pub down_bps: u64,
    pub up_bps: u64,
    pub other_bps: u64,
    pub pps: u64,
    pub total_bytes: u64,
    pub total_frames: u64,
    pub errors: u64,
    pub sparkline: Vec<u64>,
}

impl WatchRowView {
    fn from_sample(lang: crate::i18n::Language, sample: WatchLiveSample) -> Self {
        let name = if sample.name.trim().is_empty() {
            crate::i18n::t(lang, "Untitled Rule", "未命名规则").to_owned()
        } else {
            sample.name
        };
        Self {
            id: sample.id,
            name,
            color_idx: sample.color_idx,
            down_bps: sample.down_bps,
            up_bps: sample.up_bps,
            other_bps: sample.other_bps,
            pps: sample.pps,
            total_bytes: sample.total_bytes,
            total_frames: sample.total_frames,
            errors: sample.errors,
            sparkline: sample.sparkline,
        }
    }

    fn total_bps(&self) -> u64 {
        self.down_bps
            .saturating_add(self.up_bps)
            .saturating_add(self.other_bps)
    }

    #[cfg(test)]
    pub(super) fn rate_text(&self, is_live: bool) -> String {
        self.rate_text_localized(crate::i18n::Language::ZhCn, is_live)
    }

    pub(super) fn rate_text_localized(&self, lang: crate::i18n::Language, is_live: bool) -> String {
        if is_live {
            if self.up_bps > 0 && self.down_bps > 0 {
                format!(
                    "↑ {} ↓ {}",
                    compact_bytes_short(self.up_bps),
                    compact_bytes_short(self.down_bps)
                )
            } else {
                speed(self.total_bps())
            }
        } else if lang.is_en() {
            format!("{} frames", format_count(self.total_frames))
        } else {
            format!("{} 帧", format_count(self.total_frames))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TopoAppView {
    pub raw_name: String,
    pub name: String,
    pub bytes: u64,
    pub has_error: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TopoPeerView {
    pub raw_label: String,
    pub label: String,
    pub protocol_tag: String,
    pub protocol_kind: ProtocolKind,
    pub bytes: u64,
    pub has_error: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TopoLinkView {
    pub app_idx: usize,
    pub peer_idx: usize,
    pub bytes: u64,
    pub has_error: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AlertFeedRow {
    pub is_error: bool,
    pub summary: String,
    pub app: Option<String>,
    pub endpoint: String,
    pub count: u32,
    pub age_text: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ErrorKpiSummary {
    pub tcp_errors: u64,
    pub tcp_is_danger: bool,
    pub icmp_errors: u64,
    pub icmp_is_danger: bool,
    pub dns_tls_errors: u64,
    pub dns_tls_is_danger: bool,
    pub kernel_dropped: u64,
    pub dropped_is_danger: bool,
}

impl ErrorKpiSummary {
    fn from_counts(counts: &ErrorCounts, severe: &ErrorCounts, kernel_dropped: u64) -> Self {
        Self {
            tcp_errors: counts.tcp_rst.saturating_add(counts.tcp_zero_win),
            tcp_is_danger: severe.tcp_rst > 0 || severe.tcp_zero_win > 0,
            icmp_errors: counts.icmp_err,
            icmp_is_danger: severe.icmp_err > 0,
            dns_tls_errors: counts.dns_err.saturating_add(counts.tls_alert),
            dns_tls_is_danger: severe.dns_err > 0 || severe.tls_alert > 0,
            kernel_dropped,
            dropped_is_danger: kernel_dropped > 0,
        }
    }

    #[cfg(test)]
    pub(super) fn any_nonzero(&self) -> bool {
        self.tcp_errors > 0
            || self.icmp_errors > 0
            || self.dns_tls_errors > 0
            || self.kernel_dropped > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DashboardModel {
    pub lang: crate::i18n::Language,
    pub phase: Phase,
    pub status_title: String,
    pub interface_pill_text: String,
    pub can_cycle_interface: bool,
    pub show_elapsed: bool,
    pub elapsed_text: String,
    pub quit_label: &'static str,
    pub quit_in_progress: bool,
    pub has_error_state: bool,
    pub actions: Vec<QuickAction>,
    pub alert: Option<AlertBanner>,
    pub is_live: bool,
    pub has_pub: bool,
    pub can_open_last_minute: bool,
    // Card 1: Clean overview + dual-metric 60s timeline
    pub down_bps: u64,
    pub up_bps: u64,
    pub other_bps: u64,
    pub total_bps: u64,
    pub down_total: u64,
    pub up_total: u64,
    pub other_total: u64,
    pub current_pps: u64,
    pub active_flows: usize,
    pub timeline: Vec<TimelinePoint>,
    pub chart_peak_bps: u64,
    pub timeline_scale_max: u64,
    pub timeline_pps_scale_max: u64,
    // Card 2: Dedicated Pinned Watchlist
    pub watches: Vec<WatchRowView>,
    // Card 3: Compact collapsible bipartite topology
    pub active_apps: usize,
    pub active_peers: usize,
    pub topo_apps: Vec<TopoAppView>,
    pub topo_peers: Vec<TopoPeerView>,
    pub topo_links: Vec<TopoLinkView>,
    // Card 4: Restrained health bar / diagnostics
    pub frames: u64,
    pub bytes: u64,
    pub error_kpis: ErrorKpiSummary,
    pub has_any_error: bool,
    pub has_any_warning: bool,
    pub warning_count: u64,
    pub warning_has_rst: bool,
    pub warning_has_other: bool,
    pub recent_alerts: Vec<AlertFeedRow>,
}

impl Default for DashboardModel {
    fn default() -> Self {
        Self::from_recorder(&Recorder::default())
    }
}

impl DashboardModel {
    pub(super) fn has_timeline_curve(&self) -> bool {
        !self.timeline.is_empty()
            && (self.is_live
                || self.timeline.iter().any(|b| {
                    b.total_bps() > 0 || b.pps > 0 || b.errors > 0 || b.warnings > 0 || b.marked
                }))
    }

    pub(super) fn should_expand_health(&self) -> bool {
        self.has_any_error
    }

    pub(super) fn compact_warning_label(&self) -> String {
        let n = format_count(self.warning_count.max(1));
        if self.lang.is_en() {
            if self.warning_has_rst && self.warning_has_other {
                format!("Notice · {n} resets/alerts")
            } else if self.warning_has_rst {
                format!("Notice · {n} resets")
            } else {
                format!("Notice · {n} alerts")
            }
        } else if self.warning_has_rst && self.warning_has_other {
            format!("注意 · {n} 次连接重置/提示")
        } else if self.warning_has_rst {
            format!("注意 · {n} 次连接重置")
        } else {
            format!("注意 · {n} 条异常提示")
        }
    }
}

fn current_wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn short_protocol_tag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "IP".to_owned();
    }
    let upper = trimmed.to_ascii_uppercase();
    match upper.as_str() {
        "HTTPS" | "TLS" | "SSL" => "TLS".to_owned(),
        "QUIC" | "HTTP3" | "H3" => "QUIC".to_owned(),
        "ICMPV6" => "ICMP".to_owned(),
        _ => upper.chars().take(4).collect(),
    }
}

fn is_error_alert(alert: &RecentAlert) -> bool {
    alert.severity >= 2
}

#[cfg(test)]
fn format_relative_age(alert_time_ns: u64, now_ns: u64) -> String {
    format_relative_age_localized(crate::i18n::Language::ZhCn, alert_time_ns, now_ns)
}

fn format_relative_age_localized(
    lang: crate::i18n::Language,
    alert_time_ns: u64,
    now_ns: u64,
) -> String {
    if alert_time_ns == 0 || now_ns == 0 {
        return String::new();
    }
    if alert_time_ns > now_ns {
        let ahead_secs = (alert_time_ns - now_ns) / 1_000_000_000;
        return if ahead_secs <= 5 {
            crate::i18n::t(lang, "Just now", "刚刚").to_owned()
        } else {
            String::new()
        };
    }
    let secs = (now_ns - alert_time_ns) / 1_000_000_000;
    if lang.is_en() {
        match secs {
            0..=1 => "Just now".to_owned(),
            2..=59 => format!("{secs}s ago"),
            60..=3599 => format!("{}m ago", secs / 60),
            3600..=86399 => format!("{}h ago", secs / 3600),
            _ => String::new(),
        }
    } else {
        match secs {
            0..=1 => "刚刚".to_owned(),
            2..=59 => format!("{secs}s 前"),
            60..=3599 => format!("{}m 前", secs / 60),
            3600..=86399 => format!("{}h 前", secs / 3600),
            _ => String::new(),
        }
    }
}

#[cfg(test)]
fn build_topo_views(
    apps: &[MiniAppNode],
    peers: &[MiniPeerNode],
    links: &[MiniLink],
) -> (Vec<TopoAppView>, Vec<TopoPeerView>, Vec<TopoLinkView>) {
    build_topo_views_localized(crate::i18n::Language::ZhCn, apps, peers, links)
}

fn build_topo_views_localized(
    lang: crate::i18n::Language,
    apps: &[MiniAppNode],
    peers: &[MiniPeerNode],
    links: &[MiniLink],
) -> (Vec<TopoAppView>, Vec<TopoPeerView>, Vec<TopoLinkView>) {
    let topo_apps: Vec<TopoAppView> = apps
        .iter()
        .take(MAX_TOPO_NODES)
        .enumerate()
        .map(|(i, app)| {
            let link_bytes: u64 = links
                .iter()
                .filter(|l| l.app_idx == i)
                .map(|l| l.bytes)
                .sum();
            let link_err = links.iter().any(|l| l.app_idx == i && l.has_error);
            let friendly = friendly_process_name(&app.name);
            TopoAppView {
                raw_name: app.name.clone(),
                name: if friendly.trim().is_empty() {
                    crate::i18n::t(lang, "Unknown Process", "未知进程").to_owned()
                } else {
                    friendly
                },
                bytes: if app.bytes > 0 { app.bytes } else { link_bytes },
                has_error: app.errors > 0 || link_err,
            }
        })
        .collect();

    let topo_peers: Vec<TopoPeerView> = peers
        .iter()
        .take(MAX_TOPO_NODES)
        .enumerate()
        .map(|(j, peer)| {
            let link_bytes: u64 = links
                .iter()
                .filter(|l| l.peer_idx == j)
                .map(|l| l.bytes)
                .sum();
            let link_err = links.iter().any(|l| l.peer_idx == j && l.has_error);
            let protocol_tag = short_protocol_tag(&peer.protocol);
            let protocol_kind = ProtocolKind::from_tag(&protocol_tag);
            let label = if !peer.display_label.trim().is_empty() {
                peer.display_label.clone()
            } else if !peer.label.trim().is_empty() {
                peer.label.clone()
            } else {
                peer.top_app
                    .as_deref()
                    .map(friendly_process_name)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| crate::i18n::t(lang, "Remote Peer", "远端节点").to_owned())
            };
            TopoPeerView {
                raw_label: peer.label.clone(),
                label,
                protocol_tag,
                protocol_kind,
                bytes: if peer.bytes > 0 {
                    peer.bytes
                } else {
                    link_bytes
                },
                has_error: peer.errors > 0 || link_err,
            }
        })
        .collect();

    let app_limit = topo_apps.len();
    let peer_limit = topo_peers.len();
    let topo_links = links
        .iter()
        .filter(|l| l.app_idx < app_limit && l.peer_idx < peer_limit)
        .map(|l| TopoLinkView {
            app_idx: l.app_idx,
            peer_idx: l.peer_idx,
            bytes: l.bytes,
            has_error: l.has_error,
        })
        .collect();

    (topo_apps, topo_peers, topo_links)
}

fn build_alert_feed(
    lang: crate::i18n::Language,
    alerts: &[RecentAlert],
    now_ns: u64,
) -> Vec<AlertFeedRow> {
    let chronological = alerts.len() > 1
        && alerts.first().is_some_and(|first| {
            alerts
                .last()
                .is_some_and(|last| first.time_ns > 0 && last.time_ns > first.time_ns)
        });
    let ordered: Vec<&RecentAlert> = if chronological {
        alerts.iter().rev().take(MAX_ALERT_ROWS).collect()
    } else {
        alerts.iter().take(MAX_ALERT_ROWS).collect()
    };
    ordered
        .into_iter()
        .map(|a| {
            let friendly_app = a
                .app
                .as_deref()
                .map(friendly_process_name)
                .filter(|s| !s.trim().is_empty());
            let (app, endpoint) = if !a.endpoint.trim().is_empty() {
                (friendly_app, a.endpoint.clone())
            } else {
                (None, friendly_app.unwrap_or_default())
            };
            AlertFeedRow {
                is_error: is_error_alert(a),
                summary: a.summary.clone(),
                app,
                endpoint,
                count: a.count.max(1),
                age_text: format_relative_age_localized(lang, a.time_ns, now_ns),
            }
        })
        .collect()
}

impl DashboardModel {
    pub(super) fn from_recorder(r: &Recorder) -> Self {
        let telemetry = r.telemetry_snapshot();
        let watches = r.watch_samples();
        Self::from_recorder_with_telemetry_and_watches(r, telemetry, watches, current_wall_ns())
    }

    #[cfg(test)]
    pub(super) fn from_recorder_with_telemetry(
        r: &Recorder,
        telemetry: TelemetrySnapshot,
        now_ns: u64,
    ) -> Self {
        Self::from_recorder_with_telemetry_and_watches(r, telemetry, r.watch_samples(), now_ns)
    }

    pub(super) fn from_recorder_with_telemetry_and_watches(
        r: &Recorder,
        telemetry: TelemetrySnapshot,
        watch_samples: Vec<WatchLiveSample>,
        now_ns: u64,
    ) -> Self {
        Self::from_recorder_with_telemetry_and_watches_localized(
            super::load_saved_language(),
            r,
            telemetry,
            watch_samples,
            now_ns,
        )
    }

    pub(super) fn from_recorder_with_telemetry_and_watches_localized(
        lang: crate::i18n::Language,
        r: &Recorder,
        telemetry: TelemetrySnapshot,
        watch_samples: Vec<WatchLiveSample>,
        now_ns: u64,
    ) -> Self {
        let s = &r.state;
        let live = s.phase == Phase::Live;
        let has_pub = s.publication.is_some();
        let has_error_state = s.save_error.is_some() || s.failed.is_some();

        let status_title = match s.phase {
            Phase::Live => crate::i18n::t(lang, "Live Capture", "实时监控").to_owned(),
            Phase::Request => crate::i18n::t(lang, "Authorizing", "等待系统授权").to_owned(),
            Phase::Stopping | Phase::Saving => {
                crate::i18n::t(lang, "Stopping", "正在停止监控").to_owned()
            }
            Phase::Idle => {
                if has_error_state {
                    crate::i18n::t(lang, "Capture Error", "监控异常").to_owned()
                } else {
                    crate::i18n::t(lang, "Standby", "监控待机").to_owned()
                }
            }
        };

        let can_cycle_interface = s.phase == Phase::Idle;
        let iface = if !s.interface.trim().is_empty() {
            s.interface.trim()
        } else {
            crate::i18n::t(lang, "Unselected", "未选择")
        };
        let local_ip = r
            .local_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty());
        let interface_pill_text = match (can_cycle_interface, local_ip) {
            (true, Some(ip)) => format!("{iface} · {ip} ▾"),
            (true, None) => format!("{iface} ▾"),
            (false, Some(ip)) => format!("{iface} · {ip}"),
            (false, None) => iface.to_owned(),
        };

        let show_elapsed = s.phase != Phase::Idle || has_pub;
        let elapsed_text = format_elapsed(r.elapsed_secs());

        // Fixed 4-slot action strip so Start / Stop / Cancel always occupy Slot 3
        // (far-right primary capture toggle, mirroring Workbench top-right).
        let primary_capture_action = match s.phase {
            Phase::Idle => QuickAction {
                tag: ACTION_START_MONITOR,
                symbol: "play.circle.fill",
                label: crate::i18n::t(lang, "Start", "开始监控"),
                enabled: true,
                tone: PillTone::Success,
            },
            Phase::Live => QuickAction {
                tag: ACTION_STOP_OR_SAVE,
                symbol: "stop.circle.fill",
                label: crate::i18n::t(lang, "Stop", "停止监控"),
                enabled: true,
                tone: PillTone::Danger,
            },
            Phase::Request => QuickAction {
                tag: ACTION_STOP_OR_SAVE,
                symbol: "xmark.circle",
                label: crate::i18n::t(lang, "Cancel", "取消授权"),
                enabled: true,
                tone: PillTone::Danger,
            },
            Phase::Stopping | Phase::Saving => QuickAction {
                tag: ACTION_STOP_OR_SAVE,
                symbol: "hourglass",
                label: crate::i18n::t(lang, "Stopping…", "正在停止…"),
                enabled: false,
                tone: PillTone::Neutral,
            },
        };
        let actions = vec![
            QuickAction {
                tag: ACTION_WORKBENCH,
                symbol: "macwindow",
                label: crate::i18n::t(lang, "Workbench", "工作台"),
                enabled: true,
                tone: PillTone::Accent,
            },
            QuickAction {
                tag: ACTION_LAST_MINUTE,
                symbol: "clock.arrow.circlepath",
                label: crate::i18n::t(lang, "Last 1m", "近 1 分"),
                enabled: has_pub,
                tone: PillTone::Neutral,
            },
            QuickAction {
                tag: ACTION_MARK,
                symbol: "flag.fill",
                label: crate::i18n::t(lang, "Mark", "标记"),
                enabled: live && has_pub,
                tone: PillTone::Neutral,
            },
            primary_capture_action,
        ];

        let [down_bps, up_bps, other_bps] = if live {
            r.timeline
                .back()
                .map(|b| [b.down_bps, b.up_bps, b.other_bps])
                .or_else(|| r.samples.back().copied())
                .unwrap_or_default()
        } else {
            [0; 3]
        };
        let total_bps = down_bps.saturating_add(up_bps).saturating_add(other_bps);
        let [down_total, up_total, other_total] = r.wire_totals();

        let alert = if let Some(err) = s.save_error.as_ref() {
            Some(AlertBanner {
                text: err.clone(),
                is_error: true,
            })
        } else if let Some(err) = s.failed.as_ref() {
            Some(AlertBanner {
                text: err.clone(),
                is_error: true,
            })
        } else {
            s.warn.as_ref().map(|warn| AlertBanner {
                text: warn.clone(),
                is_error: false,
            })
        };

        let timeline: Vec<TimelinePoint> = if !r.timeline.is_empty() {
            let skip = r.timeline.len().saturating_sub(MAX_TIMELINE_SLOTS);
            r.timeline
                .iter()
                .skip(skip)
                .map(TimelinePoint::from_bin)
                .collect()
        } else if !r.samples.is_empty() {
            let skip = r.samples.len().saturating_sub(MAX_TIMELINE_SLOTS);
            let pps_offset = r.pps_samples.len().saturating_sub(r.samples.len());
            r.samples
                .iter()
                .enumerate()
                .skip(skip)
                .map(|(i, &[d, u, o])| TimelinePoint {
                    down_bps: d,
                    up_bps: u,
                    other_bps: o,
                    pps: r.pps_samples.get(i + pps_offset).copied().unwrap_or(0),
                    errors: 0,
                    warnings: 0,
                    marked: false,
                })
                .collect()
        } else {
            Vec::new()
        };

        let timeline_total_max = timeline
            .iter()
            .map(TimelinePoint::total_bps)
            .max()
            .unwrap_or(0);
        let chart_peak_bps = if live {
            r.peak_bps.max(timeline_total_max)
        } else {
            r.peak_bps
        };
        let series_max = timeline
            .iter()
            .map(|b| b.plotted_down().max(b.up_bps))
            .max()
            .unwrap_or(0);
        let timeline_scale_max = log_bps_ceiling(series_max);

        let frames = s.publication.as_ref().map_or(0, |p| p.frames);
        let bytes = s.publication.as_ref().map_or(0, |p| p.bytes);
        let current_pps = if live {
            timeline
                .last()
                .map(|b| b.pps)
                .or_else(|| r.pps_samples.back().copied())
                .unwrap_or(0)
        } else {
            0
        };
        let pps_series_max = timeline.iter().map(|b| b.pps).max().unwrap_or(0);
        let timeline_pps_scale_max = log_pps_ceiling(pps_series_max.max(current_pps));

        let watches = watch_samples
            .into_iter()
            .take(MAX_STATUS_WATCHES)
            .map(|sample| WatchRowView::from_sample(lang, sample))
            .collect();

        let (topo_apps, topo_peers, topo_links) = build_topo_views_localized(
            lang,
            &telemetry.top_apps,
            &telemetry.top_peers,
            &telemetry.links,
        );

        let dropped = r.effective_kernel_dropped();
        let error_kpis =
            ErrorKpiSummary::from_counts(&telemetry.errors, &telemetry.severe_errors, dropped);
        let recent_alerts = build_alert_feed(lang, &telemetry.recent_alerts, now_ns);
        let has_any_error = telemetry.total_error_frames > 0
            || telemetry.severe_errors.total() > 0
            || dropped > 0
            || recent_alerts.iter().any(|a| a.is_error);
        let alert_warn_sum: u64 = recent_alerts
            .iter()
            .filter(|a| !a.is_error)
            .map(|a| a.count as u64)
            .sum();
        let warning_count = telemetry
            .errors
            .total()
            .max(telemetry.total_warn_frames)
            .max(alert_warn_sum);
        let warning_has_rst = telemetry.errors.tcp_rst > 0;
        let warning_has_other = telemetry.errors.tcp_zero_win > 0
            || telemetry.errors.icmp_err > 0
            || telemetry.errors.dns_err > 0
            || telemetry.errors.tls_alert > 0
            || telemetry.total_warn_frames > telemetry.errors.tcp_rst
            || recent_alerts
                .iter()
                .any(|a| !a.is_error && !a.summary.contains("RST"));
        let has_any_warning = !has_any_error && (warning_count > 0 || !recent_alerts.is_empty());

        Self {
            lang,
            phase: s.phase,
            status_title,
            interface_pill_text,
            can_cycle_interface,
            show_elapsed,
            elapsed_text,
            quit_label: if r.quit_when_closed {
                crate::i18n::t(lang, "Force", "强退")
            } else {
                crate::i18n::t(lang, "Quit", "退出")
            },
            quit_in_progress: r.quit_when_closed,
            has_error_state,
            actions,
            alert,
            is_live: live,
            has_pub,
            can_open_last_minute: has_pub,
            down_bps,
            up_bps,
            other_bps,
            total_bps,
            down_total,
            up_total,
            other_total,
            current_pps,
            active_flows: telemetry.active_flows,
            timeline,
            chart_peak_bps,
            timeline_scale_max,
            timeline_pps_scale_max,
            watches,
            active_apps: telemetry.active_apps.max(topo_apps.len()),
            active_peers: telemetry.active_peers.max(topo_peers.len()),
            topo_apps,
            topo_peers,
            topo_links,
            frames,
            bytes,
            error_kpis,
            has_any_error,
            has_any_warning,
            warning_count,
            warning_has_rst,
            warning_has_other,
            recent_alerts,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HoverTarget {
    InterfacePill,
    CopySummary,
    TogglePopoverPin,
    Quit,
    ActionPill(usize),
    TimelineCard,
    TimelineMetricToggle,
    ResetPeak,
    TimelineScrub(usize),
    WatchRow(usize),
    WatchUnpin(usize),
    ToggleTopologyCollapse,
    OpenTopology,
    TopoApp(usize),
    PinTopoApp(usize),
    TopoPeer(usize),
    PinTopoPeer(usize),
    TopologyCard,
    ClearAlerts,
    DiagnosticsCard,
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct BipartiteEdge {
    pub app_idx: usize,
    pub peer_idx: usize,
    pub start: (f64, f64),
    pub cp1: (f64, f64),
    pub cp2: (f64, f64),
    pub end: (f64, f64),
    pub width: f64,
    pub has_error: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct TopologyLayout {
    pub app_rects: Vec<RectF>,
    pub app_pin_rects: Vec<RectF>,
    pub peer_rects: Vec<RectF>,
    pub peer_pin_rects: Vec<RectF>,
    pub edges: Vec<BipartiteEdge>,
}

fn bipartite_stroke_width(bytes: u64, max_bytes: u64) -> f64 {
    if max_bytes == 0 || bytes == 0 {
        return 1.2;
    }
    let ratio = (bytes as f64 / max_bytes as f64).clamp(0.0, 1.0);
    1.2 + 1.4 * ratio.sqrt()
}

impl TopologyLayout {
    pub(super) fn compute(
        area: RectF,
        apps: &[TopoAppView],
        peers: &[TopoPeerView],
        links: &[TopoLinkView],
    ) -> Self {
        const APP_W: f64 = 126.0;
        const PEER_W: f64 = 164.0;
        const NODE_H: f64 = TOPO_ROW_HEIGHT;
        const NODE_GAP: f64 = TOPO_ROW_GAP;

        let app_count = apps.len().min(MAX_TOPO_NODES);
        let app_stack_h = if app_count == 0 {
            0.0
        } else {
            (app_count as f64) * NODE_H + ((app_count - 1) as f64) * NODE_GAP
        };
        let app_start_y = area.y + (area.h - app_stack_h).max(0.0) * 0.5;
        let app_rects: Vec<RectF> = (0..app_count)
            .map(|i| {
                RectF::new(
                    area.x,
                    app_start_y + (i as f64) * (NODE_H + NODE_GAP),
                    APP_W,
                    NODE_H,
                )
            })
            .collect();
        let app_pin_rects: Vec<RectF> = app_rects
            .iter()
            .map(|ar| {
                RectF::new(
                    ar.x + ar.w - 19.0,
                    ar.y + (ar.h - 16.0) * 0.5,
                    16.0,
                    16.0,
                )
            })
            .collect();

        let peer_count = peers.len().min(MAX_TOPO_NODES);
        let peer_stack_h = if peer_count == 0 {
            0.0
        } else {
            (peer_count as f64) * NODE_H + ((peer_count - 1) as f64) * NODE_GAP
        };
        let peer_start_y = area.y + (area.h - peer_stack_h).max(0.0) * 0.5;
        let peer_x = area.x + area.w - PEER_W;
        let peer_rects: Vec<RectF> = (0..peer_count)
            .map(|j| {
                RectF::new(
                    peer_x,
                    peer_start_y + (j as f64) * (NODE_H + NODE_GAP),
                    PEER_W,
                    NODE_H,
                )
            })
            .collect();
        let peer_pin_rects: Vec<RectF> = peer_rects
            .iter()
            .map(|pr| {
                RectF::new(
                    pr.x + pr.w - 19.0,
                    pr.y + (pr.h - 16.0) * 0.5,
                    16.0,
                    16.0,
                )
            })
            .collect();

        let max_link_bytes = links
            .iter()
            .filter(|l| l.app_idx < app_count && l.peer_idx < peer_count)
            .map(|l| l.bytes)
            .max()
            .unwrap_or(0);

        let edges = links
            .iter()
            .filter(|l| l.app_idx < app_count && l.peer_idx < peer_count)
            .map(|l| {
                let ar = app_rects[l.app_idx];
                let pr = peer_rects[l.peer_idx];
                let start = (ar.x + ar.w, ar.y + ar.h * 0.5);
                let end = (pr.x, pr.y + pr.h * 0.5);
                let dx = end.0 - start.0;
                BipartiteEdge {
                    app_idx: l.app_idx,
                    peer_idx: l.peer_idx,
                    start,
                    cp1: (start.0 + dx * 0.48, start.1),
                    cp2: (end.0 - dx * 0.48, end.1),
                    end,
                    width: bipartite_stroke_width(l.bytes, max_link_bytes),
                    has_error: l.has_error,
                }
            })
            .collect();

        Self {
            app_rects,
            app_pin_rects,
            peer_rects,
            peer_pin_rects,
            edges,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TopoHighlightState {
    pub active: bool,
    pub app_highlighted: Vec<bool>,
    pub peer_highlighted: Vec<bool>,
    pub edge_highlighted: Vec<bool>,
}

pub(super) fn compute_topo_highlight(
    hovered: Option<HoverTarget>,
    app_count: usize,
    peer_count: usize,
    edges: &[BipartiteEdge],
) -> TopoHighlightState {
    match hovered {
        Some(HoverTarget::TopoApp(idx) | HoverTarget::PinTopoApp(idx)) if idx < app_count => {
            let mut app_highlighted = vec![false; app_count];
            let mut peer_highlighted = vec![false; peer_count];
            let mut edge_highlighted = vec![false; edges.len()];
            app_highlighted[idx] = true;
            for (k, e) in edges.iter().enumerate() {
                if e.app_idx == idx {
                    edge_highlighted[k] = true;
                    if e.peer_idx < peer_count {
                        peer_highlighted[e.peer_idx] = true;
                    }
                }
            }
            TopoHighlightState {
                active: true,
                app_highlighted,
                peer_highlighted,
                edge_highlighted,
            }
        }
        Some(HoverTarget::TopoPeer(idx) | HoverTarget::PinTopoPeer(idx)) if idx < peer_count => {
            let mut app_highlighted = vec![false; app_count];
            let mut peer_highlighted = vec![false; peer_count];
            let mut edge_highlighted = vec![false; edges.len()];
            peer_highlighted[idx] = true;
            for (k, e) in edges.iter().enumerate() {
                if e.peer_idx == idx {
                    edge_highlighted[k] = true;
                    if e.app_idx < app_count {
                        app_highlighted[e.app_idx] = true;
                    }
                }
            }
            TopoHighlightState {
                active: true,
                app_highlighted,
                peer_highlighted,
                edge_highlighted,
            }
        }
        _ => TopoHighlightState {
            active: false,
            app_highlighted: vec![true; app_count],
            peer_highlighted: vec![true; peer_count],
            edge_highlighted: vec![true; edges.len()],
        },
    }
}

fn estimate_text_width(text: &str, font_size: f64) -> f64 {
    text.chars()
        .map(|ch| {
            if ch.is_ascii_whitespace() {
                font_size * 0.32
            } else if ch.is_ascii() {
                font_size * 0.58
            } else if matches!(ch, '·' | '▾' | '▴' | '›' | '→') {
                font_size * 0.55
            } else {
                font_size * 1.02
            }
        })
        .sum()
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Layout {
    pub total_height: f64,
    pub header: RectF,
    pub title_rect: RectF,
    pub interface_pill: RectF,
    pub elapsed_badge: RectF,
    pub copy_btn: RectF,
    pub pin_btn: RectF,
    pub quit_pill: RectF,
    pub action_pills: Vec<RectF>,
    pub alert_pill: Option<RectF>,
    // Card 1: Overview + 60s dual-metric timeline
    pub timeline_card: RectF,
    pub reset_peak_rect: RectF,
    pub timeline_metric_toggle: RectF,
    pub chart_plot: RectF,
    // Card 2: Pinned watchlist
    pub watch_card: RectF,
    pub watch_rows: Vec<RectF>,
    pub watch_unpins: Vec<RectF>,
    // Card 3: Compact collapsible bipartite topology
    pub topology_collapsed: bool,
    pub topology_card: RectF,
    pub topo_collapse_btn: RectF,
    pub topo_open_btn: RectF,
    pub topology_area: RectF,
    pub topo_layout: TopologyLayout,
    // Card 4: Restrained health bar / diagnostics
    pub diagnostics_card: RectF,
    pub clear_alerts_btn: Option<RectF>,
    pub health_expanded: bool,
    pub kpi_cells: [RectF; 4],
    pub alert_rows: Vec<RectF>,
}

impl Default for Layout {
    fn default() -> Self {
        let model = DashboardModel::default();
        Self::compute(&model, false)
    }
}

impl Layout {
    pub(super) fn compute(model: &DashboardModel, topology_collapsed: bool) -> Self {
        let mut y = OUTER_MARGIN;

        // Band 1a: Header (28pt)
        let header = RectF::new(OUTER_MARGIN, y, CONTENT_WIDTH, HEADER_HEIGHT);
        let quit_w = 44.0;
        let quit_h = 22.0;
        let quit_pill = RectF::new(
            OUTER_MARGIN + CONTENT_WIDTH - quit_w,
            y + (HEADER_HEIGHT - quit_h) * 0.5,
            quit_w,
            quit_h,
        );
        let icon_btn_size = 22.0;
        let pin_btn = RectF::new(
            quit_pill.x - 4.0 - icon_btn_size,
            y + (HEADER_HEIGHT - icon_btn_size) * 0.5,
            icon_btn_size,
            icon_btn_size,
        );
        let copy_btn = RectF::new(
            pin_btn.x - 4.0 - icon_btn_size,
            y + (HEADER_HEIGHT - icon_btn_size) * 0.5,
            icon_btn_size,
            icon_btn_size,
        );
        let elapsed_w = 54.0;
        let elapsed_h = 20.0;
        let elapsed_badge = RectF::new(
            copy_btn.x - 5.0 - elapsed_w,
            y + (HEADER_HEIGHT - elapsed_h) * 0.5,
            elapsed_w,
            elapsed_h,
        );

        let right_edge_for_left = if model.show_elapsed {
            elapsed_badge.x - 5.0
        } else {
            copy_btn.x - 5.0
        };
        let title_x = OUTER_MARGIN + 16.0;
        let title_w = estimate_text_width(&model.status_title, 13.0)
            .ceil()
            .clamp(52.0, 96.0);
        let title_rect = RectF::new(title_x, y, title_w, HEADER_HEIGHT);

        let pill_x = title_rect.x + title_rect.w + 6.0;
        let pill_avail_w = (right_edge_for_left - pill_x).max(40.0);
        let desired_pill_w =
            (estimate_text_width(&model.interface_pill_text, 10.0) + 16.0).ceil();
        let pill_w = desired_pill_w.clamp(44.0, pill_avail_w);
        let pill_h = 20.0;
        let interface_pill = RectF::new(
            pill_x,
            y + (HEADER_HEIGHT - pill_h) * 0.5,
            pill_w,
            pill_h,
        );
        y += HEADER_HEIGHT + CARD_GAP;

        // Band 1b: Sleek Horizontal Action Strip (32pt)
        let count = model.actions.len().max(1);
        let action_w = (CONTENT_WIDTH - PILL_GAP * ((count - 1) as f64)) / (count as f64);
        let action_pills = (0..count)
            .map(|i| {
                RectF::new(
                    OUTER_MARGIN + (i as f64) * (action_w + PILL_GAP),
                    y,
                    action_w,
                    ACTION_STRIP_HEIGHT,
                )
            })
            .collect();
        y += ACTION_STRIP_HEIGHT + CARD_GAP;

        // Optional slim warning/error banner (22pt)
        let alert_pill = if model.alert.is_some() {
            let r = RectF::new(OUTER_MARGIN, y, CONTENT_WIDTH, ALERT_PILL_HEIGHT);
            y += ALERT_PILL_HEIGHT + CARD_GAP;
            Some(r)
        } else {
            None
        };

        // Band 2 — Card 1: Clean Overview + Dual-Metric 60s Timeline (156pt)
        let timeline_card = RectF::new(OUTER_MARGIN, y, CONTENT_WIDTH, TIMELINE_CARD_HEIGHT);
        let kpi_col_w = (timeline_card.w - 16.0) / 4.0;
        let reset_peak_rect = RectF::new(
            timeline_card.x + 8.0 + 2.0 * kpi_col_w + 4.0,
            timeline_card.y + 30.0,
            kpi_col_w - 8.0,
            14.0,
        );
        let toggle_w = 72.0;
        let toggle_h = 17.0;
        let timeline_metric_toggle = RectF::new(
            timeline_card.x + timeline_card.w - 10.0 - toggle_w,
            timeline_card.y + 48.5,
            toggle_w,
            toggle_h,
        );
        let chart_plot = RectF::new(
            timeline_card.x + 12.0,
            timeline_card.y + 70.0,
            timeline_card.w - 24.0,
            66.0,
        );
        y += TIMELINE_CARD_HEIGHT + CARD_GAP;

        // Band 3 — Card 2: Dedicated Pinned Watchlist Card
        let watch_count = model.watches.len().min(MAX_STATUS_WATCHES);
        let watch_h = if watch_count == 0 {
            WATCH_HEADER_HEIGHT + WATCH_EMPTY_HEIGHT
        } else {
            WATCH_HEADER_HEIGHT + (watch_count as f64) * WATCH_ROW_HEIGHT + WATCH_BOTTOM_PAD
        };
        let watch_card = RectF::new(OUTER_MARGIN, y, CONTENT_WIDTH, watch_h);
        let mut watch_rows = Vec::with_capacity(watch_count);
        let mut watch_unpins = Vec::with_capacity(watch_count);
        for i in 0..watch_count {
            let row_y = watch_card.y + WATCH_HEADER_HEIGHT + (i as f64) * WATCH_ROW_HEIGHT;
            let row = RectF::new(
                watch_card.x + 6.0,
                row_y,
                watch_card.w - 12.0,
                WATCH_ROW_HEIGHT,
            );
            let unpin = RectF::new(
                row.x + row.w - 20.0,
                row.y + (row.h - 18.0) * 0.5,
                18.0,
                18.0,
            );
            watch_rows.push(row);
            watch_unpins.push(unpin);
        }
        y += watch_h + CARD_GAP;

        // Band 4 — Card 3: Compact Collapsible Mini Bipartite Topology
        let topo_row_count = model
            .topo_apps
            .len()
            .max(model.topo_peers.len())
            .min(MAX_TOPO_NODES);
        let topo_h = if topology_collapsed {
            TOPO_COLLAPSED_HEIGHT
        } else if topo_row_count == 0 {
            TOPO_HEADER_HEIGHT + TOPO_EMPTY_HEIGHT
        } else {
            let rows_h = (topo_row_count as f64) * TOPO_ROW_HEIGHT
                + ((topo_row_count - 1) as f64) * TOPO_ROW_GAP;
            TOPO_HEADER_HEIGHT + rows_h + 6.0
        };
        let topology_card = RectF::new(OUTER_MARGIN, y, CONTENT_WIDTH, topo_h);
        let header_h = if topology_collapsed {
            TOPO_COLLAPSED_HEIGHT
        } else {
            TOPO_HEADER_HEIGHT
        };
        let open_btn_w = 50.0;
        let btn_h = 18.0;
        let topo_open_btn = RectF::new(
            topology_card.x + topology_card.w - 10.0 - open_btn_w,
            topology_card.y + (header_h - btn_h) * 0.5,
            open_btn_w,
            btn_h,
        );
        let collapse_btn_w = 48.0;
        let topo_collapse_btn = RectF::new(
            topo_open_btn.x - 6.0 - collapse_btn_w,
            topology_card.y + (header_h - btn_h) * 0.5,
            collapse_btn_w,
            btn_h,
        );
        let topology_area = if topology_collapsed {
            RectF::default()
        } else {
            RectF::new(
                topology_card.x + 12.0,
                topology_card.y + TOPO_HEADER_HEIGHT,
                topology_card.w - 24.0, // 352.0 = 126 + 62 + 164
                (topo_h - TOPO_HEADER_HEIGHT - 6.0).max(0.0),
            )
        };
        let topo_layout = if topology_collapsed || topo_row_count == 0 {
            TopologyLayout::default()
        } else {
            TopologyLayout::compute(
                topology_area,
                &model.topo_apps,
                &model.topo_peers,
                &model.topo_links,
            )
        };
        y += topo_h + CARD_GAP;

        // Band 5 — Card 4: Restrained Health Bar (30pt healthy/warning; expands ONLY on severe errors)
        let health_expanded = model.should_expand_health();
        let diag_y = y;
        let inner_x = OUTER_MARGIN + 12.0;
        let inner_w = CONTENT_WIDTH - 24.0;
        let (diag_h, kpi_cells, alert_rows) = if !health_expanded {
            (HEALTH_BAR_HEIGHT, [RectF::default(); 4], Vec::new())
        } else {
            let mut cy = diag_y + HEALTH_ERR_HEADER_HEIGHT + 2.0;
            let cell_w = (inner_w - KPI_GAP * 3.0) / 4.0;
            let cells = std::array::from_fn(|i| {
                RectF::new(
                    inner_x + (i as f64) * (cell_w + KPI_GAP),
                    cy,
                    cell_w,
                    KPI_ERR_HEIGHT,
                )
            });
            cy += KPI_ERR_HEIGHT;

            let feed_count = model.recent_alerts.len().min(MAX_ALERT_ROWS);
            let mut rows = Vec::with_capacity(feed_count);
            if feed_count > 0 {
                cy += 4.0;
                for _ in 0..feed_count {
                    rows.push(RectF::new(inner_x, cy, inner_w, ALERT_ROW_HEIGHT));
                    cy += ALERT_ROW_HEIGHT;
                }
            }
            cy += 8.0;
            (cy - diag_y, cells, rows)
        };
        let diagnostics_card = RectF::new(OUTER_MARGIN, diag_y, CONTENT_WIDTH, diag_h);
        let clear_alerts_btn = if model.has_any_error || model.has_any_warning {
            let btn_w = 36.0;
            let btn_h = 18.0;
            let right_w = if model.lang.is_en() { 52.0 } else { 46.0 };
            let hdr_h = if health_expanded {
                HEALTH_ERR_HEADER_HEIGHT
            } else {
                HEALTH_BAR_HEIGHT
            };
            Some(RectF::new(
                diagnostics_card.x + diagnostics_card.w - 10.0 - right_w - 6.0 - btn_w,
                diagnostics_card.y + (hdr_h - btn_h) * 0.5,
                btn_w,
                btn_h,
            ))
        } else {
            None
        };
        y = diag_y + diag_h + OUTER_MARGIN;

        Self {
            total_height: y,
            header,
            title_rect,
            interface_pill,
            elapsed_badge,
            copy_btn,
            pin_btn,
            quit_pill,
            action_pills,
            alert_pill,
            timeline_card,
            reset_peak_rect,
            timeline_metric_toggle,
            chart_plot,
            watch_card,
            watch_rows,
            watch_unpins,
            topology_collapsed,
            topology_card,
            topo_collapse_btn,
            topo_open_btn,
            topology_area,
            topo_layout,
            diagnostics_card,
            clear_alerts_btn,
            health_expanded,
            kpi_cells,
            alert_rows,
        }
    }

    pub(super) fn hit_test(
        &self,
        model: &DashboardModel,
        px: f64,
        py: f64,
    ) -> Option<(HoverTarget, Option<isize>)> {
        // Header controls
        if self.quit_pill.contains(px, py) {
            return Some((HoverTarget::Quit, Some(ACTION_QUIT)));
        }
        if self.pin_btn.contains(px, py) {
            return Some((HoverTarget::TogglePopoverPin, Some(ACTION_TOGGLE_POPOVER_PIN)));
        }
        if self.copy_btn.contains(px, py) {
            return Some((HoverTarget::CopySummary, Some(ACTION_COPY_SUMMARY)));
        }
        if model.can_cycle_interface && self.interface_pill.contains(px, py) {
            return Some((HoverTarget::InterfacePill, Some(ACTION_CYCLE_INTERFACE)));
        }

        // Action strip pills
        for (i, rect) in self.action_pills.iter().enumerate() {
            if let Some(action) = model.actions.get(i) {
                if rect.contains(px, py) && action.enabled {
                    return Some((HoverTarget::ActionPill(i), Some(action.tag)));
                }
            }
        }

        // Card 1: Timeline toggle -> reset peak -> scrub -> card header jump
        if self.timeline_metric_toggle.contains(px, py) {
            return Some((HoverTarget::TimelineMetricToggle, None));
        }
        if model.chart_peak_bps > 0 && self.reset_peak_rect.contains(px, py) {
            return Some((HoverTarget::ResetPeak, Some(ACTION_RESET_PEAK)));
        }
        if self.chart_plot.contains(px, py) && model.has_timeline_curve() {
            if let Some(idx) = timeline_hover_index(px, self.chart_plot, model.timeline.len()) {
                return Some((HoverTarget::TimelineScrub(idx), None));
            }
        }
        if self.timeline_card.contains(px, py) && model.can_open_last_minute {
            return Some((HoverTarget::TimelineCard, Some(ACTION_LAST_MINUTE)));
        }

        // Card 2: Pinned watchlist (unpin takes priority over row focus)
        for (i, unpin_rect) in self.watch_unpins.iter().enumerate() {
            if i < model.watches.len() && unpin_rect.contains(px, py) {
                return Some((
                    HoverTarget::WatchUnpin(i),
                    Some(ACTION_UNPIN_WATCH_BASE + i as isize),
                ));
            }
        }
        for (i, row_rect) in self.watch_rows.iter().enumerate() {
            if i < model.watches.len() && row_rect.contains(px, py) {
                return Some((
                    HoverTarget::WatchRow(i),
                    Some(ACTION_FOCUS_WATCH_BASE + i as isize),
                ));
            }
        }

        // Card 3: Collapsible bipartite topology (quick-pin takes priority over node click)
        if self.topo_collapse_btn.contains(px, py) {
            return Some((HoverTarget::ToggleTopologyCollapse, None));
        }
        if self.topo_open_btn.contains(px, py) {
            return Some((HoverTarget::OpenTopology, Some(ACTION_OPEN_TOPOLOGY)));
        }
        if !self.topology_collapsed {
            for (i, pin_rect) in self.topo_layout.app_pin_rects.iter().enumerate() {
                if i < model.topo_apps.len() && pin_rect.contains(px, py) {
                    return Some((
                        HoverTarget::PinTopoApp(i),
                        Some(ACTION_PIN_TOPO_APP_BASE + i as isize),
                    ));
                }
            }
            for (i, rect) in self.topo_layout.app_rects.iter().enumerate() {
                if i < model.topo_apps.len() && rect.contains(px, py) {
                    return Some((HoverTarget::TopoApp(i), Some(ACTION_OPEN_TOPOLOGY)));
                }
            }
            for (j, pin_rect) in self.topo_layout.peer_pin_rects.iter().enumerate() {
                if j < model.topo_peers.len() && pin_rect.contains(px, py) {
                    return Some((
                        HoverTarget::PinTopoPeer(j),
                        Some(ACTION_PIN_TOPO_PEER_BASE + j as isize),
                    ));
                }
            }
            for (j, rect) in self.topo_layout.peer_rects.iter().enumerate() {
                if j < model.topo_peers.len() && rect.contains(px, py) {
                    return Some((HoverTarget::TopoPeer(j), Some(ACTION_OPEN_TOPOLOGY)));
                }
            }
        }
        if self.topology_card.contains(px, py) {
            return Some((HoverTarget::TopologyCard, Some(ACTION_OPEN_TOPOLOGY)));
        }

        // Card 4: Restrained health bar / diagnostics (ClearAlerts takes priority over card click)
        if let Some(clear_rect) = self.clear_alerts_btn {
            if clear_rect.contains(px, py) {
                return Some((HoverTarget::ClearAlerts, Some(ACTION_CLEAR_ALERTS)));
            }
        }
        if self.diagnostics_card.contains(px, py) {
            return Some((HoverTarget::DiagnosticsCard, Some(ACTION_OPEN_DIAGNOSTICS)));
        }

        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct CubicSegment {
    cp1: (f64, f64),
    cp2: (f64, f64),
    end: (f64, f64),
}

fn timeline_slot_x(index: usize, sample_len: usize, plot: RectF) -> f64 {
    let visible = sample_len.min(MAX_TIMELINE_SLOTS);
    if visible <= 1 {
        return plot.x + plot.w;
    }
    let dx = plot.w / ((MAX_TIMELINE_SLOTS - 1) as f64);
    let start_slot = MAX_TIMELINE_SLOTS - visible;
    plot.x + ((start_slot + index.min(visible - 1)) as f64) * dx
}

pub(super) fn timeline_hover_index(px: f64, plot: RectF, sample_len: usize) -> Option<usize> {
    let visible = sample_len.min(MAX_TIMELINE_SLOTS);
    if visible == 0 || plot.w <= 0.0 || px < plot.x || px > plot.x + plot.w {
        return None;
    }
    let dx = plot.w / ((MAX_TIMELINE_SLOTS - 1) as f64);
    if visible == 1 {
        return (px >= plot.x + plot.w - dx * 1.5).then_some(0);
    }
    let start_slot = MAX_TIMELINE_SLOTS - visible;
    let slot = ((px - plot.x) / dx).round() as isize;
    if slot < start_slot as isize || slot >= MAX_TIMELINE_SLOTS as isize {
        return None;
    }
    Some((slot as usize) - start_slot)
}

fn log_bps_ceiling(peak: u64) -> u64 {
    for &step in &LOG_BPS_LADDER {
        if peak <= step {
            return step;
        }
    }
    let mut step = *LOG_BPS_LADDER.last().unwrap_or(&(10 * GIB));
    while step < peak {
        let next = step.saturating_mul(10);
        if next == step {
            return peak;
        }
        step = next;
    }
    step
}

fn log_pps_ceiling(peak: u64) -> u64 {
    let target = peak.max(100);
    for &step in &LOG_PPS_LADDER {
        if target <= step {
            return step;
        }
    }
    let mut step = *LOG_PPS_LADDER.last().unwrap_or(&1_000_000);
    while step < target {
        let next = step.saturating_mul(10);
        if next == step {
            return target;
        }
        step = next;
    }
    step
}

fn log_y_norm(value: u64, ceiling: u64, floor: f64) -> f64 {
    if value == 0 {
        return 0.0;
    }
    let floor = floor.max(f64::MIN_POSITIVE);
    let denom = (1.0 + (ceiling.max(1) as f64) / floor).log10();
    if denom <= 0.0 {
        return 0.0;
    }
    ((1.0 + (value as f64) / floor).log10() / denom).clamp(0.0, 1.0)
}

fn format_scaled_compact(value: u64, unit: u64, suffix: &str) -> String {
    if value % unit == 0 {
        format!("{}{suffix}", value / unit)
    } else {
        let scaled = value as f64 / unit as f64;
        if scaled >= 99.95 {
            format!("{scaled:.0}{suffix}")
        } else {
            let rounded = (scaled * 10.0).round() / 10.0;
            if (rounded - rounded.round()).abs() < 1e-9 {
                format!("{rounded:.0}{suffix}")
            } else {
                format!("{rounded:.1}{suffix}")
            }
        }
    }
}

fn format_log_bps_tick(bps: u64) -> String {
    if bps >= EIB {
        format_scaled_compact(bps, EIB, " EB/s")
    } else if bps >= PIB {
        format_scaled_compact(bps, PIB, " PB/s")
    } else if bps >= TIB {
        format_scaled_compact(bps, TIB, " TB/s")
    } else if bps >= GIB && bps % GIB == 0 {
        format!("{} GB/s", bps / GIB)
    } else if bps >= MIB && bps % MIB == 0 {
        format!("{} MB/s", bps / MIB)
    } else if bps >= KIB && bps % KIB == 0 {
        format!("{} KB/s", bps / KIB)
    } else {
        speed(bps)
    }
}

fn format_log_pps_tick(pps: u64) -> String {
    if pps >= 1_000_000_000_000_000_000 {
        format_scaled_compact(pps, 1_000_000_000_000_000_000, "E pps")
    } else if pps >= 1_000_000_000_000_000 {
        format_scaled_compact(pps, 1_000_000_000_000_000, "P pps")
    } else if pps >= 1_000_000_000_000 {
        format_scaled_compact(pps, 1_000_000_000_000, "T pps")
    } else if pps >= 1_000_000_000 {
        format_scaled_compact(pps, 1_000_000_000, "G pps")
    } else if pps >= 1_000_000 {
        format_scaled_compact(pps, 1_000_000, "M pps")
    } else if pps >= 1_000 && pps % 1_000 == 0 {
        format!("{}K pps", pps / 1_000)
    } else {
        format!("{} pps", format_count(pps))
    }
}

fn snap_power_of_10(value: f64, ceiling: u64) -> u64 {
    if !value.is_finite() || value <= 1.0 {
        return 1;
    }
    let exp = value.log10().round().clamp(0.0, 19.0) as u32;
    let mut snapped = 10u64.saturating_pow(exp);
    if snapped >= ceiling {
        snapped = 10u64.saturating_pow(exp.saturating_sub(1));
    }
    snapped.max(1)
}

fn snap_nice_bps(value: f64, ceiling: u64) -> u64 {
    const CANDIDATES: [u64; 17] = [
        KIB,
        10 * KIB,
        100 * KIB,
        MIB,
        10 * MIB,
        100 * MIB,
        GIB,
        10 * GIB,
        100 * GIB,
        TIB,
        10 * TIB,
        100 * TIB,
        PIB,
        10 * PIB,
        100 * PIB,
        EIB,
        10 * EIB,
    ];
    if !value.is_finite() || value <= KIB as f64 {
        return KIB;
    }
    let target_log = value.log10();
    let mut best = KIB;
    let mut best_dist = f64::INFINITY;
    for &cand in &CANDIDATES {
        if cand >= ceiling {
            break;
        }
        let dist = ((cand as f64).log10() - target_log).abs();
        if dist < best_dist {
            best_dist = dist;
            best = cand;
        }
    }
    best
}

fn grid_tick_label_visible(idx: usize, gy: f64, top_gy: Option<f64>) -> bool {
    if idx == 0 {
        return true;
    }
    top_gy.is_none_or(|top| (gy - top).abs() >= MIN_GRID_TICK_LABEL_GAP)
}

fn log_grid_ticks(ceiling: u64, pps_mode: bool) -> Vec<(f64, String)> {
    let (ceiling, floor, mid_val) = if pps_mode {
        let c = ceiling.max(10);
        let mid = match c {
            0..=10 => 1,
            11..=100 => 10,
            101..=1_000 => 10,
            1_001..=10_000 => 100,
            10_001..=100_000 => 1_000,
            100_001..=1_000_000 => 10_000,
            _ => {
                let raw_mid = ((1.0 + (c as f64) / LOG_PPS_FLOOR).sqrt() - 1.0) * LOG_PPS_FLOOR;
                snap_power_of_10(raw_mid, c)
            }
        };
        (c, LOG_PPS_FLOOR, mid)
    } else {
        let c = ceiling.max(10 * KIB);
        let mid = if c <= 10 * KIB {
            KIB
        } else if c <= 100 * KIB {
            KIB
        } else if c <= MIB {
            10 * KIB
        } else if c <= 10 * MIB {
            100 * KIB
        } else if c <= 100 * MIB {
            MIB
        } else if c <= GIB {
            10 * MIB
        } else if c <= 10 * GIB {
            100 * MIB
        } else {
            let raw_mid = ((1.0 + (c as f64) / LOG_BPS_FLOOR).sqrt() - 1.0) * LOG_BPS_FLOOR;
            snap_nice_bps(raw_mid, c)
        };
        (c, LOG_BPS_FLOOR, mid)
    };
    let format_tick = if pps_mode {
        format_log_pps_tick
    } else {
        format_log_bps_tick
    };
    vec![
        (log_y_norm(ceiling, ceiling, floor), format_tick(ceiling)),
        (log_y_norm(mid_val, ceiling, floor), format_tick(mid_val)),
    ]
}

fn plot_y_for_norm(norm: f64, plot: RectF) -> f64 {
    let usable_h = (plot.h - 4.0).max(1.0);
    let baseline = plot.y + plot.h;
    baseline - norm.clamp(0.0, 1.0) * usable_h
}

fn chart_points(samples: &[u64], ceiling: u64, floor: f64, plot: RectF) -> Vec<(f64, f64)> {
    if samples.is_empty() {
        return Vec::new();
    }
    let slice = if samples.len() > MAX_TIMELINE_SLOTS {
        &samples[samples.len() - MAX_TIMELINE_SLOTS..]
    } else {
        samples
    };
    let dx = plot.w / ((MAX_TIMELINE_SLOTS - 1) as f64);
    let start_slot = MAX_TIMELINE_SLOTS - slice.len();
    let mut pts = Vec::with_capacity(slice.len() + 1);
    if slice.len() == 1 {
        let y = series_y_for_value(slice[0], ceiling, floor, plot);
        pts.push(((plot.x + plot.w - dx).max(plot.x), y));
        pts.push((plot.x + plot.w, y));
        return pts;
    }
    for (i, &val) in slice.iter().enumerate() {
        let x = plot.x + ((start_slot + i) as f64) * dx;
        let y = series_y_for_value(val, ceiling, floor, plot);
        pts.push((x, y));
    }
    pts
}

fn sparkline_points(samples: &[u64], rect: RectF) -> Vec<(f64, f64)> {
    if samples.is_empty() || rect.w <= 1.0 || rect.h <= 1.0 {
        return Vec::new();
    }
    let slice = if samples.len() > MAX_SPARK_SLOTS {
        &samples[samples.len() - MAX_SPARK_SLOTS..]
    } else {
        samples
    };
    let max_val = slice.iter().copied().max().unwrap_or(0);
    if max_val == 0 {
        return Vec::new();
    }
    let watch_ceiling = log_bps_ceiling(max_val);
    let usable_h = (rect.h - 3.0).max(1.0);
    let baseline = rect.y + rect.h - 1.0;
    let dx = rect.w / ((MAX_SPARK_SLOTS - 1) as f64);
    let start_slot = MAX_SPARK_SLOTS - slice.len();
    let mut pts = Vec::with_capacity(slice.len() + 1);
    if slice.len() == 1 {
        let ratio = log_y_norm(slice[0], watch_ceiling, LOG_BPS_FLOOR);
        let y = baseline - ratio * usable_h;
        pts.push(((rect.x + rect.w - dx).max(rect.x), y));
        pts.push((rect.x + rect.w, y));
        return pts;
    }
    for (i, &val) in slice.iter().enumerate() {
        let x = rect.x + ((start_slot + i) as f64) * dx;
        let ratio = log_y_norm(val, watch_ceiling, LOG_BPS_FLOOR);
        let y = baseline - ratio * usable_h;
        pts.push((x, y));
    }
    pts
}

fn series_y_for_value(val: u64, ceiling: u64, floor: f64, plot: RectF) -> f64 {
    plot_y_for_norm(log_y_norm(val, ceiling, floor), plot)
}

/// Fritsch-Carlson monotone cubic Bezier segments so throughput curves stay
/// smooth without ever overshooting above peak or dipping below the baseline.
fn monotone_cubic_segments(pts: &[(f64, f64)], min_y: f64, max_y: f64) -> Vec<CubicSegment> {
    if pts.len() < 2 {
        return Vec::new();
    }
    let n = pts.len();
    let mut secants = Vec::with_capacity(n - 1);
    for i in 0..n - 1 {
        let dx = (pts[i + 1].0 - pts[i].0).max(1e-6);
        secants.push((pts[i + 1].1 - pts[i].1) / dx);
    }
    let mut tangents = vec![0.0; n];
    tangents[0] = secants[0];
    tangents[n - 1] = secants[n - 2];
    for i in 1..n - 1 {
        let d0 = secants[i - 1];
        let d1 = secants[i];
        if d0 * d1 <= 0.0 {
            tangents[i] = 0.0;
        } else {
            tangents[i] = 2.0 / (1.0 / d0 + 1.0 / d1);
        }
    }
    for i in 0..n - 1 {
        let d = secants[i];
        if d.abs() < 1e-9 {
            tangents[i] = 0.0;
            tangents[i + 1] = 0.0;
        } else {
            let a = tangents[i] / d;
            let b = tangents[i + 1] / d;
            let mag = (a * a + b * b).sqrt();
            if mag > 3.0 {
                let scale = 3.0 / mag;
                tangents[i] = scale * a * d;
                tangents[i + 1] = scale * b * d;
            }
        }
    }
    let mut segs = Vec::with_capacity(n - 1);
    for i in 0..n - 1 {
        let (x0, y0) = pts[i];
        let (x1, y1) = pts[i + 1];
        let dx = x1 - x0;
        let cp1_y = (y0 + tangents[i] * dx / 3.0).clamp(min_y, max_y);
        let cp2_y = (y1 - tangents[i + 1] * dx / 3.0).clamp(min_y, max_y);
        segs.push(CubicSegment {
            cp1: (x0 + dx / 3.0, cp1_y),
            cp2: (x1 - dx / 3.0, cp2_y),
            end: (x1, y1),
        });
    }
    segs
}

fn format_elapsed(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

fn format_count(n: u64) -> String {
    let raw = n.to_string();
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, &ch) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(ch as char);
    }
    out
}

fn compact_bytes_short(bytes: u64) -> String {
    match bytes {
        0..=999 => format!("{bytes}B"),
        1_000..=999_499 => format!("{:.0}K", bytes as f64 / 1e3),
        999_500..=9_949_999 => format!("{:.1}M", bytes as f64 / 1e6),
        9_950_000..=999_499_999 => format!("{:.0}M", bytes as f64 / 1e6),
        999_500_000..=9_949_999_999 => format!("{:.1}G", bytes as f64 / 1e9),
        _ => format!("{:.0}G", bytes as f64 / 1e9),
    }
}

#[cfg(test)]
fn format_cumulative_totals(down_total: u64, up_total: u64, other_total: u64) -> (String, String) {
    format_cumulative_totals_localized(
        crate::i18n::Language::ZhCn,
        down_total,
        up_total,
        other_total,
    )
}

fn format_cumulative_totals_localized(
    lang: crate::i18n::Language,
    down_total: u64,
    up_total: u64,
    other_total: u64,
) -> (String, String) {
    let has_total_split = other_total == 0 || down_total > 0 || up_total > 0;
    let down_cum_text = if has_total_split {
        format_bytes(down_total)
    } else {
        format!(
            "{} {}",
            crate::i18n::t(lang, "Other", "其他"),
            format_bytes(other_total)
        )
    };
    let up_cum_text = if has_total_split {
        format_bytes(up_total)
    } else {
        "—".to_owned()
    };
    (down_cum_text, up_cum_text)
}

#[cfg(test)]
pub(super) fn format_scrub_readout(
    bin: &TimelinePoint,
    age_secs: usize,
) -> (String, Option<(String, bool)>) {
    format_scrub_readout_localized(crate::i18n::Language::ZhCn, bin, age_secs)
}

pub(super) fn format_scrub_readout_localized(
    lang: crate::i18n::Language,
    bin: &TimelinePoint,
    age_secs: usize,
) -> (String, Option<(String, bool)>) {
    let prefix = if age_secs == 0 {
        crate::i18n::t(lang, "Now", "现在").to_owned()
    } else {
        format!("-{age_secs}s")
    };
    let main = if bin.down_bps == 0 && bin.up_bps == 0 && bin.other_bps > 0 {
        format!("{prefix} · {} · {} pps", speed(bin.other_bps), bin.pps)
    } else {
        format!(
            "{prefix} · ↑ {} · ↓ {} · {} pps",
            speed(bin.up_bps),
            speed(bin.down_bps),
            bin.pps
        )
    };
    let badge = if bin.errors > 0 {
        Some((
            if lang.is_en() {
                format!("{} err", bin.errors)
            } else {
                format!("{} 异常", bin.errors)
            },
            true,
        ))
    } else if bin.warnings > 0 {
        Some((
            if lang.is_en() {
                format!("{} warn", bin.warnings)
            } else {
                format!("{} 警告", bin.warnings)
            },
            false,
        ))
    } else if bin.marked {
        Some((
            crate::i18n::t(lang, "◆ Marked", "◆ 已标记").to_owned(),
            false,
        ))
    } else {
        None
    };
    (main, badge)
}

#[derive(Clone, Copy)]
struct Rgba(f64, f64, f64, f64);

impl Rgba {
    fn color(self) -> Retained<NSColor> {
        NSColor::colorWithSRGBRed_green_blue_alpha(self.0, self.1, self.2, self.3)
    }

    const fn with_alpha(self, alpha: f64) -> Self {
        Self(self.0, self.1, self.2, alpha)
    }

    const fn scale_alpha(self, factor: f64) -> Self {
        Self(self.0, self.1, self.2, self.3 * factor)
    }
}

struct Palette {
    card_bg: Rgba,
    card_hover_bg: Rgba,
    card_border: Rgba,
    card_hover_border: Rgba,
    node_bg: Rgba,
    pill_bg: Rgba,
    pill_hover: Rgba,
    pill_disabled: Rgba,
    badge_bg: Rgba,
    segment_active_bg: Rgba,
    separator: Rgba,
    grid_line: Rgba,
    scrub_line: Rgba,
    scrub_center: Rgba,
    text_primary: Rgba,
    text_secondary: Rgba,
    text_tertiary: Rgba,
    text_disabled: Rgba,
    accent: Rgba,
    accent_soft: Rgba,
    down: Rgba,
    up: Rgba,
    pps: Rgba,
    down_fill_top: Rgba,
    down_fill_bottom: Rgba,
    up_fill_top: Rgba,
    up_fill_bottom: Rgba,
    pps_fill_top: Rgba,
    pps_fill_bottom: Rgba,
    danger: Rgba,
    danger_soft: Rgba,
    danger_hover: Rgba,
    warning: Rgba,
    warning_soft: Rgba,
    success: Rgba,
    success_soft: Rgba,
    proto_tls: Rgba,
    proto_quic: Rgba,
    proto_tcp: Rgba,
    proto_dns: Rgba,
    proto_udp: Rgba,
    proto_icmp: Rgba,
    proto_other: Rgba,
    watch_colors: [Rgba; 6],
}

impl Palette {
    fn for_dark(dark: bool) -> Self {
        if dark {
            let down = Rgba(0.28, 0.66, 1.0, 1.0);
            let up = Rgba(0.22, 0.84, 0.60, 1.0);
            let pps = Rgba(0.54, 0.56, 1.0, 1.0);
            Self {
                card_bg: Rgba(1.0, 1.0, 1.0, 0.068),
                card_hover_bg: Rgba(1.0, 1.0, 1.0, 0.105),
                card_border: Rgba(1.0, 1.0, 1.0, 0.105),
                card_hover_border: Rgba(0.32, 0.66, 1.0, 0.44),
                node_bg: Rgba(1.0, 1.0, 1.0, 0.072),
                pill_bg: Rgba(1.0, 1.0, 1.0, 0.075),
                pill_hover: Rgba(1.0, 1.0, 1.0, 0.145),
                pill_disabled: Rgba(1.0, 1.0, 1.0, 0.035),
                badge_bg: Rgba(1.0, 1.0, 1.0, 0.10),
                segment_active_bg: Rgba(1.0, 1.0, 1.0, 0.18),
                separator: Rgba(1.0, 1.0, 1.0, 0.085),
                grid_line: Rgba(1.0, 1.0, 1.0, 0.085),
                scrub_line: Rgba(0.92, 0.95, 1.0, 0.50),
                scrub_center: Rgba(0.14, 0.16, 0.20, 1.0),
                text_primary: Rgba(0.96, 0.97, 0.99, 0.96),
                text_secondary: Rgba(0.84, 0.87, 0.92, 0.74),
                text_tertiary: Rgba(0.75, 0.79, 0.86, 0.50),
                text_disabled: Rgba(0.75, 0.79, 0.86, 0.32),
                accent: Rgba(0.32, 0.66, 1.0, 1.0),
                accent_soft: Rgba(0.24, 0.56, 1.0, 0.18),
                down,
                up,
                pps,
                down_fill_top: down.with_alpha(0.28),
                down_fill_bottom: down.with_alpha(0.02),
                up_fill_top: up.with_alpha(0.18),
                up_fill_bottom: up.with_alpha(0.01),
                pps_fill_top: pps.with_alpha(0.28),
                pps_fill_bottom: pps.with_alpha(0.02),
                danger: Rgba(1.0, 0.43, 0.41, 1.0),
                danger_soft: Rgba(1.0, 0.34, 0.32, 0.17),
                danger_hover: Rgba(1.0, 0.34, 0.32, 0.28),
                warning: Rgba(1.0, 0.76, 0.28, 1.0),
                warning_soft: Rgba(1.0, 0.70, 0.20, 0.16),
                success: Rgba(0.26, 0.84, 0.52, 1.0),
                success_soft: Rgba(0.22, 0.78, 0.48, 0.16),
                proto_tls: down,
                proto_quic: Rgba(0.22, 0.82, 0.86, 1.0),
                proto_tcp: Rgba(0.56, 0.60, 0.98, 1.0),
                proto_dns: Rgba(0.76, 0.52, 0.98, 1.0),
                proto_udp: Rgba(0.98, 0.72, 0.28, 1.0),
                proto_icmp: Rgba(1.0, 0.52, 0.36, 1.0),
                proto_other: Rgba(0.62, 0.66, 0.74, 1.0),
                watch_colors: [
                    Rgba(0.34, 0.66, 1.0, 1.0),  // Blue
                    Rgba(0.22, 0.84, 0.60, 1.0), // Emerald
                    Rgba(0.98, 0.72, 0.26, 1.0), // Amber
                    Rgba(0.74, 0.52, 1.0, 1.0),  // Violet
                    Rgba(1.0, 0.46, 0.62, 1.0),  // Rose
                    Rgba(0.20, 0.82, 0.88, 1.0), // Cyan
                ],
            }
        } else {
            let down = Rgba(0.06, 0.48, 0.92, 1.0);
            let up = Rgba(0.06, 0.64, 0.45, 1.0);
            let pps = Rgba(0.32, 0.36, 0.86, 1.0);
            Self {
                card_bg: Rgba(1.0, 1.0, 1.0, 0.64),
                card_hover_bg: Rgba(1.0, 1.0, 1.0, 0.84),
                card_border: Rgba(0.08, 0.13, 0.22, 0.095),
                card_hover_border: Rgba(0.06, 0.44, 0.88, 0.36),
                node_bg: Rgba(1.0, 1.0, 1.0, 0.78),
                pill_bg: Rgba(1.0, 1.0, 1.0, 0.68),
                pill_hover: Rgba(0.08, 0.44, 0.88, 0.11),
                pill_disabled: Rgba(0.08, 0.12, 0.18, 0.045),
                badge_bg: Rgba(0.08, 0.14, 0.24, 0.075),
                segment_active_bg: Rgba(1.0, 1.0, 1.0, 0.92),
                separator: Rgba(0.08, 0.13, 0.22, 0.085),
                grid_line: Rgba(0.08, 0.13, 0.22, 0.085),
                scrub_line: Rgba(0.14, 0.20, 0.30, 0.42),
                scrub_center: Rgba(1.0, 1.0, 1.0, 1.0),
                text_primary: Rgba(0.09, 0.12, 0.17, 0.95),
                text_secondary: Rgba(0.18, 0.23, 0.30, 0.72),
                text_tertiary: Rgba(0.24, 0.30, 0.38, 0.52),
                text_disabled: Rgba(0.24, 0.30, 0.38, 0.32),
                accent: Rgba(0.06, 0.44, 0.88, 1.0),
                accent_soft: Rgba(0.06, 0.44, 0.88, 0.13),
                down,
                up,
                pps,
                down_fill_top: down.with_alpha(0.22),
                down_fill_bottom: down.with_alpha(0.02),
                up_fill_top: up.with_alpha(0.15),
                up_fill_bottom: up.with_alpha(0.01),
                pps_fill_top: pps.with_alpha(0.22),
                pps_fill_bottom: pps.with_alpha(0.02),
                danger: Rgba(0.84, 0.20, 0.20, 1.0),
                danger_soft: Rgba(0.84, 0.20, 0.20, 0.12),
                danger_hover: Rgba(0.84, 0.20, 0.20, 0.20),
                warning: Rgba(0.76, 0.46, 0.04, 1.0),
                warning_soft: Rgba(0.86, 0.56, 0.06, 0.13),
                success: Rgba(0.09, 0.58, 0.33, 1.0),
                success_soft: Rgba(0.09, 0.58, 0.33, 0.11),
                proto_tls: down,
                proto_quic: Rgba(0.04, 0.58, 0.68, 1.0),
                proto_tcp: Rgba(0.36, 0.40, 0.84, 1.0),
                proto_dns: Rgba(0.56, 0.28, 0.84, 1.0),
                proto_udp: Rgba(0.82, 0.50, 0.05, 1.0),
                proto_icmp: Rgba(0.84, 0.34, 0.16, 1.0),
                proto_other: Rgba(0.46, 0.51, 0.58, 1.0),
                watch_colors: [
                    Rgba(0.08, 0.45, 0.88, 1.0), // Blue
                    Rgba(0.06, 0.60, 0.43, 1.0), // Emerald
                    Rgba(0.80, 0.46, 0.04, 1.0), // Amber
                    Rgba(0.52, 0.26, 0.84, 1.0), // Violet
                    Rgba(0.82, 0.18, 0.40, 1.0), // Rose
                    Rgba(0.04, 0.55, 0.66, 1.0), // Cyan
                ],
            }
        }
    }

    fn protocol_color(&self, kind: ProtocolKind) -> Rgba {
        match kind {
            ProtocolKind::Tls => self.proto_tls,
            ProtocolKind::Quic => self.proto_quic,
            ProtocolKind::Tcp => self.proto_tcp,
            ProtocolKind::Dns => self.proto_dns,
            ProtocolKind::Udp => self.proto_udp,
            ProtocolKind::Icmp => self.proto_icmp,
            ProtocolKind::Other => self.proto_other,
        }
    }

    fn watch_color(&self, color_idx: u8) -> Rgba {
        self.watch_colors[(color_idx as usize) % self.watch_colors.len()]
    }
}

#[derive(Default)]
struct DashboardState {
    model: DashboardModel,
    layout: Layout,
    hovered: Option<HoverTarget>,
    timeline_pps_mode: bool,
    topology_collapsed: bool,
    popover_pinned: bool,
    copy_flash_until: Option<Instant>,
}

define_class!(
    // SAFETY: AppKit NSView subclass confined to the main thread.
    #[unsafe(super(NSView, NSResponder, NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = RefCell<Box<DashboardState>>]
    struct DashboardView;

    unsafe impl NSObjectProtocol for DashboardView {}

    impl DashboardView {
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }

        #[unsafe(method(acceptsFirstMouse:))]
        fn accepts_first_mouse(&self, _event: Option<&NSEvent>) -> bool {
            true
        }

        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, _dirty_rect: NSRect) {
            let view: &NSView = self;
            let appearance_name = view.effectiveAppearance().name();
            let dark = appearance_name.isEqualToString(unsafe { NSAppearanceNameDarkAqua })
                || appearance_name.isEqualToString(unsafe { NSAppearanceNameVibrantDark })
                || appearance_name.to_string().contains("Dark");
            let palette = Palette::for_dark(dark);
            if let Ok(state) = self.ivars().try_borrow() {
                let copied_flash = state
                    .copy_flash_until
                    .is_some_and(|until| Instant::now() < until);
                draw_dashboard(
                    &state.model,
                    &state.layout,
                    state.hovered,
                    state.timeline_pps_mode,
                    state.popover_pinned,
                    copied_flash,
                    &palette,
                );
            }
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            self.update_hover_from_event(event);
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, event: &NSEvent) {
            self.update_hover_from_event(event);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            let changed = if let Ok(mut state) = self.ivars().try_borrow_mut() {
                state.hovered.take().is_some()
            } else {
                false
            };
            if changed {
                let view: &NSView = self;
                view.setNeedsDisplay(true);
            }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let view: &NSView = self;
            let pt = view.convertPoint_fromView(event.locationInWindow(), None);
            let hit = self
                .ivars()
                .try_borrow()
                .ok()
                .and_then(|state| state.layout.hit_test(&state.model, pt.x, pt.y));
            let Some((target, hit_tag)) = hit else {
                return;
            };

            match target {
                HoverTarget::TimelineMetricToggle => {
                    if let Ok(mut state) = self.ivars().try_borrow_mut() {
                        state.timeline_pps_mode = !state.timeline_pps_mode;
                    }
                    view.setNeedsDisplay(true);
                    return;
                }
                HoverTarget::ToggleTopologyCollapse => {
                    if let Ok(mut state) = self.ivars().try_borrow_mut() {
                        state.topology_collapsed = !state.topology_collapsed;
                        state.layout = Layout::compute(&state.model, state.topology_collapsed);
                        state.hovered = state
                            .layout
                            .hit_test(&state.model, pt.x, pt.y)
                            .map(|(t, _)| t);
                    }
                    view.setNeedsDisplay(true);
                    let mtm = self.mtm();
                    if let Some(delegate) = NSApplication::sharedApplication(mtm).delegate() {
                        let object: &AnyObject = (*delegate).as_ref();
                        if let Some(delegate) = object.downcast_ref::<Delegate>() {
                            // SAFETY: Delegate declares syncPopoverLayout with no arguments.
                            let _: () = unsafe { msg_send![delegate, syncPopoverLayout] };
                        }
                    }
                    return;
                }
                _ => {}
            }

            let Some(tag) = hit_tag else {
                return;
            };
            let mtm = self.mtm();
            if let Some(delegate) = NSApplication::sharedApplication(mtm).delegate() {
                let object: &AnyObject = (*delegate).as_ref();
                if let Some(delegate) = object.downcast_ref::<Delegate>() {
                    // SAFETY: Delegate declares performDashboardAction: taking isize (NSInteger).
                    let _: () = unsafe { msg_send![delegate, performDashboardAction: tag] };
                }
            }
        }
    }
);

impl DashboardView {
    fn update_hover_from_event(&self, event: &NSEvent) {
        let view: &NSView = self;
        let pt = view.convertPoint_fromView(event.locationInWindow(), None);
        let changed = if let Ok(mut state) = self.ivars().try_borrow_mut() {
            let next = state
                .layout
                .hit_test(&state.model, pt.x, pt.y)
                .map(|(target, _)| target);
            if state.hovered != next {
                state.hovered = next;
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            view.setNeedsDisplay(true);
        }
    }
}

pub(super) struct PopoverAnchor {
    popover: Retained<NSPopover>,
    anchor_window: Retained<NSWindow>,
}

impl PopoverAnchor {
    pub(super) fn show(&self, mtm: MainThreadMarker, button: Option<&NSStatusBarButton>) -> bool {
        #[allow(deprecated)]
        NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);

        if let Some(button) = button {
            if let Some(safe_bounds) = on_screen_button_bounds(mtm, button) {
                self.anchor_window.orderOut(None);
                let view: &NSView = button;
                self.popover.showRelativeToRect_ofView_preferredEdge(
                    safe_bounds,
                    view,
                    NSRectEdge::MinY,
                );
                if self.popover.isShown() {
                    return true;
                }
            }
        }

        // Fallback for off-screen / menu-bar-manager-hosted status items (e.g. Thaw / Ice):
        // anchor a 1x1 transparent borderless window right below the menu bar at the cursor X.
        let mouse = NSEvent::mouseLocation();
        let origin = fallback_anchor_origin(mtm, mouse);
        self.anchor_window.setFrame_display(
            NSRect::new(origin, NSSize::new(1.0, 1.0)),
            false,
        );
        self.anchor_window.orderFrontRegardless();
        if let Some(content) = self.anchor_window.contentView() {
            self.popover.showRelativeToRect_ofView_preferredEdge(
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1.0, 1.0)),
                &content,
                NSRectEdge::MinY,
            );
        }
        if !self.popover.isShown() {
            self.anchor_window.orderOut(None);
            false
        } else {
            true
        }
    }

    pub(super) fn close(&self) {
        self.popover.close();
        self.anchor_window.orderOut(None);
    }
}

pub(super) fn on_screen_button_bounds(
    mtm: MainThreadMarker,
    button: &NSStatusBarButton,
) -> Option<NSRect> {
    let raw = button.bounds();
    let safe_bounds = NSRect::new(
        NSPoint::new(0.0, 0.0),
        NSSize::new(raw.size.width.max(22.0), raw.size.height.max(22.0)),
    );
    let win = button.window()?;
    let in_win = button.convertRect_toView(safe_bounds, None);
    let in_screen = win.convertRectToScreen(in_win);
    rect_intersects_any_screen(mtm, in_screen).then_some(safe_bounds)
}

fn rect_intersects_rect(a: NSRect, b: NSRect) -> bool {
    let a_max_x = a.origin.x + a.size.width;
    let a_max_y = a.origin.y + a.size.height;
    let b_max_x = b.origin.x + b.size.width;
    let b_max_y = b.origin.y + b.size.height;
    a.origin.x < b_max_x && a_max_x > b.origin.x && a.origin.y < b_max_y && a_max_y > b.origin.y
}

fn rect_intersects_any_screen(mtm: MainThreadMarker, rect: NSRect) -> bool {
    if rect.size.width <= 0.0 || rect.size.height <= 0.0 {
        return false;
    }
    NSScreen::screens(mtm)
        .iter()
        .any(|screen| rect_intersects_rect(rect, screen.frame()))
}

fn fallback_anchor_origin(mtm: MainThreadMarker, mouse: NSPoint) -> NSPoint {
    let screens = NSScreen::screens(mtm);
    let chosen = screens
        .iter()
        .find(|s| {
            let f = s.frame();
            mouse.x >= f.origin.x
                && mouse.x <= f.origin.x + f.size.width
                && mouse.y >= f.origin.y
                && mouse.y <= f.origin.y + f.size.height
        })
        .or_else(|| NSScreen::mainScreen(mtm));
    if let Some(screen) = chosen {
        let frame = screen.frame();
        let visible = screen.visibleFrame();
        let min_x = frame.origin.x + 16.0;
        let max_x = (frame.origin.x + frame.size.width - 16.0).max(min_x);
        let x = mouse.x.clamp(min_x, max_x);
        let y = (visible.origin.y + visible.size.height).min(frame.origin.y + frame.size.height - 1.0);
        NSPoint::new(x, y)
    } else {
        mouse
    }
}

pub(super) struct PopoverHost {
    popover: Retained<NSPopover>,
    _controller: Retained<NSViewController>,
    effect_view: Retained<NSVisualEffectView>,
    dashboard_view: Retained<DashboardView>,
    anchor_window: Retained<NSWindow>,
    last_height: f64,
}

impl PopoverHost {
    pub(super) fn new(
        mtm: MainThreadMarker,
        delegate: &ProtocolObject<dyn NSPopoverDelegate>,
    ) -> Self {
        let initial_layout = Layout::default();
        let frame = NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(POPOVER_WIDTH, initial_layout.total_height),
        );
        let effect_view = NSVisualEffectView::initWithFrame(NSVisualEffectView::alloc(mtm), frame);
        effect_view.setMaterial(NSVisualEffectMaterial::Popover);
        effect_view.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
        effect_view.setState(NSVisualEffectState::Active);
        effect_view.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );

        let dashboard_view: Retained<DashboardView> = unsafe {
            let this = DashboardView::alloc(mtm)
                .set_ivars(RefCell::new(Box::new(DashboardState::default())));
            msg_send![super(this), initWithFrame: frame]
        };
        dashboard_view.setAutoresizingMask(
            NSAutoresizingMaskOptions::ViewWidthSizable
                | NSAutoresizingMaskOptions::ViewHeightSizable,
        );
        let tracking_options = NSTrackingAreaOptions::MouseEnteredAndExited
            | NSTrackingAreaOptions::MouseMoved
            | NSTrackingAreaOptions::ActiveAlways
            | NSTrackingAreaOptions::InVisibleRect;
        let owner: &AnyObject = &dashboard_view;
        let tracking_area = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(0.0, 0.0)),
                tracking_options,
                Some(owner),
                None,
            )
        };
        let dash_nsview: &NSView = &dashboard_view;
        dash_nsview.addTrackingArea(&tracking_area);
        effect_view.addSubview(dash_nsview);

        let controller = NSViewController::new(mtm);
        let effect_nsview: &NSView = &effect_view;
        controller.setView(effect_nsview);

        let popover = NSPopover::new(mtm);
        popover.setBehavior(NSPopoverBehavior::Transient);
        popover.setAnimates(true);
        popover.setContentSize(NSSize::new(POPOVER_WIDTH, initial_layout.total_height));
        popover.setContentViewController(Some(&controller));
        popover.setDelegate(Some(delegate));

        let anchor_rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1.0, 1.0));
        let anchor_window = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                anchor_rect,
                NSWindowStyleMask::Borderless,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        anchor_window.setOpaque(false);
        anchor_window.setBackgroundColor(Some(&NSColor::clearColor()));
        anchor_window.setHasShadow(false);
        anchor_window.setIgnoresMouseEvents(true);
        anchor_window.setLevel(NSStatusWindowLevel);
        anchor_window.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces
                | NSWindowCollectionBehavior::FullScreenAuxiliary,
        );
        unsafe {
            anchor_window.setReleasedWhenClosed(false);
        }

        Self {
            popover,
            _controller: controller,
            effect_view,
            dashboard_view,
            anchor_window,
            last_height: initial_layout.total_height,
        }
    }

    fn apply_height(&mut self, total_height: f64) -> bool {
        if (total_height - self.last_height).abs() > 0.5 {
            self.last_height = total_height;
            let size = NSSize::new(POPOVER_WIDTH, total_height);
            self.popover.setContentSize(size);
            self.effect_view.setFrameSize(size);
            let dash_nsview: &NSView = &self.dashboard_view;
            dash_nsview.setFrameSize(size);
            true
        } else {
            false
        }
    }

    pub(super) fn sync_size(&mut self) {
        let target_height = self
            .dashboard_view
            .ivars()
            .try_borrow()
            .ok()
            .map(|s| s.layout.total_height);
        if let Some(total_height) = target_height {
            self.apply_height(total_height);
        }
        let dash_nsview: &NSView = &self.dashboard_view;
        dash_nsview.setNeedsDisplay(true);
    }

    pub(super) fn update(&mut self, model: DashboardModel) {
        let (target_height, updated) =
            if let Ok(mut state) = self.dashboard_view.ivars().try_borrow_mut() {
                let layout = Layout::compute(&model, state.topology_collapsed);
                let total_height = layout.total_height;
                let height_changed = (total_height - self.last_height).abs() > 0.5;
                let flash_expired = state
                    .copy_flash_until
                    .is_some_and(|until| Instant::now() >= until);
                if flash_expired {
                    state.copy_flash_until = None;
                }
                if !height_changed && !flash_expired && state.model == model {
                    return;
                }
                state.hovered = sanitize_hover_target(
                    state.hovered,
                    &model,
                    &layout,
                    state.topology_collapsed,
                );
                state.model = model;
                state.layout = layout;
                (Some(total_height), true)
            } else {
                (None, false)
            };

        let resized = target_height.is_some_and(|h| self.apply_height(h));
        if updated || resized {
            let dash_nsview: &NSView = &self.dashboard_view;
            dash_nsview.setNeedsDisplay(true);
        }
    }

    pub(super) fn is_pinned(&self) -> bool {
        self.dashboard_view
            .ivars()
            .try_borrow()
            .is_ok_and(|s| s.popover_pinned)
    }

    pub(super) fn set_pinned(&self, pinned: bool) {
        self.popover.setBehavior(if pinned {
            NSPopoverBehavior::ApplicationDefined
        } else {
            NSPopoverBehavior::Transient
        });
        if let Ok(mut state) = self.dashboard_view.ivars().try_borrow_mut() {
            state.popover_pinned = pinned;
        }
        let dash_nsview: &NSView = &self.dashboard_view;
        dash_nsview.setNeedsDisplay(true);
    }

    pub(super) fn flash_copied(&self) {
        if let Ok(mut state) = self.dashboard_view.ivars().try_borrow_mut() {
            state.copy_flash_until = Some(Instant::now() + Duration::from_millis(1500));
        }
        let dash_nsview: &NSView = &self.dashboard_view;
        dash_nsview.setNeedsDisplay(true);
    }

    pub(super) fn topo_app_raw_name(&self, idx: usize) -> Option<String> {
        self.dashboard_view
            .ivars()
            .try_borrow()
            .ok()
            .and_then(|s| s.model.topo_apps.get(idx).map(|a| a.raw_name.clone()))
    }

    pub(super) fn topo_peer_labels(&self, idx: usize) -> Option<(String, String)> {
        self.dashboard_view
            .ivars()
            .try_borrow()
            .ok()
            .and_then(|s| {
                s.model
                    .topo_peers
                    .get(idx)
                    .map(|p| (p.raw_label.clone(), p.label.clone()))
            })
    }

    pub(super) fn on_closed(&self) {
        self.anchor_window.orderOut(None);
        let changed = if let Ok(mut state) = self.dashboard_view.ivars().try_borrow_mut() {
            let cleared_hover = state.hovered.take().is_some();
            let cleared_flash = state.copy_flash_until.take().is_some();
            cleared_hover || cleared_flash
        } else {
            false
        };
        if changed {
            let dash_nsview: &NSView = &self.dashboard_view;
            dash_nsview.setNeedsDisplay(true);
        }
    }

    pub(super) fn is_shown(&self) -> bool {
        self.popover.isShown()
    }

    pub(super) fn popover_handle(&self) -> Retained<NSPopover> {
        self.popover.clone()
    }

    pub(super) fn anchor_handle(&self) -> PopoverAnchor {
        PopoverAnchor {
            popover: self.popover.clone(),
            anchor_window: self.anchor_window.clone(),
        }
    }

    pub(super) fn clear_delegate(&self) {
        self.popover.setDelegate(None);
        self.anchor_window.orderOut(None);
    }
}

fn fill_rounded_rect(rect: RectF, radius: f64, fill: Rgba, border: Option<Rgba>) {
    if rect.w <= 0.0 || rect.h <= 0.0 {
        return;
    }
    let path = NSBezierPath::bezierPathWithRoundedRect_xRadius_yRadius(
        rect.to_ns(),
        radius,
        radius,
    );
    fill.color().setFill();
    path.fill();
    if let Some(stroke_rgba) = border {
        stroke_rgba.color().setStroke();
        path.setLineWidth(1.0);
        path.stroke();
    }
}

fn fill_circle(cx: f64, cy: f64, r: f64, fill: Rgba) {
    let rect = NSRect::new(NSPoint::new(cx - r, cy - r), NSSize::new(r * 2.0, r * 2.0));
    let path = NSBezierPath::bezierPathWithOvalInRect(rect);
    fill.color().setFill();
    path.fill();
}

fn draw_hollow_ring(cx: f64, cy: f64, r: f64, center_fill: Rgba, ring_stroke: Rgba, line_w: f64) {
    let rect = NSRect::new(NSPoint::new(cx - r, cy - r), NSSize::new(r * 2.0, r * 2.0));
    let path = NSBezierPath::bezierPathWithOvalInRect(rect);
    center_fill.color().setFill();
    path.fill();
    ring_stroke.color().setStroke();
    path.setLineWidth(line_w);
    path.stroke();
}

fn fill_diamond(cx: f64, cy: f64, r: f64, fill: Rgba) {
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(cx, cy - r));
    path.lineToPoint(NSPoint::new(cx + r, cy));
    path.lineToPoint(NSPoint::new(cx, cy + r));
    path.lineToPoint(NSPoint::new(cx - r, cy));
    path.closePath();
    fill.color().setFill();
    path.fill();
}

fn draw_line(x0: f64, y0: f64, x1: f64, y1: f64, width: f64, color: Rgba) {
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(x0, y0));
    path.lineToPoint(NSPoint::new(x1, y1));
    path.setLineWidth(width);
    color.color().setStroke();
    path.stroke();
}

fn draw_close_x(cx: f64, cy: f64, half: f64, width: f64, color: Rgba) {
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(cx - half, cy - half));
    path.lineToPoint(NSPoint::new(cx + half, cy + half));
    path.moveToPoint(NSPoint::new(cx + half, cy - half));
    path.lineToPoint(NSPoint::new(cx - half, cy + half));
    path.setLineWidth(width);
    path.setLineCapStyle(NSLineCapStyle::Round);
    color.color().setStroke();
    path.stroke();
}

fn measure_text_width(text: &str, font: &NSFont) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let keys: &[&NSAttributedStringKey] = &[unsafe { NSFontAttributeName }];
    let values: &[&AnyObject] = &[font];
    let attrs: Retained<NSDictionary<NSAttributedStringKey, AnyObject>> =
        NSDictionary::from_slices(keys, values);
    let ns_text = NSString::from_str(text);
    // SAFETY: `attrs` maps NSFontAttributeName to a valid NSFont.
    unsafe { ns_text.sizeWithAttributes(Some(&attrs)) }.width
}

fn draw_text(
    text: &str,
    rect: RectF,
    font: &NSFont,
    color: Rgba,
    align: NSTextAlignment,
    break_mode: NSLineBreakMode,
) {
    if rect.w <= 0.0 || rect.h <= 0.0 || text.is_empty() {
        return;
    }
    let paragraph = NSMutableParagraphStyle::new();
    paragraph.setAlignment(align);
    paragraph.setLineBreakMode(break_mode);
    let ns_color = color.color();
    let keys: &[&NSAttributedStringKey] = &[
        unsafe { NSFontAttributeName },
        unsafe { NSForegroundColorAttributeName },
        unsafe { NSParagraphStyleAttributeName },
    ];
    let values: &[&AnyObject] = &[font, &*ns_color, &*paragraph];
    let attrs: Retained<NSDictionary<NSAttributedStringKey, AnyObject>> =
        NSDictionary::from_slices(keys, values);
    let ns_text = NSString::from_str(text);
    // SAFETY: `attrs` dictionary maps NSAttributedStringKey keys to valid AppKit objects.
    let size = unsafe { ns_text.sizeWithAttributes(Some(&attrs)) };
    let draw_y = rect.y + (rect.h - size.height) * 0.5;
    let draw_rect = NSRect::new(
        NSPoint::new(rect.x, draw_y),
        NSSize::new(rect.w, size.height.max(1.0)),
    );
    // SAFETY: `attrs` dictionary maps NSAttributedStringKey keys to valid AppKit objects.
    unsafe {
        ns_text.drawInRect_withAttributes(draw_rect, Some(&attrs));
    }
}

fn configured_symbol(symbol: &str, pt: f64, tint: Rgba) -> Option<Retained<NSImage>> {
    let base = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol),
        None,
    )?;
    let size_cfg = NSImageSymbolConfiguration::configurationWithPointSize_weight_scale(
        pt,
        unsafe { NSFontWeightMedium },
        NSImageSymbolScale::Medium,
    );
    let color_cfg = NSImageSymbolConfiguration::configurationWithHierarchicalColor(&tint.color());
    let combined = size_cfg.configurationByApplyingConfiguration(&color_cfg);
    Some(base.imageWithSymbolConfiguration(&combined).unwrap_or(base))
}

fn draw_symbol(symbol: &str, center_x: f64, center_y: f64, pt: f64, tint: Rgba) {
    let Some(image) = configured_symbol(symbol, pt, tint) else {
        return;
    };
    let sz = image.size();
    let dst = NSRect::new(
        NSPoint::new(center_x - sz.width * 0.5, center_y - sz.height * 0.5),
        sz,
    );
    image.drawInRect(dst);
}

fn draw_icon_and_label_centered(
    rect: RectF,
    symbol: &str,
    symbol_pt: f64,
    gap: f64,
    label: &str,
    font: &NSFont,
    fg: Rgba,
) {
    let text_w = measure_text_width(label, font);
    if let Some(image) = configured_symbol(symbol, symbol_pt, fg) {
        let sz = image.size();
        let total_w = sz.width + gap + text_w;
        let max_inner_w = (rect.w - 8.0).max(8.0);
        let start_x = rect.x + ((rect.w - total_w.min(max_inner_w)) * 0.5).max(4.0);
        let icon_y = rect.y + (rect.h - sz.height) * 0.5;
        image.drawInRect(NSRect::new(NSPoint::new(start_x, icon_y), sz));
        let label_x = start_x + sz.width + gap;
        let label_w = (rect.x + rect.w - 4.0 - label_x).max(8.0);
        draw_text(
            label,
            RectF::new(label_x, rect.y, label_w, rect.h),
            font,
            fg,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );
    } else {
        draw_text(
            label,
            RectF::new(rect.x + 4.0, rect.y, rect.w - 8.0, rect.h),
            font,
            fg,
            NSTextAlignment::Center,
            NSLineBreakMode::ByTruncatingTail,
        );
    }
}

fn draw_series_fill(
    pts: &[(f64, f64)],
    segs: &[CubicSegment],
    plot: RectF,
    top_color: Rgba,
    bottom_color: Rgba,
) {
    let (Some(&first), Some(&last)) = (pts.first(), pts.last()) else {
        return;
    };
    let baseline = plot.y + plot.h;
    let area_path = NSBezierPath::bezierPath();
    area_path.moveToPoint(NSPoint::new(first.0, baseline));
    area_path.lineToPoint(NSPoint::new(first.0, first.1));
    for seg in segs {
        area_path.curveToPoint_controlPoint1_controlPoint2(
            NSPoint::new(seg.end.0, seg.end.1),
            NSPoint::new(seg.cp1.0, seg.cp1.1),
            NSPoint::new(seg.cp2.0, seg.cp2.1),
        );
    }
    area_path.lineToPoint(NSPoint::new(last.0, baseline));
    area_path.closePath();

    if let Some(grad) = NSGradient::initWithStartingColor_endingColor(
        NSGradient::alloc(),
        &top_color.color(),
        &bottom_color.color(),
    ) {
        NSGraphicsContext::saveGraphicsState_class();
        area_path.addClip();
        grad.drawFromPoint_toPoint_options(
            NSPoint::new(plot.x, plot.y),
            NSPoint::new(plot.x, baseline),
            NSGradientDrawingOptions::DrawsBeforeStartingLocation
                | NSGradientDrawingOptions::DrawsAfterEndingLocation,
        );
        NSGraphicsContext::restoreGraphicsState_class();
    }
}

fn draw_series_stroke(pts: &[(f64, f64)], segs: &[CubicSegment], width: f64, color: Rgba) {
    let Some(&first) = pts.first() else {
        return;
    };
    let line_path = NSBezierPath::bezierPath();
    line_path.moveToPoint(NSPoint::new(first.0, first.1));
    for seg in segs {
        line_path.curveToPoint_controlPoint1_controlPoint2(
            NSPoint::new(seg.end.0, seg.end.1),
            NSPoint::new(seg.cp1.0, seg.cp1.1),
            NSPoint::new(seg.cp2.0, seg.cp2.1),
        );
    }
    line_path.setLineWidth(width);
    line_path.setLineCapStyle(NSLineCapStyle::Round);
    line_path.setLineJoinStyle(NSLineJoinStyle::Round);
    color.color().setStroke();
    line_path.stroke();
}

fn draw_bipartite_edge(edge: &BipartiteEdge, width: f64, color: Rgba) {
    let path = NSBezierPath::bezierPath();
    path.moveToPoint(NSPoint::new(edge.start.0, edge.start.1));
    path.curveToPoint_controlPoint1_controlPoint2(
        NSPoint::new(edge.end.0, edge.end.1),
        NSPoint::new(edge.cp1.0, edge.cp1.1),
        NSPoint::new(edge.cp2.0, edge.cp2.1),
    );
    path.setLineWidth(width);
    path.setLineCapStyle(NSLineCapStyle::Round);
    color.color().setStroke();
    path.stroke();
}

fn sanitize_hover_target(
    hovered: Option<HoverTarget>,
    model: &DashboardModel,
    layout: &Layout,
    topology_collapsed: bool,
) -> Option<HoverTarget> {
    match hovered {
        Some(HoverTarget::InterfacePill) if !model.can_cycle_interface => None,
        Some(HoverTarget::ActionPill(i)) if model.actions.get(i).is_none_or(|a| !a.enabled) => None,
        Some(HoverTarget::ResetPeak) if model.chart_peak_bps == 0 => None,
        Some(HoverTarget::TimelineScrub(i))
            if !model.has_timeline_curve() || i >= model.timeline.len() =>
        {
            None
        }
        Some(HoverTarget::TimelineCard) if !model.can_open_last_minute => None,
        Some(HoverTarget::WatchRow(i) | HoverTarget::WatchUnpin(i))
            if i >= model.watches.len() =>
        {
            None
        }
        Some(HoverTarget::TopoApp(i) | HoverTarget::PinTopoApp(i))
            if topology_collapsed || i >= model.topo_apps.len() =>
        {
            None
        }
        Some(HoverTarget::TopoPeer(j) | HoverTarget::PinTopoPeer(j))
            if topology_collapsed || j >= model.topo_peers.len() =>
        {
            None
        }
        Some(HoverTarget::ClearAlerts) if layout.clear_alerts_btn.is_none() => None,
        other => other,
    }
}

fn draw_grid_tick_labels(ticks: &[(f64, String)], plot: RectF, font: &NSFont, color: Rgba) {
    let top_gy = ticks.first().map(|(norm, _)| plot_y_for_norm(*norm, plot));
    for (idx, (norm, label)) in ticks.iter().enumerate() {
        let gy = plot_y_for_norm(*norm, plot);
        if !grid_tick_label_visible(idx, gy, top_gy) {
            continue;
        }
        draw_text(
            label,
            RectF::new(plot.x, gy + 1.0, 80.0, 11.0),
            font,
            color,
            NSTextAlignment::Left,
            NSLineBreakMode::ByClipping,
        );
    }
}

fn draw_dashboard(
    model: &DashboardModel,
    layout: &Layout,
    hovered: Option<HoverTarget>,
    timeline_pps_mode: bool,
    popover_pinned: bool,
    copied_flash: bool,
    p: &Palette,
) {
    let f_title = NSFont::systemFontOfSize_weight(13.0, unsafe { NSFontWeightSemibold });
    let f_pill_label = NSFont::systemFontOfSize_weight(11.0, unsafe { NSFontWeightMedium });
    let f_quit = NSFont::systemFontOfSize_weight(10.5, unsafe { NSFontWeightMedium });
    let f_elapsed =
        NSFont::monospacedDigitSystemFontOfSize_weight(10.5, unsafe { NSFontWeightMedium });
    let f_iface =
        NSFont::monospacedDigitSystemFontOfSize_weight(10.0, unsafe { NSFontWeightMedium });
    let f_kpi_caption = NSFont::systemFontOfSize_weight(9.5, unsafe { NSFontWeightSemibold });
    let f_kpi_rate =
        NSFont::monospacedDigitSystemFontOfSize_weight(12.0, unsafe { NSFontWeightBold });
    let f_mono_small =
        NSFont::monospacedDigitSystemFontOfSize_weight(9.5, unsafe { NSFontWeightRegular });
    let f_mono_med =
        NSFont::monospacedDigitSystemFontOfSize_weight(9.5, unsafe { NSFontWeightMedium });
    let f_micro =
        NSFont::monospacedDigitSystemFontOfSize_weight(8.5, unsafe { NSFontWeightRegular });
    let f_micro_med = NSFont::systemFontOfSize_weight(8.5, unsafe { NSFontWeightMedium });
    let f_micro_bold = NSFont::systemFontOfSize_weight(7.5, unsafe { NSFontWeightBold });
    let f_section = NSFont::systemFontOfSize_weight(11.0, unsafe { NSFontWeightSemibold });
    let f_watch_name = NSFont::systemFontOfSize_weight(10.5, unsafe { NSFontWeightMedium });
    let f_node = NSFont::systemFontOfSize_weight(9.5, unsafe { NSFontWeightMedium });
    let f_kpi_err_val =
        NSFont::monospacedDigitSystemFontOfSize_weight(11.0, unsafe { NSFontWeightBold });
    let f_alert = NSFont::systemFontOfSize_weight(10.0, unsafe { NSFontWeightMedium });
    let f_feed_sum = NSFont::systemFontOfSize_weight(9.5, unsafe { NSFontWeightMedium });
    let f_feed_end =
        NSFont::monospacedDigitSystemFontOfSize_weight(9.0, unsafe { NSFontWeightRegular });
    let f_chart_tick =
        NSFont::monospacedDigitSystemFontOfSize_weight(9.0, unsafe { NSFontWeightRegular });

    // =========================================================================
    // Band 1a — Crisp Header (28pt): status dot + title + interface/IP pill + elapsed + Quit
    // =========================================================================
    let dot_cx = layout.header.x + 6.0;
    let dot_cy = layout.header.y + layout.header.h * 0.5;
    let (dot_color, halo_color) = match model.phase {
        Phase::Live => (p.success, Some(p.success_soft)),
        Phase::Request | Phase::Stopping | Phase::Saving => (p.warning, Some(p.warning_soft)),
        Phase::Idle => {
            if model.has_error_state {
                (p.danger, Some(p.danger_soft))
            } else {
                (p.text_tertiary, None)
            }
        }
    };
    if let Some(halo) = halo_color {
        fill_circle(dot_cx, dot_cy, 6.5, halo);
    }
    fill_circle(dot_cx, dot_cy, 3.6, dot_color);

    draw_text(
        &model.status_title,
        layout.title_rect,
        &f_title,
        p.text_primary,
        NSTextAlignment::Left,
        NSLineBreakMode::ByTruncatingTail,
    );

    // Interface + Local IP pill (clickable only in Phase::Idle)
    let iface_hovered = hovered == Some(HoverTarget::InterfacePill) && model.can_cycle_interface;
    let (iface_bg, iface_border, iface_fg) = if iface_hovered {
        (p.accent_soft, Some(p.accent.with_alpha(0.65)), p.accent)
    } else if model.can_cycle_interface {
        (p.pill_bg, Some(p.card_border), p.text_secondary)
    } else {
        (p.badge_bg, None, p.text_secondary)
    };
    fill_rounded_rect(layout.interface_pill, 6.0, iface_bg, iface_border);
    draw_text(
        &model.interface_pill_text,
        RectF::new(
            layout.interface_pill.x + 6.0,
            layout.interface_pill.y,
            (layout.interface_pill.w - 12.0).max(12.0),
            layout.interface_pill.h,
        ),
        &f_iface,
        iface_fg,
        NSTextAlignment::Center,
        NSLineBreakMode::ByTruncatingMiddle,
    );

    let can_show_copied_pill = copied_flash
        && (model.show_elapsed
            || layout.interface_pill.x + layout.interface_pill.w + 4.0 <= layout.elapsed_badge.x);
    if can_show_copied_pill {
        fill_rounded_rect(
            layout.elapsed_badge,
            6.0,
            p.success_soft,
            Some(p.success.with_alpha(0.65)),
        );
        draw_text(
            crate::i18n::t(model.lang, "Copied", "已复制"),
            layout.elapsed_badge,
            &f_quit,
            p.success,
            NSTextAlignment::Center,
            NSLineBreakMode::ByClipping,
        );
    } else if model.show_elapsed {
        fill_rounded_rect(layout.elapsed_badge, 6.0, p.badge_bg, None);
        draw_text(
            &model.elapsed_text,
            layout.elapsed_badge,
            &f_elapsed,
            p.text_secondary,
            NSTextAlignment::Center,
            NSLineBreakMode::ByClipping,
        );
    }

    let copy_hovered = hovered == Some(HoverTarget::CopySummary);
    let (copy_bg, copy_border, copy_fg, copy_sym) = if copied_flash {
        (p.success_soft, Some(p.success), p.success, "checkmark")
    } else if copy_hovered {
        (
            p.accent_soft,
            Some(p.accent.with_alpha(0.65)),
            p.accent,
            "doc.on.doc",
        )
    } else {
        (p.pill_bg, Some(p.card_border), p.text_secondary, "doc.on.doc")
    };
    fill_rounded_rect(layout.copy_btn, 11.0, copy_bg, copy_border);
    draw_symbol(
        copy_sym,
        layout.copy_btn.x + layout.copy_btn.w * 0.5,
        layout.copy_btn.y + layout.copy_btn.h * 0.5,
        9.5,
        copy_fg,
    );

    let pin_hovered = hovered == Some(HoverTarget::TogglePopoverPin);
    let (pin_bg, pin_border, pin_fg, pin_sym) = if popover_pinned {
        (
            if pin_hovered {
                p.accent.with_alpha(0.24)
            } else {
                p.accent_soft
            },
            Some(p.accent),
            p.accent,
            "pin.fill",
        )
    } else if pin_hovered {
        (p.accent_soft, Some(p.accent.with_alpha(0.65)), p.accent, "pin")
    } else {
        (p.pill_bg, Some(p.card_border), p.text_secondary, "pin")
    };
    fill_rounded_rect(layout.pin_btn, 11.0, pin_bg, pin_border);
    draw_symbol(
        pin_sym,
        layout.pin_btn.x + layout.pin_btn.w * 0.5,
        layout.pin_btn.y + layout.pin_btn.h * 0.5,
        9.5,
        pin_fg,
    );

    let quit_hovered = hovered == Some(HoverTarget::Quit);
    let (quit_bg, quit_border, quit_fg) = if model.quit_in_progress {
        (
            if quit_hovered {
                p.danger_hover
            } else {
                p.danger_soft
            },
            Some(p.danger),
            p.danger,
        )
    } else if quit_hovered {
        (p.danger_soft, Some(p.danger), p.danger)
    } else {
        (p.pill_bg, Some(p.card_border), p.text_secondary)
    };
    fill_rounded_rect(layout.quit_pill, 11.0, quit_bg, quit_border);
    draw_text(
        model.quit_label,
        layout.quit_pill,
        &f_quit,
        quit_fg,
        NSTextAlignment::Center,
        NSLineBreakMode::ByClipping,
    );

    // =========================================================================
    // Band 1b — Sleek Compact Horizontal Action Strip (32pt, icon + label side-by-side)
    // =========================================================================
    for (idx, (rect, action)) in layout.action_pills.iter().zip(&model.actions).enumerate() {
        let is_hover = hovered == Some(HoverTarget::ActionPill(idx));
        let (bg, border, fg) = if !action.enabled {
            (p.pill_disabled, Some(p.separator), p.text_disabled)
        } else {
            match action.tone {
                PillTone::Danger => (
                    if is_hover {
                        p.danger_hover
                    } else {
                        p.danger_soft
                    },
                    Some(p.danger),
                    p.danger,
                ),
                PillTone::Accent => (
                    if is_hover {
                        p.accent.with_alpha(0.24)
                    } else {
                        p.accent_soft
                    },
                    Some(p.accent),
                    p.accent,
                ),
                PillTone::Success => (
                    if is_hover {
                        p.success.with_alpha(0.24)
                    } else {
                        p.success_soft
                    },
                    Some(p.success),
                    p.success,
                ),
                PillTone::Neutral => (
                    if is_hover { p.pill_hover } else { p.pill_bg },
                    Some(p.card_border),
                    p.text_primary,
                ),
            }
        };
        fill_rounded_rect(*rect, 8.0, bg, border);
        draw_icon_and_label_centered(*rect, action.symbol, 11.0, 4.0, action.label, &f_pill_label, fg);
    }

    // Optional slim warning/error banner (22pt)
    if let (Some(rect), Some(alert)) = (layout.alert_pill, model.alert.as_ref()) {
        let (bg, border, fg) = if alert.is_error {
            (p.danger_soft, Some(p.danger), p.danger)
        } else {
            (p.warning_soft, Some(p.warning), p.warning)
        };
        fill_rounded_rect(rect, 7.0, bg, border);
        draw_text(
            &alert.text,
            RectF::new(rect.x + 10.0, rect.y, rect.w - 20.0, rect.h),
            &f_alert,
            fg,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );
    }

    // =========================================================================
    // Band 2 — Card 1: Clean Overview (4-Column KPI Row) + Dual-Metric 60s Timeline (156pt)
    // =========================================================================
    let tc = layout.timeline_card;
    let plot = layout.chart_plot;
    let timeline_card_hover = hovered == Some(HoverTarget::TimelineCard);
    fill_rounded_rect(
        tc,
        11.0,
        if timeline_card_hover {
            p.card_hover_bg
        } else {
            p.card_bg
        },
        Some(if timeline_card_hover {
            p.card_hover_border
        } else {
            p.card_border
        }),
    );

    // Top 4-column KPI row (42pt tall, y = tc.y + 2..tc.y + 44)
    let has_split = model.other_bps == 0 || model.down_bps > 0 || model.up_bps > 0;
    let up_rate_text = if has_split {
        speed(model.up_bps)
    } else {
        "—".to_owned()
    };
    let down_rate_text = if has_split {
        speed(model.down_bps)
    } else {
        "—".to_owned()
    };
    let lang = model.lang;
    let (down_cum_text, up_cum_text) = format_cumulative_totals_localized(
        lang,
        model.down_total,
        model.up_total,
        model.other_total,
    );
    let peak_hovered = hovered == Some(HoverTarget::ResetPeak) && model.chart_peak_bps > 0;
    let peak_sub = if peak_hovered {
        crate::i18n::t(lang, "↺ Reset Peak", "↺ 重置峰值").to_owned()
    } else if lang.is_en() {
        format!("Peak {}", speed(model.chart_peak_bps))
    } else {
        format!("峰值 {}", speed(model.chart_peak_bps))
    };
    let pps_val = format!("{} pps", format_count(model.current_pps));
    let flows_sub = if lang.is_en() {
        format!("{} flows", format_count(model.active_flows as u64))
    } else {
        format!("{} 连接", format_count(model.active_flows as u64))
    };

    let kpi_cols = [
        (
            crate::i18n::t(lang, "↑ Upload", "↑ 上行"),
            p.up,
            up_rate_text,
            up_cum_text,
            p.text_tertiary,
        ),
        (
            crate::i18n::t(lang, "↓ Download", "↓ 下行"),
            p.down,
            down_rate_text,
            down_cum_text,
            p.text_tertiary,
        ),
        (
            crate::i18n::t(lang, "Total Rate", "总速率"),
            p.text_secondary,
            speed(model.total_bps),
            peak_sub,
            if peak_hovered {
                p.accent
            } else {
                p.text_tertiary
            },
        ),
        (
            crate::i18n::t(lang, "Packet Rate", "包速率"),
            p.text_secondary,
            pps_val,
            flows_sub,
            p.text_tertiary,
        ),
    ];
    let kpi_x0 = tc.x + 8.0;
    let kpi_col_w = (tc.w - 16.0) / 4.0;
    for (col_idx, (title, title_color, val, sub, sub_color)) in kpi_cols.iter().enumerate() {
        let cx = kpi_x0 + (col_idx as f64) * kpi_col_w;
        if col_idx > 0 {
            draw_line(cx, tc.y + 8.0, cx, tc.y + 38.0, 0.5, p.separator);
        }
        let pad_x = cx + 5.0;
        let w = kpi_col_w - 10.0;
        draw_text(
            title,
            RectF::new(pad_x, tc.y + 5.0, w, 12.0),
            &f_kpi_caption,
            *title_color,
            NSTextAlignment::Left,
            NSLineBreakMode::ByClipping,
        );
        draw_text(
            val,
            RectF::new(pad_x, tc.y + 17.0, w, 15.0),
            &f_kpi_rate,
            p.text_primary,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );
        draw_text(
            sub,
            RectF::new(pad_x, tc.y + 32.0, w, 11.0),
            &f_micro,
            *sub_color,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );
    }

    draw_line(
        tc.x + 10.0,
        tc.y + 45.0,
        tc.x + tc.w - 10.0,
        tc.y + 45.0,
        0.5,
        p.separator,
    );

    // Timeline Sub-Header (18pt, y = tc.y + 48..tc.y + 66)
    let toggle = layout.timeline_metric_toggle;
    let toggle_hover = hovered == Some(HoverTarget::TimelineMetricToggle);
    fill_rounded_rect(
        toggle,
        5.0,
        p.badge_bg,
        Some(if toggle_hover {
            p.accent.with_alpha(0.55)
        } else {
            p.separator
        }),
    );
    let half_w = (toggle.w - 4.0) * 0.5;
    let bytes_seg = RectF::new(toggle.x + 2.0, toggle.y + 1.5, half_w, toggle.h - 3.0);
    let pps_seg = RectF::new(
        toggle.x + 2.0 + half_w,
        toggle.y + 1.5,
        half_w,
        toggle.h - 3.0,
    );
    if !timeline_pps_mode {
        fill_rounded_rect(bytes_seg, 3.5, p.segment_active_bg, None);
    } else {
        fill_rounded_rect(pps_seg, 3.5, p.segment_active_bg, None);
    }
    draw_text(
        crate::i18n::t(lang, "Rate", "速率"),
        bytes_seg,
        &f_micro_med,
        if !timeline_pps_mode {
            p.text_primary
        } else {
            p.text_tertiary
        },
        NSTextAlignment::Center,
        NSLineBreakMode::ByClipping,
    );
    draw_text(
        crate::i18n::t(lang, "PPS", "包数"),
        pps_seg,
        &f_micro_med,
        if timeline_pps_mode {
            p.text_primary
        } else {
            p.text_tertiary
        },
        NSTextAlignment::Center,
        NSLineBreakMode::ByClipping,
    );

    let sub_left_x = tc.x + 12.0;
    let sub_avail_w = (toggle.x - 6.0 - sub_left_x).max(60.0);
    let has_curve = model.has_timeline_curve();
    let scrub_idx = match hovered {
        Some(HoverTarget::TimelineScrub(idx)) if has_curve && idx < model.timeline.len() => {
            Some(idx)
        }
        _ => None,
    };
    if let Some(idx) = scrub_idx {
        let bin = &model.timeline[idx];
        let age_secs = model.timeline.len().saturating_sub(1 + idx);
        let (readout, badge) = format_scrub_readout_localized(lang, bin, age_secs);
        let badge_w = if badge.is_some() { 54.0 } else { 0.0 };
        let main_w = (sub_avail_w - badge_w - if badge.is_some() { 4.0 } else { 0.0 }).max(40.0);
        draw_text(
            &readout,
            RectF::new(sub_left_x, tc.y + 49.0, main_w, 16.0),
            &f_mono_med,
            p.text_primary,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );
        if let Some((badge_text, is_err)) = badge {
            draw_text(
                &badge_text,
                RectF::new(sub_left_x + sub_avail_w - badge_w, tc.y + 49.0, badge_w, 16.0),
                &f_kpi_caption,
                if is_err { p.danger } else { p.warning },
                NSTextAlignment::Right,
                NSLineBreakMode::ByClipping,
            );
        }
    } else {
        let title_str = crate::i18n::t(lang, "Live Timeline · 60s", "实时时间轴 · 60s");
        let title_w = measure_text_width(title_str, &f_kpi_caption).ceil();
        draw_text(
            title_str,
            RectF::new(sub_left_x, tc.y + 49.0, title_w + 2.0, 16.0),
            &f_kpi_caption,
            p.text_secondary,
            NSTextAlignment::Left,
            NSLineBreakMode::ByClipping,
        );
        let suffix_str = crate::i18n::t(lang, "· Log", "· 对数");
        let suffix_x = sub_left_x + title_w + 3.0;
        let suffix_w = measure_text_width(suffix_str, &f_micro).ceil();
        draw_text(
            suffix_str,
            RectF::new(suffix_x, tc.y + 49.0, suffix_w + 2.0, 16.0),
            &f_micro,
            p.text_tertiary,
            NSTextAlignment::Left,
            NSLineBreakMode::ByClipping,
        );
        let mut lx = suffix_x + suffix_w + 8.0;
        let cy = tc.y + 57.0;
        let legend_items: &[(&str, Rgba, f64)] = if timeline_pps_mode {
            if lang.is_en() {
                &[("PPS", p.pps, 22.0), ("Err", p.danger, 18.0)]
            } else {
                &[("包/秒", p.pps, 32.0), ("异常", p.danger, 24.0)]
            }
        } else if lang.is_en() {
            &[
                ("Up", p.up, 18.0),
                ("Down", p.down, 28.0),
                ("Err", p.danger, 18.0),
            ]
        } else {
            &[
                ("上行", p.up, 24.0),
                ("下行", p.down, 24.0),
                ("异常", p.danger, 24.0),
            ]
        };
        for &(label, dot, text_w) in legend_items {
            if lx + 8.0 + text_w > toggle.x - 4.0 {
                break;
            }
            fill_circle(lx + 2.5, cy, 2.3, dot);
            draw_text(
                label,
                RectF::new(lx + 7.5, tc.y + 49.0, text_w, 16.0),
                &f_micro,
                p.text_tertiary,
                NSTextAlignment::Left,
                NSLineBreakMode::ByClipping,
            );
            lx += 7.5 + text_w + 5.0;
        }
    }

    // 66pt Plot gridlines + smooth monotone logarithmic Bezier chart
    let baseline = plot.y + plot.h;
    draw_line(plot.x, baseline, plot.x + plot.w, baseline, 1.0, p.separator);

    if has_curve {
        let ticks = if timeline_pps_mode {
            log_grid_ticks(model.timeline_pps_scale_max, true)
        } else {
            log_grid_ticks(model.timeline_scale_max, false)
        };
        for (norm, _) in &ticks {
            let gy = plot_y_for_norm(*norm, plot);
            draw_line(plot.x, gy, plot.x + plot.w, gy, 0.75, p.grid_line);
        }

        let sample_len = model.timeline.len();
        if timeline_pps_mode {
            let pps_series: Vec<u64> = model.timeline.iter().map(|b| b.pps).collect();
            let pps_pts = chart_points(
                &pps_series,
                model.timeline_pps_scale_max,
                LOG_PPS_FLOOR,
                plot,
            );
            let pps_segs = monotone_cubic_segments(&pps_pts, plot.y + 1.0, baseline);
            draw_series_fill(&pps_pts, &pps_segs, plot, p.pps_fill_top, p.pps_fill_bottom);
            draw_series_stroke(&pps_pts, &pps_segs, 1.75, p.pps);

            draw_grid_tick_labels(&ticks, plot, &f_chart_tick, p.text_tertiary);

            draw_timeline_event_markers(&model.timeline, plot, baseline, p);

            if let Some(idx) = scrub_idx {
                let bin = &model.timeline[idx];
                let bx = timeline_slot_x(idx, sample_len, plot);
                draw_line(bx, plot.y, bx, baseline, 1.0, p.scrub_line);
                let py = series_y_for_value(
                    bin.pps,
                    model.timeline_pps_scale_max,
                    LOG_PPS_FLOOR,
                    plot,
                );
                draw_hollow_ring(bx, py, 3.3, p.scrub_center, p.pps, 1.8);
            } else if model.is_live {
                if let Some(&last_pt) = pps_pts.last() {
                    fill_circle(last_pt.0, last_pt.1, 5.0, p.pps.with_alpha(0.22));
                    fill_circle(last_pt.0, last_pt.1, 2.5, p.pps);
                }
            }
        } else {
            let down_series: Vec<u64> =
                model.timeline.iter().map(TimelinePoint::plotted_down).collect();
            let up_series: Vec<u64> = model.timeline.iter().map(|b| b.up_bps).collect();
            let down_pts = chart_points(
                &down_series,
                model.timeline_scale_max,
                LOG_BPS_FLOOR,
                plot,
            );
            let up_pts = chart_points(
                &up_series,
                model.timeline_scale_max,
                LOG_BPS_FLOOR,
                plot,
            );
            let down_segs = monotone_cubic_segments(&down_pts, plot.y + 1.0, baseline);
            let up_segs = monotone_cubic_segments(&up_pts, plot.y + 1.0, baseline);

            draw_series_fill(
                &down_pts,
                &down_segs,
                plot,
                p.down_fill_top,
                p.down_fill_bottom,
            );
            if up_series.iter().any(|&v| v > 0) {
                draw_series_fill(&up_pts, &up_segs, plot, p.up_fill_top, p.up_fill_bottom);
            }
            draw_series_stroke(&down_pts, &down_segs, 1.75, p.down);
            if model.is_live || up_series.iter().any(|&v| v > 0) {
                draw_series_stroke(&up_pts, &up_segs, 1.5, p.up);
            }

            draw_grid_tick_labels(&ticks, plot, &f_chart_tick, p.text_tertiary);

            draw_timeline_event_markers(&model.timeline, plot, baseline, p);

            if let Some(idx) = scrub_idx {
                let bin = &model.timeline[idx];
                let bx = timeline_slot_x(idx, sample_len, plot);
                draw_line(bx, plot.y, bx, baseline, 1.0, p.scrub_line);
                let down_y = series_y_for_value(
                    bin.plotted_down(),
                    model.timeline_scale_max,
                    LOG_BPS_FLOOR,
                    plot,
                );
                let up_y = series_y_for_value(
                    bin.up_bps,
                    model.timeline_scale_max,
                    LOG_BPS_FLOOR,
                    plot,
                );
                draw_hollow_ring(bx, down_y, 3.3, p.scrub_center, p.down, 1.8);
                draw_hollow_ring(bx, up_y, 3.0, p.scrub_center, p.up, 1.7);
            } else if model.is_live {
                if let Some(&last_down) = down_pts.last() {
                    fill_circle(last_down.0, last_down.1, 5.0, p.accent_soft);
                    fill_circle(last_down.0, last_down.1, 2.5, p.down);
                }
                if let Some(&last_up) = up_pts.last() {
                    fill_circle(last_up.0, last_up.1, 2.2, p.up);
                }
            }
        }
    } else {
        draw_line(
            plot.x,
            plot_y_for_norm(1.0, plot),
            plot.x + plot.w,
            plot_y_for_norm(1.0, plot),
            0.75,
            p.grid_line,
        );
        draw_line(
            plot.x,
            plot_y_for_norm(0.5, plot),
            plot.x + plot.w,
            plot_y_for_norm(0.5, plot),
            0.75,
            p.grid_line,
        );
        draw_text(
            if model.is_live {
                crate::i18n::t(
                    lang,
                    "Collecting initial traffic samples…",
                    "正在采集首秒流量样本…",
                )
            } else {
                crate::i18n::t(
                    lang,
                    "Start capture to see 60s live throughput & packet rate",
                    "开始监控后将显示近 60 秒实时吞吐与包速率",
                )
            },
            plot,
            &f_mono_small,
            p.text_tertiary,
            NSTextAlignment::Center,
            NSLineBreakMode::ByTruncatingTail,
        );
    }

    // Bottom axis labels (-60s / -30s / Now)
    let axis_y = tc.y + 139.0;
    draw_text(
        "-60s",
        RectF::new(plot.x, axis_y, 44.0, 12.0),
        &f_micro,
        p.text_tertiary,
        NSTextAlignment::Left,
        NSLineBreakMode::ByClipping,
    );
    draw_text(
        "-30s",
        RectF::new(plot.x + plot.w * 0.5 - 24.0, axis_y, 48.0, 12.0),
        &f_micro,
        p.text_tertiary,
        NSTextAlignment::Center,
        NSLineBreakMode::ByClipping,
    );
    draw_text(
        crate::i18n::t(lang, "Now", "现在"),
        RectF::new(plot.x + plot.w - 44.0, axis_y, 44.0, 12.0),
        &f_micro,
        p.text_tertiary,
        NSTextAlignment::Right,
        NSLineBreakMode::ByClipping,
    );

    // =========================================================================
    // Band 3 — Card 2: Dedicated Pinned Watchlist (`📌 钉选盯盘`)
    // =========================================================================
    let wc = layout.watch_card;
    fill_rounded_rect(wc, 11.0, p.card_bg, Some(p.card_border));

    draw_symbol("pin.fill", wc.x + 15.5, wc.y + 12.5, 9.5, p.accent);
    draw_text(
        crate::i18n::t(lang, "Watchlist", "钉选盯盘"),
        RectF::new(wc.x + 24.0, wc.y + 4.0, 74.0, 16.0),
        &f_section,
        p.text_primary,
        NSTextAlignment::Left,
        NSLineBreakMode::ByClipping,
    );
    let watch_meta = if model.watches.is_empty() {
        crate::i18n::t(lang, "None pinned", "未钉选").to_owned()
    } else if lang.is_en() {
        format!("{} pinned · Click to open", model.watches.len())
    } else {
        format!("{} 项监控 · 点击跳转工作台", model.watches.len())
    };
    draw_text(
        &watch_meta,
        RectF::new(wc.x + 100.0, wc.y + 4.0, wc.w - 112.0, 16.0),
        &f_micro,
        p.text_tertiary,
        NSTextAlignment::Right,
        NSLineBreakMode::ByTruncatingTail,
    );

    draw_line(
        wc.x + 10.0,
        wc.y + WATCH_HEADER_HEIGHT,
        wc.x + wc.w - 10.0,
        wc.y + WATCH_HEADER_HEIGHT,
        0.5,
        p.separator,
    );

    if model.watches.is_empty() {
        draw_text(
            crate::i18n::t(
                lang,
                "Click \"Pin Track\" in Workbench to pin apps, domains, or rules here",
                "在工作台点「钉选监控」可将关注应用、域名或规则固定到此独立盯盘",
            ),
            RectF::new(wc.x + 10.0, wc.y + WATCH_HEADER_HEIGHT, wc.w - 20.0, WATCH_EMPTY_HEIGHT),
            &f_mono_small,
            p.text_tertiary,
            NSTextAlignment::Center,
            NSLineBreakMode::ByTruncatingTail,
        );
    } else {
        for (i, ((row, unpin), watch)) in layout
            .watch_rows
            .iter()
            .zip(&layout.watch_unpins)
            .zip(&model.watches)
            .enumerate()
        {
            if i > 0 {
                draw_line(
                    wc.x + 12.0,
                    row.y,
                    wc.x + wc.w - 12.0,
                    row.y,
                    0.5,
                    p.separator,
                );
            }
            let row_hovered = matches!(
                hovered,
                Some(HoverTarget::WatchRow(idx) | HoverTarget::WatchUnpin(idx)) if idx == i
            );
            let unpin_hovered = hovered == Some(HoverTarget::WatchUnpin(i));
            if row_hovered {
                fill_rounded_rect(
                    RectF::new(row.x, row.y + 1.5, row.w, row.h - 3.0),
                    6.0,
                    p.card_hover_bg,
                    None,
                );
            }

            let w_color = p.watch_color(watch.color_idx);
            fill_circle(row.x + 9.0, row.y + row.h * 0.5, 3.4, w_color);

            // Watch name (112pt wide slot) + optional tiny red error dot/count
            let name_slot_x = row.x + 18.0;
            let name_slot_w = 112.0;
            if watch.errors > 0 {
                let err_text = format_count(watch.errors);
                let err_w = (measure_text_width(&err_text, &f_micro_bold) + 12.0).clamp(20.0, 38.0);
                let name_w = (name_slot_w - err_w - 4.0).max(40.0);
                draw_text(
                    &watch.name,
                    RectF::new(name_slot_x, row.y, name_w, row.h),
                    &f_watch_name,
                    p.text_primary,
                    NSTextAlignment::Left,
                    NSLineBreakMode::ByTruncatingTail,
                );
                let err_rect = RectF::new(
                    name_slot_x + name_w + 4.0,
                    row.y + (row.h - 13.0) * 0.5,
                    err_w,
                    13.0,
                );
                fill_rounded_rect(err_rect, 4.0, p.danger_soft, None);
                fill_circle(err_rect.x + 5.0, err_rect.y + err_rect.h * 0.5, 2.0, p.danger);
                draw_text(
                    &err_text,
                    RectF::new(err_rect.x + 8.5, err_rect.y, err_rect.w - 10.0, err_rect.h),
                    &f_micro_bold,
                    p.danger,
                    NSTextAlignment::Left,
                    NSLineBreakMode::ByClipping,
                );
            } else {
                draw_text(
                    &watch.name,
                    RectF::new(name_slot_x, row.y, name_slot_w, row.h),
                    &f_watch_name,
                    p.text_primary,
                    NSTextAlignment::Left,
                    NSLineBreakMode::ByTruncatingTail,
                );
            }

            // Mini 30s sparkline (96pt x 16pt)
            let spark_rect = RectF::new(row.x + 136.0, row.y + (row.h - 16.0) * 0.5, 96.0, 16.0);
            let spark_baseline = spark_rect.y + spark_rect.h - 1.0;
            draw_line(
                spark_rect.x,
                spark_baseline,
                spark_rect.x + spark_rect.w,
                spark_baseline,
                0.75,
                w_color.with_alpha(0.24),
            );
            let pts = sparkline_points(&watch.sparkline, spark_rect);
            if pts.len() >= 2 {
                let segs = monotone_cubic_segments(&pts, spark_rect.y + 1.0, spark_baseline);
                draw_series_fill(
                    &pts,
                    &segs,
                    RectF::new(spark_rect.x, spark_rect.y, spark_rect.w, spark_rect.h - 1.0),
                    w_color.with_alpha(0.24),
                    w_color.with_alpha(0.02),
                );
                draw_series_stroke(&pts, &segs, 1.35, w_color);
            }

            // Right-aligned live rate (between sparkline and unpin button)
            let rate_x = spark_rect.x + spark_rect.w + 6.0;
            let rate_w = (unpin.x - 4.0 - rate_x).max(40.0);
            let rate_str = watch.rate_text_localized(lang, model.is_live);
            let rate_color = if model.is_live && watch.total_bps() > 0 {
                p.text_primary
            } else {
                p.text_secondary
            };
            draw_text(
                &rate_str,
                RectF::new(rate_x, row.y, rate_w, row.h),
                &f_mono_med,
                rate_color,
                NSTextAlignment::Right,
                NSLineBreakMode::ByTruncatingTail,
            );

            // Far-right × unpin button (18pt × 18pt) shown subtly on row hover
            if row_hovered {
                let (ubg, ufg) = if unpin_hovered {
                    (p.danger_soft, p.danger)
                } else {
                    (p.badge_bg, p.text_secondary)
                };
                fill_rounded_rect(*unpin, 5.0, ubg, None);
                draw_close_x(
                    unpin.x + unpin.w * 0.5,
                    unpin.y + unpin.h * 0.5,
                    3.2,
                    1.25,
                    ufg,
                );
            }
        }
    }

    // =========================================================================
    // Band 4 — Card 3: Compact Collapsible Mini Bipartite Topology (`实时拓扑`)
    // =========================================================================
    let topc = layout.topology_card;
    let topo_card_hover = matches!(
        hovered,
        Some(HoverTarget::TopologyCard | HoverTarget::OpenTopology)
    );
    fill_rounded_rect(
        topc,
        11.0,
        if topo_card_hover {
            p.card_hover_bg
        } else {
            p.card_bg
        },
        Some(if topo_card_hover {
            p.card_hover_border
        } else {
            p.card_border
        }),
    );

    let topo_hdr_h = if layout.topology_collapsed {
        TOPO_COLLAPSED_HEIGHT
    } else {
        TOPO_HEADER_HEIGHT
    };
    let topo_title_w = if lang.is_en() { 84.0 } else { 52.0 };
    draw_text(
        crate::i18n::t(lang, "Live Topology", "实时拓扑"),
        RectF::new(topc.x + 12.0, topc.y, topo_title_w, topo_hdr_h),
        &f_section,
        p.text_primary,
        NSTextAlignment::Left,
        NSLineBreakMode::ByClipping,
    );
    let topo_sub = if model.active_apps > 0 || model.active_peers > 0 {
        if lang.is_en() {
            format!("{} apps · {} peers", model.active_apps, model.active_peers)
        } else {
            format!("{} 应用 · {} 远端", model.active_apps, model.active_peers)
        }
    } else {
        crate::i18n::t(lang, "No active flows", "暂无活跃连接").to_owned()
    };
    let sub_x = topc.x + 12.0 + topo_title_w + 4.0;
    let sub_w = (layout.topo_collapse_btn.x - 6.0 - sub_x).max(40.0);
    draw_text(
        &topo_sub,
        RectF::new(sub_x, topc.y, sub_w, topo_hdr_h),
        &f_mono_small,
        p.text_tertiary,
        NSTextAlignment::Left,
        NSLineBreakMode::ByTruncatingTail,
    );

    // 1-click Collapse/Expand pill
    let collapse_hover = hovered == Some(HoverTarget::ToggleTopologyCollapse);
    fill_rounded_rect(
        layout.topo_collapse_btn,
        5.0,
        if collapse_hover {
            p.pill_hover
        } else {
            p.badge_bg
        },
        if collapse_hover {
            Some(p.card_hover_border)
        } else {
            None
        },
    );
    draw_text(
        if layout.topology_collapsed {
            crate::i18n::t(lang, "Show ▾", "展开 ▾")
        } else {
            crate::i18n::t(lang, "Hide ▴", "收起 ▴")
        },
        layout.topo_collapse_btn,
        &f_micro_med,
        if collapse_hover {
            p.text_primary
        } else {
            p.text_secondary
        },
        NSTextAlignment::Center,
        NSLineBreakMode::ByClipping,
    );

    // Open in workbench button
    let open_hover = hovered == Some(HoverTarget::OpenTopology);
    draw_text(
        crate::i18n::t(lang, "Open ›", "工作台 ›"),
        layout.topo_open_btn,
        &f_mono_med,
        if open_hover || topo_card_hover {
            p.accent
        } else {
            p.text_secondary
        },
        NSTextAlignment::Right,
        NSLineBreakMode::ByClipping,
    );

    if !layout.topology_collapsed {
        if model.topo_apps.is_empty() && model.topo_peers.is_empty() {
            draw_text(
                crate::i18n::t(
                    lang,
                    "Start capture to see live app-to-peer topology",
                    "开始监控后实时呈现应用与远端流向拓扑",
                ),
                layout.topology_area,
                &f_mono_small,
                p.text_tertiary,
                NSTextAlignment::Center,
                NSLineBreakMode::ByTruncatingTail,
            );
        } else {
            let topo = &layout.topo_layout;
            let hi = compute_topo_highlight(
                hovered,
                model.topo_apps.len(),
                model.topo_peers.len(),
                &topo.edges,
            );

            // Pass 1: dimmed/normal edges; Pass 2: highlighted edges on top
            for (k, edge) in topo.edges.iter().enumerate() {
                if hi.active && hi.edge_highlighted[k] {
                    continue;
                }
                let alpha = if hi.active { 0.18 } else { 0.56 };
                let base = if edge.has_error { p.danger } else { p.down };
                draw_bipartite_edge(edge, edge.width, base.with_alpha(alpha));
            }
            if hi.active {
                for (k, edge) in topo.edges.iter().enumerate() {
                    if !hi.edge_highlighted[k] {
                        continue;
                    }
                    let base = if edge.has_error { p.danger } else { p.accent };
                    draw_bipartite_edge(edge, edge.width + 0.4, base.with_alpha(0.90));
                }
            }

            // Left column: Local Apps (126pt wide)
            for (i, ((rect, pin_rect), app)) in topo
                .app_rects
                .iter()
                .zip(&topo.app_pin_rects)
                .zip(&model.topo_apps)
                .enumerate()
            {
                let is_hi = !hi.active || hi.app_highlighted[i];
                let dim = if is_hi { 1.0 } else { 0.28 };
                let is_direct_hover = matches!(
                    hovered,
                    Some(HoverTarget::TopoApp(idx) | HoverTarget::PinTopoApp(idx)) if idx == i
                );
                let pin_hovered = hovered == Some(HoverTarget::PinTopoApp(i));
                let bg = if is_direct_hover {
                    p.card_hover_bg
                } else {
                    p.node_bg.scale_alpha(dim)
                };
                let border = if is_direct_hover {
                    if app.has_error {
                        p.danger
                    } else {
                        p.accent
                    }
                } else if app.has_error {
                    p.danger.with_alpha(0.70 * dim)
                } else if hi.active && is_hi {
                    p.accent.with_alpha(0.60)
                } else {
                    p.card_border.scale_alpha(dim)
                };
                fill_rounded_rect(*rect, 6.0, bg, Some(border));

                let text_left = if app.has_error {
                    fill_circle(
                        rect.x + 6.5,
                        rect.y + rect.h * 0.5,
                        2.3,
                        p.danger.scale_alpha(dim),
                    );
                    rect.x + 12.0
                } else {
                    rect.x + 6.5
                };
                if is_direct_hover {
                    let name_w = (pin_rect.x - 4.0 - text_left).max(16.0);
                    draw_text(
                        &app.name,
                        RectF::new(text_left, rect.y, name_w, rect.h),
                        &f_node,
                        p.text_primary,
                        NSTextAlignment::Left,
                        NSLineBreakMode::ByTruncatingTail,
                    );
                    let (pbg, pborder, pfg, sym) = if pin_hovered {
                        (p.accent_soft, Some(p.accent.with_alpha(0.75)), p.accent, "pin.fill")
                    } else {
                        (p.badge_bg, None, p.text_secondary, "pin")
                    };
                    fill_rounded_rect(*pin_rect, 4.0, pbg, pborder);
                    draw_symbol(
                        sym,
                        pin_rect.x + pin_rect.w * 0.5,
                        pin_rect.y + pin_rect.h * 0.5,
                        8.5,
                        pfg,
                    );
                } else {
                    let bytes_w = 32.0;
                    let name_w = (rect.x + rect.w - 5.5 - bytes_w - text_left).max(16.0);
                    draw_text(
                        &app.name,
                        RectF::new(text_left, rect.y, name_w, rect.h),
                        &f_node,
                        p.text_primary.scale_alpha(dim),
                        NSTextAlignment::Left,
                        NSLineBreakMode::ByTruncatingTail,
                    );
                    draw_text(
                        &compact_bytes_short(app.bytes),
                        RectF::new(rect.x + rect.w - bytes_w - 5.5, rect.y, bytes_w, rect.h),
                        &f_micro,
                        p.text_tertiary.scale_alpha(dim),
                        NSTextAlignment::Right,
                        NSLineBreakMode::ByClipping,
                    );
                }
            }

            // Right column: Remote Peers (164pt wide, protocol badge + display_label)
            for (j, ((rect, pin_rect), peer)) in topo
                .peer_rects
                .iter()
                .zip(&topo.peer_pin_rects)
                .zip(&model.topo_peers)
                .enumerate()
            {
                let is_hi = !hi.active || hi.peer_highlighted[j];
                let dim = if is_hi { 1.0 } else { 0.28 };
                let is_direct_hover = matches!(
                    hovered,
                    Some(HoverTarget::TopoPeer(idx) | HoverTarget::PinTopoPeer(idx)) if idx == j
                );
                let pin_hovered = hovered == Some(HoverTarget::PinTopoPeer(j));
                let bg = if is_direct_hover {
                    p.card_hover_bg
                } else {
                    p.node_bg.scale_alpha(dim)
                };
                let border = if is_direct_hover {
                    if peer.has_error {
                        p.danger
                    } else {
                        p.accent
                    }
                } else if peer.has_error {
                    p.danger.with_alpha(0.75 * dim)
                } else if hi.active && is_hi {
                    p.accent.with_alpha(0.60)
                } else {
                    p.card_border.scale_alpha(dim)
                };
                fill_rounded_rect(*rect, 6.0, bg, Some(border));

                let proto_color = p.protocol_color(peer.protocol_kind);
                let tag_rect = RectF::new(rect.x + 4.5, rect.y + 4.5, 26.0, 13.0);
                fill_rounded_rect(
                    tag_rect,
                    3.5,
                    proto_color.with_alpha(0.18 * dim),
                    None,
                );
                draw_text(
                    &peer.protocol_tag,
                    tag_rect,
                    &f_micro_bold,
                    proto_color.scale_alpha(dim),
                    NSTextAlignment::Center,
                    NSLineBreakMode::ByClipping,
                );

                let label_x = tag_rect.x + tag_rect.w + 4.5;
                if is_direct_hover {
                    let label_w = (pin_rect.x - 4.0 - label_x).max(20.0);
                    draw_text(
                        &peer.label,
                        RectF::new(label_x, rect.y, label_w, rect.h),
                        &f_feed_end,
                        p.text_primary,
                        NSTextAlignment::Left,
                        NSLineBreakMode::ByTruncatingMiddle,
                    );
                    let (pbg, pborder, pfg, sym) = if pin_hovered {
                        (p.accent_soft, Some(p.accent.with_alpha(0.75)), p.accent, "pin.fill")
                    } else {
                        (p.badge_bg, None, p.text_secondary, "pin")
                    };
                    fill_rounded_rect(*pin_rect, 4.0, pbg, pborder);
                    draw_symbol(
                        sym,
                        pin_rect.x + pin_rect.w * 0.5,
                        pin_rect.y + pin_rect.h * 0.5,
                        8.5,
                        pfg,
                    );
                } else {
                    let right_pad = if peer.has_error {
                        fill_circle(
                            rect.x + rect.w - 6.5,
                            rect.y + rect.h * 0.5,
                            2.2,
                            p.danger.scale_alpha(dim),
                        );
                        12.0
                    } else {
                        6.0
                    };
                    let label_w = (rect.x + rect.w - right_pad - label_x).max(20.0);
                    draw_text(
                        &peer.label,
                        RectF::new(label_x, rect.y, label_w, rect.h),
                        &f_feed_end,
                        p.text_primary.scale_alpha(dim),
                        NSTextAlignment::Left,
                        NSLineBreakMode::ByTruncatingMiddle,
                    );
                }
            }
        }
    }

    // =========================================================================
    // Band 5 — Card 4: Restrained Health Bar (30pt healthy; expands ONLY on real errors)
    // =========================================================================
    let dc = layout.diagnostics_card;
    let diag_hover = hovered == Some(HoverTarget::DiagnosticsCard);
    fill_rounded_rect(
        dc,
        10.0,
        if diag_hover {
            p.card_hover_bg
        } else {
            p.card_bg
        },
        Some(if diag_hover {
            p.card_hover_border
        } else {
            p.card_border
        }),
    );

    let right_action_w = if lang.is_en() { 52.0 } else { 46.0 };
    if !layout.health_expanded {
        // Sleek single-row 30pt healthy / calm-warning / standby bar
        let active_ok = model.is_live || model.has_pub;
        let (dot_c, status_label, status_color) = if model.has_any_warning {
            (p.warning, model.compact_warning_label(), p.warning)
        } else if active_ok {
            (
                p.success,
                crate::i18n::t(lang, "✓ Healthy", "✓ 网络正常").to_owned(),
                p.success,
            )
        } else {
            (
                p.text_tertiary,
                crate::i18n::t(lang, "Standby Ready", "待机就绪").to_owned(),
                p.text_secondary,
            )
        };
        fill_circle(dc.x + 14.0, dc.y + dc.h * 0.5, 3.2, dot_c);

        let right_content_edge = layout
            .clear_alerts_btn
            .map_or(dc.x + dc.w - right_action_w - 12.0, |r| r.x - 6.0);
        let max_status_w = (right_content_edge - (dc.x + 22.0)).max(60.0);
        let status_w = (measure_text_width(&status_label, &f_section) + 4.0)
            .clamp(56.0, max_status_w);
        draw_text(
            &status_label,
            RectF::new(dc.x + 22.0, dc.y, status_w, dc.h),
            &f_section,
            status_color,
            NSTextAlignment::Left,
            NSLineBreakMode::ByTruncatingTail,
        );

        let stats_x = dc.x + 22.0 + status_w + 8.0;
        let stats_w = (right_content_edge - stats_x).max(0.0);
        if (model.frames > 0 || model.bytes > 0) && stats_w >= 48.0 {
            let stats = if lang.is_en() {
                format!(
                    "{} frames · {}",
                    format_count(model.frames),
                    format_bytes(model.bytes)
                )
            } else {
                format!(
                    "{} 帧 · {}",
                    format_count(model.frames),
                    format_bytes(model.bytes)
                )
            };
            draw_text(
                &stats,
                RectF::new(stats_x, dc.y, stats_w, dc.h),
                &f_mono_small,
                p.text_tertiary,
                NSTextAlignment::Left,
                NSLineBreakMode::ByTruncatingTail,
            );
        }

        if let Some(clear_rect) = layout.clear_alerts_btn {
            let clear_hover = hovered == Some(HoverTarget::ClearAlerts);
            fill_rounded_rect(
                clear_rect,
                5.0,
                if clear_hover {
                    p.pill_hover
                } else {
                    p.badge_bg
                },
                if clear_hover {
                    Some(p.card_hover_border)
                } else {
                    None
                },
            );
            draw_text(
                crate::i18n::t(lang, "Clear", "清除"),
                clear_rect,
                &f_micro_med,
                if clear_hover {
                    p.text_primary
                } else {
                    p.text_secondary
                },
                NSTextAlignment::Center,
                NSLineBreakMode::ByClipping,
            );
        }

        draw_text(
            crate::i18n::t(lang, "Details ›", "诊断 ›"),
            RectF::new(dc.x + dc.w - right_action_w - 10.0, dc.y, right_action_w, dc.h),
            &f_mono_med,
            if diag_hover { p.accent } else { p.text_secondary },
            NSTextAlignment::Right,
            NSLineBreakMode::ByClipping,
        );
    } else {
        // Expanded error & diagnostics card
        let health_dot_color = if model.has_any_error {
            p.danger
        } else {
            p.warning
        };
        fill_circle(dc.x + 14.0, dc.y + HEALTH_ERR_HEADER_HEIGHT * 0.5, 3.2, health_dot_color);
        let diag_title_w = if lang.is_en() { 126.0 } else { 98.0 };
        draw_text(
            crate::i18n::t(lang, "Diagnostics & Alerts", "网络报错与诊断"),
            RectF::new(dc.x + 22.0, dc.y, diag_title_w, HEALTH_ERR_HEADER_HEIGHT),
            &f_section,
            p.text_primary,
            NSTextAlignment::Left,
            NSLineBreakMode::ByClipping,
        );
        let right_content_edge = layout
            .clear_alerts_btn
            .map_or(dc.x + dc.w - right_action_w - 12.0, |r| r.x - 6.0);
        let stats_x = dc.x + 22.0 + diag_title_w + 4.0;
        let stats_w = (right_content_edge - stats_x).max(0.0);
        if (model.frames > 0 || model.bytes > 0) && stats_w >= 48.0 {
            let diag_stats = if lang.is_en() {
                format!(
                    "{} frames · {}",
                    format_count(model.frames),
                    format_bytes(model.bytes)
                )
            } else {
                format!(
                    "{} 帧 · {}",
                    format_count(model.frames),
                    format_bytes(model.bytes)
                )
            };
            draw_text(
                &diag_stats,
                RectF::new(stats_x, dc.y, stats_w, HEALTH_ERR_HEADER_HEIGHT),
                &f_mono_small,
                p.text_tertiary,
                NSTextAlignment::Right,
                NSLineBreakMode::ByTruncatingTail,
            );
        }

        if let Some(clear_rect) = layout.clear_alerts_btn {
            let clear_hover = hovered == Some(HoverTarget::ClearAlerts);
            fill_rounded_rect(
                clear_rect,
                5.0,
                if clear_hover {
                    p.pill_hover
                } else {
                    p.badge_bg
                },
                if clear_hover {
                    Some(p.card_hover_border)
                } else {
                    None
                },
            );
            draw_text(
                crate::i18n::t(lang, "Clear", "清除"),
                clear_rect,
                &f_micro_med,
                if clear_hover {
                    p.text_primary
                } else {
                    p.text_secondary
                },
                NSTextAlignment::Center,
                NSLineBreakMode::ByClipping,
            );
        }

        draw_text(
            crate::i18n::t(lang, "Details ›", "诊断 ›"),
            RectF::new(
                dc.x + dc.w - right_action_w - 10.0,
                dc.y,
                right_action_w,
                HEALTH_ERR_HEADER_HEIGHT,
            ),
            &f_mono_med,
            if diag_hover { p.accent } else { p.text_secondary },
            NSTextAlignment::Right,
            NSLineBreakMode::ByClipping,
        );

        // Compact 4-pill KPI strip (28pt tall)
        let kpis = [
            (
                crate::i18n::t(lang, "TCP Errors", "TCP 异常"),
                model.error_kpis.tcp_errors,
                model.error_kpis.tcp_is_danger,
            ),
            (
                crate::i18n::t(lang, "ICMP Errors", "ICMP 错"),
                model.error_kpis.icmp_errors,
                model.error_kpis.icmp_is_danger,
            ),
            (
                crate::i18n::t(lang, "DNS / TLS", "DNS/TLS"),
                model.error_kpis.dns_tls_errors,
                model.error_kpis.dns_tls_is_danger,
            ),
            (
                crate::i18n::t(lang, "Kernel Drops", "内核丢包"),
                model.error_kpis.kernel_dropped,
                model.error_kpis.dropped_is_danger,
            ),
        ];
        for (cell, (label, count, is_danger)) in layout.kpi_cells.iter().zip(kpis) {
            let (bg, border, val_color) = if count == 0 {
                (p.badge_bg, Some(p.separator), p.text_tertiary)
            } else if is_danger {
                (p.danger_soft, Some(p.danger.with_alpha(0.55)), p.danger)
            } else {
                (p.warning_soft, Some(p.warning.with_alpha(0.55)), p.warning)
            };
            fill_rounded_rect(*cell, 6.0, bg, border);
            draw_text(
                label,
                RectF::new(cell.x + 2.0, cell.y + 2.0, cell.w - 4.0, 11.0),
                &f_micro_med,
                if count > 0 {
                    val_color
                } else {
                    p.text_secondary
                },
                NSTextAlignment::Center,
                NSLineBreakMode::ByClipping,
            );
            draw_text(
                &format_count(count),
                RectF::new(cell.x + 2.0, cell.y + 13.0, cell.w - 4.0, 13.0),
                &f_kpi_err_val,
                val_color,
                NSTextAlignment::Center,
                NSLineBreakMode::ByTruncatingTail,
            );
        }

        // Up to 2 newest coalesced alerts (20pt tall each):
        // severity dot + summary + optional friendly app pill + → + endpoint + ×N + age
        for (idx, (row_rect, item)) in layout
            .alert_rows
            .iter()
            .zip(&model.recent_alerts)
            .enumerate()
        {
            if idx > 0 {
                draw_line(
                    row_rect.x,
                    row_rect.y,
                    row_rect.x + row_rect.w,
                    row_rect.y,
                    0.5,
                    p.separator,
                );
            }
            let sev_color = if item.is_error { p.danger } else { p.warning };
            fill_circle(row_rect.x + 4.0, row_rect.y + row_rect.h * 0.5, 2.5, sev_color);

            let has_age = !item.age_text.is_empty();
            let has_repeat = item.count > 1;
            let age_w = if has_age { 34.0 } else { 0.0 };
            let rep_w = if has_repeat { 24.0 } else { 0.0 };
            let right_block_w = age_w + rep_w + if has_age && has_repeat { 3.0 } else { 0.0 };
            let right_limit = row_rect.x + row_rect.w - right_block_w - 4.0;

            let sum_x = row_rect.x + 11.0;
            let sum_w = (measure_text_width(&item.summary, &f_feed_sum) + 4.0).clamp(54.0, 96.0);
            draw_text(
                &item.summary,
                RectF::new(sum_x, row_rect.y, sum_w, row_rect.h),
                &f_feed_sum,
                p.text_primary,
                NSTextAlignment::Left,
                NSLineBreakMode::ByTruncatingTail,
            );

            let mut cur_x = sum_x + sum_w + 4.0;
            if let Some(app_name) = item.app.as_deref() {
                let app_w = (measure_text_width(app_name, &f_micro_med) + 10.0).clamp(28.0, 68.0);
                if cur_x + app_w + 26.0 < right_limit {
                    let pill = RectF::new(
                        cur_x,
                        row_rect.y + (row_rect.h - 14.0) * 0.5,
                        app_w,
                        14.0,
                    );
                    fill_rounded_rect(pill, 4.0, p.badge_bg, None);
                    draw_text(
                        app_name,
                        RectF::new(pill.x + 4.0, pill.y, pill.w - 8.0, pill.h),
                        &f_micro_med,
                        p.text_secondary,
                        NSTextAlignment::Center,
                        NSLineBreakMode::ByTruncatingTail,
                    );
                    cur_x += app_w + 2.0;
                    draw_text(
                        "→",
                        RectF::new(cur_x, row_rect.y, 11.0, row_rect.h),
                        &f_micro,
                        p.text_tertiary,
                        NSTextAlignment::Center,
                        NSLineBreakMode::ByClipping,
                    );
                    cur_x += 12.0;
                }
            }

            let end_w = (right_limit - cur_x).max(20.0);
            draw_text(
                &item.endpoint,
                RectF::new(cur_x, row_rect.y, end_w, row_rect.h),
                &f_feed_end,
                p.text_secondary,
                NSTextAlignment::Left,
                NSLineBreakMode::ByTruncatingMiddle,
            );

            if has_repeat {
                let rep_x =
                    row_rect.x + row_rect.w - age_w - rep_w - if has_age { 3.0 } else { 0.0 };
                let rep_rect = RectF::new(
                    rep_x,
                    row_rect.y + (row_rect.h - 13.0) * 0.5,
                    rep_w,
                    13.0,
                );
                fill_rounded_rect(rep_rect, 4.0, sev_color.with_alpha(0.16), None);
                draw_text(
                    &format!("×{}", item.count),
                    rep_rect,
                    &f_micro_bold,
                    sev_color,
                    NSTextAlignment::Center,
                    NSLineBreakMode::ByClipping,
                );
            }
            if has_age {
                draw_text(
                    &item.age_text,
                    RectF::new(
                        row_rect.x + row_rect.w - age_w,
                        row_rect.y,
                        age_w,
                        row_rect.h,
                    ),
                    &f_micro,
                    p.text_tertiary,
                    NSTextAlignment::Right,
                    NSLineBreakMode::ByClipping,
                );
            }
        }
    }
}

fn draw_timeline_event_markers(
    timeline: &[TimelinePoint],
    plot: RectF,
    baseline: f64,
    p: &Palette,
) {
    let sample_len = timeline.len();
    for (i, bin) in timeline.iter().enumerate() {
        let bx = timeline_slot_x(i, sample_len, plot);
        if bin.marked {
            // Subtle bookmark diamond at the top edge without slicing across the curve.
            draw_line(
                bx,
                plot.y + 8.0,
                bx,
                (plot.y + 13.0).min(baseline),
                0.85,
                p.warning.with_alpha(0.36),
            );
            fill_diamond(bx, plot.y + 5.0, 2.8, p.warning);
        }
        if bin.errors > 0 {
            // Compact 7pt bottom pulse tick + crisp 2.2pt dot above baseline.
            draw_line(
                bx,
                (baseline - 7.0).max(plot.y),
                bx,
                baseline,
                1.2,
                p.danger.with_alpha(0.60),
            );
            fill_circle(bx, baseline - 2.2, 2.2, p.danger);
        } else if bin.warnings > 0 {
            // Subtle tiny 1.6pt amber dot at baseline (no vertical bar).
            fill_circle(bx, baseline - 2.0, 1.6, p.warning.with_alpha(0.85));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::super::{Location, Publication};
    use crate::live_telemetry::{AlertKind, ProtocolMix};
    use std::path::PathBuf;
    use std::time::Duration;

    fn sample_publication(frames: u64, bytes: u64) -> Publication {
        Publication {
            location: Location {
                scratch: PathBuf::from("/tmp/scratch"),
                original: PathBuf::from("/tmp/orig.pcapng"),
                dir_id: (1, 1),
                file_id: (1, 2),
            },
            frames,
            bytes,
            sections: Vec::new(),
            sealed: false,
            recent: Vec::new(),
            tail_rows: Vec::new(),
        }
    }

    fn empty_telemetry() -> TelemetrySnapshot {
        TelemetrySnapshot {
            active_apps: 0,
            active_peers: 0,
            active_flows: 0,
            top_apps: Vec::new(),
            top_peers: Vec::new(),
            links: Vec::new(),
            protocol_mix: ProtocolMix::default(),
            errors: ErrorCounts::default(),
            severe_errors: ErrorCounts::default(),
            recent_alerts: Vec::new(),
            total_error_frames: 0,
            total_warn_frames: 0,
        }
    }

    fn sample_watch(idx: usize, name: &str, up: u64, down: u64, errors: u64) -> WatchLiveSample {
        WatchLiveSample {
            id: format!("w-{idx}"),
            name: name.to_owned(),
            color_idx: idx as u8,
            rule_json: serde_json::json!({ "name": name }),
            down_bps: down,
            up_bps: up,
            other_bps: 0,
            pps: (up + down) / 512,
            total_bytes: (up + down) * 10,
            total_frames: 42 + idx as u64 * 10,
            errors,
            sparkline: vec![1_000, 4_000, 12_000, 8_000, up + down],
        }
    }

    fn rich_telemetry(now_ns: u64) -> TelemetrySnapshot {
        TelemetrySnapshot {
            active_apps: 5,
            active_peers: 11,
            active_flows: 27,
            top_apps: vec![
                MiniAppNode {
                    name: "com.apple.WebKit.Networking".into(),
                    bytes: 2_400_000,
                    down_bytes: 2_100_000,
                    up_bytes: 300_000,
                    errors: 2,
                },
                MiniAppNode {
                    name: "curl".into(),
                    bytes: 480_000,
                    down_bytes: 400_000,
                    up_bytes: 80_000,
                    errors: 0,
                },
                MiniAppNode {
                    name: "mDNSResponder".into(),
                    bytes: 24_000,
                    down_bytes: 12_000,
                    up_bytes: 12_000,
                    errors: 0,
                },
            ],
            top_peers: vec![
                MiniPeerNode {
                    label: "1.1.1.1:443".into(),
                    display_label: "one.one.one.one:443".into(),
                    protocol: "TLS".into(),
                    bytes: 1_900_000,
                    down_bytes: 1_700_000,
                    up_bytes: 200_000,
                    errors: 1,
                    top_app: Some("Safari".into()),
                },
                MiniPeerNode {
                    label: "142.250.72.14:443".into(),
                    display_label: "www.google.com:443".into(),
                    protocol: "QUIC".into(),
                    bytes: 720_000,
                    down_bytes: 600_000,
                    up_bytes: 120_000,
                    errors: 0,
                    top_app: Some("Safari".into()),
                },
                MiniPeerNode {
                    label: "8.8.8.8:53".into(),
                    display_label: "dns.google:53".into(),
                    protocol: "DNS".into(),
                    bytes: 18_000,
                    down_bytes: 10_000,
                    up_bytes: 8_000,
                    errors: 0,
                    top_app: Some("mDNSResponder".into()),
                },
            ],
            links: vec![
                MiniLink {
                    app_idx: 0,
                    peer_idx: 0,
                    bytes: 1_900_000,
                    has_error: true,
                },
                MiniLink {
                    app_idx: 0,
                    peer_idx: 1,
                    bytes: 500_000,
                    has_error: false,
                },
                MiniLink {
                    app_idx: 1,
                    peer_idx: 1,
                    bytes: 480_000,
                    has_error: false,
                },
                MiniLink {
                    app_idx: 2,
                    peer_idx: 2,
                    bytes: 24_000,
                    has_error: false,
                },
            ],
            protocol_mix: ProtocolMix {
                tcp: 120,
                tls: 540,
                quic: 280,
                dns: 40,
                udp: 15,
                icmp: 5,
                other: 0,
            },
            errors: ErrorCounts {
                tcp_rst: 3,
                tcp_zero_win: 1,
                icmp_err: 2,
                dns_err: 1,
                tls_alert: 1,
            },
            severe_errors: ErrorCounts {
                tcp_rst: 3,
                tcp_zero_win: 0,
                icmp_err: 2,
                dns_err: 0,
                tls_alert: 1,
            },
            recent_alerts: vec![
                RecentAlert {
                    kind: AlertKind::TcpRst,
                    severity: 2,
                    summary: "TCP RST 连接重置".into(),
                    endpoint: "api.github.com:443".into(),
                    app: Some("com.apple.WebKit.Networking".into()),
                    time_ns: now_ns.saturating_sub(5_000_000_000),
                    count: 3,
                },
                RecentAlert {
                    kind: AlertKind::TcpZeroWindow,
                    severity: 1,
                    summary: "TCP 零窗口停滞".into(),
                    endpoint: "one.one.one.one:443".into(),
                    app: Some("Safari".into()),
                    time_ns: now_ns.saturating_sub(90_000_000_000),
                    count: 1,
                },
                RecentAlert {
                    kind: AlertKind::DnsError,
                    severity: 2,
                    summary: "DNS NXDOMAIN".into(),
                    endpoint: "dns.google:53".into(),
                    app: Some("mDNSResponder".into()),
                    time_ns: now_ns.saturating_sub(12_000_000_000),
                    count: 2,
                },
            ],
            total_error_frames: 7,
            total_warn_frames: 1,
        }
    }

    #[test]
    fn popover_width_and_adaptive_heights_healthy_vs_rich() {
        assert!((POPOVER_WIDTH - 400.0).abs() < 1e-6);
        assert!((CONTENT_WIDTH - 376.0).abs() < 1e-6);

        let now_ns = 1_750_000_000_000_000_000u64;

        // 1) Healthy + 0 watches + collapsed topology -> ultra-compact!
        let mut idle_rec = Recorder::default();
        idle_rec.state.phase = Phase::Idle;
        idle_rec.state.interface = "en0".into();
        idle_rec.local_ip = Some("198.51.100.42".into());
        let healthy_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &idle_rec,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        let compact = Layout::compute(&healthy_model, true);
        assert!(!compact.health_expanded);
        assert!((compact.watch_card.h - 58.0).abs() < 1e-6);
        assert!((compact.topology_card.h - 30.0).abs() < 1e-6);
        assert!((compact.diagnostics_card.h - 30.0).abs() < 1e-6);
        assert!((compact.total_height - 398.0).abs() < 1e-6);

        // Expanding empty topology adds 44pt (30 -> 74pt).
        let expanded_empty = Layout::compute(&healthy_model, false);
        assert!((expanded_empty.topology_card.h - 74.0).abs() < 1e-6);
        assert!((expanded_empty.total_height - compact.total_height - 44.0).abs() < 1e-6);

        // 2) Live + 3 pinned watches + expanded 3-row bipartite topology + 2 alerts
        let mut live_rec = Recorder::default();
        live_rec.state.phase = Phase::Live;
        live_rec.state.interface = "en0".into();
        live_rec.local_ip = Some("198.51.100.42".into());
        live_rec.state.publication = Some(sample_publication(12_345, 5_500_000));
        live_rec.state.kernel_dropped = Some(2);
        for i in 0..10 {
            live_rec.timeline.push_back(TimelineBin {
                down_bps: 10_000 + i * 2_000,
                up_bps: 3_000 + i * 500,
                other_bps: 0,
                pps: 40 + i,
                errors: if i == 8 { 2 } else { 0 },
                warnings: if i == 6 { 1 } else { 0 },
                marked: i == 5,
            });
        }
        let watches = vec![
            sample_watch(0, "Safari", 4_000, 18_000, 1),
            sample_watch(1, "api.github.com", 0, 24_000, 0),
            sample_watch(2, "DNS / QUIC", 1_200, 3_600, 0),
        ];
        let rich_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &live_rec,
            rich_telemetry(now_ns),
            watches,
            now_ns,
        );
        let rich = Layout::compute(&rich_model, false);
        assert_eq!(rich_model.watches.len(), 3);
        assert_eq!(rich_model.recent_alerts.len(), 2); // capped at 2 newest alerts
        assert_eq!(rich_model.active_flows, 27);
        assert_eq!(rich_model.topo_apps[0].raw_name, "com.apple.WebKit.Networking");
        assert_eq!(rich_model.topo_apps[0].name, "Safari WebKit");
        assert_eq!(rich_model.topo_peers[0].raw_label, "1.1.1.1:443");
        assert_eq!(rich_model.topo_peers[0].label, "one.one.one.one:443");
        assert_eq!(rich_model.recent_alerts[0].app.as_deref(), Some("Safari WebKit"));
        assert!(rich_model.error_kpis.tcp_is_danger);
        assert!(rich_model.error_kpis.icmp_is_danger);
        assert!(rich_model.error_kpis.dns_tls_is_danger);
        assert!(rich_model.error_kpis.dropped_is_danger);

        // Watch card: 24 header + 3*30 rows + 4 bottom = 118pt
        assert!((rich.watch_card.h - 118.0).abs() < 1e-6);
        assert_eq!(rich.watch_rows.len(), 3);
        assert_eq!(rich.watch_unpins.len(), 3);
        // Topology card (3 rows): 28 header + (3*22 + 2*4) + 6 = 108pt
        assert!((rich.topology_card.h - 108.0).abs() < 1e-6);
        // Diagnostics card (expanded with 2 alerts): 24 + 2 + 28 + 4 + 2*20 + 8 = 106pt
        assert!(rich.health_expanded);
        assert_eq!(rich.alert_rows.len(), 2);
        assert!((rich.diagnostics_card.h - 106.0).abs() < 1e-6);
        assert!(rich.total_height > compact.total_height + 200.0);
        assert!(rich.total_height < 640.0);

        // Watch rate formatting: dual up/down vs single vs standby frames
        assert_eq!(rich_model.watches[0].rate_text(true), "↑ 4K ↓ 18K");
        assert_eq!(rich_model.watches[1].rate_text(true), "24 KB/s");
        assert_eq!(rich_model.watches[0].rate_text(false), "42 帧");

        // 3) Warning-only anomalies (routine DNS NXDOMAIN, single ICMP Port Unreachable,
        // TLS Warning, or scattered non-burst RSTs with total_error_frames == 0) stay compact!
        let mut warn_only = empty_telemetry();
        warn_only.errors.tcp_rst = 2;
        warn_only.total_warn_frames = 2;
        warn_only.recent_alerts.push(RecentAlert {
            kind: AlertKind::TcpRst,
            severity: 1,
            summary: "TCP RST 连接重置".into(),
            endpoint: "api.github.com:443".into(),
            app: Some("Safari".into()),
            time_ns: now_ns.saturating_sub(3_000_000_000),
            count: 2,
        });
        let mut warn_rec = Recorder::default();
        warn_rec.state.phase = Phase::Live;
        warn_rec.state.interface = "en0".into();
        warn_rec.state.publication = Some(sample_publication(200, 90_000));
        let warn_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &warn_rec,
            warn_only,
            Vec::new(),
            now_ns,
        );
        assert!(!warn_model.has_any_error);
        assert!(warn_model.has_any_warning);
        assert!(!warn_model.should_expand_health());
        assert_eq!(warn_model.compact_warning_label(), "注意 · 2 次连接重置");
        let warn_layout = Layout::compute(&warn_model, true);
        assert!(!warn_layout.health_expanded);
        assert!(warn_layout.clear_alerts_btn.is_some());
        assert!((warn_layout.diagnostics_card.h - 30.0).abs() < 1e-6);
        // Clicking the compact warning bar opens Workbench Diagnostics; clicking ClearAlerts clears!
        assert_eq!(
            warn_layout.hit_test(
                &warn_model,
                warn_layout.diagnostics_card.x + 20.0,
                warn_layout.diagnostics_card.y + 15.0
            ),
            Some((HoverTarget::DiagnosticsCard, Some(ACTION_OPEN_DIAGNOSTICS)))
        );
        let clear_btn = warn_layout.clear_alerts_btn.unwrap();
        assert_eq!(
            warn_layout.hit_test(
                &warn_model,
                clear_btn.x + clear_btn.w * 0.5,
                clear_btn.y + clear_btn.h * 0.5
            ),
            Some((HoverTarget::ClearAlerts, Some(ACTION_CLEAR_ALERTS)))
        );

        // 3b) Routine DNS NXDOMAIN + Port Unreachable + TLS Warning + 5 scattered non-burst RSTs
        // (all severity=1, severe_errors=0, total_error_frames=0) MUST NOT blow open the red card!
        let mut routine_warns = empty_telemetry();
        routine_warns.errors = ErrorCounts {
            tcp_rst: 5,
            tcp_zero_win: 1,
            icmp_err: 1,
            dns_err: 4,
            tls_alert: 1,
        };
        routine_warns.total_warn_frames = 12;
        routine_warns.recent_alerts.push(RecentAlert {
            kind: AlertKind::DnsError,
            severity: 1,
            summary: "DNS NXDOMAIN".into(),
            endpoint: "dns.google:53".into(),
            app: Some("mDNSResponder".into()),
            time_ns: now_ns.saturating_sub(2_000_000_000),
            count: 4,
        });
        let routine_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &warn_rec,
            routine_warns,
            Vec::new(),
            now_ns,
        );
        assert!(!routine_model.has_any_error);
        assert!(routine_model.has_any_warning);
        assert!(!routine_model.should_expand_health());
        assert!(!routine_model.error_kpis.tcp_is_danger);
        assert!(!routine_model.error_kpis.icmp_is_danger);
        assert!(!routine_model.error_kpis.dns_tls_is_danger);
        assert!(!routine_model.error_kpis.dropped_is_danger);
        assert!(!Layout::compute(&routine_model, true).health_expanded);

        // 4) Escalated severe error (total_error_frames > 0 & severe_errors.tcp_rst > 0) expands
        // Card 4 in red, while warning-only KPIs alongside it stay calm amber (is_danger == false).
        let mut rst_burst = empty_telemetry();
        rst_burst.errors.tcp_rst = 6;
        rst_burst.errors.dns_err = 2; // warning-only NXDOMAIN alongside real RST burst
        rst_burst.severe_errors.tcp_rst = 6;
        rst_burst.total_error_frames = 6;
        rst_burst.total_warn_frames = 2;
        let burst_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &warn_rec,
            rst_burst,
            Vec::new(),
            now_ns,
        );
        assert!(burst_model.has_any_error);
        assert!(burst_model.should_expand_health());
        assert!(burst_model.error_kpis.tcp_is_danger);
        assert!(!burst_model.error_kpis.dns_tls_is_danger);
        assert!(!burst_model.error_kpis.icmp_is_danger);
        assert!(!burst_model.error_kpis.dropped_is_danger);
        let burst_layout = Layout::compute(&burst_model, true);
        assert!(burst_layout.health_expanded);
        assert!(burst_layout.clear_alerts_btn.is_some());

        // 5) effective_kernel_dropped > 0 expands Card 4 and marks dropped_is_danger.
        let mut drop_rec = Recorder::default();
        drop_rec.state.phase = Phase::Live;
        drop_rec.state.interface = "en0".into();
        drop_rec.state.kernel_dropped = Some(3);
        let drop_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &drop_rec,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        assert!(drop_model.has_any_error);
        assert!(drop_model.error_kpis.dropped_is_danger);
        assert_eq!(drop_model.error_kpis.kernel_dropped, 3);
        assert!(Layout::compute(&drop_model, true).health_expanded);
    }

    #[test]
    fn hit_testing_watches_toggles_interface_pill_and_actions() {
        let now_ns = 1_750_000_000_000_000_000u64;

        // Idle phase: InterfacePill is enabled and triggers ACTION_CYCLE_INTERFACE.
        let mut rec = Recorder::default();
        rec.state.phase = Phase::Idle;
        rec.state.interface = "en0".into();
        rec.local_ip = Some("198.51.100.42".into());
        rec.state.publication = Some(sample_publication(120, 48_000));
        let idle_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &rec,
            empty_telemetry(),
            vec![sample_watch(0, "Safari", 2_000, 8_000, 0)],
            now_ns,
        );
        let idle_layout = Layout::compute(&idle_model, false);
        assert!(idle_model.can_cycle_interface);
        assert_eq!(idle_model.interface_pill_text, "en0 · 198.51.100.42 ▾");
        assert_eq!(
            idle_layout.hit_test(
                &idle_model,
                idle_layout.interface_pill.x + 10.0,
                idle_layout.interface_pill.y + 10.0
            ),
            Some((HoverTarget::InterfacePill, Some(ACTION_CYCLE_INTERFACE)))
        );
        // Idle action strip: fixed 4 slots -> Workbench | Last 1m | Mark (disabled) | Start
        assert_eq!(idle_model.actions.len(), 4);
        assert_eq!(idle_model.actions[0].tag, ACTION_WORKBENCH);
        assert_eq!(idle_model.actions[0].label, "工作台");
        assert!(idle_model.actions[0].enabled);
        assert_eq!(idle_model.actions[1].tag, ACTION_LAST_MINUTE);
        assert_eq!(idle_model.actions[1].label, "近 1 分");
        assert!(idle_model.actions[1].enabled);
        assert_eq!(idle_model.actions[2].tag, ACTION_MARK);
        assert_eq!(idle_model.actions[2].label, "标记");
        assert!(!idle_model.actions[2].enabled);
        assert_eq!(idle_model.actions[3].tag, ACTION_START_MONITOR);
        assert_eq!(idle_model.actions[3].label, "开始监控");
        assert!(idle_model.actions[3].enabled);
        assert_eq!(idle_model.actions[3].tone, PillTone::Success);
        let mark_pill = idle_layout.action_pills[2];
        assert_eq!(
            idle_layout.hit_test(
                &idle_model,
                mark_pill.x + mark_pill.w * 0.5,
                mark_pill.y + mark_pill.h * 0.5
            ),
            None
        );
        let start_pill = idle_layout.action_pills[3];
        assert_eq!(
            idle_layout.hit_test(
                &idle_model,
                start_pill.x + start_pill.w * 0.5,
                start_pill.y + start_pill.h * 0.5
            ),
            Some((HoverTarget::ActionPill(3), Some(ACTION_START_MONITOR)))
        );

        // Live phase: InterfacePill is disabled (read-only badge, returns None).
        rec.state.phase = Phase::Live;
        for i in 0..10 {
            rec.timeline.push_back(TimelineBin {
                down_bps: 10_000 + i * 2_000,
                up_bps: 3_000 + i * 500,
                other_bps: 0,
                pps: 40 + i,
                errors: 0,
                warnings: 0,
                marked: false,
            });
        }
        let watches = vec![
            sample_watch(0, "Safari", 4_000, 18_000, 0),
            sample_watch(1, "Tailscale", 1_000, 2_000, 0),
            sample_watch(2, "github.com", 500, 5_000, 2),
        ];
        let live_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &rec,
            rich_telemetry(now_ns),
            watches,
            now_ns,
        );
        let live_layout = Layout::compute(&live_model, false);
        assert!(!live_model.can_cycle_interface);
        assert_eq!(live_model.interface_pill_text, "en0 · 198.51.100.42");
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.interface_pill.x + 10.0,
                live_layout.interface_pill.y + 10.0
            ),
            None
        );

        // WatchRow(i) -> ACTION_FOCUS_WATCH_BASE + i; WatchUnpin(i) -> ACTION_UNPIN_WATCH_BASE + i.
        for i in 0..3 {
            let row = live_layout.watch_rows[i];
            assert_eq!(
                live_layout.hit_test(&live_model, row.x + 40.0, row.y + row.h * 0.5),
                Some((
                    HoverTarget::WatchRow(i),
                    Some(ACTION_FOCUS_WATCH_BASE + i as isize)
                ))
            );
            let unpin = live_layout.watch_unpins[i];
            assert_eq!(
                live_layout.hit_test(&live_model, unpin.x + unpin.w * 0.5, unpin.y + unpin.h * 0.5),
                Some((
                    HoverTarget::WatchUnpin(i),
                    Some(ACTION_UNPIN_WATCH_BASE + i as isize)
                ))
            );
        }

        // Local UI toggles: TimelineMetricToggle & ToggleTopologyCollapse return None action tag.
        let tgl = live_layout.timeline_metric_toggle;
        assert_eq!(
            live_layout.hit_test(&live_model, tgl.x + tgl.w * 0.5, tgl.y + tgl.h * 0.5),
            Some((HoverTarget::TimelineMetricToggle, None))
        );
        let col = live_layout.topo_collapse_btn;
        assert_eq!(
            live_layout.hit_test(&live_model, col.x + col.w * 0.5, col.y + col.h * 0.5),
            Some((HoverTarget::ToggleTopologyCollapse, None))
        );
        let open_btn = live_layout.topo_open_btn;
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                open_btn.x + open_btn.w * 0.5,
                open_btn.y + open_btn.h * 0.5
            ),
            Some((HoverTarget::OpenTopology, Some(ACTION_OPEN_TOPOLOGY)))
        );

        // Header convenience buttons: CopySummary & TogglePopoverPin
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.copy_btn.x + live_layout.copy_btn.w * 0.5,
                live_layout.copy_btn.y + live_layout.copy_btn.h * 0.5
            ),
            Some((HoverTarget::CopySummary, Some(ACTION_COPY_SUMMARY)))
        );
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.pin_btn.x + live_layout.pin_btn.w * 0.5,
                live_layout.pin_btn.y + live_layout.pin_btn.h * 0.5
            ),
            Some((HoverTarget::TogglePopoverPin, Some(ACTION_TOGGLE_POPOVER_PIN)))
        );

        // Topology app & peer nodes hit TopoApp / TopoPeer; their right-edge pin buttons quick-pin!
        let app0 = live_layout.topo_layout.app_rects[0];
        assert_eq!(
            live_layout.hit_test(&live_model, app0.x + 20.0, app0.y + 10.0),
            Some((HoverTarget::TopoApp(0), Some(ACTION_OPEN_TOPOLOGY)))
        );
        let app0_pin = live_layout.topo_layout.app_pin_rects[0];
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                app0_pin.x + app0_pin.w * 0.5,
                app0_pin.y + app0_pin.h * 0.5
            ),
            Some((HoverTarget::PinTopoApp(0), Some(ACTION_PIN_TOPO_APP_BASE)))
        );
        let peer1 = live_layout.topo_layout.peer_rects[1];
        assert_eq!(
            live_layout.hit_test(&live_model, peer1.x + 20.0, peer1.y + 10.0),
            Some((HoverTarget::TopoPeer(1), Some(ACTION_OPEN_TOPOLOGY)))
        );
        let peer1_pin = live_layout.topo_layout.peer_pin_rects[1];
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                peer1_pin.x + peer1_pin.w * 0.5,
                peer1_pin.y + peer1_pin.h * 0.5
            ),
            Some((
                HoverTarget::PinTopoPeer(1),
                Some(ACTION_PIN_TOPO_PEER_BASE + 1)
            ))
        );

        // Card 1 ResetPeak hit-test when peak > 0.
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.reset_peak_rect.x + 12.0,
                live_layout.reset_peak_rect.y + 7.0
            ),
            Some((HoverTarget::ResetPeak, Some(ACTION_RESET_PEAK)))
        );

        // Timeline scrub & card header click.
        let last_x = timeline_slot_x(9, 10, live_layout.chart_plot);
        assert_eq!(
            live_layout.hit_test(&live_model, last_x, live_layout.chart_plot.y + 20.0),
            Some((HoverTarget::TimelineScrub(9), None))
        );
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.timeline_card.x + 30.0,
                live_layout.timeline_card.y + 18.0
            ),
            Some((HoverTarget::TimelineCard, Some(ACTION_LAST_MINUTE)))
        );

        // Diagnostics card click & ClearAlerts button in expanded card.
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                live_layout.diagnostics_card.x + 40.0,
                live_layout.diagnostics_card.y + 12.0
            ),
            Some((HoverTarget::DiagnosticsCard, Some(ACTION_OPEN_DIAGNOSTICS)))
        );
        let clear_rect = live_layout.clear_alerts_btn.expect("clear button visible");
        assert_eq!(
            live_layout.hit_test(
                &live_model,
                clear_rect.x + clear_rect.w * 0.5,
                clear_rect.y + clear_rect.h * 0.5
            ),
            Some((HoverTarget::ClearAlerts, Some(ACTION_CLEAR_ALERTS)))
        );

        // Idle zero-data timeline guard (P2-3): hovering over idle placeholder must NOT scrub!
        let mut zero_idle = Recorder::default();
        zero_idle.state.phase = Phase::Idle;
        zero_idle.state.interface = "en0".into();
        for _ in 0..10 {
            zero_idle.timeline.push_back(TimelineBin {
                down_bps: 0,
                up_bps: 0,
                other_bps: 0,
                pps: 0,
                errors: 0,
                warnings: 0,
                marked: false,
            });
        }
        let zero_model = DashboardModel::from_recorder_with_telemetry_and_watches(
            &zero_idle,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        assert!(!zero_model.has_timeline_curve());
        let zero_layout = Layout::compute(&zero_model, false);
        assert!(zero_layout.clear_alerts_btn.is_none());
        let zero_last_x = timeline_slot_x(9, 10, zero_layout.chart_plot);
        assert_eq!(
            zero_layout.hit_test(&zero_model, zero_last_x, zero_layout.chart_plot.y + 20.0),
            None
        );
        // Also when peak == 0, ResetPeak is inactive.
        assert_eq!(
            zero_layout.hit_test(
                &zero_model,
                zero_layout.reset_peak_rect.x + 12.0,
                zero_layout.reset_peak_rect.y + 7.0
            ),
            None
        );
    }

    #[test]
    fn bipartite_topology_geometry_and_hover_isolation() {
        let now_ns = 1_750_000_000_000_000_000u64;
        let snap = rich_telemetry(now_ns);
        let (apps, peers, links) =
            build_topo_views(&snap.top_apps, &snap.top_peers, &snap.links);
        assert_eq!(apps.len(), 3);
        assert_eq!(peers.len(), 3);
        assert_eq!(links.len(), 4);

        let area = RectF::new(24.0, 320.0, 352.0, 74.0);
        let topo = TopologyLayout::compute(area, &apps, &peers, &links);
        assert_eq!(topo.app_rects.len(), 3);
        assert_eq!(topo.peer_rects.len(), 3);
        assert_eq!(topo.edges.len(), 4);

        // Exact 126pt app column + 62pt center span + 164pt peer column = 352pt.
        for r in &topo.app_rects {
            assert!((r.w - 126.0).abs() < 1e-6);
            assert!(r.y >= area.y && r.y + r.h <= area.y + area.h + 1e-6);
        }
        for r in &topo.peer_rects {
            assert!((r.w - 164.0).abs() < 1e-6);
            assert!((r.x - (area.x + 126.0 + 62.0)).abs() < 1e-6);
            assert!(r.y >= area.y && r.y + r.h <= area.y + area.h + 1e-6);
        }

        // Highest-byte link gets max width (2.6pt), lowest gets thinner (>= 1.2pt).
        assert!((topo.edges[0].width - 2.6).abs() < 1e-6);
        assert!(topo.edges[3].width < topo.edges[0].width);
        assert!(topo.edges[3].width >= 1.2);
        assert!(topo.edges[0].has_error);
        assert!(!topo.edges[1].has_error);

        // Hovering TopoApp(0) highlights app 0, peers 0 & 1, edges 0 & 1, dimming app 1/2 & peer 2.
        let hi_app0 = compute_topo_highlight(
            Some(HoverTarget::TopoApp(0)),
            apps.len(),
            peers.len(),
            &topo.edges,
        );
        assert!(hi_app0.active);
        assert_eq!(hi_app0.app_highlighted, vec![true, false, false]);
        assert_eq!(hi_app0.peer_highlighted, vec![true, true, false]);
        assert_eq!(hi_app0.edge_highlighted, vec![true, true, false, false]);

        // Hovering TopoPeer(1) highlights peer 1, apps 0 & 1, edges 1 & 2, dimming app 2 & peer 0/2.
        let hi_peer1 = compute_topo_highlight(
            Some(HoverTarget::TopoPeer(1)),
            apps.len(),
            peers.len(),
            &topo.edges,
        );
        assert!(hi_peer1.active);
        assert_eq!(hi_peer1.app_highlighted, vec![true, true, false]);
        assert_eq!(hi_peer1.peer_highlighted, vec![false, true, false]);
        assert_eq!(hi_peer1.edge_highlighted, vec![false, true, true, false]);

        // Hovering PinTopoApp(0) & PinTopoPeer(1) keep the exact same hover isolation!
        assert_eq!(
            compute_topo_highlight(
                Some(HoverTarget::PinTopoApp(0)),
                apps.len(),
                peers.len(),
                &topo.edges,
            ),
            hi_app0
        );
        assert_eq!(
            compute_topo_highlight(
                Some(HoverTarget::PinTopoPeer(1)),
                apps.len(),
                peers.len(),
                &topo.edges,
            ),
            hi_peer1
        );

        // No hover -> inactive, everything highlighted.
        let hi_none = compute_topo_highlight(None, apps.len(), peers.len(), &topo.edges);
        assert!(!hi_none.active);
        assert!(hi_none.app_highlighted.iter().all(|&v| v));
        assert!(hi_none.peer_highlighted.iter().all(|&v| v));
        assert!(hi_none.edge_highlighted.iter().all(|&v| v));
    }

    #[test]
    fn timeline_hover_mapping_and_scrub_readout_handle_edges() {
        let plot = RectF::new(24.0, 200.0, 352.0, 66.0);
        assert_eq!(timeline_hover_index(300.0, plot, 0), None);
        assert_eq!(timeline_hover_index(10.0, plot, 60), None);
        assert_eq!(timeline_hover_index(400.0, plot, 60), None);

        assert_eq!(timeline_hover_index(plot.x, plot, 60), Some(0));
        assert_eq!(timeline_hover_index(plot.x + plot.w, plot, 60), Some(59));

        assert_eq!(timeline_hover_index(plot.x + 20.0, plot, 10), None);
        let first_x = timeline_slot_x(0, 10, plot);
        let last_x = timeline_slot_x(9, 10, plot);
        assert_eq!(timeline_hover_index(first_x, plot, 10), Some(0));
        assert_eq!(timeline_hover_index(last_x, plot, 10), Some(9));

        assert_eq!(timeline_hover_index(plot.x + plot.w, plot, 1), Some(0));
        assert_eq!(timeline_hover_index(plot.x, plot, 1), None);

        let bin = TimelinePoint {
            down_bps: 48_000,
            up_bps: 12_000,
            other_bps: 0,
            pps: 84,
            errors: 2,
            warnings: 0,
            marked: false,
        };
        let (text, badge) = format_scrub_readout(&bin, 14);
        assert_eq!(text, "-14s · ↑ 12 KB/s · ↓ 48 KB/s · 84 pps");
        assert_eq!(badge, Some(("2 异常".to_owned(), true)));

        let marked_now = TimelinePoint {
            down_bps: 0,
            up_bps: 0,
            other_bps: 1_500_000,
            pps: 300,
            errors: 0,
            warnings: 0,
            marked: true,
        };
        let (text2, badge2) = format_scrub_readout(&marked_now, 0);
        assert_eq!(text2, "现在 · 1.5 MB/s · 300 pps");
        assert_eq!(badge2, Some(("◆ 已标记".to_owned(), false)));
    }

    #[test]
    fn monotone_cubic_and_sparkline_stay_within_bounds() {
        let plot = RectF::new(24.0, 200.0, 352.0, 66.0);
        let samples = vec![0, 0, 50_000, 50_000, 0, 120_000, 0, 0, 80_000, 10_000];
        let pts = chart_points(&samples, log_bps_ceiling(120_000), LOG_BPS_FLOOR, plot);
        assert_eq!(pts.len(), samples.len());
        let baseline = plot.y + plot.h;
        let segs = monotone_cubic_segments(&pts, plot.y + 1.0, baseline);
        assert_eq!(segs.len(), samples.len() - 1);
        for seg in &segs {
            assert!(seg.cp1.1 >= plot.y + 1.0 && seg.cp1.1 <= baseline);
            assert!(seg.cp2.1 >= plot.y + 1.0 && seg.cp2.1 <= baseline);
            assert!(seg.end.1 >= plot.y && seg.end.1 <= baseline);
        }

        // All-zero sparkline returns empty (draws flat baseline); active sparkline stays bounded.
        let spark_rect = RectF::new(150.0, 280.0, 96.0, 16.0);
        assert!(sparkline_points(&[0, 0, 0], spark_rect).is_empty());
        let sp = sparkline_points(&[0, 5_000, 20_000, 10_000], spark_rect);
        assert_eq!(sp.len(), 4);
        for &(x, y) in &sp {
            assert!(x >= spark_rect.x && x <= spark_rect.x + spark_rect.w + 1e-6);
            assert!(y >= spark_rect.y && y <= spark_rect.y + spark_rect.h);
        }
    }

    #[test]
    fn start_and_stop_share_exact_slot_rect_across_phases() {
        let now_ns = 1_750_000_000_000_000_000u64;
        let assert_rect_bits_eq = |a: RectF, b: RectF, ctx: &str| {
            assert_eq!(a.x.to_bits(), b.x.to_bits(), "{ctx}: x mismatch");
            assert_eq!(a.y.to_bits(), b.y.to_bits(), "{ctx}: y mismatch");
            assert_eq!(a.w.to_bits(), b.w.to_bits(), "{ctx}: w mismatch");
            assert_eq!(a.h.to_bits(), b.h.to_bits(), "{ctx}: h mismatch");
        };

        let build = |phase: Phase, has_pub: bool| {
            let mut rec = Recorder::default();
            rec.state.phase = phase;
            rec.state.interface = "en0".into();
            if has_pub {
                rec.state.publication = Some(sample_publication(100, 40_000));
            }
            let model = DashboardModel::from_recorder_with_telemetry_and_watches(
                &rec,
                empty_telemetry(),
                Vec::new(),
                now_ns,
            );
            let layout = Layout::compute(&model, true);
            (model, layout)
        };

        let cases = [
            (
                Phase::Idle,
                ACTION_START_MONITOR,
                "play.circle.fill",
                "开始监控",
                PillTone::Success,
                true,
            ),
            (
                Phase::Live,
                ACTION_STOP_OR_SAVE,
                "stop.circle.fill",
                "停止监控",
                PillTone::Danger,
                true,
            ),
            (
                Phase::Request,
                ACTION_STOP_OR_SAVE,
                "xmark.circle",
                "取消授权",
                PillTone::Danger,
                true,
            ),
            (
                Phase::Stopping,
                ACTION_STOP_OR_SAVE,
                "hourglass",
                "正在停止…",
                PillTone::Neutral,
                false,
            ),
            (
                Phase::Saving,
                ACTION_STOP_OR_SAVE,
                "hourglass",
                "正在停止…",
                PillTone::Neutral,
                false,
            ),
        ];

        let (_, base_layout) = build(Phase::Idle, false);
        assert_eq!(base_layout.action_pills.len(), 4);
        let base_slot0 = base_layout.action_pills[0];
        let base_slot3 = base_layout.action_pills[3];

        for has_pub in [false, true] {
            for (phase, tag, symbol, label, tone, enabled) in cases {
                let (model, layout) = build(phase, has_pub);
                assert_eq!(model.actions.len(), 4, "phase={phase:?} has_pub={has_pub}");
                assert_eq!(
                    layout.action_pills.len(),
                    4,
                    "phase={phase:?} has_pub={has_pub}"
                );

                // Slot 0: Workbench
                assert_eq!(model.actions[0].tag, ACTION_WORKBENCH);
                assert_eq!(model.actions[0].symbol, "macwindow");
                assert_eq!(model.actions[0].label, "工作台");
                assert_eq!(model.actions[0].tone, PillTone::Accent);
                assert!(model.actions[0].enabled);

                // Slot 1: Last 1 minute
                assert_eq!(model.actions[1].tag, ACTION_LAST_MINUTE);
                assert_eq!(model.actions[1].symbol, "clock.arrow.circlepath");
                assert_eq!(model.actions[1].label, "近 1 分");
                assert_eq!(model.actions[1].tone, PillTone::Neutral);
                assert_eq!(model.actions[1].enabled, has_pub);

                // Slot 2: Mark
                assert_eq!(model.actions[2].tag, ACTION_MARK);
                assert_eq!(model.actions[2].symbol, "flag.fill");
                assert_eq!(model.actions[2].label, "标记");
                assert_eq!(model.actions[2].tone, PillTone::Neutral);
                assert_eq!(model.actions[2].enabled, phase == Phase::Live && has_pub);

                // Slot 3: Primary capture lifecycle toggle
                assert_eq!(model.actions[3].tag, tag);
                assert_eq!(model.actions[3].symbol, symbol);
                assert_eq!(model.actions[3].label, label);
                assert_eq!(model.actions[3].tone, tone);
                assert_eq!(model.actions[3].enabled, enabled);

                // Spatial invariance: bit-for-bit identical Slot 0 & Slot 3 across every phase.
                assert_rect_bits_eq(
                    layout.action_pills[0],
                    base_slot0,
                    &format!("slot0 phase={phase:?} has_pub={has_pub}"),
                );
                assert_rect_bits_eq(
                    layout.action_pills[3],
                    base_slot3,
                    &format!("slot3 phase={phase:?} has_pub={has_pub}"),
                );

                // Hit-testing Slot 3 matches enabled & expected tag.
                let hit = layout.hit_test(
                    &model,
                    base_slot3.x + base_slot3.w * 0.5,
                    base_slot3.y + base_slot3.h * 0.5,
                );
                if enabled {
                    assert_eq!(hit, Some((HoverTarget::ActionPill(3), Some(tag))));
                } else {
                    assert_eq!(hit, None);
                }
            }
        }
    }

    #[test]
    fn log_scale_keeps_small_traffic_readable_beside_megabyte_bursts() {
        // Order-of-magnitude ceiling ladders.
        assert_eq!(log_bps_ceiling(0), 10 * KIB);
        assert_eq!(log_bps_ceiling(3 * KIB), 10 * KIB);
        assert_eq!(log_bps_ceiling(50 * KIB), 100 * KIB);
        assert_eq!(log_bps_ceiling(500 * KIB), MIB);
        assert_eq!(log_bps_ceiling(8 * MIB), 10 * MIB);
        assert_eq!(log_bps_ceiling(80 * MIB), 100 * MIB);
        assert_eq!(log_bps_ceiling(500 * MIB), GIB);
        assert_eq!(log_bps_ceiling(4 * GIB), 10 * GIB);

        assert_eq!(log_pps_ceiling(0), 100);
        assert_eq!(log_pps_ceiling(42), 100);
        assert_eq!(log_pps_ceiling(100), 100);
        assert_eq!(log_pps_ceiling(850), 1_000);
        assert_eq!(log_pps_ceiling(8_000), 10_000);
        assert_eq!(log_pps_ceiling(80_000), 100_000);
        assert_eq!(log_pps_ceiling(800_000), 1_000_000);

        // At 8 MB/s peak (10 MB/s ceiling): 0 -> 0.0, 3 KB/s -> ~0.24 (>= 0.20), strictly monotonic.
        let ceiling = log_bps_ceiling(8 * MIB);
        assert_eq!(ceiling, 10 * MIB);
        assert_eq!(log_y_norm(0, ceiling, LOG_BPS_FLOOR), 0.0);

        let n_3k = log_y_norm(3 * KIB, ceiling, LOG_BPS_FLOOR);
        let n_100k = log_y_norm(100 * KIB, ceiling, LOG_BPS_FLOOR);
        let n_1m = log_y_norm(MIB, ceiling, LOG_BPS_FLOOR);
        let n_8m = log_y_norm(8 * MIB, ceiling, LOG_BPS_FLOOR);
        let n_ceil = log_y_norm(ceiling, ceiling, LOG_BPS_FLOOR);
        assert!(n_3k >= 0.20, "3 KB/s should stay clearly readable: {n_3k}");
        assert!((n_3k - 0.24).abs() < 0.02, "expected ~0.24, got {n_3k}");
        assert!((n_100k - 0.56).abs() < 0.02, "expected ~0.56, got {n_100k}");
        assert!((n_1m - 0.78).abs() < 0.02, "expected ~0.78, got {n_1m}");
        assert!((n_8m - 0.98).abs() < 0.02, "expected ~0.98, got {n_8m}");
        assert!((n_ceil - 1.0).abs() < 1e-12);

        let ladder_samples = [0, 256, 3 * KIB, 10 * KIB, 100 * KIB, MIB, 8 * MIB, ceiling];
        for pair in ladder_samples.windows(2) {
            let y0 = log_y_norm(pair[0], ceiling, LOG_BPS_FLOOR);
            let y1 = log_y_norm(pair[1], ceiling, LOG_BPS_FLOOR);
            assert!(
                y1 > y0,
                "log_y_norm must be strictly monotonic: {} ({y0}) -> {} ({y1})",
                pair[0],
                pair[1]
            );
        }

        // Grid ticks land cleanly inside (0.0, 1.0] with exact order-of-magnitude labels.
        let bps_tick_expectations = [
            (10 * KIB, "10 KB/s", "1 KB/s"),
            (100 * KIB, "100 KB/s", "1 KB/s"),
            (MIB, "1 MB/s", "10 KB/s"),
            (10 * MIB, "10 MB/s", "100 KB/s"),
            (100 * MIB, "100 MB/s", "1 MB/s"),
            (GIB, "1 GB/s", "10 MB/s"),
            (10 * GIB, "10 GB/s", "100 MB/s"),
        ];
        for (c, expected_top, expected_mid) in bps_tick_expectations {
            let ticks = log_grid_ticks(c, false);
            assert_eq!(ticks.len(), 2);
            assert_eq!(ticks[0].1, expected_top);
            assert_eq!(ticks[1].1, expected_mid);
            assert!((ticks[0].0 - 1.0).abs() < 1e-12);
            assert!(ticks[1].0 > 0.0 && ticks[1].0 < 1.0);
        }

        let pps_tick_expectations = [
            (100, "100 pps", "10 pps"),
            (1_000, "1K pps", "10 pps"),
            (10_000, "10K pps", "100 pps"),
            (100_000, "100K pps", "1K pps"),
            (1_000_000, "1M pps", "10K pps"),
        ];
        for (c, expected_top, expected_mid) in pps_tick_expectations {
            let ticks = log_grid_ticks(c, true);
            assert_eq!(ticks.len(), 2);
            assert_eq!(ticks[0].1, expected_top);
            assert_eq!(ticks[1].1, expected_mid);
            assert!((ticks[0].0 - 1.0).abs() < 1e-12);
            assert!(ticks[1].0 > 0.0 && ticks[1].0 < 1.0);
        }

        // Scrub point Y matches drawn curve Y bit-for-bit in both BPS and PPS modes.
        let plot = RectF::new(24.0, 200.0, 352.0, 66.0);
        let bps_samples = [0, 3 * KIB, 100 * KIB, MIB, 8 * MIB];
        let bps_pts = chart_points(&bps_samples, ceiling, LOG_BPS_FLOOR, plot);
        assert_eq!(bps_pts.len(), bps_samples.len());
        for (i, &val) in bps_samples.iter().enumerate() {
            let scrub_y = series_y_for_value(val, ceiling, LOG_BPS_FLOOR, plot);
            assert_eq!(
                bps_pts[i].1.to_bits(),
                scrub_y.to_bits(),
                "BPS scrub Y must match curve Y at index {i}"
            );
        }

        let pps_ceiling = log_pps_ceiling(8_000);
        let pps_samples = [0, 10, 100, 1_500, 8_000];
        let pps_pts = chart_points(&pps_samples, pps_ceiling, LOG_PPS_FLOOR, plot);
        assert_eq!(pps_pts.len(), pps_samples.len());
        for (i, &val) in pps_samples.iter().enumerate() {
            let scrub_y = series_y_for_value(val, pps_ceiling, LOG_PPS_FLOOR, plot);
            assert_eq!(
                pps_pts[i].1.to_bits(),
                scrub_y.to_bits(),
                "PPS scrub Y must match curve Y at index {i}"
            );
        }

        // Watchlist 30s sparklines also use logarithmic scaling so 3 KB/s stays visible beside 8 MB/s.
        let spark_rect = RectF::new(150.0, 280.0, 96.0, 16.0);
        let sp = sparkline_points(&[0, 3 * KIB, 8 * MIB], spark_rect);
        assert_eq!(sp.len(), 3);
        let spark_baseline = spark_rect.y + spark_rect.h - 1.0;
        let spark_usable_h = spark_rect.h - 3.0;
        assert!((sp[0].1 - spark_baseline).abs() < 1e-9);
        assert!(
            spark_baseline - sp[1].1 >= 0.20 * spark_usable_h,
            "3 KB/s watch sparkline point should stay readable beside 8 MB/s burst"
        );
        assert!(sp[2].1 < sp[1].1);
    }

    #[test]
    fn format_helpers_alert_age_and_screen_intersection() {
        assert_eq!(format_elapsed(0), "00:00:00");
        assert_eq!(format_elapsed(765), "00:12:45");
        assert_eq!(format_count(1_234_567), "1,234,567");
        assert_eq!(compact_bytes_short(512), "512B");
        assert_eq!(compact_bytes_short(12_400), "12K");
        assert_eq!(compact_bytes_short(1_200_000), "1.2M");
        assert_eq!(compact_bytes_short(42_000_000), "42M");
        assert_eq!(
            format_cumulative_totals(0, 0, 2_500_000),
            ("其他 2.5 MB".to_owned(), "—".to_owned())
        );
        assert_eq!(
            format_cumulative_totals(1_000, 2_000, 0),
            ("1.0 KB".to_owned(), "2.0 KB".to_owned())
        );

        let now_ns = 1_750_000_000_000_000_000u64;
        assert_eq!(format_relative_age(now_ns, now_ns), "刚刚");
        assert_eq!(format_relative_age(now_ns - 5_000_000_000, now_ns), "5s 前");
        assert_eq!(format_relative_age(now_ns - 125_000_000_000, now_ns), "2m 前");
        assert_eq!(format_relative_age(now_ns - 7_200_000_000_000, now_ns), "2h 前");
        assert_eq!(format_relative_age(0, now_ns), "");

        let mut r = Recorder::default();
        r.state.phase = Phase::Idle;
        r.state.interface = "en0".into();
        r.state.publication = Some(sample_publication(12_345, 5_500_000));
        r.state.kernel_dropped = Some(7);
        r.stopped_elapsed = Some(Duration::from_secs(3665));
        let model = DashboardModel::from_recorder_with_telemetry(&r, rich_telemetry(now_ns), now_ns);
        assert_eq!(model.elapsed_text, "01:01:05");
        assert!(model.error_kpis.any_nonzero());
        assert_eq!(model.error_kpis.tcp_errors, 4);
        assert_eq!(model.error_kpis.kernel_dropped, 7);

        let screen = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1920.0, 1243.0));
        let onscreen = NSRect::new(NSPoint::new(1450.0, 1205.0), NSSize::new(79.0, 38.0));
        let thaw_parked = NSRect::new(NSPoint::new(-8779.0, 1205.0), NSSize::new(79.0, 38.0));
        assert!(rect_intersects_rect(onscreen, screen));
        assert!(!rect_intersects_rect(thaw_parked, screen));
    }

    #[test]
    fn extreme_log_grid_ticks_stay_separated_and_compact() {
        let plot = RectF::new(24.0, 200.0, 352.0, 66.0);

        for ceiling in [100 * GIB, TIB, 10_000 * GIB, PIB, EIB, u64::MAX] {
            let ticks = log_grid_ticks(ceiling, false);
            assert_eq!(ticks.len(), 2, "bps ceiling={ceiling}");
            let top_y = plot_y_for_norm(ticks[0].0, plot);
            let mid_y = plot_y_for_norm(ticks[1].0, plot);
            assert!(
                (mid_y - top_y).abs() >= MIN_GRID_TICK_LABEL_GAP,
                "bps ceiling={ceiling}: top_y={top_y}, mid_y={mid_y}, ticks={ticks:?}"
            );
            for (_, label) in &ticks {
                assert!(
                    label.chars().count() <= 12,
                    "bps ceiling={ceiling}: label {label:?} exceeds 12 chars"
                );
            }
        }

        for ceiling in [
            10_000_000,
            1_000_000_000,
            1_000_000_000_000,
            1_000_000_000_000_000,
            u64::MAX,
        ] {
            let ticks = log_grid_ticks(ceiling, true);
            assert_eq!(ticks.len(), 2, "pps ceiling={ceiling}");
            let top_y = plot_y_for_norm(ticks[0].0, plot);
            let mid_y = plot_y_for_norm(ticks[1].0, plot);
            assert!(
                (mid_y - top_y).abs() >= MIN_GRID_TICK_LABEL_GAP,
                "pps ceiling={ceiling}: top_y={top_y}, mid_y={mid_y}, ticks={ticks:?}"
            );
            for (_, label) in &ticks {
                assert!(
                    label.chars().count() <= 12,
                    "pps ceiling={ceiling}: label {label:?} exceeds 12 chars"
                );
            }
        }

        // Exact unit formatting for >= 1024 GiB/s.
        assert_eq!(format_log_bps_tick(TIB), "1 TB/s");
        assert_eq!(format_log_bps_tick(PIB), "1 PB/s");
        assert_eq!(format_log_bps_tick(EIB), "1 EB/s");
        assert_eq!(format_log_bps_tick(u64::MAX), "16 EB/s");

        // Belt-and-suspenders anti-overlap guard for intermediate tick labels.
        assert!(grid_tick_label_visible(0, 204.0, Some(204.0)));
        assert!(!grid_tick_label_visible(1, 216.9, Some(204.0)));
        assert!(grid_tick_label_visible(1, 217.0, Some(204.0)));
    }

    #[test]
    fn sanitize_hover_target_clears_timeline_card_when_last_minute_unavailable() {
        let now_ns = 1_750_000_000_000_000_000u64;

        let mut with_pub = Recorder::default();
        with_pub.state.phase = Phase::Live;
        with_pub.state.interface = "en0".into();
        with_pub.state.publication = Some(sample_publication(100, 40_000));
        let model_with_pub = DashboardModel::from_recorder_with_telemetry_and_watches(
            &with_pub,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        let layout_with_pub = Layout::compute(&model_with_pub, false);
        assert!(model_with_pub.can_open_last_minute);
        assert_eq!(
            sanitize_hover_target(
                Some(HoverTarget::TimelineCard),
                &model_with_pub,
                &layout_with_pub,
                false,
            ),
            Some(HoverTarget::TimelineCard)
        );

        let mut without_pub = Recorder::default();
        without_pub.state.phase = Phase::Idle;
        without_pub.state.interface = "en0".into();
        let model_without_pub = DashboardModel::from_recorder_with_telemetry_and_watches(
            &without_pub,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        let layout_without_pub = Layout::compute(&model_without_pub, false);
        assert!(!model_without_pub.can_open_last_minute);
        assert_eq!(
            sanitize_hover_target(
                Some(HoverTarget::TimelineCard),
                &model_without_pub,
                &layout_without_pub,
                false,
            ),
            None
        );

        let en_idle = DashboardModel::from_recorder_with_telemetry_and_watches_localized(
            crate::i18n::Language::En,
            &without_pub,
            empty_telemetry(),
            Vec::new(),
            now_ns,
        );
        assert_eq!(en_idle.status_title, "Standby");
        assert_eq!(en_idle.quit_label, "Quit");
        assert_eq!(en_idle.actions[0].label, "Workbench");
        assert_eq!(en_idle.actions[1].label, "Last 1m");
        assert_eq!(en_idle.actions[2].label, "Mark");
        assert_eq!(en_idle.actions[3].label, "Start");
    }
}
