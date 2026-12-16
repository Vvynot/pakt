//! Shared presentation logic, formatting, protocol taxonomy, alert/health
//! summaries, and monotone cubic curve math for both native live monitors
//! (macOS AppKit Menu Bar popover & Windows Win32/tiny-skia Quick Monitor).
//!
//! Headline rates and byte totals use decimal units; log axes, watch color
//! allocation, alert ordering, and Bezier monotonicity stay identical across
//! both platforms.

use super::{
    friendly_process_name, AlertKind, MiniPeerNode, RecentAlert, TelemetrySnapshot, TimelineBin,
    MAX_ALERT_ROWS, MAX_STATUS_WATCHES,
};
use crate::i18n::{t, Language};

/// Canonical 6-slot watch track accent colors (RGB hex) shared across desktop monitors.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const TRACK_COLOR_HEX: [u32; MAX_STATUS_WATCHES] = [
    0x087bff, 0x00a977, 0x8860cc, 0xc67408, 0xec558d, 0x258d9d,
];

pub(crate) fn speed(v: u64) -> String {
    match v {
        0..=999 => format!("{v} B/s"),
        1_000..=999_999 => format!("{:.0} KB/s", v as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB/s", v as f64 / 1e6),
        _ => format!("{:.1} GB/s", v as f64 / 1e9),
    }
}

pub(crate) fn format_bytes(v: u64) -> String {
    match v {
        0..=999 => format!("{v} B"),
        1_000..=999_999 => format!("{:.1} KB", v as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.1} MB", v as f64 / 1e6),
        _ => format!("{:.2} GB", v as f64 / 1e9),
    }
}

pub(crate) fn format_elapsed(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_rate_pps(pps: f64, lang: Language) -> String {
    let pps = if pps.is_finite() && pps > 0.0 {
        pps
    } else {
        0.0
    };
    let val = if pps >= 10_000.0 {
        format!("{:.1}k", pps / 1_000.0)
    } else {
        format_count(pps.round() as u64)
    };
    if lang.is_en() {
        format!("{val} pkt/s")
    } else {
        format!("{val} 包/秒")
    }
}

pub(crate) fn format_frames_total(frames: u64, lang: Language) -> String {
    let grouped = format_count(frames);
    if lang.is_en() {
        format!("{grouped} frames")
    } else {
        format!("{grouped} 帧")
    }
}

pub(crate) fn format_watch_rate_localized(
    lang: Language,
    is_live: bool,
    up_bps: u64,
    down_bps: u64,
    other_bps: u64,
    total_frames: u64,
) -> String {
    if is_live {
        if up_bps > 0 && down_bps > 0 {
            format!(
                "↑ {} ↓ {}",
                compact_bytes_short(up_bps),
                compact_bytes_short(down_bps)
            )
        } else {
            speed(down_bps.saturating_add(up_bps).saturating_add(other_bps))
        }
    } else {
        format_frames_total(total_frames, lang)
    }
}

/// Canonical short uppercase protocol tag (max 4 chars) for compact topology badges.
pub(crate) fn short_protocol_tag(raw: &str) -> String {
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

/// Unified protocol badge classification shared by macOS AppKit and Windows Win32 monitors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtocolKind {
    Tls,
    Quic,
    Tcp,
    Dns,
    Udp,
    Icmp,
    Other,
}

impl ProtocolKind {
    pub(crate) fn from_tag(tag: &str) -> Self {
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

    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn badge_hex(self) -> u32 {
        match self {
            Self::Tls => 0x5b64ef,
            Self::Quic => 0x058c93,
            Self::Tcp => 0x087bff,
            Self::Dns => 0x117849,
            Self::Udp => 0x7b5cd6,
            Self::Icmp => 0xdb521e,
            Self::Other => 0x616d80,
        }
    }
}

pub(crate) fn is_unattributed_app(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty() || trimmed == "其他进程"
}

pub(crate) fn display_app_label(raw: &str, lang: Language) -> String {
    let trimmed = raw.trim();
    if trimmed == "其他进程" {
        return t(lang, "Unattributed", "未归属").to_owned();
    }
    let friendly = friendly_process_name(trimmed);
    if friendly.trim().is_empty() {
        t(lang, "Unknown Process", "未知进程").to_owned()
    } else {
        friendly
    }
}

pub(crate) fn display_peer_label(peer: &MiniPeerNode, lang: Language) -> String {
    if !peer.display_label.trim().is_empty() {
        peer.display_label.clone()
    } else if !peer.label.trim().is_empty() {
        peer.label.clone()
    } else {
        peer.top_app
            .as_deref()
            .map(friendly_process_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| t(lang, "Remote Peer", "远端节点").to_owned())
    }
}

pub(crate) fn is_error_alert(alert: &RecentAlert) -> bool {
    alert.severity >= 2
}

/// Return up to `MAX_ALERT_ROWS` recent alerts ordered newest-first regardless
/// of whether the underlying ring arrived in chronological or reverse order.
pub(crate) fn ordered_recent_alerts(alerts: &[RecentAlert]) -> Vec<&RecentAlert> {
    let chronological = alerts.len() > 1
        && alerts.first().is_some_and(|first| {
            alerts
                .last()
                .is_some_and(|last| first.time_ns > 0 && last.time_ns > first.time_ns)
        });
    if chronological {
        alerts.iter().rev().take(MAX_ALERT_ROWS).collect()
    } else {
        alerts.iter().take(MAX_ALERT_ROWS).collect()
    }
}

/// Ensure alert summaries never leak raw Chinese text when the UI language is English.
pub(crate) fn localized_alert_summary(alert: &RecentAlert, lang: Language) -> String {
    if lang.is_en() && !alert.summary.is_ascii() {
        match alert.kind {
            AlertKind::TcpRst => "TCP RST",
            AlertKind::TcpZeroWindow => "Zero window",
            AlertKind::IcmpError => "ICMP error",
            AlertKind::DnsError => "DNS error",
            AlertKind::TlsAlert => "TLS alert",
        }
        .to_owned()
    } else {
        alert.summary.clone()
    }
}

/// Shared severity predicate determining when the health footer expands its error breakdown.
pub(crate) fn health_is_severe(details: &TelemetrySnapshot, dropped: u64) -> bool {
    details.total_error_frames > 0
        || details.severe_errors.total() > 0
        || dropped > 0
        || details.recent_alerts.iter().any(is_error_alert)
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_health_headline(
    details: &TelemetrySnapshot,
    dropped: u64,
    severe: bool,
    lang: Language,
) -> String {
    let e = &details.errors;
    let labels = [
        (e.tcp_rst, t(lang, "resets", "次连接重置")),
        (e.tcp_zero_win, t(lang, "zero windows", "次零窗口")),
        (e.icmp_err, t(lang, "ICMP errors", "次 ICMP 异常")),
        (e.dns_err, t(lang, "DNS errors", "次 DNS 异常")),
        (e.tls_alert, t(lang, "TLS alerts", "次 TLS 告警")),
        (dropped, t(lang, "drops", "次丢包")),
    ];
    let total = e
        .total()
        .max(
            details
                .total_warn_frames
                .saturating_add(details.total_error_frames),
        )
        .saturating_add(dropped)
        .max(1);
    let label = labels
        .into_iter()
        .find(|&(n, _)| n == total)
        .map(|(_, s)| s)
        .unwrap_or(t(lang, "alerts", "条告警"));
    let severity = if severe {
        t(lang, "Error", "异常")
    } else {
        t(lang, "Warning", "注意")
    };
    format!("{severity} · {total} {label}")
}

/// Format a timeline hover scrub readout and optional anomaly/bookmark badge.
pub(crate) fn format_scrub_readout_localized(
    lang: Language,
    bin: &TimelineBin,
    age_secs: usize,
    now_label: &str,
) -> (String, Option<(String, bool)>) {
    let prefix = if age_secs == 0 {
        now_label.to_owned()
    } else {
        format!("-{age_secs}s")
    };
    let main = if bin.down_bps == 0 && bin.up_bps == 0 && bin.other_bps > 0 {
        format!("{prefix} · {} · {} pps", speed(bin.other_bps), bin.pps)
    } else if bin.other_bps > 0 {
        format!(
            "{prefix} · ↑ {} · ↓ {} · {} {} · {} pps",
            speed(bin.up_bps),
            speed(bin.down_bps),
            t(lang, "Other", "其他"),
            speed(bin.other_bps),
            bin.pps
        )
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
        Some((t(lang, "◆ Marked", "◆ 已标记").to_owned(), false))
    } else {
        None
    };
    (main, badge)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct CubicSegment {
    pub cp1: (f64, f64),
    pub cp2: (f64, f64),
    pub end: (f64, f64),
}

/// Fritsch-Carlson monotone cubic Bezier segments so throughput curves stay
/// smooth without ever overshooting above peak or dipping below the baseline.
pub(crate) fn monotone_cubic_segments(
    pts: &[(f64, f64)],
    min_y: f64,
    max_y: f64,
) -> Vec<CubicSegment> {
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

pub(crate) const LOG_BPS_FLOOR: f64 = 256.0;
pub(crate) const LOG_PPS_FLOOR: f64 = 1.0;
pub(crate) const KIB: u64 = 1024;
pub(crate) const MIB: u64 = 1024 * 1024;
pub(crate) const GIB: u64 = 1024 * 1024 * 1024;
pub(crate) const TIB: u64 = 1024 * GIB;
pub(crate) const PIB: u64 = 1024 * TIB;
pub(crate) const EIB: u64 = 1024 * PIB;
pub(crate) const MIN_GRID_TICK_LABEL_GAP: f64 = 13.0;
pub(crate) const LOG_BPS_LADDER: [u64; 7] =
    [10 * KIB, 100 * KIB, MIB, 10 * MIB, 100 * MIB, GIB, 10 * GIB];
pub(crate) const LOG_PPS_LADDER: [u64; 6] = [10, 100, 1_000, 10_000, 100_000, 1_000_000];

pub(crate) fn log_bps_ceiling(peak: u64) -> u64 {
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

pub(crate) fn log_pps_ceiling(peak: u64) -> u64 {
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

pub(crate) fn log_y_norm(value: u64, ceiling: u64, floor: f64) -> f64 {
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

pub(crate) fn format_log_bps_tick(bps: u64) -> String {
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

pub(crate) fn format_log_pps_tick(pps: u64) -> String {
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

pub(crate) fn grid_tick_label_visible(idx: usize, gy: f64, top_gy: Option<f64>) -> bool {
    if idx == 0 {
        return true;
    }
    top_gy.is_none_or(|top| (gy - top).abs() >= MIN_GRID_TICK_LABEL_GAP)
}

pub(crate) fn log_grid_ticks(ceiling: u64, pps_mode: bool) -> Vec<(f64, String)> {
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

pub(crate) fn format_count(n: u64) -> String {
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

pub(crate) fn compact_bytes_short(bytes: u64) -> String {
    match bytes {
        0..=999 => format!("{bytes}B"),
        1_000..=999_499 => format!("{:.0}K", bytes as f64 / 1e3),
        999_500..=9_949_999 => format!("{:.1}M", bytes as f64 / 1e6),
        9_950_000..=999_499_999 => format!("{:.0}M", bytes as f64 / 1e6),
        999_500_000..=9_949_999_999 => format!("{:.1}G", bytes as f64 / 1e9),
        _ => format!("{:.0}G", bytes as f64 / 1e9),
    }
}

pub(crate) fn format_cumulative_totals_localized(
    lang: Language,
    down_total: u64,
    up_total: u64,
    other_total: u64,
) -> (String, String) {
    let has_total_split = other_total == 0 || down_total > 0 || up_total > 0;
    let down_cum_text = if has_total_split {
        format_bytes(down_total)
    } else {
        format!("{} {}", t(lang, "Other", "其他"), format_bytes(other_total))
    };
    let up_cum_text = if has_total_split {
        format_bytes(up_total)
    } else {
        "—".to_owned()
    };
    (down_cum_text, up_cum_text)
}

pub(crate) fn directional_rates(up: u64, down: u64, other: u64) -> (String, String) {
    if other > 0 && up == 0 && down == 0 {
        ("—".to_owned(), "—".to_owned())
    } else {
        (speed(up), speed(down))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_telemetry::{next_watch_color_idx, ErrorCounts};

    #[test]
    fn rate_and_total_have_distinct_units_and_decimal_thresholds() {
        assert_eq!(speed(0), "0 B/s");
        assert_eq!(speed(999), "999 B/s");
        assert_eq!(speed(1_000), "1 KB/s");
        assert_eq!(speed(1_000_000), "1.0 MB/s");
        assert_eq!(format_bytes(1_000), "1.0 KB");
        assert_eq!(compact_bytes_short(1_000), "1K");
        assert_eq!(compact_bytes_short(40), "40B");
        assert_eq!(format_elapsed(3661), "01:01:01");
        assert_eq!(format_rate_pps(42.0, Language::En), "42 pkt/s");
        assert_eq!(format_rate_pps(42.0, Language::ZhCn), "42 包/秒");
        assert_eq!(format_frames_total(1234, Language::En), "1,234 frames");
        assert_eq!(format_frames_total(1234, Language::ZhCn), "1,234 帧");
    }

    #[test]
    fn unknown_direction_is_distinct_from_an_idle_link() {
        assert_eq!(directional_rates(0, 0, 40), ("—".into(), "—".into()));
        assert_eq!(directional_rates(0, 0, 0), ("0 B/s".into(), "0 B/s".into()));
        assert_eq!(
            directional_rates(1_000, 80, 40),
            ("1 KB/s".into(), "80 B/s".into())
        );
        assert_eq!(
            format_cumulative_totals_localized(Language::En, 0, 0, 40),
            ("Other 40 B".into(), "—".into())
        );
    }

    #[test]
    fn first_packet_and_small_rates_remain_visible_above_zero() {
        for (ceiling, floor, packets) in [
            (log_bps_ceiling(40), LOG_BPS_FLOOR, false),
            (log_pps_ceiling(1), LOG_PPS_FLOOR, true),
        ] {
            assert_eq!(log_y_norm(0, ceiling, floor), 0.);
            assert!(log_y_norm(1, ceiling, floor) > 0.);
            assert!(log_y_norm(40, ceiling, floor) > log_y_norm(1, ceiling, floor));
            let ticks = log_grid_ticks(ceiling, packets);
            assert_eq!(ticks[0].0, 1.);
            assert!(ticks[1].0 > 0. && ticks[1].0 < 1.);
        }
    }

    #[test]
    fn protocol_tags_watch_colors_and_alerts_stay_aligned_across_platforms() {
        assert_eq!(short_protocol_tag(""), "IP");
        assert_eq!(short_protocol_tag("https"), "TLS");
        assert_eq!(short_protocol_tag("http3"), "QUIC");
        assert_eq!(short_protocol_tag("ICMPv6"), "ICMP");
        assert_eq!(ProtocolKind::from_tag("TLS"), ProtocolKind::Tls);
        assert_eq!(ProtocolKind::from_tag("ICMP"), ProtocolKind::Icmp);
        assert_ne!(ProtocolKind::Tls.badge_hex(), ProtocolKind::Icmp.badge_hex());
        assert_eq!(TRACK_COLOR_HEX.len(), MAX_STATUS_WATCHES);
        assert_eq!(next_watch_color_idx([0, 1, 3]), 2);
        assert_eq!(next_watch_color_idx([0, 1, 2, 3, 4, 5]), 0);
        assert!(is_unattributed_app("其他进程"));
        assert!(!is_unattributed_app("Browser"));
        assert_eq!(display_app_label("其他进程", Language::En), "Unattributed");
        assert_eq!(display_app_label("", Language::ZhCn), "未知进程");
        let peer = MiniPeerNode {
            label: "192.0.2.1:443".into(),
            ..Default::default()
        };
        assert_eq!(display_peer_label(&peer, Language::En), "192.0.2.1:443");
        let bin = TimelineBin {
            up_bps: 12_000,
            down_bps: 48_000,
            pps: 84,
            errors: 2,
            ..Default::default()
        };
        let (scrub, badge) = format_scrub_readout_localized(Language::ZhCn, &bin, 14, "现在");
        assert_eq!(scrub, "-14s · ↑ 12 KB/s · ↓ 48 KB/s · 84 pps");
        assert_eq!(badge, Some(("2 异常".to_owned(), true)));

        let a1 = RecentAlert {
            kind: AlertKind::TlsAlert,
            severity: 2,
            summary: "TLS 告警".into(),
            endpoint: "192.0.2.1:443".into(),
            app: None,
            count: 1,
            time_ns: 100,
        };
        let a2 = RecentAlert {
            kind: AlertKind::TcpRst,
            severity: 1,
            summary: "TCP RST 连接重置".into(),
            endpoint: "192.0.2.2:80".into(),
            app: None,
            count: 2,
            time_ns: 200,
        };
        let alerts = [a1.clone(), a2.clone()];
        let ordered = ordered_recent_alerts(&alerts);
        assert_eq!(ordered[0].time_ns, 200);
        assert_eq!(localized_alert_summary(&a1, Language::En), "TLS alert");
        assert_eq!(localized_alert_summary(&a1, Language::ZhCn), "TLS 告警");
        assert_eq!(localized_alert_summary(&a2, Language::En), "TCP RST");

        let details = TelemetrySnapshot {
            errors: ErrorCounts {
                tcp_rst: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!health_is_severe(&details, 0));
        assert!(health_is_severe(&details, 1));
        assert_eq!(
            format_health_headline(&details, 0, false, Language::En),
            "Warning · 3 resets"
        );
        assert_eq!(
            format_watch_rate_localized(Language::En, true, 4_000, 18_000, 0, 10),
            "↑ 4K ↓ 18K"
        );
        assert_eq!(
            format_watch_rate_localized(Language::ZhCn, false, 0, 0, 0, 42),
            "42 帧"
        );
    }

    #[test]
    fn monotone_cubic_segments_never_overshoot_bounds() {
        let pts = [(0.0, 100.0), (10.0, 100.0), (20.0, 10.0), (30.0, 100.0)];
        let segs = monotone_cubic_segments(&pts, 10.0, 100.0);
        assert_eq!(segs.len(), 3);
        for seg in segs {
            assert!((10.0..=100.0).contains(&seg.cp1.1));
            assert!((10.0..=100.0).contains(&seg.cp2.1));
            assert!((10.0..=100.0).contains(&seg.end.1));
        }
    }
}
