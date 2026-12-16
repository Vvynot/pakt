//! Shared formatting and log axes for the Windows and macOS live monitors.
//! The headline rates and byte totals use decimal units. Keep the established
//! chart ladder and compact tick labels identical across both native views.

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
    use crate::i18n::Language;

    #[test]
    fn rate_and_total_have_distinct_units_and_decimal_thresholds() {
        assert_eq!(speed(0), "0 B/s");
        assert_eq!(speed(999), "999 B/s");
        assert_eq!(speed(1_000), "1 KB/s");
        assert_eq!(speed(1_000_000), "1.0 MB/s");
        assert_eq!(format_bytes(1_000), "1.0 KB");
        assert_eq!(compact_bytes_short(1_000), "1K");
        assert_eq!(compact_bytes_short(40), "40B");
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
}
