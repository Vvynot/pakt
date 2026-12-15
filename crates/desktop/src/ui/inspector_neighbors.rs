//! A fixed-height, chronological view of indexed neighbours. No raw bytes
//! are requested until a different frame is explicitly selected.
use crate::{remote::range_view::Row, theme};
use eframe::egui::{self, vec2, Align, Rect, Ui};

fn offset(ns: i128) -> String {
    if ns == 0 {
        return "0 ms".into();
    }
    let sign = if ns < 0 { "−" } else { "+" };
    let n = ns.unsigned_abs();
    match n {
        0..=999 => format!("{sign}{n} ns"),
        1000..=999_999 => format!("{sign}{:.1} µs", n as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{sign}{:.2} ms", n as f64 / 1e6),
        _ => format!("{sign}{:.3} s", n as f64 / 1e9),
    }
}

// Without distinct endpoints a loopback packet cannot be oriented by address alone.
fn direction(lang: crate::i18n::Language, reference: &Row, row: &Row) -> &'static str {
    let (Some(a), Some(b), Some(src), Some(dst)) = (
        &reference.source_ip,
        &reference.destination_ip,
        &row.source_ip,
        &row.destination_ip,
    ) else {
        return "";
    };
    if a == b {
        ""
    } else if a == src && b == dst {
        crate::i18n::t(lang, "Fwd", "同向")
    } else if a == dst && b == src {
        crate::i18n::t(lang, "Rev", "反向")
    } else {
        ""
    }
}

pub(super) fn show(ui: &mut Ui, rows: &[Row], id: u64, generation: u64) -> Option<usize> {
    let lang = crate::i18n::current(ui.ctx());
    let anchor = rows.iter().position(|r| r.packet_id == id)?;
    let reference = &rows[anchor];
    let key = ui.make_persistent_id("inspector-flow-position");
    let token = (generation, id);
    let changed = ui.data_mut(|m| {
        if m.get_temp::<(u64, u64)>(key) == Some(token) {
            false
        } else {
            m.insert_temp(key, token);
            true
        }
    });
    let mut clicked = None;
    let h = 22.0;
    let stride = h + ui.spacing().item_spacing.y;
    let mut scroll = egui::ScrollArea::vertical()
        .id_salt("indexed-flow-neighbours")
        .max_height(stride * 4.0 - ui.spacing().item_spacing.y)
        .auto_shrink([false, true]);
    if changed {
        scroll = scroll.vertical_scroll_offset(stride * anchor.saturating_sub(1) as f32)
    }
    scroll.show_rows(ui, h, rows.len(), |ui, visible| {
        for i in visible {
            let row = &rows[i];
            let at = anchor == i;
            let (r, response) =
                ui.allocate_exact_size(vec2(ui.available_width(), h), egui::Sense::click());
            if !ui.is_rect_visible(r) {
                continue;
            }
            let painter = ui.painter_at(r);
            if at || response.hovered() {
                painter.rect_filled(
                    r,
                    4.0,
                    if at {
                        theme::SELECTION
                    } else {
                        theme::ROLL_OVER
                    },
                );
            }
            let column =
                |x: f32, w: f32| Rect::from_min_size(r.min + vec2(x, 0.), vec2(w.max(0.), h));
            let w = (r.width() - 8.).max(0.);
            let dir = if w >= 300. { 36. } else { 0. };
            let bytes = if w >= 232. { 65. } else { 0. };
            let number = ((w - dir - bytes) * 0.46).min(100.);
            let delta = (w - number - dir - bytes).max(0.);
            theme::line(
                &painter,
                column(4., number),
                &format!("#{}", row.packet_id),
                theme::numeric(13.),
                if at {
                    theme::ACCENT_STRONG
                } else {
                    theme::ACCENT
                },
                Align::Min,
            );
            if dir > 0. && !at {
                theme::line(
                    &painter,
                    column(4. + number, dir),
                    direction(lang, reference, row),
                    egui::FontId::proportional(12.),
                    theme::MUTED,
                    Align::Center,
                );
            }
            let stamp = offset(i128::from(row.time_ns) - i128::from(reference.time_ns));
            theme::line(
                &painter,
                column(4. + number + dir, delta),
                &stamp,
                theme::numeric(12.),
                theme::INK,
                Align::Max,
            );
            if bytes > 0. {
                theme::line(
                    &painter,
                    column(4. + w - bytes, bytes),
                    &format!("{} B", row.original_len),
                    theme::numeric(12.),
                    theme::MUTED,
                    Align::Max,
                );
            }
            if response.clicked() && !at {
                clicked = row.packet_id.checked_sub(1).and_then(|p| p.try_into().ok());
            }
            response.on_hover_ui(|ui| {
                ui.set_max_width(370.);
                ui.label(&row.summary);
                let detail = if lang.is_en() {
                    format!(
                        "vs #{id}  {stamp}   ·   Captured {} B, wire {} B",
                        row.captured_len, row.original_len
                    )
                } else {
                    format!(
                        "相对 #{id}  {stamp}   ·   捕获 {} B，原长 {} B",
                        row.captured_len, row.original_len
                    )
                };
                ui.small(detail);
            });
        }
    });
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relative_times_are_signed_before_unit_conversion() {
        assert_eq!(offset(0), "0 ms");
        assert_eq!(offset(-4), "−4 ns");
        assert_eq!(offset(-2100), "−2.1 µs");
        assert_eq!(offset(1_000_000), "+1.00 ms");
        assert_eq!(offset(-1_005_000_000), "−1.005 s");
    }
}
