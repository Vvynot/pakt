use eframe::egui::{self, Align, Color32, FontId, Pos2, Rect, Sense, Stroke, Vec2};

use crate::{source::Packet, theme};

#[path = "ui/hover_card.rs"]
pub(crate) mod hover_card;

pub(crate) const ROW_HEIGHT: f32 = 26.0;
const STACKED_ROW_HEIGHT: f32 = 40.0;
const ROW_TOP_LINE: f32 = 20.0;
const SCROLLBAR_GUTTER: f32 = 13.0;
const TIME_GAP: f32 = 6.0;

fn visible_width(ui: &egui::Ui) -> f32 {
    let bounds = ui.available_rect_before_wrap().intersect(ui.clip_rect());
    bounds.width().max(0.0)
}

pub(super) fn scope_controls(
    ui: &mut egui::Ui,
    scope: &str,
    range: &str,
    range_color: Color32,
    tooltip: &str,
    buttons: &[&str],
    actions: impl FnOnce(&mut egui::Ui),
) {
    let available = visible_width(ui);
    let spacing = ui.spacing().item_spacing.x;
    let font = FontId::proportional(12.0);
    let text_width = |text: &str| measure(ui, text, &font);
    let button_font = egui::TextStyle::Button.resolve(ui.style());
    let actions_width = buttons
        .iter()
        .map(|text| measure(ui, text, &button_font) + 2.0 * ui.spacing().button_padding.x + spacing)
        .sum::<f32>();
    let range_width = text_width(range);
    let natural_scope = text_width(scope);
    let min_scope = natural_scope.min(88.0);
    let status_width = min_scope + spacing + range_width;
    let to_word = crate::i18n::tr(ui.ctx(), "to", "至");
    let split_range = range
        .split_once('–')
        .filter(|_| range_width > available)
        .map(|(start, end)| (start, end, text_width(to_word), text_width(end)));
    let label = |ui: &mut egui::Ui, text: &str, width: f32, color: Color32| {
        let response = ui.add_sized(
            [width, 21.0],
            egui::Label::new(egui::RichText::new(text).size(12.0).color(color))
                .truncate()
                .halign(Align::Min),
        );
        hover_card::show_in_pane(&response, ui.clip_rect(), || Some(tooltip.to_owned()));
    };
    let status = |ui: &mut egui::Ui, width: f32| {
        // Keep the scope adjacent to its clock; an unbounded label creates
        // detached captions at opposite edges of a wide pane.
        let scope_width = natural_scope.min((width - range_width - spacing).max(0.0));
        label(ui, scope, scope_width, theme::MUTED);
        label(ui, range, range_width, range_color);
    };
    if status_width + actions_width <= available {
        ui.horizontal(|ui| {
            status(ui, available - actions_width);
            actions(ui);
        });
        return;
    }

    if status_width <= available {
        ui.horizontal(|ui| status(ui, available));
    } else {
        label(ui, scope, available, theme::MUTED);
        if let Some((start, end, marker_width, end_width)) = split_range {
            label(ui, start, available, range_color);
            if marker_width + spacing + end_width <= available {
                ui.horizontal(|ui| {
                    label(ui, to_word, marker_width, range_color);
                    label(ui, end, available - marker_width - spacing, range_color);
                });
            } else {
                label(ui, end, available, range_color);
            }
        } else {
            label(ui, range, available, range_color);
        }
    }
    if !buttons.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            actions(ui);
        });
    }
}

fn measure(ui: &egui::Ui, text: &str, font: &FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), font.clone(), theme::INK)
        .size()
        .x
        .ceil()
        + 2.0
}

/// Fixed-capacity UTF-8 stack buffer for formatting short numeric labels
/// (`#12345`, `1514 B`) without heap allocations per visible row.
struct StackText {
    buf: [u8; 32],
    len: usize,
}

impl StackText {
    fn new() -> Self {
        Self {
            buf: [0; 32],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // SAFETY: only valid UTF-8 bytes are written via `std::fmt::Write`.
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl std::fmt::Write for StackText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

/// Translate a zero-based frame index for display without changing its identity.
pub(crate) fn display_frame_number(index: usize, display_id_offset: u64) -> u64 {
    display_id_offset
        .saturating_add(index as u64)
        .saturating_add(1)
}

fn format_frame_stack(number: u64) -> StackText {
    use std::fmt::Write;
    let mut text = StackText::new();
    let _ = write!(text, "#{number}");
    text
}

fn format_captured_stack(len: usize) -> StackText {
    use std::fmt::Write;
    let mut text = StackText::new();
    let _ = write!(text, "{len} B");
    text
}

fn format_captured_detail(
    lang: crate::i18n::Language,
    captured_len: Option<usize>,
) -> std::borrow::Cow<'static, str> {
    match captured_len {
        Some(len) => {
            if lang.is_en() {
                std::borrow::Cow::Owned(format!("Captured {len} B"))
            } else {
                std::borrow::Cow::Owned(format!("已捕获 {len} B"))
            }
        }
        None => std::borrow::Cow::Borrowed(crate::i18n::t(
            lang,
            "Captured length unknown",
            "已捕获字节数未知",
        )),
    }
}

/// These rects also drive the sticky headings. Keep the complete endpoints
/// available on hover when the visible column has to elide them.
struct Columns {
    compact: bool,
    protocol: Rect,
    endpoints: Rect,
    summary: Option<Rect>,
    captured: Option<Rect>,
    time: Rect,
    frame: Rect,
}

/// Measured once per visible table; every row uses the same right-aligned
/// clock and frame columns even as virtualized rows move in and out.
#[derive(Clone, Copy)]
pub(super) struct ColumnWidths {
    time: f32,
    frame: f32,
    captured: Option<f32>,
    summary: Option<f32>,
    stack_endpoints: bool,
    display_id_offset: u64,
}

const NUMERIC_SIZE: f32 = 11.5;
const INLINE_CONTENT_MIN: f32 = 280.0;
const CONTENT_WITH_CAPTURED_MIN: f32 = 355.0;

impl ColumnWidths {
    pub(super) fn new(ui: &egui::Ui, max_frame: usize) -> Self {
        Self::with_max_captured(ui, max_frame, None)
    }

    pub(super) fn with_max_captured(
        ui: &egui::Ui,
        max_frame: usize,
        max_captured_len: Option<usize>,
    ) -> Self {
        Self::measure(ui, max_frame, max_captured_len, 0)
    }

    /// Size headings and rows for a retained window of `max_frame` frames.
    /// Pass zero when row indices already refer to the full capture.
    #[allow(dead_code)] // Wave 2 passes the retained window's base offset.
    pub(crate) fn with_display_id_offset(
        ui: &egui::Ui,
        max_frame: usize,
        display_id_offset: u64,
    ) -> Self {
        Self::measure(ui, max_frame, None, display_id_offset)
    }

    fn measure(
        ui: &egui::Ui,
        max_frame: usize,
        max_captured_len: Option<usize>,
        display_id_offset: u64,
    ) -> Self {
        let lang = crate::i18n::current(ui.ctx());
        let width = visible_width(ui);
        let max_display_frame = display_id_offset.saturating_add(max_frame as u64);
        let digits = (max_display_frame.max(1).ilog10() + 1) as usize;
        let captured_digits = (max_captured_len.unwrap_or(65_535).max(1).ilog10() + 1) as usize;
        let ppp = ui.ctx().pixels_per_point();
        let cache_key = (width.to_bits(), digits, captured_digits, ppp.to_bits(), lang);
        let cache_id = egui::Id::new("packet-list-column-widths");
        if let Some((cached_key, cached)) = ui.ctx().data(|data| {
            data.get_temp::<((u32, usize, usize, u32, crate::i18n::Language), Self)>(cache_id)
        }) {
            if cached_key == cache_key {
                return Self {
                    display_id_offset,
                    ..cached
                };
            }
        }

        let heading = FontId::proportional(11.0);
        let numeric = theme::numeric(NUMERIC_SIZE);
        let widest = ui.fonts(|fonts| {
            ('0'..='9')
                .max_by(|&a, &b| {
                    fonts
                        .glyph_width(&numeric, a)
                        .total_cmp(&fonts.glyph_width(&numeric, b))
                })
                .unwrap_or('0')
        });
        let max_clock =
            format!("{widest}{widest}:{widest}{widest}:{widest}{widest}.{widest}{widest}{widest}");
        let max_frame = format!("#{}", widest.to_string().repeat(digits));
        let time = measure(ui, &max_clock, &numeric)
            .max(measure(ui, crate::i18n::t(lang, "Time", "捕获时间"), &heading));
        let frame = measure(ui, &max_frame, &numeric)
            .max(measure(ui, crate::i18n::t(lang, "Frame", "帧号"), &heading));
        let (_, endpoints_offset) = leading_offsets(width < 375.0);
        let max_captured = format!("{} B", widest.to_string().repeat(captured_digits));
        let captured_width = measure(ui, &max_captured, &numeric)
            .max(measure(ui, crate::i18n::t(lang, "Captured", "已捕获"), &heading));
        let content_width =
            width - endpoints_offset - 5.0 - time - TIME_GAP - frame - SCROLLBAR_GUTTER;
        // Drop captured length before compressing the endpoint pair or summary.
        let captured = (content_width >= CONTENT_WITH_CAPTURED_MIN + captured_width + TIME_GAP)
            .then_some(captured_width);
        let content_width = content_width - captured.map_or(0.0, |value| value + TIME_GAP);
        let stack_endpoints = content_width < INLINE_CONTENT_MIN;
        let summary = (!stack_endpoints).then(|| {
            let endpoints_width = (content_width - 90.0).clamp(205.0, 310.0);
            content_width - endpoints_width - TIME_GAP
        });
        let result = Self {
            time,
            frame,
            captured,
            summary,
            stack_endpoints,
            display_id_offset,
        };
        ui.ctx()
            .data_mut(|data| data.insert_temp(cache_id, (cache_key, result)));
        result
    }

    pub(super) fn row_height(&self) -> f32 {
        if self.stack_endpoints {
            STACKED_ROW_HEIGHT
        } else {
            ROW_HEIGHT
        }
    }
}

fn leading_offsets(compact: bool) -> (f32, f32) {
    if compact {
        (16.0, 58.0)
    } else {
        (24.0, 89.0)
    }
}

impl Columns {
    fn new(rect: Rect, widths: &ColumnWidths) -> Self {
        let compact = rect.width() < 375.0;
        let (protocol_offset, endpoints_offset) = leading_offsets(compact);
        let right = (rect.right() - SCROLLBAR_GUTTER).max(rect.left());
        let frame = (right - widths.frame).max(rect.left());
        let time_right = (frame - TIME_GAP).max(rect.left());
        let time = (time_right - widths.time).max(rect.left());
        let captured_right = (time - TIME_GAP).max(rect.left());
        let captured = widths.captured.map(|width| {
            let left = (captured_right - width).max(rect.left());
            (left, captured_right)
        });
        let after_summary_right = captured.map_or(time, |(left, _)| left);
        let summary = widths.summary.and_then(|summary_w| {
            let summary_right = (after_summary_right - TIME_GAP).max(rect.left());
            let summary_left =
                (summary_right - summary_w).max(rect.left() + endpoints_offset + 120.0);
            (summary_right - summary_left >= 48.0).then_some((summary_left, summary_right))
        });
        let content_right = summary.map_or(after_summary_right, |(left, _)| left);
        let protocol = (rect.left() + protocol_offset).min(content_right);
        let endpoints_start = (rect.left() + endpoints_offset).min(content_right);
        let line_bottom = if widths.stack_endpoints {
            (rect.top() + ROW_TOP_LINE).min(rect.bottom())
        } else {
            rect.bottom()
        };
        let cell = |left, right| {
            Rect::from_min_max(
                Pos2::new(left, rect.top()),
                Pos2::new(f32::max(left, right), line_bottom),
            )
        };
        let (protocol_end, endpoints) = if widths.stack_endpoints {
            (
                after_summary_right - 5.0,
                Rect::from_min_max(
                    Pos2::new((rect.left() + protocol_offset).min(right), line_bottom),
                    Pos2::new(right, rect.bottom()),
                ),
            )
        } else {
            (
                endpoints_start - 5.0,
                cell(endpoints_start, content_right - 5.0),
            )
        };
        Self {
            compact,
            protocol: cell(protocol, protocol_end),
            endpoints,
            summary: summary.map(|(left, right)| cell(left, right)),
            captured: captured.map(|(left, right)| cell(left, right)),
            time: cell(time, time_right),
            frame: cell(frame, right),
        }
    }
}

pub(super) fn headings(ui: &mut egui::Ui, widths: &ColumnWidths) {
    let (_, rect) = ui.allocate_space(Vec2::new(visible_width(ui), 21.0));
    let columns = Columns::new(rect, widths);
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0, theme::CANVAS);
    painter.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    let heading = |column, text, align| {
        theme::line(
            &painter,
            column,
            text,
            FontId::proportional(11.0),
            theme::MUTED,
            align,
        );
    };
    let heading_font = FontId::proportional(11.0);
    let badge_left = rect.left() + if columns.compact { 7.0 } else { 9.0 };
    let lang = crate::i18n::current(ui.ctx());
    let protocol_label = crate::i18n::t(lang, "Protocol", "协议");
    let stacked_label = crate::i18n::t(lang, "Protocol / Endpoints", "协议 / 端点");
    let max_heading_right = if widths.stack_endpoints {
        columns.captured.map_or(columns.time.left(), |c| c.left()) - 4.0
    } else {
        columns.endpoints.left() - 4.0
    }
    .max(columns.protocol.right());
    let min_protocol_right =
        badge_left + measure(ui, protocol_label, &heading_font).max(46.0);
    let protocol_right = columns
        .protocol
        .right()
        .max(min_protocol_right)
        .min(max_heading_right);
    let protocol_heading = Rect::from_min_max(
        Pos2::new(badge_left.min(protocol_right), columns.protocol.top()),
        Pos2::new(protocol_right, columns.protocol.bottom()),
    );
    heading(
        protocol_heading,
        if widths.stack_endpoints
            && widths.captured.is_none()
            && protocol_heading.width() >= measure(ui, stacked_label, &heading_font).max(56.0)
        {
            stacked_label
        } else {
            protocol_label
        },
        Align::Min,
    );
    if !widths.stack_endpoints {
        heading(
            columns.endpoints,
            crate::i18n::t(lang, "Source → Destination", "源 → 目的"),
            Align::Min,
        );
    }
    if let Some(column) = columns.summary {
        heading(column, crate::i18n::t(lang, "Summary", "摘要"), Align::Min);
    }
    heading(columns.time, crate::i18n::t(lang, "Time", "捕获时间"), Align::Max);
    heading(columns.frame, crate::i18n::t(lang, "Frame", "帧号"), Align::Max);
    if let Some(column) = columns.captured {
        heading(
            column,
            crate::i18n::t(lang, "Captured", "已捕获"),
            Align::Max,
        );
    }
}

const WARN_SURFACE: Color32 = Color32::from_rgb(253, 246, 231);

fn paint_row_state(
    painter: &egui::Painter,
    rect: Rect,
    response: &egui::Response,
    selected: bool,
    striped: bool,
    severity: RowSeverity,
    jump_flash: f32,
    freshness: f32,
) {
    let fill = if selected {
        theme::SELECTION
    } else if response.hovered() {
        match severity {
            RowSeverity::Error => theme::ERROR_SURFACE.lerp_to_gamma(theme::ROLL_OVER, 0.35),
            RowSeverity::Warn => WARN_SURFACE.lerp_to_gamma(theme::ROLL_OVER, 0.35),
            RowSeverity::Normal => theme::ROLL_OVER,
        }
    } else {
        match severity {
            RowSeverity::Error => theme::ERROR_SURFACE,
            RowSeverity::Warn => WARN_SURFACE,
            RowSeverity::Normal => {
                if striped {
                    theme::CANVAS.lerp_to_gamma(theme::PAPER, 0.42)
                } else {
                    theme::CANVAS
                }
            }
        }
    };
    let rounding = if selected || response.hovered() || severity != RowSeverity::Normal {
        4.0
    } else if striped {
        2.0
    } else {
        0.0
    };
    painter.rect_filled(rect, rounding, fill);
    if selected {
        let accent_bar = Rect::from_min_max(
            Pos2::new(rect.left(), rect.top() + 3.0),
            Pos2::new(rect.left() + 3.0, rect.bottom() - 3.0),
        );
        painter.rect_filled(accent_bar, 1.5, theme::ACCENT);
    } else {
        let severity_bar = match severity {
            RowSeverity::Error => Some(theme::ERROR),
            RowSeverity::Warn => Some(theme::ALERT),
            RowSeverity::Normal => None,
        };
        if let Some(bar_color) = severity_bar {
            let bar = Rect::from_min_max(
                Pos2::new(rect.left(), rect.top() + 3.0),
                Pos2::new(rect.left() + 2.0, rect.bottom() - 3.0),
            );
            painter.rect_filled(bar, 1.0, bar_color);
        }
        let flash = jump_flash.clamp(0.0, 1.0);
        let arrival = freshness.clamp(0.0, 1.0);
        let wash_alpha = ((flash * 44.0).max(arrival * 26.0)).round() as u8;
        if wash_alpha > 0 {
            painter.rect_filled(rect, 4.0, theme::with_alpha(theme::ACCENT, wash_alpha));
        }
        let bar_alpha = if flash > 0.001 {
            (flash * 190.0).round() as u8
        } else if severity_bar.is_none() && arrival > 0.001 {
            (arrival * 115.0).round() as u8
        } else {
            0
        };
        if bar_alpha > 0 {
            let bar = Rect::from_min_max(
                Pos2::new(rect.left(), rect.top() + 3.0),
                Pos2::new(rect.left() + 2.0, rect.bottom() - 3.0),
            );
            painter.rect_filled(bar, 1.0, theme::with_alpha(theme::ACCENT, bar_alpha));
        }
    }
    if selected && response.hovered() && !response.has_focus() {
        painter.rect_stroke(
            rect,
            4.0,
            Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 110)),
            egui::StrokeKind::Inside,
        );
    }
    if response.has_focus() {
        theme::focus(painter, rect);
    }
}

fn paint_protocol_badge(
    painter: &egui::Painter,
    row_rect: Rect,
    protocol_col: Rect,
    compact: bool,
    protocol: &str,
    color: Color32,
    selected: bool,
) -> f32 {
    let badge_left = row_rect.left() + if compact { 7.0 } else { 9.0 };
    let max_width = (protocol_col.right() - badge_left).max(0.0);
    let font = FontId::proportional(if compact { 10.5 } else { 11.0 });
    let pad_x = if compact { 4.5 } else { 6.0 };
    let galley = painter.layout_no_wrap(protocol.to_owned(), font.clone(), color);
    let natural_width = galley.size().x.ceil();
    let desired_width = natural_width + pad_x * 2.0;
    let pill_width = desired_width.min(max_width);
    if pill_width >= 16.0 {
        let pill_height = (protocol_col.height() - 4.0).clamp(14.0, 17.5);
        let pill = Rect::from_min_size(
            Pos2::new(badge_left, protocol_col.center().y - pill_height * 0.5),
            Vec2::new(pill_width, pill_height),
        );
        painter.rect(
            pill,
            5.0,
            theme::protocol_pill_fill(color, selected),
            Stroke::new(0.75_f32, theme::with_alpha(color, 52)),
            egui::StrokeKind::Inside,
        );
        let text_rect = pill.shrink2(Vec2::new((pad_x - 1.5).max(1.0), 0.0));
        let p = Pos2::new(
            if desired_width <= max_width {
                text_rect.center().x - galley.size().x * 0.5
            } else {
                text_rect.left()
            },
            text_rect.center().y - galley.size().y * 0.5,
        );
        let clip_rect = text_rect
            .expand2(Vec2::new(0.0, 1.5))
            .intersect(painter.clip_rect());
        painter.with_clip_rect(clip_rect).galley(p, galley, color);
        pill.right()
    } else {
        let p = Pos2::new(
            protocol_col.left(),
            protocol_col.center().y - galley.size().y * 0.5,
        );
        painter
            .with_clip_rect(protocol_col)
            .galley(p, galley, color);
        (protocol_col.left() + natural_width).min(protocol_col.right())
    }
}

fn split_endpoint_port(endpoint: &str) -> (&str, Option<&str>) {
    if let Some(rest) = endpoint.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (host, (!port.is_empty()).then_some(port));
        }
    }
    if let Some((host, port)) = endpoint.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return (host, Some(port));
        }
    }
    (endpoint, None)
}

/// Hide identical endpoint/port pairs already painted in the `源 → 目的` column
/// so the summary lane stays crisp and never repeats IP + port twice.
#[cfg(test)]
fn concise_summary<'a>(summary: &'a str, endpoints: (&str, &str)) -> &'a str {
    concise_summary_for_lang(crate::i18n::Language::ZhCn, summary, endpoints)
}

fn concise_summary_for_lang<'a>(
    lang: crate::i18n::Language,
    summary: &'a str,
    endpoints: (&str, &str),
) -> &'a str {
    let (a, b) = endpoints;
    if a.is_empty() || b.is_empty() {
        return summary;
    }
    let (host_a, port_a) = split_endpoint_port(a);
    let (host_b, port_b) = split_endpoint_port(b);
    let bare_endpoints_only = summary
        .strip_prefix(a)
        .and_then(|s| s.strip_prefix(" → "))
        .is_some_and(|s| s == b)
        || summary
            .strip_prefix(host_a)
            .and_then(|s| s.strip_prefix(" → "))
            .is_some_and(|s| s == host_b);
    if bare_endpoints_only {
        return "";
    }
    let after_endpoints = summary
        .strip_prefix(a)
        .and_then(|s| s.strip_prefix(" → "))
        .and_then(|s| s.strip_prefix(b))
        .and_then(|s| s.strip_prefix(" · "))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            summary
                .strip_prefix(host_a)
                .and_then(|s| s.strip_prefix(" → "))
                .and_then(|s| s.strip_prefix(host_b))
                .and_then(|s| s.strip_prefix(" · "))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(summary);
    if let (Some(pa), Some(pb)) = (port_a, port_b) {
        for proto in ["TCP ", "UDP "] {
            if let Some(rest) = after_endpoints
                .strip_prefix(proto)
                .and_then(|s| s.strip_prefix(pa))
                .and_then(|s| s.strip_prefix(" → "))
                .and_then(|s| s.strip_prefix(pb))
            {
                let trimmed = rest.trim_start();
                return if trimmed.is_empty() {
                    if proto == "UDP " {
                        crate::i18n::t(lang, "UDP Datagram", "UDP 数据报")
                    } else {
                        crate::i18n::t(lang, "TCP Segment", "TCP 报文")
                    }
                } else {
                    trimmed
                };
            }
        }
    }
    after_endpoints
}

fn paint_smart_summary(
    painter: &egui::Painter,
    rect: Rect,
    hint: RowSummaryHint<'_>,
    selected: bool,
    compact: bool,
) {
    if rect.width() < 20.0 {
        return;
    }
    let mut cursor_x = rect.left();
    if let Some((label, badge_color)) = hint.l7_badge {
        if !label.is_empty() {
            let font = FontId::proportional(if compact { 10.0 } else { 10.5 });
            let pad_x = 4.5;
            let galley = painter.layout_no_wrap(label.to_owned(), font.clone(), badge_color);
            let avail = if hint.smart_tag.is_some_and(|tag| !tag.is_empty()) {
                // Leave the majority of the lane to the actual summary.
                (rect.width() * 0.36).min(48.0)
            } else {
                rect.width().min(48.0)
            };
            let natural = galley.size().x.ceil();
            let desired = natural + pad_x * 2.0;
            let pill_w = desired.min(avail);
            if pill_w >= 18.0 {
                let pill_h = (rect.height() - 4.5).clamp(13.5, 16.5);
                let pill = Rect::from_min_size(
                    Pos2::new(cursor_x, rect.center().y - pill_h * 0.5),
                    Vec2::new(pill_w, pill_h),
                );
                painter.rect(
                    pill,
                    5.0,
                    theme::protocol_pill_fill(badge_color, selected),
                    Stroke::new(0.75_f32, theme::with_alpha(badge_color, 56)),
                    egui::StrokeKind::Inside,
                );
                let text_rect = pill.shrink2(Vec2::new(3.0, 0.0));
                let p = Pos2::new(
                    if desired <= avail {
                        text_rect.center().x - galley.size().x * 0.5
                    } else {
                        text_rect.left()
                    },
                    text_rect.center().y - galley.size().y * 0.5,
                );
                let clip_rect = text_rect
                    .expand2(Vec2::new(0.0, 1.5))
                    .intersect(painter.clip_rect());
                painter
                    .with_clip_rect(clip_rect)
                    .galley(p, galley, badge_color);
                cursor_x = pill.right() + 5.0;
            }
        }
    }
    if let Some(tag) = hint.smart_tag {
        if !tag.is_empty() && cursor_x + 16.0 < rect.right() {
            let tag_rect = Rect::from_min_max(Pos2::new(cursor_x, rect.top()), rect.max);
            let tag_color = match hint.severity {
                RowSeverity::Error => theme::ERROR,
                RowSeverity::Warn => theme::ALERT,
                RowSeverity::Normal => theme::MUTED,
            };
            theme::line(
                painter,
                tag_rect,
                tag,
                FontId::proportional(if compact { 10.5 } else { 11.5 }),
                tag_color,
                Align::Min,
            );
        }
    }
}

/// Borrowed evidence used by both the local and remote row renderer.
/// `info` remains the recorded summary; no transport facts are inferred.
#[derive(Clone, Copy)]
pub(super) struct RowContent<'a> {
    pub protocol: &'a str,
    pub info: &'a str,
}
impl<'a> From<&'a Packet> for RowContent<'a> {
    fn from(packet: &'a Packet) -> Self {
        Self {
            protocol: &packet.protocol,
            info: &packet.info,
        }
    }
}
impl<'a> From<&'a crate::source::session_worker::PacketRow> for RowContent<'a> {
    fn from(packet: &'a crate::source::session_worker::PacketRow) -> Self {
        Self {
            protocol: &packet.protocol,
            info: &packet.info,
        }
    }
}

/// Semantic anomaly severity tinting for a packet row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RowSeverity {
    #[default]
    Normal,
    Warn,
    Error,
}

/// Legacy arrival cue supplied by the packet-list callers.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct RowVisualCue {
    /// Normalized arrival freshness in `0.0..=1.0`.
    pub freshness: f32,
}

/// Borrowed smart summary, L7 badge, severity tint, and jump-highlight pulse for a packet row.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct RowSummaryHint<'a> {
    pub smart_tag: Option<&'a str>,
    pub l7_badge: Option<(&'a str, Color32)>,
    pub severity: RowSeverity,
    pub jump_flash: f32,
}

pub(super) fn stream_action_label_localized(
    lang: crate::i18n::Language,
    single_frame: bool,
) -> &'static str {
    if single_frame {
        crate::i18n::t(lang, "Inspect Frame Payload", "查看单帧载荷")
    } else {
        crate::i18n::t(lang, "Follow Stream", "追踪流")
    }
}

/// Returns `true` when `protocol` identifies a TCP or UDP row eligible for
/// stream-level quick actions (`"追踪流"`, `"仅看此流"`).
pub(super) fn is_stream_protocol(protocol: &str) -> bool {
    let proto = protocol.trim();
    proto.eq_ignore_ascii_case("TCP") || proto.eq_ignore_ascii_case("UDP")
}

/// Formats a copyable five-tuple summary when both endpoints are present.
pub(super) fn format_five_tuple(protocol: &str, source: &str, destination: &str) -> Option<String> {
    let src = source.trim();
    let dst = destination.trim();
    if src.is_empty() || dst.is_empty() || src == "—" || dst == "—" {
        return None;
    }
    let proto = protocol.trim();
    if proto.is_empty() || proto == "—" {
        Some(format!("{src} → {dst}"))
    } else {
        Some(format!("{proto} {src} → {dst}"))
    }
}

/// Packet row interaction emitted to the analyzer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RowAction {
    Inspect,
    InspectFocus,
    FollowStream,
    FilterFlow,
    FilterSource,
    FilterDestination,
    FilterProtocol,
}

/// A single local row. Kept as a compatibility wrapper around the shared painter.
#[cfg(test)]
pub(super) fn row(
    ui: &mut egui::Ui,
    packet: &Packet,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
) -> Option<RowAction> {
    row_content_with_freshness(
        ui,
        packet.into(),
        endpoints,
        index,
        ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        0.0,
    )
}

/// A single local row painted with an optional live-arrival visual cue.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn row_with_freshness(
    ui: &mut egui::Ui,
    packet: &Packet,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
) -> Option<RowAction> {
    row_with_cue(
        ui,
        packet,
        endpoints,
        index,
        ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        cue,
        RowSummaryHint::default(),
    )
}

/// A single local row painted with smart summary, L7 badge,
/// severity tinting, and jump-highlight cues.
#[allow(dead_code, clippy::too_many_arguments)]
pub(super) fn row_with_cue(
    ui: &mut egui::Ui,
    packet: &Packet,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
    hint: RowSummaryHint<'_>,
) -> Option<RowAction> {
    row_content_with_cue(
        ui,
        packet.into(),
        endpoints,
        index,
        ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        cue,
        hint,
    )
}

/// Draw a previously validated remote page row without cloning its data. Use
/// the matching original row for timestamp/length and details; `id` is the
/// stable zero-based frame identity, not the page's visual ordinal.
#[cfg(test)]
pub(super) fn page_row(
    ui: &mut egui::Ui,
    packet: &crate::source::session_worker::PacketRow,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
) -> Option<RowAction> {
    page_row_with_freshness(
        ui,
        packet,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        RowVisualCue::default(),
    )
}

/// Draw a validated remote page row with an optional live-arrival visual cue.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn page_row_with_freshness(
    ui: &mut egui::Ui,
    packet: &crate::source::session_worker::PacketRow,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
) -> Option<RowAction> {
    page_row_with_cue(
        ui,
        packet,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        cue,
        RowSummaryHint::default(),
    )
}

/// Draw a validated remote page row with smart summary, L7 badge,
/// severity tinting, and jump-highlight cues.
#[allow(dead_code, clippy::too_many_arguments)]
pub(super) fn page_row_with_cue(
    ui: &mut egui::Ui,
    packet: &crate::source::session_worker::PacketRow,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
    hint: RowSummaryHint<'_>,
) -> Option<RowAction> {
    let step = (widths.row_height() + ui.spacing().item_spacing.y).max(1.0);
    let visual_ordinal =
        ((ui.cursor().top() - ui.min_rect().top()).max(0.0) / step).round() as usize;
    packet_row(
        ui,
        packet.into(),
        (&packet.source, &packet.destination),
        packet.id,
        visual_ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        cue,
        hint,
        true,
    )
}

/// Shared single-row painter: headings, elision, hover, copying and selection
/// are identical regardless of the source that supplied the row.
#[allow(dead_code, clippy::too_many_arguments)]
#[cfg(test)]
pub(super) fn row_content_with_freshness(
    ui: &mut egui::Ui,
    packet: RowContent<'_>,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    freshness: f32,
) -> Option<RowAction> {
    row_content_with_cue(
        ui,
        packet,
        endpoints,
        index,
        ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        RowVisualCue { freshness },
        RowSummaryHint::default(),
    )
}

/// Shared single-row painter supporting smart L7/transport summary hints,
/// severity tinting, and jump-highlight pulse with zero steady-state String allocations.
#[allow(clippy::too_many_arguments)]
pub(super) fn row_content_with_cue(
    ui: &mut egui::Ui,
    packet: RowContent<'_>,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
    hint: RowSummaryHint<'_>,
) -> Option<RowAction> {
    packet_row(
        ui,
        packet,
        endpoints,
        index,
        ordinal,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
        cue,
        hint,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn packet_row(
    ui: &mut egui::Ui,
    packet: RowContent<'_>,
    endpoints: (&str, &str),
    index: usize,
    ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
    cue: RowVisualCue,
    hint: RowSummaryHint<'_>,
    single_frame: bool,
) -> Option<RowAction> {
    let (_, rect) = ui.allocate_space(Vec2::new(visible_width(ui), widths.row_height()));
    let response = ui.interact(
        rect,
        ui.make_persistent_id(("packet", index)),
        Sense::click(),
    );
    let lang = crate::i18n::current(ui.ctx());
    let columns = Columns::new(rect, widths);
    let time = capture_clock.unwrap_or("—");
    let exact_time = capture_clock.unwrap_or(crate::i18n::t(
        lang,
        "Capture time unknown",
        "捕获时间未知",
    ));
    let frame_buf = format_frame_stack(display_frame_number(index, widths.display_id_offset));
    let frame = frame_buf.as_str();
    let summary_text = hint.smart_tag.unwrap_or(packet.info);
    let protocol_label = theme::protocol_display_label(packet.protocol);
    response.widget_info(|| {
        let captured_detail = format_captured_detail(lang, captured_len);
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            format!(
                "{protocol_label} · {} → {} · {exact_time} · {frame} · {captured_detail} · {summary_text}",
                endpoints.0, endpoints.1
            ),
        )
    });
    let painter = ui.painter_at(rect);
    let row = rect.shrink2(Vec2::new(2.0, 1.0));
    paint_row_state(
        &painter,
        row,
        &response,
        selected,
        ordinal % 2 == 1,
        hint.severity,
        hint.jump_flash,
        cue.freshness,
    );
    let mut protocol_column = columns.protocol;
    if widths.stack_endpoints {
        protocol_column.max.x = protocol_column.right().min(rect.left() + 66.0);
    }
    let badge_right = paint_protocol_badge(
        &painter,
        rect,
        protocol_column,
        columns.compact,
        &protocol_label,
        color,
        selected,
    );
    let summary = columns.summary.or_else(|| {
        let left = badge_right + 5.0;
        (widths.stack_endpoints && columns.protocol.right() - left >= 20.0).then(|| {
            Rect::from_min_max(
                Pos2::new(left, columns.protocol.top()),
                columns.protocol.max,
            )
        })
    });
    if let Some(summary) = summary {
        let hint = RowSummaryHint {
            smart_tag: Some(concise_summary_for_lang(lang, summary_text, endpoints)),
            ..hint
        };
        paint_smart_summary(&painter, summary, hint, selected, widths.stack_endpoints);
    }
    let column = columns.endpoints;
    if column.width() >= 12.0 {
        let arrow = Rect::from_center_size(column.center(), Vec2::new(16.0, column.height()));
        let source = Rect::from_min_max(column.min, Pos2::new(arrow.left(), column.bottom()));
        let destination = Rect::from_min_max(Pos2::new(arrow.right(), column.top()), column.max);
        let font = FontId::proportional(if column.width() < 176.0 { 10.5 } else { 12.0 });
        endpoint(&painter, source, endpoints.0, &font);
        theme::line(
            &painter,
            arrow,
            "→",
            font.clone(),
            theme::MUTED,
            Align::Center,
        );
        endpoint(&painter, destination, endpoints.1, &font);
    }
    for (column, value, font, ink, align) in [
        (
            columns.time,
            time,
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        ),
        (
            columns.frame,
            frame,
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        ),
    ] {
        theme::line(&painter, column, value, font, ink, align);
    }
    if let Some(column) = columns.captured {
        let captured_buf = captured_len.map(format_captured_stack);
        theme::line(
            &painter,
            column,
            captured_buf.as_ref().map_or("—", StackText::as_str),
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        );
    }
    let mut action = None;
    response.context_menu(|ui| {
        let lang = crate::i18n::current(ui.ctx());
        theme::controls::menu_layout(ui, 11);
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Inspect Packet",
                "查看详情",
            )))
            .clicked()
        {
            action = Some(RowAction::Inspect);
            ui.close_menu();
        }
        if is_stream_protocol(packet.protocol) {
            if ui
                .add(theme::controls::menu_item(stream_action_label_localized(
                    lang,
                    single_frame,
                )))
                .clicked()
            {
                action = Some(RowAction::FollowStream);
                ui.close_menu();
            }
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "Filter This Flow",
                    "仅看此流",
                )))
                .clicked()
            {
                action = Some(RowAction::FilterFlow);
                ui.close_menu();
            }
        }
        ui.separator();
        for (label, quick_action) in [
            (
                crate::i18n::t(lang, "Filter Source", "筛选源端点"),
                RowAction::FilterSource,
            ),
            (
                crate::i18n::t(lang, "Filter Destination", "筛选目的端点"),
                RowAction::FilterDestination,
            ),
            (
                crate::i18n::t(lang, "Filter Protocol", "筛选此协议"),
                RowAction::FilterProtocol,
            ),
        ] {
            if ui.add(theme::controls::menu_item(label)).clicked() {
                action = Some(quick_action);
                ui.close_menu();
            }
        }
        ui.separator();
        if let Some(five_tuple) = format_five_tuple(packet.protocol, endpoints.0, endpoints.1) {
            if ui
                .add(theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "Copy 5-Tuple",
                    "复制五元组",
                )))
                .clicked()
            {
                theme::copy_with_toast(
                    ui.ctx(),
                    five_tuple,
                    crate::i18n::t(lang, "Copied 5-tuple", "已复制五元组"),
                );
                ui.close_menu();
            }
        }
        for (label, value, toast) in [
            (
                crate::i18n::t(lang, "Copy Source", "复制源端点"),
                endpoints.0,
                crate::i18n::t(lang, "Copied source endpoint", "已复制源端点"),
            ),
            (
                crate::i18n::t(lang, "Copy Destination", "复制目的端点"),
                endpoints.1,
                crate::i18n::t(lang, "Copied destination endpoint", "已复制目的端点"),
            ),
            (
                crate::i18n::t(lang, "Copy Frame #", "复制帧号"),
                frame,
                crate::i18n::t(lang, "Copied frame number", "已复制帧号"),
            ),
            (
                crate::i18n::t(lang, "Copy Summary", "复制报文摘要"),
                summary_text,
                crate::i18n::t(lang, "Copied packet summary", "已复制报文摘要"),
            ),
        ] {
            if ui.add(theme::controls::menu_item(label)).clicked() {
                theme::copy_with_toast(ui.ctx(), value.to_owned(), toast);
                ui.close_menu();
            }
        }
    });
    let double_clicked = response.double_clicked();
    let clicked = response.clicked();
    if clicked || double_clicked {
        response.request_focus();
        if action.is_none() {
            action = Some(if double_clicked {
                RowAction::InspectFocus
            } else {
                RowAction::Inspect
            });
        }
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    hover_card::show_around_row(&response, ui.clip_rect(), || {
        let captured_detail = format_captured_detail(lang, captured_len);
        let clean = concise_summary_for_lang(lang, summary_text, endpoints);
        let detail_line = match hint.l7_badge {
            Some((badge, _)) if !badge.is_empty() && !clean.starts_with(badge) => {
                format!("{badge} · {clean}")
            }
            _ => clean.to_owned(),
        };
        Some(format!(
            "{protocol_label} · {exact_time} · {frame} · {captured_detail}\n{} → {}\n{detail_line}",
            endpoints.0, endpoints.1
        ))
    });
    action
}

/// Render an analysis object in the same scrollable results pane as the raw
/// packets. Its evidence, title and Inspector route are supplied by the query.
pub(super) fn analysis_row(
    ui: &mut egui::Ui,
    ordinal: usize,
    primary: &str,
    secondary: &str,
    evidence_count: usize,
    selected: bool,
) -> bool {
    let lang = crate::i18n::current(ui.ctx());
    let size = Vec2::new(visible_width(ui), ANALYSIS_ROW_HEIGHT);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let evidence = if lang.is_en() {
        format!("{} frames", theme::grouped_u64(evidence_count as u64))
    } else {
        format!("{} 帧", theme::grouped_u64(evidence_count as u64))
    };
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            if lang.is_en() {
                format!("{primary}, {secondary}, {evidence}")
            } else {
                format!("{primary}，{secondary}，{evidence}")
            },
        )
    });
    let painter = ui.painter_at(rect);
    let inner = rect.shrink2(Vec2::new(2.0, 1.0));
    paint_row_state(
        &painter,
        inner,
        &response,
        selected,
        ordinal % 2 == 1,
        RowSeverity::Normal,
        0.0,
        0.0,
    );
    let left = inner.left() + 8.0;
    let right = (inner.right() - SCROLLBAR_GUTTER).max(left);
    let first = Rect::from_min_max(
        Pos2::new(left, inner.top() + 1.0),
        Pos2::new(right, inner.center().y + 1.0),
    );
    let second = Rect::from_min_max(
        Pos2::new(left, first.bottom()),
        Pos2::new(right, inner.bottom() - 1.0),
    );
    let secondary_font = FontId::proportional(11.5);
    let count_width = measure(ui, &evidence, &secondary_font);
    let evidence_column = Rect::from_min_max(
        Pos2::new((right - count_width).max(left), second.top()),
        second.max,
    );
    let summary_column = Rect::from_min_max(
        second.min,
        Pos2::new((evidence_column.left() - 5.0).max(left), second.bottom()),
    );
    let title_font = FontId::proportional(13.5);
    if let Some((a, b)) = primary
        .split_once(" ↔ ")
        .filter(|_| measure(ui, primary, &title_font) > first.width())
    {
        // Keep both hosts and their identifying suffixes on screen when a
        // long IPv6 pair cannot be written out in this column.
        let direction = Rect::from_center_size(first.center(), Vec2::new(16.0, first.height()));
        endpoint(
            &painter,
            Rect::from_min_max(first.min, egui::pos2(direction.left(), first.bottom())),
            a,
            &title_font,
        );
        theme::line(
            &painter,
            direction,
            "↔",
            title_font.clone(),
            theme::MUTED,
            Align::Center,
        );
        endpoint(
            &painter,
            Rect::from_min_max(egui::pos2(direction.right(), first.top()), first.max),
            b,
            &title_font,
        );
    } else {
        theme::line(
            &painter,
            first,
            primary,
            title_font.clone(),
            theme::INK,
            Align::Min,
        );
    }
    theme::line(
        &painter,
        summary_column,
        secondary,
        secondary_font.clone(),
        theme::MUTED,
        Align::Min,
    );
    theme::line(
        &painter,
        evidence_column,
        &evidence,
        secondary_font,
        theme::ACCENT,
        Align::Max,
    );
    response.context_menu(|ui| {
        let lang = crate::i18n::current(ui.ctx());
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Copy Summary",
                "复制对象摘要",
            )))
            .clicked()
        {
            theme::copy_with_toast(
                ui.ctx(),
                format!("{primary}\n{secondary}\n{evidence}"),
                crate::i18n::t(lang, "Copied summary", "已复制对象摘要"),
            );
            ui.close_menu();
        }
    });
    let clicked = response.clicked();
    if clicked {
        response.request_focus();
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if let Some(pos) = response.hover_pos() {
        let hovered = if first.contains(pos) {
            Some((primary, first, title_font))
        } else if summary_column.contains(pos) {
            Some((secondary, summary_column, FontId::proportional(11.5)))
        } else {
            None
        };
        if let Some((text, column, font)) = hovered {
            let natural_width = painter
                .layout_no_wrap(text.to_owned(), font, theme::INK)
                .size()
                .x;
            if natural_width > column.width() {
                hover_card::show_in_pane(&response, ui.clip_rect(), || Some(text.to_owned()));
            }
        }
    }
    clicked
}

pub(super) const ANALYSIS_ROW_HEIGHT: f32 = 44.0;

fn endpoint(painter: &egui::Painter, rect: Rect, value: &str, font: &FontId) {
    if rect.width() <= 0.0 {
        return;
    }
    if !value.contains(':') && value.parse::<std::net::Ipv4Addr>().is_err() {
        theme::line(painter, rect, value, font.clone(), theme::INK, Align::Min);
        return;
    }
    middle_elided_line(painter, rect, value, font, theme::INK);
}

struct CachedElidedLine {
    text: std::sync::Arc<str>,
    width_q: u32,
    font_size_bits: u32,
    font_family: egui::FontFamily,
    ppp_bits: u32,
    abbreviated: Option<std::sync::Arc<str>>,
}

#[derive(Default)]
struct MiddleElideCache {
    last_ppp_bits: u32,
    entries: std::collections::HashMap<u64, CachedElidedLine>,
}

fn middle_elide_hash(value: &str, width_q: u32, font: &FontId, ppp_bits: u32) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    width_q.hash(&mut hasher);
    font.size.to_bits().hash(&mut hasher);
    font.family.hash(&mut hasher);
    ppp_bits.hash(&mut hasher);
    hasher.finish()
}

pub(super) fn middle_elided_line(
    painter: &egui::Painter,
    rect: Rect,
    value: &str,
    font: &FontId,
    color: Color32,
) {
    if rect.width() <= 0.0 {
        return;
    }
    let width_q = (rect.width() * 4.0).floor().max(0.0) as u32;
    let max_width = width_q as f32 * 0.25;
    let ppp_bits = painter.ctx().pixels_per_point().to_bits();
    let hash = middle_elide_hash(value, width_q, font, ppp_bits);
    let cache_id = egui::Id::new("packet-list-middle-elide-cache");
    let handle = painter.ctx().data_mut(|data| {
        data.get_temp_mut_or_default::<std::sync::Arc<std::sync::Mutex<MiddleElideCache>>>(cache_id)
            .clone()
    });
    let cached = {
        let mut cache = handle.lock().unwrap_or_else(|p| p.into_inner());
        if cache.last_ppp_bits != ppp_bits {
            cache.entries.clear();
            cache.last_ppp_bits = ppp_bits;
        }
        cache.entries.get(&hash).and_then(|entry| {
            (entry.text.as_ref() == value
                && entry.width_q == width_q
                && entry.font_size_bits == font.size.to_bits()
                && entry.font_family == font.family
                && entry.ppp_bits == ppp_bits)
                .then(|| entry.abbreviated.clone())
        })
    };
    let galley = match cached {
        Some(Some(text)) => painter.layout_no_wrap(text.as_ref().to_owned(), font.clone(), color),
        Some(None) => return,
        None => {
            let full_arc: std::sync::Arc<str> = std::sync::Arc::from(value);
            let full = painter.layout_no_wrap(value.to_owned(), font.clone(), color);
            let (abbreviated, computed) = if full.size().x <= max_width {
                (Some(std::sync::Arc::clone(&full_arc)), Some(full))
            } else {
                let ellipsis = painter.layout_no_wrap("…".into(), font.clone(), color);
                let usable = max_width - ellipsis.size().x - 1.0;
                if usable <= 0.0 {
                    (None, None)
                } else {
                    // Addresses that share a subnet often only differ at the end.
                    let glyphs = &full.rows[0].glyphs;
                    let prefix_end = glyphs
                        .iter()
                        .take_while(|glyph| glyph.pos.x + glyph.advance_width <= usable * 0.36)
                        .count();
                    let suffix_len = glyphs
                        .iter()
                        .rev()
                        .take_while(|glyph| full.size().x - glyph.pos.x <= usable * 0.64)
                        .count();
                    let abbreviated_str: String = glyphs[..prefix_end]
                        .iter()
                        .map(|glyph| glyph.chr)
                        .chain(std::iter::once('…'))
                        .chain(
                            glyphs[glyphs.len() - suffix_len..]
                                .iter()
                                .map(|glyph| glyph.chr),
                        )
                        .collect();
                    let galley =
                        painter.layout_no_wrap(abbreviated_str.clone(), font.clone(), color);
                    (Some(std::sync::Arc::from(abbreviated_str)), Some(galley))
                }
            };
            let mut cache = handle.lock().unwrap_or_else(|p| p.into_inner());
            if cache.last_ppp_bits != ppp_bits {
                cache.entries.clear();
                cache.last_ppp_bits = ppp_bits;
            } else if cache.entries.len() >= 512 {
                cache.entries.clear();
            }
            cache.entries.insert(
                hash,
                CachedElidedLine {
                    text: full_arc,
                    width_q,
                    font_size_bits: font.size.to_bits(),
                    font_family: font.family.clone(),
                    ppp_bits,
                    abbreviated,
                },
            );
            let Some(galley) = computed else {
                return;
            };
            galley
        }
    };
    let position = Pos2::new(rect.left(), rect.center().y - galley.size().y * 0.5);
    painter.with_clip_rect(rect).galley(position, galley, color);
}

#[cfg(test)]
mod tests {
    #[test]
    fn paged_summary_removes_only_the_identical_endpoint_prefix() {
        let endpoints = ("198.18.0.1", "198.18.0.2");
        let summary = "198.18.0.1 → 198.18.0.2 · UDP 123 → 456";
        assert_eq!(super::concise_summary(summary, endpoints), "UDP 123 → 456");
        assert_eq!(super::concise_summary(summary, (endpoints.1, endpoints.0)), summary);
        for text in ["198.18.0.1 → 198.18.0.20 · TCP", "198.18.0.1 → 198.18.0.2 · ", "TCP ACK", ""] {
            assert_eq!(super::concise_summary(text, endpoints), text);
        }
    }

    use super::*;
    use crate::source::{
        packet_filter::{FilterCondition, FilterPredicate, FilterRelation, PacketFilterSet},
        AddressDirection,
    };

    #[test]
    fn analysis_hover_only_expands_the_clipped_cell_under_the_pointer() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 300.0));
        let render = |title, subtitle, pointer: Option<Pos2>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events: pointer.into_iter().map(egui::Event::PointerMoved).collect(),
                    ..Default::default()
                },
                |ctx| {
                    egui::SidePanel::right("analysis-host")
                        .resizable(false)
                        .exact_width(230.0)
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            analysis_row(ui, 0, title, subtitle, 2, false);
                        });
                },
            )
        };
        let printed = |output: &egui::FullOutput, label: &str| {
            output
                .shapes
                .iter()
                .filter(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.text() == label && !text.galley.elided)
                })
                .count()
        };
        let title_line = egui::pos2(600.0, 11.0);
        let summary_line = egui::pos2(600.0, 33.0);
        let compact = render("demo-curl", "Observed process", Some(title_line));
        assert_eq!(printed(&compact, "demo-curl"), 1);
        assert!(!compact
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape, egui::Shape::Text(text)
            if text.galley.text().contains("demo-curl\nObserved process"))));
        let long = "org.example.a-really-long-process-name-for-an-observed-application-123456789";
        render(long, "Observed process", None);
        let expanded = render(long, "Observed process", Some(title_line));
        assert_eq!(
            printed(&expanded, long),
            1,
            "full clipped title becomes visible"
        );
        let elsewhere = render(long, "Observed process", Some(summary_line));
        assert_eq!(
            printed(&elsewhere, long),
            0,
            "a fitting subtitle does not open the title"
        );
        let expanded_summary = render("demo-curl", long, Some(summary_line));
        assert_eq!(
            printed(&expanded_summary, long),
            1,
            "full clipped subtitle becomes visible"
        );
        assert_eq!(printed(&expanded_summary, "demo-curl"), 1);
    }

    #[test]
    fn local_and_borrowed_page_rows_render_the_same_labels_and_geometry() {
        use crate::source::session_worker::PacketRow;
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source, destination) = session.packet_endpoints(0);
        let page = PacketRow {
            id: 0,
            time: packet.time,
            protocol: packet.protocol.clone(),
            source: source.clone(),
            destination: destination.clone(),
            info: packet.info.to_string(),
        };
        for width in [270.0, 660.0] {
            let render = |remote: bool| {
                let ctx = egui::Context::default();
                theme::install_numeric_font(&ctx);
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 150.0))),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .frame(egui::Frame::new())
                            .show(ctx, |ui| {
                                let widths = ColumnWidths::new(ui, 100);
                                if remote {
                                    page_row(
                                        ui,
                                        &page,
                                        false,
                                        theme::ACCENT,
                                        Some("08:00:00.100"),
                                        Some(60),
                                        &widths,
                                    );
                                } else {
                                    row(
                                        ui,
                                        packet,
                                        (&source, &destination),
                                        0,
                                        0,
                                        false,
                                        theme::ACCENT,
                                        Some("08:00:00.100"),
                                        Some(60),
                                        &widths,
                                    );
                                }
                            });
                    },
                );
                output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) => Some((
                            text.galley.text().to_owned(),
                            text.pos.x.to_bits(),
                            text.pos.y.to_bits(),
                            text.galley.elided,
                        )),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                render(false),
                render(true),
                "row contents differ at {width} points"
            );
        }
        let local: RowContent<'_> = packet.into();
        let remote: RowContent<'_> = (&page).into();
        assert_eq!((local.protocol, local.info), (remote.protocol, remote.info));
        assert!(std::ptr::eq(remote.protocol, page.protocol.as_str()));
        assert!(std::ptr::eq(remote.info, page.info.as_str()));
    }

    #[test]
    fn coursework_endpoints_and_clock_fit_both_workbench_sizes() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let session = crate::source::open(&fixture).unwrap();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        for (pane_width, should_stack) in
            [(270.0, true), (420.0, true), (522.0, false), (660.0, false)]
        {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            let mut style = (*ctx.style()).clone();
            theme::configure(&mut style);
            crate::platform::configure_fonts(
                &eframe::CreationContext::_new_kittest(ctx.clone()),
                &mut style,
            );
            ctx.set_style(style);
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(pane_width, 160.0));
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 7);
                            assert_eq!(widths.stack_endpoints, should_stack);
                            headings(ui, &widths);
                            row(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                false,
                                theme::ACCENT,
                                Some("08:00:00.100"),
                                session.captured_len(0),
                                &widths,
                            );
                        });
                },
            );
            let visible = |label: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| {
                        let egui::Shape::Text(text) = &shape.shape else {
                            return None;
                        };
                        let rect = text.galley.rect.translate(text.pos.to_vec2());
                        (text.galley.text() == label
                            && !text.galley.elided
                            && screen.contains_rect(rect)
                            && shape.clip_rect.expand(0.5).contains_rect(rect))
                        .then_some(rect)
                    })
                    .unwrap_or_else(|| panic!("{label} clipped at {pane_width}pt"))
            };
            let a = visible("192.0.2.10:51514");
            let b = visible("203.0.113.24:443");
            let arrow = visible("→");
            let capture = visible("08:00:00.100");
            assert!(
                a.right() <= arrow.left() && arrow.right() <= b.left(),
                "pane={pane_width} source={a:?} arrow={arrow:?} destination={b:?}"
            );
            assert_eq!(a.top() > capture.bottom(), should_stack);
            assert!(capture.right() < visible("#1").left());
            if pane_width >= 660.0 {
                let captured = visible(&format!("{} B", session.captured_len(0).unwrap()));
                assert!(captured.right() < capture.left());
                assert!(b.right() < captured.left());
            }
        }
    }

    #[test]
    fn v28_long_filter_groups_leave_two_complete_dates_and_the_clear_action_available() {
        const START: &str = "2026-11-18 23:59:59.999";
        const END: &str = "2026-11-19 00:00:01.004";
        const WIDTH: f32 = 184.0;
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(WIDTH, 392.0));
        let mut filter = PacketFilterSet::from_rows(
            (1..=12)
                .map(|end| {
                    vec![
                        FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Protocol("UDP".into()),
                        },
                        FilterCondition {
                            relation: FilterRelation::IsNot,
                            predicate: FilterPredicate::Address {
                                direction: AddressDirection::Either,
                                matcher: format!("2001:db8:abcd:ef01:2345:6789:abcd:{end:x}")
                                    .parse()
                                    .unwrap(),
                            },
                        },
                    ]
                })
                .collect(),
        )
        .unwrap();
        let mut render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            if let Some(next) = crate::packet_filter_ui::show(ui, &filter) {
                                filter = next;
                            }
                            scope_controls(
                                ui,
                                "com.example.organization.very-long-network-process",
                                &format!("{START}–{END}"),
                                theme::ACCENT,
                                &format!("{START}\n{END}\n左闭右开"),
                                &["导出选区…", "清除"],
                                |ui| {
                                    for text in ["导出选区…", "清除"] {
                                        let _ = ui.small_button(text);
                                    }
                                },
                            );
                        });
                },
            )
        };
        let visible_text = |frame: &egui::FullOutput, label: &str| {
            frame
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text() == label && !text.galley.elided =>
                    {
                        let bounds = text.galley.rect.translate(text.pos.to_vec2());
                        (screen.contains_rect(bounds)
                            && shape.clip_rect.expand(0.5).contains_rect(bounds))
                        .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label} must be visible at {WIDTH}pt"))
        };
        let click = |render: &mut dyn FnMut(Vec<egui::Event>) -> egui::FullOutput, pos: Pos2| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(vec![egui::Event::PointerMoved(pos), button(true)]);
            render(vec![button(false)]);
            render(Vec::new())
        };
        let initial = render(Vec::new());
        let start = visible_text(&initial, START);
        let end = visible_text(&initial, END);
        let separator = visible_text(&initial, "至");
        let export = visible_text(&initial, "导出选区…");
        visible_text(&initial, "清除");
        assert!(start.bottom() < end.top() && end.bottom() < export.top());
        assert!(separator.right() < end.left());

        let popup = click(&mut render, visible_text(&initial, "筛选 24").center());
        click(&mut render, visible_text(&popup, "清除筛选").center());
        assert!(filter.is_empty());
    }

    #[test]
    fn v28_scaled_pane_preserves_distinguishable_ipv6_endpoints_and_capture_milliseconds() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        const WIDTH: f32 = 184.0;
        const FRAME: usize = 993_456_789;
        let mut session = crate::source::Session::new_live(SourceMetadata {
            backend: "synthetic IPv6".into(),
            interface: None,
            clock: Some("realtime".into()),
        })
        .unwrap();
        let mut data = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        for address in [
            "2001:db8:0123:4567:89ab:cdef:0123:44af",
            "2001:db8:0123:4567:89ab:cdef:0123:77be",
        ] {
            data.extend(address.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        data.extend([0xff, 0xfe, 0xd4, 0x31, 0, 8, 0, 0]);
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1_700_000_000_321),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 101,
                original_len: data.len() as u32,
                data,
            }])
            .unwrap();
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let clock_value =
            crate::capture_clock::format_local(session.packet_timestamp_ns(0), 3, false).unwrap();
        assert!(clock_value.ends_with(".321"));
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 260.0));
        let right = Rect::from_min_max(Pos2::new(screen.right() - WIDTH, 0.0), screen.max);
        let render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::SidePanel::right("narrow-list")
                        .resizable(false)
                        .exact_width(WIDTH)
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, FRAME);
                            headings(ui, &widths);
                            row(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                FRAME - 1,
                                0,
                                true,
                                theme::ACCENT,
                                Some(&clock_value),
                                session.captured_len(0),
                                &widths,
                            );
                        });
                },
            )
        };
        let output = render(Vec::new());
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == format!("{} B", session.captured_len(0).unwrap()))));
        let text = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if !text.galley.elided && text.galley.text().ends_with(value) =>
                    {
                        let bounds = text.galley.rect.translate(text.pos.to_vec2());
                        shape
                            .clip_rect
                            .expand(0.5)
                            .contains_rect(bounds)
                            .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing readable {value} in the {WIDTH}pt packet pane"))
        };
        // At this width even the address suffix may be abbreviated, but the
        // transport ports must not be silently removed from the visible pair.
        let source = text(":65534");
        let destination = text(":54321");
        let arrow = text("→");
        let clock = text(&clock_value);
        let frame = text("#993456789");
        assert!(source.right() < arrow.left() && arrow.right() < destination.left());
        assert!(clock.right() < frame.left() && right.contains_rect(frame));
        assert!(source.top() > clock.bottom());
        let hovered = render(vec![egui::Event::PointerMoved(frame.center())]);
        let full = hovered
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if !text.galley.elided
                        && text.galley.text().contains(&source_endpoint)
                        && text.galley.text().contains(&destination_endpoint)
                        && text.galley.text().contains(&format!(
                            "已捕获 {} B",
                            session.captured_len(0).unwrap()
                        )) =>
                {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(0.5)
                        .contains_rect(bounds)
                        .then_some(bounds)
                }
                _ => None,
            })
            .expect("row hover shows both full IPv6 endpoints and ports");
        assert!(screen.contains_rect(full));
        assert!(
            full.left() < right.left(),
            "a full card can extend beyond the narrow packet pane"
        );
        eprintln!("184pt pane clock={clock:?} frame={frame:?} source={source:?} destination={destination:?} hover={full:?}");
    }

    #[test]
    fn narrow_rows_fit_the_clock_and_large_frame_number_on_one_line() {
        const WIDTH: f32 = 250.0;
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let max_frame = usize::MAX;
        let mut row_height = ROW_HEIGHT;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(WIDTH, 140.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new())
                    .show(ctx, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let widths = ColumnWidths::new(ui, max_frame);
                        row_height = widths.row_height();
                        headings(ui, &widths);
                        row(
                            ui,
                            packet,
                            (&source_endpoint, &destination_endpoint),
                            max_frame - 1,
                            0,
                            true,
                            theme::ACCENT,
                            Some("23:59:59.999"),
                            session.captured_len(0),
                            &widths,
                        );
                        row(
                            ui,
                            packet,
                            (&source_endpoint, &destination_endpoint),
                            max_frame - 2,
                            1,
                            false,
                            theme::ACCENT,
                            None,
                            None,
                            &widths,
                        );
                    });
            },
        );
        let text_box = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text() == value && !text.galley.elided =>
                    {
                        let bounds = Rect::from_min_size(text.pos, text.galley.size());
                        shape
                            .clip_rect
                            .expand(0.5)
                            .contains_rect(bounds)
                            .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{value} must fit its column"))
        };
        let time = text_box("23:59:59.999");
        let frame = text_box(&format!("#{max_frame}"));
        let unclocked = text_box("—");
        assert!(time.right() < frame.left());
        assert!(frame.right() < WIDTH);
        assert!((frame.center().y - time.center().y).abs() < 1.0);
        assert!((unclocked.center().y - time.center().y - row_height).abs() < 1.0);
    }

    #[test]
    fn compact_248pt_pane_prioritizes_endpoints_summary_and_absolute_frame() {
        const WIDTH: f32 = 248.0;
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let captured_len = session.captured_len(0).expect("sample has captured length");
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(WIDTH, 140.0));
        let mut has_captured = false;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new())
                    .show(ctx, |ui| {
                        let widths = ColumnWidths::with_display_id_offset(
                            ui,
                            session.packets.len(),
                            195_000,
                        );
                        has_captured = widths.captured.is_some();
                        headings(ui, &widths);
                        let _ = row_with_cue(
                            ui,
                            packet,
                            (&source_endpoint, &destination_endpoint),
                            0,
                            0,
                            false,
                            theme::ACCENT,
                            Some("08:00:00.100"),
                            Some(captured_len),
                            &widths,
                            RowVisualCue::default(),
                            RowSummaryHint {
                                smart_tag: Some("SYN"),
                                l7_badge: Some(("Long protocol badge", theme::ACCENT)),
                                ..Default::default()
                            },
                        );
                    });
            },
        );
        assert!(!has_captured, "captured length must yield at 248pt");
        let text_box = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text() == value && !text.galley.elided =>
                    {
                        let bounds = Rect::from_min_size(text.pos, text.galley.size());
                        (screen.contains_rect(bounds)
                            && shape.clip_rect.expand(0.5).contains_rect(bounds))
                        .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{value} must be visible and unclipped at 248pt"))
        };
        let summary_rect = text_box("SYN");
        let clock_rect = text_box("08:00:00.100");
        let frame_rect = text_box("#195001");
        assert!(summary_rect.right() < clock_rect.left());
        assert!(text_box("→").top() > summary_rect.bottom());
        assert!(clock_rect.right() < frame_rect.left());
    }

    #[test]
    fn row_context_menu_emits_inspect_and_quick_filter_actions() {
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        for (label, expected) in [
            ("查看详情", Some(RowAction::Inspect)),
            ("筛选源端点", Some(RowAction::FilterSource)),
            ("筛选目的端点", Some(RowAction::FilterDestination)),
            ("筛选此协议", Some(RowAction::FilterProtocol)),
            ("复制帧号", None),
        ] {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(420.0, 260.0));
            let render = |events| {
                let mut action = None;
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .frame(egui::Frame::new())
                            .show(ctx, |ui| {
                                let widths = ColumnWidths::with_display_id_offset(ui, 10, 195_000);
                                headings(ui, &widths);
                                action = row(
                                    ui,
                                    packet,
                                    (&source_endpoint, &destination_endpoint),
                                    0,
                                    0,
                                    false,
                                    theme::ACCENT,
                                    Some("08:00:00.100"),
                                    Some(42),
                                    &widths,
                                );
                            });
                    },
                );
                (output, action)
            };
            let _ = render(Vec::new());
            let row_pos = Pos2::new(60.0, 36.0);
            let _ = render(vec![
                egui::Event::PointerMoved(row_pos),
                egui::Event::PointerButton {
                    pos: row_pos,
                    button: egui::PointerButton::Secondary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::PointerButton {
                    pos: row_pos,
                    button: egui::PointerButton::Secondary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            let (menu, _) = render(Vec::new());
            let button_pos = menu
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == label => {
                        Some(text.pos + text.galley.size() * 0.5)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("context menu missing {label}"));
            let (_, _) = render(vec![
                egui::Event::PointerMoved(button_pos),
                egui::Event::PointerButton {
                    pos: button_pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            let (output, emitted) = render(vec![egui::Event::PointerButton {
                pos: button_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }]);
            assert_eq!(emitted, expected);
            if expected.is_none() {
                assert!(output
                    .platform_output
                    .commands
                    .iter()
                    .any(|command| matches!(
                        command, egui::OutputCommand::CopyText(text) if text == "#195001"
                    )));
            }
        }
    }

    #[test]
    fn protocol_pill_badge_renders_tinted_pill_and_double_click_emits_inspect_focus() {
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let proto_color = Color32::from_rgb(0, 87, 184);
        let expected_fill = theme::protocol_pill_fill(proto_color, false);
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 160.0));
        let render = |time: f64, events: Vec<egui::Event>| {
            let mut action = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 10);
                            headings(ui, &widths);
                            action = row(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                false,
                                proto_color,
                                Some("08:00:00.100"),
                                Some(60),
                                &widths,
                            );
                        });
                },
            );
            (output, action)
        };
        let (initial, _) = render(0.0, Vec::new());
        assert!(
            initial.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Rect(rect) if rect.fill == expected_fill
            )),
            "row should paint a tinted protocol pill badge"
        );
        let row_pos = Pos2::new(120.0, 36.0);
        let click = |t: f64| {
            let _ = render(
                t,
                vec![
                    egui::Event::PointerMoved(row_pos),
                    egui::Event::PointerButton {
                        pos: row_pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            render(
                t + 0.02,
                vec![egui::Event::PointerButton {
                    pos: row_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            )
            .1
        };
        assert_eq!(click(0.10), Some(RowAction::Inspect));
        assert_eq!(click(0.20), Some(RowAction::InspectFocus));
    }

    #[test]
    fn row_freshness_paints_soft_arrival_cue_and_fades_to_baseline() {
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let render = |freshness: f32| {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 140.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 10);
                            headings(ui, &widths);
                            let _ = row_with_freshness(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                false,
                                theme::ACCENT,
                                Some("08:00:00.100"),
                                Some(60),
                                &widths,
                                RowVisualCue { freshness },
                            );
                        });
                },
            )
        };
        assert_ne!(render(1.0).shapes, render(0.0).shapes);
        assert_eq!(render(0.0).shapes, render(-0.5).shapes);
    }

    #[test]
    fn row_context_menu_exposes_five_tuple_copy_and_stream_protocol_helper() {
        assert!(is_stream_protocol("TCP"));
        assert!(is_stream_protocol("udp"));
        assert!(!is_stream_protocol("ARP"));
        assert_eq!(
            format_five_tuple("TCP", "10.0.0.1:443", "10.0.0.2:50000").as_deref(),
            Some("TCP 10.0.0.1:443 → 10.0.0.2:50000")
        );
        assert_eq!(format_five_tuple("TCP", "", "10.0.0.2:50000"), None);
        assert_eq!(format_five_tuple("ARP", "—", "—"), None);

        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(420.0, 260.0));
        let render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 10);
                            headings(ui, &widths);
                            let _ = row_with_cue(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                false,
                                theme::ACCENT,
                                Some("08:00:00.100"),
                                Some(42),
                                &widths,
                                RowVisualCue::default(),
                                RowSummaryHint {
                                    smart_tag: Some("ClientHello · api.example.net"),
                                    ..RowSummaryHint::default()
                                },
                            );
                        });
                },
            )
        };
        let _ = render(Vec::new());
        let row_pos = Pos2::new(60.0, 36.0);
        let _ = render(vec![
            egui::Event::PointerMoved(row_pos),
            egui::Event::PointerButton {
                pos: row_pos,
                button: egui::PointerButton::Secondary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: row_pos,
                button: egui::PointerButton::Secondary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        let menu = render(Vec::new());
        assert!(
            menu.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Text(text) if text.galley.text() == "复制五元组"
            )),
            "context menu should include 复制五元组 for rows with endpoints"
        );
        let summary = menu
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "复制报文摘要" => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("copy packet summary menu item");
        let click = |pressed| egui::Event::PointerButton {
            pos: summary,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(vec![egui::Event::PointerMoved(summary), click(true)]);
        let result = render(vec![click(false)]);
        assert!(result
            .platform_output
            .commands
            .iter()
            .any(|command| matches!(
                command,
                egui::OutputCommand::CopyText(text) if text == "ClientHello · api.example.net"
            )));
    }

    #[test]
    fn row_with_cue_paints_severity_tints_jump_flash_and_wide_summary_column() {
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let l7_color = theme::l7_protocol_color(protocol_analyzer_core::l7::L7Protocol::Tls);

        let render = |width: f32, hint: RowSummaryHint<'_>, selected: bool| {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 140.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 100);
                            headings(ui, &widths);
                            let _ = row_with_cue(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                selected,
                                theme::ACCENT,
                                Some("08:00:00.100"),
                                Some(128),
                                &widths,
                                RowVisualCue::default(),
                                hint,
                            );
                        });
                },
            )
        };

        // Error tint + 2px left error bar + wide summary column (`摘要`, L7 pill, smart tag)
        let err_wide = render(
            660.0,
            RowSummaryHint {
                smart_tag: Some("ClientHello · example.com"),
                l7_badge: Some(("TLS", l7_color)),
                severity: RowSeverity::Error,
                jump_flash: 0.0,
            },
            false,
        );
        assert!(err_wide.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Rect(r) if r.fill == theme::ERROR_SURFACE && r.rect.width() > 200.0
        )));
        assert!(err_wide.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Rect(r) if r.fill == theme::ERROR && (r.rect.width() - 2.0).abs() < 0.01
        )));
        assert!(err_wide.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "摘要"
        )));
        assert!(err_wide.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "TLS"
        )));
        assert!(err_wide.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text().contains("ClientHello")
        )));

        // Warn tint + 2px left ALERT bar + jump_flash when !selected
        let warn_flash = render(
            320.0,
            RowSummaryHint {
                smart_tag: Some("Retransmission"),
                l7_badge: None,
                severity: RowSeverity::Warn,
                jump_flash: 1.0,
            },
            false,
        );
        assert!(warn_flash.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Rect(r) if r.fill == theme::ALERT && (r.rect.width() - 2.0).abs() < 0.01
        )));
        let flash_wash = theme::with_alpha(theme::ACCENT, 44);
        assert!(warn_flash.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Rect(r) if r.fill == flash_wash && r.rect.width() > 100.0
        )));

        // Selected row suppresses jump_flash and error tint
        let selected_err = render(
            660.0,
            RowSummaryHint {
                smart_tag: Some("RST"),
                l7_badge: None,
                severity: RowSeverity::Error,
                jump_flash: 1.0,
            },
            true,
        );
        assert!(!selected_err.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Rect(r) if r.fill == theme::ERROR_SURFACE || r.fill == flash_wash
        )));
    }

    #[test]
    fn middle_elided_line_keeps_fresh_atlas_uvs_across_zoom_and_cjk_atlas_repacks() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        theme::install_numeric_font(&ctx);
        ctx.set_style(style);

        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 240.0));
        let font = theme::numeric(12.5);
        let long_ep = "2001:db8:85a3:1111:2222:8a2e:370:7334 → 2001:db8:85a3::1:443";
        let short_ep = "192.168.1.10:54321";
        let elided_rect = Rect::from_min_size(Pos2::new(16.0, 20.0), Vec2::new(112.0, 24.0));
        let full_rect = Rect::from_min_size(Pos2::new(16.0, 56.0), Vec2::new(220.0, 24.0));

        let transitions = [
            (1.0_f32, "源 → 目的 · 界面和文字大小 · 100%", 28.0_f32),
            (
                1.1_f32,
                "实时抓包、拓扑关系与协议深度解析 · 远端采集代理服务启动与监听",
                44.0_f32,
            ),
            (
                1.2_f32,
                "双向传输流重组载荷检索离线分页缓存清理错误重传乱序窗口探测告警",
                64.0_f32,
            ),
            (
                1.1_f32,
                "切换回百分之一百一十缩放并验证纹理图集坐标始终与最新排版一致",
                76.0_f32,
            ),
        ];

        let mut initial_atlas_area = None;
        let mut max_atlas_area = 0usize;

        for (zoom, cjk_burst, burst_size) in transitions {
            ctx.set_zoom_factor(zoom);
            // Run two passes per zoom step so both cache-miss and cache-hit paths execute,
            // injecting new CJK + large glyphs on the second pass to force FontImage growth.
            for pass in 0..2 {
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            if pass == 1 {
                                let _ = ui.painter().layout_no_wrap(
                                    format!(
                                        "{cjk_burst} ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz"
                                    ),
                                    FontId::proportional(burst_size),
                                    theme::INK,
                                );
                            }
                            middle_elided_line(
                                ui.painter(),
                                elided_rect,
                                long_ep,
                                &font,
                                theme::INK,
                            );
                            middle_elided_line(
                                ui.painter(),
                                full_rect,
                                short_ep,
                                &font,
                                theme::INK,
                            );
                        });
                    },
                );

                let [w, h] = ctx.fonts(|f| f.font_image_size());
                let area = w * h;
                initial_atlas_area.get_or_insert(area);
                max_atlas_area = max_atlas_area.max(area);

                let mut checked = 0usize;
                for clipped in &out.shapes {
                    let egui::Shape::Text(text_shape) = &clipped.shape else {
                        continue;
                    };
                    let rendered_text = text_shape.galley.text();
                    if !rendered_text.contains("2001:") && rendered_text != short_ep {
                        continue;
                    }
                    let fresh = ctx.fonts(|f| {
                        f.layout_no_wrap(rendered_text.to_owned(), font.clone(), theme::INK)
                    });
                    assert_eq!(text_shape.galley.rows.len(), fresh.rows.len());
                    for (got_row, exp_row) in text_shape.galley.rows.iter().zip(&fresh.rows) {
                        let got_uvs: Vec<_> =
                            got_row.visuals.mesh.vertices.iter().map(|v| v.uv).collect();
                        let exp_uvs: Vec<_> =
                            exp_row.visuals.mesh.vertices.iter().map(|v| v.uv).collect();
                        assert_eq!(
                            got_uvs, exp_uvs,
                            "stale glyph UVs at zoom={zoom} pass={pass} for {rendered_text:?}"
                        );
                    }
                    checked += 1;
                }
                assert_eq!(checked, 2, "both middle_elided_line shapes must render");
            }
        }

        assert!(
            max_atlas_area > initial_atlas_area.unwrap_or(0),
            "font atlas must grow during CJK/large-glyph transitions to exercise UV repacking"
        );
    }
}
