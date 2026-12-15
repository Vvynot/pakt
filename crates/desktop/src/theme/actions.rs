//! Actions by role. Measurements come from the same sizes as neutral buttons.
use super::{
    focus, metrics::Size, ACCENT, ACCENT_STRONG, CAPTION_TEXT_SIZE, HAIRLINE, MUTED, ROLL_OVER,
    SELECTION,
};
use eframe::egui::{self, Color32, Stroke};

pub(crate) fn prominent_action(
    ui: &mut egui::Ui,
    label: impl Into<String>,
    enabled: bool,
    color: Color32,
) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = color;
            widgets.hovered.weak_bg_fill = color.lerp_to_gamma(Color32::BLACK, 0.10);
            widgets.active.weak_bg_fill = color.lerp_to_gamma(Color32::BLACK, 0.20);
            ui.add_enabled(
                enabled,
                Size::Regular
                    .button(egui::RichText::new(label.into()).color(Color32::WHITE))
                    .stroke(Stroke::NONE),
            )
        })
        .inner;
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.shrink(2.0),
            super::metrics::RADIUS.saturating_sub(1),
            Stroke::new(1.0_f32, Color32::WHITE),
            egui::StrokeKind::Inside,
        );
    }
    response
}

/// Soft rose stop/cancel action inspired by `workbench-light.svg`.
/// Keeps exact `CONTROL_HEIGHT` and paints a crisp leading square stop glyph.
pub(crate) fn soft_danger_action(
    ui: &mut egui::Ui,
    label: impl Into<String>,
    enabled: bool,
    stop_glyph: bool,
) -> egui::Response {
    let ink = Color32::from_rgb(208, 42, 58);
    let text_color = if enabled {
        ink
    } else {
        super::with_alpha(ink, 140)
    };
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &label.into(),
        if stop_glyph { 12.5 } else { 0.0 },
        egui::TextFormat::simple(
            egui::FontId::proportional(super::CONTROL_TEXT_SIZE),
            text_color,
        ),
    );
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            let border_rest = Color32::from_rgb(244, 184, 190);
            let fill_hover = Color32::from_rgb(253, 224, 227);
            let fill_active = Color32::from_rgb(250, 205, 210);
            widgets.inactive.weak_bg_fill = super::ERROR_SURFACE;
            widgets.inactive.bg_fill = super::ERROR_SURFACE;
            widgets.inactive.bg_stroke = Stroke::new(1.0_f32, border_rest);
            widgets.hovered.weak_bg_fill = fill_hover;
            widgets.hovered.bg_fill = fill_hover;
            widgets.hovered.bg_stroke = Stroke::new(1.0_f32, super::ERROR);
            widgets.active.weak_bg_fill = fill_active;
            widgets.active.bg_fill = fill_active;
            widgets.active.bg_stroke = Stroke::new(1.0_f32, super::ERROR);
            ui.add_enabled(enabled, Size::Regular.button(job))
        })
        .inner;
    if stop_glyph {
        let glyph_center = response.rect.left_center()
            + egui::vec2(ui.spacing().button_padding.x + 3.25, 0.0);
        let glyph_rect = egui::Rect::from_center_size(glyph_center, egui::vec2(6.5, 6.5));
        ui.painter().rect_filled(glyph_rect, 1.5, text_color);
    }
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}

pub(crate) fn header_action(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let inactive = &mut ui.visuals_mut().widgets.inactive;
            inactive.weak_bg_fill = Color32::TRANSPARENT;
            inactive.bg_stroke = Stroke::NONE;
            ui.add(Size::Regular.button(label).selected(selected))
        })
        .inner;
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}

/// Independent mode toggles in Inspector and diagnostic tools.
pub(crate) fn segmented_tab(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            if selected {
                widgets.inactive.weak_bg_fill = SELECTION;
                widgets.inactive.bg_stroke = Stroke::new(1.0_f32, super::with_alpha(ACCENT, 96));
                widgets.hovered.weak_bg_fill = SELECTION;
                widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
                widgets.active.weak_bg_fill = SELECTION;
                widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_STRONG);
            } else {
                widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
                widgets.inactive.bg_stroke = Stroke::NONE;
                widgets.hovered.weak_bg_fill = ROLL_OVER;
                widgets.hovered.bg_stroke = Stroke::NONE;
                widgets.active.weak_bg_fill = SELECTION;
                widgets.active.bg_stroke = Stroke::NONE;
            }
            let text = egui::RichText::new(label)
                .size(CAPTION_TEXT_SIZE)
                .color(if selected { ACCENT_STRONG } else { MUTED });
            let text = if selected { text.strong() } else { text };
            ui.add(Size::for_row(ui).button(text))
        })
        .inner;
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}

/// Shared selectable pill with an optional leading indicator dot (protocol chips,
/// live-follow toggle, and filter-scope toggles).
pub(crate) fn toggle_pill(
    ui: &mut egui::Ui,
    label: &str,
    selected: bool,
    dot: Option<Color32>,
    min_width: Option<f32>,
) -> egui::Response {
    let size = Size::for_row(ui);
    let ink = if selected { ACCENT_STRONG } else { MUTED };
    let mut job = egui::text::LayoutJob::default();
    job.append(
        label,
        if dot.is_some() { 12.0 } else { 0.0 },
        egui::TextFormat::simple(egui::FontId::proportional(CAPTION_TEXT_SIZE), ink),
    );
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            if selected {
                widgets.inactive.weak_bg_fill = SELECTION;
                widgets.inactive.bg_fill = SELECTION;
                widgets.inactive.bg_stroke = Stroke::new(1.0_f32, super::with_alpha(ACCENT, 96));
                widgets.hovered.weak_bg_fill = super::with_alpha(ACCENT, 34);
                widgets.hovered.bg_fill = super::with_alpha(ACCENT, 34);
                widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
                widgets.active.weak_bg_fill = super::with_alpha(ACCENT, 48);
                widgets.active.bg_fill = super::with_alpha(ACCENT, 48);
                widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_STRONG);
            } else {
                widgets.inactive.weak_bg_fill = super::CARD_BG;
                widgets.inactive.bg_fill = super::CARD_BG;
                widgets.inactive.bg_stroke = Stroke::new(1.0_f32, HAIRLINE);
                widgets.hovered.weak_bg_fill = super::ROLL_OVER;
                widgets.hovered.bg_fill = super::ROLL_OVER;
                widgets.hovered.bg_stroke = Stroke::new(1.0_f32, super::with_alpha(ACCENT, 120));
                widgets.active.weak_bg_fill = super::SELECTION;
                widgets.active.bg_fill = super::SELECTION;
                widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
            }
            let button = size.button(job).corner_radius(super::metrics::RADIUS);
            if let Some(width) = min_width {
                ui.add_sized([width, size.height()], button)
            } else {
                ui.add(button)
            }
        })
        .inner
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if let Some(color) = dot {
        let dot_pos =
            response.rect.left_center() + egui::vec2(ui.spacing().button_padding.x + 4.0, 0.0);
        ui.painter().circle_filled(dot_pos, 3.2, color);
    }
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}
