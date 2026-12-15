//! A filter tag keeps its remove target even if its value needs eliding.
use super::{
    controls, focus, line, metrics::Size, with_alpha, ACCENT, ACCENT_STRONG, CANVAS,
    CAPTION_TEXT_SIZE, COMPACT_HEIGHT, ERROR, ERROR_SURFACE, SELECTION,
};
use eframe::egui::{self, FontId, Stroke};

pub(crate) fn filter_chip_width(ui: &egui::Ui, label: &str) -> f32 {
    ui.fonts(|fonts| {
        fonts
            .layout_no_wrap(
                format!("{label}  ×"),
                FontId::proportional(CAPTION_TEXT_SIZE),
                ACCENT_STRONG,
            )
            .size()
            .x
            .ceil()
    }) + 2. * Size::Compact.padding().x
        + super::DENSE_GAP
}

/// Compact removable active-filter chip (`label ×`) with soft Apple blue styling
/// for inclusion rules (`excluded == false`) and soft crimson tint for exclusion
/// (`!=`) rules (`excluded == true`).
pub(crate) fn filter_chip_styled(
    ui: &mut egui::Ui,
    label: &str,
    tooltip: &str,
    excluded: bool,
) -> egui::Response {
    let (chip_fill, chip_hover, chip_border, active_border, text_color) = if excluded {
        (
            ERROR_SURFACE,
            CANVAS.lerp_to_gamma(ERROR, 0.14),
            with_alpha(ERROR, 64),
            ERROR,
            ERROR,
        )
    } else {
        (
            SELECTION,
            CANVAS.lerp_to_gamma(ACCENT, 0.16),
            with_alpha(ACCENT, 48),
            ACCENT,
            ACCENT_STRONG,
        )
    };
    let needed_w = filter_chip_width(ui, label);
    let row_max = ui.max_rect().width().max(48.0);
    let chip_w = needed_w.min(row_max);
    let shortened = needed_w > chip_w;
    let chip_text = if shortened {
        String::new()
    } else {
        format!("{label}  ×")
    };
    if ui.layout().main_wrap()
        && ui.cursor().left() > ui.max_rect().left() + 1.0
        && ui.available_size_before_wrap().x < chip_w
    {
        ui.end_row();
    }
    let response = ui
        .scope(|ui| {
            controls::compact_row(ui);
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = chip_fill;
            widgets.inactive.bg_stroke = Stroke::new(1.0_f32, chip_border);
            widgets.hovered.weak_bg_fill = chip_hover;
            widgets.hovered.bg_stroke = Stroke::new(1.0_f32, active_border);
            widgets.active.weak_bg_fill = chip_fill;
            widgets.active.bg_stroke = Stroke::new(1.0_f32, active_border);
            ui.add_sized(
                [chip_w, COMPACT_HEIGHT],
                Size::Compact
                    .button(
                        egui::RichText::new(chip_text)
                            .size(CAPTION_TEXT_SIZE)
                            .color(text_color),
                    )
                    .wrap_mode(egui::TextWrapMode::Truncate)
                    .corner_radius(8),
            )
        })
        .inner
        .on_hover_text(tooltip);
    if shortened {
        // Elide the value, not its remove affordance. The full value stays
        // available to assistive technology and the hover card.
        response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
        let inner = response.rect.shrink2(egui::vec2(7.0, 0.0));
        let (value, close) = inner.split_left_right_at_x(inner.right() - 16.0);
        let font = FontId::proportional(CAPTION_TEXT_SIZE);
        line(
            ui.painter(),
            value,
            label,
            font.clone(),
            text_color,
            egui::Align::Min,
        );
        line(
            ui.painter(),
            close,
            "×",
            font,
            text_color,
            egui::Align::Max,
        );
    }
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}

/// Compact removable active-filter chip (`label ×`) with soft accent styling.
pub(crate) fn filter_chip(ui: &mut egui::Ui, label: &str, tooltip: &str) -> egui::Response {
    filter_chip_styled(ui, label, tooltip, false)
}
