//! Editing a profile and listening on that host are independent states.
//! The dot denotes the active host. The border identifies the draft.
use super::theme;
use crate::remote::config::RemoteConfigStore;
use eframe::egui::{self, Stroke, Ui};

const PILL_RADIUS: f32 = 8.0;

pub(super) fn show(
    ui: &mut Ui,
    store: &RemoteConfigStore,
    editing: &str,
) -> (Option<String>, bool) {
    let mut select = None;
    let mut add = false;
    ui.horizontal_wrapped(|ui| {
        theme::control_row(ui);
        ui.spacing_mut().item_spacing = egui::vec2(theme::CONTROL_GAP, theme::DENSE_GAP);
        for profile in &store.profiles {
            let active = profile.id == store.active_id;
            let edited = profile.id == editing;
            let hint = if profile.config.host.is_empty() {
                crate::i18n::tr(ui.ctx(), "SSH host not configured yet", "尚未填写 SSH 主机")
            } else {
                profile.config.host.as_str()
            };
            let active_badge = if active {
                crate::i18n::tr(ui.ctx(), " · Active Host", " · 当前主机")
            } else {
                ""
            };
            let response = profile_button(ui, &profile.tag, edited, active)
                .on_hover_text(format!("{}{active_badge}\n{hint}", profile.tag));
            if response.clicked() {
                select = Some(profile.id.clone());
            }
        }
        add = add_host_pill(ui)
            .on_hover_text(crate::i18n::tr(
                ui.ctx(),
                "Add another SSH host",
                "添加另一个 SSH 主机",
            ))
            .clicked();
    });
    (select, add)
}

fn profile_button(ui: &mut Ui, label: &str, edited: bool, active: bool) -> egui::Response {
    const MARKER_SLOT: f32 = 13.0;
    let color = if active || edited {
        theme::ACCENT_STRONG
    } else {
        theme::INK
    };
    let mut job = egui::text::LayoutJob::default();
    job.append(
        label,
        if active { MARKER_SLOT } else { 0.0 },
        egui::TextFormat::simple(egui::FontId::proportional(theme::CONTROL_TEXT_SIZE), color),
    );
    job.wrap.max_width =
        (ui.max_rect().width() - ui.spacing().button_padding.x * 2.0).clamp(48.0, 196.0);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let text = ui.painter().layout_job(job);
    let fill = if active {
        theme::SELECTION
    } else {
        theme::CANVAS
    };
    let stroke = if active || edited {
        Stroke::new(
            if edited { 1.25_f32 } else { 1.0_f32 },
            if edited {
                theme::ACCENT
            } else {
                theme::with_alpha(theme::ACCENT, 140)
            },
        )
    } else {
        Stroke::new(1.0_f32, theme::HAIRLINE)
    };
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = fill;
            widgets.inactive.bg_fill = fill;
            widgets.inactive.bg_stroke = stroke;
            widgets.hovered.weak_bg_fill = if active {
                theme::with_alpha(theme::ACCENT, 34)
            } else {
                theme::ROLL_OVER
            };
            widgets.hovered.bg_stroke = Stroke::new(1.25_f32, theme::ACCENT);
            widgets.active.weak_bg_fill = theme::SELECTION;
            widgets.active.bg_stroke = Stroke::new(1.25_f32, theme::ACCENT_STRONG);
            ui.add(theme::control_button(text).corner_radius(PILL_RADIUS))
        })
        .inner
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if active {
        let center =
            response.rect.left_center() + egui::vec2(ui.spacing().button_padding.x + 3.0, 0.0);
        ui.painter().circle_filled(center, 3.0, theme::ACCENT);
    }
    if response.has_focus() {
        theme::focus(ui.painter(), response.rect);
    }
    response
}

fn add_host_pill(ui: &mut Ui) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = theme::CANVAS;
            widgets.inactive.bg_fill = theme::CANVAS;
            widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
            widgets.hovered.weak_bg_fill = theme::SELECTION;
            widgets.hovered.bg_stroke =
                Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 140));
            widgets.active.weak_bg_fill = theme::with_alpha(theme::ACCENT, 36);
            widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
            ui.add(
                theme::control_button(
                    egui::RichText::new(crate::i18n::tr(ui.ctx(), "+ New", "+ 新建"))
                        .size(theme::CONTROL_TEXT_SIZE)
                        .color(theme::ACCENT),
                )
                .corner_radius(PILL_RADIUS),
            )
        })
        .inner
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.has_focus() {
        theme::focus(ui.painter(), response.rect);
    }
    response
}
