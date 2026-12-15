//! Consistent spacing for floating surfaces. A confirmation stays modal;
//! an editor or a library stays a normal movable egui window.
use super::{controls, metrics, INK};
use eframe::egui::{self, Context, Id, RichText, Ui};

pub(crate) const CARD_RADIUS: f32 = 12.0;
const OUTSET: i8 = 16;
const TITLE_SIZE: f32 = 18.;
const LABEL_WIDTH: f32 = 152.;

/// Whisper-light Apple elevation shadow shared by desktop floating cards.
pub(crate) fn card_shadow() -> egui::Shadow {
    egui::Shadow {
        offset: [0, 1],
        blur: 6,
        spread: 0,
        color: egui::Color32::from_black_alpha(12),
    }
}

/// Elevated pure-white 12pt card surface with tight 10×6 inner margin so data
/// panes keep maximum usable canvas area.
pub(crate) fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(super::CANVAS)
        .stroke(egui::Stroke::new(1.0_f32, super::HAIRLINE))
        .corner_radius(CARD_RADIUS)
        .shadow(card_shadow())
        .inner_margin(egui::Margin::symmetric(10, 6))
}

/// Soft cool-neutral Apple canvas gutter hosting floating desktop cards.
pub(crate) fn canvas_panel_frame(top_pad: i8, bottom_pad: i8) -> egui::Frame {
    egui::Frame::new()
        .fill(super::PAPER)
        .stroke(egui::Stroke::NONE)
        .inner_margin(egui::Margin {
            left: 8,
            right: 8,
            top: top_pad,
            bottom: bottom_pad,
        })
}

pub(crate) fn panel_frame(ctx: &Context) -> egui::Frame {
    egui::Frame::window(&ctx.style())
        .fill(super::PAPER)
        .stroke(egui::Stroke::new(1.0_f32, super::HAIRLINE))
        .corner_radius(14.0)
        .shadow(egui::Shadow {
            offset: [0, 10],
            blur: 28,
            spread: 0,
            color: egui::Color32::from_black_alpha(32),
        })
        .inner_margin(egui::Margin::symmetric(OUTSET, metrics::INSET))
}

/// Apple System Settings-style grouped white card floating inside sheets and
/// secondary views. Reused by Settings, Remote, Storage, Diagnostics, and Welcome.
pub(crate) fn grouped_card<R>(
    ui: &mut Ui,
    title: Option<&str>,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    if let Some(title) = title.filter(|s| !s.is_empty()) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(
                RichText::new(title)
                    .size(metrics::CAPTION_TEXT_SIZE)
                    .color(super::MUTED)
                    .strong(),
            );
        });
        ui.add_space(2.0);
    }
    egui::Frame::new()
        .fill(super::CANVAS)
        .stroke(egui::Stroke::new(1.0_f32, super::HAIRLINE))
        .corner_radius(10.0)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width().max(1.0));
            add_contents(ui)
        })
        .inner
}

pub(crate) fn window(ctx: &Context, title: &str) -> egui::Window<'static> {
    egui::Window::new(RichText::new(title).size(16.0).color(INK).strong())
        .frame(panel_frame(ctx))
        .collapsible(false)
}

pub(crate) fn modal(ctx: &Context, id: &'static str) -> egui::Modal {
    egui::Modal::new(Id::new(id)).frame(panel_frame(ctx))
}

pub(crate) fn dialog_header(ui: &mut Ui, width: f32, title: &str) {
    let room = ui.ctx().screen_rect().width() - f32::from(OUTSET) * 3.;
    ui.set_width(width.min(room.max(1.)));
    ui.label(RichText::new(title).size(TITLE_SIZE).color(INK).strong());
    ui.add_space(metrics::DENSE_GAP);
}

/// Use one row for all actions and wrap complete actions on small windows.
/// Callers own button order, focus and validation (including Escape).
pub(crate) fn actions<R>(ui: &mut Ui, render: impl FnOnce(&mut Ui) -> R) -> R {
    ui.add_space(metrics::CONTROL_GAP);
    ui.horizontal_wrapped(|ui| {
        controls::control_row(ui);
        render(ui)
    })
    .inner
}

pub(crate) fn setting_row(ui: &mut Ui, name: &str, controls: impl FnOnce(&mut Ui)) {
    let available = ui.available_width();
    if available < 350. {
        ui.label(name);
        controls(ui);
        return;
    }
    let label_w = if available >= 380.0 {
        168.0
    } else {
        LABEL_WIDTH
    };
    let font_id = egui::TextStyle::Body.resolve(ui.style());
    let text_h = ui
        .fonts(|f| {
            f.layout(name.to_owned(), font_id, egui::Color32::WHITE, label_w)
                .size()
                .y
        })
        .ceil();
    let row_h = (text_h + 4.0).max(metrics::CONTROL_HEIGHT);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(label_w, row_h),
            egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
            |ui| {
                ui.set_width(label_w);
                ui.set_min_height(row_h);
                ui.add(egui::Label::new(name).wrap());
            },
        );
        // Long labels must not widen the form or push the scroll bar offscreen.
        ui.vertical(|ui| {
            ui.set_max_width(ui.available_width());
            controls(ui);
        });
    });
}

/// Top inset of the floating status pill inside a scrollable pane.
pub(crate) const FLOATING_PILL_TOP_INSET: f32 = 8.0;
/// Outer height of the floating status pill inside a scrollable pane.
pub(crate) const FLOATING_PILL_HEIGHT: f32 = metrics::COMPACT_HEIGHT + 12.0;

/// Zero-layout-shift floating status pill anchored near the top-center of a
/// scrollable viewport (e.g. "已脱离最新 · 距最新 +N 条  [回到最新]").
/// Uses `ui.new_child` painted after the list so it renders crisply on Frame 1
/// with zero hidden egui sizing-pass delay.
pub(crate) fn floating_pill(
    ui: &mut Ui,
    id: impl std::hash::Hash,
    pane_rect: egui::Rect,
    message: &str,
    action_label: &str,
) -> bool {
    if pane_rect.width() < 120.0 || pane_rect.height() < 40.0 {
        return false;
    }
    let mut clicked = false;
    let (est_width, msg_w, btn_w) = ui.ctx().fonts(|fonts| {
        let msg_w = fonts
            .layout_no_wrap(
                message.to_owned(),
                egui::FontId::proportional(metrics::CAPTION_TEXT_SIZE),
                super::ACCENT_STRONG,
            )
            .size()
            .x;
        let btn_w = fonts
            .layout_no_wrap(
                action_label.to_owned(),
                egui::FontId::proportional(metrics::CAPTION_TEXT_SIZE),
                INK,
            )
            .size()
            .x
            + metrics::Size::Compact.padding().x * 2.0
            + 4.0;
        // 24pt frame horizontal margin + 4pt explicit gap + ~12pt horizontal spacing.
        let total = (msg_w + btn_w + 44.0).min((pane_rect.width() - 16.0).max(80.0));
        (total, msg_w, btn_w)
    });
    let pill_rect = egui::Rect::from_min_size(
        egui::pos2(
            (pane_rect.center().x - est_width * 0.5).max(pane_rect.left() + 8.0),
            pane_rect.top() + FLOATING_PILL_TOP_INSET,
        ),
        egui::vec2(est_width, FLOATING_PILL_HEIGHT),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(pill_rect)
            .layout(egui::Layout::left_to_right(egui::Align::Center)),
    );
    child.set_clip_rect(pane_rect);
    egui::Frame::new()
        .fill(super::BANNER_BG)
        .stroke(egui::Stroke::new(1.0_f32, super::BANNER_BORDER))
        .corner_radius(14.0)
        .shadow(egui::Shadow {
            offset: [0, 2],
            blur: 8,
            spread: 0,
            color: egui::Color32::from_black_alpha(20),
        })
        .inner_margin(egui::Margin::symmetric(12, 4))
        .show(&mut child, |ui| {
            controls::compact_row(ui);
            ui.horizontal(|ui| {
                let spacing = ui.spacing().item_spacing.x;
                let msg_budget = (ui.available_width() - btn_w - 4.0 - spacing * 2.0).max(0.0);
                if msg_budget >= 16.0 {
                    let label_w = (msg_w.ceil() + 1.0).min(msg_budget);
                    let label_resp = ui.add_sized(
                        [label_w, metrics::COMPACT_HEIGHT],
                        egui::Label::new(
                            RichText::new(message)
                                .size(metrics::CAPTION_TEXT_SIZE)
                                .color(super::ACCENT_STRONG),
                        )
                        .truncate(),
                    );
                    // Shield pointer clicks on the pill label from passing through to rows underneath
                    // without intercepting the action button beside it.
                    let _ = ui.interact(
                        label_resp.rect.expand2(egui::vec2(8.0, 4.0)),
                        ui.id().with("floating-pill-shield"),
                        egui::Sense::click(),
                    );
                    ui.add_space(4.0);
                }
                if ui
                    .add(
                        controls::compact_button(action_label)
                            .wrap_mode(egui::TextWrapMode::Extend),
                    )
                    .clicked()
                {
                    clicked = true;
                }
            });
        });
    clicked
}

/// Shared empty-state surface so resident and paged panels render consistently.
pub(crate) fn empty_state(ui: &mut Ui, title: &str, detail: Option<&str>) {
    ui.vertical_centered(|ui| {
        ui.add_space(28.0);
        ui.label(RichText::new(title).size(13.5).color(INK).strong());
        if let Some(hint) = detail.filter(|s| !s.is_empty()) {
            ui.add_space(4.0);
            ui.add(
                egui::Label::new(
                    RichText::new(hint)
                        .size(metrics::CAPTION_TEXT_SIZE)
                        .color(super::MUTED),
                )
                .wrap(),
            );
        }
        ui.add_space(20.0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floating_pill_keeps_action_button_inside_narrow_pane() {
        let ctx = egui::Context::default();
        let pane = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(160.0, 200.0));
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(pane),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new())
                    .show(ctx, |ui| {
                        let _ = floating_pill(
                            ui,
                            "narrow-pill",
                            pane,
                            "已脱离最新 · 距最新 +999,999 条报文",
                            "回到最新",
                        );
                    });
            },
        );
        let btn_bounds = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "回到最新" => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()))
                }
                _ => None,
            })
            .expect("action button must render in narrow pane");
        assert!(
            pane.contains_rect(btn_bounds),
            "action button {btn_bounds:?} overflowed narrow pane {pane:?}"
        );
    }

    #[test]
    fn setting_row_expands_for_wrapped_labels_without_bleeding_into_dividers() {
        let ctx = egui::Context::default();
        let pane = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(480.0, 260.0));
        let mut upper_divider_y = 0.0_f32;
        let mut lower_divider_y = 0.0_f32;
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(pane),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    setting_row(ui, "Language", |ui| {
                        let _ = ui.button("English");
                    });
                    let (top_div, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 1.0),
                        egui::Sense::hover(),
                    );
                    upper_divider_y = top_div.center().y;
                    setting_row(
                        ui,
                        "Close While Capturing Long Wrapped Preference Label",
                        |ui| {
                            let _ = ui.button("Keep Capturing");
                        },
                    );
                    let (bot_div, _) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 1.0),
                        egui::Sense::hover(),
                    );
                    lower_divider_y = bot_div.center().y;
                });
            },
        );
        let wrapped_bounds = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t)
                    if t.galley
                        .text()
                        .starts_with("Close While Capturing Long Wrapped") =>
                {
                    assert!(
                        t.galley.rows.len() >= 2,
                        "long label must wrap onto multiple lines"
                    );
                    Some(t.galley.rect.translate(t.pos.to_vec2()))
                }
                _ => None,
            })
            .expect("wrapped setting_row label rendered");
        assert!(
            wrapped_bounds.top() >= upper_divider_y,
            "wrapped label top {} bled above upper divider {}",
            wrapped_bounds.top(),
            upper_divider_y
        );
        assert!(
            wrapped_bounds.bottom() <= lower_divider_y,
            "wrapped label bottom {} bled below lower divider {}",
            wrapped_bounds.bottom(),
            lower_divider_y
        );
    }
}
