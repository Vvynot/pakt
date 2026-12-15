//! Shared geometry for workbench toolbars. Each row has one height, one
//! baseline and two independently clipped slots. Measurement stays out of
//! the analyzer so a new action cannot push neighbouring controls offscreen.
use crate::theme;
use crate::theme::metrics::Size;
use eframe::egui::{
    self, Align, Color32, FontId, Layout, Rect, Response, RichText, Stroke, Ui, UiBuilder,
};

pub(super) use crate::theme::{COMPACT_HEIGHT as INNER, CONTROL_GAP as GAP, DENSE_GAP as TIGHT};
const FONT: f32 = theme::CAPTION_TEXT_SIZE;

pub(super) fn text_width(ui: &Ui, text: &str) -> f32 {
    Size::Compact.text_width(ui, text)
}

pub(super) fn action_width(ui: &Ui, text: &str) -> f32 {
    Size::Compact.button_width(ui, text)
}

/// A measured, single-line slot for live statistics. Width belongs to the
/// slot, not the current number of digits. Retain a real label for access
/// and inspection instead of painting text or padding strings with spaces.
pub(super) fn caption_slot(ui: &mut Ui, width: f32, text: &str, right: bool) -> Response {
    let width = width.clamp(0., ui.available_width().max(0.));
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, INNER), egui::Sense::hover());
    let layout = if right {
        Layout::right_to_left(Align::Center)
    } else {
        Layout::left_to_right(Align::Center)
    };
    // This is a visual correction inside the original slot, never an
    // adjustment to the hit area or to the neighbouring action's position.
    let sample = if text.ends_with('%') { "88.8%" } else { text };
    let reference = if crate::i18n::is_en(ui.ctx()) {
        "Cancel"
    } else {
        "取消"
    };
    let dy = Size::Compact.caption_shift(ui, sample, reference);
    let mut slot = ui.new_child(
        UiBuilder::new()
            .max_rect(rect.translate(egui::vec2(0., dy)))
            .layout(layout),
    );
    slot.set_clip_rect(rect.intersect(ui.clip_rect()));
    slot.add(egui::Label::new(RichText::new(text).size(FONT).color(theme::MUTED)).truncate())
}

/// Reserve a row before drawing either slot. In particular a ScrollArea
/// must not inherit all the height remaining in the surrounding panel.
pub(super) struct CompactBar {
    pub leading: Ui,
    pub trailing: Ui,
}

impl CompactBar {
    pub fn new(ui: &mut Ui, id: impl std::hash::Hash, end_width: f32) -> Self {
        Self::sized(ui, id, end_width, Size::Regular)
    }

    pub fn sized(ui: &mut Ui, id: impl std::hash::Hash, end_width: f32, size: Size) -> Self {
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width().max(0.), size.height()),
            egui::Sense::hover(),
        );
        let split = (rect.right() - end_width.max(0.)).max(rect.left());
        let clip = ui.clip_rect();
        let key = ui.make_persistent_id(id);
        let mut slot = |name: &str, region: Rect| {
            let mut child = ui.new_child(
                UiBuilder::new()
                    .id_salt(key.with(name))
                    .max_rect(region)
                    .layout(Layout::left_to_right(Align::Center)),
            );
            child.set_clip_rect(clip.intersect(region));
            theme::controls::compact_row(&mut child);
            child.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            child
        };
        let gap = if end_width > 0. { GAP } else { 0. };
        let leading = slot(
            "leading",
            Rect::from_min_max(
                rect.min,
                egui::pos2((split - gap).max(rect.left()), rect.bottom()),
            ),
        );
        let trailing = slot(
            "trailing",
            Rect::from_min_max(egui::pos2(split, rect.top()), rect.max),
        );
        #[cfg(feature = "qa-resident")]
        inspect_row(ui, rect, &leading, &trailing);
        Self { leading, trailing }
    }
}

/// Diagnostics for native screenshot tests. This overlay does not take
/// space, receive input, or exist in the production build.
#[cfg(feature = "qa-resident")]
pub(super) fn set_guides(ctx: &egui::Context, enabled: bool) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("workbench-guides"), enabled));
}

#[cfg(feature = "qa-resident")]
fn inspect_row(ui: &Ui, row: Rect, left: &Ui, right: &Ui) {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let enabled = ui
        .ctx()
        .data(|d| d.get_temp::<bool>(egui::Id::new("workbench-guides")));
    if !enabled.unwrap_or_else(|| {
        *ENABLED.get_or_init(|| std::env::var_os("PA_DEBUG_LAYOUT").is_some_and(|v| v == "1"))
    }) {
        return;
    }
    let painter = ui.ctx().debug_painter().with_clip_rect(ui.clip_rect());
    for (slot, color) in [
        (left, Color32::from_rgb(0, 142, 119)),
        (right, Color32::from_rgb(159, 65, 159)),
    ] {
        let rect = slot.max_rect();
        if rect.width() > 0.5 {
            painter.rect_stroke(
                rect,
                0,
                Stroke::new(0.75_f32, color),
                egui::StrokeKind::Inside,
            );
        }
    }
    painter.line_segment(
        [row.left_center(), row.right_center()],
        Stroke::new(0.65_f32, Color32::from_rgba_unmultiplied(76, 81, 148, 130)),
    );
}

pub(super) fn action(ui: &mut Ui, label: &str, enabled: bool) -> Response {
    let width = action_width(ui, label);
    ui.scope(|ui| {
        let style = &mut ui.visuals_mut().widgets;
        style.inactive.weak_bg_fill = Color32::TRANSPARENT;
        style.inactive.bg_stroke = Stroke::NONE;
        style.hovered.weak_bg_fill = theme::SELECTION;
        style.hovered.bg_stroke = Stroke::NONE;
        ui.add_enabled(
            enabled,
            theme::compact_button(RichText::new(label).size(FONT).color(theme::ACCENT_STRONG))
                .min_size(egui::vec2(width, INNER)),
        )
    })
    .inner
}

/// Native macOS-style rounded segmented tab control with variable snug cell
/// widths inside a single recessed `PANEL` track. Returns `Some(value)` when
/// an item is clicked.
pub(super) fn segmented_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    current: T,
    items: &[(T, &str)],
    compact: bool,
) -> Option<T> {
    if items.is_empty() {
        return None;
    }
    let size = if compact {
        Size::Compact
    } else {
        Size::Regular
    };
    let row_h = size.height();
    let font_size = size.font_size();
    let pad_x = if compact { 9.0 } else { 12.0 };
    let min_cell = if compact { 40.0 } else { 48.0 };
    let track_inset = 2.0_f32;
    let track_radius = if compact { 7.5 } else { 8.5 };
    let pill_radius = if compact { 5.5 } else { 6.5 };

    let mut widths: Vec<f32> = items
        .iter()
        .map(|(_, label)| (size.text_width(ui, label) + pad_x * 2.0).max(min_cell))
        .collect();
    let content_w: f32 = widths.iter().sum();
    let available = ui.available_width().max(row_h);
    let desired_total = content_w + track_inset * 2.0;
    let total_w = if desired_total > available && content_w > 0.0 {
        let scale = ((available - track_inset * 2.0).max(1.0)) / content_w;
        for w in &mut widths {
            *w *= scale;
        }
        available
    } else {
        desired_total
    };

    let (track_rect, track_resp) =
        ui.allocate_exact_size(egui::vec2(total_w, row_h), egui::Sense::hover());
    let painter = ui.painter();
    theme::controls::paint_segment_track(painter, track_rect, track_radius);

    let mut cells = Vec::with_capacity(items.len());
    let mut cursor_x = track_rect.left() + track_inset;
    for (index, (&(value, label), &cell_w)) in items.iter().zip(&widths).enumerate() {
        let right_x = if index + 1 == items.len() {
            (track_rect.right() - track_inset).max(cursor_x)
        } else {
            cursor_x + cell_w
        };
        let slot = Rect::from_min_max(
            egui::pos2(cursor_x, track_rect.top()),
            egui::pos2(right_x, track_rect.bottom()),
        );
        cursor_x = right_x;
        let selected = value == current;
        let response = ui
            .interact(slot, track_resp.id.with(index), egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::SelectableLabel,
                ui.is_enabled(),
                selected,
                label,
            )
        });
        cells.push((slot, response, value, label, selected));
    }

    let mut clicked = None;
    for i in 0..cells.len() {
        let (slot, ref response, value, label, selected) = cells[i];
        let pill = Rect::from_min_max(
            egui::pos2(slot.left(), track_rect.top() + track_inset),
            egui::pos2(slot.right(), track_rect.bottom() - track_inset),
        );
        if i > 0 {
            let (_, ref prev_resp, _, _, prev_selected) = cells[i - 1];
            if !selected && !response.hovered() && !prev_selected && !prev_resp.hovered() {
                painter.vline(
                    slot.left(),
                    (pill.top() + 3.0)..=(pill.bottom() - 3.0),
                    Stroke::new(1.0_f32, Color32::from_black_alpha(18)),
                );
            }
        }
        if selected {
            theme::controls::paint_segment_thumb(painter, pill, pill_radius);
        } else if response.hovered() {
            theme::controls::paint_segment_hover(painter, pill, pill_radius);
        }
        if response.has_focus() {
            theme::focus(painter, pill);
        }
        let text_color = if selected || response.hovered() {
            theme::INK
        } else {
            theme::MUTED
        };
        theme::line(
            painter,
            pill.shrink2(egui::vec2(3.0, 0.0)),
            label,
            FontId::proportional(font_size),
            text_color,
            Align::Center,
        );
        if response.clicked() {
            clicked = Some(value);
        }
    }
    clicked
}

/// Number of whole controls which fit the row. Keep room for overflow only
/// when necessary. Stop measuring as soon as the row itself is full.
pub(super) fn visible_prefix(
    width: f32,
    sizes: impl IntoIterator<Item = f32>,
    gap: f32,
    overflow: f32,
) -> usize {
    let mut used = 0.;
    let mut all = 0;
    let mut with_menu = 0;
    for size in sizes {
        used += size + if all == 0 { 0. } else { gap };
        if used > width {
            return with_menu;
        }
        all += 1;
        if used + gap + overflow <= width {
            with_menu = all;
        }
    }
    all
}

/// Shared by full-width packet searches and the compact endpoint filters.
/// Keep the clear affordance's slot stable as the first character is typed.
pub(super) fn search_edit(
    ui: &mut Ui,
    id: egui::Id,
    text: &mut String,
    hint: &str,
    font_size: f32,
) -> Response {
    let ime_active = crate::theme::ime_composition_active(ui.ctx(), id);
    let escape = !ime_active
        && ui.memory(|m| m.had_focus_last_frame(id))
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    let clear = !text.is_empty();
    let width = (ui.available_width() - INNER - TIGHT).max(1.);
    let mut response = ui.add_sized(
        [width, INNER],
        crate::theme::metrics::Size::Compact
            .field(text)
            .id(id)
            .font(FontId::proportional(font_size))
            .hint_text(hint),
    );
    if ime_active && response.lost_focus() {
        response.request_focus();
    }
    let clicked = clear
        && theme::controls::dismiss(
            ui,
            crate::i18n::tr(ui.ctx(), "Clear search", "清除查找内容"),
        )
        .clicked();
    if clicked || escape {
        if !text.is_empty() {
            text.clear();
            response.mark_changed();
            response.request_focus();
        } else {
            response.surrender_focus();
        }
    }
    response
}

/// Fit a prefix without clipping a close mark. Measure only the chips that
/// may be visible; the list itself can include hundreds of addresses.
pub(super) fn tag_strip<T>(
    ui: &mut Ui,
    chips: &[T],
    text: impl Fn(&T) -> &str,
    mut draw: impl FnMut(&mut Ui, &T) -> bool,
) {
    if chips.is_empty() {
        return;
    }
    let gap = 6.;
    ui.spacing_mut().item_spacing.x = gap;
    let shown = visible_prefix(
        ui.available_width(),
        chips
            .iter()
            .map(|chip| theme::filter_chip_width(ui, text(chip))),
        gap,
        theme::Disclosure::new(&format!("+{}", chips.len()), Size::Compact).width(ui),
    );
    for chip in &chips[..shown] {
        draw(ui, chip);
    }
    if shown == chips.len() {
        return;
    }
    let label = format!("+{}", chips.len() - shown);
    let id = ui.make_persistent_id("hidden-filter-tags");
    let expanded = ui.memory(|m| m.is_popup_open(id));
    let trigger = theme::Disclosure::new(&label, Size::Compact)
        .quiet()
        .show(ui, expanded)
        .on_hover_text(crate::i18n::tr(
            ui.ctx(),
            "View remaining filters",
            "查看其余筛选条件",
        ));
    if trigger.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    let screen = ui.ctx().screen_rect();
    let below = screen.bottom() - trigger.rect.bottom();
    let above = trigger.rect.top() - screen.top();
    let side = if below >= above {
        egui::AboveOrBelow::Below
    } else {
        egui::AboveOrBelow::Above
    };
    let closed_by_escape = egui::popup::popup_above_or_below_widget(
        ui,
        id,
        &trigger,
        side,
        egui::popup::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            let escape =
                ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
            ui.set_width((screen.width() - 40.).clamp(150., 356.));
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(id)
                    .max_height((above.max(below) - 40.).clamp(40., 280.))
                    .show_rows(
                        ui,
                        theme::COMPACT_HEIGHT,
                        chips.len() - shown,
                        |ui, range| {
                            for i in range {
                                if draw(ui, &chips[shown + i]) {
                                    ui.memory_mut(|m| m.close_popup());
                                }
                            }
                        },
                    );
            });
            escape
        },
    )
    .unwrap_or(false);
    if closed_by_escape {
        ui.memory_mut(|m| m.close_popup());
        trigger.request_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overflow_never_trims_a_control_or_reserves_a_phantom_menu() {
        let widths = [40., 50., 70.];
        assert_eq!(visible_prefix(169., widths, 5., 48.), 2);
        assert_eq!(visible_prefix(170., widths, 5., 48.), 3);
        assert_eq!(visible_prefix(147., widths, 5., 48.), 1);
        assert_eq!(visible_prefix(92.5, widths, 5., 48.), 0);
        assert_eq!(visible_prefix(0., [], 5., 48.), 0);
    }

    #[test]
    fn segmented_tabs_renders_all_labels_and_returns_clicked_item() {
        let ctx = egui::Context::default();
        let items = [(0u8, "拓扑"), (1u8, "报文"), (2u8, "连接与诊断")];
        let mut clicked = None;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(480.0, 120.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    clicked = segmented_tabs(ui, 0u8, &items, false);
                    let _ = segmented_tabs(ui, 1u8, &items, true);
                });
            },
        );
        assert_eq!(clicked, None);
        let texts: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect();
        for (_, label) in items {
            assert!(texts.contains(&label), "missing segmented tab label {label}");
        }
        // Find the third tab ("连接与诊断") from the first segmented control and click it.
        let target = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "连接与诊断" => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("target tab center");
        let mut press_clicked = None;
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(480.0, 120.0),
                )),
                events: vec![
                    egui::Event::PointerMoved(target),
                    egui::Event::PointerButton {
                        pos: target,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    press_clicked = segmented_tabs(ui, 0u8, &items, false);
                });
            },
        );
        assert_eq!(press_clicked, None);
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(480.0, 120.0),
                )),
                events: vec![egui::Event::PointerButton {
                    pos: target,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    clicked = segmented_tabs(ui, 0u8, &items, false);
                });
            },
        );
        assert_eq!(clicked, Some(2u8));
    }

    #[test]
    fn build_131_tag_strip_escape_closes_overflow_popup_and_consumes_key() {
        let ctx = egui::Context::default();
        let chips = vec![
            "应用: curl".to_owned(),
            "应用: WeType".to_owned(),
            "对端: 192.0.2.1".to_owned(),
            "对端: 192.0.2.2".to_owned(),
            "协议: TCP".to_owned(),
            "协议: DNS".to_owned(),
        ];
        let run_strip = |events: Vec<egui::Event>| {
            let mut escape_leftover = false;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(170.0, 220.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            tag_strip(ui, &chips, String::as_str, |ui, chip| {
                                theme::filter_chip_styled(ui, chip, "tip", false).clicked()
                            });
                        });
                        escape_leftover = ui
                            .input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
                    });
                },
            );
            (output, escape_leftover)
        };

        let (initial, _) = run_strip(vec![]);
        let overflow_center = initial
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().starts_with('+') => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("+N overflow disclosure must render at narrow width");

        let _ = run_strip(vec![
            egui::Event::PointerMoved(overflow_center),
            egui::Event::PointerButton {
                pos: overflow_center,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        let _ = run_strip(vec![egui::Event::PointerButton {
            pos: overflow_center,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        let _ = run_strip(vec![]);
        assert!(
            ctx.memory(|m| m.any_popup_open()),
            "+N overflow popup should be open after clicking disclosure"
        );

        let (_, escape_leftover) = run_strip(vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: Some(egui::Key::Escape),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(
            !escape_leftover,
            "tag_strip +N popup must consume Key::Escape so it cannot leak to canvas"
        );
        assert!(
            !ctx.memory(|m| m.any_popup_open()),
            "Key::Escape must dismiss the +N overflow popup"
        );
    }
}
