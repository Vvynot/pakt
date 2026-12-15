//! The same filter tools sit beside the graph or above search results.
//! The parent owns the available space. Keep the header and search boxes
//! stationary and let only the list scroll.
use super::super::workbench_bar as bar;
use super::*;

pub(super) fn show(ui: &mut Ui, state: &mut State, model: &Model, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let advanced_label = crate::i18n::t(lang, "Advanced…", "高级筛选…");
    let active = model.fields.values().flatten().any(|r| r.selected) || !model.advanced.is_empty();
    let height = ui.available_height();
    let mut header = bar::CompactBar::new(ui, "facet-header", bar::action_width(ui, advanced_label));
    let has_advanced = !model.advanced.is_empty();
    let anchor = bar::action(&mut header.trailing, advanced_label, !model.advanced_read_only)
        .on_disabled_hover_text(crate::i18n::t(
            lang,
            "This filter can only be removed from the active strip",
            "此条件仅可从已选条件中移除",
        ))
        .on_hover_text(crate::i18n::t(
            lang,
            "Combine field and value filter conditions",
            "按字段和取值组合筛选条件",
        ));
    if has_advanced {
        mark(&header.trailing, &anchor);
    }
    actions.push(Action::EditAdvanced(anchor.rect, anchor.clicked()));
    if model.indexed {
        indexed_rules::navigation(&mut header.leading, &mut state.quick, model);
    } else {
        navigation(&mut header.leading, state, model);
    }
    // Counts are already visible in the active strip. Loading and coverage
    // badges reserve the same position on every refresh.
    let notes = if model.partial {
        Some(crate::i18n::t(
            lang,
            "Some candidates are omitted; use Advanced Filter for exact lookup",
            "部分候选未列出，可用高级筛选查找",
        ))
    } else if model.missing_lengths != 0 {
        Some(crate::i18n::t(
            lang,
            "Some packets are missing captured length",
            "部分报文没有捕获长度",
        ))
    } else if model.pending {
        Some(crate::i18n::t(lang, "Updating filter statistics", "正在更新条件统计"))
    } else {
        None
    };
    if let Some(note) = notes {
        let p = anchor.rect.left_center() - egui::vec2(4., 0.);
        let r = egui::Rect::from_center_size(p, Vec2::splat(8.));
        ui.painter().circle_filled(p, 2., theme::MUTED);
        ui.interact(r, ui.make_persistent_id("facet-info"), Sense::hover())
            .on_hover_text(note);
    }
    let footer = if active {
        0.
    } else {
        theme::COMPACT_HEIGHT + ui.spacing().item_spacing.y
    };
    let body_height =
        (height - theme::CONTROL_HEIGHT - ui.spacing().item_spacing.y - footer).max(0.);
    let key = (
        state.page,
        state.endpoints,
        state.application_field,
        state.source_field,
        state.quick.page(),
    );
    egui::ScrollArea::vertical()
        .id_salt(("facet-options", key))
        .min_scrolled_height(0.)
        .max_height(body_height)
        .show(ui, |ui| {
            theme::controls::compact_row(ui);
            if model.indexed {
                indexed_rules::contents(ui, &mut state.quick, model, actions);
            } else {
                show_fields(ui, state, model, actions);
            }
        });
    if !active {
        let label = if model.has_snapshot || !model.pending {
            if lang.is_en() {
                format!("{} matched frames", grouped(model.matching_frames))
            } else {
                format!("{} 帧匹配", grouped(model.matching_frames))
            }
        } else {
            crate::i18n::t(lang, "Counting…", "正在统计…").to_owned()
        };
        let font = if model.has_snapshot || !model.pending {
            numeric_font(ui, theme::CAPTION_TEXT_SIZE)
        } else {
            FontId::proportional(theme::CAPTION_TEXT_SIZE)
        };
        ui.add(
            egui::Label::new(RichText::new(label).font(font).color(theme::MUTED)).truncate(),
        );
    }
}

fn numeric_font(ui: &Ui, size: f32) -> FontId {
    if ui.fonts(|f| f.families().contains(&theme::numeric_family())) {
        theme::numeric(size)
    } else {
        FontId::proportional(size)
    }
}

fn mark(ui: &Ui, response: &egui::Response) {
    ui.painter().circle_filled(
        response.rect.right_top() + egui::vec2(-4., 4.),
        2.2,
        theme::ACCENT,
    );
}

fn navigation(ui: &mut Ui, state: &mut State, model: &Model) {
    let lang = crate::i18n::current(ui.ctx());
    let facets = facet_tabs(lang);
    let mut items = Vec::with_capacity(facets.len());
    for (i, (page, label)) in facets.iter().enumerate() {
        items.push((*label, has_any(model, page_fields(*page)), i));
    }
    let current = facets
        .iter()
        .position(|(page, _)| state.page == *page)
        .unwrap_or(0);
    if let Some(index) = choices(ui, &items, current) {
        state.page = facets[index].0;
    }
}

/// Never clip a tab, even at 130% scale. Secondary categories remain in a
/// labelled menu with a dot for applied rules and a visible selection.
pub(super) fn choices(ui: &mut Ui, items: &[(&str, bool, usize)], current: usize) -> Option<usize> {
    let lang = crate::i18n::current(ui.ctx());
    let more_label = crate::i18n::t(lang, "More", "更多");
    let width = ui.available_width();
    let mut selected = current;
    theme::controls::compact_row(ui);
    let required = |label: &str| bar::text_width(ui, label) + 14.;
    let menu_width = items
        .iter()
        .map(|item| required(item.0))
        .fold(required(more_label), f32::max)
        + 20.;
    let prefix = bar::visible_prefix(
        width,
        items.iter().map(|item| required(item.0)),
        bar::TIGHT,
        menu_width,
    );
    for &(label, active, value) in items.iter().take(prefix) {
        category_tab(ui, &mut selected, value, label, active);
    }
    let rest = &items[prefix..];
    if !rest.is_empty() {
        let selected_in_rest = rest.iter().find(|item| item.2 == current);
        let name = selected_in_rest.map_or(more_label, |item| item.0);
        let response = ui
            .scope(|ui| {
                let widgets = &mut ui.visuals_mut().widgets;
                let radius = egui::CornerRadius::same(theme::controls::RADIUS);
                widgets.inactive.corner_radius = radius;
                widgets.hovered.corner_radius = radius;
                widgets.active.corner_radius = radius;
                widgets.open.corner_radius = radius;
                if selected_in_rest.is_some() {
                    widgets.inactive.weak_bg_fill = theme::SELECTION;
                    widgets.inactive.bg_fill = theme::SELECTION;
                    widgets.inactive.bg_stroke =
                        Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 96));
                    widgets.hovered.weak_bg_fill = theme::SELECTION;
                    widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
                } else {
                    widgets.inactive.weak_bg_fill = Color32::TRANSPARENT;
                    widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
                    widgets.hovered.weak_bg_fill = theme::ROLL_OVER;
                    widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
                }
                let text = RichText::new(name)
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(if selected_in_rest.is_some() {
                        theme::ACCENT_STRONG
                    } else {
                        theme::MUTED
                    });
                let text = if selected_in_rest.is_some() {
                    text.strong()
                } else {
                    text
                };
                crate::theme::controls::combo("facet-sections")
                    .selected_text(text)
                    .width((bar::text_width(ui, name) + 33.).min(ui.available_width()))
                    .wrap_mode(egui::TextWrapMode::Truncate)
                    .show_ui(ui, |ui| {
                        theme::controls::compact_row(ui);
                        ui.set_min_width(128.);
                        for &(label, active, index) in rest {
                            let r = ui.selectable_value(&mut selected, index, label);
                            if active {
                                mark(ui, &r);
                            }
                        }
                    })
                    .response
            })
            .inner;
        if rest.iter().any(|v| v.1) {
            mark(ui, &response);
        }
    }
    (current != selected).then_some(selected)
}

pub(super) fn field_header(ui: &mut Ui, state: &mut State, field: Field, searchable: bool) {
    let lang = crate::i18n::current(ui.ctx());
    let width = ui.available_width();
    let show_count = !searchable || width >= 222.;
    let frames_label = crate::i18n::t(lang, "Frames", "帧数");
    let count_width = if show_count {
        bar::text_width(ui, frames_label).max(48.0) + 12.0
    } else {
        0.0
    };
    let mut row = bar::CompactBar::new(ui, ("option-header", field), count_width);
    let label = |t: &str| {
        RichText::new(t)
            .size(theme::CAPTION_TEXT_SIZE)
            .color(theme::MUTED)
    };
    if show_count {
        row.trailing
            .with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(7.0);
                ui.label(label(frames_label));
            });
    }
    row.leading.label(label(field.label_localized(lang)));
    if !searchable {
        return;
    }
    let query = state.queries.entry(field).or_default();
    let ui = &mut row.leading;
    let id = ui.make_persistent_id(("facet-search", field));
    let changed = ui
        .scope(|ui| {
            let visuals = ui.visuals_mut();
            let radius = egui::CornerRadius::same(theme::controls::RADIUS);
            visuals.extreme_bg_color = theme::CANVAS;
            visuals.widgets.inactive.corner_radius = radius;
            visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
            visuals.widgets.hovered.corner_radius = radius;
            visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
            visuals.widgets.active.corner_radius = radius;
            visuals.selection.stroke = Stroke::new(1.0_f32, theme::ACCENT);
            bar::search_edit(
                ui,
                id,
                query,
                crate::i18n::t(lang, "Search", "查找"),
                theme::CAPTION_TEXT_SIZE,
            )
            .changed()
        })
        .inner;
    if changed {
        state.limits.insert(field, PAGE_SIZE);
    }
}
