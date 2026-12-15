//! Secondary topology controls live inside one unified `视图 · … ▾` popover on
//! the main workbench bar: group-by mode, sort rank, related-only toggle,
//! period comparison entry, and collapsible overflow node search/pagination.
use super::*;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(in super::super) struct ViewMenuOutcome {
    pub action: Option<TopologyInteractiveAction>,
    pub open_compare: bool,
}

pub(in super::super) fn show_view_menu(
    ui: &mut Ui,
    graph: Option<&TopologyGraph>,
    has_active_filter: bool,
    can_compare: bool,
) -> ViewMenuOutcome {
    let effective_filtered = has_active_filter || graph.is_some_and(|g| g.has_active_filter);
    indexed::reset_stale_related_only(ui.ctx(), effective_filtered);
    let options = indexed::options(ui.ctx());

    let menu_id = ui.make_persistent_id("topology-view-menu");
    let overflow_id = menu_id.with("overflow");
    let expanded_id = overflow_id.with("expanded");
    let has_overflow = graph
        .is_some_and(|g| g.omitted_left + g.omitted_right > 0 || !g.overflow_nodes.is_empty());
    let has_search = !options.search.is_empty();
    if graph.is_some() && !has_overflow && !has_search {
        clear_overflow_state(ui, overflow_id);
        ui.data_mut(|d| d.remove::<bool>(expanded_id));
    }

    let has_overflow_filter = !options.search.trim().is_empty()
        || options.page > 0
        || has_overflow_query(ui, overflow_id);
    let has_active_override =
        options.rank != Rank::Bytes || options.related_only || has_overflow_filter;

    let lang = crate::i18n::current(ui.ctx());
    let mode_short = match options.mode {
        TopologyMode::Application => crate::i18n::t(lang, "App", "应用"),
        TopologyMode::Ip => "IP",
        TopologyMode::Port => crate::i18n::t(lang, "Port", "端口"),
    };
    let trigger_label = format!("{} · {mode_short}", crate::i18n::t(lang, "View", "视图"));
    let expanded = ui.memory(|m| m.is_popup_open(menu_id));
    let trigger = theme::Disclosure::new(&trigger_label, theme::metrics::Size::Regular)
        .quiet()
        .show(ui, expanded)
        .on_hover_text(crate::i18n::t(
            lang,
            "Topology view options: group by, sort, period comparison, and more nodes",
            "拓扑视图选项：分组维度、排序、时段对比与更多节点",
        ));
    if has_active_override {
        ui.painter().circle_filled(
            trigger.rect.right_top() + vec2(-4.0, 5.0),
            2.5,
            theme::ACCENT,
        );
    }
    if trigger.clicked() {
        ui.memory_mut(|m| m.toggle_popup(menu_id));
    }
    let just_opened = trigger.clicked() && ui.memory(|m| m.is_popup_open(menu_id));
    if just_opened && !has_search {
        clear_overflow_state(ui, overflow_id);
        ui.data_mut(|d| d.insert_temp(expanded_id, false));
    }
    if !ui.memory(|m| m.is_popup_open(menu_id)) {
        return ViewMenuOutcome::default();
    }

    let screen = ui.input(|input| input.screen_rect());
    let below = screen.bottom() - trigger.rect.bottom();
    let above = trigger.rect.top() - screen.top();
    let placement = if below >= 320.0 || below >= above {
        egui::AboveOrBelow::Below
    } else {
        egui::AboveOrBelow::Above
    };
    let margins = egui::Frame::popup(ui.style()).total_margin().sum();
    let width = (360.0_f32.min(screen.width()) - margins.x).max(1.0);
    let overflow_max_height = (below.max(above) - margins.y - 190.0).clamp(110.0, 260.0);

    let result = egui::popup::popup_above_or_below_widget(
        ui,
        menu_id,
        &trigger,
        placement,
        egui::popup::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_width(width);
            ui.with_layout(egui::Layout::top_down(Min), |ui| {
                theme::controls::compact_row(ui);
                let mut outcome = ViewMenuOutcome::default();
                let mut close_popup = false;

                section_caption(ui, crate::i18n::t(lang, "Group By", "分组维度"));
                indexed::show_mode_segments(ui, width);
                ui.add_space(6.0);

                section_caption(ui, crate::i18n::t(lang, "Sort By", "排序方式"));
                indexed::show_rank_segments(ui, width);

                if effective_filtered {
                    ui.add_space(6.0);
                    indexed::show_related_only_toggle(ui);
                }

                let overflow_graph = graph.filter(|_| has_overflow || has_search);
                let mut handled_escape = false;
                if can_compare || overflow_graph.is_some() {
                    section_divider(ui);
                    let mut overflow_expanded = false;
                    let mut just_expanded = false;
                    let auto_expand = has_search || has_overflow_query(ui, overflow_id);
                    ui.horizontal_wrapped(|ui| {
                        theme::controls::compact_row(ui);
                        if let Some(g) = overflow_graph {
                            let omitted = g.omitted_left + g.omitted_right;
                            let count = if omitted > 0 {
                                omitted
                            } else {
                                g.overflow_nodes.len()
                            };
                            let heading = if count > 0 {
                                if lang.is_en() {
                                    format!("More Nodes ({})", theme::grouped_u64(count as u64))
                                } else {
                                    format!("更多节点 ({})", theme::grouped_u64(count as u64))
                                }
                            } else {
                                crate::i18n::t(lang, "More Nodes", "更多节点").to_owned()
                            };
                            overflow_expanded = ui
                                .data(|d| d.get_temp::<bool>(expanded_id))
                                .unwrap_or(false)
                                || auto_expand;
                            let disc = theme::Disclosure::new(
                                &heading,
                                theme::metrics::Size::Compact,
                            )
                            .show(ui, overflow_expanded);
                            if disc.clicked() {
                                overflow_expanded = !overflow_expanded;
                                just_expanded = overflow_expanded;
                                ui.data_mut(|d| d.insert_temp(expanded_id, overflow_expanded));
                            } else if auto_expand {
                                ui.data_mut(|d| d.insert_temp(expanded_id, true));
                            }
                        }
                        if can_compare
                            && ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang,
                                    "Compare Periods…",
                                    "时段对比…",
                                )))
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Compare traffic side by side across two time periods",
                                    "并排对比两段时间的流量差异",
                                ))
                                .clicked()
                        {
                            outcome.open_compare = true;
                            close_popup = true;
                        }
                    });

                    if let Some(g) = overflow_graph.filter(|_| overflow_expanded) {
                        ui.add_space(4.0);
                        handled_escape = true;
                        let reset_overflow = (just_opened || just_expanded)
                            && !has_search
                            && !has_overflow_query(ui, overflow_id);
                        let (overflow_action, overflow_escape) = show_overflow_contents(
                            ui,
                            overflow_id,
                            width,
                            overflow_max_height,
                            g,
                            reset_overflow,
                        );
                        if let Some(hit) = overflow_action {
                            outcome.action = Some(hit);
                            close_popup = true;
                        }
                        if overflow_escape {
                            close_popup = true;
                        }
                    }
                }

                if !handled_escape
                    && ui.input_mut(|input| {
                        input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)
                    })
                {
                    close_popup = true;
                }

                (outcome, close_popup)
            })
            .inner
        },
    );

    let (outcome, close_popup) = result.unwrap_or_default();
    if close_popup {
        ui.memory_mut(|m| m.close_popup());
        trigger.request_focus();
    }
    outcome
}

fn section_caption(ui: &mut Ui, label: &str) {
    ui.label(
        egui::RichText::new(label)
            .size(12.0)
            .strong()
            .color(theme::MUTED),
    );
}

fn section_divider(ui: &mut Ui) {
    ui.add_space(4.0);
    let (rect, _) =
        ui.allocate_exact_size(vec2(ui.available_width().max(0.0), 1.0), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    ui.add_space(4.0);
}
