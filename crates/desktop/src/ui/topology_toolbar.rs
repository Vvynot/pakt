//! Secondary topology controls live inside one unified `视图 ▾` popover on
//! the main workbench bar: narrow-width mode fallback, sort rank, related-only
//! toggle, quick protocol pills, and overflow node search/pagination.
use super::*;

pub(in super::super) fn show_view_menu(
    ui: &mut Ui,
    graph: Option<&TopologyGraph>,
    has_active_filter: bool,
    active_protocols: &[String],
    inline_mode_visible: bool,
) -> Option<TopologyInteractiveAction> {
    let effective_filtered = has_active_filter || graph.is_some_and(|g| g.has_active_filter);
    indexed::reset_stale_related_only(ui.ctx(), effective_filtered);
    let options = indexed::options(ui.ctx());

    let menu_id = ui.make_persistent_id("topology-view-menu");
    let overflow_id = menu_id.with("overflow");
    let has_overflow = graph
        .is_some_and(|g| g.omitted_left + g.omitted_right > 0 || !g.overflow_nodes.is_empty());
    let has_search = !options.search.is_empty();
    if graph.is_some() && !has_overflow && !has_search {
        clear_overflow_state(ui, overflow_id);
    }

    let has_protocol_filter = !active_protocols.is_empty();
    let has_overflow_filter = !options.search.trim().is_empty()
        || options.page > 0
        || has_overflow_query(ui, overflow_id);
    let has_mode_override = !inline_mode_visible && options.mode != TopologyMode::Application;
    let has_active_override = options.rank != Rank::Bytes
        || options.related_only
        || has_protocol_filter
        || has_overflow_filter
        || has_mode_override;

    let lang = crate::i18n::current(ui.ctx());
    let expanded = ui.memory(|m| m.is_popup_open(menu_id));
    let trigger = theme::Disclosure::new(
        crate::i18n::t(lang, "View", "视图"),
        theme::metrics::Size::Regular,
    )
    .quiet()
    .show(ui, expanded)
    .on_hover_text(crate::i18n::t(
        lang,
        "Topology view options: sort, protocol filter, and more nodes",
        "拓扑视图选项：排序、协议筛选与更多节点",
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
    if !ui.memory(|m| m.is_popup_open(menu_id)) {
        return None;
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
                let mut action = None;
                let mut close_popup = false;

                if !inline_mode_visible {
                    section_caption(ui, crate::i18n::t(lang, "Group By", "分组维度"));
                    indexed::show_mode_segments(ui, width);
                    ui.add_space(6.0);
                }

                section_caption(ui, crate::i18n::t(lang, "Sort By", "排序方式"));
                indexed::show_rank_segments(ui, width);

                if effective_filtered {
                    ui.add_space(6.0);
                    indexed::show_related_only_toggle(ui);
                }

                if let Some(graph) = graph.filter(|g| {
                    !g.available_protocols.is_empty() || !active_protocols.is_empty()
                }) {
                    section_divider(ui);
                    section_caption(ui, crate::i18n::t(lang, "Protocol Filter", "协议筛选"));
                    if let Some(hit) = show_protocol_pills(ui, graph, active_protocols) {
                        action = Some(hit);
                    }
                }

                if let Some(graph) = graph.filter(|_| has_overflow || has_search) {
                    section_divider(ui);
                    let omitted = graph.omitted_left + graph.omitted_right;
                    let heading = if omitted > 0 {
                        if lang.is_en() {
                            format!("{} more nodes", theme::grouped_u64(omitted as u64))
                        } else {
                            format!("另有 {} 个节点", theme::grouped_u64(omitted as u64))
                        }
                    } else {
                        crate::i18n::t(lang, "More Nodes", "更多节点").to_owned()
                    };
                    section_caption(ui, &heading);
                    let (overflow_action, overflow_escape) = show_overflow_contents(
                        ui,
                        overflow_id,
                        width,
                        overflow_max_height,
                        graph,
                        just_opened,
                    );
                    if let Some(hit) = overflow_action {
                        action = Some(hit);
                        close_popup = true;
                    }
                    if overflow_escape {
                        close_popup = true;
                    }
                } else if ui
                    .input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                {
                    close_popup = true;
                }

                (action, close_popup)
            })
            .inner
        },
    );

    let (action, close_popup) = result.unwrap_or_default();
    if close_popup {
        ui.memory_mut(|m| m.close_popup());
        trigger.request_focus();
    }
    action
}

fn section_caption(ui: &mut Ui, label: &str) {
    ui.label(
        egui::RichText::new(label)
            .size(11.5)
            .color(theme::MUTED),
    );
}

fn section_divider(ui: &mut Ui) {
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width().max(0.0), 1.0), Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, Stroke::new(1.0_f32, theme::SUBTLE_BORDER));
    ui.add_space(4.0);
}

fn selected(active_protocols: &[String], proto: Option<&str>) -> bool {
    proto.map_or(active_protocols.is_empty(), |name| {
        active_protocols.iter().any(|active| active == name)
    })
}

fn protocol_button(ui: &mut Ui, proto: Option<&str>, selected: bool) -> egui::Response {
    let label = proto.map_or(
        Cow::Borrowed(crate::i18n::tr(ui.ctx(), "All", "全部")),
        theme::protocol_display_label,
    );
    theme::toggle_pill(ui, &label, selected, proto.map(protocol_color), None)
}

fn show_protocol_pills(
    ui: &mut Ui,
    graph: &TopologyGraph,
    active_protocols: &[String],
) -> Option<TopologyInteractiveAction> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(theme::DENSE_GAP, theme::DENSE_GAP);
        for proto in std::iter::once(None)
            .chain(graph.available_protocols.iter().map(|p| Some(p.as_str())))
            .chain(
                active_protocols
                    .iter()
                    .filter(|active| !graph.available_protocols.iter().any(|p| p == *active))
                    .map(|p| Some(p.as_str())),
            )
        {
            if protocol_button(ui, proto, selected(active_protocols, proto)).clicked() {
                action = Some(TopologyInteractiveAction::ToggleProtocol(
                    proto.map(str::to_owned),
                ));
            }
        }
    });
    action
}
