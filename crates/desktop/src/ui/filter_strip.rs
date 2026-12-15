//! Single source-of-truth context focus strip for active filters, quick search,
//! and track scope. Renders only complete chips with a keyboard-accessible
//! overflow menu, a concise hit counter, and one unified action group.
use super::super::workbench_bar as bar;
use super::{selected_chips, Action, Model};
use crate::source::packet_filter::FilterRelation;
use crate::theme::{self, metrics::Size};
use eframe::egui::{self, Align, Color32, Layout, RichText, Stroke, Ui};

#[cfg(test)]
const EXCLUDE: &str = "排除所选";
#[cfg(test)]
const RESTORE_INCLUDE: &str = "恢复包含";

#[derive(Default)]
pub(in super::super) struct BannerConfig<'a> {
    pub matched: Option<usize>,
    pub total: Option<usize>,
    pub on_topology: bool,
    pub track_scope_label: Option<&'a str>,
    pub quick_search: Option<&'a str>,
    pub exclude_disabled_reason: Option<&'static str>,
}

#[derive(Default)]
pub(in super::super) struct BannerOutcome {
    pub actions: Vec<Action>,
    pub jump_to_packets: bool,
    pub clear_track_scope: bool,
    pub clear_quick_search: bool,
    pub exclude_selection: bool,
}

enum BannerTag {
    Track(String),
    QuickSearch(String),
    Condition(super::Chip),
}

impl BannerTag {
    fn text(&self) -> &str {
        match self {
            Self::Track(text) | Self::QuickSearch(text) => text,
            Self::Condition(chip) => &chip.text,
        }
    }
}

#[cfg(test)]
pub(super) fn chip_row<'host>(
    ui: &mut Ui,
    model: &Model,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> Vec<Action> {
    render_strip(ui, model, resolve_host, None, &BannerConfig::default()).actions
}

fn prominent_compact_action(ui: &mut Ui, label: &str, enabled: bool) -> egui::Response {
    let width = bar::action_width(ui, label);
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        widgets.inactive.weak_bg_fill = theme::ACCENT;
        widgets.inactive.bg_fill = theme::ACCENT;
        widgets.hovered.weak_bg_fill = theme::ACCENT.lerp_to_gamma(Color32::BLACK, 0.10);
        widgets.hovered.bg_fill = theme::ACCENT.lerp_to_gamma(Color32::BLACK, 0.10);
        widgets.active.weak_bg_fill = theme::ACCENT.lerp_to_gamma(Color32::BLACK, 0.20);
        widgets.active.bg_fill = theme::ACCENT.lerp_to_gamma(Color32::BLACK, 0.20);
        ui.add_enabled(
            enabled,
            theme::compact_button(
                RichText::new(label)
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(Color32::WHITE),
            )
            .stroke(Stroke::NONE)
            .min_size(egui::vec2(width, bar::INNER)),
        )
    })
    .inner
}

fn render_strip<'host>(
    ui: &mut Ui,
    model: &Model,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
    summary: Option<(&str, &str)>,
    config: &BannerConfig<'_>,
) -> BannerOutcome {
    let lang = crate::i18n::current(ui.ctx());
    let mut outcome = BannerOutcome::default();
    let has_facets = model.fields.values().flatten().any(|row| row.selected);
    let has_conditions = has_facets || !model.advanced.is_empty();
    let quick_search = config.quick_search.map(str::trim).filter(|s| !s.is_empty());
    let has_rules = has_conditions || quick_search.is_some();
    let has_positive = has_facets
        || quick_search.is_some()
        || model
            .advanced
            .groups()
            .flatten()
            .flatten()
            .any(|condition| condition.relation == FilterRelation::Is);
    let show_exclude = has_rules;
    let exclude_label = if has_positive {
        crate::i18n::t(lang, "Exclude", "排除所选")
    } else {
        crate::i18n::t(lang, "Restore Include", "恢复包含")
    };
    let exclude_hover = if has_positive {
        crate::i18n::t(
            lang,
            "Flip selected filters to exclude (!=) to suppress noisy traffic",
            "将当前选中的条件翻转为排除（!=），一键屏蔽噪声流量",
        )
    } else {
        crate::i18n::t(
            lang,
            "Restore current exclusions (!=) back to include (=)",
            "将当前排除条件（!=）恢复为包含（=）",
        )
    };
    let pin_label = crate::i18n::t(lang, "Pin Track", "钉选监控");
    let clear_label = crate::i18n::t(lang, "Clear Filters", "清空");
    let jump_label = crate::i18n::t(lang, "View Packets →", "查看报文 →");
    let show_pin = has_rules;
    let can_clear = has_rules || config.track_scope_label.is_some();
    let offer_jump = config
        .on_topology
        .then_some(config.matched.is_some_and(|n| n > 0));

    let mut slot_widths: Vec<f32> = Vec::with_capacity(4);
    if show_exclude {
        slot_widths.push(bar::action_width(ui, exclude_label));
    }
    if show_pin {
        slot_widths.push(bar::action_width(ui, pin_label));
    }
    slot_widths.push(bar::action_width(ui, clear_label));
    if offer_jump.is_some() {
        slot_widths.push(bar::action_width(ui, jump_label));
    }
    let action_span = slot_widths.iter().sum::<f32>()
        + bar::TIGHT * slot_widths.len().saturating_sub(1) as f32;

    // Keep a constant summary budget whenever the strip is active so switching
    // between "正在筛选…" and a full count never shifts action targets.
    let summary_span = if summary.is_some() {
        bar::text_width(
            ui,
            crate::i18n::t(
                lang,
                "Matched 888,888 / 888,888",
                "命中 888,888 / 888,888 帧",
            ),
        )
        .min(168.0)
            + bar::GAP
    } else {
        0.0
    };
    let stacked = ui.available_width() < action_span + summary_span + 152.0;
    let mut row = bar::CompactBar::sized(
        ui,
        "active-rules",
        if stacked {
            0.0
        } else {
            action_span + summary_span
        },
        Size::Compact,
    );

    let mut tags = Vec::new();
    if let Some(label) = config.track_scope_label {
        tags.push(BannerTag::Track(format!(
            "{}: {label}",
            crate::i18n::t(lang, "Track", "轨道")
        )));
    }
    if let Some(query) = quick_search {
        tags.push(BannerTag::QuickSearch(format!(
            "{}: {query}",
            crate::i18n::t(lang, "Search", "搜索")
        )));
    }
    tags.extend(
        selected_chips(model, resolve_host)
            .into_iter()
            .map(BannerTag::Condition),
    );
    bar::tag_strip(&mut row.leading, &tags, BannerTag::text, |ui, tag| {
        match tag {
            BannerTag::Track(text) => {
                if theme::filter_chip_styled(
                    ui,
                    text,
                    crate::i18n::t(
                        lang,
                        "Active focused track · Click to return to overall view",
                        "当前聚焦轨道 · 点击返回总体视图",
                    ),
                    false,
                )
                .clicked()
                {
                    outcome.clear_track_scope = true;
                    true
                } else {
                    false
                }
            }
            BannerTag::QuickSearch(text) => {
                if theme::filter_chip_styled(
                    ui,
                    text,
                    crate::i18n::t(
                        lang,
                        "Quick search query · Click to clear",
                        "快速搜索条件 · 点击清除搜索",
                    ),
                    false,
                )
                .clicked()
                {
                    outcome.clear_quick_search = true;
                    true
                } else {
                    false
                }
            }
            BannerTag::Condition(chip) => chip.draw(ui, &mut outcome.actions),
        }
    });

    // Stack summary and actions below chips only at narrow widths.
    // A zero or pending count keeps the jump slot, so Clear/Pin/Exclude never
    // move under the pointer while a query is completing.
    let mut footer = bar::CompactBar::sized(
        if stacked { ui } else { &mut row.trailing },
        "active-controls",
        action_span,
        Size::Compact,
    );
    let stats = &mut footer.leading;
    let controls = &mut footer.trailing;
    if let Some((text, detail)) = summary {
        let align = if stacked {
            Layout::left_to_right(Align::Center)
        } else {
            Layout::right_to_left(Align::Center)
        };
        stats.with_layout(align, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(text)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                )
                .truncate(),
            )
            .on_hover_text(detail);
        });
    }
    if show_exclude {
        let resp = bar::action(
            controls,
            exclude_label,
            config.exclude_disabled_reason.is_none(),
        )
        .on_hover_text(exclude_hover);
        let resp = if let Some(reason) = config.exclude_disabled_reason {
            resp.on_disabled_hover_text(reason)
        } else {
            resp
        };
        if resp.clicked() {
            outcome.exclude_selection = true;
        }
    }
    if show_pin
        && prominent_compact_action(controls, pin_label, has_rules)
            .on_hover_text(crate::i18n::t(
                lang,
                "Pin as a timeline comparison track and optional status bar monitor",
                "同时固定为时间轴对比轨道与状态栏独立盯盘项（均可独立开关）",
            ))
            .on_disabled_hover_text(crate::i18n::t(
                lang,
                "Add a quick or advanced filter first",
                "请先添加快捷或高级筛选条件",
            ))
            .clicked()
    {
        outcome.actions.push(Action::AddTrack);
    }
    let clear_hover = if config.track_scope_label.is_some() {
        crate::i18n::t(
            lang,
            "Clear filters, search, and return to overall view",
            "清空筛选、搜索并返回总体视图",
        )
    } else {
        crate::i18n::t(
            lang,
            "Clear all active filters and search queries",
            "清空当前所有筛选与搜索条件",
        )
    };
    if bar::action(controls, clear_label, can_clear)
        .on_hover_text(clear_hover)
        .clicked()
    {
        outcome.actions.push(Action::ClearAll);
        if config.track_scope_label.is_some() {
            outcome.clear_track_scope = true;
        }
        if quick_search.is_some() {
            outcome.clear_quick_search = true;
        }
    }
    if offer_jump == Some(true) {
        outcome.jump_to_packets = bar::action(controls, jump_label, true)
            .on_hover_text(crate::i18n::t(
                lang,
                "Switch to Packets to inspect matching frames",
                "切换到报文列表查看当前筛选命中的报文",
            ))
            .clicked();
    }
    outcome
}

pub(in super::super) fn show_filter_banner<'host>(
    ui: &mut Ui,
    model: &Model,
    config: &BannerConfig<'_>,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> BannerOutcome {
    let lang = crate::i18n::current(ui.ctx());
    let count = |n: usize| theme::grouped_u64(n as u64);
    let (summary, detail) = match (config.matched, config.total) {
        (Some(n), Some(total)) if n <= total => {
            let pct = if total == 0 {
                0.0
            } else {
                100.0 * n as f64 / total as f64
            };
            if lang.is_en() {
                (
                    format!("Matched {} / {}", count(n), count(total)),
                    format!(
                        "Matched {} / {} frames across capture ({pct:.1}%)",
                        count(n),
                        count(total)
                    ),
                )
            } else {
                (
                    format!("命中 {} / {} 帧", count(n), count(total)),
                    format!("全录制已筛选 {} / {} 帧 ({pct:.1}%)", count(n), count(total)),
                )
            }
        }
        (Some(n), _) => {
            let text = if lang.is_en() {
                format!("Filtered {} frames", count(n))
            } else {
                format!("已筛选 {} 帧", count(n))
            };
            (text.clone(), text)
        }
        (None, _) => (
            crate::i18n::t(lang, "Filtering…", "正在筛选…").to_owned(),
            crate::i18n::t(lang, "Computing filter results…", "正在统计筛选结果…").to_owned(),
        ),
    };
    egui::Frame::new()
        .fill(theme::BANNER_BG)
        .stroke(Stroke::new(1.0_f32, theme::BANNER_BORDER))
        .corner_radius(9.0)
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            render_strip(ui, model, resolve_host, Some((&summary, &detail)), config)
        })
        .inner
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::packet_filter::{
        FilterCondition, FilterMode, FilterPredicate, PacketFilterSet,
    };

    fn render_banner(
        ctx: &egui::Context,
        model: &Model,
        on_topology: bool,
        events: Vec<egui::Event>,
    ) -> (egui::FullOutput, BannerOutcome) {
        let mut outcome = BannerOutcome::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(920.0, 120.0),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    outcome = show_filter_banner(
                        ui,
                        model,
                        &BannerConfig {
                            matched: Some(12),
                            total: Some(100),
                            on_topology,
                            track_scope_label: None,
                            quick_search: None,
                            exclude_disabled_reason: None,
                        },
                        &|_| None,
                    );
                });
            },
        );
        (output, outcome)
    }

    fn text_center(output: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => {
                Some(text.visual_bounding_rect().center())
            }
            _ => None,
        })
    }

    #[test]
    fn build_131_filter_strip_relabels_exclude_to_restore_when_only_exclusions_active() {
        let ctx = egui::Context::default();
        let excluded_only = Model {
            advanced: PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("WeType".into()),
                }],
            )
            .unwrap(),
            ..Default::default()
        };

        for on_topology in [true, false] {
            let (out, _) = render_banner(&ctx, &excluded_only, on_topology, vec![]);
            let restore_pos = text_center(&out, RESTORE_INCLUDE)
                .expect("only-exclusion filter must render 恢复包含");
            assert!(
                text_center(&out, EXCLUDE).is_none(),
                "only-exclusion filter must not render 排除所选"
            );
            let _ = render_banner(
                &ctx,
                &excluded_only,
                on_topology,
                vec![
                    egui::Event::PointerMoved(restore_pos),
                    egui::Event::PointerButton {
                        pos: restore_pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            let (_, clicked) = render_banner(
                &ctx,
                &excluded_only,
                on_topology,
                vec![egui::Event::PointerButton {
                    pos: restore_pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            assert!(
                clicked.exclude_selection,
                "clicking 恢复包含 must trigger exclusion toggle back to inclusion"
            );
        }

        let positive = Model {
            advanced: PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName("curl".into()),
                }],
            )
            .unwrap(),
            ..Default::default()
        };
        let (pos_out, _) = render_banner(&ctx, &positive, true, vec![]);
        assert!(text_center(&pos_out, EXCLUDE).is_some());
        assert!(text_center(&pos_out, RESTORE_INCLUDE).is_none());
    }
}
