//! Navigation and packet tools shared by local, file and remote sessions.
//! Scope and filter mutations still use the analyzer's existing commands.
use super::*;

const INLINE_PACKET_SEARCH_ID: &str = "pa-inline-packet-search-rendered";
const INLINE_DIAGNOSTICS_BAR_ID: &str = "pa-inline-diagnostics-bar-rendered";

struct WorkspaceActions {
    raw: bool,
    count: usize,
    matched: Option<usize>,
    show_topology_controls: bool,
    inline_packet_search: bool,
    inline_diagnostics: bool,
    has_active_filter: bool,
}

impl Analyzer {
    pub(super) fn workbench_frame_counts(&self) -> (Option<usize>, Option<usize>) {
        match &self.viewport_provider {
            Some(provider) => {
                // A remote page is only a slice. Report a confirmed range count, never
                // the number of cached rows as both numerator and denominator.
                let matched = provider.local_packet_count().map(|count| count as usize);
                let total = if self.selection.is_none() && !self.replay_active {
                    Some(provider.local_frame_count() as usize)
                } else if !self.has_active_packet_filters()
                    && self.track_scope == TrackScope::Overall
                {
                    matched
                } else {
                    None
                };
                (matched, total)
            }
            None => (
                (!self.packet_query_pending()).then(|| self.filtered_len()),
                Some(self.packet_list_total),
            ),
        }
    }

    #[cfg(test)]
    pub(super) fn show_workspace_navigation(&mut self, ctx: &egui::Context) {
        // Keep navigation stationary even when the count gains a digit
        // or a new filter is applied. Statistics are not part of a tab.
        egui::TopBottomPanel::top("workbench-navigation")
            .frame(theme::controls::frame(theme::CANVAS))
            .show_separator_line(false)
            .show(ctx, |ui| {
                // A newly active filter can grow the panel in this pass.
                let available = ctx.available_rect();
                ui.set_clip_rect(available.intersect(ctx.screen_rect()));
                ui.set_max_height((available.height() - 10.0).max(0.0));
                topology_ui::set_popup_was_open(ctx, ctx.memory(|m| m.any_popup_open()));
                self.show_workspace_navigation_ui(ui, ctx);
            });
    }

    fn filter_button_label(lang: crate::i18n::Language, count: usize) -> String {
        if count == 0 {
            crate::i18n::t(lang, "Filter", "筛选").to_owned()
        } else if lang.is_en() {
            format!("Filter ({count})")
        } else {
            format!("筛选 ({count})")
        }
    }

    fn frames_count_label(lang: crate::i18n::Language, n: u64) -> String {
        if lang.is_en() {
            format!("{} frames", theme::grouped_u64(n))
        } else {
            format!("{} 帧", theme::grouped_u64(n))
        }
    }

    fn can_pause_packet_list(&self) -> bool {
        self.is_actively_streaming()
            && self.follow_live
            && self.selection.is_none()
            && !self.replay_active
    }

    pub(super) fn show_workspace_navigation_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ctx.data_mut(|d| {
            d.remove::<bool>(egui::Id::new(INLINE_PACKET_SEARCH_ID));
            d.remove::<bool>(egui::Id::new(INLINE_DIAGNOSTICS_BAR_ID));
        });
        if !self.scoped_packets() {
            ctx.data_mut(|d| {
                d.remove::<bool>(egui::Id::new(("show-all-packets", self.session_generation)));
            });
        }

        let generation = self.session_generation;
        workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
        let count = workbench_integration::active_condition_count(ctx, generation);
        let has_track_scope = self.track_scope != TrackScope::Overall;
        let has_quick_search = !self.packet_quick_search.trim().is_empty();
        let has_active_filter = count > 0 || has_track_scope || has_quick_search;

        let mut view_outcome = topology_ui::ViewMenuOutcome::default();
        let mut show_topology_controls = false;
        let mut raw = false;
        let mut matched = None;
        let mut total = None;

        ui.horizontal(|ui| {
            theme::control_row(ui);
            self.workspace_tabs(ui, ctx);

            raw = self.main_view == MainView::Packets && self.show_all_packets(ctx);
            (matched, total) = if raw {
                (None, None)
            } else {
                self.workbench_frame_counts()
            };
            show_topology_controls =
                self.main_view == MainView::Topology && !raw && !self.investigation.comparing;
            if show_topology_controls {
                self.paged_map.mode = self.paged_map.options.mode;
                topology_ui::indexed::activate(ctx, &self.paged_map.options);
            }

            let lang = crate::i18n::current(ctx);
            let filter_label = Self::filter_button_label(lang, count);
            let filter_w =
                theme::Disclosure::new(&filter_label, theme::metrics::Size::Regular).width(ui);
            let back_w = self.investigation_back_label(lang).map_or(0.0, |title| {
                theme::control_width(ui, title) + theme::CONTROL_GAP
            });

            let mut inline_packet_search = false;
            let mut inline_diagnostics = false;

            let has_packet_search = self
                .viewport_provider
                .as_ref()
                .is_none_or(|p| p.is_local());
            if self.main_view == MainView::Packets
                && !raw
                && has_packet_search
                && !self.filter_panel_open
            {
                let scoped = self.scoped_packets();
                let can_pause = self.can_pause_packet_list();
                let scope_w = if scoped {
                    theme::control_width(ui, crate::i18n::t(lang, "All Packets", "全部报文"))
                        + theme::CONTROL_GAP
                } else {
                    0.0
                };
                let pause_w = if can_pause {
                    theme::control_width(ui, crate::i18n::t(lang, "Pause", "暂停刷新"))
                        .max(theme::control_width(
                            ui,
                            crate::i18n::t(lang, "Resume", "继续实时"),
                        ))
                        + theme::CONTROL_GAP
                } else {
                    0.0
                };
                let show_frame_count = count == 0
                    && self.track_scope == TrackScope::Overall
                    && self.packet_quick_search.trim().is_empty()
                    && !self.filter_panel_open;
                let frame_count_w = if show_frame_count {
                    matched.map_or(0.0, |n| {
                        let text = Self::frames_count_label(lang, n as u64);
                        theme::metrics::Size::Compact.text_width(ui, &text) + theme::CONTROL_GAP
                    })
                } else {
                    0.0
                };
                let min_right_w = filter_w + back_w + scope_w + pause_w + theme::CONTROL_GAP;
                let avail_without_count = ui.available_width() - min_right_w;
                if ctx.screen_rect().width() >= 640.0 && avail_without_count >= 200.0 {
                    let avail_for_search = if avail_without_count - frame_count_w >= 200.0 {
                        avail_without_count - frame_count_w
                    } else {
                        avail_without_count
                    };
                    let search_w = avail_for_search.clamp(180.0, 360.0);
                    self.packet_quick_search_inline(ui, search_w);
                    inline_packet_search = true;
                    ctx.data_mut(|d| {
                        d.insert_temp(egui::Id::new(INLINE_PACKET_SEARCH_ID), true);
                    });
                }
            } else if self.main_view == MainView::Diagnostics {
                use inspector_ui::AnalysisMode::*;
                let local_paged = self
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|provider| provider.is_local());
                let supports_review = self
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|p| p.supports_review());
                let paged_summary_labels =
                    local_paged && (!supports_review || self.diagnostics_summary);
                let labels = if paged_summary_labels {
                    if lang.is_en() {
                        ["Top Endpoints", "Protocol Mix", "Capture Quality"]
                    } else {
                        ["主要端点", "协议分布", "捕获质量"]
                    }
                } else if lang.is_en() {
                    ["Connections", "Transactions", "Anomalies"]
                } else {
                    ["双向连接", "协议事务", "异常诊断"]
                };
                let seg_cell =
                    |s: &str| (theme::metrics::Size::Regular.text_width(ui, s) + 24.0).max(48.0);
                let modes_w: f32 = labels.iter().map(|s| seg_cell(s)).sum::<f32>() + 4.0;
                let detail_toggle_w = if supports_review {
                    seg_cell(crate::i18n::t(lang, "Details", "明细"))
                        + seg_cell(crate::i18n::t(lang, "Summary", "统计"))
                        + 4.0
                        + theme::CONTROL_GAP
                } else {
                    0.0
                };
                let report_w = if supports_review && !self.diagnostics_summary {
                    theme::Disclosure::new(
                        crate::i18n::t(lang, "Report", "报告"),
                        theme::metrics::Size::Regular,
                    )
                    .width(ui)
                } else {
                    theme::control_width(ui, crate::i18n::t(lang, "Copy Summary", "复制分析摘要"))
                        + theme::control_width(ui, "⋯")
                        + theme::CONTROL_GAP
                };
                let needed_w = (modes_w
                    + detail_toggle_w
                    + report_w
                    + filter_w
                    + back_w
                    + theme::CONTROL_GAP * 2.0)
                    .max(420.0);
                if ui.available_width() >= needed_w {
                    if let Some(mode) = workbench_bar::segmented_tabs(
                        ui,
                        self.diagnostics_mode,
                        &[
                            (Connections, labels[0]),
                            (Transactions, labels[1]),
                            (Diagnostics, labels[2]),
                        ],
                        false,
                    ) {
                        self.switch_analysis(ctx, mode);
                    }
                    if supports_review {
                        if let Some(summary) = workbench_bar::segmented_tabs(
                            ui,
                            self.diagnostics_summary,
                            &[
                                (false, crate::i18n::t(lang, "Details", "明细")),
                                (true, crate::i18n::t(lang, "Summary", "统计")),
                            ],
                            false,
                        ) {
                            if summary != self.diagnostics_summary {
                                self.diagnostics_summary = summary;
                                ctx.request_repaint();
                            }
                        }
                    }
                    inline_diagnostics = true;
                    ctx.data_mut(|d| {
                        d.insert_temp(egui::Id::new(INLINE_DIAGNOSTICS_BAR_ID), true);
                    });
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                theme::control_row(ui);
                view_outcome = self.workspace_actions(
                    ui,
                    WorkspaceActions {
                        raw,
                        count,
                        matched,
                        show_topology_controls,
                        inline_packet_search,
                        inline_diagnostics,
                        has_active_filter,
                    },
                );
            });
        });
        if show_topology_controls {
            self.paged_map.options = topology_ui::indexed::options(ctx);
            self.paged_map.mode = self.paged_map.options.mode;
        }
        if view_outcome.open_compare {
            self.open_period_comparison(ctx);
        }
        let count = if let Some(action) = view_outcome.action {
            self.apply_topology_action(ctx, action);
            workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
            workbench_integration::active_condition_count(ctx, generation)
        } else {
            count
        };
        if (count > 0 || has_track_scope || !self.packet_quick_search.trim().is_empty()) && !raw {
            self.applied_filter_row(ui, ctx, matched, total);
        }
    }

    fn workspace_tabs(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if let Some(view) = workbench_bar::segmented_tabs(
            ui,
            self.main_view,
            &[
                (MainView::Topology, crate::i18n::tr(ctx, "Topology", "拓扑")),
                (MainView::Packets, crate::i18n::tr(ctx, "Packets", "报文")),
                (
                    MainView::Diagnostics,
                    crate::i18n::tr(ctx, "Diagnostics", "连接与诊断"),
                ),
            ],
            false,
        ) {
            self.clear_analysis_origin(ctx);
            self.switch_main_view(ctx, view);
        }
    }

    fn workspace_actions(
        &mut self,
        ui: &mut egui::Ui,
        args: WorkspaceActions,
    ) -> topology_ui::ViewMenuOutcome {
        if args.raw {
            self.all_packets_status(ui);
            return topology_ui::ViewMenuOutcome::default();
        }
        let lang = crate::i18n::current(ui.ctx());
        let label = Self::filter_button_label(lang, args.count);
        if theme::Disclosure::new(&label, theme::metrics::Size::Regular)
            .quiet()
            .show(ui, self.filter_panel_open)
            .clicked()
        {
            self.filter_panel_open = !self.filter_panel_open;
        }
        self.investigation_buttons(ui);
        let outcome = if args.show_topology_controls {
            topology_ui::show_view_menu(
                ui,
                self.cached_topology_graph(),
                args.has_active_filter,
                self.can_compare_periods(),
            )
        } else {
            topology_ui::ViewMenuOutcome::default()
        };

        if args.inline_packet_search {
            if self.can_pause_packet_list() {
                self.packet_pause_button_regular(ui);
            }
            if self.scoped_packets() {
                self.packet_scope_button_regular(ui, false);
            }
        }

        if args.count == 0
            && self.track_scope == TrackScope::Overall
            && self.packet_quick_search.trim().is_empty()
            && !self.filter_panel_open
            && self.main_view == MainView::Packets
        {
            if let Some(n) = args.matched {
                let count_label = Self::frames_count_label(lang, n as u64);
                let min_w = if args.inline_packet_search {
                    theme::metrics::Size::Compact.text_width(ui, &count_label) + 4.0
                } else {
                    110.0
                };
                if ui.available_width() >= min_w {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(count_label)
                                .font(theme::numeric(theme::CAPTION_TEXT_SIZE))
                                .color(theme::MUTED),
                        )
                        .truncate(),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Packets in current scope",
                        "当前范围内的报文数",
                    ));
                }
            }
        }

        if args.inline_diagnostics {
            theme::control_row(ui);
            let supports_review = self
                .viewport_provider
                .as_ref()
                .is_some_and(|p| p.supports_review());
            if supports_review && !self.diagnostics_summary {
                self.review_actions(ui);
            } else if let Some(action) = self.show_analysis_report_header(ui) {
                let ctx = ui.ctx().clone();
                self.handle_analysis_report_action(&ctx, action);
            }
        }

        outcome
    }

    fn applied_filter_row(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        matched: Option<usize>,
        total: Option<usize>,
    ) {
        // Keep the exact toolbar and chip hit targets while counts
        // resolve. Swapping in a shorter row used to move a live
        // edge out from under a press before pointer-up.
        let relations = self
            .viewport_provider
            .is_none()
            .then(|| self.current_relations(ui.ctx()));
        let track_scope_label =
            (self.track_scope != TrackScope::Overall).then(|| self.track_scope_label());
        let quick_search = (!self.packet_quick_search.trim().is_empty())
            .then_some(self.packet_quick_search.trim());
        let exclude_disabled_reason = self.topology_exclude_disabled_reason();
        let outcome = workbench_integration::show_active_filter_banner_with_options(
            ui,
            self.session_generation,
            &self.packet_filters,
            workbench_integration::ActiveBannerConfig {
                matched,
                total,
                on_topology: self.main_view == MainView::Topology,
                track_scope_label: track_scope_label.as_deref(),
                quick_search,
                exclude_disabled_reason,
            },
            &|ip| relations.as_ref()?.resolve_ip_str(ip),
        );
        self.apply_filter_outcome(ctx, outcome.filter_outcome);
        if outcome.clear_quick_search {
            self.packet_quick_search.clear();
            self.rebuild_filter();
            workbench_integration::invalidate(ctx, self.session_generation);
            ctx.request_repaint();
        }
        if outcome.clear_track_scope {
            self.set_scope(TrackScope::Overall);
            self.rebuild_filter();
            ctx.request_repaint();
        }
        if outcome.exclude_selection {
            self.apply_topology_action(
                ctx,
                topology_ui::TopologyInteractiveAction::ExcludeSelection,
            );
        }
        if outcome.jump_to_packets {
            self.switch_to_packets(ctx);
        }
    }

    // Browsing the full recording temporarily bypasses every condition.
    // Keep the query intact, but never present it as the active result set.
    fn all_packets_status(&self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        self.packet_scope_button_regular(ui, true);
        let count =
            if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local()) {
                provider.local_frame_count()
            } else {
                let index = self.all_packet_section_index(ui.ctx());
                let rows = index
                    .as_ref()
                    .map(|index| index.lock().expect("all packet index lock"));
                self.arrival_rows(rows.as_deref()).len as u64
            };
        let label = if lang.is_en() {
            format!("All Packets · {} frames", theme::grouped_u64(count))
        } else {
            format!("全部报文 · {} 帧", theme::grouped_u64(count))
        };
        ui.add(
            egui::Label::new(
                egui::RichText::new(label)
                    .font(theme::numeric(theme::CAPTION_TEXT_SIZE))
                    .color(theme::INK),
            )
            .truncate(),
        )
        .on_hover_text(crate::i18n::t(
            lang,
            "All packets retained in this recording section, including frames without timestamps. Return to restore track, time, and filter criteria.",
            "当前记录段中保留的全部报文，包含没有时间戳的帧。返回后恢复轨道、时间和筛选条件。",
        ));
    }

    fn packet_scope_tooltip(lang: crate::i18n::Language, show_all: bool) -> &'static str {
        if show_all {
            crate::i18n::t(
                lang,
                "Restore previous track, time range, and filter criteria",
                "恢复之前的轨道、时段和筛选条件",
            )
        } else {
            crate::i18n::t(
                lang,
                "Temporarily view the full section without clearing filters",
                "暂时查看整段，不清空筛选条件",
            )
        }
    }

    fn toggle_show_all_packets(&self, ctx: &egui::Context, response: &egui::Response, show_all: bool) {
        response.surrender_focus();
        let id = egui::Id::new(("show-all-packets", self.session_generation));
        ctx.data_mut(|data| data.insert_temp(id, !show_all));
        ctx.request_repaint();
    }

    fn packet_scope_button_regular(&self, ui: &mut egui::Ui, show_all: bool) {
        let lang = crate::i18n::current(ui.ctx());
        let scoped = self.scoped_packets();
        let label = if show_all {
            crate::i18n::t(lang, "Back to Filtered", "返回筛选结果")
        } else {
            crate::i18n::t(lang, "All Packets", "全部报文")
        };
        if show_all || scoped {
            let response = ui
                .add(theme::control_button(label))
                .on_hover_text(Self::packet_scope_tooltip(lang, show_all));
            if response.clicked() {
                self.toggle_show_all_packets(ui.ctx(), &response, show_all);
            }
        }
    }

    fn packet_scope_button_compact(&self, ui: &mut egui::Ui, show_all: bool) {
        let lang = crate::i18n::current(ui.ctx());
        let scoped = self.scoped_packets();
        let label = if show_all {
            crate::i18n::t(lang, "Back to Filtered", "返回筛选结果")
        } else {
            crate::i18n::t(lang, "All Packets", "全部报文")
        };
        if show_all || scoped {
            let response = workbench_bar::action(ui, label, true)
                .on_hover_text(Self::packet_scope_tooltip(lang, show_all));
            if response.clicked() {
                self.toggle_show_all_packets(ui.ctx(), &response, show_all);
            }
        }
    }

    fn packet_pause_button_regular(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let paused = self.live_list_motion.manual_pause;
        let toggle_label = if paused {
            crate::i18n::t(lang, "Resume", "继续实时")
        } else {
            crate::i18n::t(lang, "Pause", "暂停刷新")
        };
        let toggle = ui
            .add(theme::control_button(toggle_label))
            .on_hover_text(if paused {
                crate::i18n::t(
                    lang,
                    "Unfreeze packet list and jump to latest packets",
                    "解除列表冻结并回到最新报文",
                )
            } else {
                crate::i18n::t(
                    lang,
                    "Freeze list scrolling for reading while capture continues",
                    "冻结列表滚动以便阅读，后台继续采集",
                )
            });
        if toggle.clicked() {
            self.toggle_packet_list_pause(ui.ctx(), paused);
        }
    }

    fn toggle_packet_list_pause(&mut self, ctx: &egui::Context, paused: bool) {
        if paused {
            self.live_list_motion.resume_live_following();
            if let Some(provider) = self.viewport_provider.as_mut() {
                provider.set_detached_browsing(false);
            }
        } else {
            self.live_list_motion.manual_pause = true;
        }
        ctx.request_repaint();
    }

    fn scoped_packets(&self) -> bool {
        self.has_active_packet_filters()
            || self.track_scope != TrackScope::Overall
            || self.selection.is_some()
    }

    pub(super) fn packet_search_toolbar(&mut self, ui: &mut egui::Ui) {
        if ui
            .ctx()
            .data_mut(|d| d.remove_temp::<bool>(egui::Id::new(INLINE_PACKET_SEARCH_ID)))
            .unwrap_or(false)
        {
            return;
        }
        let lang = crate::i18n::current(ui.ctx());
        let can_pause = self.can_pause_packet_list();
        let scoped = self.scoped_packets();
        let mut width = 0.;
        if scoped {
            width +=
                workbench_bar::action_width(ui, crate::i18n::t(lang, "All Packets", "全部报文"));
        }
        if can_pause {
            let pause_w =
                workbench_bar::action_width(ui, crate::i18n::t(lang, "Pause", "暂停刷新"));
            let resume_w =
                workbench_bar::action_width(ui, crate::i18n::t(lang, "Resume", "继续实时"));
            width += pause_w.max(resume_w) + workbench_bar::TIGHT;
        }
        let mut row = workbench_bar::CompactBar::sized(
            ui,
            "packet-search-toolbar",
            width,
            theme::metrics::Size::Compact,
        );
        self.packet_quick_search_bar(&mut row.leading);
        let ui = &mut row.trailing;
        if scoped {
            self.packet_scope_button_compact(ui, false);
        }
        if can_pause {
            let paused = self.live_list_motion.manual_pause;
            let toggle_label = if paused {
                crate::i18n::t(lang, "Resume", "继续实时")
            } else {
                crate::i18n::t(lang, "Pause", "暂停刷新")
            };
            let toggle = workbench_bar::action(ui, toggle_label, true).on_hover_text(if paused {
                crate::i18n::t(
                    lang,
                    "Unfreeze packet list and jump to latest packets",
                    "解除列表冻结并回到最新报文",
                )
            } else {
                crate::i18n::t(
                    lang,
                    "Freeze list scrolling for reading while capture continues",
                    "冻结列表滚动以便阅读，后台继续采集",
                )
            });
            if toggle.clicked() {
                let ctx = ui.ctx().clone();
                self.toggle_packet_list_pause(&ctx, paused);
            }
        }
    }

    fn packet_quick_search_inline(&mut self, ui: &mut egui::Ui, total_width: f32) {
        let lang = crate::i18n::current(ui.ctx());
        let search_id = egui::Id::new(("packet-quick-search", self.session_generation));
        let ime_active = crate::theme::ime_composition_active(ui.ctx(), search_id);
        let escape = !ime_active
            && ui.memory(|m| m.had_focus_last_frame(search_id))
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        let clear = !self.packet_quick_search.is_empty();
        let hint = crate::i18n::t(
            lang,
            "Search protocol, IP, port, or keyword",
            "查找协议、IP、端口或关键词",
        );
        let (mut response, clicked_clear) = ui
            .scope(|ui| {
                ui.spacing_mut().item_spacing.x = theme::DENSE_GAP;
                let field_w = if clear {
                    (total_width - theme::CONTROL_HEIGHT - theme::DENSE_GAP).max(1.0)
                } else {
                    total_width.max(1.0)
                };
                let resp = ui
                    .add_sized(
                        [field_w, theme::CONTROL_HEIGHT],
                        theme::metrics::Size::Regular
                            .field(&mut self.packet_quick_search)
                            .id(search_id)
                            .hint_text(hint),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Search by protocol, address, :port, or keyword (Esc to clear)",
                        "按协议、地址、:端口或关键词查找，Esc 清空",
                    ));
                let cleared = clear
                    && ui
                        .add_sized(
                            [theme::CONTROL_HEIGHT, theme::CONTROL_HEIGHT],
                            theme::control_button(
                                egui::RichText::new("×")
                                    .size(theme::CONTROL_TEXT_SIZE)
                                    .color(theme::MUTED),
                            )
                            .frame(false),
                        )
                        .on_hover_text(crate::i18n::t(lang, "Clear search", "清除查找内容"))
                        .clicked();
                (resp, cleared)
            })
            .inner;
        if ime_active && response.lost_focus() {
            response.request_focus();
        }
        if clicked_clear || escape {
            if !self.packet_quick_search.is_empty() {
                self.packet_quick_search.clear();
                response.mark_changed();
                response.request_focus();
            } else {
                response.surrender_focus();
            }
        }
        if std::mem::take(&mut self.packet_quick_search_focus) {
            response.request_focus();
        }
        if response.changed() {
            self.rebuild_filter();
            workbench_integration::invalidate(ui.ctx(), self.session_generation);
            ui.ctx().request_repaint();
        }
    }

    fn packet_quick_search_bar(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let search_id = egui::Id::new(("packet-quick-search", self.session_generation));
        let response = workbench_bar::search_edit(
            ui,
            search_id,
            &mut self.packet_quick_search,
            crate::i18n::t(
                lang,
                "Search protocol, IP, port, or keyword",
                "查找协议、IP、端口或关键词",
            ),
            theme::CAPTION_TEXT_SIZE,
        )
        .on_hover_text(crate::i18n::t(
            lang,
            "Search by protocol, address, :port, or keyword (Esc to clear)",
            "按协议、地址、:端口或关键词查找，Esc 清空",
        ));
        if std::mem::take(&mut self.packet_quick_search_focus) {
            response.request_focus();
        }
        if response.changed() {
            self.rebuild_filter();
            workbench_integration::invalidate(ui.ctx(), self.session_generation);
            ui.ctx().request_repaint();
        }
    }

    pub(super) fn show_all_packets(&self, ctx: &egui::Context) -> bool {
        if !self.scoped_packets() {
            return false;
        }
        ctx.data(|data| {
            data.get_temp::<bool>(egui::Id::new(("show-all-packets", self.session_generation)))
        })
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_all_packets_clears_lock_trap_when_filters_and_selections_clear() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load_source(
            source::sample(),
            "sample".into(),
            ViewedSource::Example("sample"),
        );
        app.main_view = MainView::Packets;
        app.selection = Some((0.0, 1.0));
        assert!(app.scoped_packets());

        let id = egui::Id::new(("show-all-packets", app.session_generation));
        ctx.data_mut(|d| d.insert_temp(id, true));
        assert!(app.show_all_packets(&ctx));

        // Clearing selection/filters while temp bool is true must never leave Packets trapped.
        app.selection = None;
        assert!(!app.scoped_packets());
        assert!(!app.show_all_packets(&ctx));

        // Rendering navigation also purges the stale temp bool so adding a new selection starts filtered.
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 320.0))),
                ..Default::default()
            },
            |ctx| app.show_workspace_navigation(ctx),
        );
        app.selection = Some((0.0, 1.0));
        assert!(!app.show_all_packets(&ctx));
    }

    #[test]
    fn inline_packets_and_diagnostics_render_on_primary_bar_and_fallback_when_narrow() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.load_source(
            source::sample(),
            "sample".into(),
            ViewedSource::Example("sample"),
        );

        // 1. Desktop width Packets tab renders inline search on Row 1 and suppresses Row 2.
        app.main_view = MainView::Packets;
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 480.0))),
                ..Default::default()
            },
            |ctx| {
                app.show_workspace_navigation(ctx);
                assert!(
                    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(INLINE_PACKET_SEARCH_ID)))
                        == Some(true)
                );
                egui::CentralPanel::default().show(ctx, |ui| {
                    let before_y = ui.cursor().top();
                    app.packet_search_toolbar(ui);
                    assert_eq!(ui.cursor().top(), before_y, "Row 2 must be skipped when inline");
                });
            },
        );

        // 2. Narrow width (< 640pt) falls back cleanly to Row 2 packet_search_toolbar.
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(500.0, 480.0))),
                ..Default::default()
            },
            |ctx| {
                app.show_workspace_navigation(ctx);
                assert!(
                    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(INLINE_PACKET_SEARCH_ID)))
                        .is_none()
                );
                egui::CentralPanel::default().show(ctx, |ui| {
                    let before_y = ui.cursor().top();
                    app.packet_search_toolbar(ui);
                    assert!(
                        ui.cursor().top() > before_y,
                        "Row 2 fallback must render on narrow window"
                    );
                });
            },
        );

        // 3. Desktop width Diagnostics tab sets pa-inline-diagnostics-bar-rendered on Row 1.
        app.main_view = MainView::Diagnostics;
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 480.0))),
                ..Default::default()
            },
            |ctx| {
                app.show_workspace_navigation(ctx);
                assert!(
                    ctx.data(|d| d.get_temp::<bool>(egui::Id::new(INLINE_DIAGNOSTICS_BAR_ID)))
                        == Some(true)
                );
            },
        );
    }
}
