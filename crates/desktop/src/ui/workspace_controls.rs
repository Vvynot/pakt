//! Navigation and packet tools shared by local, file and remote sessions.
//! Scope and filter mutations still use the analyzer's existing commands.
use super::*;
use protocol_analyzer_paged_history::topology::Mode as TopologyMode;

struct WorkspaceActions<'a> {
    raw: bool,
    count: usize,
    matched: Option<usize>,
    show_topology_controls: bool,
    inline_mode_visible: bool,
    has_active_filter: bool,
    active_protocols: &'a [String],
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

    pub(super) fn show_workspace_navigation_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let generation = self.session_generation;
        workbench_integration::sync_packet_filter(ctx, generation, &self.packet_filters);
        let count = workbench_integration::active_condition_count(ctx, generation);
        let has_track_scope = self.track_scope != TrackScope::Overall;
        let has_quick_search = !self.packet_quick_search.trim().is_empty();
        let raw = self.main_view == MainView::Packets && self.show_all_packets(ctx);
        let (matched, total) = if raw {
            (None, None)
        } else {
            self.workbench_frame_counts()
        };
        let show_topology_controls =
            self.main_view == MainView::Topology && !raw && !self.investigation.comparing;
        if show_topology_controls {
            self.paged_map.mode = self.paged_map.options.mode;
            topology_ui::indexed::activate(ctx, &self.paged_map.options);
        }
        let active_protocols = if show_topology_controls {
            workbench_integration::active_topology_selections(ctx, generation).2
        } else {
            Vec::new()
        };
        let has_active_filter = count > 0 || has_track_scope || has_quick_search;
        let mut topology_action = None;
        ui.horizontal(|ui| {
            theme::control_row(ui);
            self.workspace_tabs(ui, ctx);
            let mut inline_mode_visible = false;
            let min_w = if (self.paged_map.options.related_only && has_active_filter) || count > 0 {
                520.0
            } else {
                460.0
            };
            if show_topology_controls && ui.available_width() >= min_w {
                inline_mode_visible = true;
                ui.add_space(6.0);
                self.topology_mode_segments(ui, ctx);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                topology_action = self.workspace_actions(
                    ui,
                    WorkspaceActions {
                        raw,
                        count,
                        matched,
                        show_topology_controls,
                        inline_mode_visible,
                        has_active_filter,
                        active_protocols: &active_protocols,
                    },
                );
            });
        });
        if show_topology_controls {
            self.paged_map.options = topology_ui::indexed::options(ctx);
            self.paged_map.mode = self.paged_map.options.mode;
        }
        let count = if let Some(action) = topology_action {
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

    fn topology_mode_segments(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let current = self.paged_map.options.mode;
        if let Some(next) = workbench_bar::segmented_tabs(
            ui,
            current,
            &[
                (
                    TopologyMode::Application,
                    crate::i18n::tr(ctx, "App", "应用"),
                ),
                (TopologyMode::Ip, "IP"),
                (TopologyMode::Port, crate::i18n::tr(ctx, "Port", "端口")),
            ],
            true,
        ) {
            if next != current {
                self.paged_map.options.mode = next;
                self.paged_map.options.page = 0;
                self.paged_map.mode = next;
                topology_ui::indexed::activate(ctx, &self.paged_map.options);
                ctx.request_repaint();
            }
        }
    }

    fn workspace_actions(
        &mut self,
        ui: &mut egui::Ui,
        args: WorkspaceActions<'_>,
    ) -> Option<topology_ui::TopologyInteractiveAction> {
        if args.raw {
            self.all_packets_status(ui);
            return None;
        }
        let lang = crate::i18n::current(ui.ctx());
        let label = if args.count == 0 {
            crate::i18n::t(lang, "Filter", "筛选").to_owned()
        } else if lang.is_en() {
            format!("Filter ({})", args.count)
        } else {
            format!("筛选 ({})", args.count)
        };
        if theme::Disclosure::new(&label, theme::metrics::Size::Regular)
            .quiet()
            .show(ui, self.filter_panel_open)
            .clicked()
        {
            self.filter_panel_open = !self.filter_panel_open;
        }
        self.investigation_buttons(ui);
        let topology_action = if args.show_topology_controls {
            topology_ui::show_view_menu(
                ui,
                self.cached_topology_graph(),
                args.has_active_filter,
                args.active_protocols,
                args.inline_mode_visible,
            )
        } else {
            None
        };
        if args.count == 0
            && self.track_scope == TrackScope::Overall
            && self.packet_quick_search.trim().is_empty()
            && !self.filter_panel_open
            && self.main_view == MainView::Packets
            && ui.available_width() >= 110.0
        {
            if let Some(n) = args.matched {
                let label = if lang.is_en() {
                    format!("{} frames", theme::grouped_u64(n as u64))
                } else {
                    format!("{} 帧", theme::grouped_u64(n as u64))
                };
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(label)
                            .size(theme::CAPTION_TEXT_SIZE)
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
        topology_action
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
        self.packet_scope_button(ui, true);
        let count = if let Some(provider) = self.viewport_provider.as_ref().filter(|p| p.is_local())
        {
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
                    .size(theme::CAPTION_TEXT_SIZE)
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

    fn packet_scope_button(&self, ui: &mut egui::Ui, show_all: bool) {
        let lang = crate::i18n::current(ui.ctx());
        let scoped = self.scoped_packets();
        let label = if show_all {
            crate::i18n::t(lang, "Back to Filtered", "返回筛选结果")
        } else {
            crate::i18n::t(lang, "All Packets", "全部报文")
        };
        if show_all || scoped {
            let response = workbench_bar::action(ui, label, true).on_hover_text(if show_all {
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
            });
            if response.clicked() {
                response.surrender_focus();
                let id = egui::Id::new(("show-all-packets", self.session_generation));
                ui.ctx().data_mut(|data| data.insert_temp(id, !show_all));
                ui.ctx().request_repaint();
            }
        }
    }

    fn scoped_packets(&self) -> bool {
        self.has_active_packet_filters()
            || self.track_scope != TrackScope::Overall
            || self.selection.is_some()
    }

    pub(super) fn packet_search_toolbar(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let can_pause = self.is_actively_streaming()
            && self.follow_live
            && self.selection.is_none()
            && !self.replay_active;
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
        let mut row = workbench_bar::CompactBar::new(ui, "packet-search-toolbar", width);
        self.packet_quick_search_bar(&mut row.leading);
        let ui = &mut row.trailing;
        if scoped {
            self.packet_scope_button(ui, false);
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
                if paused {
                    self.live_list_motion.resume_live_following();
                    if let Some(provider) = self.viewport_provider.as_mut() {
                        provider.set_detached_browsing(false);
                    }
                } else {
                    self.live_list_motion.manual_pause = true;
                }
                ui.ctx().request_repaint();
            }
        }
    }

    fn packet_quick_search_bar(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let search_id = ui.make_persistent_id(("packet-quick-search", self.session_generation));
        let response = workbench_bar::search_edit(
            ui,
            search_id,
            &mut self.packet_quick_search,
            crate::i18n::t(
                lang,
                "Search protocol, IP, port, or keyword",
                "查找协议、IP、端口或关键词",
            ),
            theme::CONTROL_TEXT_SIZE,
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
        ctx.data(|data| {
            data.get_temp::<bool>(egui::Id::new(("show-all-packets", self.session_generation)))
        })
        .unwrap_or(false)
    }
}
