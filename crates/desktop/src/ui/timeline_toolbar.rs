//! Primary toolbar and replay controls. Each row owns its spacing and
//! reserves aligned slots before asking the analyzer to change a view.
use super::*;

fn shortcuts_hint(ctx: &egui::Context) -> &'static str {
    crate::i18n::tr(
        ctx,
        "Space Play/Pause · ↑↓ Navigate Packets · Enter Details · F Focus Selection · Esc Close",
        "Space 播放/暂停 · ↑↓ 切换报文 · Enter 详情 · F 定位选区 · Esc 关闭",
    )
}

impl Analyzer {
    fn tracks_label(&mut self, ctx: &egui::Context) -> String {
        let lang = crate::i18n::current(ctx);
        let local_paged = self
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.is_local());
        if !local_paged {
            IndexedCatalog::refresh(&mut self.indexed_catalog, &self.session);
        }
        if self.timeline_tracks_expanded {
            return crate::i18n::t(lang, "Hide Tracks", "收起多轨").into();
        }
        if self.track_scope != TrackScope::Overall {
            let scope = self.track_scope_label();
            let short: String = scope.chars().take(14).collect();
            let ellipsis = if scope.chars().count() > 14 { "…" } else { "" };
            return format!(
                "{} · {short}{ellipsis}",
                crate::i18n::t(lang, "Multi-track", "多轨")
            );
        }
        if local_paged {
            return crate::i18n::t(lang, "Multi-track", "多轨").into();
        }
        let (apps, processes) = self.session_track_visibility(ctx);
        let catalog = self.indexed_catalog.as_ref().unwrap();
        let automatic = if apps {
            catalog.process_names.len()
        } else if processes {
            catalog.process_count
        } else {
            0
        };
        let visible = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .count();
        format!(
            "{} ({})",
            crate::i18n::t(lang, "Multi-track", "多轨"),
            automatic + visible
        )
    }

    pub(super) fn timeline_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            theme::control_row(ui);
            ui.spacing_mut().item_spacing.x = theme::CONTROL_GAP;
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = self.tracks_label(ui.ctx());
                let focused_track = self.track_scope != TrackScope::Overall;
                let highlighted_tracks = focused_track || self.timeline_tracks_expanded;
                let toggle = ui
                    .scope(|ui| {
                        if highlighted_tracks {
                            let widgets = &mut ui.visuals_mut().widgets;
                            widgets.inactive.weak_bg_fill = theme::SELECTION;
                            widgets.inactive.bg_fill = theme::SELECTION;
                            widgets.inactive.bg_stroke =
                                Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 140));
                            widgets.inactive.fg_stroke = Stroke::new(1.0_f32, theme::ACCENT_STRONG);
                            widgets.hovered.weak_bg_fill = theme::with_alpha(theme::ACCENT, 34);
                            widgets.hovered.bg_fill = theme::with_alpha(theme::ACCENT, 34);
                            widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT_STRONG);
                            widgets.hovered.fg_stroke = Stroke::new(1.0_f32, theme::ACCENT_STRONG);
                        }
                        theme::Disclosure::new(&label, theme::metrics::Size::Regular)
                            .show(ui, self.timeline_tracks_expanded)
                    })
                    .inner;
                if toggle.clicked() {
                    self.timeline_tracks_expanded = !self.timeline_tracks_expanded;
                }
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    self.timeline_controls(ui)
                });
            });
        });
    }

    pub(super) fn timeline_controls(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = crate::i18n::current(&ctx);
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            theme::control_row(ui);
            ui.spacing_mut().item_spacing.x = theme::CONTROL_GAP;
            let title = ui.label(
                egui::RichText::new(crate::i18n::t(lang, "Timeline", "时间轴"))
                    .size(theme::CONTROL_TEXT_SIZE)
                    .color(theme::INK)
                    .strong(),
            );
            Self::metric_choice(ui);
            let gap = ui.spacing().item_spacing.x;
            let sections = if self.session.sections.len() > 1 {
                78. + gap
            } else {
                0.
            };
            let live = self.session.format() == "live" && self.view_is_appending();
            let primary_width = if live {
                Self::follow_width(ui, true)
            } else {
                theme::control_width(ui, crate::i18n::t(lang, "Replay", "回放")).max(
                    theme::control_width(ui, crate::i18n::t(lang, "Pause", "暂停")),
                )
            };
            let total_width = workbench_bar::text_width(
                ui,
                crate::i18n::t(lang, "8,888,888 pkts · 888.8 m", "8,888,888 条 · 888.8 分"),
            );
            let zone_divider_w = 5.0_f32;
            let trailing_reserve = if live && (!self.follow_live || self.overview_context.is_some())
            {
                workbench_bar::text_width(
                    ui,
                    crate::i18n::t(lang, "Overview Pinned", "总览已固定"),
                ) + gap
            } else {
                0.0
            } + if self.selection.is_some() {
                theme::control_width(ui, crate::i18n::t(lang, "Focus Selection", "定位选区"))
                    .max(theme::control_width(
                        ui,
                        crate::i18n::t(lang, "Previous View", "上一视图"),
                    ))
                    + theme::control_width(ui, crate::i18n::t(lang, "Clear Selection", "清除选区"))
                    + theme::DENSE_GAP
                    + gap
            } else {
                0.0
            } + if self.can_show_bookmarks_menu() {
                self.bookmarks_button_width(ui) + gap
            } else {
                0.0
            };
            let remaining = ui.available_size_before_wrap().x
                - sections
                - gap
                - primary_width
                - trailing_reserve;
            let fit = timeline_zoom::ZoomLayout::fit(
                ui,
                remaining - 2.,
                total_width + zone_divider_w + gap * 2.0,
            );
            let shortcuts = shortcuts_hint(&ctx);
            if fit.totals {
                title.on_hover_text(shortcuts);
                let totals = self.source_totals(lang);
                ui.add_sized(
                    [total_width, theme::CONTROL_HEIGHT],
                    egui::Label::new(
                        egui::RichText::new(&totals)
                            .color(theme::MUTED)
                            .font(theme::numeric(theme::CAPTION_TEXT_SIZE)),
                    )
                    .truncate(),
                )
                .on_hover_text(totals);
                let (sep, _) = ui.allocate_exact_size(
                    egui::vec2(zone_divider_w, theme::CONTROL_HEIGHT),
                    egui::Sense::hover(),
                );
                ui.painter().vline(
                    sep.center().x,
                    (sep.center().y - 7.0)..=(sep.center().y + 7.0),
                    Stroke::new(1.0_f32, theme::HAIRLINE),
                );
            } else {
                title.on_hover_ui(|ui| {
                    ui.label(self.source_totals(lang));
                    ui.weak(shortcuts);
                });
            }
            if !self.choose_section(ui) {
                return;
            }
            self.timeline_zoom_controls(ui, fit);
            self.follow_or_replay(ui, live, primary_width);
            self.selection_action(ui);
            self.bookmarks_menu(ui);
            self.inline_protocol_legend(ui);
        });
    }

    fn inline_protocol_legend(&self, ui: &mut egui::Ui) {
        const PROTOCOLS: [&str; 5] = ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"];
        let mut present = Vec::with_capacity(PROTOCOLS.len());
        if let Some(provider) = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local())
        {
            let mut counts = std::collections::BTreeMap::<&str, u64>::new();
            // Union unfiltered context + overview + viewport + protocol facets so
            // active protocols remain keyed even when the main chart is focused/filtered.
            for bins in [
                provider.frame.context_buckets.as_ref(),
                provider.overview.as_ref(),
                provider.viewport.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                for (name, series) in bins.protocols.iter() {
                    let total: u64 = series.iter().map(|&n| n as u64).sum();
                    if total > 0 {
                        *counts.entry(name.as_str()).or_default() += total;
                    }
                }
            }
            if let (Some(facets), _) = provider.protocol_facets_snapshot() {
                for (name, frames, _) in facets {
                    if *frames > 0 {
                        *counts.entry(name.as_str()).or_default() += *frames;
                    }
                }
            }
            for name in PROTOCOLS {
                if counts.get(name).copied().unwrap_or(0) > 0 {
                    present.push(name);
                }
            }
        } else if let Some(counts) = self.session.protocol_counts(self.session.active_section) {
            for name in PROTOCOLS {
                if counts.get(name).copied().unwrap_or(0) > 0 {
                    present.push(name);
                }
            }
        }
        if present.is_empty() {
            return;
        }
        let font = egui::FontId::proportional(12.0);
        let item_gap = 10.0_f32;
        let dot_r = 3.2_f32;
        let dot_text_gap = 5.0_f32;
        let galleys: Vec<_> = present
            .iter()
            .map(|&name| {
                (
                    name,
                    protocol_color(name),
                    ui.painter()
                        .layout_no_wrap(name.to_owned(), font.clone(), theme::MUTED),
                )
            })
            .collect();
        let items_w: f32 = galleys
            .iter()
            .enumerate()
            .map(|(i, (_, _, g))| {
                (if i > 0 { item_gap } else { 0.0 }) + dot_r * 2.0 + dot_text_gap + g.size().x
            })
            .sum();
        let trailing_pad = 10.0_f32;
        let min_w = items_w + trailing_pad;
        // Strictly render right-aligned inside idle trailing space so zoom/replay never shift or wrap.
        let avail = ui.available_size_before_wrap().x;
        if avail < min_w + 10.0 {
            return;
        }
        let alloc_w = (avail - 4.0).max(min_w);
        let (rect, _) =
            ui.allocate_exact_size(egui::vec2(alloc_w, theme::CONTROL_HEIGHT), egui::Sense::hover());
        if !ui.is_rect_visible(rect) {
            return;
        }
        let painter = ui.painter();
        let cy = rect.center().y;
        let start_x = rect.right() - items_w - trailing_pad;
        let mut x = start_x;
        for (i, (_, color, galley)) in galleys.into_iter().enumerate() {
            if i > 0 {
                x += item_gap;
            }
            painter.circle_filled(Pos2::new(x + dot_r, cy), dot_r, color);
            x += dot_r * 2.0 + dot_text_gap;
            let text_w = galley.size().x;
            painter.galley(Pos2::new(x, cy - galley.size().y * 0.5), galley, theme::MUTED);
            x += text_w;
        }
        // Subtle hairline separator between the unified protocol legend and Multi-Track button.
        painter.vline(
            rect.right() - 2.0,
            (cy - 7.0)..=(cy + 7.0),
            Stroke::new(1.0_f32, theme::HAIRLINE),
        );
    }

    fn metric_choice(ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let pps = crate::i18n::t(lang, "pkt/s", "包/秒");
        let bps = crate::i18n::t(lang, "B/s", "字节/秒");
        let mut rate_metric = timeline_ui::timeline_metric(ui.ctx());
        let width = theme::control_width(ui, pps).max(theme::control_width(ui, bps))
            + ui.spacing().icon_width
            + ui.spacing().icon_spacing;
        theme::controls::combo("timeline-rate-metric")
            .selected_text(match rate_metric {
                timeline_ui::TimelineMetric::PacketsPerSecond => pps,
                timeline_ui::TimelineMetric::BytesPerSecond => bps,
            })
            .width(width.max(76.0))
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut rate_metric,
                    timeline_ui::TimelineMetric::PacketsPerSecond,
                    pps,
                );
                ui.selectable_value(
                    &mut rate_metric,
                    timeline_ui::TimelineMetric::BytesPerSecond,
                    bps,
                );
            });
        if rate_metric != timeline_ui::timeline_metric(ui.ctx()) {
            timeline_ui::set_timeline_metric(ui.ctx(), rate_metric);
            presentation::change(ui.ctx(), |v| {
                v.bytes = rate_metric == timeline_ui::TimelineMetric::BytesPerSecond
            });
            ui.ctx().request_repaint();
        }
    }

    fn source_totals(&self, lang: crate::i18n::Language) -> String {
        let section_count = self
            .session
            .protocol_counts(self.session.active_section)
            .map_or(0, |counts| counts.values().sum());
        let local = self
            .viewport_provider
            .as_ref()
            .filter(|provider| provider.is_local());
        let count = theme::grouped_u64(local.map_or(section_count as u64, |provider| {
            provider.local_frame_count()
        }));
        let dur = format_duration_localized(
            lang,
            local.map_or_else(
                || self.session.duration(),
                |provider| provider.bounds.duration_seconds(),
            ),
        );
        if lang.is_en() {
            format!("{count} pkts · {dur}")
        } else {
            format!("{count} 条 · {dur}")
        }
    }

    fn follow_width(ui: &egui::Ui, recording: bool) -> f32 {
        let lang = crate::i18n::current(ui.ctx());
        theme::control_width(ui, crate::i18n::t(lang, "Follow Live", "跟随最新")).max(
            theme::control_width(ui, crate::i18n::t(lang, "Jump to Latest", "回到最新")),
        ) + if recording { 14. } else { 0. }
    }

    fn choose_section(&mut self, ui: &mut egui::Ui) -> bool {
        let lang = crate::i18n::current(ui.ctx());
        if self.session.sections.len() > 1 {
            let mut selected = self.session.active_section;
            let section_label = |s: u32| {
                if lang.is_en() {
                    format!("Sec {s}")
                } else {
                    format!("段 {s}")
                }
            };
            theme::controls::combo("capture-section")
                .width(78.0)
                .truncate()
                .selected_text(section_label(selected))
                .show_ui(ui, |ui| {
                    for section in &self.session.sections {
                        ui.selectable_value(&mut selected, *section, section_label(*section));
                    }
                })
                .response
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Each capture section uses an independent clock",
                    "每个捕获段使用独立时钟",
                ));
            if selected != self.session.active_section {
                if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
                    if let Err(error) = provider.select_local_section(selected) {
                        provider.error = Some(error);
                        return false;
                    }
                    timeline_ui::set_remote_timeline_frame(ui.ctx(), Some(provider.frame.clone()));
                    ui.ctx().request_repaint();
                }
                self.session.select_section(selected);
                self.paged_map = Default::default();
                self.review = Default::default();
                self.investigation = Default::default();
                self.topology_hover_frac = None;
                self.detail_snapshot = None;
                self.drawer_open = false;
                self.track_scope = TrackScope::Overall;
                self.overview_context = None;
                self.selection = None;
                self.focused_selection = None;
                self.selected = None;
                self.selected_field = None;
                self.playing = false;
                self.replay_active = false;
                self.playback_list_follow = true;
                self.timeline_press = None;
                self.drag_start = None;
                self.drag_handle = None;
                self.pan_origin = None;
                self.overview_drag = None;
                self.track_drag_start = None;
                self.track_drag_projection = None;
                self.replay_cursor = None;
                self.view_span_draft = None;
                self.view_span_focus = false;
                self.view_span_error = false;
                self.playhead = self.timeline_duration();
                if self.follow_live {
                    self.publish_live_frame_in_section();
                } else {
                    self.live_frame = None;
                    self.view = (0.0, self.playhead.max(0.001));
                }
                self.previous_view = None;
                self.rebuild_filter();
            }
        }

        true
    }

    fn follow_or_replay(&mut self, ui: &mut egui::Ui, live: bool, btn_w: f32) {
        let lang = crate::i18n::current(ui.ctx());
        if live {
            let both_following = self.follow_live && self.overview_context.is_none();
            let actively_capturing = self.is_actively_streaming();
            let show_dot = actively_capturing || both_following;
            let label = if both_following {
                crate::i18n::t(lang, "Follow Live", "跟随最新")
            } else {
                crate::i18n::t(lang, "Jump to Latest", "回到最新")
            };
            let resp = ui
                .scope(|ui| {
                    if both_following {
                        let live_fill = Color32::from_rgb(235, 250, 245);
                        let live_hover = Color32::from_rgb(220, 245, 237);
                        let live_active = Color32::from_rgb(204, 238, 227);
                        let widgets = &mut ui.visuals_mut().widgets;
                        widgets.inactive.weak_bg_fill = live_fill;
                        widgets.inactive.bg_fill = live_fill;
                        widgets.inactive.bg_stroke =
                            Stroke::new(1.0_f32, theme::with_alpha(TEAL, 115));
                        widgets.hovered.weak_bg_fill = live_hover;
                        widgets.hovered.bg_fill = live_hover;
                        widgets.hovered.bg_stroke = Stroke::new(1.0_f32, TEAL);
                        widgets.active.weak_bg_fill = live_active;
                        widgets.active.bg_fill = live_active;
                        widgets.active.bg_stroke = Stroke::new(1.0_f32, TEAL);
                    }
                    let text_color = if both_following {
                        TEAL
                    } else {
                        theme::INK
                    };
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        label,
                        if show_dot { 11.0 } else { 0.0 },
                        egui::TextFormat::simple(
                            egui::FontId::proportional(theme::CONTROL_TEXT_SIZE),
                            text_color,
                        ),
                    );
                    ui.add_sized([btn_w, theme::CONTROL_HEIGHT], theme::control_button(job))
                })
                .inner
                .on_hover_text(if both_following {
                    crate::i18n::t(
                        lang,
                        "Pin the main viewport while capture continues in background",
                        "固定主视窗，继续后台采集",
                    )
                } else {
                    crate::i18n::t(
                        lang,
                        "Return main chart and overview to the latest packets",
                        "主图和总览回到最新报文",
                    )
                });
            if show_dot {
                let reduced = reduce_workbench_motion(ui.ctx());
                let pulse = if reduced || !actively_capturing {
                    1.0_f32
                } else {
                    let t = ui.input(|i| i.time) as f32;
                    0.45 + 0.55 * ((t * 3.5).sin() * 0.5 + 0.5)
                };
                let dot_base = if both_following { TEAL } else { theme::ACTIVE };
                let dot_center = Pos2::new(resp.rect.left() + 8.0, resp.rect.center().y);
                let halo_alpha = (pulse * 72.0).round().clamp(0.0, 255.0) as u8;
                let core_alpha = (160.0 + pulse * 95.0).round().clamp(0.0, 255.0) as u8;
                ui.painter().circle_filled(
                    dot_center,
                    4.8,
                    theme::with_alpha(dot_base, halo_alpha),
                );
                ui.painter().circle_filled(
                    dot_center,
                    2.8,
                    theme::with_alpha(dot_base, core_alpha),
                );
            }
            if resp.clicked() {
                if both_following {
                    self.follow_live = false;
                    self.live_frame = None;
                    self.magnetic_live_ready = false;
                    self.magnetic_pan_overscroll = 0.0;
                } else {
                    self.return_to_latest();
                }
            }
            if !both_following {
                let status_text = if self.follow_live {
                    crate::i18n::t(lang, "Overview Pinned", "总览已固定")
                } else {
                    crate::i18n::t(lang, "History View", "历史视窗")
                };
                let status_w = workbench_bar::text_width(ui, status_text);
                if ui.available_size_before_wrap().x >= status_w {
                    ui.add_sized(
                        [status_w, theme::CONTROL_HEIGHT],
                        egui::Label::new(
                            egui::RichText::new(status_text)
                                .color(theme::MUTED)
                                .size(theme::CAPTION_TEXT_SIZE),
                        ),
                    );
                }
            }
        } else if ui
            .add_enabled(
                self.can_replay(),
                theme::control_button(if self.playing {
                    crate::i18n::t(lang, "Pause", "暂停")
                } else {
                    crate::i18n::t(lang, "Replay", "回放")
                })
                .min_size(egui::vec2(btn_w, theme::CONTROL_HEIGHT)),
            )
            .on_hover_text(shortcuts_hint(ui.ctx()))
            .clicked()
        {
            if self.playing {
                self.playing = false;
            } else {
                self.replay_start();
            }
            self.replay_active = true;
            self.rebuild_filter();
        }
    }

    fn selection_action(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        if self.selection.is_some() && !self.selection_editing() {
            let nav_w =
                theme::control_width(ui, crate::i18n::t(lang, "Focus Selection", "定位选区")).max(
                    theme::control_width(ui, crate::i18n::t(lang, "Previous View", "上一视图")),
                ) + theme::control_width(ui, crate::i18n::t(lang, "Clear Selection", "清除选区"))
                    + theme::DENSE_GAP;
            let (rect, _) = ui.allocate_exact_size(
                egui::vec2(nav_w, theme::CONTROL_HEIGHT),
                egui::Sense::hover(),
            );
            ui.allocate_new_ui(
                egui::UiBuilder::new()
                    .max_rect(rect)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                |ui| self.timeline_selection_navigation(ui),
            );
        } else {
            self.timeline_selection_navigation(ui);
        }
    }

    pub(super) fn replay_controls(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let (start, end) = self.replay_bounds();
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            theme::control_row(ui);
            if ui
                .add(theme::control_button(crate::i18n::t(lang, "Start", "从头")))
                .clicked()
            {
                self.replay_seek(start);
                ui.ctx().request_repaint();
            }
            let step_ready = !self.packet_query_pending()
                && !self
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|provider| provider.is_local() && provider.step_pending());
            if ui
                .add_enabled(step_ready, theme::control_button("◀"))
                .on_hover_text(crate::i18n::t(lang, "Previous frame", "上一帧"))
                .clicked()
            {
                self.replay_step(false);
                ui.ctx().request_repaint();
            }
            if ui
                .add_enabled(step_ready, theme::control_button("▶"))
                .on_hover_text(crate::i18n::t(lang, "Next frame", "下一帧"))
                .clicked()
            {
                self.replay_step(true);
                ui.ctx().request_repaint();
            }
            let clock = self.clock_span((self.playhead, end), 3, false, " / ");
            let font = egui::FontId::proportional(theme::CAPTION_TEXT_SIZE);
            let measure = |text: &str| {
                ui.fonts(|fonts| {
                    fonts
                        .layout_no_wrap(text.to_owned(), font.clone(), theme::MUTED)
                        .size()
                        .x
                })
                .ceil()
            };
            let available = ui.available_size_before_wrap().x;
            let cross_date = capture_clock::spans_dates(
                capture_clock::relative_ns(self.clock_origin(), start),
                capture_clock::relative_ns(self.clock_origin(), end),
            );
            let clock_width = measure(if cross_date {
                "9999-12-31 23:59:59.999 / 9999-12-31 23:59:59.999"
            } else {
                "23:59:59.999 / 23:59:59.999"
            });
            let frame_width = measure("#9999999999");
            ui.spacing_mut().slider_width = if available >= 650.0 {
                160.0
            } else if available >= 450.0 {
                100.0
            } else {
                44.0
            };
            let mut time = self.playhead.clamp(start, end);
            let playhead = egui::Slider::new(&mut time, start..=end.max(start + f64::EPSILON))
                .show_value(false)
                .trailing_fill(true);
            if ui
                .add_enabled(end > start, playhead)
                .on_hover_text(crate::i18n::t(lang, "Drag to scrub replay position", "拖动调整回放位置"))
                .changed()
            {
                self.replay_seek(time);
                ui.ctx().request_repaint();
            }
            ui.add_sized(
                [clock_width, theme::CONTROL_HEIGHT],
                egui::Label::new(
                    egui::RichText::new(&clock)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                )
                .truncate(),
            )
            .on_hover_text(clock);
            let frame = self.replay_cursor.map_or_else(String::new, |(_, id)| {
                format!(
                    "#{}",
                    packet_list::display_frame_number(id, self.remote_base_offset)
                )
            });
            ui.add_sized(
                [frame_width, theme::CONTROL_HEIGHT],
                egui::Label::new(egui::RichText::new(frame).size(theme::CAPTION_TEXT_SIZE))
                    .truncate(),
            );
            if ui
                .add(theme::control_button(crate::i18n::t(
                    lang,
                    "Exit Replay",
                    "退出回放",
                )))
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Exit replay mode (Esc) · Space Play/Pause · ↑↓ Navigate · Enter Details · F Focus Selection",
                    "退出回放模式 (Esc) · Space 播放/暂停 · ↑↓ 切换报文 · Enter 详情 · F 定位选区",
                ))
                .clicked()
            {
                self.dismiss_timeline_replay();
                ui.ctx().request_repaint();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_133_section_switch_clears_stale_view_span_draft_and_error() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let raw = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "multi-section".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                Observation {
                    timestamp_ticks: Some(0),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw.clone(),
                },
                Observation {
                    timestamp_ticks: Some(1_000),
                    ticks_per_second: Some(1_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 1,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw,
                },
            ])
            .unwrap();
        app.load(session, "sections".into());
        assert_eq!(app.session.sections, vec![0, 1]);
        assert_eq!(app.session.active_section, 0);
        app.view_span_draft = Some("invalid-draft".to_owned());
        app.view_span_error = true;
        app.view_span_focus = true;

        // Open section combo using its actual rendered position, then click "段 1".
        let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 300.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.choose_section(ui);
                    });
                },
            )
        };
        let initial = run(&mut app, vec![]);
        let combo_pos = initial
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "段 0" => {
                    Some(t.pos + t.galley.size() * 0.5)
                }
                _ => None,
            })
            .expect("段 0 combo button");
        let click = |pos: Pos2, pressed: bool| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = run(
            &mut app,
            vec![egui::Event::PointerMoved(combo_pos), click(combo_pos, true)],
        );
        let _ = run(&mut app, vec![click(combo_pos, false)]);
        let open_out = run(&mut app, vec![]);
        let sec1_pos = open_out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "段 1" => {
                    Some(t.pos + t.galley.size() * 0.5)
                }
                _ => None,
            })
            .expect("段 1 option in combo popup");
        let _ = run(
            &mut app,
            vec![egui::Event::PointerMoved(sec1_pos), click(sec1_pos, true)],
        );
        let _ = run(&mut app, vec![click(sec1_pos, false)]);
        assert_eq!(app.session.active_section, 1);
        assert!(app.view_span_draft.is_none());
        assert!(!app.view_span_error);
        assert!(!app.view_span_focus);
    }
}
